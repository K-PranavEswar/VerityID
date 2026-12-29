import secrets
from datetime import timedelta

from fastapi import HTTPException

from ..database import now
from ..models import (
    Alert,
    Behavior,
    BehavioralProfile,
    ConnectedApplication,
    IdentityLink,
    IntegrationEvent,
    IntegrationFlow,
)
from . import behavior_security


def notify(db, flow, title, description, risk, source, alert=None):
    if alert is None:
        alert = Alert(
            user_id=flow.user_id,
            alert_type=title,
            description=description,
            risk_level=risk,
            alert_source=source,
        )
        db.add(alert)
        db.flush()
    db.add(
        IntegrationEvent(
            application_id=flow.application_id,
            flow_id=flow.id,
            event_type="security.alert",
            details={
                "subject_id": flow.subject_id,
                "external_session": flow.external_session,
                "flow_id": flow.id,
                "decision": "REJECT"
                if risk == "High"
                else "VERIFY"
                if risk == "Medium" and source == "Isolation Forest"
                else "ALLOW",
                "alert_id": alert.id,
                "title": title,
                "message": description,
                "risk": risk,
                "source": source,
            },
        )
    )
    return alert


def notify_login(db, user, login, prediction):
    if not prediction.alert_id:
        return
    for link in (
        db.query(IdentityLink)
        .join(
            ConnectedApplication, ConnectedApplication.id == IdentityLink.application_id
        )
        .filter(IdentityLink.user_id == user.id, ConnectedApplication.active.is_(True))
    ):
        # A login alert can precede a Nexus session. This reference only accepts
        # feedback. It can never grant access to the application.
        flow = IntegrationFlow(
            application_id=link.application_id,
            subject_id=link.subject_id,
            user_id=user.id,
            login_session=login.session_id,
            external_session=secrets.token_urlsafe(32),
            event="login_alert",
            token_hash=secrets.token_hex(32),
            decision="REJECT" if prediction.risk_level == "High" else "VERIFY",
            reason=prediction.recommended_action,
            expires_at=now(),
            risk={},
        )
        db.add(flow)
        db.flush()
        notify(
            db,
            flow,
            "Unusual VerityID sign-in",
            "Was this sign-in yours? " + prediction.recommended_action,
            prediction.risk_level,
            "Isolation Forest",
            db.get(Alert, prediction.alert_id),
        )


def learn(db, user, login, sample, prediction):
    if (
        prediction.risk_level not in (None, "Low")
        or prediction.prediction_status == "Model unavailable"
    ):
        return
    row = db.query(BehavioralProfile).filter_by(user_id=user.id).first()
    if (
        row
        and row.last_sample_at
        and row.last_sample_at > now() - timedelta(seconds=60)
    ):
        return
    from ml.behavioral.features import empty, update

    if not row:
        row = BehavioralProfile(
            user_id=user.id, baseline_features=empty(), sample_count=0
        )
        db.add(row)
    # Never adapt an established baseline using an unscored sample.
    if (
        row.sample_count >= behavior_security.policy(db).min_samples
        and prediction.prediction_status != "Scored"
    ):
        return
    row.baseline_features = update(
        row.baseline_features, sample, now().hour + now().minute / 60
    )
    row.sample_count = row.baseline_features["count"]
    row.last_sample_at = now()
    row.profile_status = (
        "Ready"
        if row.sample_count >= behavior_security.policy(db).min_samples
        else "Behavioral Profile Not Ready"
    )
    db.add(Behavior(user_id=user.id, session_id=login.session_id, **sample))


def assess_login(db, user, flow):
    from ..models import Login
    from .integration_service import decision

    prior = (
        db.query(IntegrationFlow)
        .filter_by(user_id=user.id, application_id=flow.application_id)
        .filter(
            IntegrationFlow.proof_verified_at.isnot(None),
            IntegrationFlow.decision == "ALLOW",
        )
        .order_by(IntegrationFlow.proof_verified_at.desc())
        .first()
    )
    prev = prior.risk.get("application_context", {}) if prior else {}
    current = flow.risk["application_context"]
    changes = {
        flag: int(
            bool(prev.get(key) and current.get(key) and prev[key] != current[key])
        )
        for key, flag in (("device", "device_change"), ("network", "location_change"))
    }
    changes["hour"] = now().hour + now().minute / 60
    consent = flow.risk.get("login_consent", False)
    if consent:
        user.behavioral_consent = True
    prediction = behavior_security.assess(
        db,
        user,
        db.query(Login).filter_by(session_id=flow.login_session, user_id=user.id).one(),
        flow.risk.get("login_sample") if consent else None,
        application_context=changes,
    )
    if prediction.prediction_status == "Model unavailable":
        raise HTTPException(
            503, "Behavior analysis temporarily unavailable. Retry shortly."
        )
    flow.risk = flow.risk | {
        "login_assessment": prediction.id,
        "session_consent": consent,
    }
    if prediction.risk_level in ("High", "Medium"):
        flow.risk = flow.risk | {"restricted_at": now().isoformat()}
        reason = "Unusual sign-in activity. Verify ownership again."
        notify(
            db,
            flow,
            "Sign-in requires attention",
            reason,
            prediction.risk_level,
            "Isolation Forest",
            db.get(Alert, prediction.alert_id),
        )
        if prediction.risk_level == "High":
            decision(db, flow, "REJECT", reason)
            return {"stage": "rejected", "message": reason}


def failed_proof(db, user, flow=None, reason=None):
    import logging

    from . import fraud_detection, integration_service

    message = (
        reason
        or "Credential verification failed. Access is restricted. Sign in again to verify ownership."
    )
    alert = Alert(
        user_id=user.id,
        alert_type="Credential verification failed",
        description=message,
        risk_level="High",
        alert_source="Credential verification",
    )
    db.add(alert)
    db.flush()
    query = db.query(IntegrationFlow).filter(
        IntegrationFlow.user_id == user.id,
        IntegrationFlow.decision != "REJECT",
        IntegrationFlow.event != "login_alert",
    )
    if flow:
        query = query.filter_by(application_id=flow.application_id)
    flows = query.order_by(IntegrationFlow.created_at.desc()).all()
    notified = set()
    for affected in flows:
        if affected.application_id not in notified:
            notify(
                db,
                affected,
                alert.alert_type,
                message,
                "High",
                alert.alert_source,
                alert,
            )
            notified.add(affected.application_id)
        affected.risk = affected.risk | {"restricted_at": now().isoformat()}
        integration_service.decision(db, affected, "REJECT", message)
    if reason:
        return
    # A model failure must never roll back a consumed challenge or access denial.
    try:
        with db.begin_nested():
            result = fraud_detection.assess(
                db, user.id, flow or (flows[0] if flows else None)
            )
            alert.description += (
                f" GraphSAGE review: {result.risk_level or result.prediction_status}."
            )
    except Exception:
        logging.getLogger(__name__).warning("Follow-up identity assessment unavailable")
        alert.description += " Identity screening unavailable."
