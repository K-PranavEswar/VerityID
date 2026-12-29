"""Read only the selected holder's records. Never serialize private credentials or tokens."""

from ..database import now
from ..models import (
    Alert,
    Behavior,
    BehavioralPrediction,
    BlockchainTransaction,
    ConnectedApplication,
    Credential,
    FraudPrediction,
    IdentityLink,
    IntegrationEvent,
    IntegrationFlow,
    Login,
    ProofChallenge,
    ProofVerification,
    SessionSecurity,
)
from .credential_service import views
from .records import fields


def dashboard(db, user):
    def recent(model, order, count=100):
        return (
            db.query(model)
            .filter_by(user_id=user.id)
            .order_by(order.desc())
            .limit(count)
            .all()
        )

    apps = {a.id: a.name for a in db.query(ConnectedApplication)}
    linked = [
        {
            "id": l.id,
            "application": apps[l.application_id],
            "connected_at": l.created_at,
        }
        for l in recent(IdentityLink, IdentityLink.id)
    ]
    sessions = {s.session_id: s for s in recent(SessionSecurity, SessionSecurity.id)}
    logins = {l.session_id: l for l in recent(Login, Login.id)}
    history = []

    def event(timestamp, activity, result, sid=None, risk=None, flow=None, app=None):
        login = logins.get(flow.login_session if flow else sid)
        context = flow.risk.get("application_context", {}) if flow else {}
        device = context.get("device") or (login.device_identifier if login else None)
        history.append(
            dict(
                id=len(history),
                timestamp=timestamp,
                application=apps.get(flow.application_id if flow else app, "VerityID"),
                activity=activity,
                risk_level=risk or "Not scored",
                result=result,
                device=device[:12] if device else None,
                ip_address=context.get("ip") or (login.ip_address if login else None),
                operating_system=login.operating_system if login else None,
                browser=login.browser if login else None,
            )
        )

    signins = []
    for sid, login in logins.items():
        security = sessions.get(sid)
        duration = None
        if security and not (login.revoked and not security.revoked_at):
            end = min(security.revoked_at or now(), security.expires_at)
            duration = max(0, int((end - login.login_timestamp).total_seconds()))
        event(login.login_timestamp, "Sign in", login.login_status, sid)
        signins.append(history[-1] | {"session_seconds": duration})

    flows = {f.id: f for f in recent(IntegrationFlow, IntegrationFlow.created_at)}
    graph_flows = {}
    behavior_flows = {}
    for f in flows.values():
        graph_flows[f.risk.get("prediction_id")] = f
        behavior_flows[f.risk.get("login_assessment")] = f
        event(
            f.created_at,
            f.event.title(),
            f.decision + " - " + f.reason,
            flow=f,
            risk=f.risk.get("identity", {}).get("risk"),
        )
    sources = {}
    for row in (
        db.query(IntegrationEvent)
        .filter(IntegrationEvent.flow_id.in_(flows.keys()))
        .order_by(IntegrationEvent.created_at.desc())
        .limit(500)
    ):
        flow = flows[row.flow_id]
        if row.event_type == "behavior.assessed":
            behavior_flows[row.details["assessment"]] = flow
        if row.event_type == "security.alert":
            sources[row.details.get("alert_id")] = flow
        if row.event_type.startswith("activity."):
            event(
                row.created_at,
                row.event_type.split(".")[1] + " check",
                row.details["result"],
                flow=flow,
                risk=row.details["risk"],
            )
    findings = []
    for a in recent(Alert, Alert.id):
        flow = sources.get(a.id)
        event(a.created_at, a.alert_type, a.description, flow=flow, risk=a.risk_level)
        findings.append(
            fields(
                a, "id created_at alert_type risk_level description alert_source status"
            )
            | {"application": history[-1]["application"]}
        )
    predictions = recent(FraudPrediction, FraudPrediction.id)
    assessments = recent(BehavioralPrediction, BehavioralPrediction.id)
    for p in predictions:
        event(
            p.predicted_at,
            "GraphSAGE",
            p.prediction_status + " - " + p.recommended_action,
            flow=graph_flows.get(p.id),
            risk=p.risk_level,
        )
    for p in assessments:
        event(
            p.created_at,
            "Isolation Forest",
            p.prediction_status + " - " + p.recommended_action,
            p.session_id,
            p.risk_level,
            behavior_flows.get(p.id) or sources.get(p.alert_id),
        )

    models = [
        fields(
            r, "id predicted_at risk_score risk_level prediction_status model_version"
        )
        | {"model": "GraphSAGE"}
        for r in predictions
    ]
    for p in assessments:
        models.append(
            fields(p, "risk_score risk_level prediction_status model_version")
            | {
                "id": "b" + str(p.id),
                "model": "Isolation Forest",
                "predicted_at": p.created_at,
            }
        )
    rows = recent(Credential, Credential.id, 30)
    credentials = views(rows) if rows else []
    by_id = {c["id"]: c for c in credentials}
    for c in credentials:
        c.update(
            holder=user.full_name,
            transactions=[],
            zkp_result="Not checked",
            zkp_checked_at=None,
        )
    for tx in (
        db.query(BlockchainTransaction)
        .filter(BlockchainTransaction.credential_id.in_(by_id.keys()))
        .order_by(BlockchainTransaction.id.desc())
    ):
        by_id[tx.credential_id]["transactions"].append(
            fields(
                tx,
                "id transaction_type transaction_hash transaction_status confirmed_at block_number block_hash",
            )
        )
    for p, ch in (
        db.query(ProofVerification, ProofChallenge)
        .join(ProofChallenge, ProofChallenge.id == ProofVerification.challenge_id)
        .filter(
            ProofVerification.credential_id.in_(by_id.keys()),
            ProofChallenge.user_id == user.id,
        )
        .order_by(ProofVerification.id.desc())
        .limit(300)
    ):
        c = by_id[p.credential_id]
        if c["zkp_checked_at"] is None:
            c.update(zkp_result=p.verification_result, zkp_checked_at=p.verified_at)
        event(
            p.verified_at,
            "ZKP",
            p.verification_result,
            ch.authentication_session,
            app=ch.application_id,
        )
    samples = [
        fields(
            b,
            "id recorded_at typing_speed key_press_duration key_press_interval typing_rhythm_variation mouse_speed mouse_distance click_frequency session_duration",
        )
        for b in recent(Behavior, Behavior.id)
    ]
    return dict(
        models=sorted(models, key=lambda r: r["predicted_at"], reverse=True),
        holder=user.full_name,
        verification_status=user.verification_status,
        account_status=user.account_status,
        connected=linked,
        signins=signins,
        samples=samples,
        alerts=findings,
        credentials=credentials,
        history=sorted(history, key=lambda e: e["timestamp"], reverse=True),
    )
