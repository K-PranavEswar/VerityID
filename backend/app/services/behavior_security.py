from datetime import timedelta
import ipaddress
from ..database import now
from ..models import (
    BehavioralPolicy,
    BehavioralProfile,
    BehavioralPrediction,
    Login,
    Alert,
    Notice,
)


def policy(db):
    row = db.get(BehavioralPolicy, 1)
    if not row:
        row = BehavioralPolicy(id=1, min_samples=3)
        db.add(row)
        db.flush()
    return row


def ready(db, user):
    profile = db.query(BehavioralProfile).filter_by(user_id=user.id).first()
    return (
        profile
        if user.behavioral_consent
        and profile
        and profile.sample_count >= policy(db).min_samples
        else None
    )


def network(value):
    try:
        return str(
            ipaddress.ip_network(
                value + ("/24" if ":" not in value else "/48"), strict=False
            )
        )
    except ValueError:
        return None


def context(db, login, assessed_at=None):
    assessed_at = assessed_at or login.login_timestamp
    prior = (
        db.query(Login)
        .filter(
            Login.user_id == login.user_id,
            Login.login_status == "Successful",
            Login.login_timestamp < login.login_timestamp,
        )
        .order_by(Login.login_timestamp.desc())
        .all()
    )
    known = {p.device_identifier for p in prior}
    previous = network(prior[0].ip_address) if prior else None
    current = network(login.ip_address)
    failed = (
        db.query(Login)
        .filter(
            Login.user_id == login.user_id,
            Login.login_status == "Failed",
            Login.login_timestamp <= assessed_at,
            Login.login_timestamp >= assessed_at - timedelta(minutes=15),
        )
        .count()
    )
    return {
        "device_change": int(bool(prior) and login.device_identifier not in known),
        "location_change": int(bool(previous and current) and previous != current),
        "failed_attempts": failed,
        "hour": assessed_at.hour + assessed_at.minute / 60,
    }


def assess(db, user, login, sample, request_info=None, application_context=None):
    baseline = ready(db, user)
    version = policy(db).active_model
    info = {
        "context": context(db, login, now() if request_info else None),
        "measurements": sample or {},
    }
    if request_info:
        info["context"]["device_change"] = int(
            request_info["device_identifier"] != login.device_identifier
        )
        old_network, new_network = (
            network(login.ip_address),
            network(request_info["ip_address"]),
        )
        info["context"]["location_change"] = int(
            bool(old_network and new_network) and old_network != new_network
        )
    if application_context:
        for key,value in application_context.items():
            if key in ('device_change','location_change'):
                value=max(value,info['context'][key])
            info['context'][key]=value
    status = "Insufficient behavioral data"
    result = {}
    if baseline and sample:
        if version:
            try:
                from ml.behavioral.model import infer

                result = infer(
                    version, baseline.baseline_features, sample, info["context"]
                )
                info = result.pop("observed_indicators")
                info["baseline"] = baseline.baseline_features["mean"]
                status = "Scored"
            except Exception:
                status = "Model unavailable"
        else:
            status = "Model unavailable"
    level = result.get("risk_level")
    action = {
        "Low": "Allow authentication",
        "Medium": "Require MFA",
        "High": "Deny this attempt and use verified recovery",
    }.get(level, "Continue conventional authentication with configured MFA")
    record = BehavioralPrediction(
        user_id=user.id,
        session_id=login.session_id,
        model_version=result.get("model_version", version),
        anomaly_score=result.get("anomaly_score"),
        risk_score=result.get("risk_score"),
        risk_level=level,
        observed_indicators=info,
        recommended_action=action,
        prediction_status=status,
    )
    if level in ("Medium", "High"):
        alert = Alert(
            user_id=user.id,
            alert_type="Behavioral session risk",
            description=action,
            risk_level=level,
            alert_source="Isolation Forest",
        )
        db.add(alert)
        db.flush()
        record.alert_id = alert.id
        db.add(
            Notice(
                user_id=user.id,
                title="Additional authentication required"
                if level == "Medium"
                else "Login or session restricted",
                message=action,
            )
        )
    db.add(record)
    db.flush()
    return record
