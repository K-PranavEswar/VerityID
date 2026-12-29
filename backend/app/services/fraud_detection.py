import logging

import pandas as pd
from ml.config import artifacts

from ..database import Session, now
from ..models import (
    Alert,
    FraudPrediction,
    Identity,
    IdentityLink,
    IntegrationFlow,
    ModelRegistry,
    User,
)
from ..security import decrypt
from ..services.data_pipeline.storage import read_json

ACTIONS = {
    "Low": "Continue normal identity verification",
    "Medium": "Request additional verification and administrator review",
    "High": "Pause identity approval pending manual investigation",
}


def register_model(version):
    from ..migrations import migrate

    migrate()
    path = artifacts() / version
    meta = read_json(path / "model_metadata.json")
    score = read_json(path / "evaluation_metrics.json")["graphsage"]
    with Session() as db:
        if not db.query(ModelRegistry).filter_by(model_version=version).first():
            db.add(
                ModelRegistry(
                    model_version=version,
                    artifact_path=version,
                    dataset_version=meta["dataset_version"],
                    precision=score["precision"],
                    recall=score["recall"],
                    f1_score=score["f1_score"],
                    pr_auc=score["pr_auc"],
                )
            )
            db.commit()


def observations(db, user_id, flow=None):
    user = db.get(User, user_id)
    if not user or user.role != "User":
        raise ValueError("Account was not found")
    rows = []
    # Use the latest verified device per linked identity. A link never
    # adds a duplicate person to the graph.
    devices = {}
    from ..models import ConnectedApplication

    for past in (
        db.query(IntegrationFlow)
        .join(
            ConnectedApplication,
            IntegrationFlow.application_id == ConnectedApplication.id,
        )
        .join(
            IdentityLink,
            (IntegrationFlow.application_id == IdentityLink.application_id)
            & (IntegrationFlow.subject_id == IdentityLink.subject_id)
            & (IntegrationFlow.user_id == IdentityLink.user_id),
        )
        .filter(
            ConnectedApplication.active.is_(True),
            IntegrationFlow.proof_verified_at.isnot(None),
        )
        .order_by(IntegrationFlow.proof_verified_at)
    ):
        device = past.risk.get("application_context", {}).get("device")
        if device:
            devices[past.user_id] = device
    if flow:
        devices[user_id] = flow.risk.get("application_context", {}).get("device") or ""
    for u, i in (
        db.query(User, Identity)
        .join(Identity, Identity.user_id == User.id)
        .filter(User.created_at <= (now() if flow else user.created_at))
        .order_by(User.created_at, User.id)
    ):
        rows.append(
            dict(
                user_id=u.id,
                full_name=u.full_name,
                email=u.email,
                phone_id=u.phone or "",
                identity_token=i.identity_matching_token,
                date_of_birth=decrypt(i.date_of_birth),
                address=decrypt(i.address),
                device_id=u.registration_device or "",
                ip_address=u.registration_ip or "",
                previous_phone="",
                previous_device=devices.get(u.id, ""),
                registered_at=(
                    now() if flow and u.id == user_id else u.created_at
                ).isoformat()
                + "Z",
            )
        )
    return pd.DataFrame(rows)


def assess(db, user_id, flow=None):
    from ml.inference.explainer import explain

    active = db.query(ModelRegistry).filter_by(model_status="Active").first()
    raw = observations(db, user_id, flow)
    row = raw[raw.user_id == user_id] if not raw.empty else raw
    info = {}
    status = "Insufficient data"
    score = level = None
    action = "Complete registration information and request manual verification"
    if not row.empty and all(
        row.iloc[0][k]
        for k in (
            "full_name",
            "phone_id",
            "identity_token",
            "date_of_birth",
            "address",
            "device_id",
            "ip_address",
            "email",
        )
    ):
        info = explain(raw, user_id)
        if active:
            from ml.inference.predictor import infer

            score, level = infer(raw, user_id, active.model_version)
            status = "Scored"
            action = ACTIONS[level]
        else:
            status = "Model unavailable"
            action = "Continue manual identity verification"
    record = FraudPrediction(
        user_id=user_id,
        model_version=active.model_version if active else None,
        risk_score=score,
        risk_level=level,
        prediction_status=status,
        relationship_indicators=info,
        recommended_action=action,
    )
    if level == "High":
        alert = (
            db.query(Alert)
            .filter_by(user_id=user_id, alert_source="GraphSAGE", status="Open")
            .first()
        )
        if not alert:
            alert = Alert(
                user_id=user_id,
                alert_source="GraphSAGE",
                alert_type="Identity risk review",
                description="Synthetic-trained model flagged this registration for manual investigation.",
                risk_level="High",
            )
            db.add(alert)
            db.flush()
        record.alert_id = alert.id
    db.add(record)
    db.flush()
    return record


def registration_prediction(user_id):
    try:
        with Session() as db:
            # Loading the saved model on a cold start can take longer than
            # SQLite's busy timeout. Acquire the write lock only on flush.
            assess(db, user_id)
            db.commit()
    except Exception:
        logging.getLogger(__name__).exception("Registration risk assessment failed")
        with Session() as db:
            db.add(
                FraudPrediction(
                    user_id=user_id,
                    prediction_status="Failed",
                    relationship_indicators={},
                    recommended_action="Continue manual review. Retry risk analysis.",
                    review_status="Pending",
                )
            )
            db.commit()
