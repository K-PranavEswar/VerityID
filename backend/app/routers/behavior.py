from datetime import timedelta
import subprocess
import sys
from pathlib import Path
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import Field
from sqlalchemy.orm import Session
from filelock import FileLock, Timeout
from ..database import db_session, now
from ..models import (
    BehavioralProfile,
    BehavioralPrediction,
    Behavior,
    Login,
    SessionSecurity,
    Audit,
    Alert,
    User,
    FraudPrediction,
)
from ..schemas import Sample, Consent, Input
from ..security import current, verified, admin, client_info
from ..services.behavior_security import policy, ready, assess
from ..services.records import fields
from ..services.data_pipeline.storage import read_json, write_json
from ml.behavioral.features import empty, update
from ml.behavioral.model import root, Config, load, infer

router = APIRouter(prefix="/api/behavior", tags=["Behavioral security"])
DB = Depends(db_session)


def summary(db, user):
    row = db.query(BehavioralProfile).filter_by(user_id=user.id).first()
    return {
        "sample_count": row.sample_count if row else 0,
        "minimum_samples": policy(db).min_samples,
        "profile_status": "Ready"
        if ready(db, user)
        else "Behavioral Profile Not Ready",
        "updated_at": row.updated_at if row else None,
        "consent": user.behavioral_consent,
    }


@router.get("/profile")
def profile(user=Depends(current), db: Session = DB):
    return summary(db, user)


@router.delete("/profile")
def delete_profile(user=Depends(current), db: Session = DB):
    db.query(BehavioralProfile).filter_by(user_id=user.id).delete()
    db.query(Behavior).filter_by(user_id=user.id).delete()
    for prediction in db.query(BehavioralPrediction).filter_by(user_id=user.id):
        prediction.observed_indicators = {}
    user.behavioral_consent = False
    db.commit()
    return summary(db, user)


@router.post("/consent")
def consent(body: Consent, user=Depends(current), db: Session = DB):
    user.behavioral_consent = body.enabled
    db.commit()
    return summary(db, user)


@router.post("/enrollment")
def enroll(body: Sample, req: Request, user=Depends(verified), db: Session = DB):
    if not user.behavioral_consent:
        raise HTTPException(403, "Explicit consent is required")
    login = db.query(Login).filter_by(session_id=req.state.session_id).one()
    session = (
        db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    )
    if not session or session.session_status != "Active":
        raise HTTPException(403, "Complete authentication first")
    if session.authentication_level not in (
        "MFA",
        "Recovery",
    ) and login.login_timestamp < now() - timedelta(minutes=15):
        raise HTTPException(403, "Sign in again before behavioral enrollment")
    record = db.query(BehavioralProfile).filter_by(user_id=user.id).first()
    if not record:
        record = BehavioralProfile(
            user_id=user.id, baseline_features=empty(), sample_count=0
        )
        db.add(record)
        db.flush()
    if record.last_sample_at and record.last_sample_at > now() - timedelta(seconds=5):
        raise HTTPException(429, "Wait five seconds before the next exercise")
    if ready(db, user):
        prediction = assess(db, user, login, body.model_dump())
        if prediction.risk_level != "Low":
            db.commit()
            raise HTTPException(
                409,
                "Enrollment requires normal verified measurements. Complete additional authentication or delete and re-enroll your profile.",
            )
    record.baseline_features = update(
        record.baseline_features,
        body.model_dump(),
        login.login_timestamp.hour + login.login_timestamp.minute / 60,
    )
    record.sample_count = record.baseline_features["count"]
    record.profile_status = (
        "Ready"
        if record.sample_count >= policy(db).min_samples
        else "Behavioral Profile Not Ready"
    )
    record.last_sample_at = now()
    db.add(
        Behavior(user_id=user.id, session_id=req.state.session_id, **body.model_dump())
    )
    db.commit()
    return summary(db, user)


@router.post("/samples")
def monitor(body: Sample, req: Request, user=Depends(verified), db: Session = DB):
    if not user.behavioral_consent:
        raise HTTPException(403, "Explicit consent is required")
    session = (
        db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    )
    if not session:
        raise HTTPException(403, "Sign in again to enable monitoring")
    if (
        session.last_risk_assessment
        and session.last_risk_assessment > now() - timedelta(seconds=60)
    ):
        raise HTTPException(429, "Assessment is limited to once per minute")
    login = db.query(Login).filter_by(session_id=session.session_id).one()
    prediction = assess(db, user, login, body.model_dump(), client_info(req))
    session.last_risk_assessment = now()
    if prediction.risk_level == "Medium":
        session.session_status = "Restricted"
    if prediction.risk_level == "High":
        session.session_status = "Revoked"
        session.revoked_at = now()
        login.revoked = True
    db.commit()
    return {
        "indicator": {
            "Low": "Normal behavior",
            "Medium": "Additional verification required",
            "High": "Unusual activity detected",
        }.get(prediction.risk_level, "Insufficient behavioral data"),
        "session_status": session.session_status,
    }


@router.get("/overview")
def overview(req: Request, user=Depends(current), db: Session = DB):
    identity = (
        db.query(FraudPrediction)
        .filter_by(user_id=user.id)
        .order_by(FraudPrediction.id.desc())
        .first()
    )
    behavior = (
        db.query(BehavioralPrediction)
        .filter_by(user_id=user.id)
        .order_by(BehavioralPrediction.id.desc())
        .first()
    )
    session = (
        db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    )
    return {
        "identity_fraud_risk": identity.risk_level
        if identity and identity.risk_level
        else "Awaiting analysis",
        "behavioral_session_risk": behavior.risk_level
        if behavior and behavior.risk_level
        else "Insufficient behavioral data",
        "verification_status": user.verification_status,
        "authentication_status": session.session_status if session else "Active",
        "open_security_alerts": db.query(Alert)
        .filter_by(user_id=user.id, status="Open")
        .count(),
    }


class PolicyInput(Input):
    min_samples: int = Field(3, ge=3, le=20)


@router.put("/policy")
def set_policy(body: PolicyInput, actor=Depends(admin), db: Session = DB):
    policy(db).min_samples = body.min_samples
    db.add(
        Audit(
            admin_id=actor.id,
            action="Behavioral enrollment policy",
            description=f"Minimum samples set to {body.min_samples}",
        )
    )
    db.commit()
    return {"minimum_samples": body.min_samples}


@router.get("/admin-overview")
def admin_overview(actor=Depends(admin), db: Session = DB):
    query = db.query(BehavioralPrediction)
    return {
        "analyzed_sessions": query.filter(BehavioralPrediction.risk_score.is_not(None))
        .with_entities(BehavioralPrediction.session_id)
        .distinct()
        .count(),
        "normal_sessions": query.filter_by(risk_level="Low")
        .with_entities(BehavioralPrediction.session_id)
        .distinct()
        .count(),
        "suspicious_sessions": query.filter(
            BehavioralPrediction.risk_level.in_(["Medium", "High"])
        )
        .with_entities(BehavioralPrediction.session_id)
        .distinct()
        .count(),
        "blocked_attempts": db.query(Login).filter_by(login_status="Blocked").count(),
        "additional_authentication_requests": query.filter_by(
            risk_level="Medium"
        ).count(),
        "ready_profiles": db.query(BehavioralProfile)
        .join(User)
        .filter(
            User.behavioral_consent == True,
            BehavioralProfile.sample_count >= policy(db).min_samples,
        )
        .count(),
        "minimum_samples": policy(db).min_samples,
    }


@router.get("/predictions")
def predictions(page: int = 1, actor=Depends(admin), db: Session = DB):
    if page < 1:
        raise HTTPException(422, "Invalid page")
    query = db.query(BehavioralPrediction)
    return {
        "total": query.count(),
        "records": [
            fields(
                r,
                "id user_id session_id model_version anomaly_score risk_score risk_level observed_indicators recommended_action prediction_status created_at review_status review_notes",
            )
            for r in query.order_by(BehavioralPrediction.id.desc())
            .offset((page - 1) * 20)
            .limit(20)
        ],
    }


class Investigation(Input):
    outcome: str = Field(pattern="^(False positive|Confirmed suspicious|Resolved)$")
    notes: str = Field(min_length=4, max_length=2000, pattern=r"\S")
    revoke: bool = False


@router.post("/review/{prediction_id}")
def review(
    prediction_id: int, body: Investigation, actor=Depends(admin), db: Session = DB
):
    row = db.get(BehavioralPrediction, prediction_id)
    if not row:
        raise HTTPException(404, "Prediction was not found")
    row.review_status = body.outcome
    row.review_notes = body.notes
    if row.alert_id:
        alert = db.get(Alert, row.alert_id)
        alert.status = "Resolved"
        alert.resolved_at = now()
    if body.revoke:
        db.query(Login).filter_by(session_id=row.session_id).update({"revoked": True})
        db.query(SessionSecurity).filter_by(session_id=row.session_id).update(
            {"session_status": "Revoked", "revoked_at": now()}
        )
    db.add(
        Audit(
            admin_id=actor.id,
            action="Behavioral investigation",
            target_user_id=row.user_id,
            description=body.outcome
            + "; "
            + body.notes
            + ("; session revoked" if body.revoke else ""),
        )
    )
    db.commit()
    return {"message": "Investigation saved"}


@router.post("/model/train", status_code=202)
def train(body: Config, actor=Depends(admin), db: Session = DB):
    from ml.behavioral.train import status

    root().mkdir(parents=True, exist_ok=True)
    if (
        db.query(Audit)
        .filter(
            Audit.admin_id == actor.id,
            Audit.action == "Train behavioral model",
            Audit.timestamp > now() - timedelta(minutes=1),
        )
        .first()
    ):
        raise HTTPException(429, "Wait one minute before retrying")
    try:
        with FileLock(root() / "launch.lock", timeout=0):
            if status()["state"] == "running":
                raise HTTPException(409, "Behavioral training is running")
            config_path = root() / ("job-" + uuid4().hex + ".json")
            write_json(config_path, body.model_dump())
            with (root() / "training.log").open("a") as output:
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "ml.behavioral.train",
                        "--config",
                        str(config_path),
                    ],
                    cwd=Path(__file__).resolve().parents[2],
                    stdout=output,
                    stderr=output,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
    except Timeout:
        raise HTTPException(409, "A training request is starting")
    db.add(
        Audit(
            admin_id=actor.id,
            action="Train behavioral model",
            description="Isolation Forest",
        )
    )
    db.commit()
    return {"message": "Behavioral training started"}


def version_path(version):
    if not __import__("re").fullmatch(r"[0-9]{8}T[0-9]{6}-[a-f0-9]{8}", version):
        raise HTTPException(404, "Model was not found")
    path = root() / version
    if not (path / "behavioral_model_metadata.json").is_file():
        raise HTTPException(404, "Model was not found")
    return path


@router.get("/model/status")
def model_status(actor=Depends(admin), db: Session = DB):
    from ml.behavioral.train import status

    models = [
        read_json(p / "behavioral_model_metadata.json")
        for p in sorted(root().glob("*"), reverse=True)
        if p.is_dir() and (p / "behavioral_model_metadata.json").exists()
    ]
    return {
        "training": status(),
        "models": models,
        "active_version": policy(db).active_model,
    }


@router.get("/model/metrics")
def metrics(version: str, actor=Depends(admin)):
    path = version_path(version)
    return {
        "metrics": read_json(path / "behavioral_evaluation_metrics.json"),
        "thresholds": read_json(path / "behavioral_risk_thresholds.json"),
    }


class Activate(Input):
    version: str


@router.post("/model/activate")
def activate(body: Activate, actor=Depends(admin), db: Session = DB):
    path = version_path(body.version)
    if not read_json(path / "behavioral_model_metadata.json")["reload_verified"]:
        raise HTTPException(409, "Model reload validation failed")
    load(body.version)
    policy(db).active_model = body.version
    db.add(
        Audit(
            admin_id=actor.id,
            action="Activate behavioral model",
            description=body.version,
        )
    )
    db.commit()
    return {"active_version": body.version}


@router.get("/model/plot/{name}")
def plot(name: str, version: str, actor=Depends(admin)):
    path = version_path(version)
    if name not in (
        "roc_curve",
        "precision_recall_curve",
        "confusion_matrix",
        "anomaly_distribution",
    ):
        raise HTTPException(404, "Plot was not found")
    return FileResponse(path / (name + ".png"), media_type="image/png")


class Simulation(Input):
    version: str
    scenario: str = Field(
        pattern="^(Normal login|Different typing|Unusual mouse|New device|Traveling user|Unauthorized login|Combined changes)$"
    )


@router.post("/simulate")
def simulate(body: Simulation, actor=Depends(admin)):
    demos = read_json(version_path(body.version) / "demonstration_samples.json")
    demo = demos[0]
    sample = dict(demo["profile"]["mean"])
    context = dict(demo["context"])
    scenario = body.scenario
    if scenario in ("Different typing", "Unauthorized login", "Combined changes"):
        sample["typing_speed"] *= 1.8
        sample["key_press_duration"] *= 0.45
        sample["typing_rhythm_variation"] *= 2
    if scenario in ("Unusual mouse", "Combined changes"):
        sample["mouse_speed"] *= 3
        sample["click_frequency"] *= 2.5
    if scenario in (
        "New device",
        "Traveling user",
        "Unauthorized login",
        "Combined changes",
    ):
        context["device_change"] = 1
    if scenario in ("Traveling user", "Unauthorized login", "Combined changes"):
        context["location_change"] = 1
    if scenario in ("Unauthorized login", "Combined changes"):
        context["failed_attempts"] = 4
    result = infer(body.version, demo["profile"], sample, context)
    return result | {
        "synthetic": True,
        "fictional_user_id": demo["user_id"],
        "scenario": scenario,
        "decision": {
            "Low": "Allow after password and configured MFA",
            "Medium": "Require MFA",
            "High": "Deny attempt and require recovery",
        }[result["risk_level"]],
    }
