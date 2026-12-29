from datetime import timedelta
from pathlib import Path
import subprocess
import sys
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func
from sqlalchemy.orm import Session
from filelock import FileLock, Timeout
from ..database import db_session, now
from ..models import ModelRegistry, FraudPrediction, User, Audit, Alert, Notice
from ..security import admin
from ..services.records import fields
from ..services.fraud_detection import assess, observations
from ..services.data_pipeline.storage import read_json
from ml.config import artifacts, TrainingConfig

router = APIRouter(prefix="/api/ml", tags=["AI Fraud Detection"])
DB = Depends(db_session)


def audit(db, actor, action, target=None, description=""):
    db.add(
        Audit(
            admin_id=actor.id,
            action=action,
            target_user_id=target,
            description=description,
        )
    )


def rate(db, actor, action, seconds):
    if (
        db.query(Audit)
        .filter(
            Audit.admin_id == actor.id,
            Audit.action == action,
            Audit.timestamp > now() - timedelta(seconds=seconds),
        )
        .first()
    ):
        raise HTTPException(429, "Please wait before repeating this operation")


def registry(db, version):
    row = db.query(ModelRegistry).filter_by(model_version=version).first()
    if not row:
        raise HTTPException(404, "Model version was not found")
    return row


def public_model(row):
    return fields(
        row,
        "id model_name model_version dataset_version precision recall f1_score pr_auc trained_at model_status",
    )


@router.post("/train", status_code=202)
def train(config: TrainingConfig, actor=Depends(admin), db: Session = DB):
    from ml.training.train_graphsage import status

    rate(db, actor, "Start model training", 60)
    if status()["state"] == "running":
        raise HTTPException(409, "Training is already running")
    root = artifacts()
    root.mkdir(parents=True, exist_ok=True)
    try:
        with FileLock(root / "launch.lock", timeout=0):
            if status()["state"] == "running":
                raise HTTPException(409, "Training is already running")
            args = [sys.executable, "-m", "ml.training.train_graphsage"]
            for key, value in config.model_dump().items():
                args.extend(["--" + key.replace("_", "-"), str(value)])
            with (root / "training.log").open("a", encoding="utf-8") as log:
                subprocess.Popen(
                    args,
                    cwd=Path(__file__).resolve().parents[2],
                    stdout=log,
                    stderr=log,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
    except Timeout:
        raise HTTPException(409, "Another training request is starting")
    audit(db, actor, "Start model training")
    db.commit()
    return {"message": "Training process started"}


@router.get("/training/status")
def training_status(actor=Depends(admin)):
    from ml.training.train_graphsage import status

    return status()


@router.get("/training/history")
def history(actor=Depends(admin), db: Session = DB):
    rows = db.query(ModelRegistry).order_by(ModelRegistry.id.desc()).all()
    return [
        public_model(r)
        | {
            "history": read_json(
                artifacts() / r.model_version / "training_history.json"
            )
        }
        for r in rows
    ]


@router.get("/model/status")
def model_status(actor=Depends(admin), db: Session = DB):
    return [
        public_model(r)
        for r in db.query(ModelRegistry).order_by(ModelRegistry.id.desc()).all()
    ]


@router.get("/model/metrics")
def metrics(version: str, actor=Depends(admin), db: Session = DB):
    row = registry(db, version)
    path = artifacts() / row.model_version
    return dict(
        metrics=read_json(path / "evaluation_metrics.json"),
        metadata={
            k: v
            for k, v in read_json(path / "model_metadata.json").items()
            if k != "dataset_hashes"
        },
        thresholds=read_json(path / "risk_thresholds.json"),
        history=read_json(path / "training_history.json"),
    )


class Activate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str


@router.post("/model/activate")
def activate(body: Activate, actor=Depends(admin), db: Session = DB):
    from ml.inference.predictor import load_model

    row = registry(db, body.version)
    meta = read_json(artifacts() / row.model_version / "model_metadata.json")
    if not meta["reload_verified"]:
        raise HTTPException(409, "Model validation failed")
    try:
        load_model(row.model_version)
    except Exception:
        raise HTTPException(409, "Model artifacts could not be loaded")
    db.query(ModelRegistry).filter_by(model_status="Active").update(
        {"model_status": "Ready"}
    )
    db.flush()
    row.model_status = "Active"
    audit(db, actor, "Activate model", description=row.model_version)
    db.commit()
    return public_model(row)


@router.post("/model/evaluate")
def evaluate(body: Activate, actor=Depends(admin), db: Session = DB):
    from ml.inference.predictor import load_model
    from ml.data.graph_loader import load_dataset, graphs
    from ml.training.evaluate import predict, metrics as compute
    from torch_geometric.loader import DataLoader
    from ..services.data_pipeline.storage import root, read
    import hashlib

    rate(db, actor, "Evaluate model", 60)
    row = registry(db, body.version)
    path = artifacts() / row.model_version
    meta = read_json(path / "model_metadata.json")
    dataset = root() / "versions" / row.dataset_version
    from ..services.data_pipeline.storage import FILES

    if any(
        hashlib.sha256((dataset / FILES[k]).read_bytes()).hexdigest() != v
        for k, v in meta["dataset_hashes"].items()
    ):
        raise HTTPException(409, "The training dataset has changed")
    model, prep, rules, config = load_model(row.model_version)
    test = load_dataset(dataset)["test"]
    items = graphs(test, prep, config["neighbors"])
    labels = (
        read(dataset, "identity_labels")
        .set_index("user_id")
        .loc[[g.account_id for g in items], "fraud_label"]
        .to_numpy()
    )
    result = compute(
        labels,
        predict(model, DataLoader(items, batch_size=config["batch_size"])),
        rules["binary"],
    )
    audit(db, actor, "Evaluate model", description=row.model_version)
    db.commit()
    return result


@router.get("/model/plot/{name}")
def plot(name: str, version: str, actor=Depends(admin), db: Session = DB):
    if name not in (
        "training_curves",
        "confusion_matrix",
        "roc_curve",
        "precision_recall_curve",
    ):
        raise HTTPException(404, "Plot was not found")
    registry(db, version)
    return FileResponse(artifacts() / version / (name + ".png"), media_type="image/png")


def public_prediction(row):
    return fields(
        row,
        "id user_id model_version risk_score risk_level prediction_status relationship_indicators recommended_action predicted_at review_status reviewed_by reviewed_at review_notes",
    )


@router.post("/predict/{user_id}")
def predict_user(user_id: str, actor=Depends(admin), db: Session = DB):
    rate(db, actor, "Predict account", 2)
    user = db.get(User, user_id)
    if not user or user.role != "User":
        raise HTTPException(404, "Account was not found")
    try:
        row = assess(db, user_id)
    except Exception:
        db.rollback()
        raise HTTPException(
            503, "Risk analysis is unavailable. Continue manual review."
        )
    audit(db, actor, "Predict account", target=user_id)
    db.commit()
    return public_prediction(row)


@router.get("/predictions")
def predictions(
    q: str = "",
    risk: str = "",
    page: int = Query(1, ge=1),
    actor=Depends(admin),
    db: Session = DB,
):
    latest = (
        db.query(func.max(FraudPrediction.id).label("id"))
        .group_by(FraudPrediction.user_id)
        .subquery()
    )
    base = db.query(FraudPrediction).filter(
        FraudPrediction.id.in_(db.query(latest.c.id))
    )
    stats = {
        "analyzed": base.filter(FraudPrediction.risk_score.is_not(None)).count(),
        "awaiting_review": base.filter(
            FraudPrediction.review_status == "Pending"
        ).count(),
    }
    stats.update(
        {k: base.filter_by(risk_level=k).count() for k in ("Low", "Medium", "High")}
    )
    query = base.join(User, FraudPrediction.user_id == User.id)
    if q:
        query = query.filter(
            User.full_name.icontains(q, autoescape=True)
            | User.id.icontains(q, autoescape=True)
            | User.email.icontains(q, autoescape=True)
        )
    if risk:
        query = query.filter(FraudPrediction.risk_level == risk)
    return dict(
        stats=stats,
        total=query.count(),
        records=[
            public_prediction(r)
            for r in query.order_by(FraudPrediction.id.desc())
            .offset((page - 1) * 20)
            .limit(20)
        ],
        page=page,
    )


@router.get("/predictions/{user_id}")
def user_predictions(user_id: str, actor=Depends(admin), db: Session = DB):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "Account was not found")
    return dict(
        user=fields(user, "id full_name email verification_status account_status"),
        predictions=[
            public_prediction(r)
            for r in db.query(FraudPrediction)
            .filter_by(user_id=user_id)
            .order_by(FraudPrediction.id.desc())
            .all()
        ],
    )


@router.get("/explanation/{user_id}")
def explanation(user_id: str, actor=Depends(admin), db: Session = DB):
    from ml.inference.explainer import explain, graph_view

    try:
        raw = observations(db, user_id)
    except ValueError:
        raise HTTPException(404, "Account was not found")
    if raw.empty or user_id not in set(raw.user_id):
        raise HTTPException(422, "Insufficient identity observations")
    graph = graph_view(raw, user_id)
    for node in graph["nodes"]:
        if node["node_type"] == "user":
            prediction = (
                db.query(FraudPrediction)
                .filter_by(user_id=node["node_id"])
                .order_by(FraudPrediction.id.desc())
                .first()
            )
            node["risk_level"] = prediction.risk_level if prediction else None
    return explain(raw, user_id) | {"graph": graph}


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal[
        "Additional verification", "Confirmed fraud", "False positive", "Resolved"
    ]
    notes: str = Field(min_length=4, max_length=2000, pattern=r"\S")


@router.post("/review/{prediction_id}")
def review(prediction_id: int, body: Review, actor=Depends(admin), db: Session = DB):
    record = db.get(FraudPrediction, prediction_id)
    if not record:
        raise HTTPException(404, "Prediction was not found")
    record.review_status = body.status
    record.review_notes = body.notes
    record.reviewed_at = now()
    record.reviewed_by = actor.id
    if record.alert_id and body.status in (
        "False positive",
        "Resolved",
        "Confirmed fraud",
    ):
        alert = db.get(Alert, record.alert_id)
        alert.status = "Resolved"
        alert.resolved_at = now()
    if body.status == "Additional verification":
        db.add(
            Notice(
                user_id=record.user_id,
                title="Additional verification requested",
                message="An administrator has requested additional identity verification.",
            )
        )
    audit(
        db, actor, "Prediction review", record.user_id, body.status + " — " + body.notes
    )
    db.commit()
    return public_prediction(record)
