import argparse
import hashlib
import json
from datetime import datetime, timezone
from uuid import uuid4
import numpy as np
import pandas as pd
import joblib
from filelock import FileLock, Timeout
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from sklearn.metrics import roc_curve, precision_recall_curve
from matplotlib.figure import Figure
from app.services.data_pipeline.storage import (
    active,
    read,
    read_json,
    write_json,
    FILES,
)
from app.services.data_pipeline.dataset_validator import validate
from ml.training.evaluate import metrics
from .features import empty, update, vector, COLUMNS
from .model import Config, root, risk


def status():
    p = root() / "status.json"
    state = read_json(p) if p.exists() else {"state": "idle"}
    if state["state"] == "running":
        try:
            with FileLock(root() / "train.lock", timeout=0):
                state = read_json(p)
                if state["state"] == "running":
                    state = {
                        "state": "interrupted",
                        "stage": "Training stopped. Start a new job.",
                    }
        except Timeout:
            pass
    return state


def mark(**state):
    write_json(root() / "status.json", state)


def prepare(raw, splits, minimum):
    profiles = {}
    items = {k: [] for k in ("train", "validation", "test")}
    ids = {k: [] for k in items}
    demonstrations = []
    for r in raw.sort_values("login_at").to_dict("records"):
        part = splits[r["session_id"]]
        p = profiles.get(r["user_id"], empty())
        t = pd.Timestamp(r["login_at"])
        hour = t.hour + t.minute / 60
        context = {
            k: r[k] for k in ("device_change", "location_change", "failed_attempts")
        } | {"hour": hour}
        if p["count"] >= minimum:
            items[part].append(vector(p, r, context))
            ids[part].append(r["session_id"])
            if part == "test" and len(demonstrations) < 100:
                demonstrations.append(
                    {
                        "user_id": r["user_id"],
                        "session_id": r["session_id"],
                        "profile": p,
                        "sample": {k: r[k] for k in p["mean"]},
                        "context": context,
                    }
                )
        if part == "train":
            profiles[r["user_id"]] = update(p, r, hour)
    return (
        {k: np.asarray(v).reshape(-1, len(COLUMNS)) for k, v in items.items()},
        ids,
        demonstrations,
    )


def cutoff(y, score, budget):
    fpr, tpr, threshold = roc_curve(y, score)
    valid = np.flatnonzero((fpr <= budget) & np.isfinite(threshold))
    if not len(valid):
        return float(np.nextafter(max(score), float("inf")))
    index = max(valid, key=lambda i: (tpr[i], -fpr[i], threshold[i]))
    return float(threshold[index])


def train(config):
    root().mkdir(parents=True, exist_ok=True)
    with FileLock(root() / "train.lock", timeout=0):
        version = (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid4().hex[:8]
        )
        path = root() / version
        path.mkdir()
        try:
            mark(
                state="running",
                stage="Validating Phase 2 data",
                progress=5,
                version=version,
            )
            dataset = active()
            if dataset is None:
                raise ValueError("Generate Phase 2 data first")
            frames = {
                k: read(dataset, k) for k, v in FILES.items() if v.endswith(".csv")
            }
            _, quality = validate(frames, read_json(dataset / FILES["metadata"]))
            if not quality["passed"]:
                raise ValueError("Dataset quality validation failed")
            raw = frames["behavioral"]
            labels = frames["behavioral_labels"].set_index("session_id").session_label
            split = (
                frames["splits"]
                .query("dataset=='behavioral'")
                .set_index("record_id")
                .split
            )
            if labels[split[split == "train"].index].any():
                raise ValueError("Training split contains unauthorized sessions")
            x, ids, demos = prepare(raw, split.to_dict(), config.min_samples)
            if any(len(v) < 10 for v in x.values()):
                raise ValueError("Too few sessions with an enrolled baseline")
            yval = labels.loc[ids["validation"]].to_numpy()
            if len(np.unique(yval)) < 2:
                raise ValueError("Validation requires both session classes")
            mark(
                state="running",
                stage="Fitting normal-session deviations",
                progress=35,
                version=version,
            )
            prep = make_pipeline(SimpleImputer(strategy="median"), RobustScaler()).fit(
                x["train"]
            )
            model = IsolationForest(
                n_estimators=config.n_estimators,
                max_samples=config.max_samples,
                contamination=config.contamination,
                random_state=config.random_state,
                n_jobs=config.n_jobs,
            ).fit(prep.transform(x["train"]))
            training = -model.score_samples(prep.transform(x["train"]))
            calibration = {
                "center": float(np.median(training)),
                "scale": max(float(np.std(training)), 0.01),
            }
            val_anomaly = -model.score_samples(prep.transform(x["validation"]))
            val_risk = risk(val_anomaly, calibration)
            high = cutoff(yval, val_risk, config.high_fpr)
            medium = min(cutoff(yval, val_risk, config.medium_fpr), high - 1e-6)
            rules = calibration | {
                "high": high,
                "medium": medium,
                "high_fpr": config.high_fpr,
                "medium_fpr": config.medium_fpr,
                "selection": "Validation recall within false-positive budgets",
            }
            mark(
                state="running",
                stage="Evaluating later held-out sessions",
                progress=75,
                version=version,
            )
            ytest = labels.loc[ids["test"]].to_numpy()
            test_anomaly = -model.score_samples(prep.transform(x["test"]))
            scores = risk(test_anomaly, rules)

            # Rule baseline flags any behavior deviation beyond three baseline scales or multiple contextual changes.
            def rule(v):
                return np.maximum(
                    np.max(np.abs(v[:, :8]), axis=1) / 3,
                    (v[:, 8] + (v[:, 9] > 8) + v[:, 10] + (v[:, 11] >= 3)) / 2,
                )

            baseline = rule(x["test"])
            baseline_cutoff = 1.0
            report = {
                "isolation_forest": metrics(ytest, scores, high),
                "rule_baseline": metrics(ytest, baseline, baseline_cutoff),
                "validation": metrics(yval, val_risk, high),
                "synthetic": True,
                "coverage": {
                    part: {
                        "evaluated": len(ids[part]),
                        "excluded_insufficient_profile": int((split == part).sum())
                        - len(ids[part]),
                    }
                    for part in ids
                },
            }
            joblib.dump(model, path / "isolation_forest.joblib")
            joblib.dump(prep, path / "behavioral_preprocessing.joblib")
            loaded = joblib.load(path / "isolation_forest.joblib")
            if not np.allclose(
                test_anomaly,
                -loaded.score_samples(prep.transform(x["test"])),
                atol=1e-12,
            ):
                raise ValueError("Reload verification failed")
            metadata = {
                "model_version": version,
                "dataset_version": dataset.name,
                "trained_at": datetime.now(timezone.utc).isoformat(),
                "reload_verified": True,
                "training_rows": len(ids["train"]),
                "feature_count": len(COLUMNS),
                "dataset_sha256": hashlib.sha256(
                    (dataset / FILES["behavioral"]).read_bytes()
                ).hexdigest(),
            }
            for name, value in [
                ("behavioral_model_config", config.model_dump()),
                ("behavioral_model_metadata", metadata),
                ("behavioral_feature_schema", COLUMNS),
                ("behavioral_evaluation_metrics", report),
                ("behavioral_risk_thresholds", rules),
                ("demonstration_samples", demos),
            ]:
                write_json(path / (name + ".json"), value)
            for name, xy in [
                ("roc_curve", roc_curve(ytest, scores)[:2]),
                (
                    "precision_recall_curve",
                    precision_recall_curve(ytest, scores)[:2][::-1],
                ),
            ]:
                fig = Figure(figsize=(6, 4), layout="constrained")
                ax = fig.subplots()
                ax.plot(*xy, color="#566b5c")
                ax.set(
                    xlabel="False positive rate" if name == "roc_curve" else "Recall",
                    ylabel="Recall" if name == "roc_curve" else "Precision",
                )
                fig.savefig(path / (name + ".png"))
            fig = Figure(figsize=(6, 4), layout="constrained")
            ax = fig.subplots()
            for label in (0, 1):
                ax.hist(
                    scores[ytest == label],
                    bins=25,
                    alpha=0.6,
                    label="Normal" if label == 0 else "Simulated unauthorized",
                )
            ax.set(xlabel="Risk score", ylabel="Sessions")
            ax.legend()
            fig.savefig(path / "anomaly_distribution.png")
            fig = Figure(figsize=(4, 4), layout="constrained")
            ax = fig.subplots()
            m = np.array(report["isolation_forest"]["confusion_matrix"])
            ax.imshow(m, cmap="Greys")
            for i in range(2):
                for j in range(2):
                    ax.text(j, i, str(m[i, j]), ha="center", color="#b66822")
            ax.set(xlabel="Predicted", ylabel="Actual", xticks=[0, 1], yticks=[0, 1])
            fig.savefig(path / "confusion_matrix.png")
            mark(
                state="complete",
                stage="Model ready for activation",
                progress=100,
                version=version,
            )
            return report
        except Exception:
            mark(
                state="failed",
                stage="Training failed. Inspect the local training log.",
                version=version,
            )
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", help="Path to a JSON training configuration")
    args = parser.parse_args()
    print(
        json.dumps(
            train(
                Config(**read_json(__import__("pathlib").Path(args.config)))
                if args.config
                else Config()
            ),
            indent=2,
        )
    )
