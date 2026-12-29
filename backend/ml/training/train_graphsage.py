import argparse
import hashlib
import json
import random
from datetime import datetime, timezone
from uuid import uuid4
import joblib
import numpy as np
import torch
from torch_geometric.loader import DataLoader
from filelock import FileLock, Timeout
from app.services.data_pipeline.storage import (
    active,
    read,
    write_json,
    read_json,
    FILES,
)
from ml.config import artifacts, TrainingConfig
from ml.data.graph_loader import load_dataset, graphs, attach_labels
from ml.data.preprocessing import features, fit, apply, COLUMNS
from ml.models.graphsage import GraphSAGE
from .evaluate import predict, metrics, thresholds, plots
from .baseline import fit_baseline


def status():
    file = artifacts() / "status.json"
    state = read_json(file) if file.exists() else {"state": "idle"}
    if state["state"] == "running":
        try:
            with FileLock(artifacts() / "training.lock", timeout=0):
                state = {
                    "state": "interrupted",
                    "message": "Training stopped. Start a new job.",
                }
        except Timeout:
            pass
    return state


def progress(**values):
    write_json(artifacts() / "status.json", values)


def train(config):
    root = artifacts()
    root.mkdir(parents=True, exist_ok=True)
    with FileLock(root / "training.lock", timeout=0):
        version = (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid4().hex[:8]
        )
        path = root / version
        path.mkdir()
        try:
            progress(
                state="running", stage="Validating dataset", version=version, epoch=0
            )
            dataset = active()
            if dataset is None:
                raise ValueError("Generate Phase 2 data first")
            parts = load_dataset(dataset)
            torch.set_num_threads(2)
            torch.manual_seed(config.seed)
            random.seed(config.seed)
            np.random.seed(config.seed)
            if config.device == "cuda" and not torch.cuda.is_available():
                raise ValueError("CUDA is unavailable. Select CPU.")
            preprocessor = fit(features(parts["train"]))
            labels = read(dataset, "identity_labels")
            progress(
                state="running",
                stage="Building causal neighborhoods",
                version=version,
                epoch=0,
            )
            train_graphs = attach_labels(
                graphs(parts["train"], preprocessor, config.neighbors),
                labels[labels.user_id.isin(parts["train"].user_id)],
            )
            val_graphs = attach_labels(
                graphs(parts["validation"], preprocessor, config.neighbors),
                labels[labels.user_id.isin(parts["validation"].user_id)],
            )
            loaders = {
                k: list(DataLoader(v, batch_size=config.batch_size, shuffle=False))
                for k, v in [("train", train_graphs), ("validation", val_graphs)]
            }
            train_y = np.array([g.y.item() for g in train_graphs])
            val_y = np.array([g.y.item() for g in val_graphs])
            if any(len(np.unique(y)) < 2 for y in (train_y, val_y)):
                raise ValueError("Training and validation both require two classes")
            weights = torch.tensor(
                len(train_y) / (2 * np.bincount(train_y)),
                dtype=torch.float32,
                device=config.device,
            )
            model = GraphSAGE(config.hidden, config.dropout).to(config.device)
            loss_fn = torch.nn.CrossEntropyLoss(weight=weights)
            optimizer = torch.optim.Adam(model.parameters(), lr=config.learning_rate)
            history = []
            best = float("inf")
            stale = 0
            shuffled = list(
                DataLoader(train_graphs, batch_size=config.batch_size, shuffle=True)
            )
            for epoch in range(1, config.epochs + 1):
                model.train()
                random.shuffle(shuffled)
                total = 0
                count = 0
                for batch in shuffled:
                    batch = batch.to(config.device)
                    optimizer.zero_grad()
                    loss = loss_fn(model(batch), batch.y)
                    loss.backward()
                    optimizer.step()
                    total += loss.item() * len(batch.y)
                    count += len(batch.y)
                model.eval()
                vl = 0
                vc = 0
                with torch.no_grad():
                    for batch in loaders["validation"]:
                        batch = batch.to(config.device)
                        vl += loss_fn(model(batch), batch.y).item() * len(batch.y)
                        vc += len(batch.y)
                vp = predict(model, loaders["validation"], config.device)
                row = dict(
                    epoch=epoch,
                    train_loss=total / count,
                    validation_loss=vl / vc,
                    validation_f1=metrics(val_y, vp, 0.5)["f1_score"],
                    validation_pr_auc=metrics(val_y, vp, 0.5)["pr_auc"],
                )
                history.append(row)
                write_json(path / "training_history.json", history)
                progress(
                    state="running",
                    stage="Training",
                    version=version,
                    **row,
                    max_epochs=config.epochs,
                )
                if row["validation_loss"] < best - 1e-6:
                    best = row["validation_loss"]
                    stale = 0
                    torch.save(model.state_dict(), path / "graphsage_model.pt")
                else:
                    stale += 1
                if stale >= config.patience:
                    break
            model.load_state_dict(
                torch.load(
                    path / "graphsage_model.pt",
                    map_location=config.device,
                    weights_only=True,
                )
            )
            vp = predict(model, loaders["validation"], config.device)
            rules = thresholds(val_y, vp, config.max_fpr)
            baseline = fit_baseline(
                apply(preprocessor, features(parts["train"])), train_y, config.seed
            )
            bv = baseline.predict_proba(
                apply(preprocessor, features(parts["validation"]))
            )[:, 1]
            baseline_rules = thresholds(val_y, bv, config.max_fpr)
            progress(
                state="running",
                stage="Evaluating held-out test set",
                version=version,
                epoch=len(history),
            )
            # Test labels enter only after all weights and thresholds are frozen.
            test_graphs = graphs(parts["test"], preprocessor, config.neighbors)
            test_loader = DataLoader(test_graphs, batch_size=config.batch_size)
            test_y = (
                labels.set_index("user_id")
                .loc[[g.account_id for g in test_graphs], "fraud_label"]
                .to_numpy()
            )
            probs = predict(model, test_loader, config.device)
            report = {
                "graphsage": metrics(test_y, probs, rules["binary"]),
                "logistic_regression": metrics(
                    test_y,
                    baseline.predict_proba(
                        apply(preprocessor, features(parts["test"]))
                    )[:, 1],
                    baseline_rules["binary"],
                ),
                "validation": rules["validation"],
                "synthetic": True,
            }
            reloaded = GraphSAGE(config.hidden, config.dropout).to(config.device)
            reloaded.load_state_dict(
                torch.load(
                    path / "graphsage_model.pt",
                    map_location=config.device,
                    weights_only=True,
                )
            )
            if not np.allclose(
                probs, predict(reloaded, test_loader, config.device), atol=1e-7
            ):
                raise ValueError("Reload consistency check failed")
            joblib.dump(preprocessor, path / "preprocessing.joblib")
            joblib.dump(baseline, path / "baseline.joblib")
            plots(path, history, test_y, probs, report["graphsage"])
            metadata = dict(
                model_version=version,
                dataset_version=dataset.name,
                trained_at=datetime.now(timezone.utc).isoformat(),
                dataset_size=sum(len(v) for v in parts.values()),
                test_accounts=len(test_y),
                epochs_completed=len(history),
                reload_verified=True,
                synthetic=True,
                torch_version=torch.__version__,
                dataset_hashes={
                    k: hashlib.sha256((dataset / v).read_bytes()).hexdigest()
                    for k, v in FILES.items()
                    if v.endswith(".csv")
                },
                method="Disjoint split cohorts, causal per-registration ego graphs, latest bounded neighbors per attribute",
            )
            for name, value in [
                ("model_config", config.model_dump()),
                ("model_metadata", metadata),
                (
                    "feature_schema",
                    {
                        "user": COLUMNS,
                        "attribute": ["log1p_observed_degree", "present"],
                    },
                ),
                ("evaluation_metrics", report),
                ("risk_thresholds", rules),
            ]:
                write_json(path / (name + ".json"), value)
            from app.services.fraud_detection import register_model

            register_model(version)
            progress(
                state="complete",
                stage="Model ready for activation",
                version=version,
                epoch=len(history),
            )
            return report
        except Exception as exc:
            progress(
                state="failed",
                message=type(exc).__name__
                + ": training failed. See local training log.",
                version=version,
            )
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name, default in TrainingConfig().model_dump().items():
        parser.add_argument(
            "--" + name.replace("_", "-"), type=type(default), default=default
        )
    print(json.dumps(train(TrainingConfig(**vars(parser.parse_args()))), indent=2))
