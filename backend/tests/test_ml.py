import numpy as np
import pytest
import torch
from torch_geometric.loader import DataLoader
from app.database import Session
from app.models import ModelRegistry, User, Alert, Audit
from app.services.data_pipeline.identity_generator import identities
from app.services.data_pipeline.pipeline import Config
from ml.data.preprocessing import features, fit
from ml.data.graph_loader import graphs
from ml.models.graphsage import GraphSAGE
from ml.training.evaluate import predict
from ml.inference.predictor import infer, load_model
from ml.config import artifacts


def test_causal_graph_and_unknown_nodes():
    raw, _ = identities(Config(accounts=100, sessions=100))
    prep = fit(features(raw.iloc[:70]))
    first = graphs(raw.iloc[:12], prep)
    longer = graphs(raw.iloc[:20], prep)
    for a, b in zip(first, longer):
        for kind in a.node_types:
            assert torch.equal(a[kind].x, b[kind].x)
        for edge in a.edge_types:
            assert torch.equal(a[edge].edge_index, b[edge].edge_index)
    model = GraphSAGE(8, 0)
    assert np.isfinite(predict(model, DataLoader(first, batch_size=4))).all()
    # Unique account is a valid isolated user linked to its own attribute nodes.
    assert first[0]["user"].x.shape[0] == 1
    raw.loc[0, "device_id"] = "unknown-device"
    unknown = graphs(raw.iloc[:1], prep)
    assert len(predict(model, DataLoader(unknown))) == 1
    missing = features(raw)
    missing.iloc[0, 0] = np.nan
    from ml.data.preprocessing import apply

    assert np.isfinite(apply(prep, missing)).all()


def test_operational_prediction_and_review(
    client, administrator, registration, monkeypatch
):
    from app.services.fraud_detection import assess

    a = administrator
    assert client.post("/api/ml/train", json={}).status_code == 401
    assert client.get("/api/ml/model/metrics?version=x").status_code == 401
    r = client.post("/api/auth/register", json=registration)
    assert r.status_code == 201
    uid = r.json()["id"]
    initial = a.get("/api/ml/predictions/" + uid).json()["predictions"][0]
    assert (
        initial["prediction_status"] == "Model unavailable"
        and initial["risk_score"] is None
    )
    assert a.post("/api/ml/train", json={"epochs": 0}).status_code == 422
    client.post(
        "/api/auth/login", json={k: registration[k] for k in ("email", "password")}
    )
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    assert client.post("/api/auth/challenge/verify", json={}).status_code == 200
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    assert client.get("/api/ml/predictions").status_code == 403
    # Exercise the real service with a deterministic risk outcome to test review rules.
    with Session() as db:
        db.add(
            ModelRegistry(
                model_version="test-version",
                artifact_path="test-version",
                dataset_version="test",
                model_status="Active",
            )
        )
        db.commit()
    monkeypatch.setattr("ml.inference.predictor.infer", lambda *args: (91.0, "High"))
    with Session() as db:
        record = assess(db, uid)
        db.commit()
        pid = record.id
        assert db.get(User, uid).verification_status == "Pending"
        assert db.get(Alert, record.alert_id).status == "Open"
    assert (
        a.put(
            "/api/admin/users/" + uid + "/verification", json={"status": "Verified"}
        ).status_code
        == 409
    )
    result = a.post(
        "/api/ml/review/" + str(pid),
        json={
            "status": "False positive",
            "notes": "Family device relationship verified",
        },
    )
    assert result.status_code == 200
    assert (
        a.put(
            "/api/admin/users/" + uid + "/verification", json={"status": "Verified"}
        ).status_code
        == 200
    )
    with Session() as db:
        assert db.query(Audit).filter_by(action="Prediction review").count() == 1
        assert db.query(Alert).one().status == "Resolved"
        db.get(User, uid).registration_device = None
        db.commit()
        record = assess(db, uid)
        db.commit()
        assert (
            record.prediction_status == "Insufficient data"
            and record.risk_score is None
        )


def test_saved_model_reload(administrator):
    completed = [
        p
        for p in artifacts().glob("*")
        if p.is_dir() and (p / "model_metadata.json").exists()
    ]
    if not completed:
        pytest.skip("Run training to exercise saved model reload")
    version = sorted(completed)[-1].name
    from app.services.fraud_detection import register_model

    register_model(version)
    assert (
        administrator.post(
            "/api/ml/model/activate", json={"version": version}
        ).status_code
        == 200
    )
    result = administrator.get("/api/ml/model/metrics", params={"version": version})
    assert result.status_code == 200 and result.json()["metadata"]["reload_verified"]
    evaluated = administrator.post("/api/ml/model/evaluate", json={"version": version})
    assert evaluated.status_code == 200, evaluated.text
    assert np.isclose(
        evaluated.json()["f1_score"], result.json()["metrics"]["graphsage"]["f1_score"]
    )
    raw, labels = identities(Config(accounts=600, sessions=100, fraud_percent=30))
    assert {
        "Identity conflict", "Shared device", "Repeated phone",
        "Inconsistent details", "Registration burst", "Linked group",
        "Family device", "Campus network",
    }.issubset(set(labels.scenario))
    # Exercise generated unique, family, campus and linked scenarios without asserting invented risk rankings.
    examples = labels.groupby("scenario").first().user_id.tolist()
    for uid in examples:
        subset = raw[
            raw.registered_at <= raw.loc[raw.user_id == uid, "registered_at"].iloc[0]
        ]
        one = infer(subset, uid, version)
        load_model.cache_clear()
        two = infer(subset, uid, version)
        assert np.isclose(one[0], two[0], atol=1e-5) and 0 <= one[0] <= 100
