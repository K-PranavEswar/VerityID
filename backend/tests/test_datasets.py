import time
from pathlib import Path
from uuid import uuid4
import shutil
import numpy as np
import pandas as pd
import pytest
from filelock import FileLock
from app.services.data_pipeline import pipeline
from app.services.data_pipeline.storage import EXPORTS, FILES, active, read, read_json
from app.services.data_pipeline.feature_engineering import (
    behavior_features,
    identity_features,
)
from app.services.data_pipeline.preprocessing import transform
from app.services.data_pipeline.dataset_validator import validate
from app.services.data_pipeline.identity_generator import identities
from app.services.data_pipeline.behavioral_generator import sessions


@pytest.fixture
def lab(monkeypatch):
    path = (
        Path(__file__).resolve().parents[1] / "data" / ("dataset-test-" + uuid4().hex)
    )
    monkeypatch.setenv("VERITY_DATASET_DIR", str(path))
    yield path
    if path.exists():
        shutil.rmtree(path)


def wait(c):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        state = c.get("/api/datasets/status").json()
        if state["state"] != "running":
            assert state["state"] == "complete", state
            return state["version"]
        time.sleep(0.1)
    pytest.fail("Dataset job timed out")


def test_data_lab_api(lab, administrator, client, registration):
    a = administrator
    assert client.get("/api/datasets/status").status_code == 401
    user = client.post("/api/auth/register", json=registration).json()
    a.put(
        "/api/admin/users/" + user["id"] + "/verification", json={"status": "Verified"}
    )
    client.post(
        "/api/auth/login",
        json={"email": registration["email"], "password": registration["password"]},
    )
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    assert client.post("/api/auth/challenge/verify", json={}).status_code == 200
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    for path in (
        "summary",
        "identity",
        "behavioral",
        "graph",
        "quality-report",
        "export/identity",
        "status",
    ):
        assert client.get("/api/datasets/" + path).status_code == 403
    assert client.post("/api/datasets/generate", json={}).status_code == 403
    assert a.get("/api/datasets/summary").status_code == 404
    assert a.post("/api/datasets/generate", json={"accounts": 1}).status_code == 422
    assert (
        a.post(
            "/api/datasets/generate", json={}, headers={"x-csrf-token": "bad"}
        ).status_code
        == 403
    )
    cfg = dict(accounts=240, sessions=360, seed=7)
    assert a.post("/api/datasets/generate", json=cfg).status_code == 202
    version = wait(a)
    assert a.post("/api/datasets/generate", json=cfg).status_code == 409
    stats = a.get("/api/datasets/summary").json()
    assert (
        stats["accounts"],
        stats["genuine"],
        stats["fraudulent"],
        stats["suspicious"],
    ) == (240, 216, 24, 36)
    assert a.get("/api/admin/stats").json()["Registered users"] == 1
    page = a.get("/api/datasets/identity", params={"page_size": 2, "label": 1}).json()
    assert page["total"] == 24 and len(page["records"]) == 2
    uid = page["records"][0]["user_id"]
    graph = a.get("/api/datasets/graph/" + uid).json()
    assert graph["simulated_label"] == 1 and len(graph["edges"]) >= 5
    token = next(n for n in graph["nodes"] if n["node_type"] == "token")
    assert len(token["value"]) == 64 and "DEMO-SYN" not in str(graph)
    assert (
        len(
            a.get(
                "/api/datasets/graph", params={"node": token["node_id"], "limit": 1}
            ).json()["edges"]
        )
        == 1
    )
    assert a.get("/api/datasets/behavioral", params={"label": 1}).json()["total"] == 36
    charts = a.get("/api/datasets/behavioral-profile").json()
    assert sum(x["sessions"] for x in charts["histograms"]["typing_speed"]) == 360
    for key, file in EXPORTS.items():
        r = a.get("/api/datasets/export/" + key)
        assert (
            r.status_code == 200 and Path(file).name in r.headers["content-disposition"]
        )
    for action in ("preprocess", "build-graph", "validate"):
        assert a.post("/api/datasets/" + action).status_code == 202
        wait(a)
    quality = a.get("/api/datasets/quality-report").json()
    assert quality["passed"] and all(quality["checks"].values())
    with FileLock(lab / "writer.lock"):
        assert a.post("/api/datasets/validate").status_code == 409
    assert (
        a.post(
            "/api/datasets/generate", json=cfg | {"replace_version": version}
        ).status_code
        == 409
    )
    assert (
        a.post(
            "/api/datasets/generate", json=cfg | {"replace_version": active().name}
        ).status_code
        == 202
    )
    wait(a)


def test_point_in_time_and_overlap():
    config = pipeline.Config(accounts=1200, sessions=4800, seed=123)
    a, y = identities(config)
    b, by = sessions(config, a)
    pd.testing.assert_frame_equal(a, identities(config)[0])
    af = identity_features(a)
    pd.testing.assert_frame_equal(af.iloc[:200], identity_features(a.iloc[:200]))
    bf = behavior_features(b)
    pd.testing.assert_frame_equal(bf.iloc[:300], behavior_features(b.iloc[:300]))
    for label in [0, 1]:
        shared = af.merge(y, on="user_id").query("fraud_label==@label").device_accounts
        assert (shared > 1).any() and (shared == 1).any()
    samples = b.merge(by, on="session_id")
    normal = samples.query("session_label==0").typing_speed
    unusual = samples.query("session_label==1").typing_speed
    assert unusual.between(normal.quantile(0.1), normal.quantile(0.9)).mean() > 0.4
    assert b.groupby("user_id").typing_speed.std().dropna().mean() > 0
    assert bf.prior_sessions.max() > 1
    toy = pd.DataFrame(
        {
            "key": range(100),
            "value": np.arange(100, dtype=float),
            "period": ["day"] * 70 + ["night"] * 30,
        }
    )
    toy.loc[3, "value"] = np.nan
    first, meta = transform(toy, "key", ["value"], "period")
    toy.loc[70:, "value"] = 100000
    second, other = transform(toy, "key", ["value"], "period")
    assert (
        meta == other
        and meta["fit_rows"] == 70
        and meta["categories"] == {"period": ["day"]}
    )
    pd.testing.assert_frame_equal(first.iloc[:70], second.iloc[:70])
    assert np.isfinite(first.value).all()


def test_quality_detects_corruption(lab):
    pipeline.submit("generate", pipeline.Config(accounts=100, sessions=120))
    path = active()
    frames = {k: read(path, k) for k, v in FILES.items() if v.endswith(".csv")}
    frames["identity"].loc[0, "email"] = "invalid"
    frames["behavioral"].loc[0, "user_id"] = "missing"
    frames["edges"].loc[0, "target"] = "unknown"
    frames["identity_features"]["fraud_label"] = 1
    frames["splits"] = pd.concat([frames["splits"], frames["splits"].iloc[:1]])
    _, report = validate(frames, read_json(path / FILES["metadata"]))
    assert (
        not report["passed"]
        and report["invalid_records"] >= 2
        and report["duplicate_records"] == 1
    )
    assert (
        not report["checks"]["identity_feature_allowlist"]
        and not report["checks"]["graph_endpoints"]
    )
