import time
from datetime import timedelta
import numpy as np
import pyotp
from app.database import Session, now
from app.models import User, Login, BehavioralProfile, AuthenticationChallenge
from app.services.behavior_security import policy
from app.security import match
from app.services.data_pipeline.storage import read, active, read_json
from ml.behavioral.model import root, load, infer
from ml.behavioral.train import prepare
from ml.behavioral.features import COLUMNS

SAMPLE = dict(
    typing_speed=170,
    key_press_duration=85,
    key_press_interval=240,
    typing_rhythm_variation=55,
    mouse_speed=220,
    mouse_distance=2600,
    click_frequency=0.2,
    session_duration=30,
)


def csrf(c):
    c.headers["x-csrf-token"] = c.cookies.get("verity_csrf", "")


def login(c, data):
    r = c.post("/api/auth/login", json={k: data[k] for k in ("email", "password")})
    assert r.status_code == 200, r.text
    csrf(c)
    assert "verity_session" not in c.cookies
    return r.json()


def finish(c, body=None):
    r = c.post("/api/auth/challenge/verify", json=body or {})
    csrf(c)
    return r


def enrolled(c, admin, data):
    uid = c.post("/api/auth/register", json=data).json()["id"]
    admin.put("/api/admin/users/" + uid + "/verification", json={"status": "Verified"})
    login(c, data)
    assert "id" in finish(c).json()
    c.post("/api/behavior/consent", json={"enabled": True})
    for _ in range(3):
        with Session() as db:
            profile = db.query(BehavioralProfile).filter_by(user_id=uid).first()
            if profile:
                profile.last_sample_at = now() - timedelta(seconds=10)
                db.commit()
        r = c.post("/api/behavior/enrollment", json=SAMPLE)
        assert r.status_code == 200, r.text
    return uid


def mfa_enroll(c, data):
    r = c.post("/api/auth/mfa/setup", json={"password": data["password"]})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = c.post("/api/auth/mfa/enable", json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def simulated_prediction(level):
    def result(version, profile, sample, context):
        return dict(
            model_version=version,
            anomaly_score=0.6,
            risk_score={"Low": 10.0, "Medium": 50.0, "High": 95.0}[level],
            risk_level=level,
            observed_indicators={"measurements": sample, "context": context},
            prediction_status="Scored",
        )

    return result


def test_consent_enrollment_and_session_revocation(client, administrator, registration):
    c = client
    uid = enrolled(c, administrator, registration)
    assert c.get("/api/behavior/profile").json()["profile_status"] == "Ready"
    assert (
        c.post("/api/behavior/samples", json=SAMPLE | {"user_id": uid}).status_code
        == 422
    )
    assert (
        c.post("/api/behavior/samples", json=SAMPLE | {"typing_speed": -1}).status_code
        == 422
    )
    c.post("/api/behavior/consent", json={"enabled": False})
    assert c.post("/api/behavior/enrollment", json=SAMPLE).status_code == 403
    assert c.post("/api/behavior/samples", json=SAMPLE).status_code == 403
    assert c.delete("/api/behavior/profile").status_code == 200
    assert c.get("/api/behavior/profile").json()["sample_count"] == 0
    session = c.get("/api/auth/sessions").json()[0]["session_id"]
    assert (
        c.post("/api/auth/sessions/revoke", json={"session_id": session}).status_code
        == 200
    )
    assert c.get("/api/users/me").status_code == 401


def test_mfa_challenges_replay_expiration_and_recovery(
    client, administrator, registration
):
    c = client
    uid = enrolled(c, administrator, registration)
    secret, codes = mfa_enroll(c, registration)
    login(c, registration)
    assert c.get("/api/users/me").status_code == 401
    expired = pyotp.TOTP(secret).at((int(time.time()) // 30 - 4) * 30)
    assert finish(c, {"code": expired}).status_code == 401
    assert finish(c, {"code": "invalid"}).status_code == 401
    code = pyotp.TOTP(secret).at((int(time.time()) // 30 + 1) * 30)
    assert "id" in finish(c, {"code": code}).json()
    assert c.post("/api/auth/challenge/verify", json={"code": code}).status_code == 401
    login(c, registration)
    assert finish(c, {"code": code}).status_code == 401
    assert "id" in finish(c, {"code": codes[0]}).json()
    login(c, registration)
    assert finish(c, {"code": codes[0]}).status_code == 401
    with Session() as db:
        challenge = (
            db.query(AuthenticationChallenge)
            .filter_by(challenge_reference=match(c.cookies["verity_challenge"]))
            .one()
        )
        challenge.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert finish(c, {"code": codes[1]}).status_code == 401
    login(c, registration)
    assert "id" in finish(c, {"code": codes[1]}).json()
    assert (
        c.post(
            "/api/auth/mfa/reset",
            json={"password": registration["password"], "code": codes[2]},
        ).status_code
        == 200
    )
    assert c.get("/api/auth/security").json()["mfa_enabled"] is False


def test_low_risk_new_device_and_challenge_binding(
    client, administrator, registration, monkeypatch
):
    from uuid import uuid4

    c = client
    enrolled(c, administrator, registration)
    with Session() as db:
        policy(db).active_model = "test-model"
        db.commit()
    monkeypatch.setattr("ml.behavioral.model.infer", simulated_prediction("Low"))
    c.headers["x-device-id"] = str(uuid4())
    login(c, registration)
    token = c.headers["x-csrf-token"]
    c.headers["x-csrf-token"] = "wrong"
    assert finish(c, {"sample": SAMPLE}).status_code == 403
    c.headers["x-csrf-token"] = token
    device = c.headers["x-device-id"]
    c.headers["x-device-id"] = str(uuid4())
    assert finish(c, {"sample": SAMPLE}).status_code == 403
    c.headers["x-device-id"] = device
    assert "id" in finish(c, {"sample": SAMPLE}).json()
    assert c.get("/api/auth/security").json()["session_status"] == "Active"
    assert c.get("/api/behavior/model/status").status_code == 403
    prediction = administrator.get("/api/behavior/predictions").json()["records"][0]
    assert prediction["observed_indicators"]["context"]["device_change"] == 1


def test_risk_step_up_without_enrollment_cannot_issue_a_session(
    client, administrator, registration, monkeypatch
):
    enrolled(client, administrator, registration)
    with Session() as db:
        policy(db).active_model = "test-model"
        db.commit()
    for level in ("Medium", "High"):
        monkeypatch.setattr("ml.behavioral.model.infer", simulated_prediction(level))
        assert not login(client, registration)["mfa_required"]
        decision = finish(client, {"sample": SAMPLE}).json()
        assert decision.get("blocked") and not decision.get("mfa_required")
        assert not decision.get("recovery_required")
        assert "verity_session" not in client.cookies


def test_mfa_lock_persists_across_challenges(client, administrator, registration):
    c = client
    enrolled(c, administrator, registration)
    _, codes = mfa_enroll(c, registration)
    login(c, registration)
    for _ in range(4):
        assert finish(c, {"code": "invalid"}).status_code == 401
    last = finish(c, {"code": "invalid"})
    assert last.status_code == 429 and int(last.headers["Retry-After"]) > 0
    assert (
        c.post(
            "/api/auth/login", json={k: registration[k] for k in ("email", "password")}
        ).status_code
        == 429
    )
    assert finish(c, {"code": codes[0]}).status_code == 429
    assert c.get("/api/users/me").status_code == 401


def test_interrupted_step_up_preserves_authenticated_csrf(
    client, administrator, registration
):
    enrolled(client, administrator, registration)
    _, codes = mfa_enroll(client, registration)
    original = client.cookies["verity_csrf"]
    assert client.post("/api/auth/challenge").status_code == 200
    assert client.cookies["verity_csrf"] == original
    assert finish(client, {"code": "incorrect"}).status_code == 401
    assert client.post("/api/auth/challenge").status_code == 200
    assert "id" in finish(client, {"code": codes[0]}).json()
    assert client.cookies["verity_csrf"] != original


def test_adaptive_decisions_and_monitoring(
    client, administrator, registration, monkeypatch
):
    c = client
    uid = enrolled(c, administrator, registration)
    secret, codes = mfa_enroll(c, registration)
    with Session() as db:
        policy(db).active_model = "test-model"
        db.commit()
    monkeypatch.setattr("ml.behavioral.model.infer", simulated_prediction("Medium"))
    login(c, registration)
    before = c.get("/api/users/me")
    assert before.status_code == 401
    r = finish(c, {"sample": SAMPLE})
    assert r.json()["mfa_required"] and "verity_session" not in c.cookies
    assert "id" in finish(c, {"code": codes[0]}).json()
    baseline = c.get("/api/behavior/profile").json()["sample_count"]
    r = c.post("/api/behavior/samples", json=SAMPLE)
    assert r.json()["session_status"] == "Restricted"
    assert c.get("/api/devices").status_code == 403
    assert c.delete("/api/behavior/profile").status_code == 403
    assert (
        c.get("/api/behavior/overview").json()["authentication_status"] == "Restricted"
    )
    csrf(c)
    assert c.post("/api/auth/challenge").status_code == 200
    csrf(c)
    assert "id" in finish(c, {"code": codes[1]}).json()
    assert c.get("/api/devices").status_code == 200
    assert c.get("/api/behavior/profile").json()["sample_count"] == baseline
    monkeypatch.setattr("ml.behavioral.model.infer", simulated_prediction("High"))
    login(c, registration)
    assert finish(c, {"sample": SAMPLE}).json()["recovery_required"]
    assert "verity_session" not in c.cookies
    assert finish(c, {"code": codes[2]}).status_code == 401
    assert c.post("/api/auth/challenge").status_code == 200
    csrf(c)
    assert "id" in finish(c, {"code": codes[2]}).json()
    with Session() as db:
        assert (
            db.query(Login).filter_by(user_id=uid, login_status="Blocked").count() == 1
        )
        assert db.get(User, uid).account_status == "Active"
    assert (
        c.post("/api/behavior/samples", json=SAMPLE).json()["session_status"]
        == "Revoked"
    )
    assert c.get("/api/users/me").status_code == 401
    review = administrator.get("/api/behavior/predictions").json()["records"][0]
    assert (
        administrator.post(
            "/api/behavior/review/" + str(review["id"]),
            json={
                "outcome": "False positive",
                "notes": "Confirmed legitimate exercise",
                "revoke": True,
            },
        ).status_code
        == 200
    )


def test_missing_model_and_attempt_limits(
    client, administrator, registration, monkeypatch
):
    c = client
    uid = enrolled(c, administrator, registration)
    _, codes = mfa_enroll(c, registration)
    with Session() as db:
        policy(db).active_model = "nonexistent"
        db.commit()
    login(c, registration)
    result = finish(c, {"sample": SAMPLE})
    assert result.json()["mfa_required"] and "verity_session" not in c.cookies
    for _ in range(4):
        assert finish(c, {"code": "123bad"}).status_code == 401
    assert finish(c, {"code": codes[0]}).status_code == 429
    assert c.get("/api/behavior/model/status").status_code == 401


def test_trained_behavioral_model_and_causal_features(administrator, client):
    versions = sorted(
        p
        for p in root().glob("*")
        if p.is_dir() and (p / "behavioral_model_metadata.json").exists()
    )
    assert versions, "Train the behavioral model before running this integration test"
    version = versions[-1].name
    assert client.post("/api/behavior/model/train", json={}).status_code == 401
    assert (
        administrator.post(
            "/api/behavior/model/activate", json={"version": version}
        ).status_code
        == 200
    )
    report = administrator.get(
        "/api/behavior/model/metrics", params={"version": version}
    ).json()
    assert report["metrics"]["isolation_forest"]["accounts"] > 0
    for scenario in (
        "Normal login",
        "Different typing",
        "Unusual mouse",
        "New device",
        "Traveling user",
        "Unauthorized login",
        "Combined changes",
    ):
        result = administrator.post(
            "/api/behavior/simulate", json={"version": version, "scenario": scenario}
        )
        assert result.status_code == 200, result.text
        assert 0 <= result.json()["risk_score"] <= 100
    demo = read_json(versions[-1] / "demonstration_samples.json")[0]
    one = infer(version, demo["profile"], demo["sample"], demo["context"])
    load.cache_clear()
    two = infer(version, demo["profile"], demo["sample"], demo["context"])
    assert one["risk_score"] == two["risk_score"]
    raw = read(active(), "behavioral").sort_values("login_at").iloc[:5000]
    split = {r: "train" for r in raw.session_id}
    a, ids, _ = prepare(raw, split, 3)
    b, other, _ = prepare(raw.iloc[:3000], split, 3)
    assert len(b["train"]) > 0
    assert np.allclose(a["train"][: len(b["train"])], b["train"])
    assert not {"session_label", "user_id", "session_id"}.intersection(COLUMNS)
