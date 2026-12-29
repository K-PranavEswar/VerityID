import time
import jwt
from app.config import JWT_SECRET
from app.security import decrypt
from app.database import Session
from app.models import Behavior, Identity, User


def signin(c, data):
    r = c.post("/api/auth/login", json={k: data[k] for k in ("email", "password")})
    assert r.status_code == 200, r.text
    c.headers["x-csrf-token"] = c.cookies["verity_csrf"]
    assert "verity_session" not in c.cookies
    r = c.post("/api/auth/challenge/verify", json={})
    assert r.status_code == 200, r.text
    c.headers["x-csrf-token"] = c.cookies["verity_csrf"]
    return r


def test_review_sample_and_suspend(client, registration, administrator):
    c, a, d = client, administrator, registration
    r = c.post("/api/auth/register", json=d)
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    with Session() as db:
        identity = db.query(Identity).one()
        assert identity.encrypted_demo_identity_number != d["demo_identity_number"]
        assert (
            decrypt(identity.encrypted_demo_identity_number)
            == d["demo_identity_number"]
        )
        assert db.get(User, uid).password_hash.startswith("$argon2id$")
    login = signin(c, d)
    assert "HttpOnly" in login.headers["set-cookie"]
    assert c.get("/api/users/me").json()["verification_status"] == "Pending"
    assert c.get("/api/devices").status_code == 403
    assert a.get(f"/api/admin/users/{uid}/identity").json()["address"] == d["address"]
    assert (
        a.put(
            f"/api/admin/users/{uid}/verification", json={"status": "Verified"}
        ).status_code
        == 200
    )
    assert c.get("/api/users/me").json()["verification_status"] == "Verified"
    sample = dict(
        typing_speed=70,
        key_press_duration=80,
        key_press_interval=180,
        typing_rhythm_variation=10,
        mouse_speed=180,
        mouse_distance=300,
        click_frequency=0.2,
        session_duration=7,
    )
    assert c.post("/api/behavior", json=sample).status_code == 403
    assert (
        c.put(
            "/api/behavior/consent",
            json={"enabled": True},
            headers={"x-csrf-token": "wrong"},
        ).status_code
        == 403
    )
    assert c.put("/api/behavior/consent", json={"enabled": True}).status_code == 200
    assert c.post("/api/behavior", json=sample).status_code == 201
    assert a.get("/api/behavior").json()[0]["user_id"] == uid
    with Session() as db:
        assert db.query(Behavior).one().login.user_id == uid
    assert c.put("/api/behavior/consent", json={"enabled": False}).status_code == 200
    assert c.post("/api/behavior", json=sample).status_code == 403
    for path in ("/api/devices", "/api/login-history"):
        assert {x["user_id"] for x in c.get(path).json()} == {uid}
        assert uid in {x["user_id"] for x in a.get(path).json()}
    device = c.get("/api/devices").json()[0]["id"]
    for enabled in (True, False):
        assert (
            c.put(f"/api/devices/{device}/trust", json={"enabled": enabled}).json()[
                "is_trusted"
            ]
            is enabled
        )
    assert c.get("/api/admin/stats").status_code == 403
    assert (
        a.post(
            "/api/alerts",
            json=dict(
                user_id=uid, risk_level="Low", description="Manual review requested"
            ),
        ).status_code
        == 201
    )
    assert a.get("/api/admin/stats").json()["Verified"] == 1
    url = f"/api/admin/users/{uid}/account"
    assert a.put(url, json={"status": "Suspended"}).status_code == 200
    assert c.get("/api/users/me").status_code in (401, 403)
    assert (
        c.post(
            "/api/auth/login", json={"email": d["email"], "password": d["password"]}
        ).status_code
        == 401
    )
    assert a.put(url, json={"status": "Active"}).status_code == 200
    assert c.get("/api/users/me").status_code == 401
    signin(c, d)
    assert (
        a.put(
            f"/api/admin/users/{uid}/verification", json={"status": "Rejected"}
        ).status_code
        == 422
    )
    assert (
        a.put(
            f"/api/admin/users/{uid}/verification",
            json={"status": "Rejected", "reason": "Submission incomplete"},
        ).status_code
        == 200
    )
    assert c.get("/api/identity").status_code in (401, 403)
    assert len(a.get("/api/audit-logs").json()) >= 5


def test_validation_and_shared_attributes(client, registration):
    d = registration
    for patch in (
        {"phone": "1234567890"},
        {"date_of_birth": "2099-01-01"},
        {"password": "short"},
        {"email": "invalid"},
        {"demo_identity_number": "123456789012"},
        {"address": "     "},
    ):
        assert client.post("/api/auth/register", json=d | patch).status_code == 422
    assert client.post("/api/auth/register", json=d).status_code == 201
    assert (
        client.post(
            "/api/auth/register", json=d | {"email": d["email"].upper()}
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/api/auth/register", json=d | {"email": "another@example.org"}
        ).status_code
        == 201
    )
    with Session() as db:
        first, second = db.query(Identity).all()
        assert first.identity_matching_token == second.identity_matching_token
        assert (
            first.encrypted_demo_identity_number
            != second.encrypted_demo_identity_number
        )


def test_expiration_logout_and_limits(client, registration):
    c, d = client, registration
    assert c.get("/api/admin/stats").status_code == 401
    assert (
        c.post(
            "/api/auth/register", json=d, headers={"x-verity-request": ""}
        ).status_code
        == 403
    )
    c.post("/api/auth/register", json=d)
    signin(c, d)
    token = c.cookies["verity_session"]
    payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    expired = jwt.encode(
        payload | {"exp": int(time.time()) - 1}, JWT_SECRET, algorithm="HS256"
    )
    assert (
        c.get(
            "/api/users/me", headers={"Cookie": "verity_session=" + expired}
        ).status_code
        == 401
    )
    assert c.post("/api/auth/logout").status_code == 200
    assert (
        c.get(
            "/api/users/me", headers={"Cookie": "verity_session=" + token}
        ).status_code
        == 401
    )
    for i in range(6):
        assert c.post(
            "/api/auth/login", json={"email": d["email"], "password": "incorrect"}
        ).status_code == (401 if i < 5 else 429)
