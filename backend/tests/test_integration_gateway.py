import secrets
import time

import jwt
import pyotp
from app.database import Session
from app.models import ConnectedApplication, IntegrationFlow, MFASettings
from app.security import encrypt

from shared.verity_sdk import encode, headers


def application():
    secret = secrets.token_urlsafe(48)
    with Session() as db:
        row = ConnectedApplication(
            name="Integration test",
            origin="http://127.0.0.1:18090",
            webhook_url="http://127.0.0.1:18090/api/verity/webhook",
            encrypted_secret=encrypt(secret),
        )
        db.add(row)
        db.commit()
        return row.id, secret


def test_authenticated_request_replay_and_signed_pending_result(client):
    ident, secret = application()
    body = {
        "subject_id": secrets.token_hex(16),
        "external_session": secrets.token_urlsafe(32),
        "event": "register",
    }
    path = "/api/integration/flows"
    raw = encode(body)
    auth = headers(ident, secret, path, raw)
    response = client.post(path, content=raw, headers=auth)
    assert response.status_code == 200
    claims = jwt.decode(
        response.json()["signed_response"],
        secret,
        algorithms=["HS256"],
        audience=ident,
        issuer="verityid",
    )
    assert claims["decision"] == "VERIFY" and claims["subject_id"] == body["subject_id"]
    assert claims["request_nonce"] == auth["X-Verity-Nonce"]
    sso = encode(body | {"event": "sso"})
    assert (
        client.post(
            path, content=sso, headers=headers(ident, secret, path, sso)
        ).status_code
        == 403
    )
    assert client.post(path, content=raw, headers=auth).status_code == 409
    assert (
        client.post(
            path, content=raw + b" ", headers=headers(ident, secret, path, raw)
        ).status_code
        == 401
    )
    status = encode(body | {"flow_id": claims["flow_id"]})
    response = client.post(
        "/api/integration/status",
        content=status,
        headers=headers(ident, secret, "/api/integration/status", status),
    )
    pending = jwt.decode(
        response.json()["signed_response"], secret, algorithms=["HS256"], audience=ident
    )
    assert pending["decision"] == "VERIFY"
    assert client.post(
        "/api/integration/holder/approve", json={"token": claims["holder_token"]}
    ).status_code in (401, 422)
    with Session() as db:
        assert db.query(IntegrationFlow).one().user_id is None


def test_application_isolation_and_disabled_keys(client):
    ident, secret = application()
    other, other_secret = application()
    body = {
        "subject_id": secrets.token_hex(16),
        "external_session": secrets.token_urlsafe(32),
    }
    path = "/api/integration/flows"
    raw = encode(body)
    response = client.post(path, content=raw, headers=headers(ident, secret, path, raw))
    flow = jwt.decode(
        response.json()["signed_response"], secret, algorithms=["HS256"], audience=ident
    )["flow_id"]
    path = "/api/integration/status"
    raw = encode(body | {"flow_id": flow})
    assert (
        client.post(
            path, content=raw, headers=headers(other, other_secret, path, raw)
        ).status_code
        == 404
    )
    with Session() as db:
        db.get(ConnectedApplication, ident).active = False
        db.commit()
    assert (
        client.post(
            path, content=raw, headers=headers(ident, secret, path, raw)
        ).status_code
        == 401
    )


def test_mfa_setup_reuses_secret_and_accepts_adjacent_time_step(client, registration):
    assert client.post("/api/auth/register", json=registration).status_code == 201
    password = registration["password"]
    initial = client.post(
        "/api/auth/login", json={"email": registration["email"], "password": password}
    )
    assert initial.status_code == 200 and not initial.json()["mfa_required"]
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    assert client.post("/api/auth/challenge/verify", json={}).json()["role"] == "User"
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    first = client.post("/api/auth/mfa/setup", json={"password": password})
    second = client.post("/api/auth/mfa/setup", json={"password": password})
    assert first.status_code == second.status_code == 200
    assert first.json()["secret"] == second.json()["secret"]
    assert not client.get("/api/auth/security").json()["mfa_enabled"]
    assert client.post("/api/auth/challenge").status_code == 409
    tick = int(time.time()) // 30 + 1
    code = pyotp.TOTP(first.json()["secret"]).at(tick * 30)
    enabled = client.post("/api/auth/mfa/enable", json={"code": code})
    assert enabled.status_code == 200
    assert len(enabled.json()["recovery_codes"]) == 8
    with Session() as db:
        assert db.query(MFASettings).one().last_counter == tick
    assert client.post("/api/auth/mfa/enable", json={"code": code}).status_code == 409


def test_configure_another_application(administrator, client):
    path = "/api/integration/admin/applications"
    config = {"name": "Fictional store", "origin": "https://shop.example.org"}
    assert client.post(path, json=config).status_code == 401
    for origin in (
        "https://shop.example.org/path",
        "http://external.example.org",
        "https://user@example.org",
    ):
        assert (
            administrator.post(path, json=config | {"origin": origin}).status_code
            == 422
        )
    result = administrator.post(path, json=config)
    assert result.status_code == 201
    app_id, secret = result.json()["application_id"], result.json()["secret"]
    assert secret not in administrator.get("/api/integration/admin/overview").text
    assert administrator.post(path, json=config).status_code == 409
    url = "/api/integration/flows"
    data = encode(
        {
            "event": "register",
            "identity_email": "new@example.org",
            "subject_id": "fictional",
            "external_session": secrets.token_urlsafe(32),
        }
    )
    assert (
        client.post(
            url, content=data, headers=headers(app_id, secret, url, data)
        ).status_code
        == 200
    )
    assert (
        administrator.put(path + "/" + app_id, json={"active": False}).status_code
        == 200
    )
    assert (
        client.post(
            url, content=data, headers=headers(app_id, secret, url, data)
        ).status_code
        == 401
    )
