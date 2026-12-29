"""Personal dashboard access with the real session and identity guards."""

from datetime import timedelta

import pyotp
import pytest
from test_blockchain import csrf
from test_workflow import signin

from app.database import Session, now
from app.models import SessionSecurity


def test_new_user_dashboard_is_private_before_approval(
    client, registration, administrator
):
    path = "/api/activity/summary"
    created = client.post("/api/auth/register", json=registration).json()
    other = client.post(
        "/api/auth/register",
        json=registration | {"email": "other@example.org", "full_name": "Other Holder"},
    ).json()
    assert client.get(path).status_code == 401
    user = signin(client, registration).json()
    assert user["id"] == created["id"] and user["role"] == "User"
    assert user["verification_status"] == "Pending"
    assert not client.get("/api/users/me").json()["session_identity_allowed"]
    response = client.get(path)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["holder"] == registration["full_name"]
    assert data["credentials"] == [] and data["verification_status"] == "Pending"
    assert data["signins"][0]["result"] == "Successful"
    assert client.get("/api/credentials/me").json() == []
    assert client.get(path, params={"user_id": other["id"]}).status_code == 403
    assert (
        administrator.get(path, params={"user_id": other["id"]}).json()["holder"]
        == "Other Holder"
    )
    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/integration/applications").status_code == 403
    assert (
        client.post("/api/identity/reverify", json={}).json()["status"][
            "account_access_status"
        ]
        == "PENDING"
    )
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get(path).status_code == 401


def test_returning_user_must_finish_mfa_but_needs_no_credential(
    client, registration, administrator
):
    path = "/api/activity/summary"
    uid = client.post("/api/auth/register", json=registration).json()["id"]
    assert (
        administrator.put(
            f"/api/admin/users/{uid}/verification", json={"status": "Verified"}
        ).status_code
        == 200
    )
    signin(client, registration)
    password = registration["password"]
    setup = client.post("/api/auth/mfa/setup", json={"password": password}).json()
    codes = client.post(
        "/api/auth/mfa/enable", json={"code": pyotp.TOTP(setup["secret"]).now()}
    ).json()["recovery_codes"]
    assert client.post("/api/auth/logout").status_code == 200
    login = {"email": registration["email"], "password": password, "portal": "User"}
    assert client.post("/api/auth/login", json=login).json()["mfa_required"]
    csrf(client)
    verify = "/api/auth/challenge/verify"
    assert client.post(verify, json={}).json()["mfa_required"]
    assert client.get(path).status_code == 401
    user = client.post(verify, json={"code": codes[0]}).json()
    csrf(client)
    assert user["id"] == uid and user["account_access_status"] == "PENDING"
    assert client.get("/api/users/me").json()["id"] == uid
    response = client.get(path)
    assert response.status_code == 200, response.text
    assert response.json()["credentials"] == []
    assert client.get("/api/identity/status").json()["zkp_result"] == "Not checked"
    assert client.get("/api/integration/applications").status_code == 403
    assert client.get("/api/devices").status_code == 403
    with Session() as db:
        session = (
            db.query(SessionSecurity)
            .filter_by(user_id=uid, session_status="Active")
            .one()
        )
        session.session_status = "Restricted"
        db.commit()
    assert client.get(path).status_code == 403
    assert client.get("/api/auth/security").status_code == 200
    with Session() as db:
        session = db.get(SessionSecurity, session.id)
        session.session_status = "Active"
        session.authentication_level = "Password"
        session.mfa_verified_at = None
        db.commit()
    assert client.get(path).status_code == 401


@pytest.mark.parametrize("missing", [False, True], ids=["expired", "missing"])
def test_dashboard_requires_valid_server_session(client, registration, missing):
    client.post("/api/auth/register", json=registration)
    signin(client, registration)
    with Session() as db:
        session = db.query(SessionSecurity).one()
        if missing:
            db.delete(session)
        else:
            session.expires_at = now() - timedelta(seconds=1)
        db.commit()
    for path in ("/api/users/me", "/api/activity/summary", "/api/credentials/me"):
        assert client.get(path).status_code == 401
