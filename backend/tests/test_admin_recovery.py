"""Exercise real login, enrollment and revocation in the disposable test database."""

import secrets
import time
from dataclasses import replace
from uuid import uuid4

import pyotp
import pytest
from fastapi import HTTPException

from app.database import Session
from app.models import (
    Audit,
    AuthenticationChallenge,
    Login,
    MFASettings,
    Notice,
    SessionSecurity,
    User,
)
from app.security import decrypt, hasher
from scripts import admin_recovery as recovery


@pytest.fixture
def owner(monkeypatch):
    # The Windows desktop is not available in the disposable test database.
    monkeypatch.setattr(recovery, "require_local_owner", lambda: None)
    monkeypatch.setattr(recovery, "verify_hello", lambda: None)


def test_local_windows_authorization_required(administrator, monkeypatch):
    def reject():
        raise recovery.Denied("denied")

    monkeypatch.setattr(recovery, "require_local_owner", reject)
    with pytest.raises(recovery.Denied):
        recovery.begin(**administrator.test_admin_credentials)
    monkeypatch.setattr(recovery, "require_local_owner", lambda: None)
    monkeypatch.setattr(recovery, "verify_hello", reject)
    with pytest.raises(recovery.Denied):
        recovery.begin(**administrator.test_admin_credentials)
    assert administrator.get("/api/admin/stats").status_code == 200


def test_only_existing_sole_admin_with_password(administrator, owner):
    credentials = administrator.test_admin_credentials
    for field in ("username", "email", "password"):
        with pytest.raises(recovery.Denied):
            recovery.begin(**(credentials | {field: secrets.token_urlsafe()}))
    assert administrator.get("/api/admin/stats").status_code == 200
    with Session() as db:
        user = db.query(User).one()
        user.account_status = "Suspended"
        db.commit()
    with pytest.raises(recovery.Denied):
        recovery.begin(**credentials)
    with Session() as db:
        user = db.query(User).one()
        user.account_status = "Active"
        user.role = "User"
        db.commit()
    with pytest.raises(recovery.Denied):
        recovery.begin(**credentials)


def test_failed_or_expired_setup_keeps_existing_factor(
    administrator, owner, monkeypatch
):
    with Session() as db:
        before = db.query(MFASettings).one()
    setup = recovery.begin(**administrator.test_admin_credentials)
    with pytest.raises(recovery.Denied):
        recovery.finish(replace(setup), pyotp.TOTP(setup.secret).now())
    with pytest.raises(HTTPException) as rejected:
        recovery.finish(setup, "")
    assert rejected.value.status_code == 401
    with monkeypatch.context() as patch:
        patch.setattr(recovery.time, "monotonic", lambda: setup.deadline + 1)
        with pytest.raises(recovery.Denied):
            recovery.finish(setup, pyotp.TOTP(setup.secret).now())
    with Session() as db:
        after = db.query(MFASettings).one()
        assert after.failed_attempts == 1 and after.enabled
        assert before.encrypted_totp_secret == after.encrypted_totp_secret
        assert before.recovery_hashes == after.recovery_hashes
    assert administrator.get("/api/admin/stats").status_code == 200


def test_rotate_and_require_new_authenticator(administrator, client, owner):
    credentials = administrator.test_admin_credentials
    portal = {
        "portal": "Admin",
        "username": credentials["username"],
        "password": credentials["password"],
    }
    with Session() as db:
        original = db.query(User).one()
        before = db.query(MFASettings).one()
        other = User(
            full_name="Unrelated",
            email=uuid4().hex + "@example.org",
            password_hash=hasher.hash(secrets.token_urlsafe(32)),
            role="User",
        )
        db.add(other)
        db.flush()
        db.add(
            Login(user_id=other.id, session_id=uuid4().hex, login_status="Successful")
        )
        db.commit()
    assert client.post("/api/auth/login", json=portal).json()["mfa_required"]
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    setup = recovery.begin(**credentials)
    concurrent = recovery.begin(**credentials)
    totp = pyotp.TOTP(setup.secret)
    current = totp.now()
    codes = recovery.finish(setup, current)
    assert len(codes) == 8 and not set(codes).intersection(
        administrator.test_recovery_codes
    )
    with pytest.raises(recovery.Denied):
        recovery.finish(concurrent, pyotp.TOTP(concurrent.secret).now())
    assert administrator.get("/api/admin/stats").status_code == 401
    assert (
        client.post("/api/auth/challenge/verify", json={"code": codes[0]}).status_code
        == 401
    )
    with Session() as db:
        user = db.get(User, original.id)
        assert (
            user.role == original.role and user.password_hash == original.password_hash
        )
        assert user.email == original.email and user.username == original.username
        settings = db.query(MFASettings).one()
        assert (
            settings.enabled and decrypt(settings.encrypted_totp_secret) == setup.secret
        )
        assert not set(before.recovery_hashes).intersection(settings.recovery_hashes)
        assert not db.query(Login).filter_by(user_id=user.id, revoked=False).count()
        assert db.query(Login).filter_by(user_id=other.id, revoked=False).count() == 1
        assert (
            not db.query(SessionSecurity)
            .filter_by(user_id=user.id, session_status="Active")
            .count()
        )
        assert (
            not db.query(AuthenticationChallenge)
            .filter_by(user_id=user.id, status="Pending")
            .count()
        )
        assert (
            db.query(Audit)
            .filter_by(admin_id=user.id, action="Local MFA recovery")
            .count()
            == 1
        )
        assert (
            db.query(Notice)
            .filter_by(user_id=user.id, title="Administrator authenticator replaced")
            .count()
            == 1
        )
    assert client.post("/api/auth/login", json=portal).json()["mfa_required"]
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    verify = "/api/auth/challenge/verify"
    assert (
        client.post(
            verify, json={"code": administrator.test_recovery_codes[0]}
        ).status_code
        == 401
    )
    assert client.post(verify, json={"code": current}).status_code == 401
    assert client.get("/api/admin/stats").status_code == 401
    assert (
        client.post(verify, json={"code": totp.at(int(time.time()) + 30)}).status_code
        == 200
    )
    assert client.get("/api/admin/stats").status_code == 200
