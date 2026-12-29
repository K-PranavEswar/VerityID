"""Use real MFA enrollment and authentication in the isolated test database."""

import json
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pyotp
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from test_behavior_security import finish, login, mfa_enroll

from app.database import Session, now
from app.main import app
from app.migrations import migrate_recovery_limits
from app.models import MFASettings
from app.security import match


@pytest.fixture
def enrolled_holder(client, registration):
    assert client.post("/api/auth/register", json=registration).status_code == 201
    login(client, registration)
    assert finish(client).json()["role"] == "User"
    return mfa_enroll(client, registration)


def wrong_code():
    # Same length as a real code, outside the generator's hex alphabet.
    return "X" + secrets.token_hex(10)[1:]


def test_upgrade_preserves_existing_hashes_and_otp_lock(enrolled_holder):
    _, codes = enrolled_holder
    hashes = json.dumps([match("mfa-recovery:" + code) for code in codes])
    deadline = (now() + timedelta(minutes=5)).isoformat()
    with create_engine("sqlite://").begin() as db:
        db.exec_driver_sql(
            "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY)"
        )
        db.exec_driver_sql(
            "CREATE TABLE mfa_settings(recovery_hashes JSON, failed_attempts INTEGER, locked_until DATETIME)"
        )
        db.exec_driver_sql(
            "INSERT INTO mfa_settings VALUES (?, 5, ?)", (hashes, deadline)
        )
        migrate_recovery_limits(db)
        migrate_recovery_limits(db)
        assert tuple(db.exec_driver_sql("SELECT * FROM mfa_settings").one()) == (
            hashes,
            5,
            deadline,
            0,
            None,
        )
        assert (
            db.exec_driver_sql("SELECT version FROM schema_migrations").scalar_one()
            == 11
        )


def test_failed_session_grant_leaves_code_unused(
    client, registration, enrolled_holder, monkeypatch
):
    _, codes = enrolled_holder
    login(client, registration)

    def unavailable(*args):
        raise HTTPException(503, "Session unavailable")

    with monkeypatch.context() as patch:
        patch.setattr("app.routers.auth_security.grant", unavailable)
        assert finish(client, {"code": codes[0]}).status_code == 503
    assert "verity_session" not in client.cookies
    with Session() as db:
        assert len(db.query(MFASettings).one().recovery_hashes) == 8
    assert finish(client, {"code": codes[0]}).status_code == 200


def test_all_eight_once(client, registration, enrolled_holder):
    secret, codes = enrolled_holder
    assert len(set(codes)) == len(codes) == 8
    with Session() as db:
        hashes = db.query(MFASettings).one().recovery_hashes
        assert set(hashes) == {match("mfa-recovery:" + code) for code in codes}
    for index, code in enumerate(codes):
        login(client, registration)
        if index:
            assert finish(client, {"code": codes[index - 1]}).status_code == 401
        entered = code.lower() if index % 2 else code
        result = finish(client, {"code": f" \t{entered}\n "})
        assert result.status_code == 200 and result.json()["role"] == "User"
        assert client.get("/api/activity/summary").status_code == 200
        status = client.get("/api/auth/security").json()
        assert status["authentication_level"] == "Recovery"
        assert status["recovery_codes_remaining"] == 7 - index
        assert client.post("/api/auth/logout").status_code == 200
    assert login(client, registration)["recovery_available"] is False
    replay = finish(client, {"code": codes[-1]})
    assert replay.status_code == 401
    assert "No unused recovery codes remain" in replay.json()["detail"]
    assert client.get("/api/users/me").status_code == 401
    otp = pyotp.TOTP(secret).at(int(time.time()) + 30)
    assert finish(client, {"code": otp}).status_code == 200
    assert client.get("/api/activity/summary").status_code == 200


def test_recovery_selection_never_verifies_an_otp(
    client, registration, enrolled_holder
):
    secret, _ = enrolled_holder
    login(client, registration)
    otp = pyotp.TOTP(secret).at(int(time.time()) + 30)
    rejected = finish(client, {"code": otp, "recovery": True})
    assert rejected.status_code == 401
    assert rejected.headers["X-Recovery-Attempts-Remaining"] == "7"
    assert "verity_session" not in client.cookies
    assert finish(client, {"code": otp}).status_code == 200


def test_eighth_attempt_can_succeed(client, registration, enrolled_holder):
    _, codes = enrolled_holder
    login(client, registration)
    for _ in range(7):
        assert finish(client, {"code": wrong_code()}).status_code == 401
    assert finish(client, {"code": codes[-1]}).status_code == 200
    assert login(client, registration)["recovery_attempts_remaining"] == 8


def test_lock_across_challenges_and_expiry(client, registration, enrolled_holder):
    _, codes = enrolled_holder
    login(client, registration)
    for remaining in range(7, 0, -1):
        response = finish(client, {"code": wrong_code()})
        assert response.status_code == 401
        noun = "attempt" if remaining == 1 else "attempts"
        assert response.json()["detail"] == (
            f"Invalid recovery code. {remaining} {noun} remaining."
        )
        if remaining == 4:
            assert login(client, registration)["recovery_attempts_remaining"] == 4
    locked = finish(client, {"code": wrong_code()})
    assert locked.status_code == 429
    assert 899 <= int(locked.headers["Retry-After"]) <= 900
    assert login(client, registration)["recovery_retry_after"] > 0
    assert finish(client, {"code": codes[0]}).status_code == 429
    assert client.get("/api/users/me").status_code == 401
    with Session() as db:
        settings = db.query(MFASettings).one()
        assert len(settings.recovery_hashes) == 8
        assert settings.failed_attempts == 0
        assert settings.recovery_failed_attempts == 8
        assert (
            timedelta(minutes=14)
            < settings.recovery_locked_until - now()
            <= timedelta(minutes=15)
        )
        settings.recovery_locked_until = now() - timedelta(seconds=1)
        db.commit()
    assert login(client, registration)["recovery_attempts_remaining"] == 8
    assert finish(client, {"code": codes[0]}).status_code == 200


def test_otp_stays_independent(client, registration, enrolled_holder):
    secret, _ = enrolled_holder
    login(client, registration)
    for _ in range(7):
        assert finish(client, {"code": wrong_code()}).status_code == 401
    assert finish(client, {"code": wrong_code()}).status_code == 429
    otp = pyotp.TOTP(secret).at(int(time.time()) + 30)
    assert finish(client, {"code": otp}).status_code == 200
    login(client, registration)
    for _ in range(4):
        assert finish(client, {"code": otp}).status_code == 401
    assert finish(client, {"code": otp}).status_code == 429


def test_reset_and_sign_in_share_one_recovery_budget(
    client, registration, enrolled_holder
):
    _, codes = enrolled_holder
    reset = "/api/auth/mfa/reset"
    assert (
        client.post(reset, json={"password": "wrong", "code": codes[0]}).status_code
        == 401
    )
    result = client.post(
        reset, json={"password": registration["password"], "code": wrong_code()}
    )
    assert result.status_code == 401
    with Session() as db:
        settings = db.query(MFASettings).one()
        assert settings.failed_attempts == settings.recovery_failed_attempts == 1
        assert len(settings.recovery_hashes) == 8
    assert login(client, registration)["recovery_attempts_remaining"] == 7
    assert finish(client, {"code": codes[0]}).status_code == 200


def test_concurrent_use_consumes_one_code(client, registration, enrolled_holder):
    _, codes = enrolled_holder
    login(client, registration)
    headers = dict(client.headers)
    cookies = dict(client.cookies)

    def submit(_):
        with TestClient(app, headers=headers, cookies=cookies) as other:
            return other.post(
                "/api/auth/challenge/verify", json={"code": codes[0]}
            ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(submit, range(2))) == [200, 401]
    with Session() as db:
        assert len(db.query(MFASettings).one().recovery_hashes) == 7
