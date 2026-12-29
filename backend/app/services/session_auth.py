import hmac
import secrets
import time
from datetime import timedelta

import jwt
import pyotp
from fastapi import HTTPException

from ..config import JWT_SECRET, SECURE, TTL
from ..database import now
from ..models import (
    AuthenticationChallenge,
    Device,
    Login,
    MFASettings,
    Notice,
    SessionSecurity,
    User,
)
from ..security import decrypt, match
from ..services.records import profile
from .behavior_security import policy, ready
from .mfa_enrollment import failed, recovery_state, unlocked


def mfa(db, user):
    return db.query(MFASettings).filter_by(user_id=user.id).first()


def verify_otp(db, settings, code):
    if len(code) == 6 and code.isascii() and code.isdigit():
        totp = pyotp.TOTP(decrypt(settings.encrypted_totp_secret))
        counter = int(time.time()) // 30
        for tick in (counter - 1, counter, counter + 1):
            if tick > settings.last_counter and hmac.compare_digest(
                totp.at(tick * 30), code
            ):
                settings.last_counter = tick
                settings.failed_attempts = 0
                return "MFA"
    failed(db, settings, "The code is invalid, expired or already used. Use a fresh code.")


def issue_cookies(response, user, login):
    csrf = secrets.token_urlsafe(32)
    encoded = jwt.encode(
        {
            "sub": user.id,
            "jti": login.session_id,
            "csrf": csrf,
            "exp": int(time.time()) + TTL,
        },
        JWT_SECRET,
        algorithm="HS256",
    )
    for name, value, private in (
        ("verity_session", encoded, True),
        ("verity_csrf", csrf, False),
    ):
        response.set_cookie(
            name, value, httponly=private, secure=SECURE, samesite="strict", max_age=TTL
        )


def grant(db, response, user, login, level):
    if user.account_status != "Active" or user.verification_status == "Rejected":
        raise HTTPException(403, "Account access is restricted")
    device = (
        db.query(Device)
        .filter_by(user_id=user.id, device_identifier=login.device_identifier)
        .first()
    )
    if not device:
        device = Device(
            user_id=user.id,
            device_identifier=login.device_identifier,
            browser=login.browser,
            operating_system=login.operating_system,
            ip_address=login.ip_address,
        )
        db.add(device)
        db.add(
            Notice(
                user_id=user.id,
                title="New device sign-in",
                message=f"{login.browser} on {login.operating_system} signed in.",
            )
        )
    else:
        device.last_seen = now()
        device.ip_address = login.ip_address
    db.flush()
    login.device_id = device.id
    login.login_status = "Successful"
    login.revoked = False
    security = db.query(SessionSecurity).filter_by(session_id=login.session_id).first()
    if not security:
        security = SessionSecurity(
            user_id=user.id,
            session_id=login.session_id,
            authentication_level=level,
            session_status="Active",
            expires_at=now() + timedelta(seconds=TTL),
        )
        db.add(security)
    else:
        security.authentication_level = level
        security.session_status = "Active"
        security.expires_at = now() + timedelta(seconds=TTL)
    if level in ("MFA", "Recovery"):
        security.mfa_verified_at = now()
    issue_cookies(response, user, login)
    response.delete_cookie("verity_challenge", path="/api/auth")
    from .identity_status import summary

    db.flush()
    from .developer_tools import enabled

    return (
        profile(user)
        | summary(db, user, login.session_id, refresh=False)
        | {"developer_tools": user.role == "Admin" and enabled()}
    )


def begin(
    db, response, user, login, kind="Login", force_mfa=False, *, session_csrf=None
):
    reference = secrets.token_urlsafe(32)
    # An abandoned step-up must not overwrite the active session's CSRF cookie.
    csrf = session_csrf or secrets.token_urlsafe(32)
    settings = mfa(db, user)
    enabled = bool(settings and settings.enabled)
    required = bool(force_mfa or enabled or user.role == "Admin")
    if required and settings:
        unlocked(settings)
    if force_mfa and not enabled:
        raise HTTPException(
            409,
            "No authenticator is enrolled. Use a trusted session to complete setup.",
        )
    db.query(AuthenticationChallenge).filter_by(
        user_id=user.id, status="Pending", session_id=login.session_id
    ).update({"status": "Cancelled"})
    challenge = AuthenticationChallenge(
        user_id=user.id,
        session_id=login.session_id,
        challenge_reference=match(reference),
        csrf_hash=match(csrf),
        challenge_type=kind,
        expires_at=now() + timedelta(minutes=5),
        require_mfa=required,
    )
    db.add(challenge)
    response.set_cookie(
        "verity_challenge",
        reference,
        max_age=300,
        httponly=True,
        secure=SECURE,
        samesite="strict",
        path="/api/auth",
    )
    if session_csrf is None:
        response.set_cookie(
            "verity_csrf", csrf, max_age=300, secure=SECURE, samesite="strict"
        )
    if kind == "Login":
        response.delete_cookie("verity_session")
    baseline = ready(db, user)
    return {
        "challenge_required": True,
        "behavior_required": bool(
            baseline and policy(db).active_model and kind == "Login"
        ),
        "mfa_required": required and enabled,
        "enrollment_required": required and not enabled,
        "expires_in": 300,
        **(recovery_state(settings) if enabled else {}),
    }


def challenge_record(db, req):
    challenge = (
        db.query(AuthenticationChallenge)
        .filter_by(challenge_reference=match(req.cookies.get("verity_challenge", "")))
        .first()
    )
    if not challenge or challenge.status != "Pending" or challenge.expires_at <= now():
        raise HTTPException(401, "Authentication challenge expired. Sign in again.")
    if not hmac.compare_digest(
        challenge.csrf_hash, match(req.headers.get("x-csrf-token", ""))
    ):
        raise HTTPException(403, "Invalid request token")
    login = db.query(Login).filter_by(session_id=challenge.session_id).one()
    if challenge.challenge_type == "Step-up" and login.revoked:
        raise HTTPException(401, "Session was revoked. Sign in again.")
    if login.device_identifier != req.headers.get("x-device-id"):
        raise HTTPException(403, "Authentication device changed")
    user = db.get(User, challenge.user_id)
    if user.account_status != "Active" or user.verification_status == "Rejected":
        raise HTTPException(403, "Account access is restricted")
    if challenge.attempt_count >= 5:
        raise HTTPException(429, "Attempt limit reached. Sign in again.")
    return challenge, user, login
