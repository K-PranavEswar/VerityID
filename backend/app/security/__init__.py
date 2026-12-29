import hashlib
import hmac
import secrets
from uuid import UUID

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import IDENTITY_KEY, JWT_SECRET, MATCHING_SECRET
from ..database import db_session, now
from ..models import Login, SessionSecurity, User

hasher = PasswordHasher(type=Type.ID)
dummy = hasher.hash(secrets.token_urlsafe(32))
cipher = Fernet(IDENTITY_KEY)


def encrypt(value):
    return cipher.encrypt(value.encode()).decode()


def decrypt(value):
    return cipher.decrypt(value.encode()).decode()


def match(value):
    return hmac.new(MATCHING_SECRET, value.encode(), hashlib.sha256).hexdigest()


def password_ok(encoded, password):
    try:
        return hasher.verify(encoded, password)
    except (InvalidHashError, VerificationError):
        return False


def client_info(req):
    try:
        device = str(UUID(req.headers.get("x-device-id", "")))
    except ValueError:
        raise HTTPException(400, "A valid application device ID is required")
    agent = req.headers.get("user-agent", "")
    browser = next(
        (
            label
            for key, label in [
                ("Edg/", "Edge"),
                ("Firefox/", "Firefox"),
                ("Chrome/", "Chrome"),
                ("Safari/", "Safari"),
            ]
            if key in agent
        ),
        "Unknown",
    )
    system = next(
        (
            label
            for key, label in [
                ("Android", "Android"),
                ("iPhone", "iOS"),
                ("iPad", "iPadOS"),
                ("Windows", "Windows"),
                ("Mac", "macOS"),
                ("Linux", "Linux"),
            ]
            if key in agent
        ),
        "Unknown",
    )
    return dict(
        ip_address=req.client.host if req.client else "unknown",
        device_identifier=device,
        browser=browser,
        operating_system=system,
    )


def current(req: Request, db: Session = Depends(db_session)):
    try:
        claims = jwt.decode(
            req.cookies.get("verity_session", ""),
            JWT_SECRET,
            algorithms=["HS256"],
            options={"require": ["exp", "sub", "jti", "csrf"]},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Sign in to continue")
    from ..services.identity_status import recovery_request, require_access
    from ..services.session_auth import mfa

    if (
        req.method not in ("GET", "HEAD")
        or not recovery_request(req)
        or req.url.path in ("/api/users/me", "/api/identity/status")
    ):
        # Serialize authorization and mutation with consent/status changes in SQLite.
        db.execute(text("BEGIN IMMEDIATE"))
    login = (
        db.query(Login)
        .filter_by(
            session_id=claims["jti"],
            user_id=claims["sub"],
            revoked=False,
            login_status="Successful",
        )
        .first()
    )
    if not login:
        raise HTTPException(401, "Session has ended")
    security = db.query(SessionSecurity).filter_by(session_id=login.session_id).first()
    recovery_routes = {
        "/api/auth/challenge",
        "/api/auth/sessions",
        "/api/auth/sessions/revoke",
        "/api/auth/logout",
        "/api/behavior/profile",
        "/api/behavior/overview",
        "/api/users/me",
        "/api/auth/security",
        "/api/auth/account-activity",
        "/api/identity/status",
        "/api/identity/status/history",
        "/api/notifications",
    }
    if (
        not security
        or security.user_id != login.user_id
        or security.authentication_level not in ("Password", "MFA", "Recovery")
        or security.session_status == "Revoked"
        or security.expires_at <= now()
    ):
        raise HTTPException(401, "Session has ended")
    if (
        security.session_status != "Active"
        and (
            req.url.path not in recovery_routes
            or (req.url.path == "/api/behavior/profile" and req.method != "GET")
        )
    ):
        raise HTTPException(
            403,
            "Additional authentication required. Open Security Center.",
            headers={"X-Session-Restricted": "1"},
        )
    user = db.get(User, login.user_id)
    if user.account_status != "Active" or user.verification_status == "Rejected":
        raise HTTPException(403, "Account access is restricted")
    settings = mfa(db, user)
    if user.role == "Admin" or (settings and settings.enabled):
        if (
            not settings
            or not settings.enabled
            or security.authentication_level not in ("MFA", "Recovery")
            or not security.mfa_verified_at
        ):
            raise HTTPException(
                401,
                "Sign in again to complete administrator MFA."
                if user.role == "Admin"
                else "Sign in again to complete MFA.",
            )
    if req.method not in ("GET", "HEAD") and not hmac.compare_digest(
        req.headers.get("x-csrf-token", "").encode(), claims["csrf"].encode()
    ):
        raise HTTPException(403, "Invalid request token")
    req.state.session_id = login.session_id
    require_access(req, db, user)
    return user


def verified(user=Depends(current)):
    if user.verification_status != "Verified":
        raise HTTPException(403, "Identity verification is required")
    return user


def admin(user=Depends(verified)):
    if user.role != "Admin":
        raise HTTPException(403, "Administrator access is required")
    return user
