"""Local Windows recovery for a sole, CLI-provisioned administrator. No HTTP entry point."""

import subprocess
import sys
import time
import weakref
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import pyotp
from fastapi import HTTPException as VerificationError  # noqa: F401 - GUI error boundary
from sqlalchemy import text

from app.config import BACKEND
from app.database import Session, engine, now
from app.models import (
    Audit,
    AuthenticationChallenge,
    Login,
    MFASettings,
    Notice,
    SessionSecurity,
    User,
    uid,
)
from app.security import dummy, encrypt, match, password_ok
from app.services.mfa_enrollment import confirm_enrollment, unlocked


class Denied(Exception):
    pass


def require_local_owner():
    if sys.platform != "win32" or not sys.flags.isolated:
        raise Denied("Use the local Windows recovery launcher.")
    import win32api
    import win32con
    import win32security as security
    import win32ts

    console = win32ts.WTSGetActiveConsoleSessionId()
    if (
        console != win32ts.ProcessIdToSessionId(win32api.GetCurrentProcessId())
        or win32ts.WTSQuerySessionInformation(
            win32ts.WTS_CURRENT_SERVER_HANDLE, console, win32ts.WTSClientProtocolType
        )
        != 0
    ):
        raise Denied("Recovery requires the physical Windows console.")
    token = security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
    )
    admins = security.CreateWellKnownSid(security.WinBuiltinAdministratorsSid, None)
    if not (
        security.GetTokenInformation(token, security.TokenElevation)
        and security.CheckTokenMembership(None, admins)
    ):
        raise Denied(
            "Open recovery as the Windows administrator who owns this installation."
        )
    sid = security.GetTokenInformation(token, security.TokenUser)[0]
    database = BACKEND / "data" / "verityid.db"
    if (
        engine.url.get_backend_name() != "sqlite"
        or Path(engine.url.database).resolve(strict=True) != database
    ):
        raise Denied("The configured database is not this local VerityID installation.")
    for file in (database, BACKEND.parent / ".env"):
        owner = security.GetFileSecurity(str(file), security.OWNER_SECURITY_INFORMATION)
        if file.is_symlink() or owner.GetSecurityDescriptorOwner() != sid:
            raise Denied(
                "Windows ownership of the original database and configuration is required."
            )


def verify_hello():
    import win32api

    powershell = (
        Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
    )
    approval = subprocess.run(
        [
            str(powershell),
            "-NoProfile",
            "-NonInteractive",
            "-Sta",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(Path(__file__).with_name("verify_local_owner.ps1")),
        ],
        check=False,
        capture_output=True,
        timeout=120,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if approval.returncode or approval.stdout.strip() != b"Verified":
        raise Denied("Windows Hello verification failed or was cancelled.")


_approvals = weakref.WeakSet()


@dataclass(frozen=True, repr=False, eq=False)
class Enrollment:
    user_id: str
    fingerprint: str
    secret: str
    deadline: float


def fingerprint(user, settings):
    # Bind the short-lived approval to this account and its current authenticators.
    return match(
        "recovery-state:"
        + repr(
            (
                user.id,
                user.username,
                user.email,
                user.password_hash,
                settings.id,
                settings.encrypted_totp_secret,
                settings.recovery_hashes,
                settings.last_counter,
                settings.enabled,
                settings.setup_expires,
            )
        )
    )


def sole_admin(db):
    # There is no per-admin Windows SID binding on multi-administrator installations.
    admins = db.query(User).filter_by(role="Admin").limit(2).all()
    if (
        len(admins) != 1
        or admins[0].account_status != "Active"
        or admins[0].verification_status != "Verified"
        or not admins[0].username
    ):
        raise Denied("Requires a single active, verified local administrator.")
    user = admins[0]
    settings = db.query(MFASettings).filter_by(user_id=user.id).one_or_none()
    if not settings or not settings.enabled or not settings.encrypted_totp_secret:
        raise Denied(
            "No active authenticator to replace. Use the administrator sign-in page."
        )
    unlocked(settings)
    return user, settings


def begin(username, email, password):
    require_local_owner()
    verify_hello()
    with Session() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        user, settings = sole_admin(db)
        token = match("email:" + user.email)
        failures = (
            db.query(Login)
            .filter(
                Login.email_token == token,
                Login.login_status == "Failed",
                Login.login_timestamp >= now() - timedelta(minutes=15),
            )
            .count()
        )
        if failures >= 5:
            raise Denied("Too many sign-in attempts. Try again in 15 minutes.")
        correct_account = (
            username.strip().lower() == user.username.lower()
            and email.strip().lower() == user.email.lower()
        )
        if (
            not password_ok(user.password_hash if correct_account else dummy, password)
            or not correct_account
        ):
            db.add(
                Login(
                    user_id=user.id,
                    email_token=token,
                    session_id=uid(),
                    login_status="Failed",
                    revoked=True,
                    ip_address="127.0.0.1",
                    browser="Local MFA recovery",
                    operating_system="Windows",
                )
            )
            db.commit()
            raise Denied("Administrator details could not be confirmed.")
        enrollment = Enrollment(
            user.id,
            fingerprint(user, settings),
            pyotp.random_base32(),
            time.monotonic() + 600,
        )
        _approvals.add(enrollment)
        return enrollment


def finish(enrollment, code):
    require_local_owner()
    if enrollment not in _approvals:
        raise Denied("Start recovery and confirm account ownership first.")
    with Session() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        user, settings = sole_admin(db)
        if (
            time.monotonic() >= enrollment.deadline
            or user.id != enrollment.user_id
            or fingerprint(user, settings) != enrollment.fingerprint
        ):
            raise Denied(
                "Recovery expired or the account changed. Start a new recovery."
            )
        # An invalid code commits only the shared attempt counter. No disabled MFA window.
        codes = confirm_enrollment(db, settings, encrypt(enrollment.secret), code, -1)
        db.query(Login).filter_by(user_id=user.id, revoked=False).update(
            {"revoked": True}
        )
        db.query(AuthenticationChallenge).filter_by(
            user_id=user.id, status="Pending"
        ).update({"status": "Cancelled"})
        db.query(SessionSecurity).filter(
            SessionSecurity.user_id == user.id,
            SessionSecurity.session_status != "Revoked",
        ).update(
            {
                "session_status": "Revoked",
                "revoked_at": now(),
                "mfa_verified_at": None,
                "identity_verified_at": None,
                "identity_valid_until": None,
                "identity_credential_id": None,
            }
        )
        db.add(
            Audit(
                admin_id=user.id,
                target_user_id=user.id,
                action="Local MFA recovery",
                description="Authenticator replaced after Windows Hello and password verification. All sessions revoked.",
            )
        )
        db.add(
            Notice(
                user_id=user.id,
                title="Administrator authenticator replaced",
                message="Local recovery replaced your authenticator and recovery codes and signed out all sessions. If unexpected, contact the system owner immediately.",
            )
        )
        db.commit()
        _approvals.discard(enrollment)
        return codes
