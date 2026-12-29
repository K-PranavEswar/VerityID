"""Authenticator enrollment and account-wide recovery-code limits."""

import hmac
import math
import secrets
import time
from datetime import timedelta

import pyotp
from fastapi import HTTPException

from ..database import now
from ..models import MFASettings
from ..security import decrypt, encrypt, match

RECOVERY_CODE_BYTES = 10
RECOVERY_LIMIT = 8


def recovery_state(settings):
    """Read the account-wide recovery budget, independent of the five-minute challenge."""
    retry = 0
    if settings.recovery_locked_until:
        retry = max(
            0, math.ceil((settings.recovery_locked_until - now()).total_seconds())
        )
        if not retry:
            settings.recovery_failed_attempts = 0
            settings.recovery_locked_until = None
    return {
        "recovery_available": bool(settings.recovery_hashes),
        "recovery_attempts_remaining": RECOVERY_LIMIT
        - settings.recovery_failed_attempts,
        "recovery_retry_after": retry,
    }


def verify_recovery(db, settings, code):
    """Caller holds the SQLite write lock and commits consumption with the grant."""
    state = recovery_state(settings)
    if not state["recovery_retry_after"]:
        digest = match("mfa-recovery:" + code.strip().upper())
        unused = [
            value
            for value in settings.recovery_hashes
            if not hmac.compare_digest(value, digest)
        ]
        if len(unused) < len(settings.recovery_hashes):
            settings.recovery_hashes = unused
            settings.recovery_failed_attempts = 0
            return "Recovery"

        settings.recovery_failed_attempts += 1
        if settings.recovery_failed_attempts >= RECOVERY_LIMIT:
            settings.recovery_locked_until = now() + timedelta(minutes=15)
        db.commit()
        state = recovery_state(settings)

    remaining = state["recovery_attempts_remaining"]
    headers = {"X-Recovery-Attempts-Remaining": str(remaining)}
    if state["recovery_retry_after"]:
        headers["Retry-After"] = str(state["recovery_retry_after"])
        raise HTTPException(
            429, "Recovery codes are temporarily locked.", headers=headers
        )
    if not state["recovery_available"]:
        raise HTTPException(
            401,
            "No unused recovery codes remain. Use your authenticator.",
            headers=headers,
        )
    noun = "attempt" if remaining == 1 else "attempts"
    raise HTTPException(
        401, f"Invalid recovery code. {remaining} {noun} remaining.", headers=headers
    )


def unlocked(settings):
    if settings.locked_until and settings.locked_until > now():
        remaining = max(1, math.ceil((settings.locked_until - now()).total_seconds()))
        minutes = math.ceil(remaining / 60)
        raise HTTPException(
            429,
            f"Too many unsuccessful attempts. Sign in again in {minutes} minute{'s' if minutes != 1 else ''}.",
            headers={"Retry-After": str(remaining)},
        )
    if settings.locked_until:
        settings.locked_until = None
        settings.failed_attempts = 0


def failed(db, settings, message):
    settings.failed_attempts += 1
    if settings.failed_attempts >= 5:
        settings.locked_until = now() + timedelta(minutes=15)
    db.commit()
    if settings.failed_attempts >= 5:
        raise HTTPException(
            429,
            "Five attempts failed. Try again in 15 minutes.",
            headers={"Retry-After": "900"},
        )
    raise HTTPException(401, message)


def pending(db, user):
    settings = db.query(MFASettings).filter_by(user_id=user.id).first()
    if not settings:
        settings = MFASettings(user_id=user.id)
        db.add(settings)
        db.flush()
    unlocked(settings)
    if settings.enabled:
        raise HTTPException(
            409, "MFA is already enabled; use verified recovery to reset it"
        )
    if (
        not settings.setup_expires
        or settings.setup_expires <= now()
        or not settings.encrypted_totp_secret
    ):
        settings.encrypted_totp_secret = encrypt(pyotp.random_base32())
        settings.setup_expires = now() + timedelta(minutes=10)
    secret = decrypt(settings.encrypted_totp_secret)
    return {
        "secret": secret,
        "provisioning_uri": pyotp.TOTP(secret).provisioning_uri(
            name=user.email, issuer_name="VerityID"
        ),
        "expires_in": max(0, int((settings.setup_expires - now()).total_seconds())),
        "server_time": int(time.time()),
    }


def activate(db, user, code):
    settings = db.query(MFASettings).filter_by(user_id=user.id).first()
    if (
        not settings
        or settings.enabled
        or not settings.setup_expires
        or settings.setup_expires <= now()
    ):
        raise HTTPException(
            409, "Enrollment expired or already completed. Refresh MFA status."
        )
    return confirm_enrollment(
        db, settings, settings.encrypted_totp_secret, code, settings.last_counter
    )


def confirm_enrollment(db, settings, encrypted_secret, code, last_counter):
    """Only install the proposed factor after a valid code. Caller authorizes enrollment."""
    unlocked(settings)
    counter = int(time.time()) // 30
    totp = pyotp.TOTP(decrypt(encrypted_secret))
    accepted = next(
        (
            tick
            for tick in (counter, counter - 1, counter + 1)
            if tick > last_counter
            and code.isascii()
            and hmac.compare_digest(totp.at(tick * 30), code)
        ),
        None,
    )
    if accepted is None:
        failed(
            db,
            settings,
            "Invalid authenticator code. Use the latest setup key and automatic device time.",
        )
    settings.encrypted_totp_secret = encrypted_secret
    settings.enabled = True
    settings.last_counter = accepted
    settings.failed_attempts = 0
    settings.locked_until = None
    settings.setup_expires = None
    settings.recovery_failed_attempts = 0
    settings.recovery_locked_until = None
    codes = []
    while len(codes) < 8:
        code = secrets.token_hex(RECOVERY_CODE_BYTES).upper()
        if code not in codes:
            codes.append(code)
    settings.recovery_hashes = [match("mfa-recovery:" + code) for code in codes]
    return codes
