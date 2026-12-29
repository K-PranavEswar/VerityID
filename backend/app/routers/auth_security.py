from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..database import db_session, now
from ..models import (
    AuthenticationChallenge,
    Device,
    Login,
    MFASettings,
    Notice,
    SessionSecurity,
    User,
    uid,
)
from ..schemas import Input, Sample
from ..security import current, match, password_ok
from ..services.behavior_security import assess, policy, ready
from ..services.mfa_enrollment import (
    RECOVERY_CODE_BYTES,
    failed,
    recovery_state,
    unlocked,
    verify_recovery,
)
from ..services.records import fields
from ..services.session_auth import begin, challenge_record, grant, mfa, verify_otp

router = APIRouter(prefix="/api/auth", tags=["Adaptive authentication"])
DB = Depends(db_session)


class Verification(Input):
    code: str = Field("", max_length=100)
    recovery: bool = False
    sample: Sample | None = None


class Password(Input):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field("", max_length=100)


class Code(Input):
    code: str = Field(min_length=6, max_length=100)


class Revoke(Input):
    session_id: str = Field(min_length=1, max_length=100)


@router.post("/challenge/verify")
def verify(body: Verification, req: Request, response: Response, db: Session = DB):
    db.execute(text("BEGIN IMMEDIATE"))
    challenge, user, login = challenge_record(db, req)
    settings = mfa(db, user)
    enabled = bool(settings and settings.enabled)
    if enabled:
        unlocked(settings)
    code = body.code.strip()
    # Legacy clients send only the 20-character code. A recovery-only
    # challenge can never fall back to the authenticator verifier.
    recovery = enabled and bool(code) and (
        challenge.recovery_only or body.recovery or len(code) == 2 * RECOVERY_CODE_BYTES
    )
    if not recovery:
        challenge.attempt_count += 1
    challenge.require_mfa = challenge.require_mfa or enabled or user.role == "Admin"
    if not challenge.assessed and challenge.challenge_type == "Login":
        prediction = assess(
            db,
            user,
            login,
            body.sample.model_dump()
            if body.sample and user.behavioral_consent
            else None,
        )
        challenge.assessed = True
        if prediction.alert_id:
            from ..services.application_activity import notify_login

            notify_login(db, user, login, prediction)
        if prediction.risk_level == "High":
            challenge.status = "Blocked"
            login.login_status = "Blocked"
            login.revoked = True
            db.commit()
            if not enabled or not settings.recovery_hashes:
                return {
                    "challenge_required": True,
                    "blocked": True,
                    "message": "Sign-in was denied. Contact support for account recovery.",
                }
            return {
                "challenge_required": True,
                "recovery_required": True,
                "message": "This attempt was denied. Use a recovery code to start verified recovery.",
            }
        if prediction.risk_level == "Medium" or (
            ready(db, user)
            and policy(db).active_model
            and prediction.prediction_status != "Scored"
        ):
            challenge.require_mfa = True
    level = "Password"
    recovery_codes = None
    if challenge.require_mfa and not enabled:
        # Only a first administrator login can bootstrap a new factor here.
        # Risk-based step-up must never be satisfied by adding a new factor.
        if (
            user.role != "Admin"
            or challenge.challenge_type != "Login"
            or challenge.recovery_only
        ):
            db.commit()
            return {
                "challenge_required": True,
                "blocked": True,
                "message": "This login requires an existing second factor. Use a trusted session to finish setup or contact support.",
            }
        from ..services.mfa_enrollment import activate, pending

        if not code:
            enrollment = pending(db, user)
            db.commit()
            return {"challenge_required": True, "enrollment": enrollment}
        recovery_codes = activate(db, user, code)
        invalidate_other_logins(db, user.id, login.session_id, challenge.id)
        level = "MFA"
    elif challenge.require_mfa:
        if not code:
            db.commit()
            return {
                "challenge_required": True,
                "mfa_required": True,
                "recovery_only": challenge.recovery_only,
                **recovery_state(settings),
                "message": "Enter your recovery code."
                if challenge.recovery_only
                else "Confirm your sign-in.",
            }
        level = (
            verify_recovery(db, settings, code)
            if recovery
            else verify_otp(db, settings, code)
        )
    challenge.status = "Completed"
    challenge.completed_at = now()
    result = grant(db, response, user, login, level)
    db.commit()
    if recovery_codes:
        result["recovery_codes"] = recovery_codes
    return result


@router.post("/challenge")
def step_up(req: Request, response: Response, db: Session = DB):
    # A blocked password-verified challenge can only transition to recovery-code verification.
    reference = match(req.cookies.get("verity_challenge", ""))
    blocked = (
        db.query(AuthenticationChallenge)
        .filter_by(challenge_reference=reference, status="Blocked")
        .first()
    )
    if blocked:
        if blocked.expires_at <= now() or blocked.csrf_hash != match(
            req.headers.get("x-csrf-token", "")
        ):
            raise HTTPException(401, "Recovery challenge expired. Sign in again.")
        db.rollback()
        db.execute(text("BEGIN IMMEDIATE"))
        blocked = (
            db.query(AuthenticationChallenge)
            .filter_by(challenge_reference=reference, status="Blocked")
            .first()
        )
        if not blocked:
            raise HTTPException(409, "Recovery challenge was already used")
        user = db.get(User, blocked.user_id)
        login = db.query(Login).filter_by(session_id=blocked.session_id).one()
        if login.device_identifier != req.headers.get("x-device-id"):
            raise HTTPException(403, "Authentication device changed")
        settings = mfa(db, user)
        if not settings or not settings.enabled or not settings.recovery_hashes:
            raise HTTPException(
                403, "No recovery codes are available. Contact support."
            )
        blocked.status = "Recovery started"
        recovery_login = Login(
            user_id=user.id,
            session_id=uid(),
            device_identifier=login.device_identifier,
            browser=login.browser,
            operating_system=login.operating_system,
            ip_address=login.ip_address,
            email_token=login.email_token,
            login_status="Recovery challenge",
        )
        db.add(recovery_login)
        db.flush()
        result = begin(db, response, user, recovery_login, "Recovery", True)
        db.flush()
        new = (
            db.query(AuthenticationChallenge)
            .filter_by(
                user_id=user.id, session_id=recovery_login.session_id, status="Pending"
            )
            .one()
        )
        new.recovery_only = True
        db.commit()
        return result | {"recovery_only": True}
    db.rollback()
    user = current(req, db)
    login = db.query(Login).filter_by(session_id=req.state.session_id).one()
    result = begin(
        db,
        response,
        user,
        login,
        "Step-up",
        True,
        session_csrf=req.headers["x-csrf-token"],
    )
    db.commit()
    return result


@router.get("/security")
def security(req: Request, user=Depends(current), db: Session = DB):
    settings = mfa(db, user)
    session = (
        db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    )
    return {
        "mfa_enabled": bool(settings and settings.enabled),
        "session_status": session.session_status if session else "Active",
        "authentication_level": session.authentication_level if session else "Password",
        "recovery_codes_remaining": len(settings.recovery_hashes) if settings else 0,
    }


@router.get("/account-activity")
def account_activity(user=Depends(current), db: Session = DB):
    return {
        "devices": [
            fields(r, "id browser operating_system last_seen is_trusted")
            for r in db.query(Device)
            .filter_by(user_id=user.id)
            .order_by(Device.last_seen.desc())
            .limit(10)
        ],
        "logins": [
            fields(r, "id login_timestamp browser operating_system login_status")
            for r in db.query(Login)
            .filter_by(user_id=user.id)
            .order_by(Login.login_timestamp.desc())
            .limit(10)
        ],
        "notifications": [
            fields(r, "id title message created_at")
            for r in db.query(Notice)
            .filter_by(user_id=user.id)
            .order_by(Notice.created_at.desc())
            .limit(10)
        ],
    }


@router.post("/mfa/setup")
def setup(body: Password, user=Depends(current), db: Session = DB):
    settings = mfa(db, user)
    if not settings:
        settings = MFASettings(user_id=user.id)
        db.add(settings)
        db.flush()
    from ..services.mfa_enrollment import pending

    unlocked(settings)
    if not password_ok(user.password_hash, body.password):
        failed(db, settings, "Password verification failed")
    result = pending(db, user)
    db.commit()
    return result


def invalidate_other_logins(db, user_id, sid, keep_challenge=None):
    db.query(Login).filter(Login.user_id == user_id, Login.session_id != sid).update(
        {"revoked": True}
    )
    db.query(AuthenticationChallenge).filter(
        AuthenticationChallenge.user_id == user_id,
        AuthenticationChallenge.status == "Pending",
        AuthenticationChallenge.id != keep_challenge,
    ).update({"status": "Cancelled"})


@router.post("/mfa/enable")
def enable(body: Code, req: Request, user=Depends(current), db: Session = DB):
    from ..services.mfa_enrollment import activate

    codes = activate(db, user, body.code)
    invalidate_other_logins(db, user.id, req.state.session_id)
    session = (
        db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    )
    if session:
        session.authentication_level = "MFA"
        session.session_status = "Active"
        session.mfa_verified_at = now()
    db.commit()
    return {
        "recovery_codes": codes,
        "message": "Save these recovery codes privately. Each can be used once.",
    }


@router.post("/mfa/reset")
def reset(body: Password, req: Request, user=Depends(current), db: Session = DB):
    settings = mfa(db, user)
    session = (
        db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    )
    if not settings or not settings.enabled:
        raise HTTPException(409, "MFA is not enabled")
    unlocked(settings)
    if not password_ok(user.password_hash, body.password):
        failed(db, settings, "Password and verified recovery are required")
    if not (session and session.authentication_level == "Recovery"):
        verify_recovery(db, settings, body.code)
    settings.enabled = False
    settings.encrypted_totp_secret = None
    settings.last_counter = -1
    settings.recovery_hashes = []
    settings.setup_expires = None
    db.query(Login).filter(
        Login.user_id == user.id, Login.session_id != req.state.session_id
    ).update({"revoked": True})
    db.query(AuthenticationChallenge).filter_by(
        user_id=user.id, status="Pending"
    ).update({"status": "Cancelled"})
    if session:
        session.authentication_level = "Password"
        session.mfa_verified_at = None
        session.identity_verified_at = None
        session.identity_credential_id = None
        session.identity_valid_until = None
    db.add(
        Notice(
            user_id=user.id,
            title="MFA reset",
            message="MFA was reset through verified recovery. Enroll a new authenticator.",
        )
    )
    db.commit()
    return {"message": "MFA reset. Set up a new authenticator."}


@router.get("/sessions")
def sessions(req: Request, user=Depends(current), db: Session = DB):
    return [
        {
            "session_id": l.session_id,
            "browser": l.browser,
            "operating_system": l.operating_system,
            "login_timestamp": l.login_timestamp,
            "session_status": s.session_status,
            "authentication_level": s.authentication_level,
            "current": l.session_id == req.state.session_id,
        }
        for l, s in db.query(Login, SessionSecurity)
        .join(SessionSecurity, SessionSecurity.session_id == Login.session_id)
        .filter(
            Login.user_id == user.id,
            Login.revoked == False,
            SessionSecurity.expires_at > now(),
        )
        .all()
    ]


@router.post("/sessions/revoke")
def revoke(body: Revoke, user=Depends(current), db: Session = DB):
    session = (
        db.query(SessionSecurity)
        .filter_by(user_id=user.id, session_id=body.session_id)
        .first()
    )
    if not session:
        raise HTTPException(404, "Session was not found")
    session.session_status = "Revoked"
    session.revoked_at = now()
    db.query(Login).filter_by(user_id=user.id, session_id=body.session_id).update(
        {"revoked": True}
    )
    db.commit()
    return {"message": "Session revoked"}
