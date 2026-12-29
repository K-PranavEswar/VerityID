from datetime import timedelta

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
)
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..database import db_session, now
from ..models import Identity, Login, User, uid
from ..schemas import LoginInput, Registration
from ..security import client_info, current, dummy, encrypt, hasher, match, password_ok
from ..services.records import profile

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", status_code=201)
def register(
    data: Registration,
    req: Request,
    db: Session = Depends(db_session),
):
    info = client_info(req)
    user = User(
        full_name=data.full_name,
        email=str(data.email).lower(),
        phone=data.phone,
        password_hash=hasher.hash(data.password),
        registration_ip=info["ip_address"],
        registration_device=info["device_identifier"],
        registration_browser=info["browser"],
        registration_os=info["operating_system"],
    )
    user.identity = Identity(
        date_of_birth=encrypt(data.date_of_birth.isoformat()),
        address=encrypt(data.address),
        encrypted_demo_identity_number=encrypt(data.demo_identity_number),
        identity_matching_token=match(data.demo_identity_number),
    )
    from ..models import Alert, ModelRegistry
    from ..services import fraud_detection
    from .onboarding import conflicting_identity

    # Load saved weights outside the SQLite write transaction.
    model = db.query(ModelRegistry).filter_by(model_status="Active").first()
    if model:
        try:
            from ml.inference.predictor import load_model

            load_model(model.model_version)
        except Exception as exc:
            raise HTTPException(
                503, "Identity screening is unavailable. Please retry later."
            ) from exc
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            409, "An account with this email already exists. Sign in instead."
        )
    try:
        prediction = fraud_detection.assess(db, user.id)
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            503, "Identity screening is unavailable. Please retry later."
        ) from exc
    if conflicting_identity(db, user):
        reason = "The submitted identity details conflict with an existing verified identity."
        user.verification_status = user.identity.verification_status = "Rejected"
        user.identity.rejection_reason = reason
        db.add(
            Alert(
                user_id=user.id,
                alert_type="Registration declined",
                description=reason,
                risk_level="High",
                alert_source="Identity checks",
            )
        )
        prediction.recommended_action = reason
        db.commit()
        raise HTTPException(
            403, reason + " Registration declined. Contact support for review."
        )
    if prediction.prediction_status == "Scored" and prediction.risk_level in (
        "Low",
        "Medium",
    ):
        user.verification_status = user.identity.verification_status = "Verified"
        user.identity.verified_at = now()
    db.commit()
    return profile(user) | {"screening": prediction.prediction_status}


@router.post("/login")
def login(
    data: LoginInput,
    req: Request,
    response: Response,
    db: Session = Depends(db_session),
):
    info = client_info(req)
    db.execute(text("BEGIN IMMEDIATE"))
    if data.username is not None:
        identifier = data.username.strip().lower()
        user = db.query(User).filter_by(username=identifier).first()
    else:
        identifier = str(data.email).lower()
        user = db.query(User).filter_by(email=identifier).first()
    token = match("email:" + (user.email if user else identifier))
    fails = db.query(Login).filter(
        Login.login_timestamp >= now() - timedelta(minutes=15),
        Login.login_status == "Failed",
    )
    limited = (
        fails.filter_by(email_token=token).count() >= 5
        or fails.filter_by(ip_address=info["ip_address"]).count() >= 40
    )
    sid = uid()
    record = Login(
        user_id=user.id if user else None, session_id=sid, email_token=token, **info
    )
    db.add(record)
    valid = (
        not limited
        and password_ok(user.password_hash if user else dummy, data.password)
        and user
        and user.role == data.portal
    )
    if (
        not valid
        or user.account_status != "Active"
        or user.verification_status == "Rejected"
    ):
        record.login_status = "Rate limited" if limited else "Failed"
        db.commit()
        raise HTTPException(
            429 if limited else 401,
            "Try again in 15 minutes"
            if limited
            else "Sign-in details are incorrect or account access is restricted",
        )
    from ..services.session_auth import begin

    if hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hasher.hash(data.password)
    record.login_status = "Challenge"
    db.flush()
    result = begin(db, response, user, record)
    db.commit()
    return result


@router.post("/logout")
def logout(
    req: Request,
    response: Response,
    user=Depends(current),
    db: Session = Depends(db_session),
):
    from ..models import SessionSecurity

    db.query(SessionSecurity).filter_by(session_id=req.state.session_id).update(
        {"session_status": "Revoked", "revoked_at": now()}
    )
    db.query(Login).filter_by(session_id=req.state.session_id).update({"revoked": True})
    db.commit()
    for name in ("verity_session", "verity_csrf"):
        response.delete_cookie(name)
    return {"message": "Signed out"}
