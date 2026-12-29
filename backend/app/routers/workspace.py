from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..database import db_session, now
from ..models import Alert, Audit, Behavior, Device, Login, Notice, User
from ..schemas import Account, AlertInput, Consent, Review, Sample
from ..security import admin, current, decrypt, verified
from ..services.records import fields, member, profile

router = APIRouter(prefix="/api")
DB = Depends(db_session)


def listing(db, model, columns, user):
    query = db.query(model)
    if user.role != "Admin":
        query = query.filter_by(user_id=user.id)
    return [fields(row, columns) for row in query.order_by(model.id.desc()).all()]


def audit(db, actor, target, action, description):
    db.add(
        Audit(
            admin_id=actor.id,
            target_user_id=target,
            action=action,
            description=description,
        )
    )


def identity_view(user):
    i = user.identity
    if not i:
        raise HTTPException(404, "No identity submitted")
    return dict(
        **profile(user),
        date_of_birth=decrypt(i.date_of_birth),
        address=decrypt(i.address),
        demo_identity_number=decrypt(i.encrypted_demo_identity_number),
        rejection_reason=i.rejection_reason,
        verified_at=i.verified_at,
    )


@router.get("/users/me")
def me(req: Request, user=Depends(current), db: Session = DB):
    from ..services.developer_tools import enabled
    from ..services.identity_status import summary

    return (
        profile(user)
        | summary(db, user, req.state.session_id)
        | {"developer_tools": user.role == "Admin" and enabled()}
    )


@router.get("/identity")
def identity(user=Depends(verified)):
    return identity_view(user)


@router.get("/admin/users/{ident}/identity")
def inspect_identity(ident: str, actor=Depends(admin), db: Session = DB):
    result = identity_view(member(db, ident))
    audit(db, actor, ident, "Identity viewed", "Reviewed submitted identity details")
    db.commit()
    return result


@router.get("/admin/users")
def users(
    search: str = "",
    account_status: str = "",
    verification_status: str = "",
    actor=Depends(admin),
    db: Session = DB,
):
    query = db.query(User).filter_by(role="User")
    if search:
        query = query.filter(
            User.full_name.icontains(search, autoescape=True)
            | User.email.icontains(search, autoescape=True)
            | User.id.icontains(search, autoescape=True)
        )
    if account_status:
        query = query.filter_by(account_status=account_status)
    if verification_status:
        query = query.filter_by(verification_status=verification_status)
    return [profile(row) for row in query.order_by(User.created_at.desc()).all()]


@router.put("/admin/users/{ident}/verification")
def review(ident: str, data: Review, actor=Depends(admin), db: Session = DB):
    from ..models import FraudPrediction, ModelRegistry

    user = member(db, ident)
    latest = (
        db.query(FraudPrediction)
        .filter_by(user_id=ident)
        .order_by(FraudPrediction.id.desc())
        .first()
    )
    if (
        data.status == "Verified"
        and not latest
        and db.query(ModelRegistry).filter_by(model_status="Active").first()
    ):
        raise HTTPException(
            409, "Registration analysis is still pending. Retry approval shortly."
        )
    if (
        data.status == "Verified"
        and latest
        and latest.risk_level == "High"
        and latest.review_status not in ("False positive", "Resolved")
    ):
        raise HTTPException(
            409, "Complete the high-risk investigation before approving this identity"
        )
    i = user.identity
    user.verification_status = i.verification_status = data.status
    i.rejection_reason = data.reason.strip() if data.status == "Rejected" else None
    i.verified_at, i.verified_by = now(), actor.id
    if data.status == "Rejected":
        db.query(Login).filter_by(user_id=ident).update({"revoked": True})
    db.add(
        Notice(
            user_id=ident,
            title="Verification updated",
            message=f"Identity review completed. Status is {data.status}.",
        )
    )
    audit(
        db,
        actor,
        ident,
        "Identity " + data.status.lower(),
        i.rejection_reason or "Identity approved",
    )
    db.commit()
    return profile(user)


@router.put("/admin/users/{ident}/account")
def account(ident: str, data: Account, actor=Depends(admin), db: Session = DB):
    user = member(db, ident)
    user.account_status = data.status
    if data.status == "Suspended":
        db.query(Login).filter_by(user_id=ident).update({"revoked": True})
    audit(db, actor, ident, "Account " + data.status.lower(), "Account status changed")
    db.commit()
    return profile(user)


@router.get("/admin/stats")
def stats(actor=Depends(admin), db: Session = DB):
    users = db.query(User).filter_by(role="User")
    logins = db.query(Login)
    return {
        "Registered users": users.count(),
        **{
            s: users.filter_by(verification_status=s).count()
            for s in ("Verified", "Pending", "Rejected")
        },
        "Suspended": users.filter_by(account_status="Suspended").count(),
        "Successful logins": logins.filter_by(login_status="Successful").count(),
        "Failed logins": logins.filter(Login.login_status != "Successful").count(),
        "Registered devices": db.query(Device).count(),
    }


@router.get("/devices")
def devices(user=Depends(verified), db: Session = DB):
    return listing(
        db,
        Device,
        "id user_id device_identifier browser operating_system ip_address first_seen last_seen is_trusted",
        user,
    )


@router.put("/devices/{ident}/trust")
def trust(ident: int, data: Consent, user=Depends(verified), db: Session = DB):
    device = db.query(Device).filter_by(id=ident, user_id=user.id).first()
    if not device:
        raise HTTPException(404, "Device not found")
    device.is_trusted = data.enabled
    db.commit()
    return {"is_trusted": device.is_trusted}


@router.get("/login-history")
def history(user=Depends(verified), db: Session = DB):
    return listing(
        db,
        Login,
        "id user_id login_timestamp browser operating_system ip_address device_identifier login_status",
        user,
    )


@router.get("/notifications")
def notices(user=Depends(current), db: Session = DB):
    return [
        fields(n, "id title message is_read created_at")
        for n in db.query(Notice)
        .filter_by(user_id=user.id)
        .order_by(Notice.id.desc())
        .all()
    ]


@router.put("/behavior/consent")
def consent(data: Consent, user=Depends(verified), db: Session = DB):
    user.behavioral_consent = data.enabled
    db.commit()
    return profile(user)


@router.post("/behavior", status_code=201)
def sample(data: Sample, req: Request, user=Depends(verified), db: Session = DB):
    if not user.behavioral_consent:
        raise HTTPException(403, "Behavioral collection requires consent")
    db.add(
        Behavior(user_id=user.id, session_id=req.state.session_id, **data.model_dump())
    )
    db.commit()
    return {"message": "Sample saved"}


@router.get("/behavior")
def samples(actor=Depends(admin), db: Session = DB):
    return [
        dict(
            **fields(
                b,
                "id user_id session_id typing_speed key_press_duration key_press_interval typing_rhythm_variation mouse_speed mouse_distance click_frequency session_duration recorded_at",
            ),
            **fields(
                b.login, "browser operating_system device_identifier login_timestamp"
            ),
        )
        for b in db.query(Behavior).order_by(Behavior.id.desc()).all()
    ]


@router.get("/alerts")
def alerts(actor=Depends(admin), db: Session = DB):
    return listing(
        db,
        Alert,
        "id user_id description risk_level alert_source status created_at",
        actor,
    )


@router.post("/alerts", status_code=201)
def create_alert(data: AlertInput, actor=Depends(admin), db: Session = DB):
    member(db, data.user_id)
    db.add(Alert(alert_type="Suspicious activity", **data.model_dump()))
    audit(db, actor, data.user_id, "Manual alert created", data.description)
    db.commit()
    return {"message": "Alert created"}


@router.get("/audit-logs")
def audits(actor=Depends(admin), db: Session = DB):
    return [
        fields(a, "id admin_id action target_user_id description timestamp")
        for a in db.query(Audit).order_by(Audit.id.desc()).all()
    ]


@router.get("/activity/summary")
def activity_summary(
    user_id: str | None = None, actor=Depends(current), db: Session = DB
):
    from ..services.dashboard import dashboard

    if user_id is not None and (
        actor.role != "Admin" or actor.verification_status != "Verified"
    ):
        raise HTTPException(403, "Administrator access required")
    return dashboard(db, member(db, user_id) if user_id is not None else actor)
