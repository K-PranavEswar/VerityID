import secrets
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import EmailStr, Field
from sqlalchemy.exc import IntegrityError

from ..database import db_session, now
from ..models import (
    BehavioralPrediction,
    ConnectedApplication,
    Credential,
    FraudPrediction,
    IdentityLink,
    IntegrationEvent,
    IntegrationFlow,
    IntegrationNonce,
    Login,
    ProofChallenge,
    ZKApplication,
)
from ..schemas import Input, Sample
from ..security import admin, current, decrypt, match
from ..services import behavior_security, identity_status
from ..services import integration_service as service
from ..services import zk_service as zk
from ..services.integration_service import authenticate, signed
from .credentials import sensitive
from .zk import VerifyInput

router = APIRouter(prefix="/api/integration", tags=["Connected applications"])


async def signed_body(req: Request):
    raw = await req.body()
    if len(raw) > 65536:
        raise HTTPException(413, "Request too large")
    return raw


def application(req: Request, raw=Depends(signed_body), db=Depends(db_session)):
    # A simultaneous holder request may still be releasing its SQLite lock.
    # Keep nonce insertion off the event loop so that cleanup can complete.
    app = db.get(ConnectedApplication, req.headers.get("x-verity-app", ""))
    supplied = {
        name: req.headers.get(name, "")
        for name in ("X-Verity-Time", "X-Verity-Nonce", "X-Verity-Signature")
    }
    if (
        not app
        or not app.active
        or not authenticate(
            decrypt(app.encrypted_secret), req.method, req.url.path, raw, supplied
        )
    ):
        raise HTTPException(401, "Invalid application authentication")
    db.add(IntegrationNonce(application_id=app.id, nonce=supplied["X-Verity-Nonce"]))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Request already used")
    return app


class Start(Input):
    identity_email: EmailStr | None = None
    device_id: str | None = Field(default=None, max_length=128)
    ip_address: str | None = Field(default=None, max_length=45)
    login_consent: bool = False
    login_sample: Sample | None = None
    subject_id: str = Field(min_length=1, max_length=128)
    external_session: str = Field(min_length=32, max_length=128)
    event: Literal["register", "login", "reverify", "sso"] = "login"
    website: str | None = Field(default=None, max_length=2048)


class Status(Start):
    subject_id: str | None = Field(default=None, max_length=128)
    flow_id: str = Field(max_length=64)
    sample: Sample | None = None
    consent: bool | None = None


class ProfileRequest(Input):
    flow_id: str = Field(max_length=64)
    external_session: str = Field(min_length=32, max_length=128)
    code: str = Field(min_length=32, max_length=128)
    request_credential: bool = False
    subject_id: str | None = Field(default=None, min_length=1, max_length=128)
    device_id: str = Field(default="", max_length=128)
    ip_address: str = Field(default="", max_length=45)


@router.post("/profile")
def shared_profile(
    body: ProfileRequest, req: Request, app=Depends(application), db=Depends(db_session)
):
    from sqlalchemy import text

    from ..models import User
    from .onboarding import identity_fields

    if not app.can_request_credential:
        raise HTTPException(403, "Application is not authorized for onboarding.")
    db.execute(text("BEGIN IMMEDIATE"))
    flow = (
        db.query(IntegrationFlow)
        .filter_by(
            id=body.flow_id,
            application_id=app.id,
            external_session=body.external_session,
            event="sso",
        )
        .first()
    )
    if (
        not flow
        or flow.expires_at <= now()
        or flow.proof_verified_at
        or flow.decision == "REJECT"
        or flow.risk.get("share_code") != match(body.code)
    ):
        raise HTTPException(403, "Restart sign-in from the connected application.")
    user = db.get(User, flow.user_id)
    session = identity_status.session(db, flow.login_session)
    if (
        not identity_status.authenticated(db, user, session)
        or user.account_status != "Active"
    ):
        raise HTTPException(403, "Sign in again to continue.")
    if body.subject_id is not None:
        if not body.request_credential:
            raise HTTPException(400, "Confirm the profile before selecting an account.")
        # Only the authenticated application can replace its provisional subject.
        # No IdentityLink is created until the holder completes MFA and proof.
        conflicts = db.query(IdentityLink).filter(
            IdentityLink.application_id == app.id,
            (
                (IdentityLink.user_id == user.id)
                & (IdentityLink.subject_id != body.subject_id)
            )
            | (
                (IdentityLink.subject_id == body.subject_id)
                & (IdentityLink.user_id != user.id)
            ),
        )
        if conflicts.first():
            raise HTTPException(409, "Account link does not match this identity.")
        flow.subject_id = body.subject_id
    data = {
        "flow_id": flow.id,
        "external_session": flow.external_session,
        "subject_id": flow.subject_id,
        "profile": identity_fields(user),
        "identity_id": user.id,
    }
    if body.request_credential:
        token = secrets.token_urlsafe(48)
        flow.token_hash = match(token)
        flow.risk = {k: v for k, v in flow.risk.items() if k != "share_code"} | {
            "credential_requested": True,
            "application_context": {
                "device": match(app.id + ":device:" + body.device_id)
                if body.device_id
                else None,
                "network": behavior_security.network(body.ip_address),
            },
        }
        data["holder_token"] = token
        db.commit()
    return signed(app, req.headers["x-verity-nonce"], data)


@router.post("/flows")
def start(body: Start, req: Request, app=Depends(application), db=Depends(db_session)):
    if body.event == "sso" and not app.can_request_credential:
        raise HTTPException(403, "Application is not authorized for onboarding.")
    if (
        db.query(IntegrationFlow)
        .filter(
            IntegrationFlow.application_id == app.id,
            IntegrationFlow.created_at > now() - timedelta(minutes=1),
        )
        .count()
        >= 60
    ):
        raise HTTPException(429, "Application challenge limit reached")
    token = secrets.token_urlsafe(48)
    flow = IntegrationFlow(
        application_id=app.id,
        subject_id=body.subject_id,
        external_session=body.external_session,
        event=body.event,
        token_hash=match(token),
        expires_at=now() + timedelta(minutes=15),
    )
    from ..services.url_analysis import analyze

    flow.risk = {
        "url": analyze(body.website),
        "email_token": match(str(body.identity_email).lower())
        if body.identity_email
        else None,
        "application_context": {
            "device": match(app.id + ":device:" + body.device_id)
            if body.device_id
            else None,
            "network": behavior_security.network(body.ip_address or ""),
            "ip": body.ip_address,
        },
        "login_consent": body.login_consent,
        "login_sample": body.login_sample.model_dump()
        if body.event == "login" and body.login_consent and body.login_sample
        else None,
    }
    db.add(flow)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Session challenge already exists")
    data = service.decision(
        db, flow, "VERIFY", "Complete holder verification in VerityID"
    )
    db.commit()
    return signed(app, req.headers["x-verity-nonce"], data | {"holder_token": token})


@router.post("/status")
def status(
    body: Status, req: Request, app=Depends(application), db=Depends(db_session)
):
    flow = (
        db.query(IntegrationFlow)
        .filter_by(
            id=body.flow_id,
            application_id=app.id,
            external_session=body.external_session,
        )
        .first()
    )
    if not flow or (body.subject_id is not None and flow.subject_id != body.subject_id):
        raise HTTPException(404, "Verification session not found")
    result = service.check(db, flow)
    if (
        body.consent is not None
        and not body.sample
        and flow.user_id
        and result["decision"] == "ALLOW"
    ):
        from ..models import User

        db.get(User, flow.user_id).behavioral_consent = body.consent
        flow.risk = flow.risk | {"session_consent": body.consent}
    if body.sample and body.consent and flow.user_id and result["decision"] == "ALLOW":
        from ..models import User

        user = db.get(User, flow.user_id)
        if user.behavioral_consent and flow.risk.get("session_consent"):
            from datetime import datetime

            last = flow.risk.get("last_behavior_sample")
            if last and datetime.fromisoformat(last) > now() - timedelta(seconds=60):
                raise HTTPException(
                    429, "Behavioral checks are limited to once per minute"
                )
            device = (
                match(app.id + ":device:" + body.device_id) if body.device_id else None
            )
            previous = flow.risk.get("application_context") or {
                "device": device,
                "network": behavior_security.network(body.ip_address or ""),
            }
            network = behavior_security.network(body.ip_address or "")
            context = {
                "device_change": int(
                    bool(previous.get("device") and device)
                    and previous["device"] != device
                ),
                "location_change": int(
                    bool(previous.get("network") and network)
                    and previous["network"] != network
                ),
                "hour": now().hour + now().minute / 60,
            }
            flow.risk = flow.risk | {
                "application_context": previous,
                "last_behavior_sample": now().isoformat(),
            }
            prediction = behavior_security.assess(
                db,
                user,
                db.query(Login).filter_by(session_id=flow.login_session).one(),
                body.sample.model_dump(),
                application_context=context,
            )
            db.add(
                IntegrationEvent(
                    application_id=app.id,
                    flow_id=flow.id,
                    event_type="behavior.assessed",
                    delivery="Recorded",
                    details={"assessment": prediction.id},
                )
            )
            flow.risk = flow.risk | {
                "behavior": {
                    "status": prediction.prediction_status,
                    "risk": prediction.risk_level,
                    "score": prediction.risk_score,
                }
            }
            from ..models import Alert
            from ..services.application_activity import learn, notify

            if prediction.prediction_status == "Model unavailable":
                db.commit()
                raise HTTPException(
                    503, "Behavioral monitoring temporarily unavailable."
                )
            learn(
                db,
                user,
                db.query(Login).filter_by(session_id=flow.login_session).one(),
                body.sample.model_dump(),
                prediction,
            )
            result["risk"] = service.public_risk(flow)
            if prediction.risk_level in ("Medium", "High"):
                flow.risk = flow.risk | {"restricted_at": now().isoformat()}
                notify(
                    db,
                    flow,
                    "Unusual account activity",
                    "We noticed a change in activity. Was this you? Additional sign-in verification may be required.",
                    prediction.risk_level,
                    "Isolation Forest",
                    db.get(Alert, prediction.alert_id),
                )
                result = service.decision(
                    db,
                    flow,
                    "REJECT" if prediction.risk_level == "High" else "VERIFY",
                    "Additional authentication required by behavioral assessment",
                )
    if (
        result["decision"] == "ALLOW"
        and flow.event in ("sso", "register")
        and body.subject_id is None
        and app.can_request_credential
    ):
        from ..models import User

        user = db.get(User, flow.user_id)
        result["profile"] = {"full_name": user.full_name, "email": user.email}
    db.commit()
    return signed(app, req.headers["x-verity-nonce"], result)


class Activity(Status):
    action: Literal["Post", "Comment", "Like", "Unlike"] = "Post"
    content: str = Field(max_length=500)
    recent_posts: int = Field(default=0, ge=0, le=100000)


@router.post("/activity")
def activity(
    body: Activity, req: Request, app=Depends(application), db=Depends(db_session)
):
    from ..services.application_activity import notify
    from ..services.content_security import inspect_content

    flow = (
        db.query(IntegrationFlow)
        .filter_by(
            id=body.flow_id,
            application_id=app.id,
            external_session=body.external_session,
        )
        .first()
    )
    if not flow or flow.subject_id != body.subject_id or not flow.user_id:
        raise HTTPException(404, "Session not found")
    result = service.check(db, flow)
    if result["decision"] != "ALLOW":
        return signed(app, req.headers["x-verity-nonce"], result)
    assessment = inspect_content(body.content, body.recent_posts)
    db.add(
        IntegrationEvent(
            application_id=app.id,
            flow_id=flow.id,
            event_type="activity." + body.action,
            delivery="Recorded",
            details={
                "risk": assessment["risk"],
                "result": ", ".join(assessment["flags"]) or "No content flags",
            },
        )
    )
    if assessment["flags"]:
        notify(
            db,
            flow,
            "Review this activity",
            "; ".join(assessment["flags"])
            + ". This is a warning, not a confirmed fraud finding.",
            assessment["risk"],
            "Content rules",
        )
        if assessment["risk"] == "High":
            flow.risk = flow.risk | {"restricted_at": now().isoformat()}
            result = service.decision(
                db,
                flow,
                "REJECT",
                "This session is restricted. Sign in again to verify ownership.",
            )
    db.commit()
    return signed(
        app, req.headers["x-verity-nonce"], result | {"content_assessment": assessment}
    )


class Feedback(Status):
    alert_id: int
    belongs_to_me: bool


@router.post("/activity/feedback")
def feedback(
    body: Feedback, req: Request, app=Depends(application), db=Depends(db_session)
):
    from ..models import Alert, Notice

    flow = (
        db.query(IntegrationFlow)
        .filter_by(
            id=body.flow_id,
            application_id=app.id,
            subject_id=body.subject_id,
            external_session=body.external_session,
        )
        .first()
    )
    alert = db.get(Alert, body.alert_id)
    if (
        not flow
        or not alert
        or alert.user_id != flow.user_id
        or not any(
            event.details.get("alert_id") == alert.id
            for event in db.query(IntegrationEvent).filter_by(
                application_id=app.id, flow_id=flow.id, event_type="security.alert"
            )
        )
    ):
        raise HTTPException(404, "Alert not found")
    if alert.status == "Owner denied" and body.belongs_to_me:
        raise HTTPException(409, "This alert has already been denied.")
    # An owner response records evidence, but never overrides MFA/proof or restrictions.
    alert.status = "Owner confirmed" if body.belongs_to_me else "Owner denied"
    if not body.belongs_to_me:
        flow.risk = flow.risk | {"restricted_at": now().isoformat()}
        service.decision(
            db,
            flow,
            "REJECT",
            "Owner reported unauthorized activity; verify ownership again",
        )
        if flow.event == "login_alert":
            from ..models import AuthenticationChallenge

            db.query(Login).filter_by(
                session_id=flow.login_session, user_id=flow.user_id
            ).update({"revoked": True})
            db.query(AuthenticationChallenge).filter_by(
                session_id=flow.login_session, status="Pending"
            ).update({"status": "Cancelled"})
    db.add(
        Notice(
            user_id=flow.user_id,
            title="Activity response received",
            message="Owner confirmed this activity."
            if body.belongs_to_me
            else "Owner denied this activity. The reported session is restricted.",
        )
    )
    db.commit()
    return signed(
        app,
        req.headers["x-verity-nonce"],
        {
            "subject_id": flow.subject_id,
            "external_session": flow.external_session,
            "message": "Response recorded. Use secure sign-in to restore a restricted session.",
        },
    )


class Holder(Input):
    token: str = Field(min_length=32, max_length=128)


@router.post("/holder/context")
def context(body: Holder, db=Depends(db_session)):
    flow = db.query(IntegrationFlow).filter_by(token_hash=match(body.token)).first()
    if not flow or flow.expires_at <= now():
        raise HTTPException(410, "Application request expired")
    app = db.get(ConnectedApplication, flow.application_id)
    if not app.active:
        raise HTTPException(403, "Application disabled")
    return {
        "application": app.name,
        "event": flow.event,
        "origin": app.origin,
        "subject_id": flow.subject_id,
        "decision": flow.decision,
        "expires_at": flow.expires_at,
    }


class HolderProof(VerifyInput):
    token: str = Field(min_length=32, max_length=128)


def check_proof_permission(db, app):
    verifier = db.get(ZKApplication, app.id)
    if verifier and (
        not verifier.active
        or verifier.audience != app.origin
        or "verified_identity" not in verifier.allowed_claims
    ):
        raise HTTPException(403, "Identity proofs are disabled for this application")
    return verifier


@router.post("/holder/challenge")
def holder_challenge(
    body: Holder, req: Request, user=Depends(current), db=Depends(db_session)
):
    flow = db.query(IntegrationFlow).filter_by(token_hash=match(body.token)).first()
    if not flow or flow.expires_at <= now() or flow.proof_verified_at:
        raise HTTPException(409, "Request expired or already used")
    app = db.get(ConnectedApplication, flow.application_id)
    if not app.active or user.role != "User":
        raise HTTPException(403, "A verified personal identity is required")
    from .onboarding import require_accepted

    require_accepted(db, flow, user, req.state.session_id)
    status = identity_status.summary(db, user, req.state.session_id)
    if status["account_access_status"] != "ALLOWED":
        raise HTTPException(403, "Complete Identity Status verification first")
    if flow.user_id and flow.user_id != user.id:
        raise HTTPException(403, "Request belongs to another holder")
    security = identity_status.session(db, req.state.session_id)
    credential = db.get(Credential, security.identity_credential_id)
    if not check_proof_permission(db, app):
        db.add(
            ZKApplication(
                application_id=app.id,
                name=app.name,
                audience=app.origin,
                allowed_claims=["verified_identity"],
            )
        )
        db.flush()
    if flow.proof_id:
        row = db.get(ProofChallenge, flow.proof_id)
        if row.challenge_status == "Pending" and row.expires_at > now():
            return zk.challenge_data(row, credential) | {
                "credential_reference": credential.credential_reference
            }
        raise HTTPException(409, "Challenge expired. Restart application sign-in.")
    row = ProofChallenge(
        challenge_reference=secrets.token_hex(24),
        application_id=app.id,
        user_id=user.id,
        credential_id=credential.id,
        requested_claim="verified_identity",
        nonce=zk.scalar(),
        audience=app.origin,
        application_context=zk.context(app.id + "|" + app.origin),
        session_context=zk.context(flow.external_session + "|" + flow.id),
        verification_session_reference=secrets.token_hex(24),
        authentication_session=req.state.session_id,
        circuit_version=zk.VERSION,
        expires_at=min(flow.expires_at, now() + timedelta(minutes=5)),
    )
    db.add(row)
    db.flush()
    flow.user_id = user.id
    flow.proof_id = row.id
    flow.credential_id = credential.id
    db.commit()
    return zk.challenge_data(row, credential) | {
        "credential_reference": credential.credential_reference
    }


@router.post("/holder/approve")
def approve(
    body: HolderProof, req: Request, user=Depends(current), db=Depends(db_session)
):
    flow = db.query(IntegrationFlow).filter_by(token_hash=match(body.token)).first()
    if not flow or flow.expires_at <= now() or flow.proof_verified_at:
        raise HTTPException(409, "Request expired or already used")
    app = db.get(ConnectedApplication, flow.application_id)
    if not app.active or user.role != "User":
        raise HTTPException(403, "A verified personal identity is required")
    from .onboarding import require_accepted

    require_accepted(db, flow, user, req.state.session_id)
    if not check_proof_permission(db, app):
        raise HTTPException(403, "Application proof registration missing")
    status = identity_status.summary(db, user, req.state.session_id)
    if status["account_access_status"] != "ALLOWED":
        raise HTTPException(
            403, "Complete Identity Status verification before connecting this account"
        )
    link = (
        db.query(IdentityLink)
        .filter_by(application_id=app.id, subject_id=flow.subject_id)
        .first()
    )
    if link and link.user_id != user.id:
        raise HTTPException(
            403, "This application account is already bound to a different identity"
        )
    challenge = db.get(ProofChallenge, flow.proof_id) if flow.proof_id else None
    if (
        not challenge
        or challenge.authentication_session != req.state.session_id
        or challenge.user_id != user.id
        or challenge.challenge_reference != body.challenge_reference
    ):
        raise HTTPException(
            403, "Application challenge does not match this holder session"
        )
    existing = (
        db.query(IdentityLink).filter_by(application_id=app.id, user_id=user.id).first()
    )
    if existing and existing.subject_id != flow.subject_id:
        raise HTTPException(
            409,
            "Another sign-in was completed. Restart from the connected application.",
        )
    outcome, _ = zk.verify(
        db,
        challenge,
        db.get(Credential, challenge.credential_id),
        body.model_dump(),
        commit=False,
    )
    if not outcome["claim_verified"]:
        if outcome["verification_status"] not in (
            "Verification Unavailable",
            "Challenge Expired",
        ):
            from ..services.application_activity import failed_proof

            failed_proof(db, user, flow=flow)
        db.commit()
        raise HTTPException(
            503
            if outcome["verification_status"] == "Verification Unavailable"
            else 422,
            outcome["verification_status"],
        )
    if not link:
        db.add(
            IdentityLink(
                application_id=app.id, subject_id=flow.subject_id, user_id=user.id
            )
        )
    session = identity_status.session(db, req.state.session_id)
    flow.user_id = user.id
    flow.login_session = req.state.session_id
    flow.credential_id = session.identity_credential_id
    flow.proof_verified_at = now()
    flow.expires_at = min(session.expires_at, session.identity_valid_until)
    prediction = (
        db.query(FraudPrediction)
        .filter_by(user_id=user.id, id=flow.risk["prediction_id"])
        .order_by(FraudPrediction.id.desc())
        .first()
    )
    behavior = (
        db.query(BehavioralPrediction)
        .filter_by(user_id=user.id, session_id=flow.login_session)
        .order_by(BehavioralPrediction.id.desc())
        .first()
    )
    flow.risk = flow.risk | {
        "identity": {
            "status": prediction.prediction_status,
            "model": prediction.model_version,
            "risk": prediction.risk_level,
            "score": prediction.risk_score,
        }
        if prediction
        else {"status": "Not assessed"},
        "behavior": {
            "status": behavior.prediction_status,
            "risk": behavior.risk_level,
            "score": behavior.risk_score,
        }
        if behavior
        else {"status": "Not assessed"},
    }
    result = service.check(db, flow)
    if (
        result["decision"] == "ALLOW"
        and flow.risk.get("login_sample")
        and user.behavioral_consent
    ):
        from ..services.application_activity import learn

        assessed = db.get(BehavioralPrediction, flow.risk["login_assessment"])
        learn(
            db,
            user,
            db.query(Login).filter_by(session_id=flow.login_session).one(),
            flow.risk["login_sample"],
            assessed,
        )
    flow.risk = {k: v for k, v in flow.risk.items() if k != "login_sample"}
    db.commit()
    return result


@router.get("/applications")
def my_applications(user=Depends(current), db=Depends(db_session)):
    return [
        {
            "name": a.name,
            "origin": a.origin,
            "active": a.active,
            "connected_at": link.created_at,
        }
        for a, link in db.query(ConnectedApplication, IdentityLink)
        .join(IdentityLink, IdentityLink.application_id == ConnectedApplication.id)
        .filter(IdentityLink.user_id == user.id)
    ]


@router.get("/admin/overview")
def overview(actor=Depends(admin), db=Depends(db_session)):
    return {
        "applications": [
            {"id": a.id, "name": a.name, "origin": a.origin, "active": a.active}
            for a in db.query(ConnectedApplication)
        ],
        "verifications": [
            {
                "id": f.id,
                "subject_id": f.subject_id,
                "user_id": f.user_id,
                "decision": f.decision,
                "reason": f.reason,
                "risk": service.public_risk(f),
                "credential_id": f.credential_id,
                "created_at": f.created_at,
            }
            for f in db.query(IntegrationFlow)
            .order_by(IntegrationFlow.created_at.desc())
            .limit(100)
        ],
        "events": [
            {
                "id": e.id,
                "type": e.event_type,
                "delivery": e.delivery,
                "attempts": e.attempts,
                "created_at": e.created_at,
            }
            for e in db.query(IntegrationEvent)
            .filter(IntegrationEvent.delivery != "Recorded")
            .order_by(IntegrationEvent.created_at.desc())
            .limit(100)
        ],
    }


class ApplicationConfig(Input):
    name: str = Field(min_length=2, max_length=80, pattern=r"\S")
    origin: str = Field(min_length=8, max_length=255)


class ApplicationState(Input):
    active: bool


@router.post("/admin/applications", status_code=201)
def create_application(
    body: ApplicationConfig, actor=Depends(sensitive), db=Depends(db_session)
):
    import re
    from urllib.parse import urlsplit

    from ..models import Audit
    from ..security import encrypt

    origin = body.origin.strip().rstrip("/").lower()
    try:
        parts = urlsplit(service.valid_url(origin))
        if (
            not re.fullmatch(r"https?://(?:[a-z0-9.-]+|\[::1\])(?::[0-9]+)?", origin)
            or parts.port == 0
            or parts.hostname in ("0.0.0.0", "::")
        ):
            raise ValueError()
    except ValueError:
        raise HTTPException(
            422, "Enter an HTTPS origin or a local loopback HTTP origin without a path."
        )
    if db.query(ConnectedApplication).filter_by(origin=origin).first():
        raise HTTPException(409, "This application origin is already registered.")
    secret = secrets.token_urlsafe(48)
    app = ConnectedApplication(
        name=body.name.strip(),
        origin=origin,
        webhook_url=origin + "/api/verity/webhook",
        encrypted_secret=encrypt(secret),
        can_request_credential=True,
    )
    db.add(app)
    db.flush()
    db.add(
        Audit(
            admin_id=actor.id,
            action="Registered application",
            description=app.id + " " + origin,
        )
    )
    db.commit()
    return {"application_id": app.id, "secret": secret, "webhook_url": app.webhook_url}


@router.put("/admin/applications/{ident}")
def update_application(
    ident: str, body: ApplicationState, actor=Depends(sensitive), db=Depends(db_session)
):
    from ..models import Audit

    app = db.get(ConnectedApplication, ident)
    if not app:
        raise HTTPException(404, "Application not found")
    app.active = body.active
    if not app.active:
        for flow in (
            db.query(IntegrationFlow)
            .filter_by(application_id=ident)
            .filter(IntegrationFlow.decision != "REJECT")
        ):
            flow.expires_at = now()
            service.decision(db, flow, "REJECT", "Application disabled")
    db.add(
        Audit(
            admin_id=actor.id,
            action="Enabled application" if app.active else "Disabled application",
            description=app.id,
        )
    )
    db.commit()
    return {"active": app.active}
