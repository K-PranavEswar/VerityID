"""Guided application onboarding using existing authentication, ML and credential services."""

import logging
import secrets
from datetime import datetime, timedelta
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field
from sqlalchemy import text

from ..database import db_session, now
from ..models import (
    BlockchainTransaction,
    ConnectedApplication,
    Credential,
    FraudPrediction,
    Identity,
    IdentityLink,
    IntegrationFlow,
    User,
    ZKIssuance,
)
from ..schemas import Input
from ..security import current, decrypt, match
from ..services import fraud_detection, identity_status, integration_service
from ..services.blockchain_service import Registry, Unavailable
from ..services.mfa_enrollment import unlocked
from ..services.session_auth import mfa
from . import zk

router = APIRouter(prefix="/api/integration/onboarding", tags=["Guided verification"])


class RequestBody(Input):
    token: str = Field(min_length=32, max_length=128)
    confirmed: bool = False


def flow_for(db, token, user):
    flow = db.query(IntegrationFlow).filter_by(token_hash=match(token)).first()
    if (
        not flow
        or flow.expires_at <= now()
        or flow.proof_verified_at
        or flow.decision == "REJECT"
    ):
        raise HTTPException(
            409, "This request expired. Start again from the connected application."
        )
    app = db.get(ConnectedApplication, flow.application_id)
    if not app or not app.active or user.role != "User":
        raise HTTPException(403, "Personal account required")
    if flow.event == "sso" and not app.can_request_credential:
        raise HTTPException(403, "Application cannot request identity credentials.")
    if flow.event == "register" and (
        not app.can_request_credential
        or not flow.risk.get("email_token")
        or flow.risk["email_token"] != match(user.email.lower())
    ):
        raise HTTPException(
            403,
            "Sign in with the registered VerityID email you entered in the application.",
        )
    if (
        flow.event in ("login", "reverify")
        and not db.query(IdentityLink)
        .filter_by(application_id=app.id, subject_id=flow.subject_id, user_id=user.id)
        .first()
    ):
        raise HTTPException(
            403, "This account is not linked to your VerityID identity. Register first."
        )
    if flow.user_id and flow.user_id != user.id:
        raise HTTPException(403, "This request belongs to a different account")
    if (
        user.account_status != "Active"
        or user.verification_status == "Rejected"
        or user.identity_review_required
    ):
        raise HTTPException(403, "Account requires secure review")
    return flow, app


def identity_fields(user):
    return {
        "full_name": user.full_name,
        "email": user.email,
        "phone": user.phone,
        "date_of_birth": decrypt(user.identity.date_of_birth),
        "address": decrypt(user.identity.address),
    }


def require_accepted(db, flow, user, sid):
    session = identity_status.session(db, sid)
    if (
        flow.login_session != sid
        or flow.user_id != user.id
        or not flow.risk.get("registration_accepted")
        or user.verification_status != "Verified"
        or not identity_status.authenticated(db, user, session)
        or not enrolled(mfa(db, user))
        or session.authentication_level not in ("MFA", "Recovery")
        or (flow.event == "sso" and not flow.risk.get("credential_requested"))
        or not session.mfa_verified_at
        or session.mfa_verified_at < fresh_after(db, flow, user)
    ):
        raise HTTPException(403, "Confirm account ownership again in VerityID.")


def enrolled(settings):
    return bool(settings and settings.enabled and settings.encrypted_totp_secret)


def fresh_after(db, flow, user):
    restricted = [
        datetime.fromisoformat(f.risk["restricted_at"])
        for f in db.query(IntegrationFlow).filter_by(
            application_id=flow.application_id, user_id=user.id
        )
        if f.risk.get("restricted_at")
    ]
    return max([now() - timedelta(minutes=10), *restricted])


def conflicting_identity(db, user):
    for other in (
        db.query(Identity)
        .join(User, User.id == Identity.user_id)
        .filter(
            Identity.identity_matching_token == user.identity.identity_matching_token,
            Identity.user_id != user.id,
            User.verification_status == "Verified",
        )
    ):
        if (
            decrypt(other.date_of_birth) != decrypt(user.identity.date_of_birth)
            and other.owner.full_name.casefold().strip()
            != user.full_name.casefold().strip()
        ):
            return True
    return False


@router.post("/prepare")
def prepare(
    body: RequestBody, req: Request, user=Depends(current), db=Depends(db_session)
):
    flow, app = flow_for(db, body.token, user)
    if not user.identity:
        raise HTTPException(409, "Complete your identity profile first")
    if flow.login_session and flow.login_session != req.state.session_id:
        raise HTTPException(
            403, "Please restart sign-in from the connected application."
        )
    if flow.event != "sso" and user.verification_status != "Verified":
        raise HTTPException(
            403, "Complete VerityID registration and identity approval first."
        )
    if flow.event == "register" and not body.confirmed and not flow.user_id:
        return {
            "profile": {"full_name": user.full_name, "email": user.email},
            "application": app.name,
            "stage": "confirm",
        }
    if (
        flow.event == "sso"
        and not body.confirmed
        and not flow.risk.get("credential_requested")
    ):
        return {
            "profile": identity_fields(user),
            "application": app.name,
            "stage": "confirm",
        }
    session = identity_status.session(db, req.state.session_id)
    if not identity_status.authenticated(db, user, session):
        raise HTTPException(403, "Complete sign-in authentication first")
    existing_link = (
        db.query(IdentityLink).filter_by(application_id=app.id, user_id=user.id).first()
    )
    if (
        flow.event in ("sso", "register")
        and not flow.risk.get("credential_requested")
        and existing_link
    ):
        flow.subject_id = existing_link.subject_id
    elif existing_link and flow.subject_id != existing_link.subject_id:
        raise HTTPException(409, "This identity already has a linked account.")
    flow.user_id = user.id
    flow.login_session = req.state.session_id
    if flow.event == "sso" and not flow.risk.get("credential_requested"):
        code = secrets.token_urlsafe(48)
        flow.risk = flow.risk | {"share_code": match(code)}
        db.commit()
        return {"stage": "share", "code": code, "origin": app.origin}
    try:
        prediction = (
            db.get(FraudPrediction, flow.risk["prediction_id"])
            if flow.risk.get("prediction_id")
            else None
        )
        if not prediction or prediction.prediction_status != "Scored":
            prediction = fraud_detection.assess(db, user.id, flow)
    except Exception:
        db.rollback()
        raise HTTPException(
            503, "Identity analysis is temporarily unavailable; try again"
        )
    flow.risk = flow.risk | {
        "prediction_id": prediction.id,
        "identity": {
            "status": prediction.prediction_status,
            "risk": prediction.risk_level,
            "score": prediction.risk_score,
            "model": prediction.model_version,
        },
    }
    if prediction.prediction_status != "Scored":
        db.commit()
        raise HTTPException(
            503,
            "Identity model unavailable or profile incomplete. No fraud conclusion was made.",
        )
    if prediction.review_status == "Confirmed fraud" or conflicting_identity(db, user):
        reason = "Identity number, name and birth date conflict with an existing verified record. Contact support for review."
        if prediction.review_status == "Confirmed fraud":
            reason = "This registration was declined after review."
        if not prediction.alert_id:
            from ..models import Alert

            alert = Alert(
                user_id=user.id,
                alert_type="Registration declined",
                description=reason,
                risk_level="High",
                alert_source="Identity checks",
            )
            db.add(alert)
            db.flush()
            prediction.alert_id = alert.id
        integration_service.decision(db, flow, "REJECT", reason)
        db.commit()
        return {"stage": "rejected", "message": reason}
    if (
        prediction.risk_level == "High"
        and user.verification_status != "Verified"
        and prediction.review_status not in ("Resolved", "False positive")
    ):
        db.commit()
        return {
            "stage": "review",
            "message": "Some identity relationships need review. Your account has not been labelled fraudulent.",
        }
    if (
        prediction.risk_level == "High"
        and prediction.alert_id
        and not flow.risk.get("relationship_alert")
    ):
        from ..models import Alert
        from ..services.application_activity import notify

        notify(
            db,
            flow,
            "Identity review",
            "Some account relationships need review. Was this you?",
            "Medium",
            "GraphSAGE",
            db.get(Alert, prediction.alert_id),
        )
        flow.risk = flow.risk | {
            "relationship_alert": prediction.alert_id,
            "restricted_at": now().isoformat(),
        }
    if flow.event == "login" and not flow.risk.get("login_assessment"):
        from ..services.application_activity import assess_login

        outcome = assess_login(db, user, flow)
        if outcome:
            db.commit()
            return outcome
    settings = mfa(db, user)
    has_factor = enrolled(settings)
    if (
        not has_factor
        or session.authentication_level not in ("MFA", "Recovery")
        or not session.mfa_verified_at
        or session.mfa_verified_at < fresh_after(db, flow, user)
    ):
        if settings:
            unlocked(settings)
        db.commit()
        return {
            "stage": "mfa",
            "mfa_action": "verify" if has_factor else "enroll",
            "message": (
                "Confirm this sign-in with your existing authenticator."
                if has_factor
                else "Set up an authenticator to protect your credential."
            ),
        }
    if user.verification_status == "Pending":
        user.verification_status = "Verified"
        user.identity.verification_status = "Verified"
        user.identity.verified_at = now()
    flow.risk = flow.risk | {"registration_accepted": True}
    flow.mfa_verified_at = session.mfa_verified_at
    db.commit()
    # Approval is durable even when the registry is down. After that commit
    # reacquire the SQLite writer lock before checking or creating an offer.
    db.execute(text("BEGIN IMMEDIATE"))
    db.expire_all()
    flow, app = flow_for(db, body.token, user)
    require_accepted(db, flow, user, req.state.session_id)
    try:
        registry = Registry()
        credential = (
            db.query(Credential)
            .filter_by(
                user_id=user.id,
                schema_version=2,
                deployment_id=registry.meta["deployment_id"],
            )
            .order_by(Credential.generation.desc())
            .first()
        )
        if credential:
            if (
                not credential.proof_binding_verified_at
                or not credential.credential_commitment
            ):
                raise HTTPException(
                    409,
                    "Issuer binding is incomplete. Contact the issuer for recovery.",
                )
            tx = (
                db.query(BlockchainTransaction)
                .filter_by(credential_id=credential.id, transaction_type="Issue")
                .order_by(BlockchainTransaction.id.desc())
                .first()
            )
            if tx and tx.transaction_status in ("Prepared", "Pending"):
                return {
                    "stage": "processing",
                    "message": "Waiting for the registry to confirm your credential.",
                }
            state = identity_status.live_status(credential)
            if state == "Valid":
                return {
                    "stage": "verify",
                    "credential_reference": credential.credential_reference,
                }
            if state == "Verification Unavailable":
                raise Unavailable("Registry unavailable")
            raise HTTPException(
                409,
                "Credential is not currently active. Contact the issuer for secure recovery.",
            )
        if flow.event != "sso":
            from .zk import personal

            return personal(req, user, db)
        # Only resume a bound request from this application and holder session.
        existing = (
            db.query(ZKIssuance)
            .join(IntegrationFlow, IntegrationFlow.issuance_id == ZKIssuance.id)
            .filter(
                IntegrationFlow.application_id == app.id,
                IntegrationFlow.event == "sso",
                IntegrationFlow.user_id == user.id,
                IntegrationFlow.login_session == req.state.session_id,
                IntegrationFlow.decision != "REJECT",
                ZKIssuance.user_id == user.id,
                ZKIssuance.authentication_session == req.state.session_id,
                ZKIssuance.status.in_(["Pending proof", "Awaiting approval"]),
                ZKIssuance.expires_at > now(),
            )
            .order_by(
                (ZKIssuance.status == "Awaiting approval").desc(), ZKIssuance.id.desc()
            )
            .first()
        )
        if existing:
            flow.issuance_id = existing.id
        # An unsubmitted challenge contains no holder witness or commitment.
        # Supersede duplicates left by interrupted setup only after fresh MFA.
        unbound = db.query(ZKIssuance).filter(
            ZKIssuance.user_id == user.id,
            ZKIssuance.status == "Pending proof",
            ZKIssuance.credential_commitment.is_(None),
            ZKIssuance.credential_id.is_(None),
            ZKIssuance.attempts == 0,
            ~ZKIssuance.id.in_(
                db.query(IntegrationFlow.issuance_id).filter(
                    IntegrationFlow.application_id != app.id,
                    IntegrationFlow.issuance_id.isnot(None),
                )
            ),
        )
        if existing:
            unbound = unbound.filter(ZKIssuance.id != existing.id)
        unbound.update({"status": "Cancelled"}, synchronize_session=False)
        if existing:
            if existing.status == "Awaiting approval":
                db.commit()
                return {
                    "stage": "resume",
                    "credential_reference": existing.credential_reference,
                }
            offer = zk.resume(existing.reference, req, user, db)
            db.commit()
        else:
            offer = zk.create_offer(req, user, db, flow)
        return {"stage": "issue", "offer": offer}
    except Unavailable as exc:
        logging.getLogger(__name__).warning(
            "Registry check failed during onboarding: %s", exc
        )
        raise HTTPException(
            503,
            "The credential registry is unavailable. Your approval is saved. Retry verification when the registry is online.",
            headers={"Retry-After": "5"},
        ) from exc


class Binding(zk.ProofInput):
    token: str = Field(min_length=32, max_length=128)


@router.post("/issue")
def issue(
    body: Binding | RequestBody,
    req: Request,
    user=Depends(current),
    db=Depends(db_session),
):
    flow, app = flow_for(db, body.token, user)
    zk.own_mfa(req, user, db)
    require_accepted(db, flow, user, req.state.session_id)
    if flow.event != "sso" or not flow.issuance_id:
        raise HTTPException(403, "Complete identity confirmation first")
    enrollment = db.get(ZKIssuance, flow.issuance_id)
    if (
        enrollment.user_id != user.id
        or enrollment.authentication_session != req.state.session_id
    ):
        raise HTTPException(403, "Enrollment session mismatch")
    if enrollment.status == "Pending proof":
        if not isinstance(body, Binding):
            raise HTTPException(409, "Complete the credential binding proof first.")
        zk.bind_holder(
            enrollment.reference,
            zk.ProofInput(**body.model_dump(exclude={"token"})),
            req,
            user,
            db,
            issuing=True,
        )
    # The registered application's accepted issuance request is executed by the issuer;
    # the application never receives the blockchain private key or private holder witness.
    return zk.issue_bound_credential(
        enrollment.id,
        zk.Approval(
            request_id=uuid4(),
            confirmed=True,
            reason="Accepted registration requested by " + app.name,
            valid_days=365,
        ),
        user,
        db,
    )
