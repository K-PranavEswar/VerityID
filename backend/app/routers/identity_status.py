import secrets
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field
from sqlalchemy.orm import Session

from ..database import db_session, now
from ..models import (
    Audit,
    Credential,
    IdentityStatusCheck,
    Login,
    Notice,
    ProofChallenge,
    SessionSecurity,
    User,
    ZKApplication,
)
from ..schemas import Input
from ..security import admin, current
from ..services import identity_status as identity
from ..services import zk_service as zk
from ..services.blockchain_service import Registry, Unavailable
from ..services.records import fields, member
from .credentials import sensitive
from .zk import VerifyInput

router = APIRouter(prefix="/api", tags=["Identity access"])
DB = Depends(db_session)


class CheckRequest(Input):
    credential_reference: str | None = Field(None, pattern=r"^0x[0-9a-fA-F]{64}$")


class Review(Input):
    user_id: str = Field(min_length=1, max_length=100)
    action: Literal["request_verification", "restore", "restrict"]
    reason: str = Field(min_length=8, max_length=1000)


def serialized(row):
    return fields(
        row,
        "id credential_id proof_verification_id zkp_result blockchain_status final_decision account_access_status decision_reason check_source checked_at",
    )


@router.get("/identity/status")
def status(req: Request, user=Depends(current), db: Session = DB):
    return identity.summary(db, user, req.state.session_id)


@router.get("/identity/status/history")
def history(page: int = 1, user=Depends(current), db: Session = DB):
    if page < 1:
        raise HTTPException(422, "Invalid page")
    query = db.query(IdentityStatusCheck).filter_by(user_id=user.id)
    return {
        "total": query.count(),
        "records": [
            serialized(r)
            for r in query.order_by(IdentityStatusCheck.id.desc())
            .offset((page - 1) * 20)
            .limit(20)
        ],
    }


def make_challenge(db, user, sid, body):
    recent_failures = (
        db.query(IdentityStatusCheck)
        .filter(
            IdentityStatusCheck.user_id == user.id,
            IdentityStatusCheck.check_source == "Challenge",
            IdentityStatusCheck.checked_at > now() - timedelta(minutes=1),
        )
        .count()
    )
    if recent_failures >= 10:
        raise HTTPException(429, "Identity request limit reached; retry in one minute")
    if user.verification_status != "Verified":
        identity.record(
            db,
            user,
            sid,
            "PENDING",
            "Administrator identity approval is required before holder verification",
            source="Challenge",
        )
        db.commit()
        return {"status": identity.summary(db, user, sid, False)}
    count = (
        db.query(ProofChallenge)
        .filter(
            ProofChallenge.application_id == identity.APPLICATION,
            ProofChallenge.user_id == user.id,
            ProofChallenge.created_at > now() - timedelta(minutes=1),
        )
        .count()
    )
    if count >= 10:
        raise HTTPException(429, "At most ten identity challenges per minute")
    credential = None
    try:
        registry = Registry()
        query = db.query(Credential).filter_by(
            user_id=user.id,
            schema_version=2,
            deployment_id=registry.meta["deployment_id"],
        )
        if body.credential_reference:
            query = query.filter_by(
                credential_reference=body.credential_reference.lower()
            )
        credential = query.order_by(
            Credential.generation.desc(), Credential.id.desc()
        ).first()
        if not credential or not credential.proof_binding_verified_at:
            identity.record(
                db,
                user,
                sid,
                "PENDING",
                "A verified holder credential is required. Continue secure credential setup.",
                source="Challenge",
            )
            db.commit()
            return {"status": identity.summary(db, user, sid, False)}
        zk.artifacts(db, "credential_ownership")
        app = db.get(ZKApplication, identity.APPLICATION)
        if not app or not app.active or app.audience != identity.AUDIENCE:
            raise Unavailable("Account verification application is unavailable")
        # Each new request supersedes pending requests for this session only.
        db.query(ProofChallenge).filter_by(
            user_id=user.id,
            application_id=identity.APPLICATION,
            authentication_session=sid,
            challenge_status="Pending",
        ).update({"challenge_status": "Cancelled"})
        row = ProofChallenge(
            challenge_reference=secrets.token_hex(24),
            application_id=identity.APPLICATION,
            user_id=user.id,
            credential_id=credential.id,
            requested_claim="verified_identity",
            nonce=zk.scalar(),
            audience=identity.AUDIENCE,
            application_context=zk.context(
                identity.APPLICATION + "|" + identity.AUDIENCE
            ),
            session_context=zk.scalar(),
            verification_session_reference=secrets.token_hex(24),
            authentication_session=sid,
            circuit_version=zk.VERSION,
            expires_at=now() + timedelta(minutes=5),
        )
        db.add(row)
        db.commit()
        return {
            "challenge": zk.challenge_data(row, credential),
            "credential_reference": credential.credential_reference,
            "purpose": "Verify possession of your approved identity credential to authorize this VerityID session",
        }
    except Exception as exc:
        # Missing infrastructure never becomes a fraud finding or an ALLOWED decision.
        if isinstance(exc, HTTPException):
            raise
        db.rollback()
        identity.record(
            db,
            user,
            sid,
            "PENDING",
            "Verification service is temporarily unavailable; try again",
            blockchain="Verification Unavailable",
            credential=credential,
            source="Challenge",
        )
        db.commit()
        return {"status": identity.summary(db, user, sid, False)}


@router.post("/identity/status/check")
def check(
    body: VerifyInput | CheckRequest,
    req: Request,
    user=Depends(current),
    db: Session = DB,
):
    sid = req.state.session_id
    if user.role != "User":
        raise HTTPException(403, "Holder access checks apply to user accounts")
    if isinstance(body, CheckRequest):
        return make_challenge(db, user, sid, body)
    challenge = (
        db.query(ProofChallenge)
        .filter_by(
            challenge_reference=body.challenge_reference,
            application_id=identity.APPLICATION,
            user_id=user.id,
            authentication_session=sid,
        )
        .first()
    )
    if not challenge:
        # A request for someone else's challenge must not mutate that account.
        raise HTTPException(404, "Current-session identity challenge was not found")
    if (
        challenge.audience != identity.AUDIENCE
        or challenge.requested_claim != "verified_identity"
        or challenge.application_context
        != zk.context(identity.APPLICATION + "|" + identity.AUDIENCE)
    ):
        raise HTTPException(409, "Unexpected identity verification context")
    credential = db.get(Credential, challenge.credential_id)
    if (
        not credential
        or credential.user_id != user.id
        or credential.schema_version != 2
        or not credential.proof_binding_verified_at
    ):
        raise HTTPException(409, "Issuer-bound holder credential was not found")
    try:
        outcome, proof = zk.verify(
            db, challenge, credential, body.model_dump(), commit=False
        )
        row = identity.apply_proof(db, user, sid, credential, outcome, proof)
        if outcome["verification_status"] not in (
            "Verified",
            "Verification Unavailable",
            "Challenge Expired",
        ):
            from ..services.application_activity import failed_proof

            failed_proof(db, user)
        db.commit()  # Consumption, proof metadata, access decision and session changes are atomic.
        return {
            "status": identity.summary(db, user, sid, False),
            "check": serialized(row),
        }
    except Exception as exc:
        if isinstance(exc, HTTPException):
            raise
        db.rollback()
        row = identity.record(
            db,
            user,
            sid,
            "PENDING",
            "Unexpected verification failure; request a new challenge",
            zkp="Verification Unavailable",
            blockchain="Verification Unavailable",
            credential=credential,
        )
        db.commit()
        return {
            "status": identity.summary(db, user, sid, False),
            "check": serialized(row),
        }


@router.post("/identity/reverify")
def reverify(body: CheckRequest, req: Request, user=Depends(current), db: Session = DB):
    if user.role != "User":
        raise HTTPException(403, "Holder access checks apply to user accounts")
    # Creating a retry never erases a block, review hold or administrative suspension.
    return make_challenge(db, user, req.state.session_id, body)


def user_record(db, user):
    latest = (
        db.query(IdentityStatusCheck)
        .filter_by(user_id=user.id)
        .order_by(IdentityStatusCheck.id.desc())
        .first()
    )
    fresh = (
        db.query(SessionSecurity)
        .join(Login, SessionSecurity.session_id == Login.session_id)
        .filter(
            SessionSecurity.user_id == user.id,
            SessionSecurity.identity_valid_until > now(),
            SessionSecurity.session_status == "Active",
            SessionSecurity.expires_at > now(),
            Login.revoked == False,
        )
        .first()
    )
    allowed = bool(
        user.identity_access_status == "ALLOWED"
        and fresh
        and user.account_status == "Active"
        and user.verification_status == "Verified"
    )
    effective = (
        "ALLOWED"
        if allowed
        else "BLOCKED"
        if user.identity_access_status == "BLOCKED" or user.account_status != "Active"
        else "PENDING"
    )
    return fields(
        user,
        "id full_name email verification_status account_status identity_access_status identity_access_reason identity_review_required",
    ) | {
        "effective_access_status": effective,
        "latest_check": serialized(latest) if latest else None,
    }


@router.get("/admin/identity/status")
def management(
    search: str = "",
    state: str = "",
    page: int = 1,
    user_id: str | None = None,
    actor=Depends(admin),
    db: Session = DB,
):
    if (
        page < 1
        or len(search) > 100
        or state not in ("", "ALLOWED", "BLOCKED", "PENDING")
    ):
        raise HTTPException(422, "Invalid filter")
    all_users = db.query(User).filter_by(role="User").all()
    rows = [user_record(db, u) for u in all_users]
    selected = [
        r
        for r in rows
        if (not state or r["effective_access_status"] == state)
        and (
            not search
            or search.lower()
            in (r["full_name"] + " " + r["email"] + " " + r["id"]).lower()
        )
    ]
    result = {
        "statistics": {
            "verified_identities": sum(
                u.verification_status == "Verified" for u in all_users
            ),
            "allowed_accounts": sum(
                r["effective_access_status"] == "ALLOWED" for r in rows
            ),
            "blocked_accounts": sum(
                r["effective_access_status"] == "BLOCKED" for r in rows
            ),
            "pending_accounts": sum(
                r["effective_access_status"] == "PENDING" for r in rows
            ),
            "revoked_credentials": db.query(Credential)
            .filter_by(credential_status="Revoked")
            .count(),
            "failed_verification_attempts": db.query(IdentityStatusCheck)
            .filter_by(check_source="Proof", final_decision="NOT ALLOWED")
            .count(),
        },
        "total": len(selected),
        "records": selected[(page - 1) * 20 : page * 20],
        "status_basis": "Recorded access decisions, unexpired session grants and last synchronized credential statuses",
    }
    if user_id:
        member(db, user_id)
        query = db.query(IdentityStatusCheck).filter_by(user_id=user_id)
        result["history"] = {
            "total": query.count(),
            "records": [
                serialized(r)
                for r in query.order_by(IdentityStatusCheck.id.desc())
                .offset((page - 1) * 20)
                .limit(20)
            ],
        }
    return result


@router.get("/admin/identity/blocked")
def blocked(search: str = "", page: int = 1, actor=Depends(admin), db: Session = DB):
    return management(search, "BLOCKED", page, None, actor, db)


@router.post("/admin/identity/review")
def review(body: Review, actor=Depends(sensitive), db: Session = DB):
    user = member(db, body.user_id)
    if body.action == "restore":
        if user.account_status != "Active" or user.verification_status != "Verified":
            raise HTTPException(
                409,
                "Resolve the administrative account/identity restriction separately",
            )
        evidence = (
            db.query(SessionSecurity)
            .join(Login, SessionSecurity.session_id == Login.session_id)
            .filter(
                SessionSecurity.user_id == user.id,
                SessionSecurity.identity_valid_until > now(),
                SessionSecurity.session_status == "Active",
                Login.revoked == False,
            )
            .order_by(SessionSecurity.identity_verified_at.desc())
            .first()
        )
        if not evidence or not identity.authenticated(db, user, evidence):
            raise HTTPException(
                409,
                "A fresh successful identity proof and authenticated session are required",
            )
        credential = db.get(Credential, evidence.identity_credential_id)
        try:
            chain = identity.live_status(credential)
        except Exception:
            raise HTTPException(
                503,
                "Live credential verification is unavailable; access was not restored",
            )
        if chain != "Valid":
            raise HTTPException(409, "The credential must be active and unexpired")
        user.identity_review_required = False
        row = identity.record(
            db,
            user,
            evidence.session_id,
            "ALLOWED",
            "Administrator restored access after fresh proof and live verification: "
            + body.reason,
            zkp="Verified",
            blockchain=chain,
            credential=credential,
            source="Administrator",
            invalidate=False,
        )
    else:
        user.identity_review_required = True
        row = identity.record(
            db,
            user,
            None,
            "BLOCKED" if body.action == "restrict" else "PENDING",
            "Administrator requests investigation and fresh verification: "
            + body.reason,
            source="Administrator",
        )
        db.add(
            Notice(
                user_id=user.id,
                title="Additional identity verification required",
                message=body.reason,
            )
        )
    db.add(
        Audit(
            admin_id=actor.id,
            target_user_id=user.id,
            action="Identity access " + body.action,
            description=body.reason,
        )
    )
    db.commit()
    return {"message": "Identity access review recorded", "check": serialized(row)}
