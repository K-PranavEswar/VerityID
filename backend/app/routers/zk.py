import hmac
import secrets
from datetime import timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import Field
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from ..database import db_session, now
from ..models import (
    Audit,
    BlockchainTransaction,
    Credential,
    ProofChallenge,
    ProofVerification,
    SessionSecurity,
    User,
    ZKApplication,
    ZKCircuitRegistry,
    ZKIssuance,
)
from ..schemas import Input
from ..security import admin, current, decrypt, match, verified
from ..services import credential_service
from ..services import zk_service as zk
from ..services.blockchain_service import Registry, Unavailable
from ..services.records import fields
from .credentials import sensitive

router = APIRouter(prefix="/api/zk", tags=["Zero-knowledge proofs"])
DB = Depends(db_session)
Claim = Literal["verified_identity", "age_over_18", "credential_validity"]
Scalar = Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,77})$")]
Point = Annotated[list[Scalar], Field(min_length=3, max_length=3)]
Pair = Annotated[list[Scalar], Field(min_length=2, max_length=2)]


@router.get("/demo/status")
def demo_status(actor=Depends(admin)):
    from ..services.zk_demo import status

    return status()


@router.post("/demo/run", status_code=202)
def demo_run(actor=Depends(sensitive)):
    from ..services.zk_demo import run

    return run()


class Proof(Input):
    pi_a: Point
    pi_b: Annotated[list[Pair], Field(min_length=3, max_length=3)]
    pi_c: Point
    protocol: Literal["groth16"]
    curve: Literal["bn128"]


class ProofInput(Input):
    proof: Proof
    public_signals: Annotated[list[Scalar], Field(min_length=6, max_length=7)]
    circuit_version: str = Field(max_length=20)
    generation_duration: float | None = Field(
        None, ge=0, le=600000, allow_inf_nan=False
    )


class VerifyInput(ProofInput):
    challenge_reference: str = Field(min_length=32, max_length=100)
    verification_session_reference: str = Field(min_length=32, max_length=100)


class ChallengeInput(Input):
    credential_reference: str = Field(pattern=r"^0x[0-9a-fA-F]{64}$")
    requested_claim: Claim


class ApplicationInput(Input):
    name: str = Field(min_length=3, max_length=100)
    audience: str = Field(min_length=3, max_length=200, pattern=r"^[a-zA-Z0-9:/._-]+$")
    allowed_claims: Annotated[list[Claim], Field(min_length=1, max_length=3)]


class Approval(Input):
    request_id: UUID
    reason: str = Field(min_length=8, max_length=1000)
    confirmed: bool
    valid_days: int = Field(365, ge=1, le=1825)


def authenticate(req, db):
    appid = req.headers.get("x-zk-application-id")
    if appid:
        if req.method not in ("GET", "HEAD"):
            db.execute(text("BEGIN IMMEDIATE"))
        app = db.get(ZKApplication, appid)
        supplied = match("zk-app:" + req.headers.get("x-zk-api-key", ""))
        if (
            not app
            or not app.active
            or not app.key_hash
            or not hmac.compare_digest(app.key_hash, supplied)
        ):
            raise HTTPException(401, "Registered application credentials are required")
        return None, app
    user = current(req, db)
    return user, db.get(ZKApplication, "verityid-local")


def own_mfa(req, user, db):
    s = db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    if (
        not s
        or s.authentication_level not in ("MFA", "Recovery")
        or not s.mfa_verified_at
        or s.mfa_verified_at < now() - timedelta(minutes=10)
    ):
        raise HTTPException(
            403,
            "Verify MFA in Security Center within ten minutes before creating a holder credential",
        )


def allowed(challenge, user, app, req, db):
    if challenge.application_id == "verityid-account-access":
        raise HTTPException(
            403, "Account access challenges must use the Identity Status workflow"
        )
    if not db.get(ZKApplication, challenge.application_id).active:
        raise HTTPException(403, "Application is disabled")
    if user:
        if challenge.user_id != user.id:
            raise HTTPException(404, "Challenge was not found")
        if (
            challenge.authentication_session
            and challenge.authentication_session != req.state.session_id
        ):
            raise HTTPException(
                403, "Challenge belongs to another authenticated session"
            )
    elif challenge.application_id != app.application_id:
        raise HTTPException(404, "Challenge was not found")


@router.get("/claims")
def claims(req: Request, db: Session = DB):
    _, app = authenticate(req, db)
    return {
        "claims": [
            {"id": k, "circuit": v}
            for k, v in zk.CIRCUITS.items()
            if k in app.allowed_claims
        ],
        "schema": 2,
        "circuit_version": zk.VERSION,
        "privacy": "Date of birth and the holder secret remain private during claim verification. Stable commitments are linkable.",
    }


@router.get("/credentials")
def my_credentials(user=Depends(current), db: Session = DB):
    rows = (
        db.query(Credential)
        .filter_by(user_id=user.id)
        .order_by(Credential.id.desc())
        .limit(20)
        .all()
    )
    result = credential_service.views(rows)
    for item, row in zip(result, rows):
        item.update(
            schema_version=row.schema_version,
            generation=row.generation,
            commitment=str(int(row.credential_commitment, 16))
            if row.credential_commitment
            else None,
        )
    return result


class PersonalProof(ProofInput):
    reference: str = Field(min_length=32, max_length=100)


def personal_holder(db, req, user):
    from ..services import identity_status

    if user.role != "User" or user.identity_review_required or not user.identity:
        raise HTTPException(403, "An approved personal identity is required.")
    session = identity_status.session(db, req.state.session_id)
    if not identity_status.authenticated(db, user, session):
        raise HTTPException(403, "Sign in again to verify ownership.")
    return session


@router.post("/issuance/personal")
def personal(req: Request, user=Depends(verified), db: Session = DB):
    from ..services.identity_status import live_status
    from ..services.mfa_enrollment import unlocked
    from ..services.session_auth import mfa

    session = personal_holder(db, req, user)
    try:
        instance = Registry().meta["deployment_id"]
        rows = db.query(Credential).filter_by(user_id=user.id, schema_version=2)
        credential = (
            rows.filter_by(deployment_id=instance)
            .order_by(Credential.generation.desc())
            .first()
        )
        if credential:
            tx = (
                db.query(BlockchainTransaction)
                .filter_by(credential_id=credential.id, transaction_type="Issue")
                .order_by(BlockchainTransaction.id.desc())
                .first()
            )
            if tx and tx.transaction_status in ("Prepared", "Pending"):
                return {
                    "stage": "processing",
                    "message": "Confirming your credential on the registry.",
                }
            state = live_status(credential)
            if state == "Verification Unavailable":
                raise Unavailable("Registry unavailable")
            if state != "Valid" or not credential.proof_binding_verified_at:
                raise HTTPException(
                    403, f"Credential status is {state}. Contact the issuer for review."
                )
            return {
                "stage": "verify",
                "credential_reference": credential.credential_reference,
            }
        previous = rows.order_by(Credential.id.desc()).first()
        if previous and (
            previous.credential_status != "Active" or previous.expires_at <= now()
        ):
            raise HTTPException(
                403, "A previous credential needs issuer review before replacement."
            )
        settings = mfa(db, user)
        if settings:
            unlocked(settings)
        if (
            not settings
            or not settings.enabled
            or session.authentication_level not in ("MFA", "Recovery")
            or not session.mfa_verified_at
            or session.mfa_verified_at < now() - timedelta(minutes=10)
        ):
            return {
                "stage": "mfa",
                "mfa_action": "verify" if settings and settings.enabled else "enroll",
            }
        requests = db.query(ZKIssuance).filter_by(
            user_id=user.id, status="Pending proof"
        )
        active = (
            requests.filter(
                ZKIssuance.expires_at > now(),
                ZKIssuance.authentication_session == req.state.session_id,
            )
            .order_by(ZKIssuance.id.desc())
            .first()
        )
        if active:
            return {"stage": "issue", "offer": resume(active.reference, req, user, db)}
        requests.filter(
            ZKIssuance.credential_commitment.is_(None), ZKIssuance.attempts == 0
        ).update({"status": "Cancelled"})
        return {"stage": "issue", "offer": create_offer(req, user, db)}
    except Unavailable as exc:
        raise HTTPException(
            503,
            "The registry is temporarily unavailable. We will retry.",
            headers={"Retry-After": "5"},
        ) from exc


@router.post("/issuance/personal/confirm")
def personal_confirm(
    body: PersonalProof, req: Request, user=Depends(verified), db: Session = DB
):
    personal_holder(db, req, user)
    own_mfa(req, user, db)
    row = (
        db.query(ZKIssuance)
        .filter_by(
            reference=body.reference,
            user_id=user.id,
            authentication_session=req.state.session_id,
        )
        .first()
    )
    if not row or row.status not in ("Pending proof", "Submitted"):
        raise HTTPException(409, "Restart secure verification.")
    if row.status == "Pending proof":
        prior = (
            db.query(Credential)
            .filter_by(user_id=user.id, schema_version=2)
            .order_by(Credential.id.desc())
            .first()
        )
        try:
            instance = Registry().meta["deployment_id"]
        except Unavailable as exc:
            raise HTTPException(503, "Registry unavailable. Please retry.") from exc
        if prior and (
            prior.credential_status != "Active"
            or prior.expires_at <= now()
            or prior.deployment_id == instance
        ):
            raise HTTPException(409, "A previous credential requires issuer review.")
        bind_holder(row.reference, body, req, user, db, issuing=True)
    elif row.credential_commitment != "0x" + format(
        int(body.public_signals[1]), "064x"
    ):
        raise HTTPException(
            409,
            "This credential was issued from another tab. Restore its encrypted backup.",
        )
    return issue_bound_credential(
        row.id,
        Approval(
            request_id=uuid4(),
            confirmed=True,
            reason="VerityID approved identity enrollment",
            valid_days=365,
        ),
        user,
        db,
    )


@router.post("/issuance/offers")
def offer(req: Request, user=Depends(verified), db: Session = DB):
    return create_offer(req, user, db)


def create_offer(req, user, db, flow=None):
    own_mfa(req, user, db)
    if (
        db.query(ZKIssuance)
        .filter(
            ZKIssuance.user_id == user.id,
            ZKIssuance.created_at > now() - timedelta(minutes=10),
        )
        .count()
        >= 5
    ):
        raise HTTPException(
            429, "At most five holder enrollment requests per ten minutes"
        )
    try:
        zk.artifacts(db, "credential_binding")
        registry = Registry()
        existing = (
            db.query(Credential)
            .filter_by(
                user_id=user.id,
                deployment_id=registry.meta["deployment_id"],
                schema_version=2,
            )
            .all()
        )
        for c in existing:
            status = registry.snapshot(c.credential_reference, c.credential_commitment)
            if status.get("status") != "Revoked":
                raise HTTPException(
                    409,
                    "Ask an administrator to revoke the earlier holder credential before reissuance",
                )
        if (
            db.query(ZKIssuance)
            .filter(
                ZKIssuance.user_id == user.id,
                ZKIssuance.status.in_(["Pending proof", "Awaiting approval"]),
                ZKIssuance.expires_at > now(),
            )
            .first()
        ):
            raise HTTPException(
                409,
                "An enrollment request already exists. Resume it or cancel it first.",
            )
        dob = int(decrypt(user.identity.date_of_birth).replace("-", ""))
        reference = secrets.token_hex(24)
        credential_reference = "0x" + secrets.token_hex(32)
        salt = zk.context(match("zk:issuer-salt:" + reference))
        context = zk.context(match("zk:credential-context:" + credential_reference))
        app = db.get(ZKApplication, "verityid-local")
        row = ZKIssuance(
            reference=reference,
            user_id=user.id,
            authentication_session=req.state.session_id,
            credential_reference=credential_reference,
            attribute_binding=zk.attribute_binding(dob, salt, context),
            nonce=zk.scalar(),
            session_context=zk.scalar(),
            application_context=zk.context(
                app.application_id + "|" + app.audience + "|issuance"
            ),
            expires_at=now() + timedelta(minutes=10),
        )
        db.add(row)
        if flow is not None:
            db.flush()
            flow.issuance_id = row.id
        db.commit()
        return offer_data(row, dob, salt)
    except Unavailable as exc:
        raise HTTPException(503, str(exc))


def offer_data(row, dob, salt):
    return {
        "reference": row.reference,
        "credential_reference": row.credential_reference,
        "dob": str(dob),
        "issuer_salt": salt,
        "credential_context": zk.context(
            match("zk:credential-context:" + row.credential_reference)
        ),
        "attribute_binding": row.attribute_binding,
        "nonce": row.nonce,
        "application_context": row.application_context,
        "session_context": row.session_context,
        "schema": 2,
        "circuit_version": zk.VERSION,
        "expires_at": row.expires_at,
    }


@router.get("/issuance/mine")
def offers(user=Depends(current), db: Session = DB):
    return [
        fields(
            r,
            "id reference credential_reference status expires_at credential_id created_at",
        )
        for r in db.query(ZKIssuance)
        .filter_by(user_id=user.id)
        .order_by(ZKIssuance.id.desc())
        .limit(10)
    ]


@router.get("/issuance/{reference}/resume")
def resume(reference: str, req: Request, user=Depends(verified), db: Session = DB):
    own_mfa(req, user, db)
    r = db.query(ZKIssuance).filter_by(reference=reference, user_id=user.id).first()
    if (
        not r
        or r.status != "Pending proof"
        or r.expires_at <= now()
        or r.authentication_session != req.state.session_id
    ):
        raise HTTPException(409, "Enrollment request cannot be resumed")
    return offer_data(
        r,
        int(decrypt(user.identity.date_of_birth).replace("-", "")),
        zk.context(match("zk:issuer-salt:" + r.reference)),
    )


@router.post("/issuance/{reference}/cancel")
def cancel(reference: str, req: Request, user=Depends(current), db: Session = DB):
    r = db.query(ZKIssuance).filter_by(reference=reference, user_id=user.id).first()
    if not r or r.status not in ("Pending proof", "Awaiting approval"):
        raise HTTPException(409, "Enrollment cannot be cancelled")
    r.status = "Cancelled"
    db.commit()
    return {"message": "Enrollment cancelled"}


@router.post("/issuance/{reference}/proof")
def bind(
    reference: str,
    body: ProofInput,
    req: Request,
    user=Depends(verified),
    db: Session = DB,
):
    return bind_holder(reference, body, req, user, db)


def bind_holder(reference, body, req, user, db, *, issuing=False):
    own_mfa(req, user, db)
    r = db.query(ZKIssuance).filter_by(reference=reference, user_id=user.id).first()
    if (
        not r
        or r.status != "Pending proof"
        or r.expires_at <= now()
        or r.authentication_session != req.state.session_id
    ):
        raise HTTPException(409, "Enrollment challenge expired or was already used")
    if r.attempts >= 5:
        raise HTTPException(429, "Enrollment proof attempt limit reached")
    r.attempts += 1
    signals = body.public_signals
    try:
        dob = int(decrypt(user.identity.date_of_birth).replace("-", ""))
        expected_binding = zk.attribute_binding(
            dob,
            zk.context(match("zk:issuer-salt:" + r.reference)),
            zk.context(match("zk:credential-context:" + r.credential_reference)),
        )
        expected = [
            signals[1],
            r.nonce,
            r.application_context,
            r.session_context,
            "2",
            expected_binding,
        ]
        valid = (
            body.circuit_version == zk.VERSION
            and expected_binding == r.attribute_binding
            and zk.check_proof(
                db, "credential_binding", body.proof.model_dump(), signals, expected
            )
        )
    except Unavailable as exc:
        db.commit()
        raise HTTPException(503, str(exc))
    if not valid:
        db.commit()
        raise HTTPException(422, "Invalid issuer-binding proof")
    r.credential_commitment = "0x" + format(int(signals[1]), "064x")
    r.status = "Awaiting approval"
    # Store no private opening values; the issuer derives its own binding inputs when rechecking.
    r.expires_at = now() + timedelta(hours=24)
    if issuing:
        # Keep authorization, proof binding and the signed outbox in one write transaction.
        db.flush()
        return
    db.commit()
    return {
        "message": "Issuer binding verified. Administrator review is required before blockchain issuance.",
        "status": r.status,
    }


@router.get("/issuance/requests")
def requests_list(actor=Depends(admin), db: Session = DB):
    return [
        fields(
            r, "id reference user_id credential_reference status expires_at created_at"
        )
        for r in db.query(ZKIssuance).order_by(ZKIssuance.id.desc()).limit(100)
    ]


@router.post("/issuance/{ident}/approve", status_code=202)
def approve(ident: int, body: Approval, actor=Depends(sensitive), db: Session = DB):
    return issue_bound_credential(ident, body, actor, db)


def issue_bound_credential(ident, body, actor, db):
    if not body.confirmed:
        raise HTTPException(422, "Explicit approval is required")
    r = db.get(ZKIssuance, ident)
    if not r:
        raise HTTPException(404, "Enrollment request not found")
    if r.status == "Submitted" and r.credential_id:
        existing = db.get(Credential, r.credential_id)
        transaction = (
            db.query(BlockchainTransaction)
            .filter_by(credential_id=existing.id, transaction_type="Issue")
            .order_by(BlockchainTransaction.id.desc())
            .first()
        )
        if transaction and transaction.transaction_status != "Failed":
            return {
                "credential_id": existing.id,
                "transaction_hash": transaction.transaction_hash,
                "status": transaction.transaction_status,
            }
        # A reverted issuance may be retried with the original proven commitment.
        # The prepare service rechecks identity approval, signer and registry state.
        user = db.get(User, r.user_id)
        try:
            expected = zk.attribute_binding(
                int(decrypt(user.identity.date_of_birth).replace("-", "")),
                zk.context(match("zk:issuer-salt:" + r.reference)),
                zk.context(match("zk:credential-context:" + r.credential_reference)),
            )
            deployment = Registry().meta["deployment_id"]
        except Unavailable as exc:
            raise HTTPException(503, str(exc))
        if expected != r.attribute_binding:
            raise HTTPException(
                409, "Verified identity attributes changed; contact the issuer"
            )
        if deployment != existing.deployment_id:
            raise HTTPException(409, "Credential belongs to another registry")
        existing.expires_at = now() + timedelta(days=body.valid_days)
        transaction = credential_service.prepare(
            db,
            actor,
            "Issue",
            user.id,
            None,
            body.model_dump(mode="json"),
            candidate=existing,
        )
        db.commit()
        credential_service.reconcile()
        db.expire_all()
        return {
            "credential_id": existing.id,
            "transaction_hash": transaction.transaction_hash,
            "status": transaction.transaction_status,
        }
    if r.status != "Awaiting approval" or r.expires_at <= now():
        raise HTTPException(409, "Enrollment request is not ready for issuance")
    user = db.get(User, r.user_id)
    if user.account_status != "Active" or user.verification_status != "Verified":
        raise HTTPException(409, "An approved active identity is required")
    try:
        dob = int(decrypt(user.identity.date_of_birth).replace("-", ""))
        if (
            zk.attribute_binding(
                dob,
                zk.context(match("zk:issuer-salt:" + r.reference)),
                zk.context(match("zk:credential-context:" + r.credential_reference)),
            )
            != r.attribute_binding
        ):
            raise HTTPException(
                409, "Verified identity attributes changed; enroll again"
            )
        registry = Registry()
        instance = registry.meta["deployment_id"]
        prior = (
            db.query(Credential)
            .filter_by(user_id=user.id, deployment_id=instance, schema_version=2)
            .all()
        )
        if any(
            registry.snapshot(c.credential_reference, c.credential_commitment).get(
                "status"
            )
            != "Revoked"
            for c in prior
        ):
            raise HTTPException(
                409, "The previous holder credential must be revoked first"
            )
        generation = max([c.generation for c in prior], default=-1) + 1
        credential = Credential(
            user_id=user.id,
            credential_reference=r.credential_reference,
            credential_commitment=r.credential_commitment,
            schema_version=2,
            generation=generation,
            proof_binding_verified_at=now(),
            issuer_address=registry.meta["issuer_address"],
            blockchain_network=str(registry.meta["chain_id"]),
            contract_address=registry.address,
            deployment_id=instance,
            credential_status="Not Issued",
            expires_at=now() + timedelta(days=body.valid_days),
        )
        db.add(credential)
        db.flush()
        r.credential_id = credential.id
        r.status = "Submitted"
        tx = credential_service.prepare(
            db,
            actor,
            "Issue",
            user.id,
            None,
            body.model_dump(mode="json"),
            candidate=credential,
        )
        db.commit()
        credential_service.reconcile()
        db.expire_all()
        return {
            "credential_id": credential.id,
            "transaction_hash": tx.transaction_hash,
            "status": tx.transaction_status,
        }
    except Unavailable as exc:
        raise HTTPException(503, str(exc))


@router.post("/challenges", status_code=201)
def challenge(body: ChallengeInput, req: Request, db: Session = DB):
    user, app = authenticate(req, db)
    if not app or not app.active or body.requested_claim not in app.allowed_claims:
        raise HTTPException(403, "Claim is not permitted for this application")
    credential = (
        db.query(Credential)
        .filter_by(
            credential_reference=body.credential_reference.lower(), schema_version=2
        )
        .first()
    )
    if (
        not credential
        or not credential.proof_binding_verified_at
        or (user and credential.user_id != user.id)
    ):
        raise HTTPException(404, "Holder credential was not found")
    q = db.query(ProofChallenge).filter(
        ProofChallenge.application_id == app.application_id,
        ProofChallenge.created_at > now() - timedelta(minutes=1),
    )
    if user:
        q = q.filter_by(user_id=user.id)
    if q.count() >= 30:
        raise HTTPException(429, "Verification challenge limit reached")
    try:
        zk.artifacts(db, zk.CIRCUITS[body.requested_claim])
    except Unavailable as exc:
        raise HTTPException(503, str(exc))
    row = ProofChallenge(
        challenge_reference=secrets.token_hex(24),
        application_id=app.application_id,
        user_id=credential.user_id,
        credential_id=credential.id,
        requested_claim=body.requested_claim,
        nonce=zk.scalar(),
        audience=app.audience,
        application_context=zk.context(app.application_id + "|" + app.audience),
        session_context=zk.scalar(),
        verification_session_reference=secrets.token_hex(24),
        authentication_session=req.state.session_id if user else None,
        cutoff=zk.age_cutoff() if body.requested_claim == "age_over_18" else None,
        circuit_version=zk.VERSION,
        expires_at=now() + timedelta(minutes=5),
    )
    db.add(row)
    db.commit()
    return zk.challenge_data(row, credential)


@router.get("/challenges/{reference}")
def get_challenge(reference: str, req: Request, db: Session = DB):
    user, app = authenticate(req, db)
    row = db.query(ProofChallenge).filter_by(challenge_reference=reference).first()
    if not row:
        raise HTTPException(404, "Challenge was not found")
    allowed(row, user, app, req, db)
    return zk.challenge_data(row, db.get(Credential, row.credential_id))


@router.post("/verify")
def verify(body: VerifyInput, req: Request, db: Session = DB):
    user, app = authenticate(req, db)
    row = (
        db.query(ProofChallenge)
        .filter_by(challenge_reference=body.challenge_reference)
        .first()
    )
    if not row:
        raise HTTPException(404, "Challenge was not found")
    allowed(row, user, app, req, db)
    return zk.verify(db, row, db.get(Credential, row.credential_id), body.model_dump())


@router.get("/history")
def history(
    req: Request, page: int = 1, result: str = "", search: str = "", db: Session = DB
):
    user, app = authenticate(req, db)
    if page < 1 or len(search) > 100:
        raise HTTPException(422, "Invalid query")
    q = db.query(ProofVerification).join(ProofChallenge)
    if user and user.role != "Admin":
        q = q.filter(ProofChallenge.user_id == user.id)
    elif not user:
        q = q.filter(ProofChallenge.application_id == app.application_id)
    if result:
        q = q.filter(ProofVerification.verification_result == result)
    if search:
        q = q.filter(
            ProofChallenge.challenge_reference.icontains(search, autoescape=True)
        )
    return {
        "total": q.count(),
        "records": [
            fields(
                v,
                "id proof_type circuit_version verification_result blockchain_status verification_duration generation_duration verified_at",
            )
            for v in q.order_by(ProofVerification.id.desc())
            .offset((page - 1) * 20)
            .limit(20)
        ],
    }


@router.get("/circuits/status")
def circuits(req: Request, db: Session = DB):
    authenticate(req, db)
    result = []
    for r in db.query(ZKCircuitRegistry):
        try:
            item = zk.artifacts(db, r.circuit_name)
            status = "Available"
            for file in item["files"]:
                path = zk.root() / r.circuit_name / file
                if (
                    not path.exists()
                    or zk.digest(path.read_bytes()) != item["files"][file]["sha256"]
                ):
                    status = "Checksum mismatch"
        except Unavailable:
            status = "Unavailable"
        result.append(
            {
                "circuit_name": r.circuit_name,
                "circuit_version": r.circuit_version,
                "status": status,
                "artifact_checksum": r.artifact_checksum,
            }
        )
    return result


@router.get("/artifacts/{name}/{filename}")
def artifact(name: str, filename: str, user=Depends(current), db: Session = DB):
    try:
        return FileResponse(
            zk.artifact_file(db, name, filename), media_type="application/octet-stream"
        )
    except Unavailable as exc:
        raise HTTPException(503, str(exc))


@router.get("/manifest/{name}")
def manifest(name: str, user=Depends(current), db: Session = DB):
    try:
        return zk.artifacts(db, name)
    except Unavailable as exc:
        raise HTTPException(503, str(exc))


@router.get("/admin/overview")
def overview(actor=Depends(admin), db: Session = DB):
    return {
        "total_requests": db.query(ProofChallenge).count(),
        "successful": db.query(ProofVerification)
        .filter_by(verification_result="Verified")
        .count(),
        "failed": db.query(ProofVerification)
        .filter(ProofVerification.verification_result != "Verified")
        .count(),
        "revoked_rejected": db.query(ProofVerification)
        .filter_by(verification_result="Credential Revoked")
        .count(),
        "expired_challenges": db.query(ProofChallenge)
        .filter(
            ProofChallenge.expires_at <= now(),
            ProofChallenge.challenge_status != "Consumed",
        )
        .count(),
        "average_generation_ms": db.query(
            func.avg(ProofVerification.generation_duration)
        ).scalar(),
        "average_verification_ms": db.query(
            func.avg(ProofVerification.verification_duration)
        ).scalar(),
        "generation_time_source": "Client-reported duration, untrusted telemetry",
    }


@router.get("/applications")
def applications(actor=Depends(admin), db: Session = DB):
    return [
        fields(a, "application_id name audience allowed_claims active created_at")
        for a in db.query(ZKApplication)
    ]


@router.post("/applications", status_code=201)
def create_application(
    body: ApplicationInput, actor=Depends(sensitive), db: Session = DB
):
    key = secrets.token_urlsafe(32)
    app = ZKApplication(
        name=body.name,
        audience=body.audience,
        allowed_claims=list(set(body.allowed_claims)),
        key_hash=match("zk-app:" + key),
    )
    db.add(app)
    db.flush()
    db.add(
        Audit(
            admin_id=actor.id,
            action="ZK application registered",
            description=app.application_id,
        )
    )
    db.commit()
    return {
        "application_id": app.application_id,
        "api_key": key,
        "audience": app.audience,
    }


@router.post("/applications/{appid}/disable")
def disable(appid: str, actor=Depends(sensitive), db: Session = DB):
    app = db.get(ZKApplication, appid)
    if not app or appid in ("verityid-local", "verityid-account-access"):
        raise HTTPException(409, "Application cannot be disabled")
    app.active = False
    db.add(
        Audit(admin_id=actor.id, action="ZK application disabled", description=appid)
    )
    db.commit()
    return {"message": "Application access disabled"}
