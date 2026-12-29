import hmac
import os
import time
from collections import defaultdict, deque
from datetime import timedelta
from threading import Lock
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field
from sqlalchemy.orm import Session
from ..database import db_session, now
from ..schemas import Input
from ..models import (
    Credential,
    SessionSecurity,
    CredentialStatusHistory,
    BlockchainTransaction,
)
from ..security import current, admin
from ..services import credential_service as service
from ..services.records import fields

router = APIRouter(prefix="/api/credentials", tags=["Digital credentials"])
DB = Depends(db_session)
limits = defaultdict(deque)
rate_lock = Lock()


def sensitive(req: Request, actor=Depends(admin), db: Session = DB):
    s = db.query(SessionSecurity).filter_by(session_id=req.state.session_id).first()
    if (
        not s
        or s.authentication_level not in ("MFA", "Recovery")
        or not s.mfa_verified_at
        or s.mfa_verified_at < now() - timedelta(minutes=10)
    ):
        raise HTTPException(
            403,
            "Verify MFA in Security Center within ten minutes before credential changes",
        )
    return actor


def owner(db, ident, user):
    row = db.get(Credential, ident)
    if not row or (user.role != "Admin" and row.user_id != user.id):
        raise HTTPException(404, "Credential was not found")
    return row


class Change(Input):
    request_id: UUID
    reason: str = Field(min_length=8, max_length=1000, pattern=r"\S")
    confirmed: bool = False


class Issue(Change):
    user_id: str = Field(min_length=1, max_length=80)
    valid_days: int = Field(365, ge=1, le=1825)


class Verification(Input):
    credential_reference: str = Field(pattern=r"^0x[0-9a-fA-F]{64}$")
    commitment: str | None = Field(None, pattern=r"^0x[0-9a-fA-F]{64}$")


@router.post("/verify")
def verify(body: Verification, req: Request, db: Session = DB):
    key = req.headers.get("x-verity-verifier-key", "")
    expected = os.getenv("BLOCKCHAIN_VERIFIER_KEY", "")
    ip = req.client.host if req.client else "unknown"
    with rate_lock:
        clock = time.monotonic()
        if len(limits) > 2000:
            for address in list(limits):
                if not limits[address] or limits[address][-1] < clock - 60:
                    del limits[address]
            if len(limits) > 2000:
                raise HTTPException(429, "Verification request capacity reached")
        bucket = limits[ip]
        while bucket and bucket[0] < clock - 60:
            bucket.popleft()
        if len(bucket) >= 60:
            raise HTTPException(
                429, "Verification is limited to 60 requests per minute"
            )
        bucket.append(clock)
    if key:
        if len(expected) < 32 or not hmac.compare_digest(key, expected):
            raise HTTPException(401, "Invalid verifier API key")
    else:
        current(req, db)
    if int(body.credential_reference, 16) == 0:
        raise HTTPException(422, "A nonzero random credential reference is required")
    return service.verify(body.credential_reference, body.commitment)


@router.get("/me")
def mine(user=Depends(current), db: Session = DB):
    rows = (
        db.query(Credential)
        .filter_by(user_id=user.id)
        .order_by(Credential.id.desc())
        .limit(20)
        .all()
    )
    return service.views(rows) if rows else []


@router.get("")
def listing(
    page: int = 1,
    search: str = "",
    status: str = "",
    actor=Depends(admin),
    db: Session = DB,
):
    if page < 1 or len(search) > 100:
        raise HTTPException(422, "Invalid query")
    q = db.query(Credential)
    if search:
        q = q.filter(
            Credential.credential_reference.icontains(search, autoescape=True)
            | Credential.user_id.icontains(search, autoescape=True)
        )
    if status == "Expired":
        q = q.filter(
            Credential.expires_at <= now(), Credential.credential_status == "Active"
        )
    elif status:
        q = q.filter(Credential.credential_status == status)
    return {
        "total": q.count(),
        "records": service.views(
            q.order_by(Credential.id.desc()).offset((page - 1) * 20).limit(20)
        ),
    }


def submit(db, actor, action, body, ident=None):
    if not body.confirmed:
        raise HTTPException(422, "Explicit administrator confirmation is required")
    values = body.model_dump(mode="json")
    tx = service.prepare(db, actor, action, values.get("user_id"), ident, values)
    # Release authorization transaction before the independent reconciler obtains its write lock.
    db.commit()
    service.reconcile()
    db.expire_all()
    row = db.get(BlockchainTransaction, tx.id)
    return fields(
        row,
        "id credential_id transaction_hash transaction_type transaction_status failure_reason block_number",
    )


@router.post("/issue", status_code=202)
def issue(body: Issue, actor=Depends(sensitive), db: Session = DB):
    return submit(db, actor, "Issue", body)


@router.get("/{ident}/status")
def status(ident: int, user=Depends(current), db: Session = DB):
    return service.view(owner(db, ident, user))


@router.get("/{ident}/history")
def history(ident: int, user=Depends(current), db: Session = DB):
    row = owner(db, ident, user)
    keys = "id previous_status new_status transaction_hash timestamp"
    if user.role == "Admin":
        keys += " action_reason performed_by"
    return [
        fields(h, keys)
        for h in db.query(CredentialStatusHistory)
        .filter_by(credential_id=row.id)
        .order_by(CredentialStatusHistory.id.desc())
    ]


@router.post("/{ident}/suspend", status_code=202)
def suspend(ident: int, body: Change, actor=Depends(sensitive), db: Session = DB):
    return submit(db, actor, "Suspend", body, ident)


@router.post("/{ident}/reactivate", status_code=202)
def reactivate(ident: int, body: Change, actor=Depends(sensitive), db: Session = DB):
    return submit(db, actor, "Reactivate", body, ident)


@router.post("/{ident}/revoke", status_code=202)
def revoke(ident: int, body: Change, actor=Depends(sensitive), db: Session = DB):
    return submit(db, actor, "Revoke", body, ident)
