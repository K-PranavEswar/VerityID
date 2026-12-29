from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from ..database import db_session, now
from ..models import BlockchainTransaction as Tx, BlockchainEvent, Credential
from ..security import admin
from ..services import credential_service as service
from ..services.records import fields

router = APIRouter(prefix="/api/blockchain", tags=["Blockchain"])
DB = Depends(db_session)


@router.get("/status")
def status(actor=Depends(admin), db: Session = DB):
    stats = {
        s: db.query(Tx).filter_by(transaction_status=s).count()
        for s in ("Prepared", "Pending", "Confirmed", "Failed")
    }
    credentials = {
        s: db.query(Credential).filter_by(credential_status=s).count()
        for s in ("Active", "Suspended", "Revoked", "Not Issued")
    }
    credentials["Expired"] = (
        db.query(Credential)
        .filter(
            Credential.credential_status == "Active", Credential.expires_at <= now()
        )
        .count()
    )
    credentials["Active"] -= credentials["Expired"]
    return service.health() | {
        "transactions": stats,
        "total_transactions": db.query(Tx).count(),
        "credentials": credentials,
        "counts_source": "Last synchronized SQLite records",
    }


@router.get("/transactions")
def transactions(page: int = 1, actor=Depends(admin), db: Session = DB):
    if page < 1:
        raise HTTPException(422, "Invalid page")
    q = db.query(Tx)
    return {
        "total": q.count(),
        "records": [
            fields(
                t,
                "id credential_id transaction_hash transaction_type transaction_status block_number failure_reason created_at confirmed_at",
            )
            for t in q.order_by(Tx.id.desc()).offset((page - 1) * 20).limit(20)
        ],
    }


@router.get("/events")
def events(page: int = 1, actor=Depends(admin), db: Session = DB):
    if page < 1:
        raise HTTPException(422, "Invalid page")
    q = db.query(BlockchainEvent)
    return {
        "total": q.count(),
        "records": [
            fields(
                e,
                "id deployment_id transaction_hash block_number event_type credential_reference timestamp confirmation_status",
            )
            for e in q.order_by(BlockchainEvent.id.desc())
            .offset((page - 1) * 20)
            .limit(20)
        ],
    }


@router.post("/sync")
def sync(actor=Depends(admin), db: Session = DB):
    db.commit()
    return service.reconcile()
