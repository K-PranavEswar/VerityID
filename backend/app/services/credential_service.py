import hashlib
import json
import secrets
from datetime import timedelta
from filelock import FileLock, Timeout
from fastapi import HTTPException
from sqlalchemy import text
from web3.exceptions import TransactionNotFound
from ..config import BACKEND
from ..database import Session, now, engine
from ..models import (
    Credential,
    BlockchainTransaction as Tx,
    CredentialStatusHistory as History,
    BlockchainEvent,
    BlockchainCursor,
    Audit,
    Notice,
    User,
)
from ..security import encrypt, decrypt
from .blockchain_service import Registry, Unavailable, hexstr, date

LOCK = (
    BACKEND
    / "data"
    / (
        "blockchain-"
        + hashlib.sha256(str(engine.url).encode()).hexdigest()[:16]
        + ".lock"
    )
)
EVENTS = {
    "CredentialIssued": "Active",
    "CredentialSuspended": "Suspended",
    "CredentialReactivated": "Active",
    "CredentialRevoked": "Revoked",
}


def health():
    try:
        registry = Registry()
        return {
            "connection_status": "Connected",
            "network": registry.meta["network"],
            "chain_id": registry.web3.eth.chain_id,
            "latest_block": registry.web3.eth.block_number,
            "contract_address": registry.address,
            "deployment_id": registry.meta["deployment_id"],
            "required_confirmations": registry.config["confirmations"],
        }
    except Unavailable as exc:
        return {"connection_status": "Unavailable", "message": str(exc)}


def verify(reference, commitment=None):
    try:
        r = Registry()
        result = r.snapshot(reference, commitment)
        return {
            "result": result["result"],
            "valid": result["valid"],
            "ownership_verified": False,
            "checked_at": now(),
            "block_number": result.get("block_number"),
        }
    except Unavailable:
        return {
            "result": "Verification Unavailable",
            "valid": False,
            "ownership_verified": False,
            "checked_at": now(),
        }


def view(row, registry=None):
    result = {
        k: getattr(row, k)
        for k in (
            "id",
            "user_id",
            "credential_reference",
            "credential_status",
            "issuer_address",
            "blockchain_network",
            "contract_address",
            "issuance_transaction_hash",
            "issued_at",
            "expires_at",
            "suspended_at",
            "revoked_at",
            "last_synced_at",
        )
    }
    if not row.issuance_transaction_hash:
        result["issued_at"] = None
    try:
        if registry is False:
            raise Unavailable("Blockchain unavailable")
        r = registry or Registry()
        if row.deployment_id != r.meta["deployment_id"]:
            raise Unavailable("Credential belongs to another registry instance")
        snapshot = r.snapshot(row.credential_reference, row.credential_commitment)
        result["verification_status"] = snapshot["result"]
        result["current_blockchain_status"] = snapshot.get("status")
    except Unavailable:
        result["verification_status"] = "Verification Unavailable"
        result["current_blockchain_status"] = None
    result["ownership_verified"] = False
    return result


def views(rows):
    try:
        registry = Registry()
    except Unavailable:
        registry = False
    return [view(row, registry) for row in rows]


def prepare(db, actor, action, user_id, credential_id, body, candidate=None):
    digest = hashlib.sha256(
        json.dumps(
            {
                "action": action,
                "user": user_id,
                "credential": credential_id,
                "body": body,
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    existing = db.query(Tx).filter_by(request_id=body["request_id"]).first()
    if existing:
        if existing.performed_by != actor.id or existing.request_digest != digest:
            raise HTTPException(
                409, "Request ID was already used for another operation"
            )
        return existing
    if (
        db.query(Tx)
        .filter(
            Tx.performed_by == actor.id, Tx.created_at > now() - timedelta(minutes=1)
        )
        .count()
        >= 10
    ):
        raise HTTPException(
            429, "Credential transactions are limited to ten per minute"
        )
    try:
        registry = Registry()
        instance = registry.meta["deployment_id"]
        if (
            db.query(Tx)
            .join(Credential)
            .filter(
                Credential.deployment_id == instance,
                Tx.transaction_status.in_(["Prepared", "Pending"]),
            )
            .first()
        ):
            raise HTTPException(
                409,
                "A registry transaction is pending. Synchronize before creating another.",
            )
        if action == "Issue":
            user = db.get(User, user_id)
            if (
                not user
                or user.verification_status != "Verified"
                or user.account_status != "Active"
            ):
                raise HTTPException(
                    409, "An active, administrator-approved identity is required"
                )
            row = candidate or (
                db.query(Credential)
                .filter_by(user_id=user.id, deployment_id=instance, schema_version=1)
                .first()
            )
            if candidate is not None and (
                candidate.user_id != user.id
                or candidate.schema_version != 2
                or not candidate.proof_binding_verified_at
            ):
                raise HTTPException(
                    409, "Issuer binding proof is required before ZK issuance"
                )
            if row:
                if row.credential_status == "Revoked":
                    raise HTTPException(
                        409,
                        "Revocation is permanent; this registry already contains the identity credential",
                    )
                prior = (
                    db.query(Tx)
                    .filter_by(credential_id=row.id, transaction_type="Issue")
                    .order_by(Tx.id.desc())
                    .first()
                )
                if prior and prior.transaction_status != "Failed":
                    return prior
                if row.credential_status not in ("Not Issued", "Pending"):
                    raise HTTPException(
                        409, "This identity already has a credential in this registry"
                    )
            else:
                reference = "0x" + secrets.token_hex(32)
                salt = secrets.token_bytes(32)
                commitment = (
                    "0x"
                    + hashlib.sha256(
                        b"VerityID:credential:v1:" + bytes.fromhex(reference[2:]) + salt
                    ).hexdigest()
                )
                row = Credential(
                    user_id=user.id,
                    credential_reference=reference,
                    credential_commitment=commitment,
                    encrypted_salt=encrypt(salt.hex()),
                    credential_status="Not Issued",
                    issuer_address=registry.meta["issuer_address"],
                    blockchain_network=str(registry.meta["chain_id"]),
                    contract_address=registry.address,
                    deployment_id=instance,
                    expires_at=now() + timedelta(days=body["valid_days"]),
                )
                db.add(row)
                db.flush()
        else:
            row = db.get(Credential, credential_id)
            if not row:
                raise HTTPException(404, "Credential was not found")
            if row.deployment_id != instance:
                raise HTTPException(
                    409, "Credential belongs to another registry instance"
                )
            current = registry.snapshot(
                row.credential_reference, row.credential_commitment
            )
            allowed = {
                "Suspend": ["Active"],
                "Reactivate": ["Suspended"],
                "Revoke": ["Active", "Suspended"],
            }
            if current.get("status") not in allowed[action] or (
                action == "Reactivate" and current["expires_at"] <= now()
            ):
                raise HTTPException(
                    409, "The blockchain status does not allow this transition"
                )
            if action == "Reactivate":
                user = db.get(User, row.user_id)
                if (
                    not user
                    or user.verification_status != "Verified"
                    or user.account_status != "Active"
                ):
                    raise HTTPException(
                        409, "Review and approve the identity before reactivation"
                    )
        txhash, raw, nonce = registry.signed(action, row)
        tx = Tx(
            credential_id=row.id,
            transaction_hash=txhash,
            transaction_type=action,
            encrypted_raw_transaction=encrypt(raw),
            nonce=nonce,
            performed_by=actor.id,
            action_reason=body["reason"],
            request_id=body["request_id"],
            request_digest=digest,
        )
        db.add(tx)
        if actor.role == "Admin":
            db.add(Audit(admin_id=actor.id, target_user_id=row.user_id,
                         action="Credential " + action.lower() + " requested",
                         description=body["reason"]))
        else:
            db.add(Notice(user_id=row.user_id,title="Credential requested",message=body["reason"]))
        db.flush()
        # Persist signed outbox before broadcast; retries send exactly the same bytes.
        db.commit()
        return tx
    except Unavailable as exc:
        raise HTTPException(503, str(exc))


def reconcile():
    try:
        with FileLock(LOCK, timeout=0):
            registry = Registry()
            with Session() as db:
                db.execute(text("BEGIN IMMEDIATE"))
                instance = registry.meta["deployment_id"]
                pending = (
                    db.query(Tx)
                    .join(Credential)
                    .filter(
                        Credential.deployment_id == instance,
                        Tx.transaction_status.in_(["Prepared", "Pending"]),
                    )
                    .all()
                )
                for tx in pending:
                    try:
                        receipt = registry.web3.eth.get_transaction_receipt(
                            tx.transaction_hash
                        )
                    except TransactionNotFound:
                        try:
                            registry.web3.eth.send_raw_transaction(
                                bytes.fromhex(
                                    decrypt(tx.encrypted_raw_transaction).removeprefix(
                                        "0x"
                                    )
                                )
                            )
                            tx.transaction_status = "Pending"
                            tx.failure_reason = None
                        except Exception:
                            tx.failure_reason = "Awaiting node acceptance or receipt; the same signed transaction will be retried"
                        try:
                            receipt = registry.web3.eth.get_transaction_receipt(
                                tx.transaction_hash
                            )
                        except TransactionNotFound:
                            continue
                    if receipt["blockNumber"] > registry.finalized():
                        tx.transaction_status = "Pending"
                        continue
                    tx.block_number = receipt["blockNumber"]
                    tx.block_hash = hexstr(receipt["blockHash"])
                    tx.confirmed_at = now()
                    tx.transaction_status = (
                        "Confirmed" if receipt["status"] == 1 else "Failed"
                    )
                    tx.failure_reason = (
                        None
                        if receipt["status"] == 1
                        else "Transaction reverted on-chain"
                    )
                head = registry.finalized()
                cursor = db.get(BlockchainCursor, instance)
                if not cursor:
                    cursor = BlockchainCursor(
                        deployment_id=instance,
                        block_number=registry.meta["block_number"] - 1,
                    )
                    db.add(cursor)
                if (
                    cursor.block_hash
                    and hexstr(registry.web3.eth.get_block(cursor.block_number)["hash"])
                    != cursor.block_hash
                ):
                    raise Unavailable("Chain history changed; synchronization paused")
                start = cursor.block_number + 1
                end = min(head, start + 1999)
                if end >= start:
                    logs = []
                    for event in EVENTS:
                        logs.extend(
                            getattr(registry.contract.events, event)().get_logs(
                                from_block=start, to_block=end
                            )
                        )
                    for log in sorted(
                        logs, key=lambda v: (v["blockNumber"], v["logIndex"])
                    ):
                        txhash = hexstr(log["transactionHash"])
                        reference = hexstr(log["args"]["credentialId"])
                        if (
                            db.query(BlockchainEvent)
                            .filter_by(
                                deployment_id=instance,
                                transaction_hash=txhash,
                                log_index=log["logIndex"],
                            )
                            .first()
                        ):
                            continue
                        timestamp = date(
                            registry.web3.eth.get_block(log["blockNumber"])["timestamp"]
                        )
                        db.add(
                            BlockchainEvent(
                                deployment_id=instance,
                                transaction_hash=txhash,
                                block_number=log["blockNumber"],
                                log_index=log["logIndex"],
                                event_type=log["event"],
                                credential_reference=reference,
                                timestamp=timestamp,
                            )
                        )
                        row = (
                            db.query(Credential)
                            .filter_by(
                                credential_reference=reference, deployment_id=instance
                            )
                            .first()
                        )
                        if row:
                            tx = db.query(Tx).filter_by(transaction_hash=txhash).first()
                            next_status = EVENTS[log["event"]]
                            if (
                                not db.query(History)
                                .filter_by(
                                    credential_id=row.id, transaction_hash=txhash
                                )
                                .first()
                            ):
                                db.add(
                                    History(
                                        credential_id=row.id,
                                        previous_status=row.credential_status,
                                        new_status=next_status,
                                        action_reason=tx.action_reason
                                        if tx
                                        else "Observed authorized on-chain change",
                                        performed_by=tx.performed_by if tx else None,
                                        transaction_hash=txhash,
                                        timestamp=timestamp,
                                    )
                                )
                                db.add(
                                    Notice(
                                        user_id=row.user_id,
                                        title="Digital credential "
                                        + next_status.lower(),
                                        message="The local blockchain confirmed a credential status change. Open Digital Credentials for details.",
                                    )
                                )
                            row.credential_status = next_status
                            row.last_synced_at = now()
                            if (
                                next_status == "Active"
                                and log["event"] == "CredentialIssued"
                            ):
                                row.issued_at = timestamp
                                row.issuance_transaction_hash = txhash
                            if next_status == "Suspended":
                                row.suspended_at = timestamp
                            if next_status == "Revoked":
                                row.revoked_at = timestamp
                    cursor.block_number = end
                    cursor.block_hash = hexstr(registry.web3.eth.get_block(end)["hash"])
                for row in db.query(Credential).filter_by(deployment_id=instance):
                    snapshot = registry.snapshot(
                        row.credential_reference, row.credential_commitment
                    )
                    if snapshot.get("status") and snapshot["result"] != "Not Found":
                        row.credential_status = snapshot["status"]
                        row.last_synced_at = now()
                db.commit()
            return {"message": "Blockchain synchronized"}
    except Timeout:
        return {"message": "Synchronization is already running"}
    except Exception:
        return {
            "message": "Synchronization unavailable; no successful result was inferred"
        }


def worker(stop):
    while not stop.is_set():
        reconcile()
        stop.wait(5)
