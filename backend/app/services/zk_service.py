import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from fastapi import HTTPException

from ..config import BACKEND
from ..database import now
from ..models import ProofVerification, ZKCircuitRegistry
from .blockchain_service import Registry, Unavailable

VERSION = "2.0.0"
FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617
CIRCUITS = {
    "verified_identity": "credential_ownership",
    "age_over_18": "age_verification",
    "credential_validity": "credential_ownership",
}


def root():
    return Path(os.getenv("VERITY_ZK_DIR", BACKEND.parent / "zk/artifacts")) / VERSION


def digest(data):
    return hashlib.sha256(data).hexdigest()


def scalar():
    return str(secrets.randbelow(2**128 - 1) + 1)


def context(value):
    return str(int.from_bytes(hashlib.sha256(value.encode()).digest()[:16], "big"))


def age_cutoff(today=None):
    today = today or now().date()
    try:
        cutoff = today.replace(year=today.year - 18)
    except ValueError:
        cutoff = today.replace(year=today.year - 18, day=28)
    return int(cutoff.strftime("%Y%m%d"))


def register_circuits(db):
    path = root() / "manifest.json"
    if not path.exists():
        return
    manifest = json.loads(path.read_text())
    for name in manifest["circuits"]:
        row = (
            db.query(ZKCircuitRegistry)
            .filter_by(circuit_name=name, circuit_version=VERSION)
            .first()
        )
        if not row:
            db.add(
                ZKCircuitRegistry(
                    circuit_name=name,
                    circuit_version=VERSION,
                    verification_key_reference=str(
                        root() / name / "verification_key.json"
                    ),
                    artifact_checksum=digest(path.read_bytes()),
                )
            )
    db.commit()


def artifacts(db, name):
    row = (
        db.query(ZKCircuitRegistry)
        .filter_by(circuit_name=name, circuit_version=VERSION, circuit_status="Active")
        .first()
    )
    try:
        raw = (root() / "manifest.json").read_bytes()
        if not row or digest(raw) != row.artifact_checksum:
            raise ValueError()
        manifest = json.loads(raw)
        item = manifest["circuits"][name]
        key = (root() / name / "verification_key.json").read_bytes()
        if digest(key) != item["files"]["verification_key.json"]["sha256"]:
            raise ValueError()
        return item
    except Exception as exc:
        raise Unavailable(
            "Circuit artifacts are unavailable or their checksums changed"
        ) from exc


def artifact_file(db, name, filename):
    allowed = {"circuit.wasm", "circuit_final.zkey", "verification_key.json"}
    if filename not in allowed:
        raise HTTPException(404, "Artifact was not found")
    item = artifacts(db, name)
    path = root() / name / filename
    if (
        not path.is_file()
        or digest(path.read_bytes()) != item["files"][filename]["sha256"]
    ):
        raise Unavailable("Circuit artifact integrity check failed")
    return path


def node(body):
    executable = shutil.which("node")
    if not executable:
        raise Unavailable("Node proof verifier is unavailable")
    try:
        result = subprocess.run(
            [executable, str(BACKEND.parent / "zk/verifier/verify.mjs")],
            input=json.dumps(body),
            capture_output=True,
            text=True,
            timeout=35,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        value = json.loads(result.stdout)
        if result.returncode not in (0, 2):
            raise ValueError()
        return value
    except Exception as exc:
        raise Unavailable("Cryptographic verifier is unavailable") from exc


def attribute_binding(dob, salt, binding):
    result = node(
        {"operation": "attribute_binding", "values": [str(dob), salt, binding]}
    )
    if "value" not in result:
        raise Unavailable("Issuer attribute binding is unavailable")
    return result["value"]


def check_proof(db, name, proof, signals, expected):
    item = artifacts(db, name)
    if len(signals) != len(expected) + 1 or any(
        not s.isdecimal() or int(s) >= FIELD for s in signals
    ):
        return False
    if signals[1:] != [str(v) for v in expected]:
        return False
    value = node(
        {
            "circuit": name,
            "proof": proof,
            "public_signals": signals,
            "verification_key_hash": item["files"]["verification_key.json"]["sha256"],
            "verification_key_path": str(
                (root() / name / "verification_key.json").resolve()
            ),
        }
    )
    return value.get("valid") is True


def challenge_data(challenge, credential):
    result = {
        "challenge_reference": challenge.challenge_reference,
        "verification_session_reference": challenge.verification_session_reference,
        "application_id": challenge.application_id,
        "audience": challenge.audience,
        "claim": challenge.requested_claim,
        "nonce": challenge.nonce,
        "application_context": challenge.application_context,
        "session_context": challenge.session_context,
        "schema": 2,
        "circuit_version": challenge.circuit_version,
        "circuit": CIRCUITS[challenge.requested_claim],
        "commitment": str(int(credential.credential_commitment, 16)),
        "expires_at": challenge.expires_at,
        "status": challenge.challenge_status,
    }
    if challenge.cutoff is not None:
        result["cutoff"] = challenge.cutoff
    return result


def verify(db, challenge, credential, body, *, commit=True):
    started = time.perf_counter()
    blockchain_status = "Not checked"
    result = "Invalid Proof"
    if challenge.challenge_status != "Pending":
        result = (
            "Challenge Expired"
            if challenge.challenge_status == "Expired"
            else "Invalid Proof"
        )
    elif challenge.expires_at <= now():
        challenge.challenge_status = "Expired"
        result = "Challenge Expired"
    elif challenge.attempt_count >= 5:
        challenge.challenge_status = "Rejected"
    else:
        challenge.attempt_count += 1
        expected = [
            str(int(credential.credential_commitment, 16)),
            challenge.nonce,
            challenge.application_context,
            challenge.session_context,
            "2",
        ]
        if challenge.cutoff is not None:
            expected.append(str(challenge.cutoff))
        try:
            valid = (
                body["circuit_version"] == challenge.circuit_version
                and body["verification_session_reference"]
                == challenge.verification_session_reference
                and check_proof(
                    db,
                    CIRCUITS[challenge.requested_claim],
                    body["proof"],
                    body["public_signals"],
                    expected,
                )
            )
            if valid:
                registry = Registry()
                if (
                    credential.deployment_id != registry.meta["deployment_id"]
                    or credential.contract_address.lower() != registry.address.lower()
                ):
                    raise Unavailable("Credential registry changed")
                chain = registry.snapshot(
                    credential.credential_reference, credential.credential_commitment
                )
                blockchain_status = chain["result"]
                result = {
                    "Valid": "Verified",
                    "Suspended": "Credential Suspended",
                    "Revoked": "Credential Revoked",
                    "Expired": "Credential Expired",
                    "Not Found": "Invalid Proof",
                    "Verification Unavailable": "Verification Unavailable",
                }[chain["result"]]
                if (
                    chain["result"] == "Valid"
                    and chain.get("issuer_address", "").lower()
                    != credential.issuer_address.lower()
                ):
                    result = "Invalid Proof"
                if result == "Verified":
                    challenge.challenge_status = "Consumed"
                    challenge.consumed_at = now()
        except Unavailable:
            result = "Verification Unavailable"
            blockchain_status = "Verification Unavailable"
    record = ProofVerification(
        challenge_id=challenge.id,
        credential_id=credential.id,
        proof_type=challenge.requested_claim,
        circuit_version=challenge.circuit_version,
        verification_result=result,
        blockchain_status=blockchain_status,
        verification_duration=(time.perf_counter() - started) * 1000,
        generation_duration=body.get("generation_duration"),
    )
    db.add(record)
    db.flush()
    if commit:
        db.commit()
    outcome = {
        "verification_status": result,
        "claim": challenge.requested_claim,
        "claim_verified": result == "Verified",
        "credential_status": blockchain_status,
        "ownership_proven": result == "Verified",
        "account_access_granted": False,
    }
    return outcome if commit else (outcome, record)
