"""Real Groth16 proofs against a disposable registry; fictional holders only."""

import copy
import json
import secrets
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from test_blockchain import body, chain, csrf, issue, local_node, setup  # noqa: F401

from app.database import Session, now
from app.main import app
from app.models import (
    Credential,
    ProofChallenge,
    ProofVerification,
    ZKApplication,
    ZKIssuance,
)
from app.services import zk_service as zk

ROOT = Path(__file__).resolve().parents[2]


def prove(circuit, inputs, fails=False):
    r = subprocess.run(
        [shutil.which("node"), str(ROOT / "zk/tests/prove.mjs")],
        input=json.dumps({"circuit": circuit, "input": inputs}),
        text=True,
        capture_output=True,
        timeout=90,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if fails:
        assert r.returncode == 2
        return
    assert r.returncode == 0, r.stderr[-1000:]
    value = json.loads(r.stdout)
    return {
        "proof": value["proof"],
        "public_signals": value["public_signals"],
        "circuit_version": zk.VERSION,
    }


@pytest.fixture
def holder(chain, client, administrator, registration):
    uid = setup(client, administrator, registration)
    legacy = issue(administrator, uid)
    r = client.post("/api/auth/mfa/setup", json={"password": registration["password"]})
    assert r.status_code == 200, r.text
    r = client.post(
        "/api/auth/mfa/enable", json={"code": pyotp.TOTP(r.json()["secret"]).now()}
    )
    assert r.status_code == 200, r.text
    csrf(client)
    recovery_codes = r.json().get('recovery_codes', [])
    r = client.post("/api/zk/issuance/offers")
    assert r.status_code == 200, r.text
    o = r.json()
    witness = dict(
        dob=o["dob"],
        holderSecret=zk.scalar(),
        credentialContext=o["credential_context"],
        schema="2",
    )
    inputs = dict(
        witness,
        nonce=o["nonce"],
        applicationContext=o["application_context"],
        sessionContext=o["session_context"],
        issuerSalt=o["issuer_salt"],
        attributeBinding=o["attribute_binding"],
    )
    binding = prove("credential_binding", inputs)
    altered = copy.deepcopy(binding)
    altered["public_signals"][1] = str(int(altered["public_signals"][1]) + 1)
    assert (
        client.post(
            "/api/zk/issuance/" + o["reference"] + "/proof", json=altered
        ).status_code
        == 422
    )
    r = client.post("/api/zk/issuance/" + o["reference"] + "/proof", json=binding)
    assert r.status_code == 200, r.text
    ident = administrator.get("/api/zk/issuance/requests").json()[0]["id"]
    r = administrator.post(f"/api/zk/issuance/{ident}/approve", json=body())
    assert r.status_code == 202 and r.json()["status"] == "Confirmed", r.text
    repeated = administrator.post(f"/api/zk/issuance/{ident}/approve", json=body())
    assert (
        repeated.status_code == 202
        and repeated.json()["transaction_hash"] == r.json()["transaction_hash"]
    )
    with Session() as db:
        row = db.get(Credential, r.json()["credential_id"])
        assert row.schema_version == 2 and row.proof_binding_verified_at
        assert db.get(Credential, legacy["credential_id"]).schema_version == 1
        ref, cid = row.credential_reference, row.id
        for model in (ZKIssuance, ProofChallenge, ProofVerification):
            assert not {
                "dob",
                "holder_secret",
                "holderSecret",
                "proof",
                "private_witness",
            } & set(model.__table__.columns.keys())
    return dict(witness=witness, reference=ref, id=cid, user_id=uid, recovery_codes=recovery_codes)


def request_proof(client, holder, claim="verified_identity", headers=None):
    r = client.post(
        "/api/zk/challenges",
        json={"credential_reference": holder["reference"], "requested_claim": claim},
        headers=headers,
    )
    assert r.status_code == 201, r.text
    c = r.json()
    inputs = dict(
        holder["witness"],
        commitment=c["commitment"],
        nonce=c["nonce"],
        applicationContext=c["application_context"],
        sessionContext=c["session_context"],
    )
    if "cutoff" in c:
        inputs["cutoff"] = str(c["cutoff"])
    proof = prove(c["circuit"], inputs)
    proof.update(
        challenge_reference=c["challenge_reference"],
        verification_session_reference=c["verification_session_reference"],
    )
    return c, proof, inputs


def result(client, payload, expected, headers=None):
    r = client.post("/api/zk/verify", json=payload, headers=headers)
    assert r.status_code == 200, r.text
    value = r.json()
    assert value["verification_status"] == expected, value
    assert value["claim_verified"] == (expected == "Verified")
    assert value["account_access_granted"] is False
    assert (
        not {"dob", "date_of_birth", "full_name", "address", "user_id", "holder_secret"}
        & value.keys()
    )
    return value


def test_adult_age_and_identity_possession(holder, client, administrator):
    for claim in ("age_over_18", "verified_identity", "credential_validity"):
        _, proof, _ = request_proof(client, holder, claim)
        result(client, proof, "Verified")
    stats = administrator.get("/api/zk/admin/overview").json()
    assert stats["successful"] == 3 and stats["total_requests"] == 3
    assert (
        client.post(
            "/api/zk/challenges",
            json={
                "credential_reference": holder["reference"],
                "requested_claim": "age_over_18",
                "cutoff": 20990101,
            },
        ).status_code
        == 422
    )


def test_underage_and_wrong_openings_rejected():
    inputs = dict(
        dob="20200101",
        holderSecret="1234567",
        credentialContext="7654321",
        schema="2",
        nonce="33",
        applicationContext="44",
        sessionContext="55",
        cutoff=str(zk.age_cutoff()),
    )
    prove("age_verification", inputs, fails=True)
    inputs["dob"] = "19960601"
    valid = prove("age_verification", inputs)
    inputs["commitment"] = valid["public_signals"][1]
    inputs["holderSecret"] = "1234568"
    prove("age_verification", inputs, fails=True)
    assert zk.age_cutoff(date(2024, 2, 29)) == 20060228
    assert zk.age_cutoff(date(2026, 6, 1)) == 20080601


def test_invalid_proof_and_modified_public_signals(holder, client):
    _, proof, _ = request_proof(client, holder)
    bad = copy.deepcopy(proof)
    bad["proof"]["pi_a"][0] = "0"
    result(client, bad, "Invalid Proof")
    bad = copy.deepcopy(proof)
    bad["public_signals"][2] = str(int(bad["public_signals"][2]) + 1)
    result(client, bad, "Invalid Proof")
    result(
        client,
        dict(proof, verification_session_reference=secrets.token_hex(24)),
        "Invalid Proof",
    )
    result(client, dict(proof, circuit_version="0.0.0"), "Invalid Proof")
    assert (
        client.post(
            "/api/zk/verify", json=dict(proof, holderSecret="secret")
        ).status_code
        == 422
    )
    result(client, proof, "Verified")


def test_expired_challenge_rejected(holder, client):
    c, proof, _ = request_proof(client, holder)
    with Session() as db:
        row = (
            db.query(ProofChallenge)
            .filter_by(challenge_reference=c["challenge_reference"])
            .one()
        )
        row.expires_at = now() - timedelta(seconds=1)
        db.commit()
    result(client, proof, "Challenge Expired")


def test_replayed_and_concurrent_proof_rejected(holder, client):
    _, proof, _ = request_proof(client, holder)
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(
            pool.map(lambda _: client.post("/api/zk/verify", json=proof), range(2))
        )
    assert all(r.status_code == 200 for r in responses)
    assert sorted(r.json()["verification_status"] for r in responses) == [
        "Invalid Proof",
        "Verified",
    ]
    result(client, proof, "Invalid Proof")


def test_cross_application_and_session_reuse_rejected(holder, client, administrator):
    apps = []
    for name in ("Verifier One", "Verifier Two"):
        r = administrator.post(
            "/api/zk/applications",
            json={
                "name": name,
                "audience": "https://example.test/" + name.replace(" ", ""),
                "allowed_claims": ["verified_identity"],
            },
        )
        assert r.status_code == 201, r.text
        a = r.json()
        apps.append(
            {
                "x-zk-application-id": a["application_id"],
                "x-zk-api-key": a["api_key"],
                "x-verity-request": "1",
            }
        )
        with Session() as db:
            assert db.get(ZKApplication, a["application_id"]).key_hash != a["api_key"]
    c, proof, _ = request_proof(client, holder, headers=apps[0])
    assert client.get("/api/zk/claims", headers=apps[0]).status_code == 200
    assert client.post("/api/zk/verify", json=proof, headers=apps[1]).status_code == 404
    foreign, _, _ = request_proof(client, holder, headers=apps[1])
    copied = dict(
        proof,
        challenge_reference=foreign["challenge_reference"],
        verification_session_reference=foreign["verification_session_reference"],
    )
    result(client, copied, "Invalid Proof", apps[1])
    result(client, proof, "Verified", apps[0])
    assert (
        client.post(
            "/api/zk/challenges",
            json={
                "credential_reference": holder["reference"],
                "requested_claim": "age_over_18",
            },
            headers=apps[0],
        ).status_code
        == 403
    )
    _, proof, _ = request_proof(client, holder)
    with Session() as db:
        row = (
            db.query(ProofChallenge)
            .filter_by(challenge_reference=proof["challenge_reference"])
            .one()
        )
        row.authentication_session = "different-login-session"
        db.commit()
    assert client.post("/api/zk/verify", json=proof).status_code == 403
    with TestClient(app, headers={"x-verity-request": "1"}) as anonymous:
        assert anonymous.post("/api/zk/verify", json=proof).status_code == 401
    bad = dict(apps[0], **{"x-zk-api-key": "wrong"})
    assert client.get("/api/zk/history", headers=bad).status_code == 401
    assert (
        administrator.post(
            "/api/zk/applications/" + apps[0]["x-zk-application-id"] + "/disable"
        ).status_code
        == 200
    )
    assert client.get("/api/zk/history", headers=apps[0]).status_code == 401


def test_suspended_and_revoked_credentials_rejected(holder, client, administrator):
    for action, expected in (
        ("suspend", "Credential Suspended"),
        ("reactivate", "Verified"),
        ("revoke", "Credential Revoked"),
    ):
        _, proof, _ = request_proof(client, holder)
        r = administrator.post(f"/api/credentials/{holder['id']}/{action}", json=body())
        assert r.status_code == 202 and r.json()["transaction_status"] == "Confirmed", (
            r.text
        )
        result(client, proof, expected)


def test_blockchain_and_verifier_unavailable_fail_closed(
    holder, client, monkeypatch, tmp_path
):
    _, proof, _ = request_proof(client, holder)
    with monkeypatch.context() as scoped:
        scoped.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:1")
        result(client, proof, "Verification Unavailable")
    shutil.copytree(zk.root(), tmp_path / zk.VERSION)
    (tmp_path / zk.VERSION / "credential_ownership/verification_key.json").write_text(
        "{}"
    )
    with monkeypatch.context() as scoped:
        scoped.setenv("VERITY_ZK_DIR", str(tmp_path))
        result(client, proof, "Verification Unavailable")
    result(client, proof, "Verified")
