import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from uuid import uuid4

import pytest
from web3 import Web3

from app.database import Session, now
from app.models import BlockchainTransaction as Tx
from app.models import (
    Credential,
    CredentialStatusHistory,
    SessionSecurity,
)
from app.security import encrypt
from app.services import credential_service as service
from app.services.blockchain_service import Registry, hexstr

BLOCKCHAIN = Path(__file__).resolve().parents[2] / "blockchain"


@pytest.fixture(scope="module")
def local_node():
    url = "http://127.0.0.1:18545"
    web3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 2}))
    assert not web3.is_connected(), "Blockchain test port 18545 is already occupied"
    process = subprocess.Popen(
        [
            shutil.which("node"),
            "node_modules/hardhat/dist/src/cli.js",
            "node",
            "--network",
            "local",
            "--hostname",
            "127.0.0.1",
            "--port",
            "18545",
        ],
        cwd=BLOCKCHAIN,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        for _ in range(120):
            if web3.is_connected():
                break
            if process.poll() is not None:
                raise AssertionError("Hardhat test node exited")
            time.sleep(0.25)
        assert web3.is_connected()
        yield web3
    finally:
        process.terminate()
        process.wait(timeout=15)


@pytest.fixture
def chain(local_node, monkeypatch, tmp_path):
    w = local_node
    account = w.eth.account.create()
    w.provider.make_request("hardhat_setBalance", [account.address, hex(10**21)])
    artifact = json.loads(
        (
            BLOCKCHAIN
            / "artifacts/contracts/VerityIDCredentialRegistry.sol/VerityIDCredentialRegistry.json"
        ).read_text()
    )
    instance = "0x" + secrets.token_hex(32)
    factory = w.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    tx = factory.constructor(
        account.address, account.address, instance
    ).build_transaction({"from": account.address, "nonce": 0, "chainId": 31337})
    signed = account.sign_transaction(tx)
    receipt = w.eth.wait_for_transaction_receipt(
        w.eth.send_raw_transaction(signed.raw_transaction)
    )
    metadata = {
        "network": "Hardhat test",
        "chain_id": 31337,
        "contract_address": receipt.contractAddress,
        "deployment_id": instance,
        "block_number": receipt.blockNumber,
        "block_hash": hexstr(receipt.blockHash),
        "code_hash": hexstr(Web3.keccak(w.eth.get_code(receipt.contractAddress))),
        "issuer_address": account.address,
        "abi": artifact["abi"],
    }
    path = tmp_path / "deployment.json"
    path.write_text(json.dumps(metadata))
    monkeypatch.setenv("BLOCKCHAIN_DEPLOYMENT", str(path))
    monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:18545")
    monkeypatch.setenv("BLOCKCHAIN_PRIVATE_KEY", hexstr(account.key))
    monkeypatch.setenv("BLOCKCHAIN_CHAIN_ID", "31337")
    monkeypatch.setenv("BLOCKCHAIN_VERIFIER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("BLOCKCHAIN_CONFIRMATIONS", "1")
    return w, account, metadata, path


def csrf(c):
    c.headers["x-csrf-token"] = c.cookies.get("verity_csrf", "")


def setup(client, administrator, registration):
    uid = client.post("/api/auth/register", json=registration).json()["id"]
    assert (
        administrator.put(
            "/api/admin/users/" + uid + "/verification", json={"status": "Verified"}
        ).status_code
        == 200
    )
    assert administrator.get("/api/auth/security").json()["mfa_enabled"]
    client.post(
        "/api/auth/login", json={k: registration[k] for k in ("email", "password")}
    )
    csrf(client)
    assert "id" in client.post("/api/auth/challenge/verify", json={}).json()
    csrf(client)
    return uid


def body(**extra):
    return {
        "request_id": str(uuid4()),
        "reason": "Reviewed fictional identity evidence",
        "confirmed": True,
        **extra,
    }


def issue(admin, uid):
    r = admin.post("/api/credentials/issue", json=body(user_id=uid, valid_days=365))
    assert r.status_code == 202, r.text
    assert r.json()["transaction_status"] == "Confirmed", r.text
    return r.json()


def test_registry_api_lifecycle_and_privacy(chain, client, administrator, registration):
    uid = setup(client, administrator, registration)
    assert (
        administrator.get("/api/blockchain/status").json()["connection_status"]
        == "Connected"
    )
    tx = issue(administrator, uid)
    ident = tx["credential_id"]
    credential = client.get("/api/credentials/me").json()[0]
    ref = credential["credential_reference"]
    assert credential["verification_status"] == "Valid"
    data = client.post(
        "/api/credentials/verify", json={"credential_reference": ref}
    ).json()
    assert data["valid"] and not data["ownership_verified"]
    assert (
        client.post("/api/credentials/issue", json=body(user_id=uid)).status_code == 403
    )
    assert (
        client.post(f"/api/credentials/{ident}/revoke", json=body()).status_code == 403
    )
    assert not set(data) & {
        "user_id",
        "email",
        "phone",
        "full_name",
        "credential_commitment",
    }
    assert issue(administrator, uid)["transaction_hash"] == tx["transaction_hash"]
    for action, expected in (
        ("suspend", "Suspended"),
        ("reactivate", "Valid"),
        ("revoke", "Revoked"),
    ):
        r = administrator.post(f"/api/credentials/{ident}/{action}", json=body())
        assert r.status_code == 202, r.text
        assert r.json()["transaction_status"] == "Confirmed", r.text
        assert (
            client.get(f"/api/credentials/{ident}/status").json()["verification_status"]
            == expected
        )
    assert (
        administrator.post(
            f"/api/credentials/{ident}/reactivate", json=body()
        ).status_code
        == 409
    )
    assert len(client.get(f"/api/credentials/{ident}/history").json()) == 4
    service.reconcile()
    assert len(client.get(f"/api/credentials/{ident}/history").json()) == 4
    with Session() as db:
        row = db.get(Credential, ident)
        assert row.credential_commitment not in (
            registration["email"],
            registration["phone"],
        )
        assert db.query(CredentialStatusHistory).count() == 4
    assert administrator.get("/api/blockchain/events").json()["total"] == 4


def test_pending_confirmations_and_expiration(
    chain, client, administrator, registration, monkeypatch
):
    uid = setup(client, administrator, registration)
    w = chain[0]
    snapshot = w.provider.make_request("evm_snapshot", [])["result"]
    monkeypatch.setenv("BLOCKCHAIN_CONFIRMATIONS", "2")
    w.provider.make_request("evm_setAutomine", [False])
    try:
        result = administrator.post(
            "/api/credentials/issue", json=body(user_id=uid, valid_days=1)
        )
        assert result.status_code == 202, result.text
        assert result.json()["transaction_status"] == "Pending"
        ident = result.json()["credential_id"]
        assert (
            client.get(f"/api/credentials/{ident}/status").json()["verification_status"]
            != "Valid"
        )
        w.provider.make_request("evm_mine", [])
        service.reconcile()
        with Session() as db:
            assert db.query(Tx).first().transaction_status == "Pending"
        w.provider.make_request("evm_mine", [])
        service.reconcile()
        assert (
            client.get(f"/api/credentials/{ident}/status").json()["verification_status"]
            == "Valid"
        )
        with Session() as db:
            reference = db.get(Credential, ident).credential_reference
        expiration = Registry().contract.functions.getCredential(reference).call()[3]
        w.provider.make_request("evm_setNextBlockTimestamp", [expiration + 1])
        w.provider.make_request("evm_mine", [])
        w.provider.make_request("evm_mine", [])
        assert (
            client.post(
                "/api/credentials/verify", json={"credential_reference": reference}
            ).json()["result"]
            == "Expired"
        )
    finally:
        w.provider.make_request("evm_setAutomine", [True])
        w.provider.make_request("evm_revert", [snapshot])


def test_authorization_mfa_and_idempotency(chain, client, administrator, registration):
    uid = client.post("/api/auth/register", json=registration).json()["id"]
    with Session() as db:
        db.query(SessionSecurity).one().mfa_verified_at = now().replace(year=2020)
        db.commit()
    assert (
        administrator.post("/api/credentials/issue", json=body(user_id=uid)).status_code
        == 403
    )
    assert administrator.post("/api/auth/challenge").status_code == 200
    csrf(administrator)
    assert (
        administrator.post(
            "/api/auth/challenge/verify",
            json={"code": administrator.test_recovery_codes.pop()},
        ).json()["role"]
        == "Admin"
    )
    csrf(administrator)
    assert (
        administrator.post("/api/credentials/issue", json=body(user_id=uid)).status_code
        == 409
    )
    administrator.put(
        "/api/admin/users/" + uid + "/verification", json={"status": "Verified"}
    )
    request = body(user_id=uid)
    one = administrator.post("/api/credentials/issue", json=request)
    assert one.status_code == 202, one.text
    assert (
        administrator.post("/api/credentials/issue", json=request).json()[
            "transaction_hash"
        ]
        == one.json()["transaction_hash"]
    )
    assert (
        administrator.post(
            "/api/credentials/issue",
            json=request | {"reason": "Different investigation context"},
        ).status_code
        == 409
    )
    assert client.get("/api/blockchain/transactions").status_code == 401
    assert (
        client.post("/api/credentials/issue", json=body(user_id=uid)).status_code == 401
    )
    assert client.get("/api/credentials/1/status").status_code == 401
    with Session() as db:
        for s in db.query(SessionSecurity):
            s.mfa_verified_at = now().replace(year=2020)
        db.commit()
    assert (
        administrator.post(
            f"/api/credentials/{one.json()['credential_id']}/revoke", json=body()
        ).status_code
        == 403
    )


def test_outage_configuration_and_external_verification(
    chain, client, administrator, registration, monkeypatch
):
    uid = setup(client, administrator, registration)
    tx = issue(administrator, uid)
    ref = client.get("/api/credentials/me").json()[0]["credential_reference"]
    client.cookies.clear()
    client.headers["x-verity-verifier-key"] = os.environ["BLOCKCHAIN_VERIFIER_KEY"]
    assert (
        client.post(
            "/api/credentials/verify", json={"credential_reference": ref}
        ).json()["result"]
        == "Valid"
    )
    assert (
        client.get(f"/api/credentials/{tx['credential_id']}/history").status_code == 401
    )
    client.headers["x-verity-verifier-key"] = "bad"
    assert (
        client.post(
            "/api/credentials/verify", json={"credential_reference": ref}
        ).status_code
        == 401
    )
    client.headers["x-verity-verifier-key"] = os.environ["BLOCKCHAIN_VERIFIER_KEY"]
    monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:18546")
    r = client.post("/api/credentials/verify", json={"credential_reference": ref})
    assert r.json()["result"] == "Verification Unavailable" and not r.json()["valid"]
    monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:18545")
    metadata = json.loads(chain[3].read_text())
    metadata["deployment_id"] = "0x" + secrets.token_hex(32)
    chain[3].write_text(json.dumps(metadata))
    assert (
        client.post(
            "/api/credentials/verify", json={"credential_reference": ref}
        ).json()["result"]
        == "Verification Unavailable"
    )


def test_pending_restart_failed_receipt_and_reconciliation(
    chain, client, administrator, registration, monkeypatch
):
    uid = setup(client, administrator, registration)
    w, signer, metadata, _ = chain
    real = service.reconcile
    monkeypatch.setattr(
        service, "reconcile", lambda: {"message": "Worker intentionally paused"}
    )
    prepared = administrator.post(
        "/api/credentials/issue", json=body(user_id=uid)
    ).json()
    assert prepared["transaction_status"] == "Prepared"
    ident = prepared["credential_id"]
    assert (
        client.get(f"/api/credentials/{ident}/status").json()["verification_status"]
        == "Not Found"
    )
    monkeypatch.setattr(service, "reconcile", real)
    assert real()["message"] == "Blockchain synchronized"
    assert (
        client.get(f"/api/credentials/{ident}/status").json()["verification_status"]
        == "Valid"
    )
    with Session() as db:
        row = db.get(Credential, ident)
        ref = row.credential_reference
        row.credential_status = "Suspended"
        db.commit()
    real()
    with Session() as db:
        assert db.get(Credential, ident).credential_status == "Active"
    reg = Registry()
    # Direct authorized chain change must appear without any application transaction row.
    tx = reg.contract.functions.suspendCredential(ref).build_transaction(
        {
            "from": signer.address,
            "nonce": w.eth.get_transaction_count(signer.address),
            "chainId": 31337,
        }
    )
    receipt = w.eth.wait_for_transaction_receipt(
        w.eth.send_raw_transaction(signer.sign_transaction(tx).raw_transaction)
    )
    assert receipt.status == 1
    real()
    assert (
        client.get(f"/api/credentials/{ident}/status").json()["verification_status"]
        == "Suspended"
    )
    # Force an actual reverted transaction into the durable outbox to exercise receipt handling.
    with Session() as db:
        row = db.get(Credential, ident)
        invalid = reg.contract.functions.suspendCredential(ref).build_transaction(
            {
                "from": signer.address,
                "nonce": w.eth.get_transaction_count(signer.address),
                "chainId": 31337,
                "gas": 150000,
            }
        )
        signed = signer.sign_transaction(invalid)
        actor = db.query(Tx).first().performed_by
        db.add(
            Tx(
                credential_id=ident,
                transaction_hash=hexstr(signed.hash),
                transaction_type="Suspend",
                encrypted_raw_transaction=encrypt(hexstr(signed.raw_transaction)),
                nonce=invalid["nonce"],
                performed_by=actor,
                action_reason="Deliberate failed transition integration test",
                request_id=str(uuid4()),
                request_digest="test",
            )
        )
        db.commit()
    real()
    with Session() as db:
        assert (
            db.query(Tx).order_by(Tx.id.desc()).first().transaction_status == "Failed"
        )


def test_launcher_reuses_address_on_new_chain(local_node, tmp_path):
    """The last address can be empty before deployment and occupied one block later."""
    w = local_node
    signer = w.eth.account.create()
    w.provider.make_request("hardhat_setBalance", [signer.address, hex(10**21)])
    from eth_utils import keccak
    import rlp

    expected = Web3.to_checksum_address(
        keccak(rlp.encode([bytes.fromhex(signer.address[2:]), 0]))[-20:]
    )
    assert not w.eth.get_code(expected)
    path = tmp_path / "local.json"
    path.write_text(json.dumps({"contract_address": expected}))
    env = dict(
        os.environ,
        BLOCKCHAIN_RPC_URL="http://127.0.0.1:18545",
        BLOCKCHAIN_DEPLOYMENT=str(path),
        BLOCKCHAIN_PRIVATE_KEY=Web3.to_hex(signer.key),
    )
    for _ in range(2):
        subprocess.run(
            [shutil.which("node"), "scripts/ensure-deployment.mjs"],
            env=env,
            cwd=BLOCKCHAIN,
            check=True,
            timeout=40,
        )
        meta = json.loads(path.read_text())
        assert meta["contract_address"] == expected
        assert meta["code_hash"] == Web3.to_hex(Web3.keccak(w.eth.get_code(expected)))
        assert w.eth.get_transaction_count(signer.address) == 1
