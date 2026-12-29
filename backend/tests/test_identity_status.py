"""Phase 7 integration: no authorization mocks; actual Groth16 and Ethereum."""

from datetime import timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_blockchain import body, csrf
from test_zk import chain, holder, local_node, prove  # noqa: F401

from app.database import Session, now
from app.main import app
from app.models import Alert, Audit, Credential, ProofChallenge, SessionSecurity, User


def identity_proof(client, holder, retry=False):
    r = client.post(
        "/api/identity/reverify" if retry else "/api/identity/status/check", json={}
    )
    assert r.status_code == 200 and "challenge" in r.json(), r.text
    c = r.json()["challenge"]
    inputs = dict(
        holder["witness"],
        commitment=c["commitment"],
        nonce=c["nonce"],
        applicationContext=c["application_context"],
        sessionContext=c["session_context"],
    )
    p = prove(c["circuit"], inputs)
    return p | {
        "challenge_reference": c["challenge_reference"],
        "verification_session_reference": c["verification_session_reference"],
    }


def checked(client, proof, expected):
    r = client.post("/api/identity/status/check", json=proof)
    assert r.status_code == 200, r.text
    assert r.json()["status"]["account_access_status"] == expected, r.text
    return r.json()


def test_valid_proof_enforces_session_access_and_replay_recovery(
    holder, client, administrator
):
    for path in ("/api/devices", "/api/identity", "/api/login-history"):
        assert client.get(path).status_code == 403
    assert (
        client.get("/api/identity/status").json()["account_access_status"] == "PENDING"
    )
    proof = identity_proof(client, holder)
    # The generic Phase 6 endpoint cannot consume an access-purpose challenge.
    assert client.post("/api/zk/verify", json=proof).status_code == 403
    result = checked(client, proof, "ALLOWED")
    assert result["status"]["message"] == "Identity is Valid"
    assert client.get("/api/identity").status_code == 200
    checked(client, proof, "BLOCKED")
    assert client.get("/api/devices").status_code == 403
    assert client.get("/api/activity/summary").status_code == 200
    assert client.get("/api/integration/applications").status_code == 403
    assert client.get("/api/auth/security").status_code == 200
    assert client.get("/api/zk/credentials").status_code == 200
    # A failed recovery request must not hide the existing block from administrators.
    retry = client.post(
        "/api/identity/reverify", json={"credential_reference": "0x" + "ab" * 32}
    )
    assert (
        retry.status_code == 200
        and retry.json()["status"]["account_access_status"] == "BLOCKED"
    )
    with Session() as db:
        assert (
            db.query(Alert)
            .filter_by(user_id=holder["user_id"], alert_source="IdentityStatus")
            .count()
            == 1
        )
        assert db.get(Credential, holder["id"]).credential_status == "Active"
    checked(client, identity_proof(client, holder, True), "ALLOWED")
    assert client.get("/api/devices").status_code == 200
    records = client.get("/api/identity/status/history").json()["records"]
    assert [
        r["account_access_status"] for r in records if r["check_source"] == "Proof"
    ] == [
        "ALLOWED",
        "BLOCKED",
        "ALLOWED",
    ]
    assert (
        administrator.get("/api/admin/identity/status").json()["statistics"][
            "allowed_accounts"
        ]
        == 1
    )


def test_invalid_proof_revokes_other_sessions_and_allows_secure_retry(
    holder, client, registration
):
    checked(client, identity_proof(client, holder), "ALLOWED")
    with TestClient(
        app, headers={"x-device-id": str(uuid4()), "x-verity-request": "1"}
    ) as other:
        r = other.post(
            "/api/auth/login", json={k: registration[k] for k in ("email", "password")}
        )
        assert r.status_code == 200, r.text
        csrf(other)
        r = other.post(
            "/api/auth/challenge/verify", json={"code": holder["recovery_codes"][0]}
        )
        assert r.status_code == 200 and "id" in r.json(), r.text
        csrf(other)
        assert other.get("/api/devices").status_code == 403  # no inherited grant
        summary = other.get("/api/activity/summary").json()
        assert summary["credentials"][0]["zkp_result"] == "Verified"
        assert not other.get("/api/users/me").json()["session_identity_allowed"]
        assert other.get("/api/integration/applications").status_code == 403
        checked(other, identity_proof(other, holder), "ALLOWED")
        assert other.get("/api/integration/applications").status_code == 200
        stolen = other.cookies.get("verity_session")
        bad = identity_proof(client, holder)
        bad["proof"]["pi_a"][0] = "0"
        checked(client, bad, "BLOCKED")
        assert other.get("/api/users/me").status_code == 401
        assert other.get("/api/activity/summary").status_code == 401
        checked(client, identity_proof(client, holder, True), "ALLOWED")
        other.cookies.set("verity_session", stolen)
        assert other.get("/api/devices").status_code == 401


@pytest.mark.parametrize(
    "action,result",
    [("suspend", "Credential Suspended"), ("revoke", "Credential Revoked")],
)
def test_live_credential_changes_block_protected_requests(
    holder, client, administrator, action, result
):
    checked(client, identity_proof(client, holder), "ALLOWED")
    r = administrator.post(f"/api/credentials/{holder['id']}/{action}", json=body())
    assert r.status_code == 202, r.text
    assert client.get("/api/identity").status_code == 403
    assert (
        client.get("/api/identity/status").json()["account_access_status"] == "BLOCKED"
    )
    credential = client.get("/api/activity/summary").json()["credentials"][0]
    assert credential["verification_status"] == result.removeprefix("Credential ")
    assert client.get("/api/integration/applications").status_code == 403
    data = checked(client, identity_proof(client, holder, True), "BLOCKED")
    assert data["check"]["zkp_result"] == result
    if action == "suspend":
        assert (
            administrator.post(
                f"/api/credentials/{holder['id']}/reactivate", json=body()
            ).status_code
            == 202
        )
        checked(client, identity_proof(client, holder, True), "ALLOWED")


def test_expired_credential_and_challenge_are_distinct(holder, client, chain):
    p = identity_proof(client, holder)
    with Session() as db:
        c = (
            db.query(ProofChallenge)
            .filter_by(challenge_reference=p["challenge_reference"])
            .one()
        )
        c.expires_at = now() - timedelta(seconds=1)
        db.commit()
    checked(client, p, "PENDING")
    p = identity_proof(client, holder, True)
    w = chain[0]
    snapshot = w.provider.make_request("evm_snapshot", [])["result"]
    try:
        w.provider.make_request("evm_increaseTime", [366 * 24 * 3600])
        w.provider.make_request("evm_mine", [])
        result = checked(client, p, "BLOCKED")
        assert result["check"]["zkp_result"] == "Credential Expired"
    finally:
        w.provider.make_request("evm_revert", [snapshot])


def test_outage_and_unexpected_verifier_error_restrict_without_fraud(
    holder, client, monkeypatch
):
    checked(client, identity_proof(client, holder), "ALLOWED")
    with monkeypatch.context() as m:
        m.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:1")
        assert client.get("/api/devices").status_code == 403
        state = client.get("/api/identity/status").json()
        assert state["account_access_status"] == "PENDING"
        credential = client.get("/api/activity/summary").json()["credentials"][0]
        assert credential["verification_status"] == "Verification Unavailable"
        assert credential["current_blockchain_status"] is None
        assert client.get("/api/integration/applications").status_code == 403
        r = client.post("/api/identity/reverify", json={})
        assert r.json()["status"]["account_access_status"] == "PENDING"
    unconfirmed = identity_proof(client, holder, True)
    with monkeypatch.context() as m:
        m.setenv("BLOCKCHAIN_CONFIRMATIONS", "100000")
        pending = checked(client, unconfirmed, "PENDING")
        assert pending["check"]["zkp_result"] == "Verification Unavailable"
    with Session() as db:
        assert db.query(Alert).filter_by(alert_source="IdentityStatus").count() == 0
    p = identity_proof(client, holder, True)
    from app.services import zk_service

    with monkeypatch.context() as m:

        def failed(*args, **kwargs):
            raise RuntimeError("Injected unavailable verifier")

        m.setattr(zk_service, "verify", failed)
        checked(client, p, "PENDING")
    checked(client, identity_proof(client, holder, True), "ALLOWED")


def test_admin_review_requires_fresh_proof_and_preserves_suspension(
    holder, client, administrator
):
    action = {
        "user_id": holder["user_id"],
        "action": "restore",
        "reason": "Reviewed identity evidence and status",
    }
    assert (
        administrator.post("/api/admin/identity/review", json=action).status_code == 409
    )
    action["action"] = "request_verification"
    assert (
        administrator.post("/api/admin/identity/review", json=action).status_code == 200
    )
    checked(client, identity_proof(client, holder, True), "PENDING")
    assert client.get("/api/devices").status_code == 403
    action["action"] = "restore"
    assert (
        administrator.post("/api/admin/identity/review", json=action).status_code == 200
    )
    assert client.get("/api/devices").status_code == 200
    with Session() as db:
        u = db.get(User, holder["user_id"])
        u.account_status = "Suspended"
        db.commit()
    assert (
        administrator.post("/api/admin/identity/review", json=action).status_code == 409
    )
    assert client.get("/api/devices").status_code == 403
    with Session() as db:
        assert db.get(User, holder["user_id"]).account_status == "Suspended"
        assert (
            db.query(Audit).filter(Audit.action.like("Identity access %")).count() == 2
        )


def test_expired_grant_cannot_be_restored_and_client_status_is_ignored(
    holder, client, administrator
):
    p = identity_proof(client, holder)
    assert (
        client.post(
            "/api/identity/status/check", json=p | {"account_access_status": "ALLOWED"}
        ).status_code
        == 422
    )
    checked(client, p, "ALLOWED")
    with Session() as db:
        s = db.query(SessionSecurity).filter_by(user_id=holder["user_id"]).first()
        s.identity_valid_until = now() - timedelta(seconds=1)
        db.commit()
    assert client.get("/api/devices").status_code == 403
    assert client.get("/api/activity/summary").status_code == 200
    assert client.get("/api/integration/applications").status_code == 403
    assert (
        administrator.post(
            "/api/admin/identity/review",
            json={
                "user_id": holder["user_id"],
                "action": "restore",
                "reason": "Attempt restoration with stale evidence",
            },
        ).status_code
        == 409
    )
