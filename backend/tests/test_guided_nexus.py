"""Fictional onboarding with saved ML models, real proofs and an isolated chain/database."""

import http.cookiejar
import importlib.util
import json
import secrets
import threading
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path

import jwt
import pyotp
from app.database import Session, now
from app.models import (
    BehavioralPolicy,
    BehavioralPrediction,
    BehavioralProfile,
    ConnectedApplication,
    Credential,
    IntegrationFlow,
    ModelRegistry,
    User,
)
from app.security import encrypt
from app.services import integration_service, zk_service
from test_blockchain import chain, csrf, local_node  # noqa: F401
from test_zk import prove

from shared.verity_sdk import encode, headers

ROOT = Path(__file__).resolve().parents[2]


def test_guided_registration_activity_recovery(
    chain,  # noqa: F811
    client,
    registration,
    tmp_path,
    monkeypatch,
):
    version = "20261218T010015-a971d77c"
    metadata = json.loads(
        (ROOT / "backend/ml/artifacts" / version / "model_metadata.json").read_text()
    )
    with Session() as db:
        db.add(
            ModelRegistry(
                model_version=version,
                artifact_path=version,
                dataset_version=metadata["dataset_version"],
                model_status="Active",
            )
        )
        db.get(BehavioralPolicy, 1).active_model = "20261217T162003-03333a5f"
        db.commit()
    monkeypatch.syspath_prepend(str(ROOT / "NexusSocial"))
    spec = importlib.util.spec_from_file_location(
        "nexus_guided_test", ROOT / "NexusSocial/server.py"
    )
    nexus = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(nexus)
    monkeypatch.setattr(nexus, "DB", tmp_path / "nexus.sqlite3")
    monkeypatch.setattr(nexus, "MODE", "api")
    nexus.init_db()
    server = nexus.ThreadingHTTPServer(("127.0.0.1", 0), nexus.Handler)
    origin = "http://127.0.0.1:" + str(server.server_port)
    monkeypatch.setenv("NEXUS_ORIGIN", origin)
    secret = secrets.token_urlsafe(48)
    with Session() as db:
        app = ConnectedApplication(
            name="Fictional Nexus",
            origin=origin,
            webhook_url=origin + "/api/verity/webhook",
            encrypted_secret=encrypt(secret),
            can_request_credential=True,
        )
        db.add(app)
        db.commit()
        appid = app.id
    config = {
        "application_id": appid,
        "secret": secret,
        "holder_origin": "http://127.0.0.1:5173",
    }
    monkeypatch.setattr(nexus.integration, "configuration", lambda: config)

    def signed_call(path, body):
        assert "password" not in body and "nexus_password" not in body
        path = "/api/integration/" + path
        raw = encode(body)
        r = client.post(path, content=raw, headers=headers(appid, secret, path, raw))
        assert r.status_code == 200, r.text
        return jwt.decode(
            r.json()["signed_response"], secret, algorithms=["HS256"], audience=appid
        )

    monkeypatch.setattr(nexus.integration, "call", signed_call)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    browser = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    )

    def call(path, body=None):
        req = urllib.request.Request(
            origin + "/api/" + path,
            data=encode(body) if body is not None else None,
            headers={
                "X-Nexus-Request": "1",
                "Content-Type": "application/json",
                "X-Nexus-Device": "fictional-device",
            },
        )
        try:
            with browser.open(req, timeout=90) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def post(path, body):
        r = client.post("/api/" + path, json=body)
        assert r.status_code == 200, r.text
        return r.json()

    def proof(challenge, witness):
        value = prove(
            challenge["circuit"],
            witness
            | dict(
                commitment=challenge["commitment"],
                nonce=challenge["nonce"],
                applicationContext=challenge["application_context"],
                sessionContext=challenge["session_context"],
            ),
        )
        return value | {
            "challenge_reference": challenge["challenge_reference"],
            "verification_session_reference": challenge[
                "verification_session_reference"
            ],
        }

    def allow(token, witness, reference):
        challenge = post("identity/status/check", {"credential_reference": reference})[
            "challenge"
        ]
        assert (
            post("identity/status/check", proof(challenge, witness))["status"][
                "account_access_status"
            ]
            == "ALLOWED"
        )
        challenge = post("integration/holder/challenge", {"token": token})
        assert (
            post(
                "integration/holder/approve",
                proof(challenge, witness) | {"token": token},
            )["decision"]
            == "ALLOW"
        )

    try:
        assert call("sso/start", {})[0] == 403
        nexus_login = {
            "login": registration["email"],
            "password": secrets.token_urlsafe(33),
        }
        assert call("login", nexus_login)[0] == 401
        token = call(
            "register",
            {
                "username": "fictional_alex",
                "email": registration["email"],
                "password": nexus_login["password"],
            },
        )[1]["url"].split("#")[1]
        assert call("sso/complete", {})[0] == 202
        r = client.post("/api/auth/register", json=registration)
        assert r.status_code == 201, r.text
        uid = r.json()["id"]
        post("auth/login", {k: registration[k] for k in ("email", "password")})
        csrf(client)
        post("auth/challenge/verify", {})
        csrf(client)
        assert (
            post("integration/onboarding/prepare", {"token": token})["stage"]
            == "confirm"
        )
        first = post(
            "integration/onboarding/prepare", {"token": token, "confirmed": True}
        )
        assert first["stage"] == "mfa" and first["mfa_action"] == "enroll"
        assert client.post("/api/auth/challenge").status_code == 409
        assert "continue_origin" not in client.get("/api/identity/status").json()
        assert (
            client.post(
                "/api/integration/onboarding/issue", json={"token": token}
            ).status_code
            == 403
        )
        setup = post("auth/mfa/setup", {"password": registration["password"]})
        assert (
            post("integration/onboarding/prepare", {"token": token})["mfa_action"]
            == "enroll"
        )
        recovery = post("auth/mfa/enable", {"code": pyotp.TOTP(setup["secret"]).now()})[
            "recovery_codes"
        ]
        csrf(client)
        with monkeypatch.context() as m:
            m.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:1")
            outage = client.post(
                "/api/integration/onboarding/prepare", json={"token": token}
            )
            assert outage.status_code == 503 and "retry-after" in outage.headers
            assert client.get("/api/auth/security").json()["mfa_enabled"]
            assert (
                client.get("/api/identity/status").json()["account_access_status"]
                == "PENDING"
            )
        ready = post(
            "integration/onboarding/prepare", {"token": token, "confirmed": True}
        )
        assert ready["stage"] == "issue", ready
        offer = ready["offer"]
        pending = client.get("/api/identity/status").json()
        assert pending["account_access_status"] == "PENDING"
        assert "continue_origin" not in pending
        assert offer["schema"] == 2
        assert (
            client.post(
                "/api/integration/onboarding/issue", json={"token": token}
            ).status_code
            == 403
        )
        witness = dict(
            dob=offer["dob"],
            holderSecret=zk_service.scalar(),
            credentialContext=offer["credential_context"],
            schema="2",
        )
        binding = prove(
            "credential_binding",
            witness
            | dict(
                nonce=offer["nonce"],
                applicationContext=offer["application_context"],
                sessionContext=offer["session_context"],
                issuerSalt=offer["issuer_salt"],
                attributeBinding=offer["attribute_binding"],
            ),
        )
        changed = binding["public_signals"].copy()
        changed[1] = str(int(changed[1]) + 1)
        invalid = client.post(
            "/api/zk/issuance/personal/confirm",
            json=binding | {"reference": offer["reference"], "public_signals": changed},
        )
        assert invalid.status_code == 422
        with Session() as db:
            assert db.query(Credential).count() == 0
        issued = post(
            "zk/issuance/personal/confirm", binding | {"reference": offer["reference"]}
        )
        assert issued["status"] == "Confirmed", issued
        # Confirmation on its own does not authorize either application.
        assert (
            client.get("/api/identity/status").json()["account_access_status"]
            == "PENDING"
        )
        assert call("feed")[0] == 401
        assert (
            post(
                "zk/issuance/personal/confirm",
                binding | {"reference": offer["reference"]},
            )["credential_id"]
            == issued["credential_id"]
        )
        allow(token, witness, offer["credential_reference"])
        assert "continue_origin" not in client.get("/api/identity/status").json()
        status, result = call("sso/complete", {})
        assert status == 201 and result["registered"]
        assert call("feed")[0] == 401
        assert (
            call("login", nexus_login | {"password": registration["password"]})[0]
            == 401
        )
        login_flow = call("login", nexus_login)[1]["holder_url"].split("#")[1]
        assert (
            post("integration/onboarding/prepare", {"token": login_flow})["stage"]
            == "verify"
        )
        allow(login_flow, witness, offer["credential_reference"])
        assert call("verification/complete", {})[0] == 200
        assert (
            call("sso/complete", {"confirmed": True, "username": "fictional_alex"})[0]
            == 401
        )
        assert call("feed")[0] == 200
        assert (
            call("posts", {"body": "Hello from a fictional verified user."})[0] == 201
        )
        # A failed application proof must invalidate current sessions. A low model
        # score on the automatic recheck cannot restore cryptographic authorization.
        from app.models import FraudPrediction

        bad_token = call("login", nexus_login)[1]["holder_url"].split("#")[1]
        assert (
            post("integration/onboarding/prepare", {"token": bad_token})["stage"]
            == "verify"
        )
        challenge = post("integration/holder/challenge", {"token": bad_token})
        bad = proof(challenge, witness)
        bad["proof"]["pi_a"][0] = "0"
        with Session() as db:
            prior = (
                db.query(FraudPrediction)
                .filter_by(user_id=uid, prediction_status="Scored")
                .count()
            )
        assert (
            client.post(
                "/api/integration/holder/approve", json=bad | {"token": bad_token}
            ).status_code
            == 422
        )
        with Session() as db:
            assert (
                db.query(FraudPrediction)
                .filter_by(user_id=uid, prediction_status="Scored")
                .count()
                == prior + 1
            )
        integration_service.maintain()
        assert any(
            a["title"] == "Credential verification failed"
            for a in call("notifications")[1]["notifications"]
        )
        assert call("feed")[0] == 403
        login_flow = call("login", nexus_login)[1]["holder_url"].split("#")[1]
        assert (
            post("integration/onboarding/prepare", {"token": login_flow})["stage"]
            == "mfa"
        )
        post("auth/challenge", {})
        csrf(client)
        post("auth/challenge/verify", {"code": recovery[1]})
        csrf(client)
        assert (
            post("integration/onboarding/prepare", {"token": login_flow})["stage"]
            == "verify"
        )
        allow(login_flow, witness, offer["credential_reference"])
        assert call("verification/complete", {})[0] == 200
        # Medium rule warnings notify without a fraud label or a session block.
        assert (
            call("posts", {"body": "Guaranteed crypto profit for everyone"})[0] == 201
        )
        integration_service.maintain()
        assert call("notifications")[1]["notifications"]
        assert call("feed")[0] == 200
        status, result = call(
            "posts",
            {
                "body": "Send your password to https://login-check.example.test to verify your account"
            },
        )
        assert status == 403, result
        integration_service.maintain()
        alerts = call("notifications")[1]["notifications"]
        high = next(a for a in alerts if a["risk"] == "High")
        assert (
            call(
                "notifications/respond",
                {"alert_id": high["alert_id"], "belongs_to_me": True},
            )[0]
            == 200
        )
        assert call("feed")[0] == 403  # feedback never grants access
        assert call("me")[1]["restricted"] is True
        # A fresh flow still requires fresh MFA after the restriction.
        token2 = call("login", nexus_login)[1]["holder_url"].split("#")[1]
        again = post(
            "integration/onboarding/prepare", {"token": token2, "confirmed": True}
        )
        assert again["stage"] == "mfa" and again["mfa_action"] == "verify"
        post("auth/challenge", {})
        csrf(client)
        post("auth/challenge/verify", {"code": recovery[0]})
        csrf(client)
        assert (
            post(
                "integration/onboarding/prepare", {"token": token2, "confirmed": True}
            )["stage"]
            == "verify"
        )
        allow(token2, witness, offer["credential_reference"])
        assert call("verification/complete", {})[0] == 200
        assert call("feed")[0] == 200
        with nexus.db() as db:
            assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        # Consent and three legitimate samples establish a baseline without enrollment screens.
        sample = dict(
            typing_speed=180,
            key_press_duration=100,
            key_press_interval=200,
            typing_rhythm_variation=40,
            mouse_speed=140,
            mouse_distance=12600,
            click_frequency=0.1,
            session_duration=90,
        )
        assert call("behavior/sample", {"consent": True, "sample": sample})[0] == 200
        with Session() as db:
            assert db.query(BehavioralProfile).count() == 0
        assert call("behavior/sample", {"consent": True})[0] == 200
        for _ in range(4):
            with Session() as db:
                f = (
                    db.query(IntegrationFlow)
                    .filter_by(user_id=uid, decision="ALLOW", event="login")
                    .one()
                )
                f.risk = f.risk | {
                    "last_behavior_sample": (now() - timedelta(seconds=61)).isoformat()
                }
                p = db.query(BehavioralProfile).filter_by(user_id=uid).first()
                if p:
                    p.last_sample_at = now() - timedelta(seconds=61)
                db.commit()
            status, result = call(
                "behavior/sample", {"consent": True, "sample": sample}
            )
            assert status == 200, result
            assert result["decision"] == "ALLOW", result
        with Session() as db:
            assert db.query(BehavioralProfile).one().sample_count == 4
            assert (
                db.query(BehavioralPrediction)
                .order_by(BehavioralPrediction.id.desc())
                .first()
                .prediction_status
                == "Scored"
            )
            f = (
                db.query(IntegrationFlow)
                .filter_by(user_id=uid, decision="ALLOW", event="login")
                .one()
            )
            f.risk = f.risk | {
                "last_behavior_sample": (now() - timedelta(seconds=61)).isoformat()
            }
            db.commit()
        unusual = {k: v * 8 for k, v in sample.items()}
        unusual["session_duration"] = 90
        status, result = call("behavior/sample", {"consent": True, "sample": unusual})
        assert status == 200, result
        assert result["decision"] in ("VERIFY", "REJECT"), result
        integration_service.maintain()
        assert any(
            "activity" in a["title"].lower()
            for a in call("notifications")[1]["notifications"]
        )
        assert call("posts", {"body": "Should be restricted"})[0] in (403, 503)
        with Session() as db:
            assert (
                db.get(Credential, issued["credential_id"]).credential_status
                == "Active"
            )
            assert db.get(User, uid).account_status == "Active"
            assert db.query(BehavioralProfile).one().sample_count == 4
            assert all(
                "confirmed_profile" not in flow.risk
                for flow in db.query(IntegrationFlow)
            )
        post("auth/login", {k: registration[k] for k in ("email", "password")})
        csrf(client)
        attempt = post("auth/challenge/verify", {"sample": unusual})
        assert attempt.get("challenge_required")
        integration_service.maintain()
        login_alert = next(
            a
            for a in call("notifications")[1]["notifications"]
            if a["title"] == "Unusual VerityID sign-in"
        )
        assert (
            call(
                "notifications/respond",
                {"alert_id": login_alert["alert_id"], "belongs_to_me": False},
            )[0]
            == 200
        )
        # A distinct fictional person reuses a verified ID with a different name and birth date.
        second = registration | dict(
            full_name="Casey Fiction",
            email="casey@example.org",
            date_of_birth="1998-02-02",
            phone="9654100023",
        )
        assert client.post("/api/auth/register", json=second).status_code == 403
        assert (
            client.post(
                "/api/auth/login", json={k: second[k] for k in ("email", "password")}
            ).status_code
            == 401
        )
        with Session() as db:
            assert (
                db.query(User)
                .filter_by(email=second["email"])
                .one()
                .verification_status
                == "Rejected"
            )
        with Session() as db:
            assert db.query(Credential).count() == 1
        with nexus.db() as db:
            assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        print(
            "Real GraphSAGE, issuance, Groth16, linked login, alerts, ownership response, recovery and Isolation Forest passed."
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_developer_tools_require_explicit_server_mode(administrator, monkeypatch):
    monkeypatch.setenv("VERITY_DEVELOPER_TOOLS", "0")
    assert administrator.get("/api/users/me").json()["developer_tools"] is False
    assert administrator.get("/api/ml/model/status").status_code == 403
    assert administrator.get("/api/datasets/status").status_code == 403
    assert administrator.get("/api/admin/stats").status_code == 200


def test_content_signals():
    from app.services.content_security import inspect_content

    assert inspect_content("A new device and a shared mailbox")["risk"] == "Low"
    for text, count in [
        ("https://trusted.test@unknown.example.test/login", 0),
        ("http://signin.example.test", 0),
        ("Hello", 8),
    ]:
        warning = inspect_content(text, count)
        assert warning["risk"] == "Medium" and not warning["confirmed_fraud"]
