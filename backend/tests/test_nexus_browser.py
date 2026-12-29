"""Exercise both web apps over HTTP using a fresh database and disposable Ethereum registry."""

import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from app.database import Session, initialize_schema
from app.main import app
from app.models import (
    BehavioralPrediction,
    BlockchainTransaction,
    ConnectedApplication,
    Credential,
    FraudPrediction,
    IdentityLink,
    ModelRegistry,
    ProofVerification,
    User,
    ZKIssuance,
)
from app.security import encrypt, hasher
from app.services.fraud_detection import register_model
from test_blockchain import chain, local_node  # noqa: F401
from test_nexus_password_reset import reset_cli  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.mark.parametrize(
    "existing", [True, False], ids=["pending-account", "new-account"]
)
def test_nexus_browser(
    chain,  # noqa: F811
    tmp_path,
    monkeypatch,
    existing,
    administrator,
    reset_cli,  # noqa: F811
):
    initialize_schema()
    register_model("20261218T010015-a971d77c")
    monkeypatch.setenv("VERITY_BLOCKCHAIN_WORKER", "1")
    api, ui, nexus = port(), port(), port()
    base = "http://127.0.0.1:"
    origin = base + str(nexus)
    monkeypatch.setenv("NEXUS_ORIGIN", origin)
    secret = secrets.token_urlsafe(48)
    with Session() as db:
        from app.services.behavior_security import policy

        policy(db).active_model = "20261217T162003-03333a5f"
        db.query(ModelRegistry).one().model_status = "Active"
        client = ConnectedApplication(
            name="Nexus Social",
            origin=origin,
            webhook_url=origin + "/api/verity/webhook",
            encrypted_secret=encrypt(secret),
            can_request_credential=True,
        )
        db.add(client)
        db.commit()
        config = tmp_path / "integration.json"
        config.write_text(
            json.dumps(
                {
                    "application_id": client.id,
                    "secret": secret,
                    "api_origin": base + str(api),
                    "holder_origin": base + str(ui),
                }
            )
        )
    env = dict(
        os.environ,
        NEXUS_DB=str(tmp_path / "fictional.sqlite3"),
        NEXUS_INTEGRATION_CONFIG=str(config),
        NEXUS_PORT=str(nexus),
        VERITYID_MODE="api",
        VERITY_API_ORIGIN=base + str(api),
    )
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=api, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    children = []
    try:
        node = shutil.which("node")
        for directory, command in [
            (
                "frontend",
                [
                    node,
                    "node_modules/vite/bin/vite.js",
                    "--port",
                    str(ui),
                    "--strictPort",
                ],
            ),
            ("NexusSocial", [sys.executable, "server.py"]),
        ]:
            children.append(
                subprocess.Popen(
                    command,
                    cwd=ROOT / directory,
                    env=env,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    stdout=subprocess.DEVNULL,
                )
            )
        for listen in (api, ui, nexus):
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", listen), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Test server did not start")
        password = "Aa1!" + secrets.token_urlsafe(32) if existing else ""
        if existing:
            subject = secrets.token_hex(16)
            digest = hasher.hash(secrets.token_urlsafe(32))
            with sqlite3.connect(env["NEXUS_DB"]) as conn:
                conn.execute(
                    "INSERT INTO users(id,username,email,display_name,password_hash,status,created_at) VALUES(?,?,?,?,?,'pending',?)",
                    (
                        subject,
                        "avery_original",
                        "Avery@Example.org",
                        "Original profile",
                        digest,
                        int(time.time()),
                    ),
                )
                conn.execute(
                    "INSERT INTO posts(user_id,body,created_at) VALUES(?,?,?)",
                    (subject, "My existing post.", int(time.time()) - 10),
                )
            _, run_reset = reset_cli
            admin = administrator.test_admin_credentials
            run_reset(
                env["NEXUS_DB"],
                config,
                admin["username"],
                admin["password"],
                administrator.test_recovery_codes.pop(),
                "avery@example.org",
                password,
                password,
            )
            with sqlite3.connect(env["NEXUS_DB"]) as conn:
                digest = conn.execute(
                    "SELECT password_hash FROM users WHERE id=?", (subject,)
                ).fetchone()[0]
        subprocess.run(
            [node, "tests/nexus.mjs", origin, sys.executable, base + str(ui)],
            cwd=ROOT / "frontend",
            check=True,
            input=json.dumps(
                {
                    "password": password,
                    "admin": (
                        administrator.test_admin_credentials
                        | {"code": administrator.test_recovery_codes.pop()}
                    ),
                }
            ).encode(),
            timeout=360,
        )
        with Session() as db:
            assert (
                db.query(FraudPrediction).filter_by(prediction_status="Scored").count()
                >= 1
            )
            credential = db.query(Credential).one()
            assert credential.credential_status == "Revoked"
            assert (
                db.query(BehavioralPrediction)
                .filter_by(prediction_status="Scored")
                .count()
                >= 1
            )
            assert (
                credential.schema_version == 2 and credential.proof_binding_verified_at
            )
            assert (
                db.query(BlockchainTransaction)
                .filter_by(transaction_type="Issue")
                .one()
                .transaction_status
                == "Confirmed"
            )
            assert (
                db.query(User).filter_by(role="User").one().identity_access_status
                == "BLOCKED"
            )
            assert (
                db.query(ProofVerification)
                .filter_by(verification_result="Verified", blockchain_status="Valid")
                .count()
                >= 2
            )
            link = db.query(IdentityLink).one()
            assert db.query(ZKIssuance).count() == 1
            with sqlite3.connect(env["NEXUS_DB"]) as conn:
                assert conn.execute(
                    "SELECT id,verity_user_id,status FROM users"
                ).fetchall()[0][:2] == (link.subject_id, link.user_id)
                assert (
                    conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0]
                    >= 1
                )
                assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
                if existing:
                    assert link.subject_id == subject
                    assert conn.execute(
                        "SELECT username,password_hash FROM users"
                    ).fetchone() == ("avery_original", digest)
                    assert conn.execute(
                        "SELECT user_id FROM posts WHERE body='My existing post.'"
                    ).fetchone() == (subject,)
    finally:
        for child in children:
            if child.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/pid", str(child.pid), "/t", "/f"],
                        stdout=subprocess.DEVNULL,
                        check=False,
                    )
                else:
                    child.terminate()
                child.wait(timeout=10)
        server.should_exit = True
        thread.join(timeout=10)
