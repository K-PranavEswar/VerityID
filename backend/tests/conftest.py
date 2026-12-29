import os
import secrets
from pathlib import Path
from uuid import uuid4

import pytest
import pyotp
from cryptography.fernet import Fernet

# Configure a new, isolated database before importing application modules.
test_file = Path(__file__).resolve().parents[1] / "data" / f"test-{uuid4()}.db"
os.environ.update(
    VERITY_DATABASE_URL=f"sqlite:///{test_file}",
    JWT_SECRET=secrets.token_hex(32),
    MATCHING_SECRET=secrets.token_hex(32),
    IDENTITY_KEY=Fernet.generate_key().decode(),
    COOKIE_SECURE="false",
    VERITY_BLOCKCHAIN_WORKER="0",
    VERITY_DEVELOPER_TOOLS="1",
)
from fastapi.testclient import TestClient

from app.database import Base, Session, engine
from app.main import app
from app.models import User
from app.security import hasher


@pytest.fixture(autouse=True)
def fresh(request, monkeypatch):
    # Earlier module suites exercise their own policies independently. Phase 7's
    # integration suite uses the real guard, real Groth16 and a disposable registry.
    if request.module.__name__ in {
        "test_workflow",
        "test_behavior_security",
        "test_datasets",
        "test_ml",
        "test_blockchain",
        "test_zk",
    }:
        from app.services import identity_status

        monkeypatch.setattr(
            identity_status, "require_access", lambda req, db, user: None
        )
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)
    engine.dispose()
    test_file.unlink(missing_ok=True)


@pytest.fixture
def client():
    with TestClient(
        app, headers={"x-device-id": str(uuid4()), "x-verity-request": "1"}
    ) as c:
        yield c


@pytest.fixture
def registration():
    pwd = "LocalTest12345"
    return dict(
        full_name="Alex Example",
        email="alex@example.org",
        phone="9876500001",
        date_of_birth="1996-06-01",
        address="17 Fictional Street",
        demo_identity_number="DEMO-ABCDEF",
        password=pwd,
        confirm_password=pwd,
    )


@pytest.fixture
def administrator():
    credentials = {
        "username": "review_" + secrets.token_hex(8),
        "email": secrets.token_hex(12) + "@example.org",
        "password": "Aa1!" + secrets.token_urlsafe(24),
    }
    with Session() as db:
        db.add(
            User(
                full_name=credentials["username"],
                username=credentials["username"],
                email=credentials["email"],
                password_hash=hasher.hash(credentials["password"]),
                role="Admin",
                verification_status="Verified",
            )
        )
        db.commit()
    with TestClient(
        app, headers={"x-device-id": str(uuid4()), "x-verity-request": "1"}
    ) as c:
        r = c.post(
            "/api/auth/login",
            json=dict(
                email=credentials["email"],
                password=credentials["password"],
                portal="Admin",
            ),
        )
        assert r.status_code == 200, r.text
        c.headers["x-csrf-token"] = c.cookies["verity_csrf"]
        r = c.post("/api/auth/challenge/verify", json={})
        assert r.status_code == 200 and "enrollment" in r.json()
        assert "verity_session" not in c.cookies
        totp = pyotp.TOTP(r.json()["enrollment"]["secret"])
        r = c.post("/api/auth/challenge/verify", json={"code": totp.now()})
        assert r.status_code == 200 and r.json()["role"] == "Admin"
        c.test_recovery_codes = r.json()["recovery_codes"]
        c.headers["x-csrf-token"] = c.cookies["verity_csrf"]
        c.test_admin_credentials = credentials
        yield c
