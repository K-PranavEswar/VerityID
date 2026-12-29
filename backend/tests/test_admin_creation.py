import runpy
import secrets
import sqlite3
import warnings
from concurrent.futures import ThreadPoolExecutor
from getpass import GetPassWarning
from pathlib import Path

import pytest
import pyotp
from sqlalchemy import create_engine, text

from app.database import Session, engine
from app.models import User
from app.security import hasher
from scripts import create_admin as cli


def credentials():
    return (
        "review_" + secrets.token_hex(8),
        secrets.token_hex(12) + "@example.org",
        "Aa1!" + secrets.token_urlsafe(24),
    )


def login(client, name, password, field="username"):
    response = client.post(
        "/api/auth/login", json={field: name, "password": password, "portal": "Admin"}
    )
    assert response.status_code == 200
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    assert "verity_session" not in client.cookies
    response = client.post("/api/auth/challenge/verify", json={})
    assert response.status_code == 200
    assert client.get("/api/admin/stats").status_code == 401
    if "enrollment" in response.json():
        code = pyotp.TOTP(response.json()["enrollment"]["secret"]).now()
    else:
        assert response.json()["mfa_required"]
        code = client.test_admin_code
    response = client.post("/api/auth/challenge/verify", json={"code": code})
    assert response.status_code == 200
    if "recovery_codes" in response.json():
        client.test_admin_code = response.json()["recovery_codes"][0]
    client.headers["x-csrf-token"] = client.cookies["verity_csrf"]
    return response.json()


def test_interactive_entry_point_and_admin_login(client, monkeypatch, capsys):
    username, email, password = credentials()
    inputs = iter((username, email))
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))

    def hidden(prompt):
        prompts.append(prompt)
        return password

    monkeypatch.setattr(cli, "getpass", hidden)
    runpy.run_path("create_admin.py", run_name="__main__")
    assert len(prompts) == 2
    output = capsys.readouterr()
    assert password not in output.out + output.err
    with Session() as db:
        row = db.query(User).one()
        assert row.username == username and row.role == "Admin"
        assert row.password_hash.startswith("$argon2id$")
        assert hasher.verify(row.password_hash, password)
    # Neither SQLite pages nor its persisted records contain the supplied password.
    assert password.encode() not in Path(engine.url.database).read_bytes()
    assert login(client, username.upper(), password)["role"] == "Admin"
    assert client.get("/api/admin/stats").status_code == 200
    assert login(client, email.upper(), password, "email")["role"] == "Admin"


def test_existing_admin_is_preserved_and_duplicates_are_rejected(client):
    username, email, password = credentials()
    ident = cli.create_admin(username, email, password, password)
    with Session() as db:
        original = db.get(User, ident).password_hash
    for other_username, other_email in (
        (username.upper(), credentials()[1]),
        (credentials()[0], email.upper()),
    ):
        with pytest.raises(cli.AdminCreationError, match="already exists"):
            cli.create_admin(other_username, other_email, password, password)
    another, another_email, another_password = credentials()
    cli.create_admin(another, another_email, another_password, another_password)
    with Session() as db:
        assert db.query(User).count() == 2
        assert db.get(User, ident).password_hash == original


def test_legacy_admin_email_login_and_server_side_role_revocation(client):
    _, email, password = credentials()
    with Session() as db:
        row = User(
            full_name=secrets.token_hex(8),
            email=email,
            password_hash=hasher.hash(password),
            role="Admin",
            verification_status="Verified",
        )
        db.add(row)
        db.commit()
        ident = row.id
    assert login(client, email, password, "email")["role"] == "Admin"
    assert client.get("/api/admin/stats").status_code == 200
    with Session() as db:
        db.get(User, ident).role = "User"
        db.commit()
    assert client.get("/api/admin/stats").status_code == 403


@pytest.mark.parametrize("invalid", ["short", "mismatch", "username", "email"])
def test_invalid_input_creates_no_account(client, monkeypatch, capsys, invalid):
    username, email, password = credentials()
    confirmation = password
    if invalid == "short":
        password = confirmation = secrets.token_hex(3)
    elif invalid == "mismatch":
        confirmation = credentials()[2]
    elif invalid == "username":
        username = "../" + username
    else:
        email = "invalid"
    inputs, passwords = iter((username, email)), iter((password, confirmation))
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))
    monkeypatch.setattr(cli, "getpass", lambda prompt: next(passwords))
    with pytest.raises(SystemExit) as error:
        cli.main()
    output = capsys.readouterr()
    assert password not in str(error.value) + output.out + output.err
    with Session() as db:
        assert db.query(User).count() == 0


def test_no_echo_fallback_or_startup_admin(client, monkeypatch):
    username, email, _ = credentials()
    inputs = iter((username, email))
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))

    def unsupported(prompt):
        warnings.warn("Terminal cannot hide input", GetPassWarning)
        pytest.fail("Unsafe password input must not be reached")

    monkeypatch.setattr(cli, "getpass", unsupported)
    with pytest.raises(SystemExit, match="interactive terminal"):
        cli.main()
    with Session() as db:
        assert db.query(User).count() == 0


def test_registration_cannot_assign_role_and_user_cannot_enter_admin_portal(
    client, registration
):
    assert (
        client.post(
            "/api/auth/register", json=registration | {"role": "Admin"}
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/auth/register", json=registration | {"username": credentials()[0]}
        ).status_code
        == 422
    )
    assert client.post("/api/auth/register", json=registration).status_code == 201
    assert (
        client.post(
            "/api/auth/login",
            json={
                "email": registration["email"],
                "password": registration["password"],
                "portal": "Admin",
            },
        ).status_code
        == 401
    )
    assert client.get("/api/admin/stats").status_code == 401
    assert client.post("/api/auth/admin/register", json={}).status_code == 404
    with Session() as db:
        assert db.query(User).one().role == "User"


def test_duplicate_creation_is_serialized(client):
    username, email, password = credentials()

    def attempt(_):
        try:
            cli.create_admin(username, email, password, password)
            return True
        except cli.AdminCreationError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == [False, True]
    with Session() as db:
        assert db.query(User).count() == 1


def test_username_and_email_share_login_throttle(client):
    username, email, password = credentials()
    cli.create_admin(username, email, password, password)
    for attempt in range(5):
        identifier = {"username": username} if attempt % 2 else {"email": email}
        assert (
            client.post(
                "/api/auth/login",
                json=identifier
                | {"password": secrets.token_urlsafe(24), "portal": "Admin"},
            ).status_code
            == 401
        )
    assert (
        client.post(
            "/api/auth/login",
            json={"username": username, "password": password, "portal": "Admin"},
        ).status_code
        == 429
    )


def test_additive_migration_preserves_legacy_accounts(tmp_path, monkeypatch):
    from app import migration_admin

    path = tmp_path / "legacy.db"
    _, email, password = credentials()
    original = (secrets.token_hex(16), email, hasher.hash(password), "Admin")
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, password_hash TEXT, role TEXT)"
        )
        db.execute("INSERT INTO users VALUES (?, ?, ?, ?)", original)
        db.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY)")
    isolated = create_engine("sqlite:///" + str(path))
    monkeypatch.setattr(migration_admin, "engine", isolated)
    migration_admin.migrate_admin()
    migration_admin.migrate_admin()
    with isolated.connect() as db:
        assert (
            tuple(
                db.execute(text("SELECT id,email,password_hash,role FROM users")).one()
            )
            == original
        )
        assert db.execute(text("SELECT username FROM users")).scalar() is None
        assert (
            db.execute(
                text("SELECT COUNT(*) FROM schema_migrations WHERE version=8")
            ).scalar()
            == 1
        )
    isolated.dispose()
