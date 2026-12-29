"""Exercise the local-only reset against isolated VerityID and Nexus databases."""

import asyncio
import json
import secrets
from datetime import timedelta
from pathlib import Path

import pytest

from app.database import Session, engine, now
from app.models import (
    Audit,
    ConnectedApplication,
    IdentityLink,
    IntegrationFlow,
    Login,
    User,
)
from app.security import encrypt, hasher


@pytest.fixture
def reset_cli(monkeypatch):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[2] / "NexusSocial")
    )
    import reset_password as cli

    def run(database, config, *prompts):
        assert Path(engine.url.database).name.startswith("test-")
        assert Path(database).name != "nexus.sqlite3"
        with monkeypatch.context() as local:
            local.setattr(cli, "VERITY_DB", Path(engine.url.database))
            local.setattr(cli, "NEXUS_DB", Path(database))
            local.setattr(cli, "INTEGRATION", config)
            answers = iter(prompts)
            local.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
            asyncio.run(cli.reset())

    return cli, run


@pytest.mark.parametrize("linked", [False, True])
def test_admin_only_reset(
    reset_cli, administrator, tmp_path, monkeypatch, capsys, linked
):
    cli, run = reset_cli
    nexus = cli.nexus
    config = tmp_path / "integration.json"
    database = tmp_path / "fictional.sqlite3"
    monkeypatch.setattr(nexus, "DB", database)
    nexus.init_db()
    admin = administrator.test_admin_credentials
    email = "fictional@example.org"
    previous = secrets.token_urlsafe(28)
    password = "Aa1!" + secrets.token_urlsafe(28)
    digest = nexus.password_hash(previous)
    second = secrets.token_urlsafe(28)
    with Session() as db:
        member = User(
            full_name="Fictional", email=email, password_hash=hasher.hash(second)
        )
        app = ConnectedApplication(
            name="Test Nexus",
            origin="http://localhost:8080",
            webhook_url="http://localhost:8080/api/verity/webhook",
            encrypted_secret=encrypt(secrets.token_urlsafe(40)),
        )
        db.add_all([member, app])
        db.flush()
        config.write_text(json.dumps({"application_id": app.id}))
        identity = member.id if linked else None
        if linked:
            db.add(
                IdentityLink(
                    user_id=member.id, application_id=app.id, subject_id="target"
                )
            )
        db.add(
            IntegrationFlow(
                id="old",
                event="sso",
                user_id=member.id,
                application_id=app.id,
                subject_id="target" if linked else "provisional",
                token_hash=secrets.token_hex(32),
                external_session="old-session",
                expires_at=now() + timedelta(minutes=10),
            )
        )
        secret = administrator.test_recovery_codes.pop()
        db.commit()
    with nexus.db() as c:
        for who in ("target", "other"):
            c.execute(
                "INSERT INTO users VALUES (?,?,?,?,?,'valid',NULL,1,?)",
                (
                    who,
                    who,
                    email if who == "target" else "other@example.org",
                    "Original",
                    digest,
                    identity if who == "target" else None,
                ),
            )
            c.execute(
                "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,unixepoch()+600)",
                (who, who),
            )
            c.execute(
                "INSERT INTO pending_verifications VALUES(?,?,?,?,unixepoch()+600)",
                (who, who, who, who),
            )
            c.execute(
                "INSERT INTO sso_requests(token_hash,flow_id,external_session,expires_at,legacy_id) VALUES(?,?,?,unixepoch()+600,?)",
                (who, who, who, who),
            )
        c.execute(
            "INSERT INTO sso_requests(token_hash,flow_id,external_session,expires_at) VALUES('provisional','old','old-session',unixepoch()+600)"
        )
        c.execute(
            "INSERT INTO posts(user_id,body,created_at) VALUES('target','Existing',1)"
        )
    for prompts in [
        (email, second),
        (admin["username"], secrets.token_urlsafe(24)),
        (admin["email"], admin["password"], "incorrect"),
    ]:
        with pytest.raises(cli.ResetError):
            run(database, config, *prompts)
    with nexus.db() as c:
        assert c.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 2
        assert nexus.password_matches(
            previous,
            c.execute("SELECT password_hash FROM users WHERE id='target'").fetchone()[
                0
            ],
        )
    run(
        database,
        config,
        admin["email"],
        admin["password"],
        secret,
        email.upper(),
        password,
        password,
    )
    output = capsys.readouterr()
    assert not any(
        value in output.out + output.err
        for value in (digest, previous, password, admin["password"], secret)
    )
    with nexus.db() as c:
        row = c.execute("SELECT * FROM users WHERE id='target'").fetchone()
        assert row["verity_user_id"] == identity and row["status"] == "valid"
        assert row["username"] == "target" and row["display_name"] == "Original"
        assert (
            c.execute("SELECT body FROM posts WHERE user_id='target'").fetchone()[0]
            == "Existing"
        )
        assert row["password_hash"].startswith("$argon2id$")
        assert nexus.password_matches(password, row["password_hash"])
        assert not nexus.password_matches(previous, row["password_hash"])
        assert nexus.password_matches(
            previous,
            c.execute("SELECT password_hash FROM users WHERE id='other'").fetchone()[0],
        )
        for table in ("sessions", "pending_verifications", "sso_requests"):
            assert [r[0] for r in c.execute("SELECT token_hash FROM " + table)] == [
                "other"
            ]
    with Session() as db:
        assert db.query(IdentityLink).count() == int(linked)
        assert db.get(IntegrationFlow, "old").expires_at <= now()
        assert (
            db.query(Audit).filter_by(action="NexusSocial password reset").count() == 1
        )
        assert (
            db.query(Login)
            .filter_by(login_status="Successful")
            .order_by(Login.id.desc())
            .first()
            .revoked
        )


def test_reset_rejects_unsafe_input_and_rolls_back(
    reset_cli, administrator, tmp_path, monkeypatch
):
    cli, run = reset_cli
    social = cli.nexus
    config = tmp_path / "app.json"
    dbfile = tmp_path / "test.sqlite3"
    monkeypatch.setattr(social, "DB", dbfile)
    social.init_db()
    with Session() as db:
        app = ConnectedApplication(
            name="Test",
            origin="http://localhost",
            webhook_url="http://localhost/hooks",
            encrypted_secret=encrypt(secrets.token_hex(32)),
        )
        db.add(app)
        db.commit()
        config.write_text(json.dumps({"application_id": app.id}))
    admin = administrator.test_admin_credentials
    old = "Aa1!" + secrets.token_urlsafe(25)
    new = "Aa1!" + secrets.token_urlsafe(25)
    email = "avery@example.org"
    with social.db() as c:
        c.execute(
            "INSERT INTO users VALUES ('member','avery',?,'Avery',?,'pending',NULL,1,NULL)",
            (email, social.password_hash(old)),
        )
        c.execute(
            "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES('session','member',unixepoch()+600)"
        )
    for args in [
        ("unknown@example.org",),
        (email, "short", "short"),
        (email, new, old),
        (email, old, old),
    ]:
        with pytest.raises(cli.ResetError):
            run(
                dbfile,
                config,
                admin["username"],
                admin["password"],
                administrator.test_recovery_codes.pop(),
                *args,
            )
    monkeypatch.setattr(social, "password_hash", lambda value: "invalid")
    with pytest.raises(cli.ResetError, match="rolled back"):
        run(
            dbfile,
            config,
            admin["username"],
            admin["password"],
            administrator.test_recovery_codes.pop(),
            email,
            new,
            new,
        )
    with social.db() as c:
        assert social.password_matches(
            old, c.execute("SELECT password_hash FROM users").fetchone()[0]
        )
        assert c.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1
