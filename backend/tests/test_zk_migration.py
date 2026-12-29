from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session as LocalSession
from sqlalchemy.schema import CreateTable

from app import migration_zk
from app.models import Credential, User


def test_legacy_inline_constraint_preserves_rows_history_indexes_and_foreign_keys(
    tmp_path, monkeypatch
):
    local = create_engine("sqlite:///" + str(tmp_path / "legacy.db"))
    with local.begin() as db:
        db.execute(CreateTable(User.__table__))
        ddl = str(CreateTable(Credential.__table__).compile(local))
        ddl = ddl.replace(
            "UNIQUE (user_id, deployment_id, schema_version, generation)",
            "UNIQUE (user_id, deployment_id)",
        )
        db.exec_driver_sql(ddl)
        db.exec_driver_sql(
            "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY)"
        )
        db.exec_driver_sql("INSERT INTO schema_migrations VALUES(5)")
        db.exec_driver_sql(
            "CREATE TABLE test_history(id INTEGER PRIMARY KEY, credential_id INTEGER REFERENCES credentials(id), action TEXT)"
        )
        db.exec_driver_sql(
            "CREATE INDEX legacy_status_index ON credentials(credential_status)"
        )
    with LocalSession(local) as db:
        u = User(
            full_name="Fictional Migration",
            email="migration@example.test",
            password_hash="unusable",
        )
        db.add(u)
        db.flush()
        c = Credential(
            user_id=u.id,
            credential_reference="0x" + "ab" * 32,
            credential_commitment="0x" + "12" * 32,
            deployment_id="original",
            credential_status="Active",
        )
        db.add(c)
        db.flush()
        uid, cid = u.id, c.id
        db.execute(text("INSERT INTO test_history VALUES(1,:id,'Issued')"), {"id": cid})
        db.commit()
    monkeypatch.setattr(migration_zk, "engine", local)
    migration_zk.migrate_zk()
    migration_zk.migrate_zk()
    with LocalSession(local) as db:
        old = db.get(Credential, cid)
        assert old.credential_commitment == "0x" + "12" * 32 and old.schema_version == 1
        db.add(
            Credential(
                user_id=uid,
                credential_reference="0x" + "cd" * 32,
                deployment_id="original",
                schema_version=2,
            )
        )
        db.commit()
        assert db.execute(
            text("SELECT credential_id,action FROM test_history")
        ).one() == (cid, "Issued")
        assert db.execute(text("PRAGMA foreign_key_check")).all() == []
        assert db.execute(
            text("SELECT name FROM sqlite_master WHERE name='legacy_status_index'")
        ).scalar()
        assert (
            db.execute(
                text("SELECT COUNT(*) FROM schema_migrations WHERE version=6")
            ).scalar()
            == 1
        )
    local.dispose()
