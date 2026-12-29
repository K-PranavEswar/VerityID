import re

from sqlalchemy import create_engine
from sqlalchemy.schema import CreateTable

from app import migration_identity
from app.database import Base


def test_additive_phase7_migration_preserves_prior_account_and_session(
    tmp_path, monkeypatch
):
    local = create_engine("sqlite:///" + str(tmp_path / "phase6.db"))
    new_fields = {
        "identity_access_status",
        "identity_access_reason",
        "identity_review_required",
        "identity_verified_at",
        "identity_valid_until",
        "identity_credential_id",
    }
    with local.begin() as db:
        for table in Base.metadata.sorted_tables:
            if table.name == "identity_status_checks":
                continue
            ddl = str(CreateTable(table).compile(local))
            ddl = "\n".join(
                line
                for line in ddl.splitlines()
                if not any(field in line for field in new_fields)
            )
            ddl = re.sub(r",\s*\)", "\n)", ddl)
            db.exec_driver_sql(ddl)
        db.exec_driver_sql(
            "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY)"
        )
        db.exec_driver_sql("INSERT INTO schema_migrations VALUES(6)")
        db.exec_driver_sql(
            "INSERT INTO users(id,full_name,email,password_hash,role,verification_status,account_status,created_at) VALUES('old-user','Fictional Prior User','prior@example.test','unusable','User','Verified','Suspended',CURRENT_TIMESTAMP)"
        )
        db.exec_driver_sql(
            "INSERT INTO login_history(user_id,session_id,login_timestamp,login_status,revoked) VALUES('old-user','old-session',CURRENT_TIMESTAMP,'Successful',0)"
        )
        db.exec_driver_sql(
            "INSERT INTO session_security(user_id,session_id,authentication_level,session_status,expires_at) VALUES('old-user','old-session','MFA','Active','2099-01-01')"
        )
    monkeypatch.setattr(migration_identity, "engine", local)
    migration_identity.migrate_identity()
    migration_identity.migrate_identity()
    with local.connect() as db:
        row = db.exec_driver_sql(
            "SELECT account_status,verification_status,identity_access_status FROM users"
        ).one()
        assert tuple(row) == ("Suspended", "Verified", "PENDING")
        session = db.exec_driver_sql(
            "SELECT session_status,authentication_level,identity_verified_at,identity_valid_until FROM session_security"
        ).one()
        assert tuple(session) == ("Active", "MFA", None, None)
        assert (
            db.exec_driver_sql("SELECT COUNT(*) FROM identity_status_checks").scalar()
            == 0
        )
        assert (
            db.exec_driver_sql(
                "SELECT COUNT(*) FROM schema_migrations WHERE version=7"
            ).scalar()
            == 1
        )
        assert db.exec_driver_sql("PRAGMA foreign_key_check").all() == []
    local.dispose()
