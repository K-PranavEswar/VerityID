from sqlalchemy.schema import CreateIndex, CreateTable

from .database import engine
from .models import (
    Credential,
    ProofChallenge,
    ProofVerification,
    ZKApplication,
    ZKCircuitRegistry,
    ZKIssuance,
)


def migrate_zk():
    # SQLite cannot drop an inline UNIQUE constraint. Rebuild only that legacy variant
    # in one transaction, preserving all columns, indexes, triggers and foreign keys.
    raw = engine.raw_connection()
    try:
        raw.commit()
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("BEGIN IMMEDIATE")
        if raw.execute("SELECT 1 FROM schema_migrations WHERE version=6").fetchone():
            raw.rollback()
            return
        old_columns = [r[1] for r in raw.execute("PRAGMA table_info(credentials)")]
        additions = {
            "schema_version": "INTEGER NOT NULL DEFAULT 1",
            "generation": "INTEGER NOT NULL DEFAULT 0",
            "proof_binding_verified_at": "DATETIME",
        }
        for name, kind in additions.items():
            if name not in old_columns:
                raw.execute(f"ALTER TABLE credentials ADD COLUMN {name} {kind}")
        inline = False
        for item in raw.execute("PRAGMA index_list(credentials)").fetchall():
            names = [r[2] for r in raw.execute('PRAGMA index_info("' + item[1] + '")')]
            if names == ["user_id", "deployment_id"] and item[3] == "u":
                inline = True
        if inline:
            columns = [r[1] for r in raw.execute("PRAGMA table_info(credentials)")]
            if set(columns) != set(Credential.__table__.columns.keys()):
                raise RuntimeError(
                    "Unexpected custom credential columns; migration stopped without changing records"
                )
            extras = raw.execute(
                "SELECT sql FROM sqlite_master WHERE tbl_name='credentials' AND type IN ('index','trigger') AND sql IS NOT NULL AND name!='one_credential_per_registry'"
            ).fetchall()
            sql = str(CreateTable(Credential.__table__).compile(engine))
            sql = sql.replace(
                "CREATE TABLE credentials (", "CREATE TABLE credentials_phase6 (", 1
            )
            raw.execute(sql)
            cols = ",".join('"' + n + '"' for n in columns)
            raw.execute(
                f"INSERT INTO credentials_phase6({cols}) SELECT {cols} FROM credentials"
            )
            raw.execute("DROP TABLE credentials")
            raw.execute("ALTER TABLE credentials_phase6 RENAME TO credentials")
            for (sql,) in extras:
                raw.execute(sql)
        raw.execute("DROP INDEX IF EXISTS one_credential_per_registry")
        raw.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS one_credential_version_idx ON credentials(user_id,deployment_id,schema_version,generation)"
        )
        for model in (
            ZKApplication,
            ZKCircuitRegistry,
            ZKIssuance,
            ProofChallenge,
            ProofVerification,
        ):
            raw.execute(
                str(CreateTable(model.__table__, if_not_exists=True).compile(engine))
            )
            for index in model.__table__.indexes:
                raw.execute(str(CreateIndex(index, if_not_exists=True).compile(engine)))
        raw.execute("""INSERT OR IGNORE INTO zk_applications(application_id,name,audience,allowed_claims,active,created_at)
            VALUES('verityid-local','VerityID Privacy Center','verityid:local','["verified_identity","age_over_18","credential_validity"]',1,CURRENT_TIMESTAMP)""")
        if raw.execute("PRAGMA foreign_key_check").fetchall():
            raise RuntimeError("Foreign-key validation failed")
        raw.execute("INSERT INTO schema_migrations(version) VALUES(6)")
        raw.commit()
    except Exception:
        raw.rollback()
        raise
    finally:
        raw.execute("PRAGMA foreign_keys=ON")
        raw.close()
