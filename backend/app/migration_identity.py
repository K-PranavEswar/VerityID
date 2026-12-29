from sqlalchemy.schema import CreateIndex, CreateTable

from .database import engine
from .models import IdentityStatusCheck


def migrate_identity():
    with engine.begin() as db:
        db.exec_driver_sql("BEGIN IMMEDIATE")
        if db.exec_driver_sql(
            "SELECT 1 FROM schema_migrations WHERE version=7"
        ).first():
            return
        additions = {
            "users": {
                "identity_access_status": "TEXT NOT NULL DEFAULT 'PENDING'",
                "identity_access_reason": "TEXT NOT NULL DEFAULT 'Complete identity possession verification'",
                "identity_review_required": "BOOLEAN NOT NULL DEFAULT 0",
            },
            "session_security": {
                "identity_verified_at": "DATETIME",
                "identity_valid_until": "DATETIME",
                "identity_credential_id": "INTEGER REFERENCES credentials(id)",
            },
        }
        for table, columns in additions.items():
            existing = {
                row[1] for row in db.exec_driver_sql("PRAGMA table_info(" + table + ")")
            }
            for name, declaration in columns.items():
                if name not in existing:
                    db.exec_driver_sql(
                        f"ALTER TABLE {table} ADD COLUMN {name} {declaration}"
                    )
        db.execute(CreateTable(IdentityStatusCheck.__table__, if_not_exists=True))
        for index in IdentityStatusCheck.__table__.indexes:
            db.execute(CreateIndex(index, if_not_exists=True))
        db.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_users_identity_access_status ON users(identity_access_status)"
        )
        db.exec_driver_sql("""INSERT OR IGNORE INTO zk_applications(application_id,name,audience,allowed_claims,active,created_at)
            VALUES('verityid-account-access','VerityID Account Access','verityid:account-access','["verified_identity"]',1,CURRENT_TIMESTAMP)""")
        if db.exec_driver_sql("PRAGMA foreign_key_check").all():
            raise RuntimeError("Phase 7 foreign-key validation failed")
        db.exec_driver_sql("INSERT INTO schema_migrations(version) VALUES(7)")
