from sqlalchemy import text

from .database import engine
from .models import (
    AuthenticationChallenge,
    BehavioralPolicy,
    BehavioralPrediction,
    BehavioralProfile,
    BlockchainCursor,
    BlockchainEvent,
    BlockchainTransaction,
    CredentialStatusHistory,
    FraudPrediction,
    MFASettings,
    ModelRegistry,
    SessionSecurity,
)


def migrate():
    with engine.begin() as conn:
        conn.exec_driver_sql("BEGIN IMMEDIATE")
        conn.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
            )
        )
        done = conn.execute(
            text("SELECT version FROM schema_migrations WHERE version=3")
        ).first()
        if not done:
            ModelRegistry.__table__.create(conn, checkfirst=True)
            FraudPrediction.__table__.create(conn, checkfirst=True)
            conn.execute(text("INSERT INTO schema_migrations(version) VALUES (3)"))
        if not conn.execute(
            text("SELECT version FROM schema_migrations WHERE version=4")
        ).first():
            for model in (
                BehavioralProfile,
                BehavioralPrediction,
                AuthenticationChallenge,
                MFASettings,
                SessionSecurity,
                BehavioralPolicy,
            ):
                model.__table__.create(conn, checkfirst=True)
            conn.execute(
                text(
                    "INSERT OR IGNORE INTO behavioral_policy(id,min_samples) VALUES(1,3)"
                )
            )
            conn.execute(text("INSERT INTO schema_migrations(version) VALUES(4)"))
        if not conn.execute(
            text("SELECT version FROM schema_migrations WHERE version=5")
        ).first():
            security_columns = {
                row[1]
                for row in conn.exec_driver_sql("PRAGMA table_info(session_security)")
            }
            if "mfa_verified_at" not in security_columns:
                conn.exec_driver_sql(
                    "ALTER TABLE session_security ADD COLUMN mfa_verified_at DATETIME"
                )
            existing = {
                row[1] for row in conn.exec_driver_sql("PRAGMA table_info(credentials)")
            }
            additions = {
                "credential_commitment": "TEXT",
                "encrypted_salt": "TEXT",
                "issuer_address": "TEXT",
                "blockchain_network": "TEXT",
                "contract_address": "TEXT",
                "deployment_id": "TEXT",
                "issuance_transaction_hash": "TEXT",
                "expires_at": "DATETIME",
                "suspended_at": "DATETIME",
                "last_synced_at": "DATETIME",
            }
            for name, kind in additions.items():
                if name not in existing:
                    conn.exec_driver_sql(
                        f"ALTER TABLE credentials ADD COLUMN {name} {kind}"
                    )
            conn.exec_driver_sql(
                "CREATE UNIQUE INDEX IF NOT EXISTS one_credential_per_registry ON credentials(user_id,deployment_id)"
            )
            for model in (
                BlockchainTransaction,
                CredentialStatusHistory,
                BlockchainEvent,
                BlockchainCursor,
            ):
                model.__table__.create(conn, checkfirst=True)
            conn.execute(text("INSERT INTO schema_migrations(version) VALUES(5)"))
    from .migration_zk import migrate_zk

    migrate_zk()
    from .migration_identity import migrate_identity
    migrate_identity()
    from .migration_admin import migrate_admin

    migrate_admin()
    from .migration_integration import migrate_integration
    migrate_integration()

    with engine.begin() as conn:
        conn.exec_driver_sql("INSERT OR IGNORE INTO schema_migrations(version) VALUES(9)")
        columns={row[1] for row in conn.exec_driver_sql("PRAGMA table_info(connected_applications)")}
        if columns and "can_request_credential" not in columns:
            conn.exec_driver_sql("ALTER TABLE connected_applications ADD COLUMN can_request_credential BOOLEAN NOT NULL DEFAULT 0")
        if columns:
            conn.exec_driver_sql("INSERT OR IGNORE INTO schema_migrations(version) VALUES(10)")

    with engine.begin() as conn:
        conn.exec_driver_sql("BEGIN IMMEDIATE")
        migrate_recovery_limits(conn)


def migrate_recovery_limits(conn):
    """Retain all existing factors and locks when adding a separate recovery limit."""
    columns = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(mfa_settings)")}
    if "recovery_failed_attempts" not in columns:
        conn.exec_driver_sql(
            "ALTER TABLE mfa_settings ADD COLUMN recovery_failed_attempts INTEGER NOT NULL DEFAULT 0"
        )
    if "recovery_locked_until" not in columns:
        conn.exec_driver_sql(
            "ALTER TABLE mfa_settings ADD COLUMN recovery_locked_until DATETIME"
        )
    conn.exec_driver_sql("INSERT OR IGNORE INTO schema_migrations(version) VALUES(11)")
