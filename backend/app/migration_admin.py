"""Add optional administrator usernames without changing existing accounts."""

from .database import engine


def migrate_admin():
    with engine.begin() as db:
        db.exec_driver_sql("BEGIN IMMEDIATE")
        if db.exec_driver_sql(
            "SELECT 1 FROM schema_migrations WHERE version=8"
        ).first():
            return
        columns = {row[1] for row in db.exec_driver_sql("PRAGMA table_info(users)")}
        if "username" not in columns:
            db.exec_driver_sql(
                "ALTER TABLE users ADD COLUMN username VARCHAR(64) COLLATE NOCASE"
            )
        db.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username ON users(username COLLATE NOCASE)"
        )
        db.exec_driver_sql("INSERT INTO schema_migrations(version) VALUES(8)")
