"""Stop the API before running. Back up the database, migrate, and verify prior data."""

import hashlib
import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from app.database import engine
from app.migrations import migrate
from scripts.migrate_phase6 import snapshot


def main():
    path = Path(engine.url.database).resolve()
    if engine.url.get_backend_name() != "sqlite" or not path.is_file():
        raise RuntimeError("An existing SQLite database is required")
    with sqlite3.connect(path) as db:
        if db.execute("SELECT 1 FROM schema_migrations WHERE version=7").fetchone():
            print("Phase 7 migration is already applied.")
            return
        backup = path.with_name(
            path.stem
            + "-before-phase7-"
            + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
            + ".db"
        )
        with sqlite3.connect(backup) as target:
            db.backup(target)
        before = snapshot(db)
    migrate()
    with sqlite3.connect(path) as db:
        for table, (columns, rows) in before.items():
            names = ",".join('"' + c.replace('"', '""') + '"' for c in columns)
            quoted = '"' + table.replace('"', '""') + '"'
            actual = Counter(
                hashlib.sha256(json.dumps(row, default=str).encode()).hexdigest()
                for row in db.execute("SELECT " + names + " FROM " + quoted)
            )
            expected = Counter(rows)
            if expected - actual or (table != "zk_applications" and actual != expected):
                raise RuntimeError(
                    "Existing values changed in "
                    + table
                    + "; inspect the backup before restarting"
                )
        if (
            db.execute("PRAGMA foreign_key_check").fetchall()
            or db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
        ):
            raise RuntimeError("Database integrity validation failed")
    print(
        "Phase 7 migrated. All existing row values preserved in "
        + str(len(before))
        + " tables; integrity and foreign keys verified."
    )
    print("Backup: " + str(backup))


if __name__ == "__main__":
    main()
