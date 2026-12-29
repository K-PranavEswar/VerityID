"""Back up and migrate the existing local SQLite database without replacing records."""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.database import Session, engine
from app.migrations import migrate
from app.services.zk_service import register_circuits


def snapshot(connection):
    result = {}
    for (table,) in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='schema_migrations'"
    ):
        quoted = '"' + table.replace('"', '""') + '"'
        columns = [
            r[1] for r in connection.execute("PRAGMA table_info(" + quoted + ")")
        ]
        rows = connection.execute("SELECT * FROM " + quoted).fetchall()
        result[table] = (
            columns,
            sorted(
                hashlib.sha256(json.dumps(row, default=str).encode()).hexdigest()
                for row in rows
            ),
        )
    return result


def main():
    path = Path(engine.url.database).resolve()
    if engine.url.get_backend_name() != "sqlite" or not path.is_file():
        raise RuntimeError("This upgrade requires an existing SQLite database")
    with sqlite3.connect(path) as source:
        if source.execute("SELECT 1 FROM schema_migrations WHERE version=6").fetchone():
            print("Phase 6 migration is already applied.")
            return
        backup = path.with_name(
            path.stem
            + "-before-phase6-"
            + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
            + ".db"
        )
        with sqlite3.connect(backup) as target:
            source.backup(target)
        before = snapshot(source)
    migrate()
    with Session() as db:
        register_circuits(db)
    with sqlite3.connect(path) as source:
        for table, (columns, expected) in before.items():
            names = ",".join('"' + name.replace('"', '""') + '"' for name in columns)
            quoted = '"' + table.replace('"', '""') + '"'
            actual = sorted(
                hashlib.sha256(json.dumps(row, default=str).encode()).hexdigest()
                for row in source.execute("SELECT " + names + " FROM " + quoted)
            )
            if actual != expected:
                raise RuntimeError(
                    "Existing rows changed in "
                    + table
                    + "; retain the backup and inspect before restarting"
                )
        if source.execute("PRAGMA foreign_key_check").fetchall():
            raise RuntimeError("Foreign-key check failed")
        if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("SQLite integrity check failed")
    print(
        "Phase 6 migrated; all existing row values preserved in "
        + str(len(before))
        + " tables. Integrity and foreign keys verified."
    )
    print("Backup: " + str(backup))


if __name__ == "__main__":
    main()
