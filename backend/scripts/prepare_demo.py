"""Back up existing databases and activate a saved, validated behavioral model if needed."""

import json
import sqlite3
from datetime import datetime, timezone

from app.config import BACKEND
from app.database import Session, engine, initialize_schema
from app.models import BehavioralPolicy
from ml.behavioral.model import load, root


def main():
    target = (
        BACKEND.parent
        / "backups"
        / (
            "before-guided-demo-"
            + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        )
    )
    target.mkdir(parents=True, exist_ok=False)
    for name, source in [
        ("verityid.db", engine.url.database),
        ("nexus.sqlite3", BACKEND.parent / "NexusSocial/data/nexus.sqlite3"),
    ]:
        from pathlib import Path

        source = Path(source)
        if source.is_file():
            original = sqlite3.connect(source)
            backup = sqlite3.connect(target / name)
            try:
                original.backup(backup)
                assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            finally:
                original.close()
                backup.close()
    initialize_schema()
    with Session() as db:
        policy = db.get(BehavioralPolicy, 1)
        if policy.active_model:
            load(policy.active_model)
            print("Existing active behavioral model preserved.")
        else:
            candidates = sorted(
                root().glob("*/behavioral_model_metadata.json"), reverse=True
            )
            for candidate in candidates:
                metadata = json.loads(candidate.read_text())
                if metadata.get("reload_verified"):
                    version = metadata["model_version"]
                    load(version)
                    policy.active_model = version
                    db.commit()
                    print("Activated saved behavioral model: " + version)
                    break
            else:
                raise SystemExit(
                    "No validated behavioral model is available. No training was started."
                )
    print("Database backups: " + str(target))


if __name__ == "__main__":
    main()
