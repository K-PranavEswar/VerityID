import os
from datetime import datetime, timezone

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import BACKEND

(BACKEND / "data").mkdir(exist_ok=True)
engine = create_engine(
    os.getenv("VERITY_DATABASE_URL", f"sqlite:///{BACKEND / 'data' / 'verityid.db'}"),
    connect_args={"check_same_thread": False, "timeout": 15},
)


@event.listens_for(engine, "connect")
def configure(dbapi_conn, _):
    dbapi_conn.execute("PRAGMA foreign_keys=ON")


class Base(DeclarativeBase):
    pass


Session = sessionmaker(engine, expire_on_commit=False)


def db_session():
    with Session() as db:
        yield db


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def initialize_schema():
    # Both the interactive administrator CLI and server use the same migrations.
    from . import models  # noqa: F401
    from .migrations import migrate

    managed = {
        "fraud_predictions",
        "model_registry",
        "behavioral_profiles",
        "behavioral_predictions",
        "authentication_challenges",
        "mfa_settings",
        "session_security",
        "behavioral_policy",
        "blockchain_transactions",
        "blockchain_events",
        "credential_status_history",
        "blockchain_cursors",
        "proof_challenges",
        "proof_verifications",
        "zk_circuit_registry",
        "zk_applications",
        "zk_issuance_requests",
        "identity_status_checks",
    }
    Base.metadata.create_all(
        engine,
        tables=[
            table for name, table in Base.metadata.tables.items() if name not in managed
        ],
    )
    migrate()
