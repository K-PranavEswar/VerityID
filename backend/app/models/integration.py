from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)

from ..database import Base
from . import pk, stamp, uid, user_ref


class ConnectedApplication(Base):
    __tablename__ = "connected_applications"
    id = Column(String, primary_key=True, default=uid)
    name = Column(String, nullable=False)
    origin = Column(String, nullable=False)
    webhook_url = Column(String, nullable=False)
    encrypted_secret = Column(String, nullable=False)
    active = Column(Boolean, default=True, nullable=False)
    can_request_credential = Column(
        Boolean, default=False, server_default="0", nullable=False
    )
    created_at = stamp()


class IdentityLink(Base):
    __tablename__ = "external_identity_links"
    id = pk()
    application_id = Column(
        String, ForeignKey("connected_applications.id"), nullable=False
    )
    subject_id = Column(String, nullable=False)
    user_id = user_ref(nullable=False)
    created_at = stamp()
    __table_args__ = (UniqueConstraint("application_id", "subject_id"),)


class IntegrationFlow(Base):
    __tablename__ = "integration_flows"
    id = Column(String, primary_key=True, default=uid)
    application_id = Column(
        String, ForeignKey("connected_applications.id"), nullable=False
    )
    subject_id = Column(String, nullable=False)
    user_id = user_ref(nullable=True)
    external_session = Column(String, nullable=False)
    token_hash = Column(String, unique=True, nullable=False)
    login_session = Column(
        String, ForeignKey("login_history.session_id"), nullable=True
    )
    event = Column(String, nullable=False)
    decision = Column(String, default="VERIFY", nullable=False)
    reason = Column(String, default="Complete identity verification", nullable=False)
    risk = Column(JSON, default=dict, nullable=False)
    mfa_verified_at = Column(DateTime)
    issuance_id = Column(Integer, ForeignKey("zk_issuance_requests.id"))
    credential_id = Column(Integer, ForeignKey("credentials.id"))
    proof_id = Column(Integer, ForeignKey("proof_challenges.id"))
    proof_verified_at = Column(DateTime)
    expires_at = Column(DateTime, nullable=False)
    created_at = stamp()
    __table_args__ = (UniqueConstraint("application_id", "external_session"),)


class IntegrationNonce(Base):
    __tablename__ = "integration_nonces"
    id = pk()
    application_id = Column(
        String, ForeignKey("connected_applications.id"), nullable=False
    )
    nonce = Column(String, nullable=False)
    created_at = stamp()
    __table_args__ = (UniqueConstraint("application_id", "nonce"),)


class IntegrationEvent(Base):
    __tablename__ = "integration_events"
    id = Column(String, primary_key=True, default=uid)
    application_id = Column(
        String, ForeignKey("connected_applications.id"), nullable=False
    )
    flow_id = Column(String, ForeignKey("integration_flows.id"))
    event_type = Column(String, nullable=False)
    details = Column(JSON, default=dict, nullable=False)
    delivery = Column(String, default="Pending", nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    next_attempt = Column(DateTime)
    created_at = stamp()
