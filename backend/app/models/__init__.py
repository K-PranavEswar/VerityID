from uuid import uuid4
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    CheckConstraint,
    JSON,
    Index,
    text,
)
from sqlalchemy.orm import relationship
from ..database import Base, now


def uid():
    return str(uuid4())


def pk():
    return Column(Integer, primary_key=True)


def user_ref(**kwargs):
    return Column(String, ForeignKey("users.id"), index=True, **kwargs)


def stamp():
    return Column(DateTime, default=now, nullable=False, index=True)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role in ('User','Admin')"),
        CheckConstraint("verification_status in ('Pending','Verified','Rejected')"),
        CheckConstraint("account_status in ('Active','Suspended')"),
    )
    id = Column(String, primary_key=True, default=uid)
    full_name = Column(String, nullable=False)
    username = Column(String(64, collation="NOCASE"), unique=True, nullable=True)
    email = Column(String, unique=True, nullable=False)
    phone = Column(String, index=True)
    password_hash = Column(String, nullable=False)
    role = Column(String, default="User", nullable=False)
    verification_status = Column(String, default="Pending", index=True)
    account_status = Column(String, default="Active", index=True)
    identity_access_status = Column(String, default="PENDING", server_default="PENDING", nullable=False, index=True)
    identity_access_reason = Column(String, default="Complete identity possession verification", server_default="Complete identity possession verification", nullable=False)
    identity_review_required = Column(Boolean, default=False, server_default="0", nullable=False)
    behavioral_consent = Column(Boolean, default=False)
    created_at = stamp()
    updated_at = Column(DateTime, default=now, onupdate=now)
    registration_ip = Column(String, index=True)
    registration_device = Column(String, index=True)
    registration_browser = Column(String)
    registration_os = Column(String)
    identity = relationship(
        "Identity",
        uselist=False,
        foreign_keys="Identity.user_id",
        back_populates="owner",
    )
    devices = relationship("Device", back_populates="owner")


class Identity(Base):
    __tablename__ = "identity_details"
    id = pk()
    user_id = user_ref(unique=True, nullable=False)
    date_of_birth = Column(String, nullable=False)
    address = Column(String, nullable=False)
    encrypted_demo_identity_number = Column(String, nullable=False)
    identity_matching_token = Column(String, nullable=False, index=True)
    verification_status = Column(String, default="Pending")
    rejection_reason = Column(String)
    verified_by = user_ref()
    verified_at = Column(DateTime)
    owner = relationship(User, foreign_keys=[user_id], back_populates="identity")


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (UniqueConstraint("user_id", "device_identifier"),)
    id = pk()
    user_id = user_ref(nullable=False)
    device_identifier = Column(String, index=True)
    browser = Column(String)
    operating_system = Column(String)
    ip_address = Column(String, index=True)
    first_seen = stamp()
    last_seen = stamp()
    is_trusted = Column(Boolean, default=False)
    owner = relationship(User, back_populates="devices")


class Login(Base):
    __tablename__ = "login_history"
    id = pk()
    user_id = user_ref()
    session_id = Column(String, unique=True, nullable=False)
    device_id = Column(Integer, ForeignKey("devices.id"))
    device_identifier = Column(String, index=True)
    browser = Column(String)
    operating_system = Column(String)
    ip_address = Column(String, index=True)
    email_token = Column(String, index=True)
    login_timestamp = stamp()
    login_status = Column(String, index=True)
    revoked = Column(Boolean, default=False)


class Behavior(Base):
    __tablename__ = "behavioral_data"
    id = pk()
    user_id = user_ref(nullable=False)
    session_id = Column(
        String, ForeignKey("login_history.session_id"), index=True, nullable=False
    )
    typing_speed = Column(Float)
    key_press_duration = Column(Float)
    key_press_interval = Column(Float)
    typing_rhythm_variation = Column(Float)
    mouse_speed = Column(Float)
    mouse_distance = Column(Float)
    click_frequency = Column(Float)
    session_duration = Column(Float)
    recorded_at = stamp()
    login = relationship(Login)


class Alert(Base):
    __tablename__ = "fraud_alerts"
    id = pk()
    user_id = user_ref(nullable=False)
    alert_type = Column(String)
    description = Column(String)
    risk_level = Column(String)
    alert_source = Column(String, default="Manual")
    status = Column(String, default="Open")
    created_at = stamp()
    resolved_at = Column(DateTime)


class Credential(Base):
    __tablename__ = "credentials"
    id = pk()
    user_id = user_ref(nullable=False)
    credential_reference = Column(String, unique=True)
    credential_status = Column(String)
    issued_at = stamp()
    revoked_at = Column(DateTime)
    credential_commitment = Column(String)
    encrypted_salt = Column(String)
    issuer_address = Column(String)
    blockchain_network = Column(String)
    contract_address = Column(String)
    deployment_id = Column(String, index=True)
    issuance_transaction_hash = Column(String)
    expires_at = Column(DateTime)
    suspended_at = Column(DateTime)
    last_synced_at = Column(DateTime)
    schema_version = Column(Integer, default=1, server_default="1", nullable=False)
    generation = Column(Integer, default=0, server_default="0", nullable=False)
    proof_binding_verified_at = Column(DateTime)
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "deployment_id",
            "schema_version",
            "generation",
            name="one_credential_version",
        ),
    )


class Audit(Base):
    __tablename__ = "audit_logs"
    id = pk()
    admin_id = user_ref(nullable=False)
    action = Column(String)
    target_user_id = user_ref()
    description = Column(String)
    timestamp = stamp()


class Notice(Base):
    __tablename__ = "notifications"
    id = pk()
    user_id = user_ref(nullable=False)
    title = Column(String)
    message = Column(String)
    is_read = Column(Boolean, default=False)
    created_at = stamp()


class FraudPrediction(Base):
    __tablename__ = "fraud_predictions"
    id = pk()
    user_id = user_ref(nullable=False)
    model_version = Column(String, ForeignKey("model_registry.model_version"))
    risk_score = Column(Float)
    risk_level = Column(String, index=True)
    prediction_status = Column(String, nullable=False)
    relationship_indicators = Column(JSON, nullable=False)
    recommended_action = Column(String, nullable=False)
    predicted_at = stamp()
    review_status = Column(String, default="Pending", index=True)
    reviewed_by = user_ref()
    reviewed_at = Column(DateTime)
    review_notes = Column(String)
    alert_id = Column(Integer, ForeignKey("fraud_alerts.id"))


class ModelRegistry(Base):
    __tablename__ = "model_registry"
    id = pk()
    model_name = Column(String, default="GraphSAGE")
    model_version = Column(String, unique=True, nullable=False)
    artifact_path = Column(String, nullable=False)
    dataset_version = Column(String, nullable=False)
    precision = Column(Float)
    recall = Column(Float)
    f1_score = Column(Float)
    pr_auc = Column(Float)
    trained_at = stamp()
    model_status = Column(String, default="Ready", nullable=False)
    __table_args__ = (
        Index(
            "one_active_model",
            "model_status",
            unique=True,
            sqlite_where=text("model_status = 'Active'"),
        ),
    )


class BehavioralProfile(Base):
    __tablename__ = "behavioral_profiles"
    id = pk()
    user_id = user_ref(unique=True, nullable=False)
    sample_count = Column(Integer, default=0, nullable=False)
    baseline_features = Column(JSON, nullable=False)
    profile_status = Column(String, default="Behavioral Profile Not Ready")
    created_at = stamp()
    updated_at = Column(DateTime, default=now, onupdate=now)
    last_sample_at = Column(DateTime)


class BehavioralPrediction(Base):
    __tablename__ = "behavioral_predictions"
    id = pk()
    user_id = user_ref(nullable=False)
    session_id = Column(
        String, ForeignKey("login_history.session_id"), index=True, nullable=False
    )
    model_version = Column(String)
    anomaly_score = Column(Float)
    risk_score = Column(Float)
    risk_level = Column(String)
    observed_indicators = Column(JSON, nullable=False)
    recommended_action = Column(String)
    prediction_status = Column(String)
    created_at = stamp()
    alert_id = Column(Integer, ForeignKey("fraud_alerts.id"))
    review_status = Column(String, default="Pending")
    review_notes = Column(String)


class AuthenticationChallenge(Base):
    __tablename__ = "authentication_challenges"
    id = pk()
    user_id = user_ref(nullable=False)
    challenge_reference = Column(String, unique=True, nullable=False)
    challenge_type = Column(String, nullable=False)
    status = Column(String, default="Pending", nullable=False)
    expires_at = Column(DateTime, nullable=False)
    attempt_count = Column(Integer, default=0, nullable=False)
    completed_at = Column(DateTime)
    session_id = Column(String, ForeignKey("login_history.session_id"), nullable=False)
    csrf_hash = Column(String, nullable=False)
    assessed = Column(Boolean, default=False, nullable=False)
    require_mfa = Column(Boolean, default=False, nullable=False)
    recovery_only = Column(Boolean, default=False, nullable=False)


class MFASettings(Base):
    __tablename__ = "mfa_settings"
    id = pk()
    user_id = user_ref(unique=True, nullable=False)
    encrypted_totp_secret = Column(String)
    enabled = Column(Boolean, default=False, nullable=False)
    created_at = stamp()
    updated_at = Column(DateTime, default=now, onupdate=now)
    last_counter = Column(Integer, default=-1, nullable=False)
    recovery_hashes = Column(JSON, default=list, nullable=False)
    setup_expires = Column(DateTime)
    failed_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime)
    recovery_failed_attempts = Column(Integer, default=0, server_default="0", nullable=False)
    recovery_locked_until = Column(DateTime)


class SessionSecurity(Base):
    __tablename__ = "session_security"
    id = pk()
    user_id = user_ref(nullable=False)
    session_id = Column(
        String, ForeignKey("login_history.session_id"), unique=True, nullable=False
    )
    authentication_level = Column(String, nullable=False)
    session_status = Column(String, default="Active", nullable=False)
    last_risk_assessment = Column(DateTime)
    revoked_at = Column(DateTime)
    expires_at = Column(DateTime, nullable=False)
    mfa_verified_at = Column(DateTime)
    identity_verified_at = Column(DateTime)
    identity_valid_until = Column(DateTime)
    identity_credential_id = Column(Integer, ForeignKey("credentials.id"))


class IdentityStatusCheck(Base):
    __tablename__ = "identity_status_checks"
    id = pk()
    user_id = user_ref(nullable=False)
    credential_id = Column(Integer, ForeignKey("credentials.id"))
    proof_verification_id = Column(Integer, ForeignKey("proof_verifications.id"), unique=True)
    session_id = Column(String, index=True)
    zkp_result = Column(String, nullable=False)
    blockchain_status = Column(String, nullable=False)
    final_decision = Column(String, nullable=False)
    account_access_status = Column(String, nullable=False)
    decision_reason = Column(String, nullable=False)
    check_source = Column(String, default="Proof", nullable=False)
    checked_at = stamp()


class BehavioralPolicy(Base):
    __tablename__ = "behavioral_policy"
    id = Column(Integer, primary_key=True)
    min_samples = Column(Integer, default=3, nullable=False)
    active_model = Column(String)


class BlockchainTransaction(Base):
    __tablename__ = "blockchain_transactions"
    id = pk()
    credential_id = Column(
        Integer, ForeignKey("credentials.id"), nullable=False, index=True
    )
    transaction_hash = Column(String, unique=True, nullable=False)
    transaction_type = Column(String, nullable=False)
    transaction_status = Column(String, default="Prepared", nullable=False, index=True)
    block_number = Column(Integer)
    block_hash = Column(String)
    failure_reason = Column(String)
    created_at = stamp()
    confirmed_at = Column(DateTime)
    encrypted_raw_transaction = Column(String, nullable=False)
    nonce = Column(Integer, nullable=False)
    performed_by = user_ref(nullable=False)
    action_reason = Column(String, nullable=False)
    request_id = Column(String, unique=True, nullable=False)
    request_digest = Column(String, nullable=False)


class CredentialStatusHistory(Base):
    __tablename__ = "credential_status_history"
    id = pk()
    credential_id = Column(
        Integer, ForeignKey("credentials.id"), nullable=False, index=True
    )
    previous_status = Column(String)
    new_status = Column(String, nullable=False)
    action_reason = Column(String, nullable=False)
    performed_by = user_ref()
    transaction_hash = Column(String, nullable=False)
    timestamp = stamp()
    __table_args__ = (UniqueConstraint("credential_id", "transaction_hash"),)


class BlockchainEvent(Base):
    __tablename__ = "blockchain_events"
    id = pk()
    deployment_id = Column(String, nullable=False, index=True)
    transaction_hash = Column(String, nullable=False)
    block_number = Column(Integer, nullable=False)
    log_index = Column(Integer, nullable=False)
    event_type = Column(String, nullable=False)
    credential_reference = Column(String, nullable=False)
    timestamp = Column(DateTime, nullable=False)
    confirmation_status = Column(String, default="Confirmed", nullable=False)
    __table_args__ = (
        UniqueConstraint("deployment_id", "transaction_hash", "log_index"),
    )


class BlockchainCursor(Base):
    __tablename__ = "blockchain_cursors"
    deployment_id = Column(String, primary_key=True)
    block_number = Column(Integer, nullable=False)
    block_hash = Column(String)


class ZKApplication(Base):
    __tablename__ = "zk_applications"
    application_id = Column(String, primary_key=True, default=uid)
    name = Column(String, nullable=False)
    audience = Column(String, nullable=False)
    key_hash = Column(String)
    allowed_claims = Column(JSON, nullable=False)
    active = Column(Boolean, default=True, nullable=False)
    created_at = stamp()


class ProofChallenge(Base):
    __tablename__ = "proof_challenges"
    id = pk()
    challenge_reference = Column(String, unique=True, nullable=False)
    application_id = Column(
        String, ForeignKey("zk_applications.application_id"), nullable=False, index=True
    )
    user_id = user_ref(nullable=False)
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=False)
    requested_claim = Column(String, nullable=False)
    nonce = Column(String, nullable=False)
    audience = Column(String, nullable=False)
    application_context = Column(String, nullable=False)
    session_context = Column(String, nullable=False)
    verification_session_reference = Column(String, nullable=False)
    authentication_session = Column(String)
    cutoff = Column(Integer)
    circuit_version = Column(String, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    challenge_status = Column(String, default="Pending", nullable=False)
    attempt_count = Column(Integer, default=0, nullable=False)
    created_at = stamp()
    consumed_at = Column(DateTime)


class ProofVerification(Base):
    __tablename__ = "proof_verifications"
    id = pk()
    challenge_id = Column(
        Integer, ForeignKey("proof_challenges.id"), nullable=False, index=True
    )
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=False)
    proof_type = Column(String, nullable=False)
    circuit_version = Column(String, nullable=False)
    verification_result = Column(String, nullable=False)
    blockchain_status = Column(String)
    verification_duration = Column(Float, nullable=False)
    generation_duration = Column(Float)
    verified_at = stamp()


class ZKCircuitRegistry(Base):
    __tablename__ = "zk_circuit_registry"
    id = pk()
    circuit_name = Column(String, nullable=False)
    circuit_version = Column(String, nullable=False)
    verification_key_reference = Column(String, nullable=False)
    artifact_checksum = Column(String, nullable=False)
    circuit_status = Column(String, default="Active", nullable=False)
    created_at = stamp()
    __table_args__ = (UniqueConstraint("circuit_name", "circuit_version"),)


class ZKIssuance(Base):
    __tablename__ = "zk_issuance_requests"
    id = pk()
    reference = Column(String, unique=True, nullable=False)
    user_id = user_ref(nullable=False)
    authentication_session = Column(String, nullable=False)
    credential_reference = Column(String, unique=True, nullable=False)
    attribute_binding = Column(String, nullable=False)
    nonce = Column(String, nullable=False)
    session_context = Column(String, nullable=False)
    application_context = Column(String, nullable=False)
    credential_commitment = Column(String)
    credential_id = Column(Integer, ForeignKey("credentials.id"))
    status = Column(String, default="Pending proof", nullable=False)
    expires_at = Column(DateTime, nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    created_at = stamp()

from .integration import ConnectedApplication, IdentityLink, IntegrationFlow, IntegrationNonce, IntegrationEvent
