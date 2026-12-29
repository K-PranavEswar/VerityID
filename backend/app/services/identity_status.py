"""Account authorization is separate from identity review, login risk and external claims."""

from datetime import timedelta

from fastapi import HTTPException

from ..database import now
from ..models import (
    Alert,
    Credential,
    IdentityStatusCheck,
    Login,
    MFASettings,
    Notice,
    SessionSecurity,
)
from .blockchain_service import Registry

APPLICATION = "verityid-account-access"
AUDIENCE = "verityid:account-access"
PROOF_LIFETIME = timedelta(minutes=15)
MESSAGES = {
    "ALLOWED": "Identity is Valid",
    "BLOCKED": "Block the Account",
    "PENDING": "Verification Pending – Please Try Again",
}


def recovery_request(req):
    path, method = req.url.path, req.method
    # These read-only views use the authenticated holder. Selecting another
    # account in the dashboard still requires an administrator in the router.
    if method == "GET" and path in {"/api/activity/summary", "/api/credentials/me"}:
        return True
    if path.startswith(
        ("/api/auth/", "/api/integration/onboarding/", "/api/integration/holder/")
    ):
        return True
    if path in {
        "/api/users/me",
        "/api/identity/status",
        "/api/identity/status/history",
        "/api/identity/status/check",
        "/api/identity/reverify",
        "/api/notifications",
    }:
        return True
    if path in {
        "/api/behavior/profile",
        "/api/behavior/overview",
        "/api/behavior/consent",
        "/api/behavior/enrollment",
    }:
        return True  # Security Center and withdrawal of behavioral consent.
    if path.startswith("/api/zk/issuance/"):
        return True  # Holder enrollment/reissuance is needed before possession verification.
    return method == "GET" and (
        path in {"/api/zk/credentials", "/api/zk/history", "/api/zk/circuits/status"}
        or path.startswith(("/api/zk/manifest/", "/api/zk/artifacts/"))
    )


def session(db, sid):
    return db.query(SessionSecurity).filter_by(session_id=sid).first()


def authenticated(db, user, security):
    if (
        not security
        or security.session_status != "Active"
        or security.expires_at <= now()
    ):
        return False
    login = (
        db.query(Login)
        .filter_by(
            session_id=security.session_id,
            user_id=user.id,
            revoked=False,
            login_status="Successful",
        )
        .first()
    )
    settings = db.query(MFASettings).filter_by(user_id=user.id).first()
    return bool(
        login
        and security.authentication_level in ("Password", "MFA", "Recovery")
        and (
            not settings
            or not settings.enabled
            or security.authentication_level in ("MFA", "Recovery")
        )
    )


def has_evidence(security):
    return bool(
        security
        and security.identity_verified_at
        and security.identity_valid_until
        and security.identity_valid_until > now()
        and security.identity_credential_id
    )


def live_status(credential):
    registry = Registry()
    if (
        credential.deployment_id != registry.meta["deployment_id"]
        or credential.contract_address.lower() != registry.address.lower()
    ):
        return "Verification Unavailable"
    snapshot = registry.snapshot(
        credential.credential_reference, credential.credential_commitment
    )
    status = snapshot["result"]
    if (
        status == "Valid"
        and snapshot.get("issuer_address", "").lower()
        != credential.issuer_address.lower()
    ):
        return "Not Found"
    return status


def clear_grants(db, user, keep_session=None, revoke=False):
    for security in db.query(SessionSecurity).filter_by(user_id=user.id):
        security.identity_verified_at = None
        security.identity_valid_until = None
        security.identity_credential_id = None
        if revoke and security.session_id != keep_session:
            security.session_status = "Revoked"
            security.revoked_at = now()
    if revoke:
        query = db.query(Login).filter_by(user_id=user.id, revoked=False)
        if keep_session:
            query = query.filter(Login.session_id != keep_session)
        query.update({"revoked": True})


def record(
    db,
    user,
    sid,
    status,
    reason,
    zkp="Not checked",
    blockchain="Not checked",
    credential=None,
    proof=None,
    source="Proof",
    invalidate=True,
):
    preserve_block = (
        status == "PENDING"
        and user.identity_access_status == "BLOCKED"
        and source != "Administrator"
    )
    changed = not preserve_block and (
        user.identity_access_status != status or user.identity_access_reason != reason
    )
    if not preserve_block:
        user.identity_access_status, user.identity_access_reason = status, reason
    if status != "ALLOWED" and invalidate:
        clear_grants(db, user, sid, revoke=status == "BLOCKED")
    row = IdentityStatusCheck(
        user_id=user.id,
        session_id=sid,
        credential_id=credential.id if credential else None,
        proof_verification_id=proof.id if proof else None,
        zkp_result=zkp,
        blockchain_status=blockchain,
        final_decision={
            "ALLOWED": "ALLOWED",
            "BLOCKED": "NOT ALLOWED",
            "PENDING": "VERIFICATION UNAVAILABLE",
        }[status],
        account_access_status=user.identity_access_status,
        decision_reason=reason,
        check_source=source,
    )
    db.add(row)
    if changed and status in ("BLOCKED", "ALLOWED"):
        db.add(Notice(user_id=user.id, title=MESSAGES[status], message=reason))
    if changed and status == "BLOCKED":
        db.add(
            Alert(
                user_id=user.id,
                alert_type="Identity access blocked",
                alert_source="IdentityStatus",
                description=reason + " This access decision is not a fraud finding.",
                risk_level="Medium",
            )
        )
    db.flush()
    return row


def refresh_live(db, user, sid):
    security = session(db, sid)
    if user.role == "Admin" or user.identity_access_status != "ALLOWED":
        return
    if not has_evidence(security):
        return  # A new login does not inherit another session's proof grant.
    credential = db.get(Credential, security.identity_credential_id)
    if (
        not credential
        or credential.user_id != user.id
        or credential.schema_version != 2
        or not credential.proof_binding_verified_at
        or user.verification_status != "Verified"
    ):
        record(
            db,
            user,
            sid,
            "BLOCKED",
            "Verified credential ownership is no longer eligible",
            credential=credential,
            source="Access check",
        )
        db.commit()
        return
    try:
        chain = live_status(credential)
    except Exception:
        chain = "Verification Unavailable"
    if chain != "Valid":
        pending = chain == "Verification Unavailable"
        record(
            db,
            user,
            sid,
            "PENDING" if pending else "BLOCKED",
            "Blockchain verification is temporarily unavailable"
            if pending
            else "Credential is " + chain.lower(),
            zkp="Previously verified",
            blockchain=chain,
            credential=credential,
            source="Access check",
        )
        if not pending:
            from .application_activity import failed_proof

            failed_proof(
                db,
                user,
                reason="Credential is "
                + chain.lower()
                + ". Contact your issuer to recover access.",
            )
        db.commit()


def summary(db, user, sid, refresh=True):
    if refresh:
        refresh_live(db, user, sid)
    security = session(db, sid)
    latest = (
        db.query(IdentityStatusCheck)
        .filter_by(user_id=user.id)
        .order_by(IdentityStatusCheck.id.desc())
        .first()
    )
    if user.role == "Admin":
        effective = "ADMINISTRATIVE"
        reason = "Administrator authorization uses the existing role, authentication and MFA policy"
    else:
        effective, reason = user.identity_access_status, user.identity_access_reason
        if user.account_status != "Active" or user.verification_status == "Rejected":
            effective, reason = (
                "BLOCKED",
                "Administrative account restriction requires administrator investigation",
            )
        elif effective == "ALLOWED" and (
            not has_evidence(security) or not authenticated(db, user, security)
        ):
            effective, reason = (
                "PENDING",
                "Complete a fresh identity check for this authenticated session",
            )
    return {
        "session_status": security.session_status if security else None,
        "identity_verification_status": user.verification_status,
        "administrative_account_status": user.account_status,
        "identity_access_status": user.identity_access_status,
        "account_access_status": effective,
        "decision": {
            "ALLOWED": "ALLOWED",
            "BLOCKED": "NOT ALLOWED",
            "PENDING": "VERIFICATION UNAVAILABLE",
        }.get(effective, effective),
        "message": MESSAGES.get(effective, reason),
        "decision_reason": reason,
        "zkp_result": latest.zkp_result if latest else "Not checked",
        "blockchain_status": latest.blockchain_status if latest else "Not checked",
        "last_verified_at": latest.checked_at if latest else None,
        "session_verified_at": security.identity_verified_at if security else None,
        "session_valid_until": security.identity_valid_until if security else None,
        "administrator_review_required": user.identity_review_required,
        "session_identity_allowed": effective in ("ALLOWED", "ADMINISTRATIVE"),
    }


def require_access(req, db, user):
    if user.role == "Admin" or recovery_request(req):
        return
    data = summary(db, user, req.state.session_id)
    if not data["session_identity_allowed"]:
        raise HTTPException(
            403,
            data["message"] + ". " + data["decision_reason"],
            headers={"X-Identity-Access": data["account_access_status"]},
        )


def apply_proof(db, user, sid, credential, outcome, proof):
    result = outcome["verification_status"]
    security = session(db, sid)
    if result == "Verified" and (
        user.verification_status != "Verified" or user.account_status != "Active"
    ):
        state, reason = (
            "BLOCKED",
            "Administrative identity approval and an active account are required",
        )
    elif result == "Verified" and not authenticated(db, user, security):
        state, reason = (
            "PENDING",
            "Complete the required authentication checks in Security Center",
        )
    elif result == "Verified":
        security.identity_verified_at = now()
        security.identity_credential_id = credential.id
        security.identity_valid_until = min(
            now() + PROOF_LIFETIME, security.expires_at, credential.expires_at
        )
        state = "PENDING" if user.identity_review_required else "ALLOWED"
        reason = (
            "Successful possession verification awaits administrator review"
            if user.identity_review_required
            else "Current-session possession proof and live active credential verified"
        )
        return record(
            db,
            user,
            sid,
            state,
            reason,
            result,
            outcome["credential_status"],
            credential,
            proof,
            invalidate=False,
        )
    elif result in ("Challenge Expired", "Verification Unavailable"):
        state, reason = "PENDING", result + ". Request a new challenge and try again"
    else:
        state, reason = (
            "BLOCKED",
            result + ". Complete secure re-verification or contact an administrator",
        )
    return record(
        db,
        user,
        sid,
        state,
        reason,
        result,
        outcome["credential_status"],
        credential,
        proof,
    )
