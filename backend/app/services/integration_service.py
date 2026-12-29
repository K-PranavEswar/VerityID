import secrets
import sys
import time
import urllib.request
from datetime import timedelta
from urllib.parse import urlsplit

import jwt

from ..config import BACKEND
from ..database import Session, now
from ..models import ConnectedApplication, IntegrationEvent, IntegrationFlow, User
from ..security import decrypt
from . import identity_status
from .blockchain_service import Unavailable

sys.path.insert(0, str(BACKEND.parent))
from shared.verity_sdk import NoRedirect, encode, headers
from shared.verity_sdk import authenticate as authenticate


def valid_url(value):
    parsed = urlsplit(value)
    if parsed.username or parsed.password or parsed.fragment or not parsed.hostname:
        raise ValueError("Invalid application URL")
    if parsed.scheme != "https" and not (
        parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    ):
        raise ValueError("Use HTTPS or local loopback HTTP")
    return value


def signed(app, nonce, data):
    return {
        "signed_response": jwt.encode(
            data
            | {
                "iss": "verityid",
                "aud": app.id,
                "iat": int(time.time()),
                "exp": int(time.time()) + 60,
                "jti": secrets.token_hex(24),
                "request_nonce": nonce,
            },
            decrypt(app.encrypted_secret),
            algorithm="HS256",
        )
    }


def decision(db, flow, state, reason):
    if flow.decision != state or flow.reason != reason:
        flow.decision, flow.reason = state, reason
        db.add(
            IntegrationEvent(
                application_id=flow.application_id,
                flow_id=flow.id,
                event_type="identity.status",
                details={
                    "subject_id": flow.subject_id,
                    "external_session": flow.external_session,
                    "flow_id": flow.id,
                    "decision": state,
                    "reason": reason,
                },
            )
        )
    return {
        "flow_id": flow.id,
        "subject_id": flow.subject_id,
        "external_session": flow.external_session,
        "decision": state,
        "validity": "VALID"
        if state == "ALLOW"
        else "INVALID"
        if state == "REJECT"
        else "PENDING",
        "status": {"ALLOW": "ALLOWED", "VERIFY": "PENDING", "REJECT": "NOT ALLOWED"}[
            state
        ],
        "message": {
            "ALLOW": "Identity is Valid",
            "VERIFY": "Additional verification required",
            "REJECT": "Account Blocked",
        }[state],
        "reason": reason,
        "risk": public_risk(flow),
        "identity_id": flow.user_id if state == "ALLOW" else None,
    }


def public_risk(flow):
    return {
        k: v
        for k, v in flow.risk.items()
        if k in ("identity", "behavior", "url", "registration_accepted")
    }


def check(db, flow):
    if (
        flow.decision == "VERIFY"
        and flow.reason == "Additional authentication required by behavioral assessment"
    ):
        return decision(db, flow, "VERIFY", flow.reason)
    if flow.decision == "REJECT":
        return decision(db, flow, "REJECT", flow.reason)
    if not flow.user_id or not flow.login_session or not flow.proof_verified_at:
        return decision(db, flow, "VERIFY", "Complete holder verification in VerityID")
    if flow.expires_at <= now():
        return decision(db, flow, "VERIFY", "Verification expired; authenticate again")
    user = db.get(User, flow.user_id)
    if (
        user.account_status != "Active"
        or user.verification_status == "Rejected"
        or user.identity_review_required
    ):
        return decision(db, flow, "REJECT", "Account requires security review")
    try:
        status = identity_status.summary(db, user, flow.login_session)
    except Unavailable:
        return decision(
            db, flow, "VERIFY", "Verification service temporarily unavailable"
        )
    if status["account_access_status"] != "ALLOWED":
        return decision(
            db,
            flow,
            "REJECT" if status["account_access_status"] == "BLOCKED" else "VERIFY",
            status["decision_reason"],
        )
    return decision(
        db,
        flow,
        "ALLOW",
        "Holder proof, authentication and live credential checks passed",
    )


def maintain():
    with Session() as db:
        for flow in db.query(IntegrationFlow).filter_by(decision="ALLOW").limit(500):
            check(db, flow)
        db.commit()
        events = (
            db.query(IntegrationEvent)
            .filter(
                IntegrationEvent.delivery == "Pending",
                (IntegrationEvent.next_attempt.is_(None))
                | (IntegrationEvent.next_attempt <= now()),
            )
            .order_by(IntegrationEvent.created_at)
            .limit(20)
            .all()
        )
        for event in events:
            app = db.get(ConnectedApplication, event.application_id)
            if not app or not app.active:
                continue
            payload = encode(
                {"event_id": event.id, "type": event.event_type, "data": event.details}
            )
            try:
                valid_url(app.webhook_url)
                path = urlsplit(app.webhook_url).path
                request = urllib.request.Request(
                    app.webhook_url,
                    data=payload,
                    headers=headers(
                        app.id, decrypt(app.encrypted_secret), path, payload
                    ),
                    method="POST",
                )
                with urllib.request.build_opener(NoRedirect()).open(
                    request, timeout=3
                ) as response:
                    if response.status != 200:
                        raise ValueError("Webhook rejected")
                event.delivery = "Delivered"
            except Exception:
                event.attempts += 1
                event.next_attempt = now() + timedelta(
                    seconds=min(300, 2 ** min(event.attempts, 8))
                )
            db.commit()


def worker(stop):
    while not stop.is_set():
        try:
            maintain()
        except Exception:
            import logging

            logging.getLogger(__name__).warning(
                "Integration synchronization failed. Retrying in five seconds."
            )
        stop.wait(5)
