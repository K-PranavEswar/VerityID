"""Server-side integration protocol. No holder witness or password is transmitted."""

import hashlib
import hmac
import json
import secrets
import time
import urllib.request

import jwt


def encode(body):
    return json.dumps(body, separators=(",", ":"), sort_keys=True).encode()


def signature(secret, method, path, timestamp, nonce, raw):
    message = "\n".join(
        (method.upper(), path, timestamp, nonce, hashlib.sha256(raw).hexdigest())
    )
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def headers(app_id, secret, path, raw):
    timestamp, nonce = str(int(time.time())), secrets.token_hex(24)
    return {
        "Content-Type": "application/json",
        "X-Verity-Request": "1",
        "X-Verity-App": app_id,
        "X-Verity-Time": timestamp,
        "X-Verity-Nonce": nonce,
        "X-Verity-Signature": signature(secret, "POST", path, timestamp, nonce, raw),
    }


def authenticate(secret, method, path, raw, supplied):
    timestamp = supplied.get("X-Verity-Time", "")
    nonce = supplied.get("X-Verity-Nonce", "")
    try:
        if abs(int(timestamp) - int(time.time())) > 60 or len(nonce) != 48:
            return False
        int(nonce, 16)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(
        signature(secret, method, path, timestamp, nonce, raw),
        supplied.get("X-Verity-Signature", ""),
    )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, origin, app_id, secret):
        self.origin, self.app_id, self.secret = origin.rstrip("/"), app_id, secret

    def call(self, path, body):
        raw = encode(body)
        auth = headers(self.app_id, self.secret, path, raw)
        request = urllib.request.Request(
            self.origin + path, data=raw, headers=auth, method="POST"
        )
        with urllib.request.build_opener(NoRedirect()).open(
            request, timeout=30
        ) as response:
            raw = response.read(131073)
        if len(raw) > 131072:
            raise ValueError("Oversized verification response")
        result = json.loads(raw)
        claims = jwt.decode(
            result["signed_response"],
            self.secret,
            algorithms=["HS256"],
            audience=self.app_id,
            issuer="verityid",
            options={"require": ["exp", "iat", "jti", "aud", "iss", "request_nonce"]},
        )
        if claims["request_nonce"] != auth["X-Verity-Nonce"]:
            raise ValueError("Verification response is bound to another request")
        for key in ("subject_id", "external_session"):
            if key in body and claims.get(key) != body[key]:
                raise ValueError("Verification subject/session mismatch")
        return claims
