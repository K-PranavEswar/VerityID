"""Nexus Social: local demonstration web application, standard-library Python."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import integration
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
HOST = os.environ.get("NEXUS_HOST", "127.0.0.1")
PORT = int(os.environ.get("NEXUS_PORT", "8080"))
DB = Path(os.environ.get("NEXUS_DB", str(ROOT / "data" / "nexus.sqlite3")))
MODE = os.environ.get("VERITYID_MODE", "api").lower()
VERIFY_URL = os.environ.get("VERITYID_URL", "")
VERIFY_TOKEN = os.environ.get("VERITYID_TOKEN", "")
SECURE_COOKIE = os.environ.get("NEXUS_SECURE_COOKIE", "0") == "1"
TTL = 12 * 60 * 60
MAX_BODY = 16384
DEMO_SCENARIOS = {"allowed", "not_allowed", "unavailable"}
RATE = {}
RATE_LOCK = threading.Lock()


class APIError(Exception):
    def __init__(self, status, message, code="error"):
        self.status, self.message, self.code = status, message, code


@contextmanager
def db():
    conn = sqlite3.connect(DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            email TEXT UNIQUE NOT NULL COLLATE NOCASE, display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','valid','blocked')),
            checked_at INTEGER, created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS posts(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL REFERENCES users(id),
            body TEXT NOT NULL, created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS likes(
            post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(post_id,user_id));
        CREATE TABLE IF NOT EXISTS comments(
            id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id), body TEXT NOT NULL, created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS checks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL REFERENCES users(id),
            event TEXT NOT NULL, decision TEXT NOT NULL, mode TEXT NOT NULL, checked_at INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS posts_created ON posts(created_at DESC);
        CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
        """)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
        if "flow_id" not in columns:
            conn.execute("ALTER TABLE sessions ADD COLUMN flow_id TEXT")
        if "external_session" not in columns:
            conn.execute("ALTER TABLE sessions ADD COLUMN external_session TEXT")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS notifications(alert_id INTEGER PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,flow_id TEXT NOT NULL,external_session TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,risk TEXT NOT NULL,response TEXT,created_at INTEGER NOT NULL)"
        )
        conn.executescript("""CREATE TABLE IF NOT EXISTS pending_verifications(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),flow_id TEXT NOT NULL,external_session TEXT NOT NULL,expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS webhook_receipts(event_id TEXT PRIMARY KEY,received_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS webhook_nonces(nonce TEXT PRIMARY KEY,received_at INTEGER NOT NULL);""")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sso_requests(token_hash TEXT PRIMARY KEY,flow_id TEXT NOT NULL,external_session TEXT NOT NULL,expires_at INTEGER NOT NULL)"
        )
        if "username" not in {
            row[1] for row in conn.execute("PRAGMA table_info(sso_requests)")
        }:
            conn.execute("ALTER TABLE sso_requests ADD COLUMN username TEXT")
        if "legacy_id" not in {
            row[1] for row in conn.execute("PRAGMA table_info(sso_requests)")
        }:
            conn.execute("ALTER TABLE sso_requests ADD COLUMN legacy_id TEXT")
        fields = {row[1] for row in conn.execute("PRAGMA table_info(sso_requests)")}
        if "signup_email" not in fields:
            conn.execute("ALTER TABLE sso_requests ADD COLUMN signup_email TEXT")
        if "signup_hash" not in fields:
            conn.execute("ALTER TABLE sso_requests ADD COLUMN signup_hash TEXT")
        conn.execute(
            "DELETE FROM sso_requests WHERE expires_at<=?", (int(time.time()),)
        )
        if "verity_user_id" not in {
            row[1] for row in conn.execute("PRAGMA table_info(users)")
        }:
            conn.execute("ALTER TABLE users ADD COLUMN verity_user_id TEXT")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS one_verity_identity ON users(verity_user_id)"
        )
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))


HASHER = PasswordHasher(type=Type.ID)


def password_hash(password, salt=None):
    return HASHER.hash(password)


def password_matches(password, stored):
    try:
        if stored.startswith("$argon2"):
            return HASHER.verify(stored, password)
        scheme, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        result = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt),
            n=32768,
            r=8,
            p=1,
            maxmem=64 * 1024 * 1024,
            dklen=32,
        )
        return hmac.compare_digest(result.hex(), digest)
    except (ValueError, TypeError, VerificationError, InvalidHashError):
        return False


DUMMY_HASH = password_hash("random dummy password " + secrets.token_hex(16))


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def behavior_metrics(payload):
    if payload.get("consent") is not True:
        return {"consent": False}
    sample = payload.get("sample")
    if sample is None:
        return {"consent": True}
    fields = {
        "typing_speed",
        "key_press_duration",
        "key_press_interval",
        "typing_rhythm_variation",
        "mouse_speed",
        "mouse_distance",
        "click_frequency",
        "session_duration",
    }
    if (
        not isinstance(sample, dict)
        or set(sample) != fields
        or any(
            type(x) not in (int, float) or not 0 <= x <= 1e9 for x in sample.values()
        )
    ):
        raise APIError(400, "Invalid behavior measurements.")
    return {"consent": True, "sample": sample}


def clean(value, label, low, high):
    if not isinstance(value, str):
        raise APIError(400, f"{label} is required.")
    value = value.strip()
    if not low <= len(value) <= high:
        raise APIError(400, f"{label} must contain {low}–{high} characters.")
    return value


def rate_limit(ip):
    now = time.monotonic()
    with RATE_LOCK:
        for k in list(RATE):
            RATE[k] = [t for t in RATE[k] if now - t < 60]
            if not RATE[k]:
                del RATE[k]
        attempts = RATE.setdefault(ip, [])
        if len(attempts) >= 12:
            raise APIError(429, "Too many attempts. Wait one minute.")
        attempts.append(now)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_config():
    if MODE not in {"demo", "api"}:
        raise RuntimeError("VERITYID_MODE must be demo or api.")
    if MODE == "demo" and HOST not in {"127.0.0.1", "localhost", "::1"}:
        raise RuntimeError("Demo mode must be bound to loopback.")
    if MODE == "api":
        config = integration.configuration()
        for name in ("api_origin", "holder_origin"):
            parsed = urllib.parse.urlsplit(config[name])
            if parsed.scheme != "https" and not (
                parsed.scheme == "http"
                and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            ):
                raise RuntimeError("Integration requires HTTPS or loopback HTTP")
        if len(config["secret"]) < 32:
            raise RuntimeError("Invalid integration configuration")


def verify_identity(user, event, scenario=None):
    """Only explicit allowed/not_allowed outcomes are definitive; everything else fails closed."""
    if MODE == "demo":
        return scenario if scenario in DEMO_SCENARIOS else "unavailable"
    payload = {
        "event": event,
        "subject_id": user["id"],
        "username": user["username"],
        "email": user["email"],
    }
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if VERIFY_TOKEN:
        headers["Authorization"] = "Bearer " + VERIFY_TOKEN
    req = urllib.request.Request(
        VERIFY_URL, data=json.dumps(payload).encode(), headers=headers, method="POST"
    )
    try:
        opener = urllib.request.build_opener(NoRedirect())
        with opener.open(req, timeout=8) as response:
            raw = response.read(16385)
            if len(raw) > 16384:
                return "unavailable"
            result = json.loads(raw)
        decision = result.get("decision") if isinstance(result, dict) else None
        return decision if decision in ("allowed", "not_allowed") else "unavailable"
    except (OSError, ValueError, urllib.error.URLError):
        return "unavailable"


def public_user(row):
    return {
        key: row[key]
        for key in (
            "id",
            "username",
            "display_name",
            "status",
            "checked_at",
            "created_at",
        )
    }


def record_decision(user_id, event, decision):
    now = int(time.time())
    with db() as conn:
        # A denial is sticky, including when concurrent login requests overlap.
        conn.execute(
            "INSERT INTO checks(user_id,event,decision,mode,checked_at) VALUES(?,?,?,?,?)",
            (user_id, event, decision, MODE, now),
        )
        if decision == "not_allowed":
            conn.execute(
                "UPDATE users SET status='blocked',checked_at=? WHERE id=?",
                (now, user_id),
            )
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        elif decision == "allowed":
            conn.execute(
                "UPDATE users SET status='valid',checked_at=? WHERE id=? AND status!='blocked'",
                (now, user_id),
            )
        return conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def issue_session(user_id):
    token = secrets.token_urlsafe(32)
    with db() as conn:
        if not conn.execute(
            "SELECT 1 FROM users WHERE id=? AND status='valid'", (user_id,)
        ).fetchone():
            raise APIError(403, "Account blocked.", "blocked")
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
        conn.execute(
            "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",
            (token_hash(token), user_id, int(time.time()) + TTL),
        )
    return token


def session_cookie(token, age=TTL):
    return (
        "nexus_session="
        + token
        + "; Path=/; HttpOnly; SameSite=Strict; Max-Age="
        + str(age)
        + ("; Secure" if SECURE_COOKIE else "")
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "NexusSocial"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Request line only; never log credentials or API tokens.
        print(f"{self.client_address[0]} {fmt % args}", flush=True)

    def reply(
        self,
        data,
        status=200,
        cookie=None,
        content_type="application/json; charset=utf-8",
    ):
        raw = (
            json.dumps(data, ensure_ascii=False).encode("utf-8")
            if content_type.startswith("application/json")
            else data
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self):
        if self.headers.get("X-Nexus-Request") != "1":
            raise APIError(403, "Invalid request.")
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if origin and urllib.parse.urlsplit(origin).netloc != host:
            raise APIError(403, "Cross-origin request rejected.")
        if self.headers.get_content_type() != "application/json":
            raise APIError(415, "JSON request required.")
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY:
                raise APIError(413, "Invalid request size.")
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError
            return data
        except (ValueError, UnicodeDecodeError):
            raise APIError(400, "Invalid JSON.")

    def current_token(self):
        try:
            jar = SimpleCookie(self.headers.get("Cookie", ""))
            token = jar.get("nexus_session")
            return token.value if token and len(token.value) <= 128 else None
        except Exception:
            return None

    def current_user(self, required=True, verify=True):
        token = self.current_token()
        row = None
        if token:
            with db() as conn:
                row = conn.execute(
                    "SELECT u.* FROM sessions s JOIN users u ON s.user_id=u.id WHERE s.token_hash=? AND s.expires_at>? AND u.status='valid'",
                    (token_hash(token), int(time.time())),
                ).fetchone()
        if row and MODE == "api" and verify:
            with db() as conn:
                session = conn.execute(
                    "SELECT flow_id,external_session FROM sessions WHERE token_hash=?",
                    (token_hash(token),),
                ).fetchone()
            if not session or not session["flow_id"]:
                row = None
            else:
                result = self.check_external(row, session)
                if result["decision"] != "ALLOW":
                    raise APIError(
                        403 if result["decision"] == "REJECT" else 503,
                        result["message"],
                        "blocked"
                        if result["decision"] == "REJECT"
                        else "verification_unavailable",
                    )
        if required and not row:
            raise APIError(401, "Please sign in.", "unauthorized")
        return row

    def clear_session(self):
        token = self.current_token()
        if token:
            with db() as conn:
                conn.execute(
                    "DELETE FROM sessions WHERE token_hash=?", (token_hash(token),)
                )

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def dispatch(self, method):
        path = urllib.parse.urlsplit(self.path).path
        try:
            if method == "GET" and path in (
                "/",
                "/static/app.css",
                "/static/app.js",
                "/static/behavior.js",
            ):
                file = STATIC / ("index.html" if path == "/" else path.split("/")[-1])
                types = {
                    ".html": "text/html",
                    ".css": "text/css",
                    ".js": "application/javascript",
                }
                return self.reply(
                    file.read_bytes(),
                    content_type=types[file.suffix] + "; charset=utf-8",
                )
            if path == "/api/config" and method == "GET":
                return self.reply({"mode": MODE})
            if path == "/api/me" and method == "GET":
                user = self.current_user(False, verify=False)
                restricted = False
                if user:
                    try:
                        self.current_user()
                    except APIError:
                        restricted = True
                return self.reply(
                    {
                        "user": public_user(user) if user else None,
                        "mode": MODE,
                        "restricted": restricted,
                    }
                )
            if path == "/api/notifications" and method == "GET":
                user = self.current_user(verify=False)
                with db() as conn:
                    rows = conn.execute(
                        "SELECT alert_id,title,message,risk,response,created_at FROM notifications WHERE user_id=? ORDER BY created_at DESC,alert_id DESC LIMIT 30",
                        (user["id"],),
                    ).fetchall()
                return self.reply({"notifications": [dict(row) for row in rows]})
            if method == "POST" and path == "/api/verity/webhook":
                return self.webhook()
            if method == "POST":
                payload = self.read_json()
                if MODE == "api" and path in ("/api/sso/start", "/api/sso/profile"):
                    raise APIError(403, "Sign in with your Nexus password first.")
                if MODE == "api" and path == "/api/sso/complete":
                    return self.sso_complete(payload)
                if path == "/api/notifications/respond":
                    return self.respond_notification(payload)
                if path == "/api/verification/complete":
                    return self.complete_verification()
                if path == "/api/behavior/sample":
                    user = self.current_user()
                    with db() as conn:
                        session = conn.execute(
                            "SELECT flow_id,external_session FROM sessions WHERE token_hash=?",
                            (token_hash(self.current_token()),),
                        ).fetchone()
                    result = self.check_external(
                        user, session, behavior_metrics(payload)
                    )
                    return self.reply(result)
                if path in ("/api/register", "/api/login"):
                    rate_limit(self.client_address[0])
                    return self.authenticate(path.split("/")[-1], payload)
                if path == "/api/logout":
                    self.clear_session()
                    return self.reply({"ok": True}, cookie=session_cookie("", 0))
            user = self.current_user()
            if method == "GET" and path == "/api/feed":
                return self.feed(user)
            if method == "GET" and path == "/api/checks":
                with db() as conn:
                    rows = conn.execute(
                        "SELECT event,decision,mode,checked_at FROM checks WHERE user_id=? ORDER BY id DESC LIMIT 20",
                        (user["id"],),
                    ).fetchall()
                return self.reply({"checks": [dict(row) for row in rows]})
            if method == "POST" and path == "/api/posts":
                body = clean(payload.get("body"), "Post", 1, 500)
                self.assess_content(user, body)
                with db() as conn:
                    cur = conn.execute(
                        "INSERT INTO posts(user_id,body,created_at) VALUES(?,?,?)",
                        (user["id"], body, int(time.time())),
                    )
                return self.reply({"id": cur.lastrowid}, 201)
            match = re.fullmatch(r"/api/posts/(\d+)/(like|comment|delete)", path)
            if method == "POST" and match:
                return self.post_action(
                    user, int(match.group(1)), match.group(2), payload
                )
            raise APIError(404, "Not found.")
        except APIError as exc:
            self.reply({"error": exc.message, "code": exc.code}, exc.status)
        except BrokenPipeError:
            pass
        except Exception as exc:
            print("Internal application error:", type(exc).__name__, flush=True)
            self.reply(
                {
                    "error": "An unexpected server error occurred.",
                    "code": "server_error",
                },
                500,
            )

    def authenticate(self, event, payload):
        password = payload.get("password")
        if not isinstance(password, str) or not 1 <= len(password) <= 128:
            raise APIError(400, "Enter a valid password.")
        scenario = payload.get("scenario")
        if MODE == "demo" and (
            not isinstance(scenario, str) or scenario not in DEMO_SCENARIOS
        ):
            raise APIError(400, "Select a demo verification outcome.")
        if event == "register":
            username = clean(payload.get("username"), "Username", 3, 24).lower()
            if not re.fullmatch(r"[a-z0-9_]+", username):
                raise APIError(
                    400, "Username can use letters, numbers and underscores."
                )
            email = clean(payload.get("email"), "Email", 5, 254).lower()
            if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
                raise APIError(400, "Enter a valid email.")
            if len(password) < 12:
                raise APIError(400, "Use at least 12 characters for your password.")
            if MODE == "api":
                with db() as conn:
                    if conn.execute(
                        "SELECT 1 FROM users WHERE username=? OR email=?",
                        (username, email),
                    ).fetchone():
                        raise APIError(
                            409,
                            "Email or username already registered. Sign in or choose a different username.",
                        )
                return self.sso_start(
                    email, username=username, digest=password_hash(password)
                )
            display = clean(payload.get("display_name"), "Display name", 2, 50)
            uid = secrets.token_hex(16)
            try:
                with db() as conn:
                    conn.execute(
                        "INSERT INTO users(id,username,email,display_name,password_hash,status,created_at) VALUES(?,?,?,?,?,'pending',?)",
                        (
                            uid,
                            username,
                            email,
                            display,
                            password_hash(password),
                            int(time.time()),
                        ),
                    )
                    user = conn.execute(
                        "SELECT * FROM users WHERE id=?", (uid,)
                    ).fetchone()
            except sqlite3.IntegrityError:
                raise APIError(409, "That email or username is already in use.")
        else:
            login = clean(payload.get("login"), "Username or email", 3, 254).lower()
            with db() as conn:
                user = conn.execute(
                    "SELECT * FROM users WHERE username=? OR email=?", (login, login)
                ).fetchone()
            valid = password_matches(
                password, user["password_hash"] if user else DUMMY_HASH
            )
            if not user or not valid:
                raise APIError(401, "Incorrect credentials.")
            if user["status"] == "blocked":
                raise APIError(
                    403,
                    "Account blocked. Contact the service administrator.",
                    "blocked",
                )
            if not user["password_hash"].startswith("$argon2id$"):
                with db() as conn:
                    conn.execute(
                        "UPDATE users SET password_hash=? WHERE id=?",
                        (password_hash(password), user["id"]),
                    )
        if MODE == "api":
            if not user["verity_user_id"]:
                return self.sso_start(user["email"], legacy_id=user["id"])
            return self.begin_verification(user, event, behavior_metrics(payload))
        decision = verify_identity(user, event, scenario)
        updated = record_decision(user["id"], event, decision)
        if updated["status"] == "blocked":
            raise APIError(
                403, "Identity not allowed. The account has been blocked.", "blocked"
            )
        if decision != "allowed":
            raise APIError(
                503,
                "Verification unavailable. No access was granted. Try signing in again.",
                "verification_unavailable",
            )
        self.clear_session()
        token = issue_session(user["id"])
        return self.reply(
            {"user": public_user(updated), "decision": "allowed", "mode": MODE},
            201 if event == "register" else 200,
            session_cookie(token),
        )

    def sso_start(self, email, *, legacy_id=None, username=None, digest=None):
        external = secrets.token_urlsafe(32)
        try:
            result = integration.call(
                "flows",
                {
                    "subject_id": legacy_id or secrets.token_hex(16),
                    "external_session": external,
                    "event": "register",
                    "identity_email": email.lower(),
                    "ip_address": self.client_address[0],
                    "device_id": self.headers.get("X-Nexus-Device", "")[:128],
                },
            )
        except Exception:
            raise APIError(
                503,
                "Verification service unavailable. Please retry.",
                "verification_unavailable",
            )
        token = secrets.token_urlsafe(32)
        with db() as conn:
            conn.execute(
                "DELETE FROM sso_requests WHERE expires_at<=?", (int(time.time()),)
            )
            conn.execute(
                "INSERT INTO sso_requests(token_hash,flow_id,external_session,expires_at,legacy_id,username,signup_email,signup_hash) VALUES(?,?,?,?,?,?,?,?)",
                (
                    token_hash(token),
                    result["flow_id"],
                    external,
                    int(time.time()) + 900,
                    legacy_id,
                    username,
                    email.lower(),
                    digest,
                ),
            )
        return self.reply(
            {
                "url": integration.configuration()["holder_origin"]
                + "/connect#"
                + result["holder_token"]
            },
            200,
            "nexus_sso="
            + token
            + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=900"
            + ("; Secure" if SECURE_COOKIE else ""),
        )

    def sso_request(self):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("nexus_sso")
        with db() as conn:
            request = conn.execute(
                "SELECT * FROM sso_requests WHERE token_hash=? AND expires_at>?",
                (token_hash(cookie.value if cookie else ""), int(time.time())),
            ).fetchone()
        if not request:
            raise APIError(401, "Sign in through VerityID to continue.")
        return request

    def sso_complete(self, payload):
        request = self.sso_request()
        try:
            result = integration.call(
                "status",
                {
                    "external_session": request["external_session"],
                    "flow_id": request["flow_id"],
                },
            )
        except Exception:
            raise APIError(
                503,
                "Verification service unavailable. Please retry.",
                "verification_unavailable",
            )
        if result["decision"] != "ALLOW":
            return self.reply(
                {"verification_required": True, "message": result["message"]}, 202
            )
        profile = result.get("profile")
        if (
            not profile
            or request["signup_email"] != profile.get("email")
            or not (request["legacy_id"] or request["signup_hash"])
            or not result.get("identity_id")
            or not result.get("subject_id")
            or result.get("flow_id") != request["flow_id"]
        ):
            raise APIError(403, "Identity confirmation is required")
        token = secrets.token_urlsafe(32)
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            user = conn.execute(
                "SELECT * FROM users WHERE verity_user_id=?", (result["identity_id"],)
            ).fetchone()
            if user and request["signup_hash"]:
                raise APIError(
                    409, "Account already registered. Sign in with your Nexus password."
                )
            if request["legacy_id"] and request["legacy_id"] != result["subject_id"]:
                raise APIError(
                    403, "The verified Nexus account changed. Restart sign-in."
                )
            if request["legacy_id"] and not user:
                cur = conn.execute(
                    "UPDATE users SET verity_user_id=? WHERE id=? AND email=? AND verity_user_id IS NULL AND status!='blocked'",
                    (result["identity_id"], request["legacy_id"], profile["email"]),
                )
                if cur.rowcount != 1:
                    raise APIError(403, "Account link requires review.")
                user = conn.execute(
                    "SELECT * FROM users WHERE id=?", (request["legacy_id"],)
                ).fetchone()
            if not user:
                # Only a confirmed new registration can reach INSERT. Never fall
                # back to creating another account after a missing or changed link.
                username = request["username"]
                if not username or not re.fullmatch(r"[a-z0-9_]{3,24}", username):
                    raise APIError(403, "Account link requires secure recovery.")
                try:
                    conn.execute(
                        "INSERT INTO users(id,username,email,display_name,password_hash,status,checked_at,created_at,verity_user_id) VALUES(?,?,?,?,?,'valid',?,?,?)",
                        (
                            result["subject_id"],
                            username,
                            profile["email"],
                            profile["full_name"],
                            request["signup_hash"],
                            int(time.time()),
                            int(time.time()),
                            result["identity_id"],
                        ),
                    )
                except sqlite3.IntegrityError:
                    if conn.execute(
                        "SELECT 1 FROM users WHERE username=?", (username,)
                    ).fetchone():
                        raise APIError(
                            409,
                            "That username was just taken. Restart and choose another.",
                            "username_taken",
                        )
                    raise APIError(
                        409,
                        "The account changed during sign-in. Restart with VerityID to verify ownership.",
                    )
                user = conn.execute(
                    "SELECT * FROM users WHERE id=?", (result["subject_id"],)
                ).fetchone()
            if user["id"] != result["subject_id"] or user["status"] == "blocked":
                raise APIError(403, "Account link requires secure recovery", "blocked")
            if (
                conn.execute(
                    "DELETE FROM sso_requests WHERE token_hash=? AND expires_at>?",
                    (request["token_hash"], int(time.time())),
                ).rowcount
                != 1
            ):
                raise APIError(409, "Sign-in response already used")
            conn.execute(
                "DELETE FROM sessions WHERE token_hash=?",
                (token_hash(self.current_token() or ""),),
            )
            conn.execute(
                "UPDATE users SET status='valid',checked_at=? WHERE id=?",
                (int(time.time()), user["id"]),
            )
            if request["signup_hash"]:
                conn.execute(
                    "INSERT INTO checks(user_id,event,decision,mode,checked_at) VALUES(?,?,?,?,?)",
                    (user["id"], "register", "allowed", MODE, int(time.time())),
                )
                conn.commit()
                return self.reply(
                    {
                        "registered": True,
                        "message": "Signup successful. Sign in with your Nexus password.",
                    },
                    201,
                    session_cookie("", 0),
                )
            conn.execute(
                "INSERT INTO sessions(token_hash,user_id,expires_at,flow_id,external_session) VALUES(?,?,?,?,?)",
                (
                    token_hash(token),
                    user["id"],
                    int(time.time()) + TTL,
                    request["flow_id"],
                    request["external_session"],
                ),
            )
            conn.execute(
                "INSERT INTO checks(user_id,event,decision,mode,checked_at) VALUES(?,?,?,?,?)",
                (user["id"], "VerityID sign-in", "allowed", MODE, int(time.time())),
            )
            user = conn.execute(
                "SELECT * FROM users WHERE id=?", (user["id"],)
            ).fetchone()
        return self.reply(
            {"user": public_user(user), "mode": MODE}, 200, session_cookie(token)
        )

    def check_external(self, user, session, metrics=None):
        try:
            result = integration.call(
                "status",
                {
                    "subject_id": user["id"],
                    "external_session": session["external_session"],
                    "flow_id": session["flow_id"],
                    "ip_address": self.client_address[0],
                    "device_id": self.headers.get("X-Nexus-Device", "")[:128],
                    **(
                        {
                            key: metrics[key]
                            for key in ("sample", "consent")
                            if key in metrics
                        }
                        if metrics
                        else {}
                    ),
                },
            )
        except Exception:
            raise APIError(
                503,
                "VerityID is temporarily unavailable. Protected access is paused.",
                "verification_unavailable",
            )
        if result.get("flow_id") != session["flow_id"] or (
            result["decision"] == "ALLOW"
            and (
                not user["verity_user_id"]
                or result.get("identity_id") != user["verity_user_id"]
            )
        ):
            raise APIError(
                403, "Account verification does not match. Restart sign-in.", "blocked"
            )
        return result

    def begin_verification(self, user, event, payload):
        external = secrets.token_urlsafe(32)
        try:
            result = integration.call(
                "flows",
                {
                    "subject_id": user["id"],
                    "external_session": external,
                    "event": event,
                    "ip_address": self.client_address[0],
                    "device_id": self.headers.get("X-Nexus-Device", "")[:128],
                    "login_consent": payload.get("consent") is True,
                    "login_sample": payload.get("sample")
                    if payload.get("consent") is True
                    else None,
                },
            )
        except Exception:
            raise APIError(
                503,
                "VerityID is temporarily unavailable. Sign in again to retry.",
                "verification_unavailable",
            )
        pending = secrets.token_urlsafe(32)
        with db() as conn:
            conn.execute(
                "INSERT INTO pending_verifications VALUES(?,?,?,?,?)",
                (
                    token_hash(pending),
                    user["id"],
                    result["flow_id"],
                    external,
                    int(time.time()) + 900,
                ),
            )
        holder = (
            integration.configuration()["holder_origin"]
            + "/connect#"
            + result["holder_token"]
        )
        return self.reply(
            {"verification_required": True, "holder_url": holder, "mode": MODE},
            202,
            "nexus_pending="
            + pending
            + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=900"
            + ("; Secure" if SECURE_COOKIE else ""),
        )

    def complete_verification(self):
        jar = SimpleCookie(self.headers.get("Cookie", ""))
        pending = jar.get("nexus_pending")
        with db() as conn:
            request = conn.execute(
                "SELECT * FROM pending_verifications WHERE token_hash=? AND expires_at>?",
                (token_hash(pending.value if pending else ""), int(time.time())),
            ).fetchone()
            user = (
                conn.execute(
                    "SELECT * FROM users WHERE id=?", (request["user_id"],)
                ).fetchone()
                if request
                else None
            )
        if not request:
            raise APIError(401, "Verification request expired. Sign in again.")
        result = self.check_external(user, request)
        if result["decision"] != "ALLOW":
            return self.reply(
                {"verification_required": True, "message": result["message"]}, 202
            )
        token = secrets.token_urlsafe(32)
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if (
                conn.execute(
                    "DELETE FROM pending_verifications WHERE token_hash=?",
                    (request["token_hash"],),
                ).rowcount
                != 1
            ):
                raise APIError(409, "Verification response already consumed")
            if not conn.execute(
                "SELECT 1 FROM users WHERE id=? AND verity_user_id=? AND status!='blocked'",
                (user["id"], result["identity_id"]),
            ).fetchone():
                raise APIError(403, "Account requires review", "blocked")
            conn.execute(
                "UPDATE users SET status='valid',checked_at=? WHERE id=?",
                (int(time.time()), user["id"]),
            )
            conn.execute(
                "INSERT INTO sessions(token_hash,user_id,expires_at,flow_id,external_session) VALUES(?,?,?,?,?)",
                (
                    token_hash(token),
                    user["id"],
                    int(time.time()) + TTL,
                    request["flow_id"],
                    request["external_session"],
                ),
            )
            conn.execute(
                "INSERT INTO checks(user_id,event,decision,mode,checked_at) VALUES(?,?,?,?,?)",
                (user["id"], "holder-verification", "allowed", MODE, int(time.time())),
            )
            updated = conn.execute(
                "SELECT * FROM users WHERE id=?", (user["id"],)
            ).fetchone()
        return self.reply(
            {"user": public_user(updated), "mode": MODE, "decision": "allowed"},
            200,
            session_cookie(token),
        )

    def webhook(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY:
                raise ValueError()
            raw = self.rfile.read(size)
            config = integration.configuration()
            if self.headers.get("X-Verity-App") != config[
                "application_id"
            ] or not integration.authenticate(
                config["secret"], "POST", "/api/verity/webhook", raw, self.headers
            ):
                raise ValueError()
            payload = json.loads(raw)
            with db() as conn:
                conn.execute(
                    "INSERT INTO webhook_nonces VALUES(?,?)",
                    (self.headers["X-Verity-Nonce"], int(time.time())),
                )
                known = conn.execute(
                    "SELECT 1 FROM webhook_receipts WHERE event_id=?",
                    (payload["event_id"],),
                ).fetchone()
                if not known:
                    data = payload["data"]
                    if (
                        payload.get("type") == "security.alert"
                        and conn.execute(
                            "SELECT 1 FROM users WHERE id=?", (data["subject_id"],)
                        ).fetchone()
                    ):
                        conn.execute(
                            "INSERT OR IGNORE INTO notifications(alert_id,user_id,flow_id,external_session,title,message,risk,created_at) VALUES(?,?,?,?,?,?,?,?)",
                            (
                                data["alert_id"],
                                data["subject_id"],
                                data["flow_id"],
                                data["external_session"],
                                data["title"],
                                data["message"],
                                data["risk"],
                                int(time.time()),
                            ),
                        )
                    # Events can arrive after a later decision. Every protected request
                    # checks the authoritative live flow; stale events cannot grant or deny access.
                    conn.execute(
                        "INSERT INTO webhook_receipts VALUES(?,?)",
                        (payload["event_id"], int(time.time())),
                    )
        except (ValueError, KeyError, sqlite3.IntegrityError):
            raise APIError(401, "Invalid or replayed webhook")
        return self.reply({"ok": True})

    def assess_content(self, user, body, action="Post"):
        if MODE != "api":
            return
        with db() as conn:
            session = conn.execute(
                "SELECT * FROM sessions WHERE token_hash=?",
                (token_hash(self.current_token()),),
            ).fetchone()
            count = conn.execute(
                "SELECT COUNT(*) FROM posts WHERE user_id=? AND created_at>?",
                (user["id"], int(time.time()) - 60),
            ).fetchone()[0]
            count += conn.execute(
                "SELECT COUNT(*) FROM comments WHERE user_id=? AND created_at>?",
                (user["id"], int(time.time()) - 60),
            ).fetchone()[0]
        try:
            result = integration.call(
                "activity",
                {
                    "subject_id": user["id"],
                    "flow_id": session["flow_id"],
                    "external_session": session["external_session"],
                    "content": body,
                    "recent_posts": 0 if action == "Like" else count,
                    "action": action,
                },
            )
        except Exception:
            raise APIError(
                503,
                "Activity checks are temporarily unavailable. Please retry.",
                "verification_unavailable",
            )
        if result["decision"] != "ALLOW":
            raise APIError(403, result["message"], "blocked")

    def respond_notification(self, payload):
        user = self.current_user(verify=False)
        if type(payload.get("belongs_to_me")) is not bool:
            raise APIError(400, "Choose whether this activity belongs to you.")
        with db() as conn:
            row = conn.execute(
                "SELECT * FROM notifications WHERE alert_id=? AND user_id=?",
                (payload.get("alert_id"), user["id"]),
            ).fetchone()
        if not row:
            raise APIError(404, "Notification not found.")
        try:
            result = integration.call(
                "activity/feedback",
                {
                    "subject_id": user["id"],
                    "flow_id": row["flow_id"],
                    "external_session": row["external_session"],
                    "alert_id": row["alert_id"],
                    "belongs_to_me": payload["belongs_to_me"],
                },
            )
        except Exception:
            raise APIError(503, "Could not save your response. Please retry.")
        with db() as conn:
            conn.execute(
                "UPDATE notifications SET response=? WHERE alert_id=?",
                (
                    "Confirmed" if payload["belongs_to_me"] else "Denied",
                    row["alert_id"],
                ),
            )
        return self.reply({"message": result["message"]})

    def feed(self, user):
        with db() as conn:
            rows = conn.execute(
                """
              SELECT p.id,p.body,p.created_at,u.id AS user_id,u.username,u.display_name,
                (SELECT COUNT(*) FROM likes WHERE post_id=p.id) AS like_count,
                EXISTS(SELECT 1 FROM likes WHERE post_id=p.id AND user_id=?) AS liked
              FROM posts p JOIN users u ON u.id=p.user_id WHERE u.status='valid'
              ORDER BY p.created_at DESC,p.id DESC LIMIT 100
            """,
                (user["id"],),
            ).fetchall()
            posts = []
            for row in rows:
                post = dict(row)
                post["comments"] = [
                    dict(c)
                    for c in conn.execute(
                        """
                  SELECT c.id,c.body,c.created_at,u.username,u.display_name
                  FROM comments c JOIN users u ON c.user_id=u.id
                  WHERE c.post_id=? AND u.status='valid' ORDER BY c.id DESC LIMIT 40
                """,
                        (row["id"],),
                    ).fetchall()
                ][::-1]
                posts.append(post)
        return self.reply({"posts": posts})

    def post_action(self, user, post_id, action, payload):
        if action == "comment":
            self.assess_content(
                user, clean(payload.get("body"), "Comment", 1, 240), "Comment"
            )
        if action == "like":
            self.assess_content(user, "", "Like")
        with db() as conn:
            post = conn.execute(
                "SELECT p.* FROM posts p JOIN users u ON p.user_id=u.id WHERE p.id=? AND u.status='valid'",
                (post_id,),
            ).fetchone()
            if not post:
                raise APIError(404, "Post not found.")
            if action == "like":
                liked = conn.execute(
                    "SELECT 1 FROM likes WHERE post_id=? AND user_id=?",
                    (post_id, user["id"]),
                ).fetchone()
                if liked:
                    conn.execute(
                        "DELETE FROM likes WHERE post_id=? AND user_id=?",
                        (post_id, user["id"]),
                    )
                else:
                    conn.execute(
                        "INSERT OR IGNORE INTO likes VALUES(?,?)", (post_id, user["id"])
                    )
            elif action == "comment":
                body = clean(payload.get("body"), "Comment", 1, 240)
                conn.execute(
                    "INSERT INTO comments(post_id,user_id,body,created_at) VALUES(?,?,?,?)",
                    (post_id, user["id"], body, int(time.time())),
                )
            elif action == "delete":
                if post["user_id"] != user["id"]:
                    raise APIError(403, "You can only delete your own posts.")
                conn.execute("DELETE FROM posts WHERE id=?", (post_id,))
        return self.reply({"ok": True})


def main():
    validate_config()
    init_db()
    print(f"Nexus Social · {MODE.upper()} mode · http://{HOST}:{PORT}")
    if MODE == "demo":
        print(
            "Demo mode simulates decisions. It does not perform real identity or ZKP verification."
        )
    with ThreadingHTTPServer((HOST, PORT), Handler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped Nexus Social.")


if __name__ == "__main__":
    main()
