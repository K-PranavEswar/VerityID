"""Local, interactive NexusSocial password reset authorized by VerityID."""

import asyncio
import getpass
import json
import sqlite3
import sys
import time
import warnings
from contextlib import closing
from pathlib import Path
from uuid import uuid4

import httpx

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "backend"
sys.path[:0] = [str(HERE), str(BACKEND)]

import server as nexus
from app.database import engine
from app.main import app
from app.schemas import strong

NEXUS_DB = HERE / "data" / "nexus.sqlite3"
VERITY_DB = BACKEND / "data" / "verityid.db"
INTEGRATION = HERE / "data" / "integration.json"


class ResetError(Exception):
    pass


def hidden(prompt):
    with warnings.catch_warnings():
        # Refuse getpass's echoing fallback, including when input is redirected.
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


async def sign_in(client):
    name = hidden("VerityID administrator username or email (hidden): ").strip()
    login = await client.post(
        "/api/auth/login",
        json={
            "portal": "Admin",
            "email" if "@" in name else "username": name,
            "password": hidden("VerityID administrator password: "),
        },
    )
    if login.status_code == 429:
        raise ResetError("Too many sign-in attempts. Try again later.")
    if login.status_code != 200 or not login.json().get("challenge_required"):
        raise ResetError("Administrator sign-in failed.")
    if login.json().get("enrollment_required"):
        raise ResetError("Complete administrator MFA setup in VerityID before resetting passwords.")
    client.headers["X-CSRF-Token"] = client.cookies["verity_csrf"]
    code = (
        hidden("Authenticator or recovery code: ").strip()
        if login.json().get("mfa_required")
        else ""
    )
    verified = await client.post("/api/auth/challenge/verify", json={"code": code})
    if verified.status_code != 200 or verified.json().get("role") != "Admin":
        raise ResetError("Administrator authentication was not completed.")
    client.headers["X-CSRF-Token"] = client.cookies["verity_csrf"]
    return verified.json()["id"]


def revoke(conn, account, application_id):
    # A VerityID-first request can still have a provisional subject. Match it
    # by application, flow and external session, even before legacy_id is set.
    uid = account["id"]
    flows = conn.execute(
        """SELECT f.id, f.external_session FROM verity.integration_flows f
           LEFT JOIN main.sso_requests s ON s.flow_id=f.id AND s.external_session=f.external_session
           LEFT JOIN verity.users u ON u.id=f.user_id
           WHERE f.application_id=? AND f.event IN ('sso','login','reverify','register')
             AND (f.expires_at > datetime('now') OR s.flow_id IS NOT NULL)
             AND (f.subject_id=? OR f.user_id=? OR s.legacy_id=? OR
                  (? IS NULL AND s.flow_id IS NOT NULL AND s.legacy_id IS NULL
                   AND u.role='User' AND u.email=? COLLATE NOCASE
                   AND NOT EXISTS (SELECT 1 FROM main.users WHERE verity_user_id=u.id)
                   AND NOT EXISTS (SELECT 1 FROM verity.external_identity_links l
                                   WHERE l.application_id=f.application_id AND l.user_id=u.id
                                     AND l.subject_id<>?)))""",
        (
            application_id,
            uid,
            account["verity_user_id"],
            uid,
            account["verity_user_id"],
            account["email"],
            uid,
        ),
    ).fetchall()
    conn.executemany(
        """UPDATE verity.integration_flows SET expires_at=datetime('now')
           WHERE id=? AND external_session=? AND expires_at>datetime('now')""",
        flows,
    )
    requests = conn.executemany(
        "DELETE FROM sso_requests WHERE flow_id=? AND external_session=?", flows
    ).rowcount
    requests += conn.execute(
        "DELETE FROM sso_requests WHERE legacy_id=?", (uid,)
    ).rowcount
    pending = conn.execute(
        "DELETE FROM pending_verifications WHERE user_id=?", (uid,)
    ).rowcount
    sessions = conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,)).rowcount
    return sessions, requests + pending


async def reset():
    # Never authorize writes to the project with a different administrator DB.
    if (
        not NEXUS_DB.is_file()
        or not VERITY_DB.is_file()
        or Path(engine.url.database).resolve() != VERITY_DB.resolve()
    ):
        raise ResetError("The existing project databases are required.")
    application_id = json.loads(INTEGRATION.read_text(encoding="utf-8"))[
        "application_id"
    ]
    # Run the actual login, challenge, RBAC and logout handlers in process.
    # No credentials cross the network and there is no public reset endpoint.
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="https://verityid.local",
        headers={
            "X-Device-ID": str(uuid4()),
            "X-Verity-Request": "1",
            "User-Agent": "NexusSocial local password reset",
        },
        trust_env=False,
    ) as client:
        try:
            actor = await sign_in(client)
            started = time.monotonic()
            email = hidden("NexusSocial account email (hidden): ").strip().lower()
            with closing(
                sqlite3.connect(
                    NEXUS_DB.resolve().as_uri() + "?mode=rw", uri=True, timeout=10
                )
            ) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute(
                    "ATTACH DATABASE ? AS verity",
                    (VERITY_DB.resolve().as_uri() + "?mode=rw",),
                )
                account = conn.execute(
                    "SELECT * FROM users WHERE email=?", (email,)
                ).fetchone()
                if not account:
                    raise ResetError("No NexusSocial account matches that email.")
                print("Resetting NexusSocial password for @" + account["username"])
                password = hidden(
                    "New Nexus password (12-128 characters, upper/lowercase and a digit): "
                )
                if hidden("Confirm new Nexus password: ") != password:
                    raise ResetError("Passwords did not match.")
                try:
                    strong(password)
                except ValueError:
                    raise ResetError(
                        "Use 12-128 characters with uppercase, lowercase and a number."
                    ) from None
                if nexus.password_matches(password, account["password_hash"]):
                    raise ResetError("Choose a different password.")
                encoded = nexus.password_hash(password)
                if (
                    time.monotonic() - started > 300
                    or (await client.get("/api/admin/stats")).status_code != 200
                ):
                    raise ResetError("Fresh administrator authorization required.")
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    if not conn.execute(
                        """SELECT 1 FROM verity.users WHERE id=? AND role='Admin'
                           AND account_status='Active' AND verification_status='Verified'""",
                        (actor,),
                    ).fetchone():
                        raise ResetError("Administrator authorization required.")
                    if not conn.execute(
                        "SELECT 1 FROM verity.connected_applications WHERE id=?",
                        (application_id,),
                    ).fetchone():
                        raise ResetError(
                            "NexusSocial integration does not match this project."
                        )
                    changed = conn.execute(
                        """UPDATE users SET password_hash=? WHERE id=? AND email=?
                           AND password_hash=? AND verity_user_id IS ?""",
                        (
                            encoded,
                            account["id"],
                            email,
                            account["password_hash"],
                            account["verity_user_id"],
                        ),
                    )
                    if changed.rowcount != 1:
                        raise ResetError("Account changed during reset. Start again.")
                    sessions, pending = revoke(conn, account, application_id)
                    stored = conn.execute(
                        "SELECT password_hash FROM users WHERE id=?", (account["id"],)
                    ).fetchone()[0]
                    if not nexus.password_matches(password, stored):
                        raise ResetError(
                            "Account-linking password verification failed. Reset rolled back."
                        )
                    conn.execute(
                        """INSERT INTO verity.audit_logs(admin_id,action,description,timestamp)
                           VALUES(?, 'NexusSocial password reset', ?, datetime('now'))""",
                        (
                            actor,
                            f"Nexus account {account['id']}. Password verified. Revoked {sessions} sessions and {pending} pending requests.",
                        ),
                    )
                print(
                    f"Password reset and verified. Revoked {sessions} sessions and {pending} pending requests."
                )
                print(
                    "Start a new sign-in in NexusSocial and complete VerityID verification."
                )
        finally:
            if client.cookies.get("verity_session"):
                await client.post("/api/auth/logout")


def main():
    if len(sys.argv) != 1 or not sys.stdin.isatty() or not sys.stderr.isatty():
        raise SystemExit("Run interactively in a private terminal without arguments.")
    try:
        asyncio.run(reset())
    except ResetError as exc:
        raise SystemExit(str(exc)) from None
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        raise SystemExit("Reset cancelled. A private terminal is required.") from None
    except Exception:
        # Do not print exception details, SQL parameters, or input validation data.
        raise SystemExit(
            "Reset could not finish. Check the project databases and configuration."
        ) from None


if __name__ == "__main__":
    main()
