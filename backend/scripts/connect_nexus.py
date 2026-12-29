"""Register this local application without creating or modifying administrator accounts."""

import json
import secrets

from app.config import BACKEND
from app.database import Session, initialize_schema
from app.models import ConnectedApplication
from app.security import encrypt, decrypt


def main():
    initialize_schema()
    path = BACKEND.parent / "NexusSocial/data/integration.json"
    with Session() as db:
        if path.exists():
            config = json.loads(path.read_text())
            app = db.get(ConnectedApplication, config["application_id"])
            if (
                not app
                or not secrets.compare_digest(
                    decrypt(app.encrypted_secret), config["secret"]
                )
                or app.origin != "http://127.0.0.1:8080"
                or app.webhook_url != app.origin + "/api/verity/webhook"
                or config["api_origin"] != "http://127.0.0.1:8000"
                or config["holder_origin"] != "http://127.0.0.1:5173"
            ):
                raise SystemExit(
                    "Existing integration configuration does not match this database; no keys changed."
                )
            if not app.active:
                raise SystemExit("NexusSocial is disabled. An administrator can enable it in Connected Applications.")
            app.can_request_credential = True
            db.commit()
            print(
                "Existing application registration verified. Nexus credential requests enabled."
            )
            return
        secret = secrets.token_urlsafe(48)
        app = ConnectedApplication(
            name="Nexus Social",
            origin="http://127.0.0.1:8080",
            webhook_url="http://127.0.0.1:8080/api/verity/webhook",
            encrypted_secret=encrypt(secret),
            can_request_credential=True,
        )
        db.add(app)
        db.flush()
        config = {
            "application_id": app.id,
            "secret": secret,
            "api_origin": "http://127.0.0.1:8000",
            "holder_origin": "http://127.0.0.1:5173",
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x") as file:
            json.dump(config, file)
        db.commit()
    print(
        "Nexus Social registered. Private local integration configuration saved; no secret printed."
    )


if __name__ == "__main__":
    main()
