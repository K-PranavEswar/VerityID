from pathlib import Path
import secrets
from cryptography.fernet import Fernet

if __name__ == "__main__":
    path = Path(__file__).resolve().parents[2] / ".env"
    try:
        with path.open("x") as file:
            file.write(
                f"JWT_SECRET={secrets.token_urlsafe(48)}\nIDENTITY_KEY={Fernet.generate_key().decode()}\nMATCHING_SECRET={secrets.token_urlsafe(48)}\nCOOKIE_SECURE=false\nSESSION_MINUTES=60\n"
            )
        print("Created .env with independent random keys.")
    except FileExistsError:
        print("Existing .env preserved.")
