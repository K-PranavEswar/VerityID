import os
from pathlib import Path
from dotenv import load_dotenv

BACKEND = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND.parent / ".env")


def secret(name):
    value = os.getenv(name, "")
    if len(value) < 32:
        raise RuntimeError(f"Configure {name} using python -m scripts.init_env")
    return value


JWT_SECRET = secret("JWT_SECRET")
MATCHING_SECRET = secret("MATCHING_SECRET").encode()
IDENTITY_KEY = secret("IDENTITY_KEY").encode()
SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
TTL = int(os.getenv("SESSION_MINUTES", "60")) * 60
