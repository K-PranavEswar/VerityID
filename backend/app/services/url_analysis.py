"""Structural URL checks, separate from identity-model inference. No network fetches."""

import ipaddress
from urllib.parse import urlsplit


def analyze(value):
    if not value:
        return {
            "status": "Not provided",
            "method": "Structural checks",
            "flags": [],
            "malicious": None,
        }
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        flags = []
        if parsed.scheme not in {"https", "http"} or not host:
            flags.append("Unsupported URL structure")
        if parsed.username or parsed.password:
            flags.append("Embedded credentials")
        if host and any(part.startswith("xn--") for part in host.split(".")):
            flags.append("Internationalized domain; review spelling")
        if host and host.lower() in {"bit.ly", "tinyurl.com", "t.co", "is.gd"}:
            flags.append("Short link hides its destination")
        if (
            host
            and parsed.scheme == "http"
            and any(
                word in value.lower()
                for word in ("login", "password", "account", "verify", "signin")
            )
        ):
            flags.append("Sign-in link without HTTPS")
        if host:
            try:
                ipaddress.ip_address(host)
                flags.append("IP address used as hostname")
            except ValueError:
                pass
        return {
            "status": "Review" if flags else "Unknown reputation",
            "method": "Structural checks",
            "flags": flags,
            "malicious": None,
        }
    except ValueError:
        return {
            "status": "Review",
            "method": "Structural checks",
            "flags": ["Invalid URL"],
            "malicious": None,
        }
