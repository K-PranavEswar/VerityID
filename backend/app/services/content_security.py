"""Explainable content signals; these are rules, not fabricated ML predictions."""

import re
from .url_analysis import analyze


def inspect_content(text, recent_posts=0):
    flags = []
    lower = text.casefold()
    if re.search(
        r"\b(password|one.time password|otp|recovery code|seed phrase)\b", lower
    ) and re.search(r"\b(send|share|enter|reply|verify)\b", lower):
        flags.append("Request for private authentication information")
    if re.search(r"\b(guaranteed|double your|risk.free)\b", lower) and re.search(
        r"\b(profit|money|investment|crypto|returns)\b", lower
    ):
        flags.append("Potential financial scam language")
    urls = re.findall(r"https?://[^\s<>]+", text, re.IGNORECASE)[:10]
    for url in urls:
        if analyze(url)["status"] == "Review":
            flags.append("Link requires review")
    if recent_posts >= 8:
        flags.append("Unusual posting frequency")
    return {
        "method": "Content and URL rules",
        "flags": list(dict.fromkeys(flags)),
        "risk": "High"
        if "Request for private authentication information" in flags and urls
        else "Medium"
        if flags
        else "Low",
        "confirmed_fraud": False,
    }
