"""Offline password strength analysis.

The password never leaves this machine unless you explicitly enable the
Have I Been Pwned check. That check uses k-anonymity: only the first 5
characters of the SHA-1 hash are sent, and the full password/hash never
leaves the device. It is OFF by default.
"""
from __future__ import annotations

from . import __version__

import hashlib
import math
import re
import urllib.request

USER_AGENT = f"AttoShohojOSINTToolkit/{__version__} (+authorized-use research tool)"
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"

# Tiny sample of notoriously common passwords/words (illustrative).
COMMON = {
    "password", "123456", "123456789", "qwerty", "abc123", "111111",
    "123123", "admin", "letmein", "welcome", "monkey", "dragon",
    "football", "iloveyou", "sunshine", "princess", "superman",
    "bangladesh", "dhaka", "atto", "shohoj", "allah", "islam",
}


def _pool_size(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 33
    return max(pool, 1)


def analyse_password(password: str) -> dict:
    feedback: list[str] = []
    length = len(password)
    pool = _pool_size(password)
    entropy = length * math.log2(pool) if length else 0.0

    lowered = password.lower()
    for word in COMMON:
        if word in lowered:
            entropy *= 0.45
            feedback.append(f"Contains a very common word/pattern ('{word}').")
            break
    if re.search(r"(.)\1{2,}", password):
        entropy *= 0.8
        feedback.append("Repeated characters weaken it.")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|asdf)",
                 lowered):
        entropy *= 0.75
        feedback.append("Keyboard/number sequences are guessed early.")
    if re.search(r"(19|20)\d{2}", password):
        entropy *= 0.9
        feedback.append("Contains a year, which attackers try first.")
    if length < 8:
        feedback.append("Too short: use at least 12 characters.")
    elif length < 12:
        feedback.append("Longer is better: aim for 12+ characters, "
                        "or a passphrase of 4+ random words.")
    classes = sum(bool(re.search(p, password))
                  for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if classes < 3:
        feedback.append("Mix lowercase, uppercase, digits and symbols, "
                        "or use a longer passphrase.")
    if not feedback:
        feedback.append("No obvious patterns found. Keep it unique per site "
                        "and enable two-factor authentication.")

    if entropy < 28:
        score, label = 0, "very weak"
    elif entropy < 40:
        score, label = 1, "weak"
    elif entropy < 60:
        score, label = 2, "fair"
    elif entropy < 80:
        score, label = 3, "strong"
    else:
        score, label = 4, "excellent"
    return {"length": length, "character_classes": classes,
            "entropy_bits_estimate": round(entropy, 1),
            "score": score, "label": label, "feedback": feedback,
            "notes": ["Entropy is an estimate from length, character pool "
                      "and simple patterns. Analysed fully offline; the "
                      "password was not stored or sent anywhere."]}


def hibp_breach_count(password: str, fetcher=None) -> dict:
    """Have I Been Pwned k-anonymity check (opt-in only).

    Sends only the first 5 hex chars of the SHA-1 hash. The service
    returns every breached suffix with that prefix; matching happens here.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    url = HIBP_RANGE_URL.format(prefix)
    if fetcher is not None:
        body = fetcher(url)
    else:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8", "replace")
    count = 0
    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0].upper() == suffix:
            count = int(parts[1])
            break
    return {"breached": count > 0, "times_seen": count,
            "method": "HIBP k-anonymity: only a 5-character SHA-1 prefix "
                      "left this device."}


def check_password(password: str, use_hibp: bool = False, hibp_fetcher=None) -> dict:
    result = analyse_password(password)
    result["hibp_checked"] = use_hibp
    if use_hibp:
        try:
            result["hibp"] = hibp_breach_count(password, fetcher=hibp_fetcher)
            if result["hibp"]["breached"]:
                result["feedback"].insert(
                    0, "This password appears in known data breaches. "
                       "Change it everywhere you used it.")
        except Exception as exc:
            result["hibp"] = {"error": f"Breach check failed "
                                       f"({type(exc).__name__})."}
    return result
