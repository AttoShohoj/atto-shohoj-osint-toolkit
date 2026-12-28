"""Offline JWT analyzer. Decodes and warns; never cracks signatures."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

_SENSITIVE_KEYS = {"password", "passwd", "secret", "ssn", "credit_card",
                   "card_number", "cvv", "pin", "api_key", "private_key"}


def _b64url_decode(segment: str) -> bytes:
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment.encode("ascii"))


def analyse_jwt(token: str, now: datetime | None = None) -> dict:
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        return {"valid_format": False,
                "error": "A JWT has 3 dot-separated parts "
                         "(header.payload.signature)."}
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:
        return {"valid_format": False,
                "error": "Header/payload are not valid base64url JSON."}
    now = now or datetime.now(timezone.utc)
    warnings: list[str] = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        warnings.append("alg=none: token is unsigned. Any server accepting "
                        "this is critically misconfigured.")
    elif alg.startswith("hs"):
        warnings.append(f"{header.get('alg')}: symmetric signing. Security "
                        "depends entirely on a long, random secret; weak "
                        "secrets can be brute-forced offline by attackers. "
                        "(This tool does not attempt that.)")
    elif alg.startswith("rs") or alg.startswith("es") or alg.startswith("ps"):
        warnings.append(f"{header.get('alg')}: asymmetric signing. Verify "
                        "the public key source (kid/jku) cannot be "
                        "attacker-controlled.")
    if header.get("kid") and (".." in str(header["kid"])
                              or "/" in str(header["kid"])):
        warnings.append("kid header contains path characters; check for "
                        "path-traversal / SQL injection in key lookup.")
    exp = payload.get("exp")
    expired = None
    if isinstance(exp, (int, float)):
        expires = datetime.fromtimestamp(exp, tz=timezone.utc)
        expired = expires < now
        if expired:
            warnings.append(f"Token expired at {expires.isoformat()}.")
        elif (expires - now).days > 30:
            warnings.append("Very long-lived token (>30 days). Short expiry "
                            "plus refresh tokens is safer.")
    else:
        warnings.append("No exp claim: token may never expire.")
    sensitive = [k for k in payload if k.lower() in _SENSITIVE_KEYS]
    if sensitive:
        warnings.append(f"Sensitive data in payload: {', '.join(sensitive)}. "
                        "JWT payloads are readable by anyone holding the token.")
    return {"valid_format": True, "header": header, "payload": payload,
            "signature_present": bool(parts[2]), "expired": expired,
            "warnings": warnings,
            "notes": ["Decoded fully offline. Signature was not verified "
                      "and no cracking was attempted."]}
