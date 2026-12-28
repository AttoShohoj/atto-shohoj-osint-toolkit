"""Offline hash-format identification by structure only.

Identifies what a hash probably is; it never tries to crack or reverse it.
Length alone cannot distinguish every algorithm, so candidates are listed
with a confidence note.
"""
from __future__ import annotations

import re

_HEX_CANDIDATES = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b"],
}

_PATTERNS: list[tuple[str, str, str]] = [
    (r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt",
     "Adaptive password hash; the number after $2x$ is the cost factor."),
    (r"^\$argon2(id|i|d)\$", "Argon2",
     "Modern memory-hard password hash (OWASP recommended)."),
    (r"^\$6\$", "SHA-512 crypt (Linux shadow)",
     "Unix crypt with SHA-512; common in /etc/shadow."),
    (r"^\$5\$", "SHA-256 crypt (Linux shadow)", "Unix crypt with SHA-256."),
    (r"^\$1\$", "MD5 crypt (legacy)", "Old Unix crypt; weak by modern standards."),
    (r"^\$P\$|^\$H\$", "phpass (WordPress/phpBB legacy)",
     "Portable PHP password hash used by older WordPress."),
    (r"^\*[0-9A-Fa-f]{40}$", "MySQL 4.1+ (SHA-1 based)",
     "MySQL native password hash."),
    (r"^pbkdf2(_sha256|_sha1)?\$", "PBKDF2 (Django format)",
     "Django password hash encoding."),
    (r"^scrypt\$|^\$scrypt\$", "scrypt", "Memory-hard password hash."),
    (r"^[0-9a-fA-F]{16}$", "MySQL pre-4.1 / DES-era (16 hex)",
     "Very old, weak hash format."),
]


def identify_hash(value: str) -> dict:
    text = value.strip()
    result: dict = {"input_length": len(text), "candidates": [],
                    "notes": ["Format identification only. This tool does "
                              "not crack hashes."]}
    if not text:
        result["error"] = "Empty input."
        return result
    for pattern, name, note in _PATTERNS:
        if re.search(pattern, text):
            result["candidates"].append(
                {"algorithm": name, "confidence": "high", "note": note})
            return result
    if re.fullmatch(r"[0-9a-fA-F]+", text):
        names = _HEX_CANDIDATES.get(len(text))
        if names:
            for i, name in enumerate(names):
                result["candidates"].append({
                    "algorithm": name,
                    "confidence": "medium" if i == 0 else "possible",
                    "note": f"{len(text)} hex characters "
                            f"({len(text) * 4}-bit digest). Length alone "
                            "cannot prove which algorithm produced it.",
                })
            return result
        result["notes"].append(
            f"Hex string of unusual length ({len(text)}); no common digest "
            "matches exactly.")
        return result
    if re.fullmatch(r"[A-Za-z0-9+/=_-]+", text):
        result["candidates"].append({
            "algorithm": "Base64/base64url encoded data (maybe a digest)",
            "confidence": "possible",
            "note": "Decode it first, then identify the decoded bytes.",
        })
        return result
    result["notes"].append("No known hash format matched.")
    return result
