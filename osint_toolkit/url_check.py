"""URL safety inspection: redirect chain and suspicious-pattern flags.

Only response headers are examined (plus a small, discarded body read so
servers behave normally). Nothing is executed, downloaded to disk, or
followed beyond 10 redirects. Useful for checking a suspicious link
before opening it in a browser.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse

from .posture import http_fetch, tls_info

MAX_REDIRECTS = 10


def suspicious_flags(url: str) -> list[str]:
    flags: list[str] = []
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https"):
        flags.append(f"Unusual scheme '{parsed.scheme}:' (not http/https).")
    if "@" in parsed.netloc:
        flags.append("URL contains '@': the real host is what follows the "
                     "last @, a classic phishing trick.")
    try:
        ipaddress.ip_address(host)
        flags.append("Host is a raw IP address instead of a domain name.")
    except ValueError:
        pass
    if "xn--" in host:
        flags.append("Punycode host (xn--): may be a look-alike domain "
                     "using non-Latin characters.")
    labels = [p for p in host.split(".") if p]
    if len(labels) >= 5:
        flags.append(f"Excessive subdomains ({len(labels)} labels), often "
                     "used to hide the real domain.")
    if parsed.port and parsed.port not in (80, 443):
        flags.append(f"Non-standard port {parsed.port}.")
    if re.search(r"(login|verify|secure|account|update|confirm|banking|"
                 r"wallet|password)", url, re.IGNORECASE) and \
            parsed.scheme == "http":
        flags.append("Sensitive-looking path over plain HTTP.")
    if len(url) > 200:
        flags.append("Very long URL, which can hide the real destination.")
    return flags


def check_url(value: str, http_fetcher=None, tls_fetcher=None) -> dict:
    url = value.strip()
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if not parsed.hostname:
        return {"input": value, "valid": False,
                "error": "Not a valid URL (example: https://example.com/page)."}
    fetch = http_fetcher or http_fetch
    get_tls = tls_fetcher or tls_info

    chain: list[dict] = []
    current = url
    final_status, final_headers, error = None, {}, None
    for _ in range(MAX_REDIRECTS + 1):
        try:
            status, headers, _ = fetch(current)
        except Exception as exc:
            error = f"Request failed ({type(exc).__name__})."
            break
        chain.append({"url": current, "status": status,
                      "location": headers.get("location")})
        final_status, final_headers = status, headers
        if status in (301, 302, 303, 307, 308) and headers.get("location"):
            current = urllib.parse.urljoin(current, headers["location"])
            continue
        break
    else:
        error = f"More than {MAX_REDIRECTS} redirects; stopped."

    flags = suspicious_flags(url)
    if current != url:
        flags += [f"Redirect target: {f}" for f in suspicious_flags(current)]
    if url.startswith("https://") and current.startswith("http://"):
        flags.append("Redirect downgrades HTTPS to plain HTTP.")

    tls = None
    final_host = urllib.parse.urlparse(current).hostname
    if current.startswith("https://") and final_host:
        try:
            tls = get_tls(final_host)
            tls = {**tls, "valid": True}
        except Exception as exc:
            tls = {"valid": False,
                   "error": f"TLS handshake failed ({type(exc).__name__})."}
            flags.append("Final site's TLS certificate could not be verified.")

    return {
        "input": value, "valid": True, "start_url": url,
        "final_url": current, "redirects": max(0, len(chain) - 1),
        "chain": chain, "final_status": final_status,
        "headers": {k: final_headers[k] for k in
                    ("content-type", "server", "strict-transport-security",
                     "content-security-policy", "x-frame-options")
                    if k in final_headers},
        "tls": tls, "suspicious_flags": flags, "error": error,
        "notes": ["Header-level inspection only; page content was not "
                  "executed or saved. No flags does not guarantee a link "
                  "is safe."],
    }
