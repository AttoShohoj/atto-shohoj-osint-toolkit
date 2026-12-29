"""Website security posture check (defensive, read-only).

Looks at what a site publicly reveals about its own hardening: TLS
certificate, HTTPS redirect, security response headers, SPF/DMARC/DKIM,
security.txt and robots.txt. It sends a handful of ordinary GET/HEAD
requests, the same as a browser. No scanning, no exploitation, no login
attempts. Only run it on sites you own or are authorized to assess.
"""
from __future__ import annotations

from . import __version__

import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .doh import doh_query, txt_records
from .network import connect_tcp, validate_domain

USER_AGENT = f"AttoShohojOSINTToolkit/{__version__} (+authorized-use posture check)"
DKIM_SELECTORS = ("google", "default", "selector1", "selector2", "mail", "dkim")


# ------------------------------------------------------------ fetchers ----
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict, str]:
    """GET without following redirects. Returns (status, headers, url).

    Headers are lower-cased. Body is read only up to 64 KB and discarded
    by callers that do not need it.
    """
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            response.read(65536)
            return response.status, _lower(response.headers), url
    except urllib.error.HTTPError as exc:
        return exc.code, _lower(exc.headers or {}), url


def _lower(headers) -> dict:
    try:
        items = headers.items()
    except AttributeError:
        items = dict(headers).items()
    return {str(k).lower(): str(v) for k, v in items}


def tls_info(host: str, timeout: float = 10.0) -> dict:
    """TLS certificate summary for host:443."""
    context = ssl.create_default_context()
    with connect_tcp(host, 443, timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            version = tls.version()
    not_after = cert.get("notAfter", "")
    expires = None
    days_left = None
    if not_after:
        expires_dt = datetime.strptime(
            not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        expires = expires_dt.date().isoformat()
        days_left = (expires_dt - datetime.now(timezone.utc)).days
    issuer = dict(x[0] for x in cert.get("issuer", []) if x)
    subject = dict(x[0] for x in cert.get("subject", []) if x)
    san = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    return {"tls_version": version, "issuer": issuer.get("organizationName")
            or issuer.get("commonName"), "subject": subject.get("commonName"),
            "expires": expires, "days_left": days_left,
            "san_count": len(san), "san_sample": san[:5]}


# -------------------------------------------------------------- checks ----
def _check(name: str, status: str, detail: str, fix: str = "") -> dict:
    return {"name": name, "status": status, "detail": detail, "fix": fix}


def grade_for(score: int) -> str:
    return ("A" if score >= 90 else "B" if score >= 75 else
            "C" if score >= 60 else "D" if score >= 40 else "F")


def check_website(value: str, http_fetcher=None, tls_fetcher=None,
                  doh_fetcher=None) -> dict:
    try:
        domain = validate_domain(value)
    except ValueError as exc:
        return {"input": value, "valid": False, "error": str(exc)}
    fetch = http_fetcher or http_fetch
    get_tls = tls_fetcher or tls_info
    checks: list[dict] = []
    result: dict = {"input": value, "domain": domain, "valid": True,
                    "checks": checks, "tls": None, "headers": {},
                    "server_hints": {}, "notes": []}

    # HTTPS availability + headers
    https_status, headers = None, {}
    try:
        https_status, headers, _ = fetch(f"https://{domain}/")
        result["headers"] = headers
    except Exception as exc:
        checks.append(_check("HTTPS", "fail",
                             f"Could not load https://{domain}/ "
                             f"({type(exc).__name__}).",
                             "Serve the site over HTTPS with a valid certificate."))
    if https_status is not None:
        ok = https_status < 400
        checks.append(_check(
            "HTTPS", "pass" if ok else "warn",
            f"https://{domain}/ answered HTTP {https_status}.",
            "" if ok else "Check the site loads correctly over HTTPS."))

    # HTTP -> HTTPS redirect
    try:
        status, http_headers, _ = fetch(f"http://{domain}/")
        location = http_headers.get("location", "")
        if status in (301, 302, 307, 308) and location.startswith("https://"):
            checks.append(_check("HTTP to HTTPS redirect", "pass",
                                 f"HTTP redirects to {location}."))
        elif status < 400:
            checks.append(_check("HTTP to HTTPS redirect", "fail",
                                 "Site answers over plain HTTP without "
                                 "redirecting to HTTPS.",
                                 "Redirect all HTTP traffic to HTTPS."))
        else:
            checks.append(_check("HTTP to HTTPS redirect", "warn",
                                 f"HTTP answered {status}; redirect unclear.",
                                 "Redirect all HTTP traffic to HTTPS."))
    except Exception:
        checks.append(_check("HTTP to HTTPS redirect", "warn",
                             "Could not test plain HTTP (may be blocked, "
                             "which is acceptable)."))

    # TLS certificate
    try:
        cert = get_tls(domain)
        result["tls"] = cert
        days = cert.get("days_left")
        if days is None:
            checks.append(_check("TLS certificate", "warn",
                                 "Certificate present but expiry unreadable."))
        elif days < 0:
            checks.append(_check("TLS certificate", "fail",
                                 f"Certificate expired {-days} days ago.",
                                 "Renew the TLS certificate immediately."))
        elif days < 21:
            checks.append(_check("TLS certificate", "warn",
                                 f"Certificate expires in {days} days "
                                 f"({cert.get('expires')}).",
                                 "Renew soon and automate renewal."))
        else:
            checks.append(_check("TLS certificate", "pass",
                                 f"Valid, expires {cert.get('expires')} "
                                 f"({days} days left), issuer "
                                 f"{cert.get('issuer') or 'unknown'}, "
                                 f"{cert.get('tls_version') or ''}."))
    except ssl.SSLCertVerificationError:
        checks.append(_check("TLS certificate", "fail",
                             "Certificate could not be verified "
                             "(expired, self-signed or wrong host).",
                             "Install a valid, trusted TLS certificate."))
    except Exception as exc:
        # A handshake that never completes (proxy, firewall, blocked
        # egress) says nothing about the certificate itself, so do not
        # fail the site for this network's limits.
        checks.append(_check("TLS certificate", "warn",
                             "Could not verify the certificate from this "
                             f"network ({type(exc).__name__}); the site "
                             "may still have a valid certificate.",
                             "Re-run from another network to confirm."))

    # Security headers
    def header_check(name, key, fix, predicate=None, warn_only=False):
        value_h = headers.get(key)
        if value_h and (predicate is None or predicate(value_h)):
            checks.append(_check(name, "pass", f"{key}: {value_h[:120]}"))
        elif value_h:
            checks.append(_check(name, "warn",
                                 f"{key} present but weak: {value_h[:120]}", fix))
        else:
            checks.append(_check(name, "warn" if warn_only else "fail",
                                 f"Missing {key} header.", fix))

    header_check("HSTS", "strict-transport-security",
                 "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
                 predicate=lambda v: "max-age=" in v.lower()
                 and int(v.lower().split("max-age=")[1].split(";")[0].strip() or 0) >= 15552000)
    header_check("Content-Security-Policy", "content-security-policy",
                 "Add a Content-Security-Policy that limits script/style sources.")
    header_check("X-Content-Type-Options", "x-content-type-options",
                 "Add X-Content-Type-Options: nosniff",
                 predicate=lambda v: v.strip().lower() == "nosniff")
    csp = headers.get("content-security-policy", "")
    if headers.get("x-frame-options") or "frame-ancestors" in csp.lower():
        checks.append(_check("Clickjacking protection", "pass",
                             "X-Frame-Options or CSP frame-ancestors present."))
    else:
        checks.append(_check("Clickjacking protection", "fail",
                             "No X-Frame-Options and no CSP frame-ancestors.",
                             "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'."))
    header_check("Referrer-Policy", "referrer-policy",
                 "Add Referrer-Policy: strict-origin-when-cross-origin",
                 warn_only=True)
    header_check("Permissions-Policy", "permissions-policy",
                 "Add a Permissions-Policy disabling unused browser features.",
                 warn_only=True)

    # Server / tech hints (headers only, labelled as hints)
    for key in ("server", "x-powered-by", "x-generator", "via"):
        if headers.get(key):
            result["server_hints"][key] = headers[key]
    if result["server_hints"]:
        checks.append(_check("Version disclosure", "warn",
                             f"Headers reveal: {result['server_hints']}.",
                             "Remove or genericise Server/X-Powered-By headers."))
    else:
        checks.append(_check("Version disclosure", "pass",
                             "No server/version headers disclosed."))

    # Email authentication records
    spf = [t for t in txt_records(domain, doh_fetcher)
           if t.lower().startswith("v=spf1")]
    checks.append(_check("SPF record", "pass" if spf else "fail",
                         spf[0][:160] if spf else "No SPF record found.",
                         "" if spf else "Publish an SPF TXT record listing "
                                        "authorised senders, ending -all."))
    dmarc = [t for t in txt_records(f"_dmarc.{domain}", doh_fetcher)
             if t.lower().startswith("v=dmarc1")]
    if dmarc and ("p=reject" in dmarc[0].lower()
                  or "p=quarantine" in dmarc[0].lower()):
        checks.append(_check("DMARC record", "pass", dmarc[0][:160]))
    elif dmarc:
        checks.append(_check("DMARC record", "warn",
                             f"Present but monitor-only: {dmarc[0][:160]}",
                             "Move DMARC policy to p=quarantine, then p=reject."))
    else:
        checks.append(_check("DMARC record", "fail", "No DMARC record found.",
                             "Publish a DMARC TXT record at _dmarc with a "
                             "reporting address."))
    dkim_found = []
    for selector in DKIM_SELECTORS:
        records = txt_records(f"{selector}._domainkey.{domain}", doh_fetcher)
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in records):
            dkim_found.append(selector)
    checks.append(_check(
        "DKIM record", "pass" if dkim_found else "warn",
        f"DKIM key found for selector(s): {', '.join(dkim_found)}."
        if dkim_found else
        "No DKIM key found for common selectors "
        f"({', '.join(DKIM_SELECTORS)}); a custom selector may still exist.",
        "" if dkim_found else "Enable DKIM signing in your mail provider."))

    # security.txt / robots.txt
    for label, path in (("security.txt", "/.well-known/security.txt"),
                        ("robots.txt", "/robots.txt")):
        try:
            status, _h, _u = fetch(f"https://{domain}{path}")
            present = status == 200
        except Exception:
            present = False
        checks.append(_check(
            label, "pass" if present else "warn",
            f"{path} {'found' if present else 'not found'}.",
            "" if present else
            ("Publish /.well-known/security.txt with a contact for "
             "responsible disclosure." if label == "security.txt"
             else "Publish a robots.txt for crawlers.")))

    # MX (context for email checks)
    try:
        result["mx_records"] = doh_query(domain, "MX", fetcher=doh_fetcher)
    except Exception:
        result["mx_records"] = []

    points = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
    score = round(100 * sum(points[c["status"]] for c in checks) / len(checks))
    result["score"] = score
    result["grade"] = grade_for(score)
    result["summary"] = {
        "pass": sum(1 for c in checks if c["status"] == "pass"),
        "warn": sum(1 for c in checks if c["status"] == "warn"),
        "fail": sum(1 for c in checks if c["status"] == "fail"),
    }
    result["notes"].append(
        "Posture score reflects publicly visible hardening only. A good "
        "score does not prove a site is secure, and a poor score does not "
        "prove it is compromised.")
    return result
