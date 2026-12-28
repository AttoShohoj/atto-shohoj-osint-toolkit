"""Email address checks from public DNS data only.

No mail is sent and no mailbox is probed (no SMTP VRFY/RCPT tricks).
We check format, whether the domain can receive mail (MX), whether it
publishes SPF/DMARC anti-spoofing records, and whether the domain is a
known disposable-mail provider or the local part is a role account.
"""
from __future__ import annotations

import re

from .doh import doh_query, txt_records
from .network import validate_domain

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)

# Small built-in sample of well-known disposable providers. Not exhaustive.
DISPOSABLE_DOMAINS = {
    "10minutemail.com", "guerrillamail.com", "mailinator.com", "tempmail.com",
    "temp-mail.org", "throwawaymail.com", "yopmail.com", "sharklasers.com",
    "getnada.com", "dispostable.com", "fakeinbox.com", "maildrop.cc",
    "trashmail.com", "mintemail.com", "mohmal.com", "emailondeck.com",
    "tempinbox.com", "spamgourmet.com", "mytemp.email", "burnermail.io",
}

ROLE_ACCOUNTS = {
    "admin", "administrator", "support", "info", "sales", "contact",
    "hello", "help", "webmaster", "postmaster", "abuse", "security",
    "noreply", "no-reply", "billing", "office", "team", "hr", "jobs",
    "marketing", "newsletter", "root", "sysadmin", "service", "enquiry",
    "enquiries", "feedback", "privacy", "legal", "compliance",
}


def check_email(value: str, doh_fetcher=None) -> dict:
    value = value.strip()
    result: dict = {"input": value, "valid_format": False, "domain": None,
                    "local_part": None, "is_role_account": False,
                    "is_disposable_domain": False, "mx_records": [],
                    "has_mx": None, "spf": None, "dmarc": None,
                    "risk_flags": [], "notes": []}
    if len(value) > 254 or not _EMAIL_RE.match(value):
        result["error"] = "Not a valid email address format."
        return result
    local, domain = value.rsplit("@", 1)
    domain = domain.lower()
    try:
        validate_domain(domain)
    except ValueError:
        result["error"] = "Email domain is not a valid domain name."
        return result

    result.update(valid_format=True, domain=domain, local_part=local)
    result["is_role_account"] = local.lower() in ROLE_ACCOUNTS
    result["is_disposable_domain"] = domain in DISPOSABLE_DOMAINS
    if result["is_role_account"]:
        result["risk_flags"].append(
            "Role account (shared mailbox such as admin@ or support@), "
            "not a named person.")
    if result["is_disposable_domain"]:
        result["risk_flags"].append(
            "Domain is a known disposable/temporary mail provider.")

    try:
        mx = doh_query(domain, "MX", fetcher=doh_fetcher)
        result["mx_records"] = mx
        result["has_mx"] = bool(mx)
        if not mx:
            result["risk_flags"].append(
                "Domain publishes no MX records, so it likely cannot "
                "receive mail at this address.")
    except Exception as exc:
        result["notes"].append(
            f"MX lookup failed ({type(exc).__name__}); check connection.")

    spf = [t for t in txt_records(domain, doh_fetcher)
           if t.lower().startswith("v=spf1")]
    result["spf"] = spf[0] if spf else None
    if not spf:
        result["risk_flags"].append(
            "No SPF record: the domain does not declare which servers may "
            "send mail for it (spoofing risk).")

    dmarc = [t for t in txt_records(f"_dmarc.{domain}", doh_fetcher)
             if t.lower().startswith("v=dmarc1")]
    result["dmarc"] = dmarc[0] if dmarc else None
    if not dmarc:
        result["risk_flags"].append(
            "No DMARC record: receivers get no policy for spoofed mail "
            "from this domain.")

    result["notes"].append(
        "Format and DNS checks only. This does not prove the mailbox "
        "exists or who owns it; no mail was sent and no server was probed.")
    return result
