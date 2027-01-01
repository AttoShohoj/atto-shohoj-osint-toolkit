"""Command line interface for the Atto Shohoj OSINT Toolkit."""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from . import __version__
from .business import check_business, lead_csv
from .email_check import check_email
from .hash_id import identify_hash
from .codec import OPERATIONS, run_codec
from .jwt_tool import analyse_jwt
from .network import lookup_domain, lookup_ip
from .pentester import (fingerprint, http_deep_check, parse_ports,
                        scan_ports, takeover_hint, tls_deep_check)
from .password import check_password
from .phone import parse_phone
from .posture import check_website
from .report import save_report
from .subdomains import discover_subdomains
from .url_check import check_url
from .username import check_username

BANNER = "Atto Shohoj OSINT Toolkit"
AUTHORIZED_NOTICE = (
    "Authorized use only: investigate only people, numbers, accounts and "
    "systems you own or have a lawful, documented reason to check."
)


def _print_kv(title: str, data: dict,
              skip=("notes", "results", "dns", "rdap", "checks", "chain",
                    "headers", "subdomains")) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    for key, value in data.items():
        if key in skip or value in (None, "", []):
            continue
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        print(f"{key.replace('_', ' ').title():<22} {value}")
    for note in data.get("notes") or []:
        print(f"Note: {note}")


def _emit(data: dict, args, title: str, printer) -> int:
    if getattr(args, "report", None):
        try:
            saved = save_report(data, title, args.report)
            print(f"Report saved: {saved}", file=sys.stderr)
        except (ValueError, OSError) as exc:
            print(f"Report failed: {exc}", file=sys.stderr)
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        printer(data)
    return 0 if data.get("valid", data.get("valid_format", True)) else 1


def _add_common(parser) -> None:
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--report", metavar="PATH",
                        help="Save report to PATH (.json or .html)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="osint-toolkit",
        description=f"{BANNER} - public-data OSINT checks. {AUTHORIZED_NOTICE}",
    )
    parser.add_argument("--version", action="version",
                        version=f"{BANNER} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("phone", help="Parse/validate a phone number (offline)")
    p.add_argument("number", help="e.g. +8801712345678 or 01712345678")
    p.add_argument("--country-code", default="880")
    _add_common(p)

    p = sub.add_parser("username", help="Check a username on public profile sites")
    p.add_argument("username")
    p.add_argument("--timeout", type=float, default=6.0)
    _add_common(p)

    p = sub.add_parser("ip", help="Reverse DNS + RDAP for an IP address")
    p.add_argument("address")
    _add_common(p)

    p = sub.add_parser("domain", help="DNS records + RDAP for a domain")
    p.add_argument("domain")
    _add_common(p)

    p = sub.add_parser("email", help="Email format, MX, SPF/DMARC, disposable check")
    p.add_argument("email")
    _add_common(p)

    p = sub.add_parser("posture", aliases=["website"],
                       help="Website security posture score (TLS, headers, "
                            "SPF/DMARC/DKIM, security.txt)")
    p.add_argument("domain")
    _add_common(p)

    p = sub.add_parser("business",
                       help="Published business contact, social links and "
                            "owner/designation from public pages")
    p.add_argument("target", help="domain or URL, e.g. example.com")
    p.add_argument("--csv", metavar="PATH",
                   help="Also save a one-row lead-sheet CSV to PATH")
    _add_common(p)

    p = sub.add_parser("url", help="Inspect a URL: redirects, TLS, phishing flags")
    p.add_argument("url")
    _add_common(p)

    p = sub.add_parser("subdomains",
                       help="Subdomain discovery for YOUR domain (crt.sh + wordlist)")
    p.add_argument("domain")
    p.add_argument("--no-wordlist", action="store_true",
                   help="Certificate Transparency only")
    _add_common(p)

    p = sub.add_parser("hash", help="Identify a hash format (offline, no cracking)")
    p.add_argument("value")
    _add_common(p)

    p = sub.add_parser("password",
                       help="Offline password strength check (prompted if omitted)")
    p.add_argument("value", nargs="?", default=None)
    p.add_argument("--hibp", action="store_true",
                   help="Also check Have I Been Pwned via k-anonymity "
                        "(only a 5-char SHA-1 prefix leaves this device)")
    _add_common(p)

    p = sub.add_parser("scan", help="Pentester Mode: TCP port scan "
                                    "(authorized targets only)")
    p.add_argument("target")
    p.add_argument("--ports", default="top100",
                   help="top100, or 22,80,443, or 1-1024")
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--workers", type=int, default=20)
    p.add_argument("--i-have-permission", action="store_true",
                   help="Confirm you own or are contracted to test this target")
    _add_common(p)

    p = sub.add_parser("http-deep", help="Pentester Mode: methods, CORS, "
                                         "cookies, exposed paths")
    p.add_argument("target")
    p.add_argument("--i-have-permission", action="store_true")
    _add_common(p)

    p = sub.add_parser("jwt", help="Decode and analyse a JWT (offline)")
    p.add_argument("token")
    _add_common(p)

    p = sub.add_parser("codec", help="Encode/decode toolbox (offline)")
    p.add_argument("operation", choices=list(OPERATIONS))
    p.add_argument("text")
    p.add_argument("--decode", action="store_true")
    _add_common(p)

    p = sub.add_parser("takeover", help="Subdomain takeover risk hint (CNAME)")
    p.add_argument("domain")
    _add_common(p)

    p = sub.add_parser("tls-deep", help="TLS protocol versions offered")
    p.add_argument("domain")
    _add_common(p)

    p = sub.add_parser("fingerprint", help="Technology fingerprint + NVD links")
    p.add_argument("target")
    _add_common(p)

    p = sub.add_parser("web", help="Start the local web UI")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)
    if args.command == "web":
        from .web import serve
        serve(args.host, args.port)
        return 0

    print(AUTHORIZED_NOTICE, file=sys.stderr)
    cmd = args.command

    if cmd == "phone":
        data = parse_phone(args.number, args.country_code).to_dict()
        return _emit(data, args, "Phone check",
                     lambda d: _print_kv("Phone number", d))

    if cmd == "username":
        try:
            data = check_username(args.username, timeout=args.timeout)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        def show(d):
            print(f"\nUsername: {d['username']}  ({d['found']} found, "
                  f"{d['not_found']} not found, {d['unknown']} unknown of "
                  f"{d['sites_checked']} sites)")
            for row in d["results"]:
                mark = {"found": "[+]", "not_found": "[-]",
                        "unknown": "[?]"}[row["status"]]
                print(f"{mark} {row['site']:<16} {row['url']}")
            print(f"\nNote: {d['confidence_note']}")

        return _emit(data, args, "Username check", show)

    if cmd == "ip":
        data = lookup_ip(args.address)

        def show_ip(d):
            _print_kv("IP address", d)
            rdap = d.get("rdap")
            if rdap:
                if rdap["ok"]:
                    _print_kv("RDAP registration", rdap["data"])
                else:
                    print(f"RDAP: {rdap['error']}")

        return _emit(data, args, "IP check", show_ip)

    if cmd == "domain":
        data = lookup_domain(args.domain)

        def show_domain(d):
            _print_kv("Domain", d)
            for record_type, values in (d.get("dns") or {}).items():
                for value in values:
                    print(f"{record_type:<6} {value}")
            rdap = d.get("rdap")
            if rdap:
                if rdap["ok"]:
                    _print_kv("RDAP registration", rdap["data"])
                else:
                    print(f"RDAP: {rdap['error']}")

        return _emit(data, args, "Domain check", show_domain)

    if cmd == "email":
        data = check_email(args.email)

        def show_email(d):
            _print_kv("Email check", d, skip=("notes", "risk_flags"))
            for flag in d.get("risk_flags") or []:
                print(f"Flag: {flag}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Email check", show_email)

    if cmd in ("posture", "website"):
        data = check_website(args.domain)

        def show_posture(d):
            if not d.get("valid"):
                print(f"Error: {d.get('error')}")
                return
            print(f"\nWebsite posture: {d['domain']}  "
                  f"Grade {d['grade']}  ({d['score']}/100, "
                  f"{d['summary']['pass']} pass, {d['summary']['warn']} warn, "
                  f"{d['summary']['fail']} fail)")
            marks = {"pass": "[PASS]", "warn": "[WARN]", "fail": "[FAIL]"}
            for check in d["checks"]:
                print(f"{marks[check['status']]} {check['name']}: "
                      f"{check['detail']}")
                if check["fix"]:
                    print(f"       Fix: {check['fix']}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Website posture report", show_posture)

    if cmd == "business":
        data = check_business(args.target)
        if getattr(args, "csv", None) and data.get("valid"):
            try:
                with open(args.csv, "w", encoding="utf-8", newline="") as fh:
                    fh.write(lead_csv(data))
                print(f"Lead CSV saved: {args.csv}", file=sys.stderr)
            except OSError as exc:
                print(f"CSV failed: {exc}", file=sys.stderr)

        def show_business(d):
            if not d.get("valid"):
                print(f"Error: {d.get('error')}")
                return
            org = d.get("organization") or {}
            print(f"\nBusiness: {org.get('name') or d['domain']}  ({d['website']})")
            for person in d.get("people") or []:
                title = person["designation"] or "designation not publicly found"
                print(f"Owner/founder: {person['name']} - {title} "
                      f"(confidence {person['confidence']}, source {person['source']})")
            for author in d.get("published_authors") or []:
                print(f"Published author (not assumed owner): "
                      f"{author['name']}  (source {author['source']})")
            registrant = d.get("registrant_organization") or {}
            if registrant.get("name"):
                print(f"Registrant organization (public RDAP): "
                      f"{registrant['name']}")
            for email in d.get("business_emails") or []:
                print(f"Business email: {email['email']}  (source {email['source']})")
            for email in d.get("personal_looking_emails") or []:
                print(f"Personal-looking email (flagged, not a business "
                      f"contact): {email['email']}  (source {email['source']})")
            for social in d.get("social_links") or []:
                print(f"{social['platform']}: {social['url']}")
            for phone in d.get("phones") or []:
                print(f"Business phone: {phone['phone']}  (source {phone['source']})")
            for address in d.get("addresses") or []:
                print(f"Address: {address['address']}  (source {address['source']})")
            print(f"Contact form: {'yes' if d['contact_form']['found'] else 'not found'}")
            if d.get("technology_hints"):
                print("Technology hints: " + ", ".join(d["technology_hints"]))
            print("\nExposure summary:")
            for line in d.get("exposure_summary") or []:
                print(f"  - {line}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Public business information", show_business)

    if cmd == "url":
        data = check_url(args.url)

        def show_url(d):
            _print_kv("URL check", d, skip=("notes", "chain", "headers",
                                           "suspicious_flags"))
            for hop in d.get("chain") or []:
                print(f"  {hop['status']}  {hop['url']}")
            for flag in d.get("suspicious_flags") or []:
                print(f"Flag: {flag}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "URL check", show_url)

    if cmd == "subdomains":
        data = discover_subdomains(args.domain,
                                   use_wordlist=not args.no_wordlist)

        def show_subs(d):
            _print_kv("Subdomain discovery", d)
            for row in d.get("subdomains") or []:
                print(f"  {row['host']:<45} {row['ip'] or '-':<16} "
                      f"{row['source']}")

        return _emit(data, args, "Subdomain discovery", show_subs)

    if cmd == "hash":
        data = identify_hash(args.value)

        def show_hash(d):
            print("\nHash identification")
            for cand in d.get("candidates") or []:
                print(f"  {cand['algorithm']}  ({cand['confidence']})")
                print(f"    {cand['note']}")
            if d.get("error"):
                print(f"Error: {d['error']}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Hash identification", show_hash)

    if cmd == "password":
        value = args.value
        if value is None:
            value = getpass.getpass("Password to analyse (hidden): ")
        data = check_password(value, use_hibp=args.hibp)

        def show_pw(d):
            _print_kv("Password strength", d, skip=("notes", "feedback"))
            for item in d.get("feedback") or []:
                print(f"Tip: {item}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Password strength check", show_pw)

    if cmd == "scan":
        if not args.i_have_permission:
            print("Pentester Mode: re-run with --i-have-permission to "
                  "confirm you own or are contracted to test this target.",
                  file=sys.stderr)
            return 2
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        data = scan_ports(args.target, ports, timeout=args.timeout,
                          workers=args.workers, authorized=True)

        def show_scan(d):
            _print_kv("Port scan", d, skip=("notes", "open"))
            for row in d.get("open") or []:
                print(f"  {row['port']:<6} open  {row['service']:<22} "
                      f"{row['banner']}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Port scan report", show_scan)

    if cmd == "http-deep":
        if not args.i_have_permission:
            print("Pentester Mode: re-run with --i-have-permission to "
                  "confirm authorization.", file=sys.stderr)
            return 2
        data = http_deep_check(args.target, authorized=True)

        def show_deep(d):
            _print_kv("HTTP deep check", d,
                      skip=("notes", "findings", "cookies", "exposed_paths",
                            "cors"))
            for finding in d.get("findings") or []:
                print(f"Finding: {finding}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "HTTP deep check report", show_deep)

    if cmd == "jwt":
        data = analyse_jwt(args.token)
        return _emit(data, args, "JWT analysis",
                     lambda d: _print_kv("JWT analysis", d,
                                         skip=("notes", "warnings")) or
                     [print(f"Warning: {w}") for w in d.get("warnings") or []])

    if cmd == "codec":
        data = run_codec(args.operation, args.text, decode=args.decode)

        def show_codec(d):
            if d.get("valid"):
                print(d["output"])
            else:
                print(f"Error: {d.get('error')}", file=sys.stderr)

        return _emit(data, args, "Codec result", show_codec)

    if cmd == "takeover":
        data = takeover_hint(args.domain)

        def show_takeover(d):
            _print_kv("Takeover hint", d, skip=("notes", "hints"))
            for hint in d.get("hints") or []:
                print(f"Hint: {hint['hint']}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Takeover hint", show_takeover)

    if cmd == "tls-deep":
        data = tls_deep_check(args.domain)

        def show_tls(d):
            _print_kv("TLS deep check", d, skip=("notes", "findings",
                                                "protocols"))
            for row in d.get("protocols") or []:
                state = "accepted" if row["accepted"] else "rejected"
                print(f"  {row['version']:<8} {state:<9} "
                      f"{row.get('cipher') or ''}")
            for finding in d.get("findings") or []:
                print(f"Finding: {finding}")

        return _emit(data, args, "TLS deep check", show_tls)

    if cmd == "fingerprint":
        data = fingerprint(args.target)

        def show_fp(d):
            _print_kv("Fingerprint", d, skip=("notes", "technologies"))
            for tech in d.get("technologies") or []:
                print(f"  {tech['technology']}  ({tech['source']})")
                print(f"    CVEs: {tech['nvd_search']}")
            for note in d.get("notes") or []:
                print(f"Note: {note}")

        return _emit(data, args, "Technology fingerprint", show_fp)

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
