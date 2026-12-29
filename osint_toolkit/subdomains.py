"""Subdomain discovery for domains you own or are authorized to assess.

Two public, passive-ish sources:
1. Certificate Transparency logs via the crt.sh public API.
2. A small built-in wordlist resolved through DNS (one lookup per word).

AUTHORIZED USE ONLY: enumerating someone else's subdomains can be a
prelude to attack and may violate policy or law. Run this on your own
domains to find forgotten services before attackers do.
"""
from __future__ import annotations

from . import __version__

import json
import socket
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from .network import validate_domain

USER_AGENT = f"AttoShohojOSINTToolkit/{__version__} (+authorized-use research tool)"

WORDLIST = (
    "www", "mail", "webmail", "smtp", "pop", "imap", "ftp", "ssh", "vpn",
    "remote", "portal", "admin", "login", "auth", "sso", "api", "dev",
    "staging", "test", "beta", "app", "dashboard", "blog", "shop", "store",
    "support", "help", "docs", "status", "cdn", "static", "assets", "media",
    "files", "backup", "db", "mysql", "git", "jenkins", "ci", "monitor",
    "mx", "ns1", "ns2", "autodiscover", "cpanel", "whm", "panel",
)


def crtsh_subdomains(domain: str, timeout: float = 20.0, fetcher=None) -> list[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    if fetcher is not None:
        data = fetcher(url)
    else:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    found: set[str] = set()
    for entry in data or []:
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return sorted(found)


def wordlist_subdomains(domain: str, resolver=None,
                        max_workers: int = 8) -> list[dict]:
    resolve = resolver or (lambda host: socket.gethostbyname(host))
    results: list[dict] = []

    def probe(word: str) -> dict | None:
        host = f"{word}.{domain}"
        try:
            return {"host": host, "ip": resolve(host), "source": "wordlist"}
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 8))) as pool:
        for future in as_completed(pool.submit(probe, w) for w in WORDLIST):
            hit = future.result()
            if hit:
                results.append(hit)
    return sorted(results, key=lambda r: r["host"])


def discover_subdomains(value: str, use_wordlist: bool = True,
                        crt_fetcher=None, resolver=None) -> dict:
    try:
        domain = validate_domain(value)
    except ValueError as exc:
        return {"input": value, "valid": False, "error": str(exc)}
    result: dict = {"input": value, "domain": domain, "valid": True,
                    "authorized_use_only": True, "subdomains": [],
                    "notes": ["Authorized use only: run this on domains you "
                              "own or are permitted to assess."]}
    merged: dict[str, dict] = {}
    try:
        for host in crtsh_subdomains(domain, fetcher=crt_fetcher):
            merged[host] = {"host": host, "ip": None,
                            "source": "certificate-transparency"}
    except Exception as exc:
        result["notes"].append(
            f"crt.sh lookup failed ({type(exc).__name__}); "
            "results may be incomplete.")
    if use_wordlist:
        for hit in wordlist_subdomains(domain, resolver=resolver):
            if hit["host"] in merged:
                merged[hit["host"]]["ip"] = hit["ip"]
                merged[hit["host"]]["source"] += "+wordlist"
            else:
                merged[hit["host"]] = hit
    result["subdomains"] = [merged[h] for h in sorted(merged)]
    result["count"] = len(result["subdomains"])
    result["notes"].append(
        "Certificate Transparency shows names that once had certificates; "
        "some may no longer exist. Verify before acting.")
    return result
