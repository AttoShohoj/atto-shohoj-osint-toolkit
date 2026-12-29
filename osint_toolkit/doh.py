"""DNS-over-HTTPS lookups (Cloudflare public resolver, JSON API).

Used for record types that are awkward over plain UDP from some networks
(MX, TXT). Queries go to a public resolver; no target system is contacted.
"""
from __future__ import annotations

from . import __version__

import json
import urllib.parse
import urllib.request

USER_AGENT = f"AttoShohojOSINTToolkit/{__version__} (+authorized-use research tool)"
DOH_URL = "https://cloudflare-dns.com/dns-query"


def doh_query(name: str, record_type: str, timeout: float = 8.0,
              fetcher=None) -> list[str]:
    """Return record data strings for name/type, [] if none.

    `fetcher(url) -> dict` is injectable for offline tests.
    Raises on network failure so callers can report it honestly.
    """
    url = f"{DOH_URL}?{urllib.parse.urlencode({'name': name, 'type': record_type})}"
    if fetcher is not None:
        data = fetcher(url)
    else:
        request = urllib.request.Request(
            url, headers={"Accept": "application/dns-json",
                          "User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    answers = data.get("Answer") or []
    return [str(a.get("data", "")).strip().strip('"') for a in answers
            if a.get("data")]


def txt_records(name: str, fetcher=None) -> list[str]:
    try:
        return doh_query(name, "TXT", fetcher=fetcher)
    except Exception:
        return []
