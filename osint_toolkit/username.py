"""Username presence checks across public profile pages.

A "found" result only means a public profile URL responded like an existing
page. It does NOT prove the same person owns every matching account. Always
verify manually before drawing conclusions about a real person.
"""
from __future__ import annotations

from . import __version__

import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass

USER_AGENT = f"AttoShohojOSINTToolkit/{__version__} (+authorized-use research tool)"

# (site name, profile URL template). Public profile pages only.
SITES: list[tuple[str, str]] = [
    ("GitHub", "https://github.com/{u}"),
    ("GitLab", "https://gitlab.com/{u}"),
    ("Bitbucket", "https://bitbucket.org/{u}/"),
    ("X (Twitter)", "https://x.com/{u}"),
    ("Instagram", "https://www.instagram.com/{u}/"),
    ("Facebook", "https://www.facebook.com/{u}"),
    ("YouTube", "https://www.youtube.com/@{u}"),
    ("TikTok", "https://www.tiktok.com/@{u}"),
    ("Reddit", "https://www.reddit.com/user/{u}"),
    ("Pinterest", "https://www.pinterest.com/{u}/"),
    ("Medium", "https://medium.com/@{u}"),
    ("DEV Community", "https://dev.to/{u}"),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}"),
    ("Keybase", "https://keybase.io/{u}"),
    ("Telegram", "https://t.me/{u}"),
    ("Twitch", "https://www.twitch.tv/{u}"),
    ("Steam", "https://steamcommunity.com/id/{u}"),
    ("SoundCloud", "https://soundcloud.com/{u}"),
    ("Spotify", "https://open.spotify.com/user/{u}"),
    ("Vimeo", "https://vimeo.com/{u}"),
    ("Flickr", "https://www.flickr.com/people/{u}/"),
    ("Behance", "https://www.behance.net/{u}"),
    ("Dribbble", "https://dribbble.com/{u}"),
    ("CodePen", "https://codepen.io/{u}"),
    ("Replit", "https://replit.com/@{u}"),
    ("Kaggle", "https://www.kaggle.com/{u}"),
    ("npm", "https://www.npmjs.com/~{u}"),
    ("Docker Hub", "https://hub.docker.com/u/{u}"),
    ("SourceForge", "https://sourceforge.net/u/{u}/profile/"),
    ("About.me", "https://about.me/{u}"),
    ("Gravatar", "https://gravatar.com/{u}"),
    ("WordPress.com", "https://{u}.wordpress.com/"),
    ("Blogger", "https://{u}.blogspot.com/"),
    ("Tumblr", "https://{u}.tumblr.com/"),
    ("Snapchat", "https://www.snapchat.com/add/{u}"),
    ("Quora", "https://www.quora.com/profile/{u}"),
    ("Product Hunt", "https://www.producthunt.com/@{u}"),
    ("HackerOne", "https://hackerone.com/{u}"),
    ("Bugcrowd", "https://bugcrowd.com/{u}"),
    ("TryHackMe", "https://tryhackme.com/p/{u}"),
    ("LinkedIn", "https://www.linkedin.com/in/{u}/"),
    ("Linktree", "https://linktr.ee/{u}"),
]

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass
class SiteResult:
    site: str
    url: str
    status: str  # found | not_found | unknown
    http_status: int | None = None
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def validate_username(username: str) -> str:
    username = username.strip().lstrip("@")
    if not _USERNAME_RE.match(username):
        raise ValueError(
            "Username may contain letters, digits, dots, underscores and "
            "hyphens, and must start with a letter or digit."
        )
    return username


def _fetch_status(url: str, timeout: float) -> int:
    """Return the HTTP status code for a URL (follows redirects)."""
    request = urllib.request.Request(
        url, method="GET",
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read(2048)  # small read; we only need the status
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def check_site(site: str, template: str, username: str, timeout: float = 6.0,
               fetcher=None) -> SiteResult:
    url = template.format(u=username)
    fetch = fetcher or _fetch_status
    try:
        code = fetch(url, timeout)
    except Exception as exc:  # DNS, TLS, timeout, connection reset, ...
        return SiteResult(site, url, "unknown", None,
                          f"Could not check ({type(exc).__name__}).")
    if code == 200:
        return SiteResult(site, url, "found", code,
                          "Profile page responded. Verify manually; it may "
                          "belong to a different person.")
    if code in (404, 410):
        return SiteResult(site, url, "not_found", code, "No public profile found.")
    return SiteResult(site, url, "unknown", code,
                      f"Site answered HTTP {code}; result is inconclusive "
                      "(login walls and bot protection are common).")


def check_username(username: str, timeout: float = 6.0, max_workers: int = 8,
                   fetcher=None) -> dict:
    """Check a username across all curated sites, concurrently but politely.

    Concurrency is capped (default 8) and each site gets at most one
    request, which keeps the load on any single site to a single page view.
    """
    username = validate_username(username)
    results: list[SiteResult] = []
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 8))) as pool:
        futures = {
            pool.submit(check_site, site, template, username, timeout, fetcher): site
            for site, template in SITES
        }
        for future in as_completed(futures):
            results.append(future.result())
    order = {site: i for i, (site, _) in enumerate(SITES)}
    results.sort(key=lambda r: order[r.site])
    return {
        "username": username,
        "sites_checked": len(results),
        "found": sum(1 for r in results if r.status == "found"),
        "not_found": sum(1 for r in results if r.status == "not_found"),
        "unknown": sum(1 for r in results if r.status == "unknown"),
        "confidence_note": (
            "A match only means a public profile page exists with this "
            "username. It does not prove the same person owns it. Verify "
            "manually before acting on any result."
        ),
        "results": [r.to_dict() for r in results],
    }
