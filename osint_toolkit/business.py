"""Public business contact and owner information from published pages.

Passive and public-data only: this reads a capped set of same-origin
pages a business itself publishes (homepage, contact, about, team and
security.txt) and extracts only what the business chose to publish there:
business contact emails, social links, published phone/address, and
owner/founder name plus designation, each with its source page.

It never uses breach/leak data, never guesses email patterns, never
unmasks privacy-protected registration, and never bypasses a login wall.
Personal-looking free-mail addresses found on a page are flagged as such
and are not presented as business contacts.
"""
from __future__ import annotations

import csv
import html as html_lib
import io
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from . import USER_AGENT
from .email_check import ROLE_ACCOUNTS
from .network import validate_domain

MAX_PAGES = 8
MAX_BYTES = 512_000
DEFAULT_TIMEOUT = 8.0
CANDIDATE_PATHS = ("/contact", "/contact-us", "/about", "/about-us",
                   "/team", "/.well-known/security.txt")
DISCOVERY_HINTS = ("contact", "about", "team", "leadership", "management",
                   "our-story", "who-we-are")

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "ymail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
    "me.com", "aol.com", "proton.me", "protonmail.com", "mail.com",
    "gmx.com", "yandex.com", "zoho.com",
}
# Role locals that count as a business mailbox even on another domain.
BUSINESS_ROLE_LOCALS = ROLE_ACCOUNTS | {
    "care", "customer.care", "customerservice", "customercare", "order",
    "orders", "booking", "bookings", "admission", "admissions", "info",
}
_MULTI_SUFFIXES = {"co.uk", "org.uk", "com.bd", "net.bd", "org.bd", "co.in",
                   "com.au", "co.nz", "com.sg", "co.jp", "com.br"}

SOCIAL_HOSTS = {
    "facebook.com": "Facebook", "fb.com": "Facebook",
    "linkedin.com": "LinkedIn", "instagram.com": "Instagram",
    "youtube.com": "YouTube", "youtu.be": "YouTube",
    "twitter.com": "X/Twitter", "x.com": "X/Twitter",
    "github.com": "GitHub", "medium.com": "Medium",
    "tiktok.com": "TikTok", "pinterest.com": "Pinterest",
    "telegram.me": "Telegram", "t.me": "Telegram",
    "wa.me": "WhatsApp",
}
_SOCIAL_SKIP_SEGMENTS = {
    "share", "sharer", "sharer.php", "intent", "plugins", "dialog",
    "login", "signup", "watch", "results", "search", "hashtag", "explore",
    "reel", "reels", "p", "stories", "home", "feed", "groups", "events",
}

DESIGNATIONS = (
    "Co-founder", "Co-Founder", "Chief Executive Officer",
    "Managing Director", "Executive Director", "Managing Partner",
    "Founder", "Chairman", "Chairperson", "Proprietor", "President",
    "Principal", "Partner", "Director", "Owner", "CEO", "CTO", "COO",
    "CFO", "CMO", "General Manager",
)
_DESIG = (r"(?:Co-?founder|Chief Executive Officer|Managing Director|"
          r"Executive Director|Managing Partner|Founder|Chairman|"
          r"Chairperson|Proprietor|President|Principal|Partner|Director|"
          r"Owner|CEO|CTO|COO|CFO|CMO|General Manager)")
# A designation phrase may carry extra title words, e.g.
# "Cyber Security Specialist & CEO" or "Founder and CEO".
_TITLE = (r"(?:[A-Z][A-Za-z]+(?:\s+(?:&|and|/)\s+|\s+)){0,4}?" + _DESIG +
          r"(?:\s*(?:&|and|/)\s*(?:[A-Z][A-Za-z]+\s+){0,3}?" + _DESIG + r")*")
_NAME_WORD = r"[A-Z][a-z]+(?:[-'][A-Z]?[a-z]+)?\.?"
_NAME = _NAME_WORD + r"(?:\s+(?:[A-Z]\.\s*)?" + _NAME_WORD + r"){0,3}"
_NAME_STOP = {
    "the", "our", "meet", "about", "contact", "home", "team", "welcome",
    "founder", "owner", "ceo", "director", "chairman", "president",
    "company", "business", "read", "learn", "more", "view", "all",
    "this", "that", "with", "from", "and", "for", "your", "you",
    "established", "founded", "since", "copyright", "privacy", "terms",
}
_ORG_WORDS = {"ltd", "limited", "llc", "inc", "company", "group",
              "technologies", "solutions", "services", "academy", "shop",
              "store", "agency", "studio", "labs", "systems", "global"}

_EMAIL_RE = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*"
    r"[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+")
_PHONE_RE = re.compile(r"(?<![\d.])(?:\+\d{1,3}[\s\-]?)?(?:\(?\d{2,5}\)?[\s\-]?)?"
                       r"\d{3,5}[\s\-]\d{3,6}(?![\d])")


def registrable_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ---------------------------------------------------------------- fetch ----
def _default_fetcher(url: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT,
                      "Accept": "text/html,application/xhtml+xml,text/plain"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            charset = response.headers.get_content_charset() or "utf-8"
            return {"status": response.status, "url": response.geturl(),
                    "content_type": response.headers.get_content_type(),
                    "text": raw[:MAX_BYTES].decode(charset, "replace")}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "url": url, "content_type": "",
                "text": "", "error": f"HTTP {exc.code}"}


# ---------------------------------------------------------------- parse ----
class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_chunks: list[str] = []
        self.links: list[dict] = []
        self.meta: dict[str, str] = {}
        self.title = ""
        self.json_ld: list[str] = []
        self.forms: list[dict] = []
        self.addresses: list[str] = []
        self._skip = 0
        self._in_title = False
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self._link: dict | None = None
        self._form: dict | None = None
        self._address_buf: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style", "noscript", "svg"):
            if tag == "script" and "ld+json" in attr.get("type", ""):
                self._in_jsonld = True
                self._jsonld_buf = []
            else:
                self._skip += 1
            return
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (attr.get("property") or attr.get("name") or "").lower()
            if key and attr.get("content"):
                self.meta[key] = attr["content"].strip()
        elif tag == "a" and attr.get("href"):
            self._link = {"href": attr["href"].strip(), "text": ""}
        elif tag == "form":
            self._form = {"action": attr.get("action", ""),
                          "method": (attr.get("method") or "get").lower(),
                          "fields": []}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            kind = attr.get("type", tag).lower()
            name = attr.get("name", "")
            self._form["fields"].append(name or kind)
            if tag == "textarea":
                self._form["fields"].append("message")
        elif tag == "address":
            self._address_buf = []

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg"):
            if tag == "script" and self._in_jsonld:
                self._in_jsonld = False
                self.json_ld.append("".join(self._jsonld_buf))
            elif self._skip:
                self._skip -= 1
            return
        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._link is not None:
            self._link["text"] = " ".join(self._link["text"].split())
            self.links.append(self._link)
            self._link = None
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None
        elif tag == "address" and self._address_buf is not None:
            text = " ".join(" ".join(self._address_buf).split())
            if text:
                self.addresses.append(text)
            self._address_buf = None

    def handle_data(self, data):
        if self._in_jsonld:
            self._jsonld_buf.append(data)
            return
        if self._skip:
            return
        text = " ".join(data.split())
        if not text:
            return
        if self._in_title:
            # Page titles like "Acme - Founder" are not a person.
            self.title = (self.title + " " + text).strip()
            return
        self.text_chunks.append(text)
        if self._link is not None:
            self._link["text"] += " " + text
        if self._address_buf is not None:
            self._address_buf.append(text)


def _clean_name(name: str) -> str | None:
    name = " ".join((name or "").split()).strip(" ,|:-–—")
    words = name.split()
    while words and words[0].lower().strip(".") in _NAME_STOP:
        words = words[1:]
    while words and words[-1].lower().strip(".") in _NAME_STOP:
        words = words[:-1]
    if not words or len(words) > 4:
        return None
    if any(w.lower().strip(".") in _ORG_WORDS for w in words):
        return None
    if any(w.lower() in {d.lower() for d in DESIGNATIONS} for w in words):
        return None
    name = " ".join(words)
    if len(name) < 3:
        return None
    return name


def _people_from_text(text: str, source: str) -> list[dict]:
    people: list[dict] = []
    patterns = [
        # Name - Designation / Name | Designation / Name, Designation
        (re.compile(r"(?<![A-Za-z])(" + _NAME + r")\s*[-–—|,]\s*(" +
                    _TITLE + r")(?![A-Za-z])"), "medium"),
        # Designation: Name
        (re.compile(r"(?<![A-Za-z])(" + _TITLE + r")\s*[:\-–—]\s*(" +
                    _NAME + r")(?![A-Za-z])"), "medium"),
        # Name is the Founder/CEO of ...
        (re.compile(r"(?<![A-Za-z])(" + _NAME + r")\s+is\s+(?:the|our)\s+(" +
                    _TITLE + r")\b"), "medium"),
    ]
    for idx, (pattern, confidence) in enumerate(patterns):
        for match in pattern.finditer(text):
            if idx == 1:
                designation, raw_name = match.group(1), match.group(2)
            else:
                raw_name, designation = match.group(1), match.group(2)
            name = _clean_name(raw_name)
            designation = " ".join(designation.split()).strip(" ,|:-–—")
            if name and designation:
                people.append({"name": name, "designation": designation,
                               "relationship": None, "source": source,
                               "confidence": confidence,
                               "evidence": "published page text"})
    # Founded/established by Name: relationship known, exact designation
    # title is not stated, so it stays "not publicly found".
    for match in re.finditer(
            r"\b(?:Founded|Established|Started)\s+by\s+(" + _NAME + r")\b",
            text):
        name = _clean_name(match.group(1))
        if name:
            people.append({"name": name, "designation": None,
                           "relationship": "founder", "source": source,
                           "confidence": "medium",
                           "evidence": "published page text"})
    return people


def _walk_jsonld(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk_jsonld(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_jsonld(item)


def _types(node: dict) -> set[str]:
    raw = node.get("@type") or []
    if isinstance(raw, str):
        raw = [raw]
    return {str(t).lower() for t in raw}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _extract_page(url: str, text: str, content_type: str) -> dict:
    page = {"url": url, "title": "", "meta": {}, "links": [], "forms": [],
            "addresses": [], "people": [], "org": {}, "raw_text": text,
            "visible_text": ""}
    if "html" not in (content_type or "") and "<html" not in text[:2000].lower() \
            and "<body" not in text[:4000].lower():
        page["visible_text"] = text
        page["people"] = _people_from_text(text, url)
        return page
    parser = _PageParser()
    try:
        parser.feed(text)
    except Exception:
        pass
    page["title"] = parser.title
    page["meta"] = parser.meta
    page["links"] = parser.links
    page["forms"] = parser.forms
    page["addresses"] = parser.addresses
    page["visible_text"] = " | ".join(parser.text_chunks)
    page["people"].extend(_people_from_text(page["visible_text"], url))

    for blob in parser.json_ld:
        try:
            data = json.loads(blob)
        except (ValueError, TypeError):
            continue
        for node in _walk_jsonld(data):
            types = _types(node)
            if types & {"organization", "localbusiness", "corporation",
                        "store", "educationalorganization", "ngo",
                        "professionalservice", "restaurant", "school"}:
                org = page["org"]
                if node.get("name"):
                    org.setdefault("name", str(node["name"]).strip())
                logo = node.get("logo")
                if isinstance(logo, dict):
                    logo = logo.get("url")
                if logo:
                    org.setdefault("logo", str(logo))
                for key in ("email", "telephone", "url"):
                    if node.get(key):
                        org.setdefault(key, str(node[key]))
                for same in _as_list(node.get("sameAs")):
                    page["links"].append({"href": str(same), "text": "sameAs"})
                address = node.get("address")
                if isinstance(address, dict):
                    parts = [str(address[k]) for k in
                             ("streetAddress", "addressLocality",
                              "addressRegion", "postalCode", "addressCountry")
                             if address.get(k)]
                    if parts:
                        page["addresses"].append(", ".join(parts))
                elif isinstance(address, str) and address.strip():
                    page["addresses"].append(address.strip())
                for founder in _as_list(node.get("founder")):
                    if isinstance(founder, dict) and founder.get("name"):
                        name = _clean_name(str(founder["name"]))
                        if name:
                            page["people"].append({
                                "name": name,
                                "designation": (str(founder["jobTitle"]).strip()
                                                if founder.get("jobTitle")
                                                else None),
                                "relationship": "founder", "source": url,
                                "confidence": "high",
                                "evidence": "JSON-LD structured data"})
                    elif isinstance(founder, str):
                        name = _clean_name(founder)
                        if name:
                            page["people"].append({
                                "name": name, "designation": None,
                                "relationship": "founder", "source": url,
                                "confidence": "high",
                                "evidence": "JSON-LD structured data"})
            if "person" in types and node.get("name") and node.get("jobTitle"):
                name = _clean_name(str(node["name"]))
                if name:
                    page["people"].append({
                        "name": name,
                        "designation": str(node["jobTitle"]).strip(),
                        "relationship": None, "source": url,
                        "confidence": "high",
                        "evidence": "JSON-LD structured data"})
    return page


def _classify_email(email: str, site_domain: str) -> dict:
    local, _, domain = email.lower().partition("@")
    personal = domain in FREE_MAIL_DOMAINS
    same_site = registrable_domain(domain) == registrable_domain(site_domain)
    role = local in BUSINESS_ROLE_LOCALS
    if personal:
        category = "personal-looking (free-mail provider)"
    elif role or same_site:
        category = "business"
    else:
        category = "published other-domain (verify before use)"
    return {"email": email.lower(), "category": category,
            "personal_looking": personal, "is_role_account": role,
            "same_domain_as_site": same_site}


def _social_from_link(href: str) -> dict | None:
    try:
        parsed = urllib.parse.urlparse(href)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower().removeprefix("www.")
    platform = SOCIAL_HOSTS.get(host) or SOCIAL_HOSTS.get(
        registrable_domain(host))
    if not platform:
        return None
    segments = [s for s in parsed.path.split("/") if s]
    if not segments:
        return None
    first = segments[0].lower()
    if first in _SOCIAL_SKIP_SEGMENTS:
        return None
    if platform == "LinkedIn" and first not in ("company", "in", "school"):
        return None
    if platform == "YouTube" and not (first.startswith("@") or
                                      first in ("channel", "c", "user")):
        return None
    clean = urllib.parse.urlunparse(
        (parsed.scheme or "https", parsed.netloc, parsed.path.rstrip("/"),
         "", "", ""))
    return {"platform": platform, "url": clean}


def _tech_hints(pages: list[dict]) -> list[str]:
    hints = []
    blob = "\n".join(p["raw_text"][:200_000] for p in pages).lower()
    checks = [("wp-content/", "WordPress"), ("wp-includes/", "WordPress"),
              ("cdn.shopify.com", "Shopify"), ("static.wixstatic.com", "Wix"),
              ("squarespace", "Squarespace"), ("__next_data__", "Next.js"),
              ("laravel", "Laravel"), ("drupal", "Drupal"),
              ("joomla", "Joomla"), ("webflow", "Webflow")]
    for needle, label in checks:
        if needle in blob and label not in hints:
            hints.append(label)
    for page in pages:
        generator = page["meta"].get("generator")
        if generator and generator not in hints:
            hints.append(generator)
    return hints


def lead_row(result: dict) -> dict:
    people = result.get("people") or []
    owner = people[0] if people else {}
    emails = result.get("business_emails") or []
    socials = result.get("social_links") or []
    return {
        "business": result.get("organization", {}).get("name") or "",
        "website": result.get("website") or "",
        "owner_name": owner.get("name") or "",
        "designation": owner.get("designation") or
                       "not publicly found",
        "business_email": emails[0]["email"] if emails else "",
        "business_phone": (result.get("phones") or [{}])[0].get("phone", ""),
        "social_links": "; ".join(s["url"] for s in socials),
        "contact_form": "yes" if result.get("contact_form", {}).get("found")
                        else "no",
        "source": owner.get("source") or
                  (emails[0]["source"] if emails else result.get("website", "")),
    }


def lead_csv(result: dict) -> str:
    row = lead_row(result)
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(row.keys()))
    writer.writeheader()
    writer.writerow(row)
    return out.getvalue()


def check_business(value: str, fetcher=None,
                   timeout: float = DEFAULT_TIMEOUT,
                   max_pages: int = MAX_PAGES) -> dict:
    """Extract published business contact/owner info for a domain or URL."""
    fetch = fetcher or _default_fetcher
    raw = (value or "").strip()
    try:
        domain = validate_domain(raw)
    except ValueError as exc:
        return {"input": raw, "valid": False, "error": str(exc), "notes": []}
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        base = f"{parsed.scheme}://{parsed.netloc}"
        start_path = parsed.path or "/"
    else:
        base, start_path = f"https://{domain}", "/"

    result: dict = {
        "input": raw, "domain": domain, "website": base, "valid": False,
        "organization": {}, "business_emails": [],
        "personal_looking_emails": [], "other_published_emails": [],
        "social_links": [], "phones": [], "addresses": [], "people": [],
        "contact_form": {"found": False, "source": None},
        "technology_hints": [], "exposure_summary": [],
        "pages_checked": [], "notes": [],
    }

    queue = [urllib.parse.urljoin(base, start_path)]
    seen: set[str] = set()
    pages: list[dict] = []
    final_host = urllib.parse.urlparse(base).hostname

    while queue and len(pages) + len(result["pages_checked"]) < max_pages + 4 \
            and len(result["pages_checked"]) < max_pages:
        url = queue.pop(0)
        norm = url.rstrip("/") or url
        if norm in seen:
            continue
        seen.add(norm)
        try:
            response = fetch(url, timeout)
        except Exception as exc:
            result["pages_checked"].append(
                {"url": url, "status": None,
                 "error": f"{type(exc).__name__}: {exc}"})
            continue
        status = response.get("status")
        final_url = response.get("url") or url
        result["pages_checked"].append({"url": final_url, "status": status})
        if status != 200 or not response.get("text"):
            continue
        host = urllib.parse.urlparse(final_url).hostname or final_host
        if not pages:
            # Homepage may redirect (e.g. to www); adopt its host as base.
            final_host = host
            base = f"{urllib.parse.urlparse(final_url).scheme}://{host}"
            result["website"] = base
            for path in CANDIDATE_PATHS:
                queue.append(urllib.parse.urljoin(base, path))
        elif host != final_host:
            continue  # same-origin only after the homepage
        page = _extract_page(final_url, response["text"],
                             response.get("content_type", ""))
        pages.append(page)
        # Queue discovered same-origin contact/about/team pages first.
        discovered = []
        for link in page["links"]:
            href = urllib.parse.urljoin(final_url, link["href"])
            parsed = urllib.parse.urlparse(href)
            if parsed.hostname != final_host:
                continue
            path = parsed.path.lower()
            if any(hint in path for hint in DISCOVERY_HINTS):
                discovered.append(href.split("#")[0].split("?")[0])
        for href in reversed(discovered[:4]):
            if href.rstrip("/") not in seen and href not in queue:
                queue.insert(0, href)

    if not pages:
        result["error"] = ("Could not fetch any public page for this site. "
                           "Check the domain and your connection.")
        result["notes"].append(
            "Only published pages are read; nothing was guessed.")
        return result
    result["valid"] = True

    # Organization name/logo: JSON-LD first, then meta, then title.
    org: dict = {}
    for page in pages:
        for key, val in page["org"].items():
            org.setdefault(key, val)
    for page in pages:
        if not org.get("name") and page["meta"].get("og:site_name"):
            org["name"] = page["meta"]["og:site_name"]
    if not org.get("name") and pages[0]["title"]:
        org["name"] = re.split(r"[|\-–—]", pages[0]["title"])[0].strip()
    result["organization"] = org

    # Emails, socials, phones, addresses, forms from every fetched page.
    email_seen: dict[str, dict] = {}
    social_seen: dict[str, dict] = {}
    phone_seen: dict[str, dict] = {}
    address_seen: dict[str, dict] = {}

    def add_email(candidate: str, source: str):
        candidate = html_lib.unescape(candidate).strip().strip(".,;:)\"'")
        candidate = candidate.removeprefix("mailto:").split("?")[0]
        if not _EMAIL_RE.fullmatch(candidate):
            return
        key = candidate.lower()
        if key in email_seen:
            return
        entry = _classify_email(candidate, domain)
        entry["source"] = source
        email_seen[key] = entry

    for page in pages:
        source = page["url"]
        for match in _EMAIL_RE.findall(
                html_lib.unescape(page["raw_text"])):
            add_email(match, source)
        if page["org"].get("email"):
            add_email(str(page["org"]["email"]), source)
        for link in page["links"]:
            href = link["href"]
            if href.lower().startswith("mailto:"):
                add_email(href, source)
            elif href.lower().startswith("tel:"):
                number = urllib.parse.unquote(href[4:]).strip()
                digits = re.sub(r"\D", "", number)
                if 9 <= len(digits) <= 15 and digits not in phone_seen:
                    phone_seen[digits] = {"phone": number, "source": source}
            else:
                social = _social_from_link(
                    urllib.parse.urljoin(source, href))
                if social and social["url"].lower() not in social_seen:
                    social["source"] = source
                    social_seen[social["url"].lower()] = social
        for match in _PHONE_RE.findall(page["visible_text"]):
            number = " ".join(match.split())
            digits = re.sub(r"\D", "", number)
            if not (9 <= len(digits) <= 15):
                continue
            if not (number.startswith("+") or digits.startswith("01")
                    or digits.startswith("880")):
                continue
            if digits not in phone_seen:
                phone_seen[digits] = {"phone": number, "source": source}
        if page["org"].get("telephone"):
            number = str(page["org"]["telephone"]).strip()
            digits = re.sub(r"\D", "", number)
            if 9 <= len(digits) <= 15 and digits not in phone_seen:
                phone_seen[digits] = {"phone": number, "source": source}
        for address in page["addresses"]:
            key = address.lower()
            if key not in address_seen:
                address_seen[key] = {"address": address, "source": source}
        for form in page["forms"]:
            fields = " ".join(form["fields"]).lower()
            if ("message" in fields or "email" in fields
                    or "contact" in form["action"].lower()):
                if not result["contact_form"]["found"]:
                    result["contact_form"] = {"found": True, "source": source}

    for entry in email_seen.values():
        if entry["personal_looking"]:
            result["personal_looking_emails"].append(entry)
        elif entry["category"] == "business":
            result["business_emails"].append(entry)
        else:
            result["other_published_emails"].append(entry)
    result["social_links"] = list(social_seen.values())
    result["phones"] = list(phone_seen.values())
    result["addresses"] = list(address_seen.values())

    # People: merge duplicates, prefer an explicit designation/high conf.
    merged: dict[str, dict] = {}
    rank = {"high": 3, "medium": 2, "low": 1}
    for page in pages:
        for person in page["people"]:
            key = person["name"].lower()
            current = merged.get(key)
            if current is None:
                merged[key] = dict(person)
                continue
            if person["designation"] and not current["designation"]:
                current["designation"] = person["designation"]
                current["source"] = person["source"]
                current["evidence"] = person["evidence"]
            if person["relationship"] and not current["relationship"]:
                current["relationship"] = person["relationship"]
            if rank[person["confidence"]] > rank[current["confidence"]]:
                current["confidence"] = person["confidence"]
    org_name = (org.get("name") or "").lower()
    people = [person for person in merged.values()
              if person["name"].lower() != org_name]
    for person in people:
        person["designation_status"] = (
            "published" if person["designation"]
            else "not publicly found")
    people.sort(key=lambda p: (0 if p["designation"] else 1,
                               -rank[p["confidence"]], p["name"]))
    result["people"] = people
    result["technology_hints"] = _tech_hints(pages)

    summary = []
    if org.get("name"):
        summary.append(f"Business name published: {org['name']}")
    if result["business_emails"]:
        summary.append("Business contact email published: " +
                       ", ".join(e["email"]
                                 for e in result["business_emails"]))
    if result["personal_looking_emails"]:
        summary.append(
            "Personal-looking free-mail address published on the site "
            "(flagged, not treated as a business contact): " +
            ", ".join(e["email"]
                      for e in result["personal_looking_emails"]))
    if people:
        for person in people:
            label = person["designation"] or person["relationship"] or "person"
            summary.append(f"Owner/founder published: {person['name']} "
                           f"({label}, confidence {person['confidence']})")
    else:
        summary.append("No owner/founder name published on the pages "
                       "checked (privacy-protected details stay hidden).")
    if result["social_links"]:
        summary.append("Social profiles linked: " + ", ".join(
            f"{s['platform']}" for s in result["social_links"]))
    if result["phones"]:
        summary.append("Business phone published: " +
                       ", ".join(p["phone"] for p in result["phones"]))
    if result["contact_form"]["found"]:
        summary.append("Contact form present on a published page.")
    result["exposure_summary"] = summary
    result["lead_row"] = lead_row(result)
    result["notes"].append(
        "Only information the business itself published on the pages "
        "checked is shown, each with its source. No breach/leak data, no "
        "guessed email patterns, and privacy-protected registration "
        "details are never unmasked.")
    result["notes"].append(
        "Verify manually before contacting anyone: pages can be outdated "
        "and a name match does not prove identity. Contact businesses "
        "only through channels they published for that purpose.")
    if result["personal_looking_emails"]:
        result["notes"].append(
            "Personal-looking free-mail addresses are flagged separately "
            "and are not business contacts; do not add them to a mailing "
            "list without the person's consent.")
    return result
