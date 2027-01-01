# Changelog

All notable changes to the Atto Shohoj OSINT Toolkit are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow semantic versioning.

## [0.5.0] - 2027-01-01

### Added

- Stronger published-info discovery in `business`, still passive and
  public-only within a 12-request same-origin cap: more candidate pages
  (our-team, meet-the-team, leadership, founder, management, humans.txt),
  robots.txt sitemap hints, meta author and rel=author signals,
  Twitter/X creator/site handles, microdata name/jobTitle, deeper
  JSON-LD (founder/employee), team-card layouts, separator-free
  designation patterns (e.g. "Proprietor Jane Doe") and Bangla
  designation patterns (প্রতিষ্ঠাতা, মালিক, পরিচালক).
- Public WordPress signals when a site exposes them: the
  `/wp-json/wp/v2/users` author endpoint and linked RSS/Atom feed
  authors, reported as published authors separate from owners and never
  promoted to owner without independent corroboration. A 401/403 is
  reported as not publicly accessible and never bypassed.
- Public RDAP registrant organization (organization only, never a
  person; privacy-protected records stay hidden), merged sources on
  every finding, and published-author/registrant fields in the HTML
  dashboard, web UI, CLI and lead CSV.

## [0.4.1] - 2027-01-01

### Changed

- The real Atto Shohoj purple A site logo now appears in the HTML
  dashboard report header (business and posture reports), the web UI
  header, and as the favicon in both. The mark is embedded as a data
  URI, so reports stay fully standalone with no external assets.

## [0.4.0] - 2027-01-01

### Added

- New `business` command and web UI tab: reads a capped set of same-origin
  public pages a business itself publishes (homepage, contact, about,
  team, `/.well-known/security.txt`) and extracts only published
  information, each item with its source page: business contact emails,
  social profile links, published phone/address, contact-form presence,
  organization name/logo, technology hints, and owner/founder name with
  designation (from About/Team text and JSON-LD structured data) with a
  confidence level. Includes an exposure summary and a one-row lead-sheet
  CSV export (`--csv`), plus the usual `--json`/`--report`.
- Personal-looking free-mail addresses found on a page are flagged
  separately and never presented as business contacts. No breach/leak
  data, no email-pattern guessing, and privacy-protected registration
  details are never unmasked; a designation that is not published is
  reported as not publicly found, never guessed.
- Offline fixture tests for the new check (no live network in tests).

## [0.3.2] - 2026-12-29

### Security

- Hardened the local web UI against CSRF and DNS rebinding: API calls now
  require a per-session token embedded only in the served page, a
  localhost `Host` header, a same-origin `Origin` header when one is sent,
  and an `application/json` Content-Type.
- Web UI responses now send a Content-Security-Policy, `X-Frame-Options:
  DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `Cross-Origin-Resource-Policy: same-origin`, a restrictive
  Permissions-Policy, and `Cache-Control: no-store`.

### Changed

- Every User-Agent and the web server version string now derive from the
  single `__version__` value, so they can no longer drift apart.
- README rewritten to be sharper for hackers and defenders: tagline,
  badges, terminal examples, and Pentester Mode up front, with the
  authorized-use framing kept explicit throughout.

### Added

- `CHANGELOG.md`, `SECURITY.md`, and a GitHub Actions workflow that runs
  the fully offline test suite on every push and pull request.
- Offline tests for the web UI hardening and version consistency.

## [0.3.1] - 2026-12-29

### Fixed

- TLS checks no longer false-fail behind an HTTP proxy: the toolkit now
  tunnels through the proxy with CONNECT to the real site, and when the
  network blocks verification it reports a warning instead of a failure,
  so good certificates do not produce a wrong grade.

## [0.3.0] - 2026-12-29

### Added

- First public release: public-data OSINT checks (phone, username, IP,
  domain, email, URL, subdomains, hash, password), a website security
  posture score (A-F), and an authorization-gated Pentester Mode (port
  scan, HTTP deep check, JWT analyzer, codec, takeover hint, TLS deep
  check, tech fingerprint).
- English/Bangla local web UI, JSON/HTML report export, zero
  dependencies, Python standard library only.
- Deliberately no brute force, exploits, payloads, or phishing tooling.
