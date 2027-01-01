# Atto Shohoj OSINT Toolkit

### Recon like a hacker. Defend like an owner.

[![Tests](https://github.com/AttoShohoj/atto-shohoj-osint-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/AttoShohoj/atto-shohoj-osint-toolkit/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](#quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)
[![Authorized use only](https://img.shields.io/badge/use-authorized%20only-red.svg)](#authorized-use-and-responsible-use-rules)

One command line. Nineteen checks. Zero installs, zero API keys, zero
tracking. Username hunting across ~40 sites, phone/IP/domain/email intel
from public data, a website posture grade from A to F, and a Pentester
Mode with port scanning, CORS and cookie checks, JWT analysis, TLS deep
checks and tech fingerprinting, gated behind explicit authorization.

Built by [Sifatuzzahan](https://github.com/Sifatuzzahan), Founder/CEO of
Atto Shohoj, for **authorized investigation, education, and defensive
security work**, with an English/Bangla web UI for Bangladeshi learners
and professionals. Python standard library only. Your searches are never
stored.

```console
$ python3 -m osint_toolkit username sifatuzzahan
[+] GitHub           https://github.com/sifatuzzahan
[+] Medium           https://medium.com/@sifatuzzahan
[?] Instagram        https://www.instagram.com/sifatuzzahan/
...

$ python3 -m osint_toolkit posture yoursite.com --report posture.html
# TLS, HSTS, CSP, SPF/DMARC/DKIM, security.txt ... graded A-F,
# every fail explained with the fix.

$ python3 -m osint_toolkit scan yoursite.com --i-have-permission
# Pentester Mode: top-100 ports, banners, service mapping.
# No permission flag, no scan. That gate is the point.
```

> **The line this toolkit does not cross:** no brute force, no credential
> stuffing, no exploits, no payloads, no phishing. It finds and explains
> weaknesses so they can be fixed. If you want to break into systems you
> do not own, this is the wrong repo.

## Why hackers and defenders keep it around

- **Recon in seconds:** username presence on ~40 public sites, phone
  parsing with Bangladesh prefixes, IP/domain RDAP + DNS, email
  MX/SPF/DMARC, subdomain discovery via Certificate Transparency.
- **Published business info, with sources:** `business` reads only what
  a business itself publishes (home, contact, about, team, leadership,
  founder, humans.txt, security.txt, robots/sitemap hints, and the
  public WordPress author endpoint/feed when exposed), within a
  12-request same-origin cap, and shows its published business email,
  social links, phone/address, owner/founder name with designation and
  published authors (kept separate from owners), each with source pages
  and a confidence level. Personal-looking free-mail is flagged, never
  passed off as a business contact.
- **Posture score that teaches:** `posture` grades a site A-F and tells
  you exactly what to fix first, not just what failed.
- **Pentester Mode, permission-gated:** port scan with banners, HTTP deep
  check (methods, CORS reflection, cookie flags, exposed paths by status
  only), JWT analyzer, takeover hints, TLS protocol check, fingerprint
  with NVD CVE search links. Active checks refuse to run without
  `--i-have-permission`, and target + time land in the report.
- **Offline where it matters:** phone, hash ID, password strength, JWT
  and codec never leave your machine. The optional Have I Been Pwned
  check sends only a 5-character SHA-1 prefix, and it is off by default.
- **Nothing to install:** clone and run. No pip packages, no API keys,
  no accounts. Works in a classroom, on a fresh VPS, behind a proxy.
- **English/Bangla web UI:** every tool in the browser at
  `http://127.0.0.1:8765/`, localhost only, protected by a per-session
  token plus Host/Origin checks, with JSON/HTML report downloads.
- **Reports you can hand to a client:** `--json` everywhere,
  `--report file.html` for a branded standalone report.

## Quickstart

Requires Python 3.10+. No third-party packages.

```bash
git clone https://github.com/AttoShohoj/atto-shohoj-osint-toolkit.git
cd atto-shohoj-osint-toolkit

python3 -m osint_toolkit phone +8801712345678      # offline
python3 -m osint_toolkit username sifatuzzahan
python3 -m osint_toolkit posture example.com --report posture.html
python3 -m osint_toolkit business example.com --csv lead.csv
python3 -m osint_toolkit web                       # UI at 127.0.0.1:8765

# Optional: install the `osint-toolkit` command
pip install .
```

## Pentester Mode (authorized testing only)

Standard professional checks for targets you own or are contracted to
assess. Active checks require explicit authorization confirmation
(`--i-have-permission` in the CLI, a confirmation checkbox in the UI),
and scan target + time are logged in the report.

| Tool | What it does |
| --- | --- |
| `scan` | TCP connect port scan (top-100 preset or custom list/range), banner grabbing, service mapping, open/closed/filtered states |
| `http-deep` | Allowed HTTP methods, CORS misconfiguration (reflected origin + credentials), cookie flags (Secure/HttpOnly/SameSite), directory-listing hint, exposed sensitive paths by status only (contents never downloaded) |
| `jwt` | Offline JWT decode: alg warnings (`none`, HS256 secret note), expiry, sensitive payload keys. No cracking |
| `codec` | Base64, hex, URL, HTML entities, ROT13, binary, Morse encode/decode |
| `takeover` | Subdomain takeover risk hint from CNAME patterns, manual verification required |
| `tls-deep` | TLS protocol versions offered (flags TLS 1.0/1.1), weak-cipher hint |
| `fingerprint` | Technology hints from headers/meta, with NVD CVE search links for patching |

```bash
python3 -m osint_toolkit scan example.com --i-have-permission
python3 -m osint_toolkit scan 127.0.0.1 --ports 22,80,443 --i-have-permission --json
python3 -m osint_toolkit http-deep https://example.com --i-have-permission
python3 -m osint_toolkit jwt <token>
python3 -m osint_toolkit codec base64 "Atto Shohoj"
python3 -m osint_toolkit takeover old.example.com
python3 -m osint_toolkit tls-deep example.com
python3 -m osint_toolkit fingerprint https://example.com
```

**Deliberately not included:** brute force or credential stuffing,
exploit or payload generation, phishing, evil-twin/deauthentication,
malware, or bypass tooling. This toolkit finds and explains weaknesses
so they can be fixed; it does not weaponise them.

## OSINT checks (public data)

| Check | What it does | Source |
| --- | --- | --- |
| `phone` | Validate/format, country detection (incl. Bangladesh), line type, prefix-based carrier estimate | Offline tables |
| `username` | Public profile presence on ~40 sites, concurrent and polite | Public profile URLs |
| `ip` | Reverse DNS + network registration | DNS + RDAP |
| `domain` | A/AAAA/MX/NS/TXT/CNAME records + registration | DNS + RDAP |
| `email` | Format, MX, SPF/DMARC presence, disposable-domain and role-account flags. No mail sent, no mailbox probing | DNS-over-HTTPS |
| `business` | Published business email, social links, phone/address, contact-form presence, owner/founder name + designation, published authors and public RDAP registrant organization, each with sources and confidence; one-row lead CSV export | The site's own public pages/endpoints (12-request cap, same-origin) + public RDAP |
| `url` | Redirect chain, TLS validity, phishing-pattern flags (IP host, punycode, `@` trick, subdomain stuffing) | Header-level requests |
| `subdomains` | Your domain's subdomains via Certificate Transparency + small wordlist | crt.sh + DNS |
| `hash` | Identify hash format (MD5, SHA family, bcrypt, Argon2, ...) | Offline |
| `password` | Offline strength/entropy analysis; optional Have I Been Pwned check via k-anonymity (off by default) | Offline / HIBP |

```bash
python3 -m osint_toolkit business example.com
python3 -m osint_toolkit business example.com --csv lead.csv --report business.html
python3 -m osint_toolkit email admin@example.com
python3 -m osint_toolkit url https://example.com/login
python3 -m osint_toolkit subdomains example.com
python3 -m osint_toolkit hash 5d41402abc4b2a76b9719d911017c592
python3 -m osint_toolkit password                  # prompted, hidden input
python3 -m osint_toolkit password --hibp           # optional breach check
```

### Website security posture (flagship)

`posture` grades a site **A-F** with explained pass/warn/fail checks and
fix hints: TLS certificate and expiry, HTTP-to-HTTPS redirect, HSTS, CSP,
X-Content-Type-Options, clickjacking protection, Referrer-Policy,
Permissions-Policy, version disclosure, SPF, DMARC, DKIM (common
selectors), security.txt, and robots.txt. Built for site owners who want
to know exactly what to fix first. It even passes its own checks: the
local web UI ships CSP, frame, referrer and token protections.

## How it compares

Honest comparison with typical single-purpose OSINT tools:

| Capability | Typical phone/username tools | This toolkit |
| --- | --- | --- |
| Phone metadata | Yes | Yes, offline, BD prefixes included |
| Username presence | Yes | Yes, ~40 sites |
| IP/domain RDAP + DNS | Sometimes | Yes |
| Email MX/SPF/DMARC + disposable check | Rare | Yes |
| Website posture score with fix hints | No | Yes (flagship) |
| Published business contact + owner/designation with sources | No | Yes |
| URL phishing-pattern check | Rare | Yes |
| Subdomain discovery (CT logs) | Separate tools | Yes |
| Hash ID + password strength + HIBP | Separate tools | Yes |
| Authorized pentest checks (scan/CORS/JWT/TLS) | Separate tools | Yes, with authorization gate |
| Bangla UI | No | Yes |
| Dependencies / API keys | Often required | None, stdlib only |
| Stores your searches | Varies | Never |

The `business` check only reports what a business published itself.
Published authors are not assumed to be owners, a WordPress author
endpoint that answers 401/403 is reported as not publicly accessible and
never bypassed, and only the registrant *organization* from the public
RDAP record is shown, never a person. If the owner is not named in
public, or the registration is privacy-protected, it says so instead of
guessing: no breach/leak data, no email-pattern guessing, no unmasking.
Verify every result manually before contacting anyone, and use only the
channels a business published for contact.

Limits, honestly: phone carrier is a prefix estimate (portability can
change it), username matches do not prove identity, posture scores cover
publicly visible hardening only, and nothing here replaces a full
professional pentest or legal advice.

## Tests

Fully offline (network is mocked; web UI tests only talk to a localhost
server they start). CI runs the suite on Python 3.10 to 3.13 on every
push and pull request.

```bash
python3 -m unittest discover -s tests -v
```

## Authorized use and responsible-use rules

Use this toolkit only when at least one of these is true:

1. The number, account, domain, or system is **yours** or your
   organisation's.
2. You have the owner's **permission**.
3. You have a **lawful, documented investigative purpose** (fraud
   prevention, incident response, journalism, academic research) and
   your use complies with the laws that apply to you.

Pentester Mode additionally requires that you own the target or hold a
written testing contract/scope. Keep the authorization confirmation and
scan log with your engagement records.

Do not use this toolkit to stalk, harass, dox, impersonate, spam, or
attack anyone. Respect each site's terms of service and rate limits; do
not modify the tool to evade bot protection, login walls, or rate limits.
Public data can be outdated or about a different person with the same
name: verify before acting, especially when a real person could be
affected.

Found a security issue in the toolkit itself? See [SECURITY.md](SECURITY.md).
Release history is in [CHANGELOG.md](CHANGELOG.md).

## Roadmap to 2027

- [ ] More username sites with smarter soft-404 detection
- [ ] Bangla report export and full Bangla CLI messages
- [ ] Posture history: re-check a site and diff against the last report
- [ ] WordPress-focused posture pack (version hints, exposed endpoints
      by status, update guidance) for site owners
- [ ] Scheduled self-monitoring for your own domains (cert expiry,
      posture drift, new subdomains) with local alerts
- [ ] Plugin API so learners can add their own checks safely
- [ ] Signed releases and a one-file portable build for classrooms

## Project layout

```
osint_toolkit/
  phone.py        offline phone parsing and prefix tables
  username.py     public profile presence checks
  network.py      DNS client, reverse DNS, RDAP
  doh.py          DNS-over-HTTPS helper
  email_check.py  email format/MX/SPF/DMARC/disposable checks
  posture.py      website security posture score
  business.py     published business contact/owner info with sources
  url_check.py    URL redirect + phishing-pattern check
  subdomains.py   Certificate Transparency + wordlist discovery
  hash_id.py      offline hash format identification
  password.py     offline strength + optional HIBP k-anonymity
  pentester.py    authorized scan/HTTP-deep/takeover/TLS/fingerprint
  jwt_tool.py     offline JWT analyzer
  codec.py        encoder/decoder toolbox
  report.py       JSON/HTML report export
  logo.py         embedded Atto Shohoj site logo (data URI)
  cli.py          command line interface
  web.py          local web UI (English/Bangla, token + Host/Origin checks)
tests/            offline unit tests (network mocked)
```

## License

MIT. See [LICENSE](LICENSE). Original code written for Atto Shohoj;
no third-party code is included.

Star it if it saved you a recon step, and tell us which check you want
next. Authorized targets only, always.
