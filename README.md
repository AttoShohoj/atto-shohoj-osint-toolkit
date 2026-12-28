# Atto Shohoj OSINT Toolkit

A dependency-free OSINT and authorized-testing toolkit built by
[Sifatuzzahan](https://github.com/Sifatuzzahan), Founder/CEO of Atto Shohoj,
for **authorized investigation, education, and defensive security work**.

Public-data OSINT checks, a website security posture score, and a clearly
labelled Pentester Mode for systems you own or are contracted to test.
English/Bangla web UI, built with Bangladeshi learners and professionals
in mind. Python standard library only: no pip installs, no API keys,
no accounts, no tracking, searches are never stored.

## Features

### OSINT checks (public data)

| Check | What it does | Source |
| --- | --- | --- |
| `phone` | Validate/format, country detection (incl. Bangladesh), line type, prefix-based carrier estimate | Offline tables |
| `username` | Public profile presence on ~40 sites, concurrent and polite | Public profile URLs |
| `ip` | Reverse DNS + network registration | DNS + RDAP |
| `domain` | A/AAAA/MX/NS/TXT/CNAME records + registration | DNS + RDAP |
| `email` | Format, MX, SPF/DMARC presence, disposable-domain and role-account flags. No mail sent, no mailbox probing | DNS-over-HTTPS |
| `url` | Redirect chain, TLS validity, phishing-pattern flags (IP host, punycode, `@` trick, subdomain stuffing) | Header-level requests |
| `subdomains` | Your domain's subdomains via Certificate Transparency + small wordlist | crt.sh + DNS |
| `hash` | Identify hash format (MD5, SHA family, bcrypt, Argon2, ...) | Offline |
| `password` | Offline strength/entropy analysis; optional Have I Been Pwned check via k-anonymity (off by default) | Offline / HIBP |

### Website security posture (flagship)

`posture` grades a site **A-F** with explained pass/warn/fail checks and
fix hints: TLS certificate and expiry, HTTP-to-HTTPS redirect, HSTS, CSP,
X-Content-Type-Options, clickjacking protection, Referrer-Policy,
Permissions-Policy, version disclosure, SPF, DMARC, DKIM (common
selectors), security.txt, and robots.txt. Built for site owners who want
to know exactly what to fix first.

### Pentester Mode (authorized testing only)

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

**Deliberately not included:** brute force or credential stuffing,
exploit or payload generation, phishing, evil-twin/deauthentication,
malware, or bypass tooling. This toolkit finds and explains weaknesses
so they can be fixed; it does not weaponise them.

### Reports and UI

- `--json` on every check; `--report file.json` or `--report file.html`
  saves a branded standalone report. The web UI offers JSON/HTML report
  downloads too.
- Local web UI with tabs for every tool, a Pentester tab, and an
  **English/Bangla toggle**.

## How it compares

Honest comparison with typical single-purpose OSINT tools:

| Capability | Typical phone/username tools | This toolkit |
| --- | --- | --- |
| Phone metadata | Yes | Yes, offline, BD prefixes included |
| Username presence | Yes | Yes, ~40 sites |
| IP/domain RDAP + DNS | Sometimes | Yes |
| Email MX/SPF/DMARC + disposable check | Rare | Yes |
| Website posture score with fix hints | No | Yes (flagship) |
| URL phishing-pattern check | Rare | Yes |
| Subdomain discovery (CT logs) | Separate tools | Yes |
| Hash ID + password strength + HIBP | Separate tools | Yes |
| Authorized pentest checks (scan/CORS/JWT/TLS) | Separate tools | Yes, with authorization gate |
| Bangla UI | No | Yes |
| Dependencies / API keys | Often required | None, stdlib only |
| Stores your searches | Varies | Never |

Limits, honestly: phone carrier is a prefix estimate (portability can
change it), username matches do not prove identity, posture scores cover
publicly visible hardening only, and nothing here replaces a full
professional pentest or legal advice.

## Install and run

Requires Python 3.10+. No third-party packages.

```bash
git clone https://github.com/Sifatuzzahan/atto-shohoj-osint-toolkit.git
cd atto-shohoj-osint-toolkit

python3 -m osint_toolkit phone +8801712345678      # offline
python3 -m osint_toolkit username sifatuzzahan
python3 -m osint_toolkit email admin@example.com
python3 -m osint_toolkit posture example.com --report posture.html
python3 -m osint_toolkit url https://example.com/login
python3 -m osint_toolkit subdomains example.com
python3 -m osint_toolkit hash 5d41402abc4b2a76b9719d911017c592
python3 -m osint_toolkit password                  # prompted, hidden input
python3 -m osint_toolkit password --hibp           # optional breach check

# Pentester Mode (your own / contracted targets only)
python3 -m osint_toolkit scan example.com --i-have-permission
python3 -m osint_toolkit scan 127.0.0.1 --ports 22,80,443 --i-have-permission --json
python3 -m osint_toolkit http-deep https://example.com --i-have-permission
python3 -m osint_toolkit jwt <token>
python3 -m osint_toolkit codec base64 "Atto Shohoj"
python3 -m osint_toolkit codec morse "... --- ..." --decode
python3 -m osint_toolkit takeover old.example.com
python3 -m osint_toolkit tls-deep example.com
python3 -m osint_toolkit fingerprint https://example.com

# Local web UI (English/Bangla) at http://127.0.0.1:8765/
python3 -m osint_toolkit web

# Optional: install the `osint-toolkit` command
pip install .
```

Add `--json` to any check for machine-readable output, and
`--report PATH.json` / `--report PATH.html` to save a report.

## Tests

Fully offline (network is mocked):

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
  url_check.py    URL redirect + phishing-pattern check
  subdomains.py   Certificate Transparency + wordlist discovery
  hash_id.py      offline hash format identification
  password.py     offline strength + optional HIBP k-anonymity
  pentester.py    authorized scan/HTTP-deep/takeover/TLS/fingerprint
  jwt_tool.py     offline JWT analyzer
  codec.py        encoder/decoder toolbox
  report.py       JSON/HTML report export
  cli.py          command line interface
  web.py          local web UI (English/Bangla)
tests/            offline unit tests (network mocked)
```

## License

MIT. See [LICENSE](LICENSE). Original code written for Atto Shohoj;
no third-party code is included.
