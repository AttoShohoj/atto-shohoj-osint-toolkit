# Security Policy

## Supported versions

Only the latest release is supported with security fixes. Please update
before reporting an issue you found on an older version.

| Version | Supported |
| --- | --- |
| 0.3.2 (latest) | Yes |
| Older | No |

## Reporting a vulnerability

Please report security issues privately, not in a public issue:

- Use GitHub private vulnerability reporting for this repository:
  <https://github.com/AttoShohoj/atto-shohoj-osint-toolkit/security/advisories/new>

Include what you found, how to reproduce it, and the impact you believe
it has. Please do not include other people's personal data in a report.

This is a small open-source project maintained by one person, so replies
are best-effort. You will get an acknowledgement when the report is read,
and credit in the changelog if you want it, once a fix is released.

## Scope notes

- The local web UI binds to `127.0.0.1` by default and requires a
  per-session token plus localhost Host and same-origin Origin checks.
  Binding it to a public interface with `--host` is your own decision and
  removes the localhost protection; do not expose it to the internet.
- Pentester Mode is for systems you own or are contracted to test. A
  report that the tool can be pointed at a target is not by itself a
  vulnerability; a way to bypass its authorization gate, the web UI
  session token, or its no-storage promise is.
- The toolkit intentionally contains no brute-force, exploit, payload,
  or phishing functionality, and reports asking for those will be closed.
