"""Export any check result as JSON or a standalone HTML report."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .logo import favicon_link, logo_img


def _render(value, depth: int = 0) -> str:
    if isinstance(value, dict):
        if not value:
            return "<em>empty</em>"
        rows = "".join(
            f"<tr><td class='k'>{html.escape(str(k).replace('_', ' '))}</td>"
            f"<td>{_render(v, depth + 1)}</td></tr>"
            for k, v in value.items() if v not in (None, "", []))
        return f"<table>{rows}</table>" if rows else "<em>empty</em>"
    if isinstance(value, list):
        if not value:
            return "<em>none</em>"
        if all(not isinstance(v, (dict, list)) for v in value):
            return "<br>".join(html.escape(str(v)) for v in value)
        return "".join(f"<div class='item'>{_render(v, depth + 1)}</div>"
                       for v in value)
    if isinstance(value, bool):
        return "yes" if value else "no"
    return html.escape(str(value))


def html_report(data: dict, title: str) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if isinstance(data, dict) and "exposure_summary" in data \
            and "business_emails" in data:
        return _business_dashboard(data, title, generated)
    if isinstance(data, dict) and data.get("grade") and data.get("checks"):
        return _posture_dashboard(data, title, generated)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} - Atto Shohoj OSINT Toolkit</title>
{favicon_link()}
<style>
 body {{ font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
        background:#0b0f1a; color:#eef2ff; margin:0; padding:32px 18px; }}
 .wrap {{ max-width:860px; margin:0 auto; }}
 .brand {{ display:flex; gap:14px; align-items:center; margin-bottom:8px; }}
 .logo {{ width:52px; height:52px; border-radius:14px; display:grid;
          place-items:center; flex:none; background:#fff; padding:5px;
          box-shadow:0 0 0 1px #263354; }}
 .logo-img {{ width:100%; height:100%; object-fit:contain; display:block; }}
 h1 {{ font-size:22px; margin:0; }} .sub {{ color:#a7b3d1; font-size:13px; }}
 .panel {{ background:#131a2e; border:1px solid #263354; border-radius:16px;
           padding:20px; margin-top:18px; }}
 table {{ width:100%; border-collapse:collapse; font-size:14px; }}
 td {{ padding:7px 10px; border-bottom:1px solid #263354; vertical-align:top;
       word-break:break-word; }}
 td.k {{ color:#a7b3d1; width:210px; text-transform:capitalize; }}
 .item {{ border:1px solid #263354; border-radius:10px; padding:8px 12px;
          margin:8px 0; }}
 footer {{ color:#a7b3d1; font-size:12px; margin-top:20px; text-align:center; }}
</style></head><body><div class="wrap">
<div class="brand"><div class="logo">{logo_img()}</div><div>
<h1>ATTO SHOHOJ OSINT Toolkit</h1>
<div class="sub">{html.escape(title)} &bull; generated {generated}</div>
</div></div>
<div class="panel">{_render(data)}</div>
<footer>Authorized-use research report. Public data only; verify findings
manually before acting on them.</footer>
</div></body></html>
"""


def save_report(data: dict, title: str, path: str) -> str:
    """Save as .json or .html based on the file extension. Returns path."""
    target = Path(path)
    if target.suffix.lower() == ".json":
        target.write_text(json.dumps(
            {"title": title, "tool": "Atto Shohoj OSINT Toolkit",
             "generated_utc": datetime.now(timezone.utc).isoformat(),
             "result": data}, indent=2, ensure_ascii=False), encoding="utf-8")
    elif target.suffix.lower() in (".html", ".htm"):
        target.write_text(html_report(data, title), encoding="utf-8")
    else:
        raise ValueError("Report path must end in .json or .html")
    return str(target)


# ------------------------------------------------------- dashboard style ----
_DASH_CSS = """
 :root{--bg:#070b16;--panel:#101830;--panel2:#0b1226;--line:#24335c;
 --text:#eef2ff;--muted:#9fb0d6;--accent:#8b5cf6;--accent2:#22d3ee;
 --good:#34d399;--warn:#fbbf24;--bad:#f87171;--gold:#d4af37}
 *{box-sizing:border-box}
 body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  background:radial-gradient(1000px 480px at 85% -10%,#2b1a5e 0,transparent 60%),
  radial-gradient(800px 420px at 0 0,#083344 0,transparent 55%),var(--bg);
  color:var(--text);margin:0;padding:34px 18px 48px}
 .wrap{max-width:1040px;margin:0 auto}
 .brand{display:flex;gap:14px;align-items:center}
 .logo{width:56px;height:56px;border-radius:15px;display:grid;place-items:center;
  flex:none;background:#fff;padding:5px;box-shadow:0 0 0 1px var(--line)}
 .logo-img{width:100%;height:100%;object-fit:contain;display:block}
 h1{font-size:24px;margin:0;letter-spacing:.02em}
 .sub{color:var(--muted);font-size:13px;margin-top:3px}
 .hero{margin-top:22px;padding:24px;border-radius:18px;border:1px solid var(--line);
  background:linear-gradient(135deg,rgba(139,92,246,.20),rgba(34,211,238,.08)),var(--panel)}
 .hero h2{margin:0;font-size:30px}
 .hero .domain{color:var(--accent2);font-size:15px;margin-top:6px;word-break:break-all}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));
  gap:16px;margin-top:16px}
 .card{background:var(--panel);border:1px solid var(--line);border-radius:16px;
  padding:18px;break-inside:avoid}
 .card h3{margin:0 0 12px;font-size:13px;letter-spacing:.14em;
  text-transform:uppercase;color:var(--gold)}
 .row{padding:9px 0;border-bottom:1px solid var(--line)}
 .row:last-child{border-bottom:0}
 .name{font-size:19px;font-weight:750}
 .designation{color:var(--accent2);font-weight:650;margin-top:2px}
 .muted{color:var(--muted);font-size:13px;line-height:1.55}
 .badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;
  font-weight:750;letter-spacing:.06em;text-transform:uppercase;vertical-align:middle}
 .badge.high,.badge.pass{background:rgba(52,211,153,.16);color:var(--good);
  border:1px solid rgba(52,211,153,.45)}
 .badge.medium,.badge.warn{background:rgba(251,191,36,.14);color:var(--warn);
  border:1px solid rgba(251,191,36,.45)}
 .badge.low,.badge.fail{background:rgba(248,113,113,.14);color:var(--bad);
  border:1px solid rgba(248,113,113,.45)}
 a{color:var(--accent2);word-break:break-all}
 .src{font-size:12px;color:var(--muted);margin-top:4px}
 .empty{color:var(--muted);font-size:14px;line-height:1.55}
 ul{margin:0;padding-left:19px;line-height:1.65;font-size:14.5px}
 .grade{font-size:64px;font-weight:850;line-height:1}
 .score{color:var(--muted);font-size:15px;margin-top:6px}
 table{width:100%;border-collapse:collapse;font-size:14px}
 td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;
  word-break:break-word}
 td.k{color:var(--muted);width:210px;text-transform:capitalize}
 .item{border:1px solid var(--line);border-radius:10px;padding:8px 12px;margin:8px 0}
 footer{color:var(--muted);font-size:12.5px;margin-top:24px;text-align:center;
  line-height:1.6}
 @media(max-width:560px){body{padding:20px 12px 36px}.hero h2{font-size:24px}}
 @media print{body{background:#fff;color:#111;padding:12px}
  .hero,.card{background:#fff;border-color:#bbb}
  .sub,.muted,.src,.empty,footer,.score{color:#444}
  a{color:#0645ad}.card h3{color:#7a5b00}}
"""


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _safe_link(url, label=None) -> str:
    url = str(url or "")
    if url.startswith(("https://", "http://")):
        return (f"<a href='{_esc(url)}' rel='noopener noreferrer'>"
                f"{_esc(label or url)}</a>")
    return _esc(label or url)


def _source_line(source) -> str:
    if not source:
        return ""
    return f"<div class='src'>Source: {_safe_link(source)}</div>"


def _dash_shell(title: str, generated: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)} - Atto Shohoj OSINT Toolkit</title>
{favicon_link()}
<style>{_DASH_CSS}</style></head><body><div class="wrap">
<div class="brand"><div class="logo">{logo_img()}</div><div>
<h1>ATTO SHOHOJ OSINT Toolkit</h1>
<div class="sub">{_esc(title)} &bull; generated {generated} &bull;
public data only</div></div></div>
{body}
<footer>Authorized-use research report. Only information the business
itself published is shown, each with its source. Verify findings manually
before acting on them.</footer>
</div></body></html>
"""


def _business_dashboard(data: dict, title: str, generated: str) -> str:
    org = data.get("organization") or {}
    name = org.get("name") or data.get("domain") or "Business"
    website = data.get("website") or ""

    people = data.get("people") or []
    if people:
        rows = ""
        for person in people:
            designation = person.get("designation") or \
                "Designation not publicly found"
            confidence = str(person.get("confidence") or "low").lower()
            rows += (
                f"<div class='row'><span class='name'>"
                f"{_esc(person.get('name'))}</span> "
                f"<span class='badge {_esc(confidence)}'>"
                f"{_esc(confidence)} confidence</span>"
                f"<div class='designation'>{_esc(designation)}</div>"
                + (f"<div class='muted'>Relationship: "
                   f"{_esc(person['relationship'])}</div>"
                   if person.get("relationship") else "")
                + _source_line(person.get("source")) + "</div>")
    else:
        rows = ("<p class='empty'>No owner/founder name is published on "
                "the pages checked. Privacy-protected details stay "
                "hidden; nothing was guessed.</p>")

    def email_rows(entries, empty_text):
        if not entries:
            return f"<p class='empty'>{empty_text}</p>"
        return "".join(
            f"<div class='row'><strong>{_esc(e.get('email'))}</strong>"
            f"<div class='muted'>{_esc(e.get('category'))}</div>"
            f"{_source_line(e.get('source'))}</div>" for e in entries)

    socials = data.get("social_links") or []
    social_rows = "".join(
        f"<div class='row'><strong>{_esc(s.get('platform'))}</strong><br>"
        f"{_safe_link(s.get('url'))}{_source_line(s.get('source'))}</div>"
        for s in socials) or \
        "<p class='empty'>No social profile links published.</p>"

    contact_rows = ""
    for phone in data.get("phones") or []:
        contact_rows += (f"<div class='row'><strong>Phone:</strong> "
                         f"{_esc(phone.get('phone'))}"
                         f"{_source_line(phone.get('source'))}</div>")
    for address in data.get("addresses") or []:
        contact_rows += (f"<div class='row'><strong>Address:</strong> "
                         f"{_esc(address.get('address'))}"
                         f"{_source_line(address.get('source'))}</div>")
    form = data.get("contact_form") or {}
    contact_rows += (
        f"<div class='row'><strong>Contact form:</strong> "
        f"{'yes, present on a published page' if form.get('found') else 'not found'}"
        f"{_source_line(form.get('source'))}</div>")
    registrant = data.get("registrant_organization") or {}
    if registrant.get("name"):
        contact_rows += (f"<div class='row'><strong>Registrant "
                         f"organization (public RDAP):</strong> "
                         f"{_esc(registrant['name'])}</div>")
    if data.get("technology_hints"):
        contact_rows += ("<div class='row'><strong>Technology hints:</strong> "
                         + _esc(", ".join(data["technology_hints"])) + "</div>")

    authors = data.get("published_authors") or []
    author_rows = "".join(
        f"<div class='row'><span class='name'>{_esc(a.get('name'))}</span> "
        f"<span class='badge {_esc(str(a.get('confidence') or 'low').lower())}'>"
        f"{_esc(a.get('confidence'))} confidence</span>"
        f"<div class='muted'>{_esc(a.get('evidence'))}"
        + ("; matches a published owner/founder name"
           if a.get("matches_published_owner") else
           "; author only, not assumed to be the owner")
        + "</div>"
        + (f"<div class='src'>Author page: {_safe_link(a['url'])}</div>"
           if a.get("url") else "")
        + _source_line(a.get("source")) + "</div>"
        for a in authors) or \
        "<p class='empty'>No published author found.</p>"

    summary = "".join(f"<li>{_esc(line)}</li>"
                      for line in data.get("exposure_summary") or [])
    notes = "".join(f"<li>{_esc(note)}</li>"
                    for note in data.get("notes") or [])
    pages = "".join(
        f"<div class='row'>{_safe_link(p.get('url'))} "
        f"<span class='muted'>HTTP {_esc(p.get('status'))}</span></div>"
        for p in data.get("pages_checked") or [])

    body = f"""
<section class="hero"><h2>{_esc(name)}</h2>
<div class="domain">{_safe_link(website)}</div>
<p class="muted">Published business contact and owner information,
collected passively from the site's own public pages.</p></section>
<div class="grid">
<section class="card"><h3>Owner + Designation</h3>{rows}</section>
<section class="card"><h3>Business Emails</h3>
{email_rows(data.get("business_emails") or [],
            "No published business email found on the pages checked.")}
</section>
<section class="card"><h3>Social Links</h3>{social_rows}</section>
<section class="card"><h3>Phone / Address / Contact Form</h3>
{contact_rows}</section>
<section class="card"><h3>Published Authors</h3>{author_rows}</section>
<section class="card"><h3>Flagged Personal-Looking Email</h3>
{email_rows(data.get("personal_looking_emails") or [],
            "None found. Personal-looking free-mail is never treated as "
            "a business contact.")}
</section>
<section class="card"><h3>Exposure Summary</h3>
<ul>{summary or "<li>Nothing published was found.</li>"}</ul></section>
</div>
<div class="grid">
<section class="card"><h3>Pages Checked</h3>{pages}</section>
<section class="card"><h3>Notes &amp; Limits</h3><ul>{notes}</ul></section>
</div>"""
    return _dash_shell(title, generated, body)


def _posture_dashboard(data: dict, title: str, generated: str) -> str:
    summary = data.get("summary") or {}
    rows = ""
    for check in data.get("checks") or []:
        status = str(check.get("status") or "").lower()
        rows += (f"<div class='row'><span class='badge {_esc(status)}'>"
                 f"{_esc(status)}</span> <strong>{_esc(check.get('name'))}"
                 f"</strong><div class='muted'>{_esc(check.get('detail'))}"
                 f"</div>"
                 + (f"<div class='muted'>Fix: {_esc(check['fix'])}</div>"
                    if check.get("fix") else "") + "</div>")
    notes = "".join(f"<li>{_esc(note)}</li>"
                    for note in data.get("notes") or [])
    body = f"""
<section class="hero"><h2>{_esc(data.get("domain"))}</h2>
<div class="grade">{_esc(data.get("grade"))}</div>
<div class="score">{_esc(data.get("score"))}/100 &bull;
{_esc(summary.get("pass"))} pass, {_esc(summary.get("warn"))} warn,
{_esc(summary.get("fail"))} fail</div></section>
<div class="grid">
<section class="card"><h3>Security Checks</h3>{rows}</section>
<section class="card"><h3>Notes</h3><ul>{notes}</ul></section>
</div>"""
    return _dash_shell(title, generated, body)
