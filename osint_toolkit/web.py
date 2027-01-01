"""Local web UI (standard library http.server only).

Binds to 127.0.0.1 by default. Searches are processed in memory and are
never stored or logged. English/Bangla UI toggle for Bangladeshi users.

Hardening (v0.3.2): the API requires a per-session token embedded only in
the page this server serves, a localhost Host header (DNS-rebinding
defence), a same-origin Origin header when one is sent, and an
application/json Content-Type (CSRF defence). Responses carry CSP,
frame, referrer and related security headers.
"""
from __future__ import annotations

import hmac
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import __version__

from .business import check_business
from .codec import run_codec
from .email_check import check_email
from .jwt_tool import analyse_jwt
from .pentester import (fingerprint, http_deep_check, parse_ports,
                        scan_ports, takeover_hint, tls_deep_check)
from .hash_id import identify_hash
from .logo import favicon_link, logo_img
from .network import lookup_domain, lookup_ip
from .password import check_password
from .phone import parse_phone
from .posture import check_website
from .subdomains import discover_subdomains
from .url_check import check_url
from .username import check_username

MAX_BODY = 8192

# Per-process fallback token; make_server() gives each server its own.
SESSION_TOKEN = secrets.token_urlsafe(32)
TOKEN_PLACEHOLDER = "__ATTO_SESSION_TOKEN__"
TOKEN_HEADER = "X-Toolkit-Token"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; "
        "script-src 'unsafe-inline'; connect-src 'self'; "
        "img-src data:; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


def _hostname(host_header: str | None) -> str | None:
    """Hostname part of a Host header value, lower-cased, or None."""
    if not host_header:
        return None
    try:
        return urlparse(f"//{host_header.strip()}").hostname
    except ValueError:
        return None


def host_allowed(host_header: str | None,
                 bound_host: str | None = None) -> bool:
    """True only for localhost Host headers (plus an explicitly bound host).

    This is the DNS-rebinding defence: a rebinding domain resolves to
    127.0.0.1 but still sends its own name in Host, so it is rejected.
    """
    name = _hostname(host_header)
    if name is None:
        return False
    if name in LOCAL_HOSTS:
        return True
    # If the operator explicitly bound a specific non-wildcard address
    # (for example a LAN IP), that exact host is allowed too.
    if bound_host and bound_host not in ("0.0.0.0", "::"):
        return name == bound_host.strip().lower().strip("[]")
    return False


def origin_allowed(origin: str | None, host_header: str | None) -> bool:
    """True when Origin is absent or exactly same-origin with Host."""
    if not origin:
        return True
    try:
        parsed = urlparse(origin.strip())
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return parsed.netloc.lower() == (host_header or "").strip().lower()


def validate_request(headers, bound_host: str | None = None,
                     token: str = SESSION_TOKEN,
                     require_token: bool = True,
                     require_json: bool = True):
    """Validate an API request. Returns None if OK, else (status, payload).

    `headers` is any mapping with .get(), e.g. http.client.HTTPMessage
    or a plain dict (keys are matched case-insensitively for dicts).
    """
    def get(name):
        value = headers.get(name)
        if value is None and isinstance(headers, dict):
            for key, val in headers.items():
                if key.lower() == name.lower():
                    return val
        return value

    host = get("Host")
    if not host_allowed(host, bound_host):
        return 403, {"error": "Forbidden host."}
    if not origin_allowed(get("Origin"), host):
        return 403, {"error": "Cross-origin requests are not allowed."}
    if require_json:
        content_type = (get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type != "application/json":
            return 415, {"error": "Content-Type must be application/json."}
    if require_token:
        supplied = get(TOKEN_HEADER) or ""
        if not hmac.compare_digest(str(supplied), token):
            return 403, {"error": "Missing or invalid session token. "
                                  "Reload the toolkit page and retry."}
    return None


def render_page(token: str = SESSION_TOKEN) -> bytes:
    """The UI page with this server's session token embedded."""
    page = (PAGE.replace(TOKEN_PLACEHOLDER, token)
            .replace("__ATTO_FAVICON_LINK__", favicon_link())
            .replace("__ATTO_LOGO_IMG__", logo_img()))
    return page.encode("utf-8")

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Atto Shohoj OSINT Toolkit</title>
__ATTO_FAVICON_LINK__
<style>
  :root { --bg:#0b0f1a; --panel:#131a2e; --panel2:#0f1626; --line:#263354;
          --text:#eef2ff; --muted:#a7b3d1; --accent:#8b5cf6; --accent2:#22d3ee;
          --good:#34d399; --bad:#f87171; --warn:#fbbf24; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",Roboto,
         "Noto Sans Bengali",sans-serif; color:var(--text); min-height:100vh;
         background:radial-gradient(1000px 500px at 80% -10%,#2b1a5e 0%,transparent 60%),
                    radial-gradient(800px 400px at 0% 0%,#083344 0%,transparent 55%),var(--bg); }
  .wrap { max-width:920px; margin:0 auto; padding:30px 18px 56px; }
  .brand { display:flex; align-items:center; gap:14px; }
  .logo { width:56px; height:56px; border-radius:15px; display:grid; place-items:center;
          flex:none; background:#fff; padding:5px;
          box-shadow:0 0 0 1px var(--line); }
  .logo-img { width:100%; height:100%; object-fit:contain; display:block; }
  h1 { margin:0; font-size:25px; }
  .sub { color:var(--muted); margin-top:2px; font-size:14px; }
  .lang { margin-left:auto; display:flex; gap:6px; }
  .lang button { padding:7px 14px; border-radius:999px; border:1px solid var(--line);
                 background:var(--panel2); color:var(--muted); cursor:pointer; }
  .lang button.active { background:linear-gradient(135deg,var(--accent),#6d28d9);
                        color:#fff; border-color:transparent; font-weight:700; }
  .notice { margin:20px 0; padding:12px 16px; border:1px solid #57451a;
            background:#241c07; color:#fde68a; border-radius:12px; font-size:14px;
            line-height:1.55; }
  .tabs { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }
  .tab { padding:8px 14px; border-radius:999px; border:1px solid var(--line);
         background:var(--panel2); color:var(--muted); cursor:pointer; font-size:13.5px; }
  .tab.active { background:linear-gradient(135deg,var(--accent),#6d28d9);
                color:#fff; border-color:transparent; font-weight:600; }
  .panel { background:var(--panel); border:1px solid var(--line);
           border-radius:16px; padding:20px; }
  label { display:block; font-size:13px; color:var(--muted); margin-bottom:8px; }
  .row { display:flex; gap:10px; }
  input[type=text], input[type=password] { flex:1; min-width:0; padding:12px 14px;
          border-radius:10px; border:1px solid var(--line);
          background:var(--panel2); color:var(--text); font-size:15px; }
  input:focus { outline:2px solid var(--accent); border-color:transparent; }
  button.go { padding:12px 22px; border:0; border-radius:10px; cursor:pointer;
              font-weight:700; color:#fff; font-size:15px;
              background:linear-gradient(135deg,var(--accent),var(--accent2)); }
  button.go:disabled { opacity:.55; cursor:wait; }
  .hint { color:var(--muted); font-size:13px; margin-top:10px; line-height:1.55; }
  .opt { display:flex; gap:8px; align-items:flex-start; margin-top:12px;
         font-size:13px; color:var(--muted); line-height:1.5; }
  .opt input { margin-top:2px; }
  #result { margin-top:18px; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  td { padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top;
       word-break:break-word; }
  td.k { color:var(--muted); width:200px; text-transform:capitalize; }
  a { color:var(--accent2); }
  .found,.pass { color:var(--good); font-weight:700; }
  .not_found,.fail { color:var(--bad); font-weight:700; }
  .unknown,.warn { color:var(--warn); font-weight:700; }
  .note { color:var(--muted); font-size:13px; margin-top:10px; line-height:1.55; }
  .err { color:var(--bad); }
  .grade { font-size:44px; font-weight:800; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr));
           gap:14px; margin-top:14px; }
  .card { background:var(--panel2); border:1px solid var(--line);
          border-radius:14px; padding:16px; }
  .card h3 { margin:0 0 10px; font-size:12px; letter-spacing:.14em;
             text-transform:uppercase; color:#d4af37; }
  .card .row2 { padding:8px 0; border-bottom:1px solid var(--line); }
  .card .row2:last-child { border-bottom:0; }
  .person-name { font-size:19px; font-weight:750; }
  .designation { color:var(--accent2); font-weight:650; margin-top:2px; }
  .badge { display:inline-block; padding:2px 9px; border-radius:999px;
           font-size:11px; font-weight:750; text-transform:uppercase; }
  .badge.high { background:rgba(52,211,153,.16); color:var(--good);
                border:1px solid rgba(52,211,153,.45); }
  .badge.medium { background:rgba(251,191,36,.14); color:var(--warn);
                  border:1px solid rgba(251,191,36,.45); }
  .badge.low { background:rgba(248,113,113,.14); color:var(--bad);
               border:1px solid rgba(248,113,113,.45); }
  .src { font-size:12px; color:var(--muted); margin-top:4px; }
  .hero-name { font-size:26px; font-weight:800; margin:4px 0 2px; }
  .downloads { display:none; gap:8px; margin-top:16px; }
  .downloads button { padding:9px 16px; border-radius:10px; cursor:pointer;
    border:1px solid var(--line); background:var(--panel2); color:var(--text); }
  footer { color:var(--muted); font-size:13px; margin-top:26px; text-align:center; }
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">
    <div class="logo">__ATTO_LOGO_IMG__</div>
    <div>
      <h1>ATTO SHOHOJ OSINT Toolkit</h1>
      <div class="sub" id="tagline"></div>
    </div>
    <div class="lang">
      <button id="lang-en" class="active">English</button>
      <button id="lang-bn">বাংলা</button>
    </div>
  </div>
  <div class="notice" id="notice"></div>
  <div class="tabs" id="tabs"></div>
  <div class="panel">
    <label id="label" for="q"></label>
    <div class="row">
      <input id="q" type="text" autocomplete="off" spellcheck="false">
      <button class="go" id="go"></button>
    </div>
    <div id="pentester-controls" style="display:none">
      <div class="row" style="margin-bottom:12px">
        <select id="subtool" style="flex:1;padding:12px;border-radius:10px;
          border:1px solid var(--line);background:var(--panel2);color:var(--text)">
          <option value="scan">Port Scan (top 100)</option>
          <option value="http-deep">HTTP Deep Check</option>
          <option value="jwt">JWT Analyzer</option>
          <option value="codec">Encoder / Decoder</option>
          <option value="takeover">Takeover Hint</option>
          <option value="tls-deep">TLS Deep Check</option>
          <option value="fingerprint">Tech Fingerprint</option>
        </select>
        <select id="codec-op" style="display:none;padding:12px;border-radius:10px;
          border:1px solid var(--line);background:var(--panel2);color:var(--text)">
          <option>base64</option><option>hex</option><option>url</option>
          <option>html</option><option>rot13</option><option>binary</option>
          <option>morse</option>
        </select>
        <label class="opt" id="decode-row" style="display:none;margin-top:0">
          <input type="checkbox" id="decode"> Decode</label>
      </div>
      <label class="opt" style="margin-bottom:12px">
        <input type="checkbox" id="authorized">
        <span id="auth-text"></span>
      </label>
    </div>
    <div class="opt" id="hibp-row" style="display:none">
      <input type="checkbox" id="hibp">
      <span id="hibp-text"></span>
    </div>
    <div class="hint" id="hint"></div>
    <div id="result"></div>
    <div class="downloads" id="downloads">
      <button id="dl-json"></button>
      <button id="dl-html"></button>
    </div>
  </div>
  <footer id="footer"></footer>
</div>
<script>
const SESSION_TOKEN = "__ATTO_SESSION_TOKEN__";
const I18N = {
  en: {
    tagline: "Cyber Security \u2022 Ethical Hacking \u2022 Public-data checks only",
    notice: "<strong>Authorized use only.</strong> Investigate only people, numbers, accounts and systems you own or have a lawful, documented reason to check. Results come from public data and must be verified manually. Searches are not stored.",
    check: "Check", checking: "Checking...",
    dlJson: "Download JSON report", dlHtml: "Download HTML report",
    footer: "Atto Shohoj OSINT Toolkit \u2014 educational, authorized-use research tool.",
    auth: "I confirm I own this target or am contracted/authorized to test it. Scan target and time are logged in the report.",
    hibp: "Also check Have I Been Pwned (optional). Only the first 5 characters of the SHA-1 hash leave this device; your password never does.",
    failed: "Request failed. Is the local server still running?",
    tools: {
      phone: ["Phone", "Phone number", "+8801712345678 or 01712345678",
        "Offline parsing: country, format, line type and prefix-based carrier estimate. No live location or identity lookup."],
      username: ["Username", "Username", "e.g. sifatuzzahan",
        "Checks public profile pages on about 40 sites. A match does not prove the same person owns the account."],
      ip: ["IP", "IP address", "e.g. 8.8.8.8",
        "Reverse DNS plus public RDAP network registration."],
      domain: ["Domain", "Domain", "e.g. example.com",
        "Public DNS records (A, AAAA, MX, NS, TXT, CNAME) plus RDAP registration."],
      email: ["Email", "Email address", "e.g. admin@example.com",
        "Format, MX, SPF and DMARC checks from public DNS. No mail is sent and no mailbox is probed."],
      business: ["Business", "Business domain or URL", "e.g. example.com",
        "Published business contact email, social links and owner name with designation from the site's own public pages (home, contact, about, team, leadership, founder, humans.txt, security.txt, public WordPress author endpoint), each with its source. Personal-looking free-mail is flagged, never treated as a business contact."],
      posture: ["Website Posture", "Your website domain", "e.g. example.com",
        "Security score for a site you own: TLS certificate, HTTPS redirect, security headers, SPF/DMARC/DKIM, security.txt."],
      url: ["URL", "Suspicious link", "e.g. https://example.com/login",
        "Redirect chain, TLS validity and phishing-pattern flags, checked at header level before you open the link."],
      subdomains: ["Subdomains", "Your domain", "e.g. example.com",
        "Authorized use only: finds subdomains of a domain you own via Certificate Transparency and a small wordlist."],
      hash: ["Hash", "Hash value", "paste a hash, e.g. 5d41402abc4b2a76b9719d911017c592",
        "Identifies the likely hash format offline. It never tries to crack it."],
      pentester: ["Pentester", "Target / value",
        "domain, URL, JWT or text depending on the tool below",
        "Pentester Mode: authorized testing only. Port scan and HTTP deep check need the authorization confirmation below. No brute force, no exploits, no payloads."],
      password: ["Password", "Password to analyse", "type a password (analysed offline)",
        "Fully offline strength analysis. The password is not stored or sent anywhere unless you enable the optional breach check below."]
    }
  },
  bn: {
    tagline: "সাইবার সিকিউরিটি \u2022 এথিক্যাল হ্যাকিং \u2022 শুধু পাবলিক ডেটা চেক",
    notice: "<strong>শুধু অনুমোদিত কাজে ব্যবহার করুন।</strong> নিজের বা আইনগতভাবে যাচাই করার অধিকার আছে এমন ব্যক্তি, নম্বর, অ্যাকাউন্ট ও সিস্টেমই শুধু চেক করুন। ফলাফল পাবলিক ডেটা থেকে আসে এবং নিজে যাচাই করে নিতে হবে। সার্চ সংরক্ষণ করা হয় না।",
    check: "চেক করুন", checking: "চেক হচ্ছে...",
    dlJson: "JSON রিপোর্ট ডাউনলোড", dlHtml: "HTML রিপোর্ট ডাউনলোড",
    footer: "Atto Shohoj OSINT Toolkit \u2014 শিক্ষামূলক ও অনুমোদিত কাজের টুল।",
    auth: "আমি নিশ্চিত করছি এই টার্গেট আমার নিজের অথবা টেস্ট করার অনুমতি আমার আছে। স্ক্যানের টার্গেট ও সময় রিপোর্টে লগ হবে।",
    hibp: "Have I Been Pwned-এও চেক করুন (ঐচ্ছিক)। SHA-1 হ্যাশের প্রথম ৫টি অক্ষরই শুধু ডিভাইসের বাইরে যায়; পাসওয়ার্ড কখনোই যায় না।",
    failed: "অনুরোধ ব্যর্থ হয়েছে। লোকাল সার্ভার কি চালু আছে?",
    tools: {
      phone: ["ফোন", "ফোন নম্বর", "+8801712345678 অথবা 01712345678",
        "অফলাইন বিশ্লেষণ: দেশ, ফরম্যাট, লাইনের ধরন ও প্রিফিক্স-ভিত্তিক অপারেটর অনুমান। লাইভ লোকেশন বা পরিচয় দেখা হয় না।"],
      username: ["ইউজারনেম", "ইউজারনেম", "যেমন: sifatuzzahan",
        "প্রায় ৪০টি সাইটে পাবলিক প্রোফাইল আছে কিনা দেখে। মিল পেলেই একই ব্যক্তি প্রমাণ হয় না।"],
      ip: ["আইপি", "আইপি অ্যাড্রেস", "যেমন: 8.8.8.8",
        "Reverse DNS ও পাবলিক RDAP নেটওয়ার্ক রেজিস্ট্রেশন।"],
      domain: ["ডোমেইন", "ডোমেইন", "যেমন: example.com",
        "পাবলিক DNS রেকর্ড (A, AAAA, MX, NS, TXT, CNAME) ও RDAP রেজিস্ট্রেশন।"],
      email: ["ইমেইল", "ইমেইল অ্যাড্রেস", "যেমন: admin@example.com",
        "পাবলিক DNS থেকে ফরম্যাট, MX, SPF ও DMARC চেক। কোনো মেইল পাঠানো হয় না, মেইলবক্সও পরীক্ষা করা হয় না।"],
      business: ["ব্যবসার তথ্য", "ব্যবসার ডোমেইন বা লিংক", "যেমন: example.com",
        "সাইটের নিজের প্রকাশ্য পেজ (হোম, কন্টাক্ট, অ্যাবাউট, টিম, security.txt) থেকে প্রকাশিত ব্যবসার ইমেইল, সোশ্যাল লিংক ও মালিকের নাম-পদবি, প্রতিটার source সহ। ব্যক্তিগত ধরনের ফ্রি-মেইল আলাদা করে flag করা হয়, ব্যবসার যোগাযোগ ধরা হয় না।"],
      posture: ["ওয়েবসাইট সিকিউরিটি", "আপনার ওয়েবসাইটের ডোমেইন", "যেমন: example.com",
        "নিজের সাইটের সিকিউরিটি স্কোর: TLS সার্টিফিকেট, HTTPS রিডাইরেক্ট, সিকিউরিটি হেডার, SPF/DMARC/DKIM, security.txt।"],
      url: ["লিংক চেক", "সন্দেহজনক লিংক", "যেমন: https://example.com/login",
        "লিংক খোলার আগেই রিডাইরেক্ট চেইন, TLS ও ফিশিংয়ের লক্ষণ হেডার পর্যায়ে যাচাই করুন।"],
      subdomains: ["সাবডোমেইন", "আপনার ডোমেইন", "যেমন: example.com",
        "শুধু অনুমোদিত কাজে: নিজের ডোমেইনের সাবডোমেইন খুঁজুন Certificate Transparency ও ছোট ওয়ার্ডলিস্ট দিয়ে।"],
      hash: ["হ্যাশ", "হ্যাশ ভ্যালু", "হ্যাশ পেস্ট করুন",
        "অফলাইনে হ্যাশের সম্ভাব্য ফরম্যাট চেনে। কখনো ক্র্যাক করার চেষ্টা করে না।"],
      pentester: ["পেন্টেস্টার", "টার্গেট / ভ্যালু",
        "টুল অনুযায়ী ডোমেইন, লিংক, JWT বা টেক্সট",
        "পেন্টেস্টার মোড: শুধু অনুমোদিত টেস্টিং। পোর্ট স্ক্যান ও HTTP ডিপ চেকের জন্য নিচের অনুমতি নিশ্চিতকরণ লাগবে। ব্রুট ফোর্স, এক্সপ্লয়েট বা পেলোড নেই।"],
      password: ["পাসওয়ার্ড", "বিশ্লেষণের জন্য পাসওয়ার্ড", "পাসওয়ার্ড লিখুন (অফলাইনে বিশ্লেষণ)",
        "সম্পূর্ণ অফলাইন শক্তি বিশ্লেষণ। নিচের ঐচ্ছিক ব্রিচ চেক চালু না করলে পাসওয়ার্ড কোথাও পাঠানো হয় না।"]
    }
  }
};
const KEYS = Object.keys(I18N.en.tools);
let lang = "en", current = "phone", lastData = null;
const $ = id => document.getElementById(id);
const q = $("q"), go = $("go"), result = $("result");

function buildTabs() {
  $("tabs").innerHTML = "";
  for (const key of KEYS) {
    const b = document.createElement("button");
    b.className = "tab" + (key === current ? " active" : "");
    b.textContent = I18N[lang].tools[key][0];
    b.onclick = () => { current = key; buildTabs(); render(); };
    $("tabs").appendChild(b);
  }
}
function render() {
  const t = I18N[lang], tool = t.tools[current];
  $("tagline").textContent = t.tagline;
  $("notice").innerHTML = t.notice;
  $("label").textContent = tool[1];
  $("hint").textContent = tool[3];
  q.placeholder = tool[2];
  q.type = current === "password" ? "password" : "text";
  q.value = ""; result.innerHTML = ""; lastData = null;
  $("downloads").style.display = "none";
  $("hibp-row").style.display = current === "password" ? "flex" : "none";
  $("pentester-controls").style.display =
    current === "pentester" ? "block" : "none";
  $("auth-text").textContent = t.auth;
  syncPentester();
  $("hibp-text").textContent = t.hibp;
  go.textContent = t.check;
  $("dl-json").textContent = t.dlJson;
  $("dl-html").textContent = t.dlHtml;
  $("footer").textContent = t.footer;
  q.focus();
}
$("lang-en").onclick = () => setLang("en");
$("lang-bn").onclick = () => setLang("bn");
function setLang(next) {
  lang = next;
  $("lang-en").classList.toggle("active", lang === "en");
  $("lang-bn").classList.toggle("active", lang === "bn");
  document.documentElement.lang = lang === "bn" ? "bn" : "en";
  buildTabs(); render();
}
function esc(s) { return String(s).replace(/[&<>"']/g,
  c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function renderValue(v) {
  if (Array.isArray(v)) {
    if (!v.length) return "<em>none</em>";
    if (v.every(x => typeof x !== "object")) return v.map(esc).join("<br>");
    return v.map(x => renderValue(x)).join("<hr style='border-color:var(--line)'>");
  }
  if (v && typeof v === "object") return kvTable(v, []);
  if (typeof v === "boolean") return v ? "yes" : "no";
  return esc(v);
}
function kvTable(obj, skip) {
  let html = "<table>";
  for (const [k, v] of Object.entries(obj)) {
    if (skip.includes(k) || v === null || v === "" ||
        (Array.isArray(v) && !v.length)) continue;
    html += `<tr><td class="k">${esc(k.replaceAll("_"," "))}</td>
             <td>${renderValue(v)}</td></tr>`;
  }
  return html + "</table>";
}
function show(data) {
  lastData = data;
  $("downloads").style.display = "flex";
  if (data.error && !data.results && !data.checks) {
    result.innerHTML = `<p class="err">${esc(data.error)}</p>`; return;
  }
  let html = "";
  if (data.exposure_summary && data.business_emails) {
    const org = data.organization || {};
    const src = u => u ? `<div class="src">Source: <a href="${esc(u)}"
      target="_blank" rel="noopener noreferrer">${esc(u)}</a></div>` : "";
    const emailRows = list => list.length ? list.map(e =>
      `<div class="row2"><strong>${esc(e.email)}</strong>
       <div class="note">${esc(e.category)}</div>${src(e.source)}</div>`).join("")
      : `<p class="note">None published on the pages checked.</p>`;
    const people = (data.people || []).length ? data.people.map(person =>
      `<div class="row2"><span class="person-name">${esc(person.name)}</span>
       <span class="badge ${esc(person.confidence)}">${esc(person.confidence)} confidence</span>
       <div class="designation">${esc(person.designation ||
         "Designation not publicly found")}</div>${src(person.source)}</div>`).join("")
      : `<p class="note">No owner/founder name published on the pages checked.</p>`;
    const socials = (data.social_links || []).length ? data.social_links.map(s =>
      `<div class="row2"><strong>${esc(s.platform)}</strong><br>
       <a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.url)}</a>
       ${src(s.source)}</div>`).join("")
      : `<p class="note">No social profile links published.</p>`;
    const authors = (data.published_authors || []).length ?
      data.published_authors.map(a =>
      `<div class="row2"><span class="person-name">${esc(a.name)}</span>
       <span class="badge ${esc(a.confidence)}">${esc(a.confidence)} confidence</span>
       <div class="note">${esc(a.evidence || "")}${a.matches_published_owner ?
         "; matches a published owner/founder name" :
         "; author only, not assumed to be the owner"}</div>${src(a.source)}</div>`).join("")
      : `<p class="note">No published author found.</p>`;
    let contact = (data.phones || []).map(p =>
      `<div class="row2"><strong>Phone:</strong> ${esc(p.phone)}${src(p.source)}</div>`).join("");
    contact += (data.addresses || []).map(a =>
      `<div class="row2"><strong>Address:</strong> ${esc(a.address)}${src(a.source)}</div>`).join("");
    contact += `<div class="row2"><strong>Contact form:</strong>
      ${data.contact_form && data.contact_form.found ? "yes" : "not found"}</div>`;
    html += `<div class="hero-name">${esc(org.name || data.domain)}</div>
      <div><a href="${esc(data.website)}" target="_blank"
        rel="noopener noreferrer">${esc(data.website)}</a></div>
      <div class="cards">
        <section class="card"><h3>Owner + Designation</h3>${people}</section>
        <section class="card"><h3>Business Emails</h3>${emailRows(data.business_emails)}</section>
        <section class="card"><h3>Social Links</h3>${socials}</section>
        <section class="card"><h3>Phone / Address / Form</h3>${contact}</section>
        <section class="card"><h3>Published Authors</h3>${authors}</section>
        <section class="card"><h3>Flagged Personal-Looking Email</h3>
          ${emailRows(data.personal_looking_emails || [])}</section>
        <section class="card"><h3>Exposure Summary</h3><ul>${
          data.exposure_summary.map(line => `<li>${esc(line)}</li>`).join("")}</ul></section>
      </div>`;
  } else if (data.grade) {
    html += `<p><span class="grade">${esc(data.grade)}</span>
      &nbsp;${data.score}/100 &middot; ${data.summary.pass} pass,
      ${data.summary.warn} warn, ${data.summary.fail} fail</p><table>`;
    for (const c of data.checks) {
      html += `<tr><td class="k">${esc(c.name)}</td>
        <td><span class="${esc(c.status)}">${esc(c.status.toUpperCase())}</span>
        ${esc(c.detail)}${c.fix ? `<div class="note">Fix: ${esc(c.fix)}</div>` : ""}</td></tr>`;
    }
    html += "</table>";
  } else if (data.results) {
    html += `<p><strong>${esc(data.username)}</strong>: ${data.found} found,
      ${data.not_found} not found, ${data.unknown} unknown
      (of ${data.sites_checked} sites)</p><table>`;
    for (const r of data.results) {
      html += `<tr><td class="k">${esc(r.site)}</td>
        <td><span class="${esc(r.status)}">${esc(r.status.replace("_"," "))}</span>
        &nbsp;<a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.url)}</a></td></tr>`;
    }
    html += `</table><p class="note">${esc(data.confidence_note)}</p>`;
  } else if (data.subdomains) {
    html += `<p><strong>${esc(data.domain)}</strong>: ${data.count} subdomains</p><table>`;
    for (const s of data.subdomains) {
      html += `<tr><td class="k">${esc(s.host)}</td>
        <td>${esc(s.ip || "-")} &middot; ${esc(s.source)}</td></tr>`;
    }
    html += "</table>";
  } else {
    html += kvTable(data, ["notes","dns","rdap","checks","chain"]);
    if (data.dns) {
      html += "<table>";
      for (const [type, values] of Object.entries(data.dns))
        for (const v of values)
          html += `<tr><td class="k">${esc(type)}</td><td>${esc(v)}</td></tr>`;
      html += "</table>";
    }
    if (data.chain) {
      html += "<table>";
      for (const hop of data.chain)
        html += `<tr><td class="k">HTTP ${hop.status}</td><td>${esc(hop.url)}</td></tr>`;
      html += "</table>";
    }
    if (data.rdap) {
      html += data.rdap.ok ? "<h3>RDAP</h3>" + kvTable(data.rdap.data, [])
                           : `<p class="note">RDAP: ${esc(data.rdap.error)}</p>`;
    }
  }
  for (const finding of data.findings || [])
    html += `<p class="note"><span class="warn">Finding:</span> ${esc(finding)}</p>`;
  for (const w of data.warnings || [])
    html += `<p class="note"><span class="warn">Warning:</span> ${esc(w)}</p>`;
  for (const flag of data.risk_flags || data.suspicious_flags || [])
    html += `<p class="note"><span class="warn">Flag:</span> ${esc(flag)}</p>`;
  for (const note of data.notes || [])
    html += `<p class="note">${esc(note)}</p>`;
  result.innerHTML = html;
}
async function run() {
  const value = q.value.trim();
  if (!value) return;
  go.disabled = true;
  result.innerHTML = `<p class="note">${esc(I18N[lang].checking)}</p>`;
  try {
    const res = await fetch("/api/" + current, {
      method: "POST", headers: {"Content-Type": "application/json",
        "X-Toolkit-Token": SESSION_TOKEN},
      body: JSON.stringify({value, hibp: $("hibp").checked,
        subtool: $("subtool").value, authorized: $("authorized").checked,
        operation: $("codec-op").value, decode: $("decode").checked})});
    show(await res.json());
  } catch (e) {
    result.innerHTML = `<p class="err">${esc(I18N[lang].failed)}</p>`;
  } finally { go.disabled = false; }
}
function download(name, content, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([content], {type}));
  a.download = name; a.click(); URL.revokeObjectURL(a.href);
}
$("dl-json").onclick = () => lastData && download(
  `atto-shohoj-${current}-report.json`,
  JSON.stringify({tool:"Atto Shohoj OSINT Toolkit", check:current,
                  result:lastData}, null, 2), "application/json");
$("dl-html").onclick = () => lastData && download(
  `atto-shohoj-${current}-report.html`,
  `<!DOCTYPE html><html><head><meta charset="utf-8">
   <title>Atto Shohoj ${current} report</title>
   <style>body{font-family:system-ui;background:#0b0f1a;color:#eef2ff;
   padding:32px}pre{white-space:pre-wrap;background:#131a2e;padding:20px;
   border-radius:14px;border:1px solid #263354}</style></head><body>
   <div style="display:flex;gap:14px;align-items:center">
   <div style="width:56px;height:56px;border-radius:15px;background:#fff;
   padding:5px;box-sizing:border-box"><img alt="Atto Shohoj logo"
   style="width:100%;height:100%;object-fit:contain"
   src="${document.querySelector(".logo-img").src}"></div>
   <h1>ATTO SHOHOJ OSINT Toolkit</h1></div><h2>${current} report</h2>
   <pre>${esc(JSON.stringify(lastData, null, 2))}</pre>
   <p>Authorized-use report. Public data only; verify manually.</p>
   </body></html>`, "text/html");
function syncPentester() {
  const isCodec = $("subtool").value === "codec";
  $("codec-op").style.display = isCodec ? "block" : "none";
  $("decode-row").style.display = isCodec ? "flex" : "none";
}
$("subtool").onchange = syncPentester;
go.onclick = run;
q.addEventListener("keydown", e => { if (e.key === "Enter") run(); });
buildTabs(); render();
</script>
</body>
</html>
"""


PENTESTER_AUTH_REQUIRED = {"scan", "http-deep"}


def handle_pentester(subtool: str, value: str, authorized: bool = False,
                     operation: str = "base64", decode: bool = False,
                     ports: str = "top100") -> tuple[int, dict]:
    if subtool in PENTESTER_AUTH_REQUIRED and not authorized:
        return 403, {"error": "Pentester Mode: confirm authorization first. "
                              "Only test systems you own or are contracted "
                              "to assess."}
    try:
        if subtool == "scan":
            return 200, scan_ports(value, parse_ports(ports),
                                   authorized=authorized)
        if subtool == "http-deep":
            return 200, http_deep_check(value, authorized=authorized)
        if subtool == "jwt":
            return 200, analyse_jwt(value)
        if subtool == "codec":
            return 200, run_codec(operation, value, decode=decode)
        if subtool == "takeover":
            return 200, takeover_hint(value)
        if subtool == "tls-deep":
            return 200, tls_deep_check(value)
        if subtool == "fingerprint":
            return 200, fingerprint(value)
    except (ValueError, PermissionError) as exc:
        return 400, {"error": str(exc)}
    return 404, {"error": "Unknown pentester tool."}


def handle_check(tool: str, value: str, hibp: bool = False) -> tuple[int, dict]:
    """Run one check. Returns (http_status, payload). Pure, for testing."""
    value = (value or "").strip()
    if not value:
        return 400, {"error": "Please enter a value to check."}
    if len(value) > 512:
        return 400, {"error": "Input is too long."}
    try:
        if tool == "phone":
            return 200, parse_phone(value).to_dict()
        if tool == "username":
            return 200, check_username(value)
        if tool == "ip":
            return 200, lookup_ip(value)
        if tool == "domain":
            return 200, lookup_domain(value)
        if tool == "email":
            return 200, check_email(value)
        if tool == "business":
            return 200, check_business(value)
        if tool == "posture":
            return 200, check_website(value)
        if tool == "url":
            return 200, check_url(value)
        if tool == "subdomains":
            return 200, discover_subdomains(value)
        if tool == "hash":
            return 200, identify_hash(value)
        if tool == "password":
            return 200, check_password(value, use_hibp=bool(hibp))
    except ValueError as exc:
        return 400, {"error": str(exc)}
    return 404, {"error": "Unknown tool."}



class ToolkitServer(ThreadingHTTPServer):
    """Threading server carrying its own per-session API token."""

    daemon_threads = True

    def __init__(self, server_address, handler_class, token=None):
        self.session_token = token or secrets.token_urlsafe(32)
        super().__init__(server_address, handler_class)


class Handler(BaseHTTPRequestHandler):
    server_version = f"AttoShohojOSINT/{__version__}"
    sys_version = ""

    def log_message(self, *_args):  # keep searches out of logs
        pass

    @property
    def _token(self) -> str:
        return getattr(self.server, "session_token", SESSION_TOKEN)

    @property
    def _bound_host(self) -> str:
        return str(self.server.server_address[0])

    def _security_headers(self) -> None:
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, data: dict) -> None:
        self._send(status, json.dumps(data).encode("utf-8"),
                   "application/json")

    def _check_host_origin(self) -> bool:
        """Host + Origin gate for page/health requests."""
        problem = validate_request(self.headers, self._bound_host,
                                   token=self._token,
                                   require_token=False,
                                   require_json=False)
        if problem is not None:
            status, data = problem
            self._send_json(status, data)
            return False
        return True

    def do_GET(self) -> None:
        if not self._check_host_origin():
            return
        if self.path in ("/", "/index.html"):
            self._send(200, render_page(self._token),
                       "text/html; charset=utf-8")
        elif self.path == "/health":
            self._send(200, b'{"ok": true}', "application/json")
        else:
            self._send_json(404, {"error": "Not found."})

    def do_HEAD(self) -> None:
        if not host_allowed(self.headers.get("Host"), self._bound_host):
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self._security_headers()
            self.end_headers()
            return
        if self.path in ("/", "/index.html", "/health"):
            body = (render_page(self._token) if self.path != "/health"
                    else b"{}")
            self.send_response(200)
            self.send_header("Content-Type",
                             "text/html; charset=utf-8"
                             if self.path != "/health"
                             else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self._security_headers()
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self._security_headers()
            self.end_headers()

    def do_POST(self) -> None:
        if not self.path.startswith("/api/"):
            self._send_json(404, {"error": "Not found."})
            return
        problem = validate_request(self.headers, self._bound_host,
                                   token=self._token)
        if problem is not None:
            status, data = problem
            self._send_json(status, data)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self._send_json(400, {"error": "Bad request body."})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"error": "Body must be JSON."})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "Body must be a JSON object."})
            return
        tool = self.path[len("/api/"):]
        if tool == "pentester":
            value = str(payload.get("value", "")).strip()
            if not value:
                status, data = 400, {"error": "Please enter a value."}
            else:
                status, data = handle_pentester(
                    str(payload.get("subtool", "")), value,
                    authorized=bool(payload.get("authorized")),
                    operation=str(payload.get("operation", "base64")),
                    decode=bool(payload.get("decode")),
                    ports=str(payload.get("ports", "top100")))
        else:
            status, data = handle_check(tool,
                                        str(payload.get("value", "")),
                                        hibp=bool(payload.get("hibp")))
        self._send_json(status, data)


def make_server(host: str = "127.0.0.1", port: int = 8765,
                token: str | None = None) -> ToolkitServer:
    return ToolkitServer((host, port), Handler, token=token)


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = make_server(host, port)
    print(f"Atto Shohoj OSINT Toolkit web UI: http://{host}:{port}/")
    print("Authorized use only. Searches are not stored. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
