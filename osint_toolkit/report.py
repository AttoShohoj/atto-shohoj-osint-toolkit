"""Export any check result as JSON or a standalone HTML report."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path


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
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} - Atto Shohoj OSINT Toolkit</title>
<style>
 body {{ font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
        background:#0b0f1a; color:#eef2ff; margin:0; padding:32px 18px; }}
 .wrap {{ max-width:860px; margin:0 auto; }}
 .brand {{ display:flex; gap:14px; align-items:center; margin-bottom:8px; }}
 .logo {{ width:48px; height:48px; border-radius:13px; display:grid;
          place-items:center; font-weight:800; font-size:24px; color:#fff;
          background:linear-gradient(135deg,#8b5cf6,#22d3ee); }}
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
<div class="brand"><div class="logo">A</div><div>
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
