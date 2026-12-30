"""Scan/fix report generator (v3.0) — Markdown, JSON, HTML and PDF exports (with Unicode font support)."""
from __future__ import annotations

import html as html_mod
import json
import os
import platform
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from .config import APP_NAME, reports_dir
from .scanner import SEVERITY_ORDER

SEV_HEX = {"critical": "#d9534f", "high": "#d9534f", "medium": "#f0ad4e",
           "low": "#5bc0de", "info": "#9aa0a6"}


def default_reports_dir() -> Path:
    return reports_dir()


def _esc(s: str) -> str:
    return html_mod.escape(str(s))


def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|")


def _base_payload(scan_result, actions, quarantine_entries) -> dict:
    counts = scan_result.counts_by_severity()
    return {
        "app": APP_NAME,
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "machine": platform.node(),
        "platform": platform.platform(),
        "target": scan_result.target,
        "deep": bool(getattr(scan_result, "deep", False)),
        "cancelled": bool(getattr(scan_result, "cancelled", False)),
        "duration_s": float(getattr(scan_result, "duration_s", 0.0)),
        "files_scanned": scan_result.files_scanned,
        "counts_by_severity": counts,
        "findings": [asdict(f) for f in scan_result.findings],
        "actions": list(actions),
        "quarantine_entries": [asdict(e) for e in quarantine_entries],
        "errors": list(scan_result.errors),
    }


# ---------------------------------------------------------------- markdown + json
def generate_report(scan_result, actions=(), quarantine_entries=(), out_dir=None) -> tuple[Path, Path]:
    out = Path(out_dir) if out_dir else default_reports_dir()
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    md_path = out / f"USBFixator_report_{ts}.md"
    json_path = out / f"USBFixator_report_{ts}.json"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    counts = scan_result.counts_by_severity()
    summary = " | ".join(f"{s}: {counts.get(s, 0)}" for s in
                         ("critical", "high", "medium", "low", "info") if counts.get(s, 0))
    dur = getattr(scan_result, "duration_s", 0.0)
    cancelled = " (cancelled)" if getattr(scan_result, "cancelled", False) else ""

    lines = [
        f"# {APP_NAME} — scan report",
        "",
        f"- **Generated:** {now}",
        f"- **Machine:** {platform.node()} ({platform.system()} {platform.release()})",
        f"- **Target scanned:** `{scan_result.target}`",
        f"- **Mode:** {'DEEP SCAN' if getattr(scan_result, 'deep', False) else 'Quick scan'}{cancelled}",
        f"- **Duration:** {dur:.2f}s",
        f"- **Files scanned:** {scan_result.files_scanned}",
        f"- **Errors:** {len(scan_result.errors)}",
        f"- **Findings:** {len(scan_result.findings)}  ({summary or 'none'})",
        "",
        "## Findings",
        "",
    ]
    if scan_result.findings:
        lines.append("| Severity | Category | Path | SHA-256 | Detail | Action |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in sorted(scan_result.findings, key=lambda x: -SEVERITY_ORDER.get(x.severity, 0)):
            h = (getattr(f, "sha256", "") or "")[:12]
            lines.append(f"| {f.severity} | {f.category} | `{_md_escape(f.path)}` | "
                         f"`{h or '-'}` | {_md_escape(f.detail)} | {f.action or '-'} |")
    else:
        lines.append("_Nothing found — the target looks clean._")
    lines += ["", "## Actions performed", ""]
    if actions:
        for a in actions:
            lines.append(f"- **{a['status']}** — {a['action']} `{_md_escape(a['path'])}`"
                         + (f": {a['message']}" if a.get("message") else ""))
    else:
        lines.append("_No cleaning actions were performed in this run._")

    if quarantine_entries:
        lines += ["", "## Quarantine entries created", ""]
        for e in quarantine_entries:
            lines.append(f"- `{e.id}` — {_md_escape(e.original_path)} ({e.category}, "
                         f"sha256 `{e.sha256[:16]}...`)")

    if scan_result.errors:
        lines += ["", "## Errors", ""]
        for e in scan_result.errors:
            lines.append(f"- {_md_escape(str(e))}")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    payload = _base_payload(scan_result, actions, quarantine_entries)
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return md_path, json_path


# ---------------------------------------------------------------- html
def generate_html_report(scan_result, actions=(), quarantine_entries=(), out_dir=None) -> Path:
    out = Path(out_dir) if out_dir else default_reports_dir()
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = out / f"USBFixator_report_{ts}.html"
    counts = scan_result.counts_by_severity()
    mode = "DEEP SCAN" if getattr(scan_result, "deep", False) else "Quick scan"
    if getattr(scan_result, "cancelled", False):
        mode += " (cancelled)"
    dur = getattr(scan_result, "duration_s", 0.0)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    rows = "".join(
        f"<tr><td><span class='sev' style='background:{SEV_HEX.get(f.severity, '#666')}'>"
        f"{_esc(f.severity)}</span></td><td>{_esc(f.category)}</td>"
        f"<td class='mono'>{_esc(f.path)}</td>"
        f"<td class='mono'>{_esc((getattr(f, 'sha256', '') or '')[:16] or '-')}</td>"
        f"<td>{_esc(f.detail)}</td><td>{_esc(f.action or '-')}</td></tr>"
        for f in sorted(scan_result.findings, key=lambda x: -SEVERITY_ORDER.get(x.severity, 0)))
    act_rows = "".join(
        f"<tr><td>{_esc(a['status'])}</td><td>{_esc(a['action'])}</td>"
        f"<td class='mono'>{_esc(a['path'])}</td><td>{_esc(a.get('message', ''))}</td></tr>"
        for a in actions) or "<tr><td colspan='4' class='muted'>No cleaning actions in this run</td></tr>"
    q_rows = "".join(
        f"<tr><td class='mono'>{_esc(e.id)}</td><td>{_esc(e.timestamp)}</td>"
        f"<td class='mono'>{_esc(e.original_path)}</td><td>{_esc(e.category)}</td>"
        f"<td class='mono'>{_esc(e.sha256[:16])}…</td></tr>"
        for e in quarantine_entries) or "<tr><td colspan='5' class='muted'>Empty</td></tr>"
    err_rows = "".join(f"<tr><td class='mono'>{_esc(e)}</td></tr>" for e in scan_result.errors) \
        or "<tr><td class='muted'>None</td></tr>"

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{APP_NAME} — scan report</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background:#12141a; color:#e6e7ea;
         margin:0; padding:24px; }}
  .card {{ max-width: 1180px; margin: 0 auto; background:#1b1e25; border:1px solid #2a2f37;
          border-radius:10px; padding:24px; }}
  h1 {{ font-size: 22px; margin: 0 0 4px; }} .sub {{ color:#9aa0a6; font-size:13px; }}
  .meta {{ display:flex; flex-wrap:wrap; gap:10px; margin:16px 0; }}
  .pill {{ background:#22262d; border:1px solid #2a2f37; border-radius:20px;
          padding:6px 14px; font-size:13px; }}
  .pill b {{ color:#00c896; }}
  .pill.crit b {{ color:#ff5c5c; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; margin:12px 0 22px; }}
  th, td {{ border:1px solid #2a2f37; padding:7px 9px; text-align:left; vertical-align:top; }}
  th {{ background:#242830; }}
  tr:nth-child(even) td {{ background:#20242b; }}
  .mono {{ font-family: Consolas, monospace; font-size:12px; word-break:break-all; }}
  .sev {{ color:#fff; border-radius:4px; padding:2px 8px; font-size:11px; font-weight:600; }}
  .muted {{ color:#9aa0a6; }}
  h2 {{ font-size:16px; margin:18px 0 4px; }}
</style></head><body><div class="card">
<h1>🛡 {APP_NAME} — scan report</h1>
<div class="sub">{_esc(now)} · {_esc(platform.node())} · {_esc(platform.platform())}</div>
<div class="meta">
  <span class="pill">Target: <b>{_esc(scan_result.target)}</b></span>
  <span class="pill">Mode: <b>{mode}</b></span>
  <span class="pill">Duration: <b>{dur:.2f}s</b></span>
  <span class="pill">Files: <b>{scan_result.files_scanned}</b></span>
  <span class="pill">Findings: <b>{len(scan_result.findings)}</b></span>
  <span class="pill crit">Critical: <b>{counts.get('critical', 0)}</b></span>
  <span class="pill crit">High: <b>{counts.get('high', 0)}</b></span>
  <span class="pill">Medium: <b>{counts.get('medium', 0)}</b></span>
  <span class="pill">Low: <b>{counts.get('low', 0)}</b></span>
</div>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Category</th><th>Path</th><th>SHA-256</th><th>Detail</th><th>Action</th></tr>
{rows or "<tr><td colspan='6' class='muted'>Nothing found — the target looks clean</td></tr>"}</table>
<h2>Actions performed</h2>
<table><tr><th>Status</th><th>Action</th><th>Path</th><th>Message</th></tr>{act_rows}</table>
<h2>Quarantine entries</h2>
<table><tr><th>ID</th><th>Date</th><th>Original path</th><th>Category</th><th>SHA-256</th></tr>{q_rows}</table>
<h2>Errors</h2>
<table>{err_rows}</table>
<div class="sub">Quarantine-first: nothing is deleted without explicit confirmation; quarantined
files can be restored at any time.</div>
</div></body></html>"""
    path.write_text(doc, encoding="utf-8")
    return path


# ---------------------------------------------------------------- pdf
_PDF_CHARS = {"\u2014": "-", "\u2013": "-", "\u2018": "'", "\u2019": "'",
              "\u201c": '"', "\u201d": '"', "\u2026": "...", "\u00a0": " ",
              "\u2192": "->", "\u00b7": "-", "\u2022": "*", "\u00d7": "x"}


def _pdf_safe(s) -> str:
    """PDF core fonts (Helvetica) only support latin-1 — normalize typography."""
    s = str(s)
    for k, v in _PDF_CHARS.items():
        s = s.replace(k, v)
    return s.encode("latin-1", "replace").decode("latin-1")


def _find_unicode_font() -> str | None:
    """Find a system TTF font supporting Unicode (including Arabic/French/Darija) for PDF export."""
    candidates = [
        # Windows
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "arial.ttf"),
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "segoeui.ttf"),
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "tahoma.ttf"),
        # Linux
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        # macOS
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/Library/Fonts/Arial.ttf",
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return None


def generate_pdf_report(scan_result, actions=(), quarantine_entries=(), out_dir=None) -> Path:
    """PDF via fpdf2 (pip install fpdf2). Uses Unicode TTF if installed on the system."""
    try:
        from fpdf import FPDF
    except ImportError as e:
        raise ImportError("PDF export needs the 'fpdf2' package — install it with: "
                          "pip install fpdf2") from e

    out = Path(out_dir) if out_dir else default_reports_dir()
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = out / f"USBFixator_report_{ts}.pdf"
    counts = scan_result.counts_by_severity()
    mode = "DEEP SCAN" if getattr(scan_result, "deep", False) else "Quick scan"
    if getattr(scan_result, "cancelled", False):
        mode += " (cancelled)"
    dur = getattr(scan_result, "duration_s", 0.0)

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    font_path = _find_unicode_font()
    use_unicode = False
    font_name = "Helvetica"
    if font_path:
        try:
            pdf.add_font("UniSans", "", font_path)
            pdf.add_font("UniSans", "B", font_path)
            font_name = "UniSans"
            use_unicode = True
        except Exception:
            use_unicode = False

    fmt = (lambda s: str(s)) if use_unicode else _pdf_safe

    pdf.set_font(font_name, "B", 18)
    pdf.set_text_color(20, 40, 80)
    pdf.cell(0, 10, fmt(f"{APP_NAME} - Scan Report"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font(font_name, "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 6, fmt(f"Generated: {datetime.now():%Y-%m-%d %H:%M:%S}   "
                       f"Machine: {platform.node()}"), new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 6, fmt(f"Platform: {platform.platform()}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)
    pdf.set_text_color(0, 0, 0)
    pdf.set_font(font_name, "", 10)
    for label, value in (
        ("Target", scan_result.target),
        ("Mode", f"{mode}  ({dur:.2f}s)"),
        ("Files scanned", str(scan_result.files_scanned)),
        ("Findings", str(len(scan_result.findings))),
        ("Critical / High / Medium / Low",
         f"{counts.get('critical', 0)} / {counts.get('high', 0)} / "
         f"{counts.get('medium', 0)} / {counts.get('low', 0)}"),
    ):
        pdf.multi_cell(0, 6, fmt(f"{label}: {value}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    def section(title):
        pdf.set_font(font_name, "B", 13)
        pdf.set_text_color(20, 40, 80)
        pdf.cell(0, 8, fmt(title), new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(0, 0, 0)
        pdf.set_font(font_name, "", 9)

    section("Findings")
    if scan_result.findings:
        for f in sorted(scan_result.findings, key=lambda x: -SEVERITY_ORDER.get(x.severity, 0)):
            h = (getattr(f, "sha256", "") or "")[:12]
            h_txt = f"  [sha256: {h}]" if h else ""
            pdf.multi_cell(0, 5,
                           fmt(f"[{f.severity.upper()}] ({f.category}) {f.path}\n"
                               f"    {f.detail}{h_txt}  [action: {f.action or '-'}]"),
                           fill=False, new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.multi_cell(0, 5, "Nothing found - the target looks clean.",
                       new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    section("Actions performed")
    if actions:
        for a in actions:
            pdf.multi_cell(0, 5, fmt(f"{a['status']} - {a['action']} {a['path']}"
                                     + (f" ({a['message']})" if a.get("message") else "")),
                           new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.multi_cell(0, 5, "No cleaning actions in this run.", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    section("Quarantine entries")
    if quarantine_entries:
        for e in quarantine_entries:
            pdf.multi_cell(0, 5, fmt(f"{e.id}  {e.timestamp}  {e.original_path} "
                                     f"({e.category}, sha256 {e.sha256[:16]}...)"),
                           new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.multi_cell(0, 5, "Empty.", new_x="LMARGIN", new_y="NEXT")

    if scan_result.errors:
        section("Errors")
        for e in scan_result.errors[:50]:
            pdf.multi_cell(0, 5, fmt(e), new_x="LMARGIN", new_y="NEXT")

    pdf.output(str(path))
    return path


def export_report(scan_result, actions=(), quarantine_entries=(), fmt: str = "html",
                  out_dir=None) -> list[Path]:
    """fmt: 'md' | 'html' | 'pdf' | 'all' — returns the list of files written."""
    fmt = (fmt or "html").lower()
    out: list[Path] = []
    if fmt in ("md", "all"):
        md, js = generate_report(scan_result, actions, quarantine_entries, out_dir)
        out += [md, js]
    if fmt in ("html", "all"):
        out.append(generate_html_report(scan_result, actions, quarantine_entries, out_dir))
    if fmt in ("pdf", "all"):
        out.append(generate_pdf_report(scan_result, actions, quarantine_entries, out_dir))
    return out
