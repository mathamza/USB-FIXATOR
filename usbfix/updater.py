"""Signature updater (v3.0) — merges extra hashes/rules into a persistent user DB.
Always writes to config.user_signatures_file() (safe inside frozen PyInstaller .exe builds).
Sources: a local JSON file or an http(s) URL. Validates JSON and regexes before saving."""
from __future__ import annotations

import json
import os
import re
import shutil
import time
import urllib.request
from pathlib import Path

from .config import user_signatures_file
from .signatures import bundled_signature_path, default_signature_path


def _fetch(source: str) -> str:
    if source.lower().startswith(("http://", "https://")):
        req = urllib.request.Request(source, headers={"User-Agent": "USB-Fixator/3.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read().decode("utf-8", "replace")
    return Path(source).read_text(encoding="utf-8")


def _valid_regex(pattern: str) -> bool:
    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


def _merge(dst: dict, src: dict) -> dict:
    """Merge src into dst with validation. Returns counters of what was added."""
    if not isinstance(src, dict):
        raise ValueError("Signature source must be a JSON object.")
    n_hash = n_file = n_auto = skipped = 0
    hashes = dst.setdefault("hashes", {})
    for k, v in (src.get("hashes") or {}).items():
        k = str(k).strip().lower()
        if len(k) != 64 or any(c not in "0123456789abcdef" for c in k):
            skipped += 1
            continue
        if k not in hashes:
            hashes[k] = v if isinstance(v, dict) else {"name": str(v), "severity": "high"}
            n_hash += 1
    seen_file = {r.get("pattern") for r in dst.get("filenames", []) if isinstance(r, dict)}
    for r in src.get("filenames") or []:
        if isinstance(r, dict) and r.get("pattern"):
            pat = str(r["pattern"])
            if not _valid_regex(pat):
                skipped += 1
                continue
            if pat not in seen_file:
                dst.setdefault("filenames", []).append(r)
                seen_file.add(pat)
                n_file += 1
    seen_auto = {r.get("pattern") for r in dst.get("autorun_patterns", []) if isinstance(r, dict)}
    for r in src.get("autorun_patterns") or []:
        if isinstance(r, dict) and r.get("pattern"):
            pat = str(r["pattern"])
            if not _valid_regex(pat):
                skipped += 1
                continue
            if pat not in seen_auto:
                dst.setdefault("autorun_patterns", []).append(r)
                seen_auto.add(pat)
                n_auto += 1
    exts = {str(e).lower() for e in (dst.get("risky_extensions") or [])}
    exts |= {str(e).lower() for e in (src.get("risky_extensions") or []) if str(e).startswith(".")}
    dst["risky_extensions"] = sorted(exts)
    return {
        "added_hashes": n_hash,
        "added_filename_rules": n_file,
        "added_autorun_rules": n_auto,
        "skipped_invalid": skipped,
    }


def update_signatures(source: str | None = None, log=None, target_path: Path | None = None) -> dict:
    """Update the persistent user signature DB.
    source = local JSON path or http(s) URL (None = refresh metadata + backup)."""
    log = log or (lambda *_: None)
    dest = Path(target_path) if target_path else user_signatures_file()
    base_src = dest if dest.exists() else default_signature_path()
    if not base_src.exists():
        base_src = bundled_signature_path()
    data = json.loads(base_src.read_text(encoding="utf-8"))
    data.setdefault("version", 1)

    summary = {
        "path": str(dest),
        "source": source or "(none — refresh only)",
        "added_hashes": 0,
        "added_filename_rules": 0,
        "added_autorun_rules": 0,
        "skipped_invalid": 0,
        "backup": "",
    }
    if source:
        raw = _fetch(source)
        src = json.loads(raw)
        summary.update(_merge(data, src))
        log(f"signatures: +{summary['added_hashes']} hash(es), "
            f"+{summary['added_filename_rules']} filename rule(s), "
            f"+{summary['added_autorun_rules']} autorun rule(s)"
            + (f" ({summary['skipped_invalid']} invalid skipped)"
               if summary["skipped_invalid"] else ""))

    dest.parent.mkdir(parents=True, exist_ok=True)
    backup = dest.with_suffix(".json.bak")
    if dest.exists():
        shutil.copy2(dest, backup)
        summary["backup"] = str(backup)
    data["version"] = int(data.get("version", 1)) + 1
    data["updated"] = time.strftime("%Y-%m-%d")
    tmp = dest.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, dest)
    summary["version"] = data["version"]
    log(f"signatures: now v{data['version']} ({data['updated']}) — "
        f"{len(data.get('hashes', {}))} hashes stored at {dest}")
    return summary
