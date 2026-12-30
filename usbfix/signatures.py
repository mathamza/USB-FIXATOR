"""Local signature database loader (v3.0 — offline, prefers user-updated DB over bundled)."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from .config import user_signatures_file


def bundled_signature_path() -> Path:
    """Locate the bundled signatures.json (dev checkout first, then PyInstaller bundle)."""
    dev = Path(__file__).resolve().parent.parent / "signatures" / "signatures.json"
    if dev.exists():
        return dev
    if getattr(sys, "frozen", False):
        bases = [
            Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "_MEIPASS", "") else Path(sys.executable).parent,
            Path(sys.executable).parent,
        ]
        for base in bases:
            p = base / "signatures" / "signatures.json"
            if p.exists():
                return p
    return dev


def default_signature_path() -> Path:
    """Return user-updated signatures DB if present and valid, else the bundled DB."""
    user_path = user_signatures_file()
    if user_path.exists():
        try:
            json.loads(user_path.read_text(encoding="utf-8"))
            return user_path
        except (json.JSONDecodeError, OSError):
            pass
    return bundled_signature_path()


class SignatureDB:
    """Compiled local signature database (SHA-256 hashes + filename/autorun rules)."""

    def __init__(self, data: dict, source):
        self.version = data.get("version", 0)
        self.updated = data.get("updated", "")
        self.source = str(source)
        self.hashes = {str(k).lower(): v for k, v in (data.get("hashes") or {}).items()}
        self.filename_rules = []
        self.autorun_rules = []
        self.warnings: list[str] = []
        for r in data.get("filenames") or []:
            if not isinstance(r, dict) or not r.get("pattern"):
                continue
            try:
                self.filename_rules.append((re.compile(r["pattern"], re.IGNORECASE), r))
            except re.error as e:
                self.warnings.append(f"Invalid filename regex {r['pattern']!r}: {e}")
        for r in data.get("autorun_patterns") or []:
            if not isinstance(r, dict) or not r.get("pattern"):
                continue
            try:
                self.autorun_rules.append((re.compile(r["pattern"]), r))
            except re.error as e:
                self.warnings.append(f"Invalid autorun regex {r['pattern']!r}: {e}")
        self.risky_exts = {str(e).lower() for e in (data.get("risky_extensions") or [])}

    @classmethod
    def load_default(cls) -> "SignatureDB":
        return cls.load(default_signature_path())

    @classmethod
    def load(cls, path) -> "SignatureDB":
        path = Path(path)
        return cls(json.loads(path.read_text(encoding="utf-8")), path)

    def match_hash(self, sha256: str):
        return self.hashes.get(sha256.lower())

    def match_filename(self, name: str):
        for rx, rec in self.filename_rules:
            if rx.match(name):
                return rec
        return None

    def match_autorun(self, text: str):
        """Return [(line, rule)] for every autorun.inf line that matches a rule."""
        hits = []
        for line in text.splitlines():
            for rx, rec in self.autorun_rules:
                if rx.search(line):
                    hits.append((line.strip(), rec))
                    break
        return hits
