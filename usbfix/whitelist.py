"""Whitelist (v3.0) — SHA-256 hashes and exact paths the user trusts.
Stores added timestamps and optional notes. Whitelisted items are never flagged."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .config import whitelist_file


class Whitelist:
    def __init__(self, path=None):
        self.path = Path(path) if path else whitelist_file()
        self._data: dict = {"hashes": [], "paths": [], "meta": {}}
        self._load()

    # ---- persistence -------------------------------------------------------
    def _load(self) -> None:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._data["hashes"] = [str(h).lower() for h in data.get("hashes", [])]
                    self._data["paths"] = [str(p) for p in data.get("paths", [])]
                    meta = data.get("meta", {})
                    self._data["meta"] = meta if isinstance(meta, dict) else {}
            except (json.JSONDecodeError, OSError):
                pass

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)

    # ---- queries -------------------------------------------------------------
    def has_hash(self, sha256: str) -> bool:
        return sha256.lower() in set(self._data["hashes"])

    def has_path(self, path) -> bool:
        p = os.path.normcase(str(Path(path)))
        return p in {os.path.normcase(x) for x in self._data["paths"]}

    # ---- mutations -------------------------------------------------------------
    def add_hash(self, sha256: str, note: str = "", log=None) -> bool:
        h = sha256.strip().lower()
        if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
            raise ValueError("not a valid SHA-256 hash (64 hex chars)")
        if self.has_hash(h):
            return False
        self._data["hashes"].append(h)
        self._data.setdefault("meta", {})[h] = {
            "added": time.strftime("%Y-%m-%d %H:%M:%S"),
            "note": str(note).strip(),
        }
        self._save()
        if log:
            log(f"whitelist: added hash {h[:16]}…")
        return True

    def add_path(self, path, note: str = "", log=None) -> bool:
        p = str(Path(path))
        if self.has_path(p):
            return False
        self._data["paths"].append(p)
        key = os.path.normcase(p)
        self._data.setdefault("meta", {})[key] = {
            "added": time.strftime("%Y-%m-%d %H:%M:%S"),
            "note": str(note).strip(),
        }
        self._save()
        if log:
            log(f"whitelist: added path {p}")
        return True

    def remove(self, value: str, log=None) -> bool:
        """Remove a hash or a path entry by its value."""
        v = value.strip()
        vl = v.lower()
        if vl in self._data["hashes"]:
            self._data["hashes"].remove(vl)
            self._data.get("meta", {}).pop(vl, None)
            self._save()
            if log:
                log(f"whitelist: removed hash {vl[:16]}…")
            return True
        vn = os.path.normcase(v)
        for p in list(self._data["paths"]):
            if os.path.normcase(p) == vn:
                self._data["paths"].remove(p)
                self._data.get("meta", {}).pop(vn, None)
                self._save()
                if log:
                    log(f"whitelist: removed path {p}")
                return True
        return False

    def entries(self) -> dict:
        return {"hashes": list(self._data["hashes"]), "paths": list(self._data["paths"])}

    def list_entries(self) -> list[dict]:
        """Return unified list of hashes and paths with timestamp & note metadata."""
        meta = self._data.get("meta", {})
        out: list[dict] = []
        for h in self._data["hashes"]:
            m = meta.get(h) or {}
            out.append({
                "kind": "hash",
                "value": h,
                "added": m.get("added", "—"),
                "note": m.get("note", ""),
            })
        for p in self._data["paths"]:
            m = meta.get(os.path.normcase(p)) or {}
            out.append({
                "kind": "path",
                "value": p,
                "added": m.get("added", "—"),
                "note": m.get("note", ""),
            })
        return out
