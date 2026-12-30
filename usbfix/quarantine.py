"""Quarantine store (v3.0) — quarantine-first: threats are moved, hashed and recorded.
Nothing is deleted automatically; permanent deletion/purge requires explicit user action."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import quarantine_dir as _cfg_qdir


@dataclass
class QEntry:
    id: str
    timestamp: str
    original_path: str
    stored_name: str
    sha256: str
    size: int
    category: str
    severity: str
    detail: str


def default_quarantine_dir() -> Path:
    return _cfg_qdir()


class Quarantine:
    def __init__(self, store=None):
        self.store = Path(store) if store else default_quarantine_dir()
        self.store.mkdir(parents=True, exist_ok=True)
        self.manifest = self.store / "manifest.jsonl"

    # ---- manifest I/O -----------------------------------------------------
    def _load_entries(self) -> list[QEntry]:
        entries = []
        if self.manifest.exists():
            for line in self.manifest.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    try:
                        entries.append(QEntry(**json.loads(line)))
                    except (json.JSONDecodeError, TypeError):
                        continue
        return entries

    def _write_entries(self, entries: list[QEntry]) -> None:
        self.store.mkdir(parents=True, exist_ok=True)
        tmp = self.manifest.with_suffix(".jsonl.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            for e in entries:
                fh.write(json.dumps(asdict(e), ensure_ascii=False) + "\n")
        os.replace(tmp, self.manifest)

    def _remove_entry(self, eid: str) -> None:
        rest = [e for e in self._load_entries() if e.id != eid]
        self._write_entries(rest)

    def list(self) -> list[QEntry]:
        return self._load_entries()

    def get(self, entry_id: str) -> QEntry | None:
        for e in self._load_entries():
            if e.id == entry_id:
                return e
        return None

    # ---- core operations ----------------------------------------------------
    @staticmethod
    def sha256_file(path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    def quarantine(self, path, category: str = "manual", severity: str = "",
                   detail: str = "") -> QEntry:
        """Move a threat into the quarantine store and record it."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(path)
        digest = self.sha256_file(path)
        eid = uuid.uuid4().hex[:10]
        stored = f"{eid}_{path.name}.qtn"
        dest = self.store / stored
        self.store.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), str(dest))
        entry = QEntry(eid, time.strftime("%Y-%m-%d %H:%M:%S"), str(path),
                       stored, digest, dest.stat().st_size, category, severity, detail)
        with self.manifest.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")
        return entry

    def restore(self, entry_id: str) -> Path:
        """Restore a quarantined item to where it came from."""
        for e in self._load_entries():
            if e.id == entry_id:
                src = self.store / e.stored_name
                if not src.exists():
                    raise FileNotFoundError(f"Quarantined file missing: {src}")
                orig = Path(e.original_path)
                orig.parent.mkdir(parents=True, exist_ok=True)
                if orig.exists():
                    candidate = orig.with_name(orig.name + ".restored")
                    idx = 1
                    while candidate.exists():
                        candidate = orig.with_name(f"{orig.name}.restored.{idx}")
                        idx += 1
                    orig = candidate
                shutil.move(str(src), str(orig))
                self._remove_entry(e.id)
                return orig
        raise KeyError(f"No quarantine entry with id {entry_id!r}")

    def delete(self, entry_id: str) -> QEntry:
        """Permanently delete a single quarantined file (explicit user confirmation required)."""
        entries = self._load_entries()
        target = next((e for e in entries if e.id == entry_id), None)
        if target is None:
            raise KeyError(f"No quarantine entry with id {entry_id!r}")
        src = self.store / target.stored_name
        if src.exists():
            src.unlink()
        self._write_entries([e for e in entries if e.id != entry_id])
        return target

    def purge(self) -> int:
        """Permanently delete ALL quarantined files."""
        entries = self._load_entries()
        count = 0
        for e in entries:
            src = self.store / e.stored_name
            if src.exists():
                try:
                    src.unlink()
                except OSError:
                    continue
            count += 1
        self._write_entries([])
        return count
