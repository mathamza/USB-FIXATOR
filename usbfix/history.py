"""History — append-only JSONL log of everything the app does (scans, fixes, restores…)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .config import history_file


class History:
    def __init__(self, path=None):
        self.path = Path(path) if path else history_file()

    def add_event(self, kind: str, target: str = "", files: int = 0,
                  findings: dict | None = None, actions: int = 0,
                  detail: str = "", **extra) -> dict:
        """findings: counts by severity, e.g. {"critical": 1, "medium": 3}."""
        event = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "kind": kind,
            "target": str(target),
            "files": int(files),
            "findings": findings or {},
            "threats": sum(v for k, v in (findings or {}).items()
                           if k in ("critical", "high", "medium")),
            "actions": int(actions),
            "detail": detail,
        }
        event.update(extra)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        return event

    def list(self, limit: int | None = None) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        out.reverse()  # newest first
        return out[:limit] if limit else out

    def clear(self) -> int:
        n = len(self.list())
        if self.path.exists():
            os.remove(self.path)
        return n
