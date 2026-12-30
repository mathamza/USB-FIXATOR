"""Cleaning engine (v3.0) — applies the actions chosen by the scan, quarantine-first."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class Cleaner:
    """Executes Findings' actions. Every action can be gated by a confirm callback."""

    def __init__(self, quarantine, log=None):
        self.q = quarantine
        self.log = log or (lambda *_: None)

    def apply(self, findings, confirm=None, on_result=None, cancel_event=None) -> list[dict]:
        """confirm: callable(Finding) -> bool. None = apply everything (already user-approved)."""
        results = []
        seen_quarantined: set[str] = set()
        for f in findings:
            if cancel_event is not None and cancel_event.is_set():
                self.log("cleaning cancelled by user")
                break
            if not f.action:
                continue
            item = {"path": f.path, "action": f.action, "category": f.category, "status": "", "message": ""}
            if confirm is not None and not confirm(f):
                item["status"], item["message"] = "skipped", "declined by user"
            elif f.action == "quarantine":
                norm = os.path.normcase(f.path)
                if norm in seen_quarantined:
                    item["status"], item["message"] = "skipped", "already handled in this run"
                elif not os.path.exists(f.path):
                    item["status"], item["message"] = "skipped", "file no longer exists"
                else:
                    try:
                        entry = self.q.quarantine(f.path, f.category, f.severity, f.detail)
                        seen_quarantined.add(norm)
                        item["status"] = "quarantined"
                        item["message"] = f"moved to quarantine (id {entry.id}, sha256 {entry.sha256[:12]}...)"
                    except Exception as e:
                        item["status"], item["message"] = "failed", str(e)
            elif f.action == "unhide":
                try:
                    item["status"] = "unhidden"
                    item["message"] = self.unhide(Path(f.path))
                except Exception as e:
                    item["status"], item["message"] = "failed", str(e)
            results.append(item)
            if on_result:
                try:
                    on_result(item)
                except Exception:
                    pass
            self.log(f'  [{item["status"]:>10}] {item["action"]:>10} — {item["path"]}'
                     + (f'  ({item["message"]})' if item["message"] else ""))
        return results

    @staticmethod
    def unhide(p: Path) -> str:
        if os.name == "nt":
            subprocess.run(["attrib", "-s", "-h", "/d", str(p)], check=False, creationflags=_NO_WINDOW)
            return "attrib -s -h applied"
        # POSIX: hidden = leading dot
        if p.name.startswith("."):
            new = p.with_name(p.name.lstrip("."))
            if new.exists():
                return f"cannot rename: {new.name} already exists"
            p.rename(new)
            return f"renamed to {new.name}"
        return "already visible"
