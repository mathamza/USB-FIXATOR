"""Vaccination (v3.0) — blocks autorun worms by owning the autorun.inf name with a folder."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

MARKER_NAME = "VACCINE.txt"
MARKER_TEXT = (
    "This folder was created by USB Fixator to immunize this drive.\n"
    "Windows cannot have a folder and a file with the same name, so malware\n"
    "cannot create its own autorun.inf here and auto-start when the drive is plugged in.\n"
)

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def vaccine_status(target) -> str:
    """Return 'vaccinated' | 'blocked_by_file' | 'unprotected' | 'missing'."""
    t = Path(target)
    if not t.exists():
        return "missing"
    ar = t / "autorun.inf"
    if ar.is_dir():
        return "vaccinated"
    if ar.is_file():
        return "blocked_by_file"
    return "unprotected"


def vaccinate(target, log=None) -> bool:
    """Create the immunizing autorun.inf folder. Returns True if newly vaccinated."""
    log = log or (lambda *_: None)
    t = Path(target)
    if not t.exists():
        raise FileNotFoundError(target)
    ar = t / "autorun.inf"
    if ar.is_file():
        raise RuntimeError("autorun.inf exists as a FILE — clean the drive first (it is quarantined "
                           "by Fix/Clean), then vaccinate.")
    if ar.is_dir():
        log(f"{t}: already vaccinated")
        return False
    ar.mkdir()
    (ar / MARKER_NAME).write_text(MARKER_TEXT, encoding="utf-8")
    if os.name == "nt":
        # +s +h +r makes the folder system/hidden/read-only so worms and curious users leave it alone
        subprocess.run(["attrib", "+s", "+h", "+r", str(ar)], check=False, creationflags=_NO_WINDOW)
        log("Vaccine folder hidden with attrib +s +h +r")
    log(f"{t}: vaccinated — autorun.inf is now a protected folder, worms cannot overwrite it")
    return True


def unvaccinate(target, log=None) -> bool:
    """Remove a USB Fixator vaccine folder (only if it contains our marker file)."""
    log = log or (lambda *_: None)
    t = Path(target)
    ar = t / "autorun.inf"
    if not ar.is_dir():
        return False
    marker = ar / MARKER_NAME
    if not marker.is_file():
        raise RuntimeError("autorun.inf folder does not contain a USB Fixator marker — not removed.")
    if os.name == "nt":
        subprocess.run(["attrib", "-s", "-h", "-r", str(ar)], check=False, creationflags=_NO_WINDOW)
        subprocess.run(["attrib", "-s", "-h", "-r", str(marker)], check=False, creationflags=_NO_WINDOW)
    shutil.rmtree(ar)
    log(f"{t}: vaccine removed")
    return True
