"""Central config for USB Fixator — app identity, data paths, persistent settings."""
from __future__ import annotations

import json
import os
from pathlib import Path

APP_NAME = "USB Fixator"
APP_ID = "USBFixator"

DEFAULT_SETTINGS = {
    "language": "fr",          # fr | en | ar
    "theme": "dark",           # dark | light
    "auto_scan": True,         # scan a USB key automatically when it is plugged in
    "auto_scan_deep": False,   # use DEEP SCAN for automatic USB scans
    "sound": True,             # alert sound when threats are found
    "notify": True,            # tray notifications
    "minimize_to_tray": False, # keep running in system tray when closing window
    "deep_workers": 8,         # parallel worker threads for scans
    "check_signatures": True,  # verify Authenticode digital signatures on Windows
    "vt_api_key": "",          # optional VirusTotal API v3 key for hash lookups
}


def base_dir() -> Path:
    """Per-user data root (%LOCALAPPDATA%\\USBFixator on Windows, ~/.usb-fixator elsewhere).
    Automatically migrates legacy data folders (USBDIIFix / USBFixLite) on first run."""
    if os.name == "nt":
        parent = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        base = parent / APP_ID
        legacies = (parent / "USBDIIFix", parent / "USBFixLite")
    else:
        base = Path.home() / ".usb-fixator"
        legacies = (Path.home() / ".usbdii-fix", Path.home() / ".usbfix")

    if not base.exists():
        for legacy in legacies:
            if legacy.exists():
                try:
                    base.parent.mkdir(parents=True, exist_ok=True)
                    os.rename(legacy, base)
                    break
                except OSError:
                    return legacy  # migration impossible (e.g. file locked)
    return base


def quarantine_dir() -> Path:
    env = os.environ.get("USBFIX_QUARANTINE")
    return Path(env) if env else base_dir() / "quarantine"


def reports_dir() -> Path:
    env = os.environ.get("USBFIX_REPORTS")
    return Path(env) if env else base_dir() / "reports"


def history_file() -> Path:
    return base_dir() / "history.jsonl"


def whitelist_file() -> Path:
    return base_dir() / "whitelist.json"


def settings_file() -> Path:
    return base_dir() / "settings.json"


def user_signatures_file() -> Path:
    return base_dir() / "signatures.json"


def asset_path(name: str) -> Path:
    """Locate a bundled asset (dev checkout first, then PyInstaller bundle)."""
    dev = Path(__file__).resolve().parent.parent / "assets" / name
    if dev.exists():
        return dev
    import sys
    if getattr(sys, "frozen", False):
        for base in (Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "_MEIPASS", "") else None,
                     Path(sys.executable).parent):
            if base:
                p = base / "assets" / name
                if p.exists():
                    return p
    return dev


def load_settings() -> dict:
    path = settings_file()
    data = dict(DEFAULT_SETTINGS)
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data.update(loaded)
        except (json.JSONDecodeError, OSError):
            pass
    out = {k: data.get(k, d) for k, d in DEFAULT_SETTINGS.items()}
    try:
        out["deep_workers"] = max(1, min(32, int(out["deep_workers"])))
    except (TypeError, ValueError):
        out["deep_workers"] = DEFAULT_SETTINGS["deep_workers"]
    return out


def save_settings(settings: dict) -> None:
    path = settings_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: settings.get(k, d) for k, d in DEFAULT_SETTINGS.items()}
    try:
        clean["deep_workers"] = max(1, min(32, int(clean["deep_workers"])))
    except (TypeError, ValueError):
        clean["deep_workers"] = DEFAULT_SETTINGS["deep_workers"]
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(clean, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
