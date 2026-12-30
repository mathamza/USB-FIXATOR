"""Startup-persistence scanner (v3.0) — finds USB-worm re-infection hooks in autostart points.
Windows: Run/RunOnce, Winlogon (Shell/Userinit), Startup folders, Scheduled Tasks.
POSIX: XDG autostart .desktop files."""
from __future__ import annotations

import csv
import io
import os
import platform
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_DRIVE_LETTER_RE = re.compile(r"([A-Za-z]):\\")
_MEDIA_RE = re.compile(r"(/media|/run/media|/mnt)")
_SUSPECT_CMD_RE = re.compile(
    r"(?i)(powershell\b.*(?:-enc|downloadstring|iex)|wscript(?:\.exe)?\b.*\.(?:vbs|js)|"
    r"mshta(?:\.exe)?\b.*http|certutil\b.*-urlcache|\\appdata\\.*\.(?:vbs|js|bat|ps1))"
)
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class PersFinding:
    location: str       # registry key / folder / task / autostart dir
    name: str           # entry name / file name
    command: str
    severity: str
    reason: str
    source_type: str = ""   # registry | startup_folder | scheduled_task | xdg_autostart


def _classify_windows(cmd: str, letters: set[str]) -> tuple[str, str]:
    for m in _DRIVE_LETTER_RE.finditer(cmd):
        if m.group(1).upper() in letters:
            return "high", f"References removable drive {m.group(1).upper()}: — likely worm re-infection hook"
    if _SUSPECT_CMD_RE.search(cmd):
        return "medium", "Suspicious script/LOLBin command in startup entry"
    return "info", "Startup entry (no removable-drive reference)"


def scan_persistence(extra_dirs=(), removable_mounts=()) -> list[PersFinding]:
    """Scan autostart points. Windows: Run/RunOnce + Winlogon + Startup folders + Scheduled Tasks.
    POSIX: XDG autostart .desktop files (also used for testing on Linux)."""
    findings: list[PersFinding] = []
    sysname = platform.system()

    letters = set()
    for m in removable_mounts:
        drv = os.path.splitdrive(m)[0]
        if drv:
            letters.add(drv.upper()[0])

    if sysname == "Windows":
        _scan_windows_registry(findings, letters)
        _scan_windows_winlogon(findings, letters)
        _scan_windows_startup_folders(findings, letters)
        _scan_windows_scheduled_tasks(findings, letters)
    else:
        dirs = list(extra_dirs) or [str(Path.home() / ".config" / "autostart"),
                                    "/etc/xdg/autostart"]
        _scan_posix_autostart(findings, dirs)
    return findings


def _scan_windows_registry(out: list, letters: set[str]) -> None:
    import winreg  # Windows only
    keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
    ]
    for hive, sub, label in keys:
        try:
            k = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    name, cmd, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                sev, reason = _classify_windows(str(cmd), letters)
                out.append(PersFinding(label, name, str(cmd), sev, reason, "registry"))


def _scan_windows_winlogon(out: list, letters: set[str]) -> None:
    import winreg  # Windows only
    sub = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub)
    except OSError:
        return
    with k:
        for val_name, expected in (("Shell", "explorer.exe"), ("Userinit", "userinit.exe")):
            try:
                val, _ = winreg.QueryValueEx(k, val_name)
            except OSError:
                continue
            sval = str(val).strip()
            low = sval.lower()
            sev, reason = _classify_windows(sval, letters)
            if sev == "info" and expected not in low:
                sev, reason = "high", f"Unusual Winlogon {val_name} value (expected {expected})"
            elif sev == "info" and "," in sval.rstrip(","):
                sev, reason = "medium", f"Winlogon {val_name} launches multiple binaries"
            out.append(PersFinding("HKLM\\...\\Winlogon", val_name, sval, sev, reason, "registry"))


def _scan_windows_startup_folders(out: list, letters: set[str]) -> None:
    folders = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        folders.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    progdata = os.environ.get("PROGRAMDATA")
    if progdata:
        folders.append(Path(progdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    for folder in folders:
        if not folder.is_dir():
            continue
        for f in folder.iterdir():
            if not f.is_file():
                continue
            cmd = str(f)
            try:
                if f.stat().st_size <= 5 * 1024 * 1024:
                    data = f.read_bytes().decode("latin-1", "replace")
                    for m in _DRIVE_LETTER_RE.finditer(data):
                        if m.group(1).upper() in letters:
                            cmd = f"{f} (target references {m.group(1).upper()}:)"
                            out.append(PersFinding("Startup folder", f.name, cmd, "high",
                                                   "Shortcut pointing to a removable drive",
                                                   "startup_folder"))
                            break
                    else:
                        if _SUSPECT_CMD_RE.search(data):
                            out.append(PersFinding("Startup folder", f.name, cmd, "medium",
                                                   "Startup file references suspicious script/LOLBin",
                                                   "startup_folder"))
                        else:
                            out.append(PersFinding("Startup folder", f.name, cmd, "info",
                                                   "Startup entry (no removable-drive reference)",
                                                   "startup_folder"))
                    continue
            except OSError:
                pass
            out.append(PersFinding("Startup folder", f.name, cmd, "info",
                                   "Startup entry", "startup_folder"))


def _scan_windows_scheduled_tasks(out: list, letters: set[str]) -> None:
    try:
        proc = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/v", "/nh"],
            capture_output=True, text=True, timeout=15,
            errors="replace", creationflags=_NO_WINDOW,
        )
        if proc.returncode != 0 or not proc.stdout:
            return
    except (OSError, subprocess.SubprocessError):
        return

    seen: set[tuple[str, str]] = set()
    reader = csv.reader(io.StringIO(proc.stdout))
    for row in reader:
        if len(row) < 9:
            continue
        task_name = row[1].strip()
        task_cmd = row[8].strip()
        if not task_name or task_name.startswith("\\Microsoft\\"):
            continue
        if (task_name, task_cmd) in seen:
            continue
        seen.add((task_name, task_cmd))
        sev, reason = _classify_windows(task_cmd, letters)
        if sev != "info":
            out.append(PersFinding("Scheduled Task", task_name, task_cmd, sev, reason, "scheduled_task"))


def _scan_posix_autostart(out: list, dirs) -> None:
    for d in dirs:
        dp = Path(d)
        if not dp.is_dir():
            continue
        for f in sorted(dp.glob("*.desktop")):
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            cmd = ""
            for line in text.splitlines():
                if line.strip().lower().startswith("exec="):
                    cmd = line.split("=", 1)[1].strip()
                    break
            if _MEDIA_RE.search(cmd):
                out.append(PersFinding(str(dp.parent), f.name, cmd, "high",
                                       "Runs a program from a mounted-media path",
                                       "xdg_autostart"))
            elif _SUSPECT_CMD_RE.search(cmd):
                out.append(PersFinding(str(dp.parent), f.name, cmd, "medium",
                                       "Suspicious command in autostart entry",
                                       "xdg_autostart"))
            else:
                out.append(PersFinding(str(dp.parent), f.name, cmd, "info",
                                       "Autostart entry (no media path)",
                                       "xdg_autostart"))
