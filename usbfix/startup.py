"""Windows startup manager — lets USB Fixator launch automatically at logon (HKCU Run).
POSIX fallback writes an XDG autostart .desktop file (also used for testing)."""
from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

RUN_VALUE_NAME = "USB Fixator"
_DESKTOP_NAME = "usb-fixator.desktop"


def _command() -> str:
    if getattr(sys, "frozen", False):           # running as the packaged exe
        return f'"{sys.executable}"'
    launcher = Path(__file__).resolve().parent.parent / "USBFixator.py"
    python = "pythonw.exe" if os.name == "nt" else sys.executable
    return f'"{python}" "{launcher}"'


def _windows() -> bool:
    return platform.system() == "Windows"


def status() -> bool | None:
    """True = enabled, False = disabled, None = unsupported on this platform."""
    if _windows():
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                winreg.QueryValueEx(k, RUN_VALUE_NAME)
            return True
        except OSError:
            return False
    return any(p.exists() for p in _xdg_dirs()) or _desktop().exists()


def _xdg_dirs():
    cfg = os.environ.get("XDG_CONFIG_DIRS", "/etc/xdg")
    return [Path.home() / ".config" / "autostart" / _DESKTOP_NAME,
            Path(cfg) / "autostart" / _DESKTOP_NAME]


def _desktop() -> Path:
    return Path.home() / ".config" / "autostart" / _DESKTOP_NAME


def enable(log=None) -> str:
    """Register autostart. Returns the command/path registered."""
    cmd = _command()
    if _windows():
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                              r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            winreg.SetValueEx(k, RUN_VALUE_NAME, 0, winreg.REG_SZ, cmd)
    else:
        d = _desktop()
        d.parent.mkdir(parents=True, exist_ok=True)
        d.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=USB Fixator\n"
            f"Exec={cmd}\n"
            "X-GNOME-Autostart-enabled=true\n"
            "Comment=USB scanner / cleaner / vaccinator\n",
            encoding="utf-8")
    if log:
        log(f"startup: enabled ({cmd})")
    return cmd


def disable(log=None) -> bool:
    if _windows():
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Run",
                                0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, RUN_VALUE_NAME)
            ok = True
        except OSError:
            ok = False
    else:
        ok = False
        for p in _xdg_dirs():
            if p.exists():
                try:
                    p.unlink()
                    ok = True
                except OSError:
                    pass
    if log:
        log(f"startup: {'disabled' if ok else 'was not enabled'}")
    return ok
