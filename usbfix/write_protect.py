"""Windows USB Storage Write-Protect toggle (StorageDevicePolicies\\WriteProtect)."""
from __future__ import annotations

import os

_REG_PATH = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
_REG_NAME = "WriteProtect"


def get_write_protect() -> tuple[bool, str]:
    """Return (enabled, status_message)."""
    if os.name != "nt":
        return False, "Unsupported OS (Windows only)"
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, _REG_NAME)
            enabled = bool(int(val))
            return enabled, "ON (Read-Only USB)" if enabled else "OFF (Normal USB)"
    except FileNotFoundError:
        return False, "OFF (Normal USB)"
    except PermissionError:
        return False, "Administrator privileges required to read policy"
    except Exception as e:
        return False, str(e)


def set_write_protect(enabled: bool) -> tuple[bool, str]:
    """Enable or disable USB write protection. Requires Administrator privileges."""
    if os.name != "nt":
        return False, "Unsupported OS (Windows only)"
    try:
        import winreg
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, _REG_PATH, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, _REG_NAME, 0, winreg.REG_DWORD, 1 if enabled else 0)
        state = "ON (Read-Only USB)" if enabled else "OFF (Normal USB)"
        return True, f"USB Write-Protect set to {state}. Re-plug USB drives to apply."
    except PermissionError:
        return False, "Administrator privileges required. Please run USB Fixator as Administrator."
    except Exception as e:
        return False, str(e)
