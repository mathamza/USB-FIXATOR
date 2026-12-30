"""Drive discovery (v3.0) — finds USB / removable drives and safely ejects them."""
from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass

try:
    import psutil
except ImportError:  # allow importing module metadata when psutil is absent
    psutil = None

_DRIVE_REMOVABLE = 2  # GetDriveTypeW: DRIVE_REMOVABLE
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Pseudo-filesystems that are never real drives (psutil all=True also returns these).
_PSEUDO_FS = {
    "proc", "sysfs", "devpts", "devtmpfs", "tmpfs", "mqueue", "cgroup",
    "cgroup2", "squashfs", "fusectl", "fuse.gvfsd-fuse", "hugetlbfs",
    "debugfs", "tracefs", "bpf", "configfs", "securityfs", "pstore",
    "efivarfs", "ramfs", "autofs", "binfmt_misc", "nsfs", "rpc_pipefs",
}
_SKIP_PREFIXES = ("/proc", "/sys", "/dev", "/snap", "/boot")


def _is_real_mount(part) -> bool:
    if part.fstype.lower() in _PSEUDO_FS:
        return False
    mp = part.mountpoint
    if mp.startswith("/run/") and not mp.startswith("/run/media"):
        return False
    return not mp.startswith(_SKIP_PREFIXES)


@dataclass
class DriveInfo:
    mountpoint: str
    device: str
    fstype: str
    opts: str
    label: str
    total: int
    used: int
    free: int
    is_removable: bool

    @property
    def size_gb(self) -> float:
        return round(self.total / 1024 ** 3, 1)

    @property
    def free_gb(self) -> float:
        return round(self.free / 1024 ** 3, 1)

    def display(self) -> str:
        tag = " [removable]" if self.is_removable else ""
        label = f"{self.label} — " if self.label else ""
        return f"{label}{self.mountpoint}{tag}  ({self.fstype or '?'}, {self.free_gb} GB free / {self.size_gb} GB)"


def _windows_drive_type(root: str) -> int:
    try:
        return ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
    except Exception:
        return 0


def _windows_volume_label(root: str) -> str:
    try:
        name = ctypes.create_unicode_buffer(261)
        fs = ctypes.create_unicode_buffer(261)
        serial = ctypes.c_ulong(0)
        maxlen = ctypes.c_ulong(0)
        flags = ctypes.c_ulong(0)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), name, 261, ctypes.byref(serial),
            ctypes.byref(maxlen), ctypes.byref(flags), fs, 261)
        return name.value if ok else ""
    except Exception:
        return ""


def list_drives(removable_only: bool = False) -> list[DriveInfo]:
    """List mounted drives. On Windows uses GetDriveTypeW; elsewhere mountpoint heuristics."""
    if psutil is None:
        return []
    drives: list[DriveInfo] = []
    sysname = platform.system()
    for part in psutil.disk_partitions(all=True):  # all=True: containers hide mounts otherwise
        if not _is_real_mount(part):
            continue
        mp = part.mountpoint
        try:
            usage = shutil.disk_usage(mp)
        except (PermissionError, OSError):
            continue  # empty CD tray, unmounted slot, etc.

        if sysname == "Windows":
            root = os.path.splitdrive(mp)[0] + "\\"
            rem = "removable" in part.opts.lower() or _windows_drive_type(root) == _DRIVE_REMOVABLE
            label = _windows_volume_label(root)
        elif sysname == "Linux":
            rem = (mp.startswith(("/media", "/run/media"))
                   or (mp.startswith("/mnt") and part.fstype.lower() in ("vfat", "exfat", "ntfs", "ntfs-3g")))
            label = ""
        elif sysname == "Darwin":
            rem = mp.startswith("/Volumes/") and mp != "/"
            label = os.path.basename(mp.rstrip("/"))
        else:
            rem, label = False, ""

        if removable_only and not rem:
            continue
        drives.append(DriveInfo(mp, part.device, part.fstype, part.opts,
                                label, usage.total, usage.used, usage.free, rem))
    drives.sort(key=lambda d: (not d.is_removable, d.mountpoint))
    return drives


def eject_drive(mountpoint: str) -> tuple[bool, str]:
    """Safely eject/unmount a removable drive. Returns (ok, message)."""
    sysname = platform.system()
    try:
        if sysname == "Windows":
            letter = os.path.splitdrive(mountpoint)[0]
            if not letter or len(letter) < 2 or letter[1] != ":":
                return False, f"Not a drive root: {mountpoint}"
            safe_letter = letter.replace("'", "")
            cmd = [
                "powershell", "-NoProfile", "-Command",
                f"$v = (New-Object -ComObject Shell.Application).Namespace(17).ParseName('{safe_letter}');"
                "if ($v) { $v.InvokeVerb('Eject'); exit 0 } else { exit 1 }",
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15, creationflags=_NO_WINDOW)
            if r.returncode == 0:
                return True, f"Eject requested for {letter}"
            return False, (r.stderr or r.stdout or "Eject failed").strip()
        if sysname == "Darwin":
            r = subprocess.run(["diskutil", "eject", mountpoint], capture_output=True, text=True, timeout=15)
            return r.returncode == 0, (r.stdout or r.stderr).strip()
        # Linux: prefer udisksctl unmount using device path if known
        device = None
        for d in list_drives():
            if d.mountpoint == mountpoint:
                device = d.device
                break
        if device and shutil.which("udisksctl"):
            r = subprocess.run(["udisksctl", "unmount", "-b", device],
                               capture_output=True, text=True, timeout=15)
            return r.returncode == 0, (r.stdout or r.stderr).strip()
        if shutil.which("eject"):
            r = subprocess.run(["eject", mountpoint], capture_output=True, text=True, timeout=15)
            return r.returncode == 0, (r.stdout or r.stderr).strip()
        return False, "No eject tool available (udisksctl / eject)"
    except Exception as e:
        return False, str(e)
