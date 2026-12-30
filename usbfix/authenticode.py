"""Authenticode digital signature verification (Windows only, cached)."""
from __future__ import annotations

import json
import os
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_SIGNABLE_EXTS = {".exe", ".dll", ".sys", ".ocx", ".scr", ".msi", ".cab", ".ps1", ".cat", ".drv", ".efi"}

_cache_lock = threading.Lock()
_cache: dict[tuple[str, int, int], SignatureStatus | None] = {}


@dataclass(frozen=True)
class SignatureStatus:
    status: str        # e.g. "Valid", "NotSigned", "HashMismatch", "UnknownError"
    signer: str = ""   # Subject CN / signer string if present

    @property
    def is_valid(self) -> bool:
        return self.status.lower() == "valid"


def is_signable(path: str | Path) -> bool:
    return Path(path).suffix.lower() in _SIGNABLE_EXTS


def check_signature(path: str | Path, timeout: int = 8) -> SignatureStatus | None:
    """Return SignatureStatus on Windows for signable files, or None if unavailable."""
    if os.name != "nt":
        return None
    p = Path(path)
    if not is_signable(p) or not p.is_file():
        return None
    try:
        st = p.stat()
        key = (str(p.resolve()), int(st.st_size), int(st.st_mtime))
    except OSError:
        return None

    with _cache_lock:
        if key in _cache:
            return _cache[key]

    # Escape single quotes for PowerShell literal string
    ps_path = str(p).replace("'", "''")
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        (
            f"$s = Get-AuthenticodeSignature -LiteralPath '{ps_path}'; "
            "[PSCustomObject]@{ Status = [string]$s.Status; "
            "Signer = if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' } } "
            "| ConvertTo-Json -Compress"
        ),
    ]
    result: SignatureStatus | None = None
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, creationflags=_NO_WINDOW
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            status = str(data.get("Status") or "UnknownError")
            signer = str(data.get("Signer") or "")
            # Extract CN=... cleanly when present
            if "CN=" in signer:
                for part in signer.split(","):
                    part = part.strip()
                    if part.startswith("CN="):
                        signer = part[3:].strip().strip('"')
                        break
            result = SignatureStatus(status=status, signer=signer)
    except Exception:
        result = None

    with _cache_lock:
        _cache[key] = result
    return result


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()
