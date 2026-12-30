"""Optional VirusTotal API v3 SHA-256 lookup (uses stdlib urllib, no extra deps)."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VT_FILE_URL = "https://www.virustotal.com/api/v3/files/{sha256}"


@dataclass(frozen=True)
class VTResult:
    sha256: str
    found: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    link: str = ""
    error: str = ""

    @property
    def total(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected

    def summary(self) -> str:
        if self.error:
            return f"VT error: {self.error}"
        if not self.found:
            return "Not found in VirusTotal database"
        return f"{self.malicious}/{self.total} malicious ({self.suspicious} suspicious)"


def lookup_hash(sha256: str, api_key: str, timeout: int = 12) -> VTResult:
    """Query VirusTotal API v3 for a SHA-256 hash. Never uploads files."""
    digest = (sha256 or "").strip().lower()
    if not _SHA256_RE.match(digest):
        return VTResult(sha256=digest, found=False, error="Invalid SHA-256 hash")
    key = (api_key or "").strip()
    if not key:
        return VTResult(sha256=digest, found=False, error="No VirusTotal API key configured")

    url = _VT_FILE_URL.format(sha256=digest)
    req = urllib.request.Request(
        url,
        headers={
            "x-apikey": key,
            "Accept": "application/json",
            "User-Agent": "USB-Fixator/3.0",
        },
        method="GET",
    )
    gui_link = f"https://www.virustotal.com/gui/file/{digest}"
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        stats = (
            payload.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        return VTResult(
            sha256=digest,
            found=True,
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            harmless=int(stats.get("harmless", 0)),
            undetected=int(stats.get("undetected", 0)),
            link=gui_link,
        )
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return VTResult(sha256=digest, found=False, link=gui_link)
        if e.code in (401, 403):
            return VTResult(sha256=digest, found=False, error="Invalid or unauthorized API key")
        if e.code == 429:
            return VTResult(sha256=digest, found=False, error="VirusTotal rate limit exceeded (429)")
        return VTResult(sha256=digest, found=False, error=f"HTTP {e.code}")
    except Exception as e:
        return VTResult(sha256=digest, found=False, error=str(e))
