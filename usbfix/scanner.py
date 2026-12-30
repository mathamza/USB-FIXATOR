"""Scan engine (v3.0) — signature + heuristic scans for USB-borne malware.

- Quick scan: filenames, RTLO Unicode spoofs, smart .lnk shortcuts, autorun.inf,
  hidden executables, folder-worm pairs (executables only), SHA-256 signatures.
- DEEP SCAN: everything above + content inspection of scripts, double extensions,
  disguised executables (MZ header), archive (.zip) inspection (with 1-level nesting),
  Shannon entropy check for packed/encrypted executables, ransomware heuristics.
- Supports progress callbacks, cooperative cancellation, and stores SHA-256 on findings.
- Quarantine-first: nothing is ever deleted automatically.
"""
from __future__ import annotations

import hashlib
import io
import math
import os
import re
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from .signatures import SignatureDB

FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4

# Normal Windows/system folders that are NOT threats.
SKIP_DIR_NAMES = {
    "system volume information",
    "$recycle.bin",
    "recycler",
    "recycled",
    "found.000",
}

HASH_SIZE_LIMIT = 64 * 1024 * 1024    # hash files up to 64 MB
LNK_READ_LIMIT = 5 * 1024 * 1024
SCRIPT_READ_LIMIT = 2 * 1024 * 1024   # deep: inspect text/script files up to 2 MB
ZIP_SIZE_LIMIT = 64 * 1024 * 1024     # deep: inspect archives up to 64 MB
ZIP_ENTRY_LIMIT = 512                 # …with at most 512 entries (zip-bomb guard)
ZIP_ENTRY_UNCOMP_LIMIT = 256 * 1024 * 1024
ENTROPY_SAMPLE_LIMIT = 1024 * 1024    # sample first 1 MB for Shannon entropy
ENTROPY_MIN_SIZE = 16 * 1024          # ignore tiny files
ENTROPY_HIGH_THRESHOLD = 7.35         # typical packed/encrypted PE threshold

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Unicode bidirectional override chars used to spoof file extensions (e.g. photo\u202egpj.exe)
BIDI_CONTROL_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

SAFE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mkv",
             ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt"}

TEXT_EXTS = {".txt", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
             ".ps1", ".psm1", ".hta", ".inf", ".ini", ".cfg", ".reg", ".url", ".html",
             ".htm", ".php", ".py", ".sh", ".xml", ".csv", ".log", ".json", ".desktop"}

# Suspicious targets inside Windows .lnk shortcut files
_LNK_SUSPECT_RE = re.compile(
    rb"(?i)(powershell(?:\.exe)?|cmd(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|"
    rb"mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|"
    rb"bitsadmin(?:\.exe)?|\.(?:exe|vbs|vbe|js|jse|bat|cmd|ps1|hta|scr|pif|wsf)\b)"
)
_LNK_PRINT_RE = re.compile(rb"[\x20-\x7e]{6,}")

# (compiled regex, severity, description) — malicious content inside text/scripts.
SCRIPT_PATTERNS = [
    (re.compile(r"(?i)\bwscript(?:\.exe)?\b[^;\r\n]*\.vbs"), "high",
     "launches a VBS script (dropper pattern)"),
    (re.compile(r"(?i)\bcscript(?:\.exe)?\b"), "medium", "runs a script with cscript"),
    (re.compile(r"(?i)\bpowershell\b.{0,60}(-enc|downloadstring|iex|invoke-expression)"),
     "high", "suspicious PowerShell (encoded/download/inline-execute)"),
    (re.compile(r"(?i)\bcertutil\b.{0,40}(-urlcache|-decode)"), "high",
     "certutil download/decode (LOLBins dropper)"),
    (re.compile(r"(?i)\bbitsadmin\b\s+/transfer"), "high", "bitsadmin download"),
    (re.compile(r"(?i)\breg\s+add\b[^;\r\n]*\\Run"), "high",
     "adds a Run-key persistence entry"),
    (re.compile(r"(?i)\bschtasks\b\s+/create"), "medium", "creates a scheduled task"),
    (re.compile(r"(?i)\bvssadmin\b\s+delete\s+shadows"), "critical",
     "deletes shadow copies (ransomware behaviour)"),
    (re.compile(r"(?i)\bwbadmin\b\s+delete\s+catalog"), "critical",
     "deletes backup catalog (ransomware behaviour)"),
    (re.compile(r"(?i)\bwmic\b.{0,60}\bdelete\b"), "medium", "wmic delete command"),
    (re.compile(r"(?i)\bnet\s+user\b.{0,40}\s/add\b"), "high", "creates a user account"),
    (re.compile(r"(?i)\b(del|erase)\b\s+/[sqf]"), "medium", "recursive silent delete"),
    (re.compile(r"(?i)\brd\b\s+/s\b|\brmdir\b\s+/s\b"), "medium", "recursive folder delete"),
    (re.compile(r"(?i)\battrib\b\s+\+[hsr]"), "low", "hides files with attrib"),
    (re.compile(r"(?i)\bcurl\b.{0,60}-o\b.{0,40}\.(exe|scr|bat|cmd|vbs)"), "medium",
     "curl downloads an executable"),
    (re.compile(r"(?i)\b(mshta|rundll32|regsvr32)\b\s+\S*(http|\\|/%|appdata)"), "high",
     "mshta/rundll32/regsvr32 with remote or odd path"),
    (re.compile(r"[A-Za-z0-9+/]{160,}={0,2}"), "medium",
     "very long base64-looking blob"),
]

EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".ocx", ".cpl", ".msi", ".efi", ".sys", ".drv"}


@dataclass
class Finding:
    path: str
    category: str
    severity: str
    detail: str
    action: str | None   # 'quarantine' | 'unhide' | None
    sha256: str = ""


@dataclass
class ScanResult:
    target: str
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    errors: list = field(default_factory=list)
    deep: bool = False
    cancelled: bool = False
    duration_s: float = 0.0

    def counts_by_severity(self) -> dict:
        out = {s: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def threats(self) -> int:
        return sum(1 for f in self.findings if f.severity in ("critical", "high", "medium"))


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits/byte (0.0 .. 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _extract_autorun_payload_path(target: Path, value: str) -> Path | None:
    """Parse autorun.inf open=/shellexecute= line, handling spaces and quoted paths."""
    raw = value.strip()
    if not raw:
        return None
    if raw.startswith('"'):
        end = raw.find('"', 1)
        token = raw[1:end] if end > 1 else raw[1:]
        p = target / token.strip()
        return p if p.is_file() else None
    # Try the full string first (e.g. "My Folder\worm.exe"), then progressively drop args
    candidate = target / raw
    if candidate.is_file():
        return candidate
    parts = raw.split()
    for i in range(len(parts) - 1, 0, -1):
        sub = " ".join(parts[:i])
        p = target / sub
        if p.is_file():
            return p
    return target / parts[0]


def _inspect_lnk_bytes(data: bytes) -> tuple[bool, str]:
    """Inspect raw .lnk bytes for suspicious targets/script hosts and extract a readable snippet."""
    hits = []
    seen = set()
    for m in _LNK_SUSPECT_RE.finditer(data):
        tok = m.group(0).decode("ascii", "ignore").lower()
        if tok not in seen:
            seen.add(tok)
            hits.append(tok)
    if not hits:
        return False, "Shortcut (.lnk) file — shortcut worms hide real files and drop these"
    # Grab the most relevant printable snippet mentioning one of the suspect tokens
    snippet = ""
    for pm in _LNK_PRINT_RE.finditer(data):
        s = pm.group(0).decode("ascii", "ignore").strip()
        low = s.lower()
        if any(h in low for h in hits):
            snippet = s[:90]
            break
    tokens_str = ", ".join(hits[:4])
    if snippet:
        return True, f'Shortcut (.lnk) targets suspicious command ({tokens_str}) — "{snippet}"'
    return True, f"Shortcut (.lnk) references suspicious target ({tokens_str}) — classic worm trick"


class Scanner:
    """Walks a drive/folder and emits Findings. Quarantine-first: nothing is deleted.

    deep=True enables content heuristics. Files are analysed in a thread pool
    (workers, default 8) so scans stay fast on large drives."""

    def __init__(self, sigdb: SignatureDB | None = None, whitelist=None, log=None,
                 workers: int = 8, check_signatures: bool = False):
        self.sig = sigdb or SignatureDB.load_default()
        self.whitelist = whitelist
        self.log = log or (lambda *_: None)
        self.workers = max(1, int(workers))
        self.check_signatures = bool(check_signatures)
        self._risky_tuple = tuple(sorted(self.sig.risky_exts))

    # ---- helpers ----------------------------------------------------------
    @staticmethod
    def _win_attrs(path: Path):
        try:
            return os.stat(path).st_file_attributes
        except (AttributeError, OSError):
            return None  # non-Windows: no st_file_attributes

    def _is_hidden(self, path: Path, name: str) -> bool:
        attrs = self._win_attrs(path)
        if attrs is not None:
            return bool(attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))
        return name.startswith(".")  # POSIX hidden convention (also used for testing)

    @staticmethod
    def _norm(name: str) -> str:
        return name.lstrip(".").lower()

    def _emit(self, findings, on_finding, finding: Finding) -> None:
        if self.check_signatures and finding.severity in ("medium", "high") and finding.action == "quarantine":
            from .authenticode import check_signature, is_signable
            if is_signable(finding.path):
                status = check_signature(finding.path)
                if status is not None:
                    if status.is_valid:
                        signer = status.signer or "Valid"
                        finding.detail = f"{finding.detail} [Signed: {signer}]"
                        finding.severity = "low" if finding.severity == "medium" else "medium"
                    elif status.status.lower() == "hashmismatch":
                        finding.detail = f"{finding.detail} [Signature INVALID: HashMismatch]"
        findings.append(finding)
        if on_finding:
            try:
                on_finding(finding)
            except Exception:
                pass

    @staticmethod
    def _report_progress(on_progress, done: int, total: int) -> None:
        if on_progress:
            try:
                on_progress(done, total)
            except Exception:
                pass

    def _wl(self, path: Path, digest: str | None) -> bool:
        """True if the user whitelisted this file (by hash or exact path)."""
        if self.whitelist is None:
            return False
        try:
            if self.whitelist.has_path(path):
                return True
        except OSError:
            pass
        return bool(digest and self.whitelist.has_hash(digest))

    # ---- main walk --------------------------------------------------------
    def scan(self, target, on_finding=None, deep: bool = False,
             on_progress=None, cancel_event=None) -> ScanResult:
        t0 = time.monotonic()
        target = Path(target)
        if not target.exists():
            raise FileNotFoundError(f"Scan target does not exist: {target}")
        result = ScanResult(target=str(target), deep=deep)
        findings = result.findings
        mode = "DEEP scan" if deep else "scan"
        self.log(f"Starting {mode} of {target} …")

        self._check_root_autorun(target, findings, on_finding, result)

        dirs_by_parent: dict[str, set[str]] = {}
        jobs: list[tuple[Path, str, object]] = []   # (path, name, stat)

        for root, dirnames, filenames in os.walk(target, onerror=lambda e: result.errors.append(str(e))):
            if cancel_event is not None and cancel_event.is_set():
                result.cancelled = True
                break
            rootp = Path(root)
            dirset = dirs_by_parent.setdefault(str(rootp).lower(), set())
            for d in dirnames:
                dirset.add(self._norm(d))
                if d.lower() in SKIP_DIR_NAMES or d.lower() == "autorun.inf":
                    continue
                dp = rootp / d
                if self._is_hidden(dp, d):
                    self._emit(findings, on_finding, Finding(
                        str(dp), "hidden", "low",
                        "Hidden/system folder — typical worm concealment; will be unhidden",
                        "unhide"))
            for name in filenames:
                fp = rootp / name
                try:
                    st = fp.stat()
                except OSError as e:
                    result.errors.append(f"{fp}: {e}")
                    continue
                result.files_scanned += 1
                jobs.append((fp, name, st))

        total_jobs = len(jobs)
        done_jobs = 0
        self._report_progress(on_progress, 0, total_jobs)

        # analyse files in parallel (hashing + content inspection are I/O bound)
        hashes_by_path: dict[str, str] = {}
        if jobs and not result.cancelled:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                futs = {pool.submit(self._analyze_file, fp, name, st, deep): fp
                        for fp, name, st in jobs}
                for fut in as_completed(futs):
                    if cancel_event is not None and cancel_event.is_set():
                        result.cancelled = True
                        for pending in futs:
                            pending.cancel()
                        break
                    done_jobs += 1
                    self._report_progress(on_progress, done_jobs, total_jobs)
                    try:
                        file_findings, digest = fut.result()
                        if digest:
                            hashes_by_path[str(futs[fut])] = digest
                        for fnd in file_findings:
                            self._emit(findings, on_finding, fnd)
                    except OSError as e:
                        result.errors.append(str(e))
                    except Exception as e:  # never let one bad file kill the scan
                        result.errors.append(f"{futs[fut]}: {e}")

        # Vacation.exe next to Vacation\ — only flag executables/shortcuts/scripts (not Vacation.pdf!)
        if not result.cancelled:
            folder_pair_exts = set(self._risky_tuple) | EXEC_EXTS
            for fp, name, _st in jobs:
                low = name.lower()
                if not low.endswith(tuple(folder_pair_exts)):
                    continue
                stem = self._norm(Path(name).stem)
                if stem and stem in dirs_by_parent.get(str(fp.parent).lower(), set()):
                    digest = hashes_by_path.get(str(fp), "")
                    if self._wl(fp, digest or None):
                        continue
                    self._emit(findings, on_finding, Finding(
                        str(fp), "folder_pair", "critical",
                        f'Executable "{name}" mimics the neighboring folder — folder-worm trick',
                        "quarantine", sha256=digest))

        result.duration_s = round(time.monotonic() - t0, 2)
        status = "cancelled" if result.cancelled else "finished"
        self.log(f"{mode.capitalize()} {status} in {result.duration_s:.2f}s: "
                 f"{result.files_scanned} file(s), {len(findings)} finding(s), "
                 f"{len(result.errors)} error(s)")
        return result

    # ---- per-file analysis (runs in worker threads) -------------------------
    def _analyze_file(self, fp: Path, name: str, st, deep: bool) -> tuple[list[Finding], str]:
        out: list[Finding] = []
        low = name.lower()
        risky = low.endswith(self._risky_tuple)
        hidden = self._is_hidden(fp, name)
        digest = ""

        # hash signature (any file type, size-capped) + whitelist lookup
        if st.st_size <= HASH_SIZE_LIMIT:
            digest = sha256_file(fp)
        if self._wl(fp, digest or None):
            return out, digest  # user trusts this file — skip every check

        # 0) RTLO / Unicode bidi spoofed filename (e.g. photo\u202egpj.exe)
        if any(ch in BIDI_CONTROL_CHARS for ch in name):
            safe_name = "".join(
                f"[U+{ord(c):04X}]" if c in BIDI_CONTROL_CHARS else c for c in name
            )
            out.append(Finding(
                str(fp), "rtlo_spoof", "critical",
                f'Filename uses hidden Unicode direction override to disguise extension: "{safe_name}"',
                "quarantine", sha256=digest))

        # 1) filename signature rules (masquerades, worm names, double extensions)
        rec = self.sig.match_filename(name)
        if rec:
            out.append(Finding(str(fp), rec.get("category", "filename"),
                               rec.get("severity", "high"),
                               rec.get("note", "matches signature rule"),
                               "quarantine", sha256=digest))

        # 2) shortcut files (.lnk) — shortcut-virus trick
        elif risky and low.endswith(".lnk"):
            suspect, detail = False, "Shortcut (.lnk) file — shortcut worms hide real files and drop these"
            try:
                if st.st_size <= LNK_READ_LIMIT:
                    suspect, detail = _inspect_lnk_bytes(fp.read_bytes())
            except OSError:
                pass
            sev = "high" if suspect else "medium"
            out.append(Finding(str(fp), "shortcut", sev, detail, "quarantine", sha256=digest))

        # 3) hidden executable without another flag
        if risky and hidden and not rec:
            out.append(Finding(str(fp), "hidden", "medium",
                               "Hidden/system executable file", "quarantine", sha256=digest))

        # 4) hash signature
        if digest:
            hrec = self.sig.match_hash(digest)
            if hrec:
                note = f' — {hrec["note"]}' if hrec.get("note") else ""
                out.append(Finding(str(fp), "hash", hrec.get("severity", "critical"),
                                   f'Known signature: {hrec.get("name", "unknown")}{note}',
                                   "quarantine", sha256=digest))

        # 5) DEEP SCAN extras
        if deep:
            out.extend(self._deep_checks(fp, name, low, st, digest, skip_double_ext=bool(rec)))
        return out, digest

    # ---- deep-scan content checks ------------------------------------------
    def _deep_checks(self, fp: Path, name: str, low: str, st, digest: str,
                     skip_double_ext: bool = False) -> list[Finding]:
        out: list[Finding] = []

        # a) double extension: photo.jpg.exe, invoice.pdf.scr … (avoid duplicating filename hit)
        if not skip_double_ext:
            m = re.search(r"\.(jpe?g|png|gif|pdf|docx?|xlsx?|pptx?|txt|mp[34]|avi|mkv|html?)"
                          r"\.(exe|scr|bat|cmd|com|pif|vbs|vbe|js|jse|wsf|hta|lnk)$", low)
            if m:
                out.append(Finding(str(fp), "double_ext", "high",
                                   f'Double extension — looks like a ".{m.group(1)}" file but is '
                                   f'".{m.group(2)}"', "quarantine", sha256=digest))
                return out

        # b) executable disguised with a safe/unknown extension (MZ header)
        ext = os.path.splitext(low)[1]
        if ext not in EXEC_EXTS and st.st_size and st.st_size <= HASH_SIZE_LIMIT:
            try:
                with open(fp, "rb") as fh:
                    if fh.read(2) == b"MZ":
                        out.append(Finding(str(fp), "masquerade_pe", "high",
                                           "Executable (MZ header) disguised with a safe/"
                                           "unknown extension", "quarantine", sha256=digest))
                        return out
            except OSError:
                pass

        # c) high Shannon entropy on executable files (packed/encrypted payload indicator)
        if ext in EXEC_EXTS and st.st_size >= ENTROPY_MIN_SIZE and st.st_size <= HASH_SIZE_LIMIT:
            try:
                with open(fp, "rb") as fh:
                    sample = fh.read(ENTROPY_SAMPLE_LIMIT)
                ent = shannon_entropy(sample)
                if ent >= ENTROPY_HIGH_THRESHOLD:
                    out.append(Finding(
                        str(fp), "packed_pe", "low",
                        f"High entropy ({ent:.2f} bits/byte) — binary may be packed or encrypted (review manually)",
                        None, sha256=digest))
            except OSError:
                pass

        # d) script/text content heuristics
        looks_text = ext in TEXT_EXTS or (st.st_size and st.st_size <= 512 * 1024
                                          and ext not in EXEC_EXTS and ext not in SAFE_EXTS)
        if looks_text and st.st_size and st.st_size <= SCRIPT_READ_LIMIT:
            try:
                text = fp.read_bytes().decode("utf-8", "replace")
                head = text[:4096]
                printable = sum(1 for c in head if c.isprintable() or c in "\r\n\t")
                if head and printable / len(head) > 0.8:
                    for rx, sev, desc in SCRIPT_PATTERNS:
                        hit = rx.search(text)
                        if hit:
                            snippet = hit.group(0)[:60].replace("\n", " ")
                            out.append(Finding(str(fp), "deep_script", sev,
                                               f'Content: {desc} — "{snippet}"',
                                               "quarantine", sha256=digest))
                            break  # one verdict per file
            except OSError:
                pass

        # e) zip archive inspection (with 1-level nested zip check)
        if ext == ".zip" and st.st_size and st.st_size <= ZIP_SIZE_LIMIT:
            out.extend(self._inspect_zip(fp, digest))
        return out

    def _inspect_zip_obj(self, zf: zipfile.ZipFile, fp: Path, digest: str,
                         depth: int = 0) -> list[Finding]:
        out: list[Finding] = []
        infos = zf.infolist()
        if len(infos) > ZIP_ENTRY_LIMIT:
            out.append(Finding(str(fp), "archive", "medium",
                               f"Archive with {len(infos)} entries — skipped "
                               "(possible zip bomb)", None, sha256=digest))
            return out
        for info in infos:
            if info.file_size > ZIP_ENTRY_UNCOMP_LIMIT:
                continue
            ilow = info.filename.lower()
            base = os.path.basename(ilow)
            if any(ch in BIDI_CONTROL_CHARS for ch in info.filename):
                out.append(Finding(str(fp), "archive", "high",
                                   f'Archive contains a Unicode-spoofed entry: "{info.filename}"',
                                   "quarantine", sha256=digest))
                break
            if ilow.endswith(self._risky_tuple) or self.sig.match_filename(base):
                out.append(Finding(str(fp), "archive", "high",
                                   f'Archive contains a suspicious file: "{info.filename}"',
                                   "quarantine", sha256=digest))
                break
            if depth == 0 and ilow.endswith(".zip") and info.file_size <= 8 * 1024 * 1024:
                try:
                    raw = zf.read(info.filename)
                    with zipfile.ZipFile(io.BytesIO(raw)) as nested:
                        hits = self._inspect_zip_obj(nested, fp, digest, depth=1)
                        if hits:
                            out.extend(hits)
                            break
                except (zipfile.BadZipFile, OSError, RuntimeError, KeyError):
                    continue
        return out

    def _inspect_zip(self, fp: Path, digest: str) -> list[Finding]:
        try:
            with zipfile.ZipFile(fp) as zf:
                return self._inspect_zip_obj(zf, fp, digest, depth=0)
        except (zipfile.BadZipFile, OSError, RuntimeError):
            return []

    # ---- autorun.inf at the drive root --------------------------------------
    def _check_root_autorun(self, target: Path, findings, on_finding, result) -> None:
        ar = target / "autorun.inf"
        if ar.is_dir():
            self._emit(findings, on_finding, Finding(
                str(ar), "autorun", "info",
                "Vaccine present: autorun.inf is already a protected folder", None))
            return
        if not ar.is_file():
            return
        try:
            text = ar.read_text(errors="replace")
            ar_digest = sha256_file(ar) if ar.stat().st_size <= HASH_SIZE_LIMIT else ""
        except OSError as e:
            result.errors.append(f"{ar}: {e}")
            return

        hits = self.sig.match_autorun(text)
        if hits:
            worst = max(hits, key=lambda hr: SEVERITY_ORDER.get(hr[1].get("severity", "high"), 3))
            self._emit(findings, on_finding, Finding(
                str(ar), "autorun", worst[1].get("severity", "high"),
                f'autorun.inf launches something: "{worst[0]}"',
                "quarantine", sha256=ar_digest))
        else:
            self._emit(findings, on_finding, Finding(
                str(ar), "autorun", "low",
                "autorun.inf file present (no known malicious line) — removed so the drive can be vaccinated",
                "quarantine", sha256=ar_digest))

        # the program autorun.inf auto-starts (handles quoted/spaced paths)
        m = re.search(r'(?im)^\s*(?:open|shellexecute)\s*=\s*(.+)$', text)
        if m:
            payload = _extract_autorun_payload_path(target, m.group(1))
            if payload and payload.is_file():
                p_digest = ""
                try:
                    if payload.stat().st_size <= HASH_SIZE_LIMIT:
                        p_digest = sha256_file(payload)
                except OSError:
                    pass
                self._emit(findings, on_finding, Finding(
                    str(payload), "autorun_payload", "critical",
                    f'Program auto-started by autorun.inf ("{payload.name}")',
                    "quarantine", sha256=p_digest))
