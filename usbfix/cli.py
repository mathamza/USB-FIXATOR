"""Command-line interface (v3.0 menu + full flag set: deep scan, scan-all, whitelist,
history, startup, signature updater, quarantine restore/delete/purge, HTML/PDF reports)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict

from . import APP_NAME, __version__
from .cleaner import Cleaner
from .config import APP_NAME as APP
from .drives import list_drives
from .history import History
from .persistence import scan_persistence
from .quarantine import Quarantine
from .report import export_report
from .scanner import SEVERITY_ORDER, Scanner
from .signatures import SignatureDB
from .startup import disable as startup_disable
from .startup import enable as startup_enable
from .startup import status as startup_status
from .updater import update_signatures
from .vaccinator import unvaccinate, vaccine_status, vaccinate
from .whitelist import Whitelist

SEV_COLORS = {"critical": "\033[91m", "high": "\033[91m", "medium": "\033[93m",
              "low": "\033[96m", "info": "\033[90m"}
RESET = "\033[0m"


def _paint(text: str, sev: str) -> str:
    if sys.stdout.isatty() and sev in SEV_COLORS:
        return f"{SEV_COLORS[sev]}{text}{RESET}"
    return text


def print_findings(findings) -> None:
    if not findings:
        print("  No findings — target looks clean.")
        return
    for f in sorted(findings, key=lambda x: -SEVERITY_ORDER.get(x.severity, 0)):
        print(f"  [{f.severity.upper():<8}] {f.category:<15} {f.path}")
        print(f"      {f.detail}   (action: {f.action or '-'})")


def print_drives() -> list:
    drives = list_drives()
    if not drives:
        print("  No drives found.")
        return drives
    for i, d in enumerate(drives, 1):
        print(f"  {i}) {d.display()}")
    return drives


def choose_drive() -> str | None:
    drives = print_drives()
    if not drives:
        return None
    raw = input("  Drive number or path [1]: ").strip() or "1"
    if raw.isdigit() and 1 <= int(raw) <= len(drives):
        return drives[int(raw) - 1].mountpoint
    return raw


def do_scan(scanner: Scanner, path: str, as_json: bool, deep: bool = False,
            history: History | None = None):
    result = scanner.scan(path, deep=deep)
    counts = result.counts_by_severity()
    if history:
        history.add_event("deep_scan" if deep else "scan", path,
                          files=result.files_scanned, findings=counts)
    if as_json:
        print(json.dumps({"target": result.target, "deep": deep,
                          "duration_s": result.duration_s,
                          "files_scanned": result.files_scanned, "counts": counts,
                          "findings": [asdict(f) for f in result.findings],
                          "errors": result.errors}, indent=2, ensure_ascii=False))
    else:
        print(f"\n  Target: {result.target}   files scanned: {result.files_scanned}"
              f"   mode: {'DEEP' if deep else 'quick'}   ({result.duration_s:.2f}s)")
        print_findings(result.findings)
        if result.errors:
            print(f"  ({len(result.errors)} read error(s) — see report)")
    return result


def do_scan_all(scanner: Scanner, as_json: bool, deep: bool = False,
                history: History | None = None):
    drives = list_drives()
    if not drives:
        print("  No drives found.")
        return None
    results = []
    for d in drives:
        try:
            r = scanner.scan(d.mountpoint, deep=deep)
        except Exception as e:
            print(f"  {d.mountpoint}: scan failed — {e}")
            continue
        results.append(r)
        counts = r.counts_by_severity()
        if history:
            history.add_event("scan_all", d.mountpoint, files=r.files_scanned,
                              findings=counts)
        if as_json:
            print(json.dumps({"target": r.target, "deep": deep,
                              "duration_s": r.duration_s,
                              "files_scanned": r.files_scanned, "counts": counts,
                              "findings": [asdict(f) for f in r.findings],
                              "errors": r.errors}, indent=2, ensure_ascii=False))
        else:
            print(f"\n  Target: {r.target}   files scanned: {r.files_scanned}")
            print_findings(r.findings)
    print(f"\n  SCAN FOR ALL finished — {len(results)} drive(s), "
          f"{sum(r.files_scanned for r in results)} file(s)")
    return results


def do_clean(scanner: Scanner, q: Quarantine, path: str, yes: bool, as_json: bool,
             deep: bool = False, history: History | None = None):
    result = scanner.scan(path, deep=deep)
    fixable = [f for f in result.findings if f.action]
    if not as_json:
        print(f"\n  Target: {result.target}   files scanned: {result.files_scanned}")
        print_findings(result.findings)
    if not fixable:
        print("  Nothing to fix.")
        if history:
            history.add_event("clean", path, files=result.files_scanned,
                              findings=result.counts_by_severity(), detail="nothing to fix")
        return result, []

    if not yes and sys.stdin.isatty():
        nq = sum(1 for f in fixable if f.action == "quarantine")
        nu = sum(1 for f in fixable if f.action == "unhide")
        answer = input(f"\n  Quarantine {nq} item(s) and unhide {nu} folder(s)? [y/N]: ").strip().lower()
        if answer not in ("y", "yes"):
            print("  Aborted — nothing was changed.")
            return result, []
    cleaner = Cleaner(q, log=lambda m: print(f"  {m}"))
    actions = cleaner.apply(fixable)
    ok = sum(1 for a in actions if a["status"] in ("quarantined", "unhidden"))
    print(f"  Done: {ok}/{len(actions)} action(s) applied successfully.")
    if history:
        history.add_event("clean", path, files=result.files_scanned,
                          findings=result.counts_by_severity(), actions=ok,
                          detail=f"{ok} ok")
    return result, actions


def interactive_menu(scanner: Scanner, q: Quarantine, wl: Whitelist, history: History):
    last_result = None
    last_actions = []
    while True:
        print(f"\n=== {APP} {__version__} ===")
        print("  1) List drives")
        print("  2) Scan a drive/folder (quick)")
        print("  3) DEEP SCAN a drive/folder (content inspection)")
        print("  4) SCAN FOR ALL — scan every mounted drive")
        print("  5) Clean (quarantine/unhide) last scan")
        print("  6) Vaccinate a drive")
        print("  7) Scan startup persistence")
        print("  8) Quarantine: list entries")
        print("  9) Quarantine: restore entry by id")
        print(" 10) Whitelist: list / add / remove")
        print(" 11) History (last 20 events)")
        print(" 12) Startup with Windows: on/off/status")
        print(" 13) Update signatures (from a JSON file/URL)")
        print(" 14) Build report from last scan (HTML/PDF/MD)")
        print("  0) Exit")
        try:
            choice = input("Select [2]: ").strip() or "2"
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        try:
            if choice == "1":
                print_drives()
            elif choice in ("2", "3"):
                path = choose_drive()
                if path:
                    deep = choice == "3"
                    last_result = do_scan(scanner, path, as_json=False, deep=deep,
                                          history=history)
                    last_actions = []
            elif choice == "4":
                do_scan_all(scanner, as_json=False, history=history)
            elif choice == "5":
                if not last_result:
                    print("  Run a scan first (option 2/3).")
                else:
                    result, last_actions = do_clean(scanner, q, last_result.target,
                                                    yes=False, as_json=False,
                                                    history=history)
                    last_result = result
            elif choice == "6":
                path = choose_drive()
                if path:
                    print(f"  Status: {vaccine_status(path)}")
                    vaccinate(path, log=lambda m: print(f"  {m}"))
                    history.add_event("vaccinate", path)
            elif choice == "7":
                mounts = [d.mountpoint for d in list_drives() if d.is_removable]
                for f in scan_persistence(removable_mounts=mounts):
                    print(f"  [{f.severity.upper():<8}] {f.location} :: {f.name}")
                    print(f"      {f.command}   ({f.reason})")
            elif choice == "8":
                entries = q.list()
                if not entries:
                    print("  Quarantine is empty.")
                for e in entries:
                    print(f"  [{e.id}] {e.timestamp}  {e.original_path}  "
                          f"({e.category}, {e.severity})")
            elif choice == "9":
                eid = input("  Entry id: ").strip()
                try:
                    print(f"  Restored to: {q.restore(eid)}")
                    history.add_event("restore", "(quarantine)", detail=eid)
                except (KeyError, FileNotFoundError) as e:
                    print(f"  Restore failed: {e}")
            elif choice == "10":
                _menu_whitelist(wl, history)
            elif choice == "11":
                events = history.list(20)
                if not events:
                    print("  History is empty.")
                for ev in events:
                    counts = " ".join(f"{k}:{v}" for k, v in (ev.get("findings") or {}).items() if v)
                    print(f"  {ev['ts']}  {ev['kind']:<12} {ev['target'][:60]:<60} "
                          f"files={ev.get('files', 0)} {counts or ev.get('detail', '')}")
            elif choice == "12":
                sub = input("  on / off / status: ").strip().lower() or "status"
                if sub == "on":
                    print(f"  Registered: {startup_enable()}")
                elif sub == "off":
                    print("  Disabled." if startup_disable() else "  Was not enabled.")
                else:
                    st = startup_status()
                    print(f"  Startup: {'enabled' if st else 'disabled'}")
            elif choice == "13":
                src = input("  JSON file or URL (empty = refresh only): ").strip() or None
                s = update_signatures(src, log=lambda m: print(f"  {m}"))
                history.add_event("update_sigs", src or "", detail=f"v{s['version']}")
            elif choice == "14":
                if not last_result:
                    print("  Run a scan first (option 2/3).")
                else:
                    fmt = (input("  format md/html/pdf/all [html]: ").strip() or "html").lower()
                    for p in export_report(last_result, last_actions, q.list(), fmt=fmt):
                        print(f"  Report: {p}")
            elif choice == "0":
                return 0
            else:
                print("  Unknown option.")
        except KeyboardInterrupt:
            print("\n  (cancelled)")
        except Exception as e:
            print(f"  Error: {e}")


def _menu_whitelist(wl: Whitelist, history: History) -> None:
    while True:
        rows = wl.list_entries()
        print(f"\n  --- Whitelist: {len(rows)} entry(ies) ---")
        for r in rows[:30]:
            print(f"    [{r['kind']:<4}] {r['value']}  ({r['added']})")
        sub = input("  add file / add hash / add path / remove / back [back]: ").strip().lower() or "back"
        try:
            if sub in ("add file", "f", "file"):
                path = input("  File path: ").strip()
                if path:
                    from .scanner import sha256_file
                    wl.add_hash(sha256_file(path), note=os.path.basename(path))
                    history.add_event("whitelist", path)
            elif sub in ("add hash", "h", "hash"):
                wl.add_hash(input("  SHA-256: ").strip())
                history.add_event("whitelist", "(hash)")
            elif sub in ("add path", "p", "path"):
                path = input("  Exact path: ").strip()
                if path:
                    wl.add_path(path)
                    history.add_event("whitelist", path)
            elif sub in ("remove", "r"):
                if wl.remove(input("  hash or path: ").strip()):
                    print("  Removed.")
                else:
                    print("  Not found.")
            elif sub == "back":
                return
            else:
                print("  Unknown option.")
        except (ValueError, OSError) as e:
            print(f"  Error: {e}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="usbfix",
        description=f"{APP} — offline USB scanner/cleaner/vaccinator "
                    "(Windows-first, quarantine-first).")
    p.add_argument("--scan", metavar="PATH", help="quick-scan a drive or folder")
    p.add_argument("--clean", metavar="PATH", help="scan then fix (quarantine/unhide)")
    p.add_argument("--deep", action="store_true",
                   help="DEEP SCAN mode: content inspection of scripts, archives, "
                        "disguised executables, entropy (with --scan/--clean/--scan-all)")
    p.add_argument("--scan-all", action="store_true",
                   help="SCAN FOR ALL: scan every mounted drive")
    p.add_argument("--yes", action="store_true", help="auto-confirm cleaning (non-interactive)")
    p.add_argument("--vaccinate", metavar="PATH", help="immunize a drive against autorun worms")
    p.add_argument("--unvaccinate", metavar="PATH", help="remove the USB Fixator vaccine folder")
    p.add_argument("--persistence", action="store_true", help="scan startup persistence points")
    p.add_argument("--report", action="store_true", help="write a report after --scan/--clean")
    p.add_argument("--report-format", choices=["md", "html", "pdf", "all"], default="md",
                   help="report format for --report (default: md = markdown + json)")
    p.add_argument("--quarantine-list", action="store_true", help="list quarantine entries")
    p.add_argument("--restore", metavar="ID", help="restore a quarantined item by id")
    p.add_argument("--quarantine-delete", metavar="ID", help="permanently delete a quarantined item by id")
    p.add_argument("--whitelist-list", action="store_true", help="list whitelisted hashes & paths")
    p.add_argument("--whitelist-add", metavar="HASH_OR_FILE",
                   help="add a SHA-256 hash, or hash the given file, to the whitelist")
    p.add_argument("--whitelist-add-path", metavar="PATH", help="add an exact file path to the whitelist")
    p.add_argument("--whitelist-remove", metavar="HASH_OR_PATH", help="remove a whitelist entry")
    p.add_argument("--history", metavar="N", nargs="?", const="20",
                   help="show the last N history events (default 20)")
    p.add_argument("--history-clear", action="store_true", help="delete all history events")
    p.add_argument("--startup", choices=["on", "off", "status"],
                   help="launch the GUI at Windows logon (HKCU Run)")
    p.add_argument("--write-protect", choices=["on", "off", "status"],
                   help="toggle USB read-only write-protect policy (Windows Admin)")
    p.add_argument("--vt-lookup", metavar="HASH_OR_FILE",
                   help="look up a SHA-256 hash or file on VirusTotal API v3 (needs vt_api_key in settings)")
    p.add_argument("--check-signatures", action="store_true",
                   help="verify Authenticode digital signatures on Windows during scan")
    p.add_argument("--update-signatures", metavar="SRC", nargs="?", const="-",
                   help="merge signatures from a JSON file/URL (no SRC = refresh + backup)")
    p.add_argument("--json", action="store_true", help="machine-readable output for --scan")
    p.add_argument("--gui", action="store_true", help="launch the PySide6 GUI")
    p.add_argument("--menu", action="store_true", help="force the interactive console menu")
    p.add_argument("--signatures", metavar="PATH", help="custom signature database JSON")
    p.add_argument("--quarantine-dir", metavar="PATH", help="custom quarantine store location")
    p.add_argument("--version", action="version", version=f"{APP} {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.quarantine_dir:
        os.environ["USBFIX_QUARANTINE"] = args.quarantine_dir

    q = Quarantine(args.quarantine_dir)
    sig = SignatureDB.load(args.signatures) if args.signatures else SignatureDB.load_default()
    wl = Whitelist()
    history = History()
    log = (lambda m: print(m, file=sys.stderr)) if args.json else print
    scanner = Scanner(sig, whitelist=wl, log=log, check_signatures=args.check_signatures)

    # ---- standalone info/admin actions ---------------------------------
    if args.write_protect:
        from .write_protect import get_write_protect, set_write_protect
        if args.write_protect == "status":
            enabled, msg = get_write_protect()
            print(f"USB Write-Protect: {'ON' if enabled else 'OFF'} — {msg}")
            return 0
        ok, msg = set_write_protect(args.write_protect == "on")
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if args.vt_lookup:
        from .config import load_settings
        from .virustotal import lookup_hash
        val = args.vt_lookup
        if len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val):
            digest = val.lower()
        else:
            from .scanner import sha256_file
            try:
                digest = sha256_file(val)
            except OSError as e:
                print(f"Cannot hash file: {e}", file=sys.stderr)
                return 1
        key = load_settings().get("vt_api_key", "")
        res = lookup_hash(digest, key)
        print(f"SHA-256: {res.sha256}")
        print(res.summary())
        if res.link:
            print(f"Link: {res.link}")
        return 0 if not res.error else 1

    if args.startup:
        if args.startup == "on":
            print(f"Registered at startup: {startup_enable()}")
        elif args.startup == "off":
            print("Disabled." if startup_disable() else "Was not enabled.")
        else:
            print(f"Startup: {'enabled' if startup_status() else 'disabled'}")
        return 0

    if args.update_signatures is not None:
        src = None if args.update_signatures == "-" else args.update_signatures
        s = update_signatures(src, log=print)
        history.add_event("update_sigs", src or "", detail=f"v{s['version']}")
        print(f"Signatures now v{s['version']} — {s}")
        return 0

    if args.whitelist_add_path:
        wl.add_path(args.whitelist_add_path)
        print(f"Whitelisted path: {args.whitelist_add_path}")
        history.add_event("whitelist", args.whitelist_add_path)
        return 0

    if args.whitelist_add:
        val = args.whitelist_add
        try:
            if len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val):
                wl.add_hash(val)
            else:
                from .scanner import sha256_file
                wl.add_hash(sha256_file(val), note=os.path.basename(val))
            print(f"Whitelisted: {val}")
            history.add_event("whitelist", val)
        except (ValueError, OSError) as e:
            print(f"Whitelist failed: {e}", file=sys.stderr)
            return 1
        return 0

    if args.whitelist_remove:
        print("Removed." if wl.remove(args.whitelist_remove) else "Not found.")
        return 0

    if args.whitelist_list:
        rows = wl.list_entries()
        if not rows:
            print("Whitelist is empty.")
        for r in rows:
            note = f"  ({r['note']})" if r["note"] else ""
            print(f"[{r['kind']:<4}] {r['value']}  [{r['added']}]{note}")
        return 0

    if args.history_clear:
        n = history.clear()
        print(f"History cleared ({n} event(s)).")
        return 0

    if args.history:
        try:
            n = int(args.history)
        except ValueError:
            n = 20
        events = history.list(n)
        if not events:
            print("History is empty.")
        for ev in events:
            counts = " ".join(f"{k}:{v}" for k, v in (ev.get("findings") or {}).items() if v)
            print(f"{ev['ts']}  {ev['kind']:<12} {ev['target'][:70]:<70} "
                  f"files={ev.get('files', 0)} {counts or ev.get('detail', '')}")
        return 0

    if args.restore:
        try:
            print(q.restore(args.restore))
            history.add_event("restore", "(quarantine)", detail=args.restore)
            return 0
        except (KeyError, FileNotFoundError) as e:
            print(f"Restore failed: {e}", file=sys.stderr)
            return 1

    if args.quarantine_delete:
        try:
            entry = q.delete(args.quarantine_delete)
            print(f"Deleted permanently: {entry.id} ({entry.original_path})")
            history.add_event("q_delete", entry.original_path, detail=entry.id)
            return 0
        except KeyError as e:
            print(f"Delete failed: {e}", file=sys.stderr)
            return 1

    if args.quarantine_list:
        entries = q.list()
        if not entries:
            print("Quarantine is empty.")
        for e in entries:
            print(f"[{e.id}] {e.timestamp}  {e.original_path}  ({e.category}, {e.severity}, "
                  f"{e.size} bytes, sha256 {e.sha256[:16]}...)")
        return 0

    # ---- GUI -------------------------------------------------------------
    action_flags = [args.scan, args.clean, args.scan_all, args.vaccinate,
                    args.unvaccinate, args.persistence, args.report]
    any_action = any(action_flags)

    if args.gui or (not any_action and not args.menu):
        try:
            from .gui import run
            return run() or 0
        except ImportError as e:
            if args.gui:
                print(f"GUI unavailable: {e}\nInstall with: pip install PySide6", file=sys.stderr)
                return 2
            print("PySide6 not installed — falling back to console menu.\n"
                  "  (install it with: pip install PySide6)\n", file=sys.stderr)

    # ---- scan / clean / vaccinate / persistence -----------------------------
    result, actions, all_results = None, [], None
    if args.vaccinate:
        print(f"Status: {vaccine_status(args.vaccinate)}")
        vaccinate(args.vaccinate, log=print)
        history.add_event("vaccinate", args.vaccinate)
    if args.unvaccinate:
        print("Vaccine removed." if unvaccinate(args.unvaccinate, log=print) else "Not vaccinated.")
        history.add_event("unvaccinate", args.unvaccinate)
    if args.persistence:
        mounts = [d.mountpoint for d in list_drives() if d.is_removable]
        found = scan_persistence(removable_mounts=mounts)
        if not found:
            print("No autostart entries found.")
        for f in found:
            print(f"[{f.severity.upper():<8}] {f.location} :: {f.name}")
            print(f"    {f.command}   ({f.reason})")
    if args.scan_all:
        all_results = do_scan_all(scanner, as_json=args.json, deep=args.deep,
                                  history=history)
    elif args.clean:
        result, actions = do_clean(scanner, q, args.clean, yes=args.yes,
                                   as_json=args.json, deep=args.deep, history=history)
    elif args.scan:
        result = do_scan(scanner, args.scan, as_json=args.json, deep=args.deep,
                         history=history)

    if args.report:
        if all_results is not None:
            from .scanner import ScanResult
            combined = ScanResult(target="ALL DRIVES", deep=args.deep)
            for r in all_results:
                combined.findings.extend(r.findings)
                combined.files_scanned += r.files_scanned
                combined.errors.extend(r.errors)
                combined.duration_s += r.duration_s
            for p in export_report(combined, [], q.list(), fmt=args.report_format):
                print(f"Report written: {p}")
        elif result is not None:
            for p in export_report(result, actions, q.list(), fmt=args.report_format):
                print(f"Report written: {p}")
        else:
            print("Nothing to report — run --scan/--clean/--scan-all first.")

    if not any_action:
        return interactive_menu(scanner, q, wl, history) or 0
    return 0
