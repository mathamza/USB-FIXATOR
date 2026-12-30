"""Unit tests for USB Fixator (runs with stdlib unittest or pytest)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.make_test_usb import make as make_test_usb
from usbfix import APP_NAME, __version__
from usbfix import config
from usbfix.cleaner import Cleaner
from usbfix.history import History
from usbfix.quarantine import Quarantine, default_quarantine_dir
from usbfix.report import export_report
from usbfix.scanner import Scanner, sha256_file, shannon_entropy
from usbfix.signatures import SignatureDB
from usbfix.updater import update_signatures
from usbfix.vaccinator import unvaccinate, vaccine_status, vaccinate
from usbfix.whitelist import Whitelist


class TestConfigAndBranding(unittest.TestCase):
    def test_app_name_and_version(self):
        self.assertEqual(APP_NAME, "USB Fixator")
        self.assertEqual(config.APP_NAME, "USB Fixator")
        self.assertEqual(config.APP_ID, "USBFixator")
        self.assertTrue(__version__.startswith("3."))

    def test_quarantine_dir_not_doubled(self):
        env_backup = os.environ.pop("USBFIX_QUARANTINE", None)
        try:
            qdir = default_quarantine_dir()
            self.assertEqual(qdir, config.quarantine_dir())
            self.assertFalse(str(qdir).endswith(os.path.join("quarantine", "quarantine")))
        finally:
            if env_backup is not None:
                os.environ["USBFIX_QUARANTINE"] = env_backup

    def test_settings_roundtrip_and_clamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig = config.settings_file
            config.settings_file = lambda: Path(tmp) / "settings.json"
            try:
                config.save_settings({"deep_workers": 999, "auto_scan_deep": True, "minimize_to_tray": True})
                loaded = config.load_settings()
                self.assertEqual(loaded["deep_workers"], 32)
                self.assertTrue(loaded["auto_scan_deep"])
                self.assertTrue(loaded["minimize_to_tray"])
            finally:
                config.settings_file = orig


class TestScanner(unittest.TestCase):
    def test_make_test_usb_counts_quick_and_deep(self):
        with tempfile.TemporaryDirectory() as tmp:
            usb = make_test_usb(Path(tmp) / "fakeusb")
            scanner = Scanner()
            quick = scanner.scan(usb, deep=False)
            deep = scanner.scan(usb, deep=True)
            self.assertEqual(len(quick.findings), 8, f"Quick findings: {quick.findings}")
            self.assertEqual(quick.threats(), 7, f"Quick threats: {quick.findings}")
            self.assertEqual(len(deep.findings), 11, f"Deep findings: {deep.findings}")
            self.assertEqual(deep.threats(), 10, f"Deep threats: {deep.findings}")
            # ensure SHA-256 populated on file findings
            eicar_hits = [f for f in quick.findings if f.category == "hash"]
            self.assertEqual(len(eicar_hits), 1)
            self.assertEqual(len(eicar_hits[0].sha256), 64)

    def test_folder_pair_ignores_safe_documents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Vacation").mkdir()
            (root / "Vacation.pdf").write_bytes(b"%PDF-1.4 dummy")
            (root / "Vacation.jpg").write_bytes(b"\xff\xd8\xff\xe0 dummy")
            (root / "Vacation.exe").write_bytes(b"dummy exe")
            res = Scanner().scan(root, deep=False)
            pair_hits = [Path(f.path).name for f in res.findings if f.category == "folder_pair"]
            self.assertEqual(pair_hits, ["Vacation.exe"])

    def test_rtlo_spoof_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spoof = root / "photo\u202egpj.exe"
            spoof.write_bytes(b"dummy")
            res = Scanner().scan(root, deep=False)
            cats = {f.category for f in res.findings}
            self.assertIn("rtlo_spoof", cats)

    def test_smart_lnk_detects_powershell(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Invoices.lnk").write_bytes(
                b"L\x00\x00\x00powershell.exe -enc AAAA"
            )
            res = Scanner().scan(root, deep=False)
            lnk = [f for f in res.findings if f.category == "shortcut"]
            self.assertEqual(len(lnk), 1)
            self.assertEqual(lnk[0].severity, "high")
            self.assertIn("powershell", lnk[0].detail.lower())

    def test_autorun_with_spaces_in_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "My Folder"
            folder.mkdir()
            payload = folder / "worm.exe"
            payload.write_bytes(b"MZdummy")
            (root / "autorun.inf").write_text('[autorun]\nopen="My Folder/worm.exe"\n', encoding="utf-8")
            res = Scanner().scan(root, deep=False)
            payload_hits = [f for f in res.findings if f.category == "autorun_payload"]
            self.assertEqual(len(payload_hits), 1)

    def test_nested_zip_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outer = root / "bundle.zip"
            import io
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w") as izf:
                izf.writestr("dropper.vbs", "MsgBox 'hi'")
            with zipfile.ZipFile(outer, "w") as ozf:
                ozf.writestr("sub/inner.zip", inner_buf.getvalue())
            res = Scanner().scan(root, deep=True)
            arch_hits = [f for f in res.findings if f.category == "archive"]
            self.assertEqual(len(arch_hits), 1)

    def test_shannon_entropy_and_packed_pe(self):
        self.assertLess(shannon_entropy(b"A" * 1024), 0.1)
        random_bytes = os.urandom(32 * 1024)
        self.assertGreater(shannon_entropy(random_bytes), 7.5)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "packed.exe").write_bytes(b"MZ" + random_bytes)
            res = Scanner().scan(root, deep=True)
            self.assertIn("packed_pe", {f.category for f in res.findings})

    def test_progress_and_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            usb = make_test_usb(Path(tmp) / "fakeusb")
            events = []
            cancel = threading.Event()
            cancel.set()
            res = Scanner().scan(usb, on_progress=lambda d, t: events.append((d, t)), cancel_event=cancel)
            self.assertTrue(res.cancelled)


class TestQuarantineCleanerVaccinator(unittest.TestCase):
    def test_clean_restore_delete_and_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            usb = make_test_usb(t / "usb")
            q = Quarantine(t / "qstore")
            scanner = Scanner()
            res = scanner.scan(usb, deep=True)
            cleaner = Cleaner(q)
            actions = cleaner.apply([f for f in res.findings if f.action])
            self.assertGreater(len(actions), 0)
            entries = q.list()
            self.assertGreater(len(entries), 0)

            first = entries[0]
            restored = q.restore(first.id)
            self.assertTrue(restored.exists())
            self.assertIsNone(q.get(first.id))

            second = q.list()[0]
            q.delete(second.id)
            self.assertIsNone(q.get(second.id))

            purged = q.purge()
            self.assertGreaterEqual(purged, 0)
            self.assertEqual(q.list(), [])

    def test_vaccinate_and_unvaccinate(self):
        with tempfile.TemporaryDirectory() as tmp:
            usb = Path(tmp) / "usb"
            usb.mkdir()
            self.assertEqual(vaccine_status(usb), "unprotected")
            self.assertTrue(vaccinate(usb))
            self.assertEqual(vaccine_status(usb), "vaccinated")
            self.assertFalse(vaccinate(usb))
            self.assertTrue(unvaccinate(usb))
            self.assertEqual(vaccine_status(usb), "unprotected")


class TestWhitelistUpdaterReport(unittest.TestCase):
    def test_whitelist_hashes_and_paths_with_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sample = t / "safe.exe"
            sample.write_bytes(b"safe")
            wl = Whitelist(t / "wl.json")
            digest = sha256_file(sample)
            self.assertTrue(wl.add_hash(digest, note="trusted tool"))
            self.assertTrue(wl.add_path(sample, note="exact path"))
            rows = wl.list_entries()
            self.assertEqual(len(rows), 2)
            self.assertNotEqual(rows[0]["added"], "—")
            self.assertEqual(rows[0]["note"], "trusted tool")
            self.assertTrue(wl.remove(digest))
            self.assertTrue(wl.remove(str(sample)))
            self.assertEqual(wl.list_entries(), [])

    def test_signature_updater_writes_to_target_and_skips_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src = t / "extra.json"
            valid_hash = "a" * 64
            src.write_text(json.dumps({
                "hashes": {
                    valid_hash: {"name": "TestMal", "severity": "high"},
                    "not-a-hash": {"name": "Bad", "severity": "low"},
                },
                "filenames": [
                    {"pattern": "^evil_custom\\.exe$", "severity": "high"},
                    {"pattern": "[unclosed", "severity": "high"},
                ],
            }), encoding="utf-8")
            dest = t / "user_sigs.json"
            summary = update_signatures(str(src), target_path=dest)
            self.assertEqual(summary["added_hashes"], 1)
            self.assertEqual(summary["added_filename_rules"], 1)
            self.assertEqual(summary["skipped_invalid"], 2)
            db = SignatureDB.load(dest)
            self.assertIsNotNone(db.match_hash(valid_hash))
            self.assertIsNotNone(db.match_filename("evil_custom.exe"))

    def test_reports_md_json_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            usb = make_test_usb(t / "usb")
            res = Scanner().scan(usb, deep=True)
            out = export_report(res, [], [], fmt="md", out_dir=t / "rep")
            out += export_report(res, [], [], fmt="html", out_dir=t / "rep")
            self.assertEqual(len(out), 3)
            for p in out:
                self.assertTrue(p.exists())
                self.assertIn("USBFixator_report_", p.name)
            html_txt = out[-1].read_text(encoding="utf-8")
            self.assertIn("USB Fixator", html_txt)
            self.assertIn("SHA-256", html_txt)

    def test_history_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            h = History(Path(tmp) / "history.jsonl")
            h.add_event("scan", "/tmp/usb", files=10, findings={"high": 2, "low": 1})
            rows = h.list()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["threats"], 2)
            self.assertEqual(h.clear(), 1)
            self.assertEqual(h.list(), [])


if __name__ == "__main__":
    unittest.main()
