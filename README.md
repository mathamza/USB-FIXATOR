# USB Fixator

<p align="center">
  <a href="https://github.com/mathamza/USB-FIXATOR/releases/latest/download/USB_Fixator.exe">
    <img src="https://img.shields.io/badge/Download-USB__Fixator.exe%20(Windows)-10b981?style=for-the-badge&logo=windows&logoColor=white" alt="Download USB_Fixator.exe" />
  </a>
  <a href="https://github.com/mathamza/USB-FIXATOR/releases">
    <img src="https://img.shields.io/badge/Releases-Latest%20Version-2563eb?style=for-the-badge&logo=github&logoColor=white" alt="All Releases" />
  </a>
</p>

> **Download directly:** [**USB_Fixator.exe (Windows 10/11 — Portable, no Python required)**](https://github.com/mathamza/USB-FIXATOR/releases/latest/download/USB_Fixator.exe)

**Offline USB scanner / cleaner / vaccinator for Windows** — detect and quarantine the
malware families that ride on USB drives (autorun worms, shortcut viruses, folder.exe
mimics, RTLO spoofed extensions, masqueraded executables), unhide what worms hid,
immunize drives with the `autorun.inf` folder trick, and audit startup persistence points.

> **This is a defensive utility, not a substitute for a full antivirus.**
> Only scan drives you own or have permission to check. **Nothing is ever deleted
> automatically:** threats are *quarantined* (moved + SHA-256 recorded) and can always
> be restored. Permanent deletion requires explicit user confirmation.

![logo](assets/logo.png)

---

## What's new in v3.0

| Feature | Where |
| --- | --- |
| **Rebranded to USB Fixator** — new `USB_Fixator.exe`, automatic migration from `USBDIIFix` / `USBFixLite` data folders | app-wide |
| **RTLO Unicode spoofing detection** (`\u202e` hidden bidi overrides like `photo\u202egpj.exe`) | quick + deep scan |
| **Smart `.lnk` shortcut analysis** — detects `powershell`, `cmd`, `wscript`, `mshta`, `.vbs`, `.bat`, `.ps1`, extracts target snippet | quick + deep scan |
| **Fixed `folder_pair` false positives** — only flags executable/risky mimics (never `Vacation.pdf` / `Vacation.jpg`) | scanner |
| **DEEP SCAN upgrades** — Shannon entropy check for packed/encrypted PE binaries + 1-level nested `.zip` inspection | GUI + CLI `--deep` |
| **DEEP SCAN for SCAN FOR ALL** — toggle deep mode across all mounted drives | GUI checkbox + CLI `--scan-all --deep` |
| **Progress % + Stop/Cancel button** — real file progress bar and cooperative cancellation | GUI + scanner |
| **KPI summary cards + live Vaccine Status badge** — Files, Threats, Quarantine, DB version, Vaccinated/Unprotected | GUI Scan tab |
| **Right-click context menu** — Copy path, Copy SHA-256, Check on VirusTotal, Open folder, Whitelist hash/path | Findings & Quarantine tabs |
| **Search/filter + Select All / Deselect All** — instant filtering across Findings, Quarantine and History | GUI |
| **Quarantine Delete & Empty** — explicit permanent deletion with confirmation (plus Restore & VirusTotal lookup) | Quarantine tab + CLI `--quarantine-delete` |
| **Full Whitelist** — both SHA-256 hashes AND exact paths, with added timestamp & notes | Whitelist tab + CLI `--whitelist-add-path` |
| **Safe USB Eject** button + **Minimize to Tray** option + **`deep_workers` thread control** | GUI + Settings |
| **Fixed persistent signature updater** — writes to user data folder (safe inside PyInstaller `.exe`), validates JSON & regexes, GUI import from JSON file or URL | Settings tab + CLI `--update-signatures` |
| **Expanded Persistence scanner** — adds Windows **Winlogon** (`Shell`/`Userinit`) and **Scheduled Tasks** | GUI + CLI `--persistence` |
| **Unicode PDF reports** — auto-detects system TTF fonts for French/Arabic/Darija text | Report menu + CLI `--report-format pdf` |
| **Automated test suite** — `unittest` / `pytest` tests covering scanner, cleaner, quarantine, whitelist, updater, vaccinator, reports | `tests/test_usbfixator.py` |

---

## Project layout

```text
USBFixator.py           GUI launcher (PyInstaller entry point)
USBFixator.spec         PyInstaller build spec (exe name: USB_Fixator, icon: assets/logo.ico)
build_exe.bat           one-click Windows build → dist\USB_Fixator.exe
requirements.txt        psutil, PySide6, fpdf2
usbfix/                 the app package
  config.py             app identity, data paths, settings (auto-migration from v1/v2)
  scanner.py            quick + DEEP scan engine (multithreaded, progress, cancel, RTLO, entropy)
  signatures.py         local signature DB loader (prefers user-updated DB over bundled)
  quarantine.py         quarantine store (atomic manifest.jsonl, restore/delete/purge)
  cleaner.py            applies findings' actions (quarantine / unhide, cancellable)
  vaccinator.py         autorun.inf folder immunization + unvaccinate
  persistence.py        startup-persistence scanner (Run/RunOnce, Winlogon, Startup, Tasks)
  drives.py             drive discovery + safe USB eject
  whitelist.py          trusted hashes & paths with timestamps and notes
  history.py            JSONL event log
  startup.py            Windows autostart manager
  updater.py            signature updater (file/URL merge + validation + backup)
  report.py             Markdown/JSON/HTML/PDF (Unicode) report exporters
  cli.py                CLI (flags + interactive menu)
  gui/                  PySide6 dashboard (KPIs, context menus, filters, i18n, tray, workers)
signatures/signatures.json   offline signature database
assets/                 logo.png / logo.ico / alert.wav
tools/make_test_usb.py  builds a simulated infected USB for safe testing
tests/test_usbfixator.py     unit tests
```

## Install

See **[INSTALL_Guide.md](INSTALL_Guide.md)** (English & French) — short version:

```bat
:: 1) install Python 3.10+ from python.org (tick "Add python.exe to PATH")
:: 2) build the exe once
build_exe.bat
::    → dist\USB_Fixator.exe  (double-click to run; no Python needed afterwards)

:: …or run from source
pip install -r requirements.txt
python USBFixator.py
```

## Test it safely (no real USB needed)

```bat
python tools\make_test_usb.py %USERPROFILE%\Desktop\fakeusb
python -m unittest discover -s tests -v
```
Quick scan finds **8 threats**, DEEP SCAN finds **11** — all harmless dummies
(`eicar_test.txt` is the industry-standard AV test string).

## CLI quick reference

```text
python -m usbfix --scan E:\                       quick scan
python -m usbfix --scan E:\ --deep                DEEP SCAN
python -m usbfix --scan-all [--deep]              scan every mounted drive
python -m usbfix --clean E:\ --deep --yes         scan then quarantine/unhide
python -m usbfix --vaccinate E:\                  immunize against autorun worms
python -m usbfix --unvaccinate E:\                remove USB Fixator vaccine folder
python -m usbfix --persistence                    scan startup persistence points
python -m usbfix --quarantine-list / --restore ID / --quarantine-delete ID
python -m usbfix --whitelist-list / --whitelist-add FILE_OR_HASH / --whitelist-add-path PATH
python -m usbfix --history 20 / --history-clear
python -m usbfix --startup on|off|status
python -m usbfix --update-signatures URL_OR_FILE
python -m usbfix --report --report-format html|pdf|md|all
python -m usbfix --menu                           interactive console menu
python -m usbfix --gui                            launch the GUI
```

## Data locations

- Windows: `%LOCALAPPDATA%\USBFixator\` — `quarantine\`, `reports\`, `signatures.json`,
  `history.jsonl`, `whitelist.json`, `settings.json` (legacy `USBDIIFix` / `USBFixLite` folders are migrated automatically)
- Linux/macOS: `~/.usb-fixator/`

## Disclaimer

USB Fixator is an educational / defensive utility. Heuristics can produce false positives
(e.g. a legitimate `.bat` that mentions `vssadmin`). Everything is reversible through
quarantine restore. Only scan drives you own.
