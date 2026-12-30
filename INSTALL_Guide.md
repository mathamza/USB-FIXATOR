# USB Fixator — Guide d'installation (b Darija)

Had l'guide kayfasser kifach t'installi **USB Fixator v3.0** f Windows, step by step.

---

## Chno jdid f v3.0

| Feature | Kifach tsta3melha |
|---|---|
| 🛡 **USB Fixator v3.0** | Smiya jdida + `USB_Fixator.exe` (migration automatique mn `USBDIIFix` / `USBFixLite`) |
| 📊 **KPI cards + Vaccine badge** | F Scan tab: fichiers, menaces, quarantaine, version DB, statut vaccin dyal l'USB |
| 🧬 **Détection RTLO + `.lnk` intelligent** | Kaycheki spoofed Unicode `\u202e` w targets dyal shortcuts (`powershell`, `wscript`, `.vbs`...) |
| 🔍 **DEEP SCAN + Entropy + Zip imbriqué** | Kaychecki scripts, exe mkhbyin (MZ), packers/entropy, w zip dakhel zip |
| 🌐 **SCAN FOR ALL (Quick wla Deep)** | Checkbox `Deep (pour Scan All)` bach tscani ga3 les drives b DEEP SCAN |
| ⏹ **Stop + Progress %** | Barre de progression b % + bouton Stop bach t7ebbes scan |
| 🖱 **Clic-droit (Context menu)** | Copier path/SHA-256, VirusTotal f browser, Ouvrir dossier, Whitelist hash/path |
| 🔎 **Filtre + Tout cocher/décocher** | Recherche f Findings, Quarantaine w Historique |
| ⏏ **Éjecter USB + Minimize to tray** | Eject sécurisé + tkhelli auto-scan khdam f arrière-plan |
| 🗂 **Quarantaine complète** | Restaurer, copier hash, VirusTotal, w supprimer définitivement (b confirmation) |
| ✅ **Whitelist (Hashes + Paths)** | Daba katwerri l'date w note dyal kol entrée + paths |
| 🔄 **Update signatures fixe** | Import JSON / URL / Refresh + validation regex (khdam 7ta f `.exe`) |
| 💻 **Persistence avancée** | Run/RunOnce, Startup, **Winlogon** w **Scheduled Tasks** |
| 📄 **Rapports HTML/PDF Unicode** | PDF kaylqa TTF font automatique bach y3red l'3arabiya/français mzyan |

---

## Chno khassek 9bel ma tbda

- **Windows 10 wla 11**
- **Python 3.10+** (m3a option ✅ **"Add python.exe to PATH"**)
- **Internet** ghir l'merra l'louwla bach ynazzel les dépendances

---

## Build l'exe (Tori9a A — recommandée)

1. 7el dossier dyal l'app (`USBFixator.py`, `build_exe.bat`, `requirements.txt`, `usbfix/`...)
2. **Double-click 3la `build_exe.bat`**
3. Ghadi ytsawab: `dist\USB_Fixator.exe`
4. Double-click 3lih bash tkhdem!

## Khdem mn source (Tori9a B)

```bat
pip install -r requirements.txt
python USBFixator.py
```

CLI:
```bat
python -m usbfix --scan E:\ --deep
python -m usbfix --scan-all --deep
python -m usbfix --clean E:\ --deep --yes
python -m usbfix --vaccinate E:\
python -m usbfix --unvaccinate E:\
python -m usbfix --persistence
python -m usbfix --quarantine-list
python -m usbfix --restore ID
python -m usbfix --quarantine-delete ID
python -m usbfix --whitelist-list
python -m usbfix --report --report-format pdf
```

## Test sécurisé

```bat
python tools\make_test_usb.py %USERPROFILE%\Desktop\fakeusb
python -m unittest discover -s tests -v
```
- Quick scan: **8 menaces**
- DEEP SCAN: **11 menaces**

## Data folder

- Windows: `%LOCALAPPDATA%\USBFixator\` (`quarantine\`, `reports\`, `signatures.json`, `history.jsonl`, `whitelist.json`, `settings.json`)
- Linux/macOS: `~/.usb-fixator/`
