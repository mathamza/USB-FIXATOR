# USB Fixator — Installation Guide (English / Français)

> **Language:** [English](#english) | [Français](#français)

---

## English

This guide explains how to install, build, and run **USB Fixator** on Windows.

### Requirements

- **Windows 10 or 11**
- **Python 3.10+** (make sure to check **"Add python.exe to PATH"** during installation)
- **Internet connection** (only required once to download dependencies)

### Option A — Build the standalone executable (recommended)

1. Open the project folder (`USBFixator.py`, `build_exe.bat`, `requirements.txt`, `usbfix/`).
2. Double-click **`build_exe.bat`**.
3. Wait for PyInstaller to finish — the executable will be created at:
   `dist\USB_Fixator.exe`
4. Double-click `dist\USB_Fixator.exe` to launch the application. (On first launch, Windows SmartScreen may show a warning: click **More info → Run anyway**.)

### Option B — Run from source

```bat
pip install -r requirements.txt
python USBFixator.py
```

### CLI Quick Reference

```bat
python -m usbfix --scan E:\ --deep
python -m usbfix --scan-all --deep
python -m usbfix --clean E:\ --deep --yes
python -m usbfix --vaccinate E:\
python -m usbfix --unvaccinate E:\
python -m usbfix --persistence
python -m usbfix --write-protect status
python -m usbfix --vt-lookup HASH_OR_FILE
python -m usbfix --quarantine-list
python -m usbfix --restore ID
python -m usbfix --quarantine-delete ID
python -m usbfix --whitelist-list
python -m usbfix --report --report-format pdf
```

### Safe Testing

```bat
python tools\make_test_usb.py %USERPROFILE%\Desktop\fakeusb
python -m unittest discover -s tests -v
```

### Data Locations

- **Windows:** `%LOCALAPPDATA%\USBFixator\` (`quarantine\`, `reports\`, `signatures.json`, `history.jsonl`, `whitelist.json`, `settings.json`)
- **Linux/macOS:** `~/.usb-fixator/`

---

## Français

Ce guide explique comment installer, compiler et lancer **USB Fixator** sous Windows.

### Prérequis

- **Windows 10 ou 11**
- **Python 3.10+** (cochez **"Add python.exe to PATH"** lors de l'installation)
- **Connexion Internet** (uniquement nécessaire la première fois pour installer les dépendances)

### Option A — Compiler l'exécutable autonome (recommandé)

1. Ouvrez le dossier du projet (`USBFixator.py`, `build_exe.bat`, `requirements.txt`, `usbfix/`).
2. Double-cliquez sur **`build_exe.bat`**.
3. Attendez la fin de la compilation PyInstaller — l'exécutable sera généré ici :
   `dist\USB_Fixator.exe`
4. Double-cliquez sur `dist\USB_Fixator.exe` pour lancer l'application. (Au premier lancement, Windows SmartScreen peut afficher un avertissement : cliquez sur **Informations complémentaires → Exécuter quand même**.)

### Option B — Exécuter depuis le code source

```bat
pip install -r requirements.txt
python USBFixator.py
```

### Aide-mémoire CLI

```bat
python -m usbfix --scan E:\ --deep
python -m usbfix --scan-all --deep
python -m usbfix --clean E:\ --deep --yes
python -m usbfix --vaccinate E:\
python -m usbfix --unvaccinate E:\
python -m usbfix --persistence
python -m usbfix --write-protect status
python -m usbfix --vt-lookup HASH_OR_FILE
python -m usbfix --quarantine-list
python -m usbfix --restore ID
python -m usbfix --quarantine-delete ID
python -m usbfix --whitelist-list
python -m usbfix --report --report-format pdf
```

### Test sécurisé

```bat
python tools\make_test_usb.py %USERPROFILE%\Desktop\fakeusb
python -m unittest discover -s tests -v
```

### Emplacement des données

- **Windows :** `%LOCALAPPDATA%\USBFixator\` (`quarantine\`, `reports\`, `signatures.json`, `history.jsonl`, `whitelist.json`, `settings.json`)
- **Linux/macOS :** `~/.usb-fixator/`
