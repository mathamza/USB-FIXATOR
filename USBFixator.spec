# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for USB Fixator — one-file Windows exe with signature DB + assets bundled.
# Build:  pyinstaller USBFixator.spec --noconfirm --clean   (or run build_exe.bat)

from PyInstaller.utils.hooks import collect_submodules

hiddenimports = collect_submodules("usbfix") + [
    "PySide6.QtMultimedia",   # alert sound
]

a = Analysis(
    ["USBFixator.py"],
    pathex=["."],
    binaries=[],
    datas=[("signatures", "signatures"),   # signature DB travels with the exe
           ("assets", "assets")],          # logo + alert sound
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="USB_Fixator",
    debug=False,
    strip=False,
    upx=False,
    console=False,      # windowed GUI app; CLI use: python -m usbfix
    icon="assets/logo.ico",
)
