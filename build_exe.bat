@echo off
rem ---------------------------------------------------------------
rem USB Fixator - build a single-file Windows exe with PyInstaller
rem Creates a local venv so your system Python stays untouched.
rem Result: dist\USB_Fixator.exe
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo Python was not found in PATH. Install Python 3.10+ from python.org first.
    pause
    exit /b 1
)

if not exist venv (
    echo Creating virtual environment...
    python -m venv venv || (echo Failed to create venv & pause & exit /b 1)
)
call venv\Scripts\activate.bat

echo Installing dependencies...
python -m pip install --upgrade pip >nul
pip install -r requirements.txt pyinstaller || (echo Dependency install failed & pause & exit /b 1)

echo Building...
pyinstaller USBFixator.spec --noconfirm --clean || (echo Build failed & pause & exit /b 1)

echo.
echo Done: dist\USB_Fixator.exe
echo (first launch may show a SmartScreen warning: More info ^> Run anyway)
pause
