#!/usr/bin/env python3
"""USB Fixator — GUI launcher (also the PyInstaller entry point)."""
import sys

from usbfix.cli import main

if __name__ == "__main__":
    sys.exit(main())
