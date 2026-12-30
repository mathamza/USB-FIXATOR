"""Professional Dark & Light themes for USB Fixator."""
from __future__ import annotations

from PySide6.QtGui import QColor, QPalette

# Default dark accent tokens (kept exported for existing imports)
GREEN = "#10b981"
RED   = "#ef4444"
AMBER = "#f59e0b"
BLUE  = "#2563eb"
DEEP  = "#6366f1"
MUTED = "#94a3b8"

SEV_COLORS = {
    "critical": RED,
    "high": RED,
    "medium": AMBER,
    "low": "#38bdf8",
    "info": MUTED,
}

_PALETTES = {
    "dark": {
        "bg": "#0f1419",
        "bg_alt": "#161c24",
        "bg_card": "#1a212b",
        "bg_hover": "#212a36",
        "bg_log": "#0b0f14",
        "line": "#2b3441",
        "text": "#e6edf3",
        "muted": "#8b949e",
        "green": "#10b981",
        "green_bg": "#0d2820",
        "red": "#ef4444",
        "red_bg": "#331618",
        "amber": "#f59e0b",
        "amber_bg": "#2e2413",
        "blue": "#2563eb",
        "deep": "#6366f1",
        "scan_fg": "#052e1e",
        "fix_fg": "#ffffff",
        "header_bg": "#1e2631",
        "tab_sel": "#1f2732",
        "alt_row": "#1a212b",
    },
    "light": {
        "bg": "#f6f8fa",
        "bg_alt": "#ffffff",
        "bg_card": "#ffffff",
        "bg_hover": "#eef2f6",
        "bg_log": "#f1f5f9",
        "line": "#d0d7de",
        "text": "#1f2328",
        "muted": "#656d76",
        "green": "#059669",
        "green_bg": "#ecfdf5",
        "red": "#dc2626",
        "red_bg": "#fef2f2",
        "amber": "#d97706",
        "amber_bg": "#fffbeb",
        "blue": "#2563eb",
        "deep": "#4f46e5",
        "scan_fg": "#ffffff",
        "fix_fg": "#ffffff",
        "header_bg": "#eef2f6",
        "tab_sel": "#ffffff",
        "alt_row": "#f6f8fa",
    },
}


def apply_theme(app, mode: str = "dark") -> None:
    """Apply 'dark' or 'light' theme to the QApplication."""
    key = "light" if str(mode).lower() == "light" else "dark"
    c = _PALETTES[key]

    app.setStyle("Fusion")
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor(c["bg"]))
    pal.setColor(QPalette.WindowText, QColor(c["text"]))
    pal.setColor(QPalette.Base, QColor(c["bg_alt"]))
    pal.setColor(QPalette.AlternateBase, QColor(c["alt_row"]))
    pal.setColor(QPalette.ToolTipBase, QColor(c["bg_alt"]))
    pal.setColor(QPalette.ToolTipText, QColor(c["text"]))
    pal.setColor(QPalette.Text, QColor(c["text"]))
    pal.setColor(QPalette.Button, QColor(c["bg_alt"]))
    pal.setColor(QPalette.ButtonText, QColor(c["text"]))
    pal.setColor(QPalette.Highlight, QColor(c["blue"]))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.PlaceholderText, QColor(c["muted"]))
    pal.setColor(QPalette.Disabled, QPalette.Text, QColor(c["muted"]))
    pal.setColor(QPalette.Disabled, QPalette.ButtonText, QColor(c["muted"]))
    app.setPalette(pal)

    app.setStyleSheet(f"""
        QWidget {{
            background: {c['bg']};
            color: {c['text']};
            font-family: 'Segoe UI', 'Inter', 'Arial', sans-serif;
            font-size: 13px;
        }}
        QLabel#title {{
            font-size: 20px;
            font-weight: 700;
            letter-spacing: 0.2px;
        }}
        QLabel#versionBadge {{
            background: {c['bg_hover']};
            color: {c['green']};
            border: 1px solid {c['line']};
            border-radius: 10px;
            padding: 2px 9px;
            font-size: 11px;
            font-weight: 600;
        }}
        QLabel#subtitle {{
            font-size: 12px;
            color: {c['muted']};
        }}
        QFrame#kpiCard {{
            background: {c['bg_card']};
            border: 1px solid {c['line']};
            border-radius: 8px;
        }}
        QLabel#kpiTitle {{
            font-size: 11px;
            font-weight: 600;
            color: {c['muted']};
            background: transparent;
        }}
        QLabel#kpiValue {{
            font-size: 18px;
            font-weight: 700;
            color: {c['text']};
            background: transparent;
        }}
        QLabel#kpiValueGreen {{
            font-size: 18px;
            font-weight: 700;
            color: {c['green']};
            background: transparent;
        }}
        QLabel#kpiValueRed {{
            font-size: 18px;
            font-weight: 700;
            color: {c['red']};
            background: transparent;
        }}
        QLabel#kpiValueAmber {{
            font-size: 14px;
            font-weight: 700;
            color: {c['amber']};
            background: transparent;
        }}
        QLabel#vacBadge {{
            border-radius: 6px;
            padding: 4px 10px;
            font-size: 12px;
            font-weight: 600;
            background: {c['bg_hover']};
            border: 1px solid {c['line']};
            color: {c['muted']};
        }}
        QLabel#vacBadge[state="vaccinated"] {{
            background: {c['green_bg']};
            border-color: {c['green']};
            color: {c['green']};
        }}
        QLabel#vacBadge[state="unprotected"] {{
            background: {c['amber_bg']};
            border-color: {c['amber']};
            color: {c['amber']};
        }}
        QLabel#vacBadge[state="blocked_by_file"] {{
            background: {c['red_bg']};
            border-color: {c['red']};
            color: {c['red']};
        }}
        QComboBox, QLineEdit, QSpinBox {{
            background: {c['bg_alt']};
            border: 1px solid {c['line']};
            border-radius: 6px;
            padding: 6px 9px;
        }}
        QComboBox:focus, QLineEdit:focus, QSpinBox:focus {{
            border-color: {c['blue']};
        }}
        QPushButton {{
            background: {c['bg_alt']};
            border: 1px solid {c['line']};
            border-radius: 6px;
            padding: 7px 14px;
            font-weight: 500;
        }}
        QPushButton:hover {{
            background: {c['bg_hover']};
            border-color: {c['blue']};
        }}
        QPushButton#scanBtn {{
            background: {c['green']};
            color: {c['scan_fg']};
            font-weight: 600;
            border: none;
        }}
        QPushButton#deepBtn {{
            background: {c['deep']};
            color: #ffffff;
            font-weight: 600;
            border: none;
        }}
        QPushButton#allBtn {{
            background: {c['blue']};
            color: #ffffff;
            font-weight: 600;
            border: none;
        }}
        QPushButton#fixBtn {{
            background: {c['red']};
            color: {c['fix_fg']};
            font-weight: 600;
            border: none;
        }}
        QPushButton#vacBtn {{
            background: {c['blue']};
            color: #ffffff;
            font-weight: 600;
            border: none;
        }}
        QPushButton#stopBtn {{
            background: {c['red_bg']};
            color: {c['red']};
            border: 1px solid {c['red']};
            font-weight: 600;
        }}
        QPushButton#dangerBtn {{
            background: {c['red_bg']};
            color: {c['red']};
            border: 1px solid {c['red']};
            font-weight: 600;
        }}
        QPushButton:disabled {{
            background: {c['line']};
            color: {c['muted']};
            border: none;
        }}
        QTableWidget {{
            background: {c['bg_alt']};
            alternate-background-color: {c['alt_row']};
            gridline-color: {c['line']};
            border: 1px solid {c['line']};
            border-radius: 6px;
        }}
        QHeaderView::section {{
            background: {c['header_bg']};
            color: {c['text']};
            border: none;
            border-bottom: 1px solid {c['line']};
            padding: 7px 8px;
            font-weight: 600;
        }}
        QProgressBar {{
            border: 1px solid {c['line']};
            border-radius: 6px;
            background: {c['bg_alt']};
            text-align: center;
            min-height: 16px;
            max-height: 18px;
            font-size: 11px;
            color: {c['text']};
        }}
        QProgressBar::chunk {{
            background: {c['green']};
            border-radius: 5px;
        }}
        QPlainTextEdit {{
            background: {c['bg_log']};
            border: 1px solid {c['line']};
            border-radius: 6px;
            color: {c['text']};
            font-family: 'Consolas', 'Cascadia Mono', 'DejaVu Sans Mono', monospace;
            font-size: 12px;
        }}
        QStatusBar {{
            background: {c['bg_alt']};
            color: {c['muted']};
            border-top: 1px solid {c['line']};
        }}
        QCheckBox {{
            spacing: 7px;
        }}
        QMenu {{
            background: {c['bg_alt']};
            border: 1px solid {c['line']};
        }}
        QMenu::item {{
            padding: 6px 24px 6px 12px;
        }}
        QMenu::item:selected {{
            background: {c['blue']};
            color: #ffffff;
        }}
        QMenuBar {{
            background: {c['bg']};
            border-bottom: 1px solid {c['line']};
        }}
        QMenuBar::item {{
            padding: 5px 10px;
            background: transparent;
        }}
        QMenuBar::item:selected {{
            background: {c['bg_hover']};
        }}
        QTabWidget::pane {{
            border: 1px solid {c['line']};
            border-radius: 6px;
            top: -1px;
        }}
        QTabBar::tab {{
            background: {c['bg_alt']};
            border: 1px solid {c['line']};
            padding: 8px 18px;
            margin-right: 3px;
            border-top-left-radius: 6px;
            border-top-right-radius: 6px;
            font-weight: 500;
        }}
        QTabBar::tab:selected {{
            background: {c['tab_sel']};
            border-bottom: 2px solid {c['green']};
            font-weight: 600;
        }}
        QGroupBox {{
            border: 1px solid {c['line']};
            border-radius: 8px;
            margin-top: 10px;
            padding: 12px 12px 10px 12px;
            font-weight: 600;
        }}
        QGroupBox::title {{
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 6px;
            color: {c['green']};
        }}
        QToolTip {{
            background: {c['bg_alt']};
            color: {c['text']};
            border: 1px solid {c['line']};
        }}
        QMessageBox {{
            background: {c['bg']};
        }}
        QLabel#headerLogo {{
            background: transparent;
        }}
    """)


def apply_dark(app) -> None:
    apply_theme(app, "dark")
