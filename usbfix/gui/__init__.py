"""GUI package — USB Fixator, PySide6 dark dashboard (v3.0)."""


def run():
    import sys

    from PySide6.QtCore import Qt
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from .. import APP_NAME, __version__
    from ..config import asset_path, load_settings
    from .i18n import RTL_LANGS
    from .theme import apply_theme
    from .main_window import MainWindow

    app = QApplication(sys.argv)
    settings = load_settings()
    apply_theme(app, settings.get("theme", "dark"))
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    logo = asset_path("logo.png")
    if logo.exists():
        app.setWindowIcon(QIcon(str(logo)))
    lang = settings.get("language", "fr")
    if lang not in ("fr", "en", "ar"):
        lang = "fr"
    app.setLayoutDirection(Qt.RightToLeft if lang in RTL_LANGS else Qt.LeftToRight)
    win = MainWindow()
    win.show()
    return app.exec()
