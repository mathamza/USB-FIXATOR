"""USB Fixator main window (v3.0) — dark dashboard with KPI summary, vaccine badge,
progress/cancel, context menus, full whitelist/quarantine management, auto-USB detection,
deep scan-all, sound & tray alerts, and 4-language UI (FR/EN/AR-RTL/Darija)."""
from __future__ import annotations

import os
import queue
import time
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QAction, QColor, QDesktopServices, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QGroupBox,
    QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QMainWindow,
    QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSpinBox,
    QStatusBar, QSystemTrayIcon, QTabWidget, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget,
)

from .. import APP_NAME, __version__
from ..cleaner import Cleaner
from ..config import asset_path, load_settings, save_settings
from ..drives import eject_drive, list_drives
from ..history import History
from ..quarantine import Quarantine
from ..scanner import Finding, ScanResult, Scanner, sha256_file
from ..signatures import SignatureDB
from ..updater import update_signatures
from ..vaccinator import vaccinate, vaccine_status
from ..whitelist import Whitelist
from .i18n import LANGS, RTL_LANGS, tr
from .theme import SEV_COLORS
from .workers import CleanWorker, PersWorker, ScanAllWorker, ScanWorker

COL_FIX, COL_SEV, COL_CAT, COL_PATH, COL_DETAIL = range(5)
QCOL_ID, QCOL_DATE, QCOL_PATH, QCOL_CAT, QCOL_SEV, QCOL_SIZE = range(6)
WCOL_TYPE, WCOL_VALUE, WCOL_ADDED, WCOL_NOTE = range(4)
HCOL_DATE, HCOL_EVENT, HCOL_TARGET, HCOL_FILES, HCOL_THREATS, HCOL_DETAIL = range(6)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self.resize(1160, 780)
        self.setMinimumSize(880, 600)

        self.settings = load_settings()
        self.lang = self.settings.get("language", "fr")
        self.sig = SignatureDB.load_default()
        self.whitelist = Whitelist()
        self.quarantine = Quarantine()
        self.history = History()
        self._log_queue: queue.Queue = queue.Queue()
        self.scanner = Scanner(
            self.sig,
            whitelist=self.whitelist,
            log=self._threadsafe_log,
            workers=int(self.settings.get("deep_workers", 8)),
            check_signatures=bool(self.settings.get("check_signatures", True)),
        )
        self.cleaner = Cleaner(self.quarantine, log=self._threadsafe_log)
        self.drives: list = []
        self.last_result = None
        self.last_actions: list = []
        self._last_was_all = False
        self.worker = None
        self.all_worker = None
        self._updating_target = False
        self._force_quit = False
        self._known_removables: set[str] = set()
        self._scanall_results: list = []
        self._all_drives = 0
        self._all_files = 0
        self._q_entries: list = []

        self._build_ui()
        self._build_tray()
        self._build_menu()
        self._init_sound()
        self._retranslate()
        QApplication.instance().setLayoutDirection(
            Qt.RightToLeft if self.lang in RTL_LANGS else Qt.LeftToRight
        )

        self._log_timer = QTimer(self)
        self._log_timer.timeout.connect(self._drain_log_queue)
        self._log_timer.start(120)
        self._usb_timer = QTimer(self)
        self._usb_timer.timeout.connect(self._check_usb_changes)
        self._usb_timer.start(2500)

        self.refresh_drives()
        self._known_removables = {d.mountpoint for d in self.drives if d.is_removable}
        self.refresh_quarantine_table()
        self.refresh_whitelist_table()
        self.refresh_history_table()
        self._update_kpis()
        self._update_sig_info()

    # ==== translation helper ==================================================
    def _t(self, key: str, **fmt) -> str:
        return tr(self.lang, key, **fmt)

    # ==== KPI helper ==========================================================
    def _make_kpi_card(self, value_obj_name: str = "kpiValue") -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame()
        card.setObjectName("kpiCard")
        v = QVBoxLayout(card)
        v.setContentsMargins(12, 8, 12, 8)
        v.setSpacing(2)
        title = QLabel()
        title.setObjectName("kpiTitle")
        val = QLabel("0")
        val.setObjectName(value_obj_name)
        v.addWidget(title)
        v.addWidget(val)
        return card, title, val

    def _update_kpis(self) -> None:
        files = self.last_result.files_scanned if self.last_result else 0
        threats = self.last_result.threats() if self.last_result else 0
        self.kpi_files_val.setText(f"{files:,}")
        self.kpi_threats_val.setText(f"{threats:,}")
        self.kpi_threats_val.setObjectName("kpiValueRed" if threats > 0 else "kpiValueGreen")
        self.kpi_threats_val.style().unpolish(self.kpi_threats_val)
        self.kpi_threats_val.style().polish(self.kpi_threats_val)
        self.kpi_q_val.setText(f"{len(self._q_entries):,}")
        self.kpi_db_val.setText(f"v{self.sig.version}")
        self._update_vaccine_badge()

    def _update_vaccine_badge(self) -> None:
        target = self.target_edit.text().strip()
        state = vaccine_status(target) if target else "missing"
        if state not in ("vaccinated", "unprotected", "blocked_by_file"):
            state = "missing"
        txt = self._t(f"vac_state_{state}")
        self.vac_badge.setText(txt)
        self.vac_badge.setProperty("state", state)
        self.vac_badge.style().unpolish(self.vac_badge)
        self.vac_badge.style().polish(self.vac_badge)
        self.kpi_vac_val.setText(txt)

    def _update_sig_info(self) -> None:
        rules_n = len(self.sig.filename_rules) + len(self.sig.autorun_rules)
        self.set_sigs_info.setText(self._t(
            "set_sigs_info",
            v=self.sig.version,
            d=self.sig.updated or "—",
            h=len(self.sig.hashes),
            r=rules_n,
            p=self.sig.source,
        ))
        self.kpi_db_val.setText(f"v{self.sig.version}")

    # ==== UI construction =====================================================
    def _build_ui(self) -> None:
        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(14, 10, 14, 8)
        root.setSpacing(10)

        # ---- header: logo + title + version badge + language selector ----
        head = QHBoxLayout()
        logo_lbl = QLabel()
        logo_lbl.setObjectName("headerLogo")
        logo_path = asset_path("logo.png")
        if logo_path.exists():
            pix = QPixmap(str(logo_path)).scaled(46, 46, Qt.KeepAspectRatio,
                                                 Qt.SmoothTransformation)
            logo_lbl.setPixmap(pix)
        head.addWidget(logo_lbl)
        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        self.title_lbl = QLabel(APP_NAME)
        self.title_lbl.setObjectName("title")
        self.ver_badge = QLabel(f"v{__version__}")
        self.ver_badge.setObjectName("versionBadge")
        title_row.addWidget(self.title_lbl)
        title_row.addWidget(self.ver_badge, alignment=Qt.AlignVCenter)
        title_row.addStretch(1)
        self.sub_lbl = QLabel()
        self.sub_lbl.setObjectName("subtitle")
        vbox = QVBoxLayout()
        vbox.setSpacing(0)
        vbox.addLayout(title_row)
        vbox.addWidget(self.sub_lbl)
        head.addLayout(vbox)
        head.addStretch(1)
        self.lang_combo = QComboBox()
        for code, name in LANGS:
            self.lang_combo.addItem(name, code)
        idx = next((i for i, (c, _n) in enumerate(LANGS) if c == self.lang), 0)
        self.lang_combo.setCurrentIndex(idx)
        self.lang_combo.currentIndexChanged.connect(self._on_lang_changed)
        head.addWidget(self.lang_combo)
        self.theme_btn = QPushButton(self._theme_btn_label())
        self.theme_btn.setToolTip("Toggle Light / Dark mode")
        self.theme_btn.clicked.connect(self._toggle_theme)
        head.addWidget(self.theme_btn)
        root.addLayout(head)

        # ---- tabs ----
        self.tabs = QTabWidget()
        root.addWidget(self.tabs, stretch=1)
        self._build_scan_tab()
        self._build_quarantine_tab()
        self._build_whitelist_tab()
        self._build_history_tab()
        self._build_settings_tab()

        self.setCentralWidget(central)
        self.setStatusBar(QStatusBar())

    # ---- scan tab ------------------------------------------------------------
    def _build_scan_tab(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(10, 10, 10, 8)
        lay.setSpacing(9)

        # KPI summary cards
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        c1, self.kpi_files_lbl, self.kpi_files_val = self._make_kpi_card("kpiValue")
        c2, self.kpi_threats_lbl, self.kpi_threats_val = self._make_kpi_card("kpiValueGreen")
        c3, self.kpi_q_lbl, self.kpi_q_val = self._make_kpi_card("kpiValue")
        c4, self.kpi_db_lbl, self.kpi_db_val = self._make_kpi_card("kpiValue")
        c5, self.kpi_vac_lbl, self.kpi_vac_val = self._make_kpi_card("kpiValueAmber")
        for c in (c1, c2, c3, c4, c5):
            kpi_row.addWidget(c, stretch=1)
        lay.addLayout(kpi_row)

        row1 = QHBoxLayout()
        self.drive_lbl = QLabel()
        row1.addWidget(self.drive_lbl)
        self.drive_combo = QComboBox()
        self.drive_combo.currentIndexChanged.connect(self._on_drive_selected)
        row1.addWidget(self.drive_combo, stretch=1)
        self.vac_badge = QLabel("—")
        self.vac_badge.setObjectName("vacBadge")
        row1.addWidget(self.vac_badge)
        self.refresh_btn = QPushButton()
        self.refresh_btn.clicked.connect(self.refresh_drives)
        row1.addWidget(self.refresh_btn)
        self.eject_btn = QPushButton()
        self.eject_btn.clicked.connect(self.eject_clicked)
        row1.addWidget(self.eject_btn)
        lay.addLayout(row1)

        row1b = QHBoxLayout()
        self.target_lbl = QLabel()
        row1b.addWidget(self.target_lbl)
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("E:\\  /  C:\\Users\\…\\Desktop\\fakeusb")
        self.target_edit.textChanged.connect(lambda _t: self._update_vaccine_badge())
        row1b.addWidget(self.target_edit, stretch=1)
        self.browse_btn = QPushButton()
        self.browse_btn.clicked.connect(self._browse)
        row1b.addWidget(self.browse_btn)
        lay.addLayout(row1b)

        row2 = QHBoxLayout()
        self.scan_btn = QPushButton(); self.scan_btn.setObjectName("scanBtn")
        self.scan_btn.clicked.connect(lambda: self.start_scan(deep=False))
        self.deep_btn = QPushButton(); self.deep_btn.setObjectName("deepBtn")
        self.deep_btn.clicked.connect(lambda: self.start_scan(deep=True))
        self.all_btn = QPushButton(); self.all_btn.setObjectName("allBtn")
        self.all_btn.clicked.connect(self.start_scan_all)
        self.chk_all_deep = QCheckBox()
        self.stop_btn = QPushButton(); self.stop_btn.setObjectName("stopBtn")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_active_job)
        self.fix_btn = QPushButton(); self.fix_btn.setObjectName("fixBtn")
        self.fix_btn.clicked.connect(self.fix_selected)
        self.vac_btn = QPushButton(); self.vac_btn.setObjectName("vacBtn")
        self.vac_btn.clicked.connect(self.vaccinate_clicked)
        self.pers_btn = QPushButton()
        self.pers_btn.clicked.connect(self.persistence_clicked)
        self.rep_btn = QPushButton()
        rep_menu = QMenu(self.rep_btn)
        self.act_rep_html = QAction(self.rep_btn)
        self.act_rep_pdf = QAction(self.rep_btn)
        self.act_rep_md = QAction(self.rep_btn)
        self.act_rep_html.triggered.connect(lambda: self.report_clicked("html"))
        self.act_rep_pdf.triggered.connect(lambda: self.report_clicked("pdf"))
        self.act_rep_md.triggered.connect(lambda: self.report_clicked("md"))
        for a in (self.act_rep_html, self.act_rep_pdf, self.act_rep_md):
            rep_menu.addAction(a)
        self.rep_btn.setMenu(rep_menu)
        for b in (self.scan_btn, self.deep_btn, self.all_btn, self.chk_all_deep,
                  self.stop_btn, self.fix_btn, self.vac_btn, self.pers_btn, self.rep_btn):
            row2.addWidget(b)
        row2.addStretch(1)
        lay.addLayout(row2)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        self.progress.setFormat("")
        lay.addWidget(self.progress)

        # Filter + Select All/None bar
        flt_row = QHBoxLayout()
        self.findings_filter = QLineEdit()
        self.findings_filter.textChanged.connect(self._filter_findings_table)
        self.sel_all_btn = QPushButton()
        self.sel_all_btn.clicked.connect(lambda: self._set_all_checks(True))
        self.sel_none_btn = QPushButton()
        self.sel_none_btn.clicked.connect(lambda: self._set_all_checks(False))
        flt_row.addWidget(self.findings_filter, stretch=1)
        flt_row.addWidget(self.sel_all_btn)
        flt_row.addWidget(self.sel_none_btn)
        lay.addLayout(flt_row)

        self.table = QTableWidget(0, 5)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._findings_context_menu)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(COL_FIX, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(COL_SEV, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(COL_CAT, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(COL_PATH, QHeaderView.Stretch)
        header.setSectionResizeMode(COL_DETAIL, QHeaderView.Stretch)
        lay.addWidget(self.table, stretch=5)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(3000)
        lay.addWidget(self.log_view, stretch=2)

        self.tabs.addTab(page, "")

    # ---- quarantine tab ------------------------------------------------------
    def _build_quarantine_tab(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(10, 10, 10, 8)
        lay.setSpacing(10)
        self.q_filter = QLineEdit()
        self.q_filter.textChanged.connect(self._filter_quarantine_table)
        lay.addWidget(self.q_filter)
        self.q_table = QTableWidget(0, 6)
        self.q_table.verticalHeader().setVisible(False)
        self.q_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.q_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.q_table.setAlternatingRowColors(True)
        self.q_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.q_table.customContextMenuRequested.connect(self._quarantine_context_menu)
        self.q_table.horizontalHeader().setSectionResizeMode(QCOL_PATH, QHeaderView.Stretch)
        lay.addWidget(self.q_table, stretch=1)
        row = QHBoxLayout()
        self.q_restore_btn = QPushButton()
        self.q_restore_btn.clicked.connect(self.quarantine_restore)
        self.q_open_btn = QPushButton()
        self.q_open_btn.clicked.connect(self.quarantine_open_folder)
        self.q_delete_btn = QPushButton(); self.q_delete_btn.setObjectName("dangerBtn")
        self.q_delete_btn.clicked.connect(self.quarantine_delete)
        self.q_purge_btn = QPushButton(); self.q_purge_btn.setObjectName("dangerBtn")
        self.q_purge_btn.clicked.connect(self.quarantine_purge)
        self.q_refresh_btn = QPushButton()
        self.q_refresh_btn.clicked.connect(self.refresh_quarantine_table)
        row.addWidget(self.q_restore_btn)
        row.addWidget(self.q_open_btn)
        row.addWidget(self.q_delete_btn)
        row.addWidget(self.q_purge_btn)
        row.addStretch(1)
        row.addWidget(self.q_refresh_btn)
        lay.addLayout(row)
        self.tabs.addTab(page, "")

    # ---- whitelist tab -------------------------------------------------------
    def _build_whitelist_tab(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(10, 10, 10, 8)
        lay.setSpacing(10)
        self.wl_table = QTableWidget(0, 4)
        self.wl_table.verticalHeader().setVisible(False)
        self.wl_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.wl_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.wl_table.setAlternatingRowColors(True)
        wh = self.wl_table.horizontalHeader()
        wh.setSectionResizeMode(WCOL_TYPE, QHeaderView.ResizeToContents)
        wh.setSectionResizeMode(WCOL_VALUE, QHeaderView.Stretch)
        wh.setSectionResizeMode(WCOL_ADDED, QHeaderView.ResizeToContents)
        wh.setSectionResizeMode(WCOL_NOTE, QHeaderView.ResizeToContents)
        lay.addWidget(self.wl_table, stretch=1)
        self.wl_note_lbl = QLabel()
        lay.addWidget(self.wl_note_lbl)
        row = QHBoxLayout()
        self.wl_addfile_btn = QPushButton()
        self.wl_addfile_btn.clicked.connect(self.whitelist_add_file)
        self.wl_addhash_btn = QPushButton()
        self.wl_addhash_btn.clicked.connect(self.whitelist_add_hash)
        self.wl_addpath_btn = QPushButton()
        self.wl_addpath_btn.clicked.connect(self.whitelist_add_path)
        self.wl_remove_btn = QPushButton()
        self.wl_remove_btn.clicked.connect(self.whitelist_remove)
        row.addWidget(self.wl_addfile_btn)
        row.addWidget(self.wl_addhash_btn)
        row.addWidget(self.wl_addpath_btn)
        row.addStretch(1)
        row.addWidget(self.wl_remove_btn)
        lay.addLayout(row)
        self.tabs.addTab(page, "")

    # ---- history tab ---------------------------------------------------------
    def _build_history_tab(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(10, 10, 10, 8)
        lay.setSpacing(10)
        self.h_filter = QLineEdit()
        self.h_filter.textChanged.connect(self._filter_history_table)
        lay.addWidget(self.h_filter)
        self.h_table = QTableWidget(0, 6)
        self.h_table.verticalHeader().setVisible(False)
        self.h_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.h_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.h_table.setAlternatingRowColors(True)
        self.h_table.horizontalHeader().setSectionResizeMode(HCOL_DETAIL, QHeaderView.Stretch)
        lay.addWidget(self.h_table, stretch=1)
        row = QHBoxLayout()
        self.h_clear_btn = QPushButton(); self.h_clear_btn.setObjectName("dangerBtn")
        self.h_clear_btn.clicked.connect(self.history_clear)
        self.h_refresh_btn = QPushButton()
        self.h_refresh_btn.clicked.connect(self.refresh_history_table)
        row.addWidget(self.h_clear_btn)
        row.addStretch(1)
        row.addWidget(self.h_refresh_btn)
        lay.addLayout(row)
        self.tabs.addTab(page, "")

    # ---- settings tab --------------------------------------------------------
    def _build_settings_tab(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(14, 14, 14, 8)
        lay.setSpacing(12)

        self.grp_general = QGroupBox()
        gl = QVBoxLayout(self.grp_general)
        lang_row = QHBoxLayout()
        self.set_lang_lbl = QLabel()
        self.set_lang_combo = QComboBox()
        for code, name in LANGS:
            self.set_lang_combo.addItem(name, code)
        lang_row.addWidget(self.set_lang_lbl)
        lang_row.addWidget(self.set_lang_combo)
        lang_row.addStretch(1)
        gl.addLayout(lang_row)
        self.chk_auto = QCheckBox(); gl.addWidget(self.chk_auto)
        self.chk_auto_deep = QCheckBox(); gl.addWidget(self.chk_auto_deep)
        self.chk_sound = QCheckBox(); gl.addWidget(self.chk_sound)
        self.chk_notify = QCheckBox(); gl.addWidget(self.chk_notify)
        self.chk_tray_close = QCheckBox(); gl.addWidget(self.chk_tray_close)
        self.chk_check_sig = QCheckBox("Verify Authenticode digital signatures (Windows)"); gl.addWidget(self.chk_check_sig)
        self.chk_startup = QCheckBox(); gl.addWidget(self.chk_startup)
        lay.addWidget(self.grp_general)

        self.grp_sec = QGroupBox("Security & VirusTotal API")
        secl = QVBoxLayout(self.grp_sec)
        vt_row = QHBoxLayout()
        vt_row.addWidget(QLabel("VirusTotal API Key:"))
        self.edit_vt_key = QLineEdit()
        self.edit_vt_key.setEchoMode(QLineEdit.Password)
        self.edit_vt_key.setPlaceholderText("Optional SHA-256 lookup key (v3)")
        vt_row.addWidget(self.edit_vt_key, 1)
        secl.addLayout(vt_row)
        wp_row = QHBoxLayout()
        self.wp_status_lbl = QLabel("USB Write-Protect: ?")
        self.wp_toggle_btn = QPushButton("Toggle USB Write-Protect")
        self.wp_toggle_btn.clicked.connect(self.toggle_write_protect)
        wp_row.addWidget(self.wp_status_lbl, 1)
        wp_row.addWidget(self.wp_toggle_btn)
        secl.addLayout(wp_row)
        lay.addWidget(self.grp_sec)

        self.grp_perf = QGroupBox()
        pl = QHBoxLayout(self.grp_perf)
        self.set_workers_lbl = QLabel()
        self.spin_workers = QSpinBox()
        self.spin_workers.setRange(1, 32)
        pl.addWidget(self.set_workers_lbl)
        pl.addWidget(self.spin_workers)
        pl.addStretch(1)
        lay.addWidget(self.grp_perf)

        self.grp_sigs = QGroupBox()
        sl = QVBoxLayout(self.grp_sigs)
        self.set_sigs_info = QLabel()
        self.set_sigs_info.setWordWrap(True)
        sl.addWidget(self.set_sigs_info)
        srow = QHBoxLayout()
        self.set_sigs_file_btn = QPushButton()
        self.set_sigs_file_btn.clicked.connect(self.update_signatures_from_file)
        self.set_sigs_url_btn = QPushButton()
        self.set_sigs_url_btn.clicked.connect(self.update_signatures_from_url)
        self.set_sigs_btn = QPushButton()
        self.set_sigs_btn.clicked.connect(lambda: self._apply_sig_update(None))
        srow.addWidget(self.set_sigs_file_btn)
        srow.addWidget(self.set_sigs_url_btn)
        srow.addWidget(self.set_sigs_btn)
        srow.addStretch(1)
        sl.addLayout(srow)
        lay.addWidget(self.grp_sigs)

        row = QHBoxLayout()
        self.set_save_btn = QPushButton(); self.set_save_btn.setObjectName("scanBtn")
        self.set_save_btn.clicked.connect(self.settings_save)
        row.addWidget(self.set_save_btn)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        self.tabs.addTab(page, "")
        self._load_settings_widgets()

    # ==== tray + sound ========================================================
    def _build_tray(self) -> None:
        icon = QIcon(str(asset_path("logo.png"))) if asset_path("logo.png").exists() else QIcon()
        self.tray = QSystemTrayIcon(icon, self)
        menu = QMenu()
        self.tray_open = QAction(self)
        self.tray_open.triggered.connect(self._restore_from_tray)
        self.tray_exit = QAction(self)
        self.tray_exit.triggered.connect(self._quit_app)
        menu.addAction(self.tray_open)
        menu.addSeparator()
        menu.addAction(self.tray_exit)
        self.tray.setContextMenu(menu)
        self.tray.setToolTip(APP_NAME)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _on_tray_activated(self, reason) -> None:
        if reason == QSystemTrayIcon.DoubleClick:
            self._restore_from_tray()

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _quit_app(self) -> None:
        self._force_quit = True
        self.close()

    def _init_sound(self) -> None:
        self._sound = None
        wav = asset_path("alert.wav")
        if wav.exists():
            try:
                from PySide6.QtMultimedia import QSoundEffect
                self._sound = QSoundEffect(self)
                self._sound.setSource(QUrl.fromLocalFile(str(wav)))
                self._sound.setVolume(0.6)
            except Exception:
                self._sound = None

    def _alert_sound(self) -> None:
        if not self.settings.get("sound", True):
            return
        if self._sound is not None:
            try:
                self._sound.play()
                return
            except Exception:
                pass
        QApplication.beep()

    def _notify(self, title: str, body: str, error: bool = False) -> None:
        if not self.settings.get("notify", True):
            return
        try:
            self.tray.showMessage(
                title, body,
                QSystemTrayIcon.Critical if error else QSystemTrayIcon.Information,
                6000,
            )
        except Exception:
            pass

    # ==== i18n ================================================================
    def _theme_btn_label(self) -> str:
        cur = self.settings.get("theme", "dark")
        return "Light Mode" if cur == "dark" else "Dark Mode"

    def _toggle_theme(self) -> None:
        from .theme import apply_theme
        cur = self.settings.get("theme", "dark")
        nxt = "light" if cur == "dark" else "dark"
        self.settings["theme"] = nxt
        save_settings(self.settings)
        app = QApplication.instance()
        if app is not None:
            apply_theme(app, nxt)
        self.theme_btn.setText(self._theme_btn_label())

    def _on_lang_changed(self, index: int) -> None:
        code = self.lang_combo.itemData(index)
        if not code:
            return
        self.lang = code
        self.settings["language"] = code
        save_settings(self.settings)
        idx = self.set_lang_combo.findData(code)
        if idx >= 0:
            self.set_lang_combo.blockSignals(True)
            self.set_lang_combo.setCurrentIndex(idx)
            self.set_lang_combo.blockSignals(False)
        QApplication.instance().setLayoutDirection(
            Qt.RightToLeft if code in RTL_LANGS else Qt.LeftToRight
        )
        self._retranslate()

    def _retranslate(self) -> None:
        t = self._t
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self.title_lbl.setText(APP_NAME)
        self.sub_lbl.setText(t("app_sub"))
        self.tabs.setTabText(0, t("tab_scan"))
        self.tabs.setTabText(1, t("tab_quarantine"))
        self.tabs.setTabText(2, t("tab_whitelist"))
        self.tabs.setTabText(3, t("tab_history"))
        self.tabs.setTabText(4, t("tab_settings"))
        # KPIs
        self.kpi_files_lbl.setText(t("kpi_files"))
        self.kpi_threats_lbl.setText(t("kpi_threats"))
        self.kpi_q_lbl.setText(t("kpi_quarantine"))
        self.kpi_db_lbl.setText(t("kpi_db"))
        self.kpi_vac_lbl.setText(t("kpi_vaccine"))
        # scan tab
        self.drive_lbl.setText(t("drive_lbl"))
        self.target_lbl.setText(t("target_lbl"))
        self.refresh_btn.setText(t("btn_refresh"))
        self.eject_btn.setText(t("btn_eject"))
        self.browse_btn.setText(t("btn_browse"))
        self.scan_btn.setText(t("btn_quick"))
        self.deep_btn.setText(t("btn_deep"))
        self.all_btn.setText(t("btn_scanall"))
        self.chk_all_deep.setText(t("chk_all_deep"))
        self.stop_btn.setText(t("btn_stop"))
        self.fix_btn.setText(t("btn_fix"))
        self.vac_btn.setText(t("btn_vac"))
        self.pers_btn.setText(t("btn_pers"))
        self.rep_btn.setText(t("btn_report"))
        self.act_rep_html.setText(t("rep_html"))
        self.act_rep_pdf.setText(t("rep_pdf"))
        self.act_rep_md.setText(t("rep_md"))
        self.findings_filter.setPlaceholderText(t("filter_ph"))
        self.sel_all_btn.setText(t("btn_sel_all"))
        self.sel_none_btn.setText(t("btn_sel_none"))
        self.table.setHorizontalHeaderLabels([
            t("col_fix"), t("col_sev"), t("col_cat"), t("col_path"), t("col_detail")
        ])
        self.log_view.setPlaceholderText(t("log_ph"))
        # quarantine tab
        self.q_filter.setPlaceholderText(t("filter_ph"))
        self.q_table.setHorizontalHeaderLabels([
            t("q_id"), t("q_date"), t("q_orig"), t("q_cat"), t("q_sev"), t("q_size")
        ])
        self.q_restore_btn.setText(t("q_restore"))
        self.q_open_btn.setText(t("q_open"))
        self.q_delete_btn.setText(t("q_delete"))
        self.q_purge_btn.setText(t("q_purge"))
        self.q_refresh_btn.setText(t("btn_refresh"))
        # whitelist tab
        self.wl_table.setHorizontalHeaderLabels([
            t("wl_type"), t("wl_hash"), t("wl_added"), t("wl_note_col")
        ])
        self.wl_note_lbl.setText(t("wl_note"))
        self.wl_addfile_btn.setText(t("wl_add_file"))
        self.wl_addhash_btn.setText(t("wl_add_hash"))
        self.wl_addpath_btn.setText(t("wl_add_path"))
        self.wl_remove_btn.setText(t("wl_remove"))
        # history tab
        self.h_filter.setPlaceholderText(t("filter_ph"))
        self.h_table.setHorizontalHeaderLabels([
            t("h_date"), t("h_event"), t("h_target"),
            t("h_files"), t("h_threats"), t("h_detail"),
        ])
        self.h_clear_btn.setText(t("h_clear"))
        self.h_refresh_btn.setText(t("btn_refresh"))
        # settings tab
        self.grp_general.setTitle(t("grp_general"))
        self.grp_perf.setTitle(t("grp_perf"))
        self.grp_sigs.setTitle(t("grp_sigs"))
        self.set_lang_lbl.setText(t("set_lang"))
        self.chk_auto.setText(t("set_auto"))
        self.chk_auto_deep.setText(t("set_auto_deep"))
        self.chk_sound.setText(t("set_sound"))
        self.chk_notify.setText(t("set_notify"))
        self.chk_tray_close.setText(t("set_tray_close"))
        self.chk_startup.setText(t("set_startup"))
        self.set_workers_lbl.setText(t("set_workers"))
        self.set_sigs_file_btn.setText(t("set_sigs_file"))
        self.set_sigs_url_btn.setText(t("set_sigs_url"))
        self.set_sigs_btn.setText(t("set_sigs_refresh"))
        self.set_save_btn.setText(t("set_save"))
        self._update_sig_info()
        # menus + tray
        self.file_menu.setTitle(t("menu_file"))
        self.help_menu.setTitle(t("menu_help"))
        self.act_exit_menu.setText(t("act_exit"))
        self.act_about.setText(t("act_about"))
        self.tray_open.setText(t("tab_scan"))
        self.tray_exit.setText(t("act_exit"))
        self.statusBar().showMessage(t("ready"))
        self._update_vaccine_badge()

    # ==== menu ================================================================
    def _build_menu(self) -> None:
        bar = self.menuBar()
        self.file_menu = bar.addMenu("")
        self.act_exit_menu = QAction(self)
        self.act_exit_menu.triggered.connect(self._quit_app)
        self.file_menu.addAction(self.act_exit_menu)
        self.help_menu = bar.addMenu("")
        self.act_about = QAction(self)
        self.act_about.triggered.connect(self._about)
        self.help_menu.addAction(self.act_about)

    # ==== log helpers =========================================================
    def log(self, msg: str) -> None:
        self.log_view.appendPlainText(f"[{time.strftime('%H:%M:%S')}] {msg}")

    def _threadsafe_log(self, msg: str) -> None:
        self._log_queue.put(msg)

    def _drain_log_queue(self) -> None:
        while True:
            try:
                msg = self._log_queue.get_nowait()
            except queue.Empty:
                return
            self.log_view.appendPlainText(f"[{time.strftime('%H:%M:%S')}] {msg}")

    def _confirm(self, title: str, text: str, yes_label: str | None = None,
                 no_label: str | None = None) -> bool:
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Question)
        yes = box.addButton(yes_label or self._t("yes"), QMessageBox.YesRole)
        no = box.addButton(no_label or self._t("no"), QMessageBox.NoRole)
        box.setDefaultButton(no)
        box.exec()
        return box.clickedButton() is yes

    def _inform(self, title: str, text: str) -> None:
        QMessageBox.information(self, title, text)

    # ==== busy & progress management ==========================================
    def _set_busy(self, busy: bool) -> None:
        for b in (self.scan_btn, self.deep_btn, self.all_btn, self.chk_all_deep,
                  self.fix_btn, self.vac_btn, self.pers_btn, self.rep_btn, self.eject_btn):
            b.setEnabled(not busy)
        self.stop_btn.setEnabled(busy)
        if busy:
            self.progress.setRange(0, 0)
            self.progress.setFormat("")
            self.table.setSortingEnabled(False)
        else:
            self.progress.setRange(0, 1)
            self.progress.setValue(0)
            self.progress.setFormat("")
            self.table.setSortingEnabled(True)

    def _on_progress(self, done: int, total: int) -> None:
        if total > 0:
            self.progress.setRange(0, total)
            self.progress.setValue(done)
            self.progress.setFormat(f"%p%  ({done}/{total})")
        else:
            self.progress.setRange(0, 0)
            self.progress.setFormat("")

    def stop_active_job(self) -> None:
        if self.worker and self.worker.isRunning() and hasattr(self.worker, "cancel"):
            self.worker.cancel()
            self.log("Stopping current operation…")
        if self.all_worker and self.all_worker.isRunning() and hasattr(self.all_worker, "cancel"):
            self.all_worker.cancel()
            self.log("Stopping SCAN FOR ALL…")
        self.stop_btn.setEnabled(False)

    def _busy(self) -> bool:
        return bool((self.worker and self.worker.isRunning()) or
                    (self.all_worker and self.all_worker.isRunning()))

    # ==== drives ==============================================================
    def refresh_drives(self) -> None:
        self.drive_combo.blockSignals(True)
        self.drive_combo.clear()
        self.drives = list_drives()
        for d in self.drives:
            self.drive_combo.addItem(d.display())
        self.drive_combo.blockSignals(False)
        self.log(f"Found {len(self.drives)} drive(s), "
                 f"{sum(1 for d in self.drives if d.is_removable)} removable")
        if self.drives and not self.target_edit.text().strip():
            self._on_drive_selected(0)
        self._update_vaccine_badge()

    def _on_drive_selected(self, index: int) -> None:
        if self._updating_target or not (0 <= index < len(self.drives)):
            return
        self._updating_target = True
        self.target_edit.setText(self.drives[index].mountpoint)
        self._updating_target = False
        self._update_vaccine_badge()

    def eject_clicked(self) -> None:
        target = self.target_edit.text().strip()
        if not target:
            self._inform(APP_NAME, self._t("choose_first"))
            return
        ok, msg = eject_drive(target)
        if ok:
            self.log(self._t("eject_ok", t=target))
            self._inform(APP_NAME, self._t("eject_ok", t=target))
            self.refresh_drives()
        else:
            QMessageBox.warning(self, APP_NAME, self._t("eject_fail", t=target, m=msg))

    def _check_usb_changes(self) -> None:
        try:
            removables = {d.mountpoint for d in list_drives(removable_only=True)}
        except Exception:
            return
        if self._known_removables - removables:
            self.refresh_drives()
        new = removables - self._known_removables
        self._known_removables = removables
        if not new:
            return
        self.refresh_drives()
        auto_deep = bool(self.settings.get("auto_scan_deep", False))
        for mp in sorted(new):
            self.log(self._t("new_usb", t=mp))
            self._notify(APP_NAME, self._t("new_usb", t=mp))
            if self.settings.get("auto_scan", True) and not self._busy():
                self.target_edit.setText(mp)
                self.log(self._t("auto_started", t=mp))
                self.start_scan(deep=auto_deep, target=mp, quiet=True)

    # ==== scan ================================================================
    def start_scan(self, deep: bool = False, target: str | None = None,
                   quiet: bool = False) -> None:
        target = target or self.target_edit.text().strip()
        if not target:
            self._inform(APP_NAME, self._t("choose_first"))
            return
        if self._busy():
            return
        self._last_was_all = False
        if deep:
            self.log(self._t("deep_hint"))
        self.table.setRowCount(0)
        self.findings_filter.clear()
        self.log(f"{'DEEP ' if deep else ''}{self._t('scanning', t=target)}")
        self.statusBar().showMessage(self._t("scanning", t=target))
        self._set_busy(True)
        self.worker = ScanWorker(self.scanner, target, deep=deep, parent=self)
        self.worker.finding.connect(self._add_finding_row)
        self.worker.progress.connect(self._on_progress)
        self.worker.done.connect(lambda result, d=deep, tgt=target, q=quiet:
                                 self._on_scan_done(result, d, tgt, q))
        self.worker.start()

    def _add_finding_row(self, f) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)
        chk = QCheckBox()
        chk.setEnabled(bool(f.action))
        chk.setChecked(bool(f.action))
        self.table.setCellWidget(row, COL_FIX, chk)
        for col, value in ((COL_SEV, f.severity), (COL_CAT, f.category),
                           (COL_PATH, f.path), (COL_DETAIL, f.detail)):
            item = QTableWidgetItem(value)
            item.setData(Qt.UserRole, f)
            if col == COL_SEV:
                item.setForeground(QColor(SEV_COLORS.get(f.severity, "#e6e7ea")))
            if col == COL_PATH:
                sha = getattr(f, "sha256", "")
                item.setToolTip(f"{f.path}\nSHA-256: {sha}" if sha else f.path)
            self.table.setItem(row, col, item)

    def _on_scan_done(self, result, deep: bool, target: str, quiet: bool) -> None:
        self._set_busy(False)
        if isinstance(result, Exception):
            self.log(f"Scan failed: {result}")
            QMessageBox.critical(self, "Scan failed", str(result))
            self.statusBar().showMessage("Scan failed")
            return
        self.last_result = result
        counts = result.counts_by_severity()
        threats = result.threats()
        if getattr(result, "cancelled", False):
            msg = self._t("scan_cancelled", f=result.files_scanned, n=len(result.findings))
        else:
            msg = self._t("scan_done", d=f"{getattr(result, 'duration_s', 0.0):.2f}",
                          f=result.files_scanned, n=len(result.findings),
                          th=threats, e=len(result.errors))
        self.statusBar().showMessage(msg)
        self.log(msg)
        if result.errors:
            self.log(f"{len(result.errors)} read error(s), e.g.: {result.errors[0]}")
        self.history.add_event("deep_scan" if deep else "scan", target,
                               files=result.files_scanned, findings=counts)
        if not quiet and not getattr(result, "cancelled", False):
            if threats:
                self._alert_sound()
                self._notify(APP_NAME, self._t("threat_found", n=threats, t=target), error=True)
            else:
                self._notify(APP_NAME, self._t("clean_found", t=target))
        self._update_kpis()
        self.refresh_history_table()

    # ---- filter & bulk check helpers -----------------------------------------
    def _filter_table(self, table: QTableWidget, query: str) -> None:
        q = query.strip().lower()
        for row in range(table.rowCount()):
            if not q:
                table.setRowHidden(row, False)
                continue
            matched = False
            for col in range(table.columnCount()):
                it = table.item(row, col)
                if it and q in it.text().lower():
                    matched = True
                    break
            table.setRowHidden(row, not matched)

    def _filter_findings_table(self, text: str) -> None:
        self._filter_table(self.table, text)

    def _filter_quarantine_table(self, text: str) -> None:
        self._filter_table(self.q_table, text)

    def _filter_history_table(self, text: str) -> None:
        self._filter_table(self.h_table, text)

    def _set_all_checks(self, checked: bool) -> None:
        for row in range(self.table.rowCount()):
            if self.table.isRowHidden(row):
                continue
            chk = self.table.cellWidget(row, COL_FIX)
            if chk and chk.isEnabled():
                chk.setChecked(checked)

    # ---- right-click context menus -------------------------------------------
    def _findings_context_menu(self, pos) -> None:
        row = self.table.rowAt(pos.y())
        if row < 0:
            return
        item = self.table.item(row, COL_SEV)
        if not item:
            return
        f: Finding = item.data(Qt.UserRole)
        if not f:
            return
        menu = QMenu(self)
        act_copy_path = menu.addAction(self._t("ctx_copy_path"))
        act_copy_hash = menu.addAction(self._t("ctx_copy_hash"))
        act_vt = menu.addAction(self._t("ctx_vt"))
        act_open_dir = menu.addAction(self._t("ctx_open_dir"))
        menu.addSeparator()
        act_wl_hash = menu.addAction(self._t("ctx_wl_hash"))
        act_wl_path = menu.addAction(self._t("ctx_wl_path"))

        digest = getattr(f, "sha256", "") or ""
        act_copy_hash.setEnabled(bool(digest))
        act_vt.setEnabled(bool(digest))
        act_wl_hash.setEnabled(bool(digest) or os.path.isfile(f.path))
        act_open_dir.setEnabled(os.path.exists(f.path) or os.path.isdir(os.path.dirname(f.path)))

        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen is act_copy_path:
            QApplication.clipboard().setText(f.path)
        elif chosen is act_copy_hash and digest:
            QApplication.clipboard().setText(digest)
        elif chosen is act_vt and digest:
            QDesktopServices.openUrl(QUrl(f"https://www.virustotal.com/gui/file/{digest}"))
        elif chosen is act_open_dir:
            folder = f.path if os.path.isdir(f.path) else os.path.dirname(f.path)
            QDesktopServices.openUrl(QUrl.fromLocalFile(folder))
        elif chosen is act_wl_hash:
            try:
                h = digest or sha256_file(f.path)
                self.whitelist.add_hash(h, note=os.path.basename(f.path))
                self.log(f"whitelist: added hash {h[:16]}… ({os.path.basename(f.path)})")
                self.history.add_event("whitelist", f.path, detail=h[:16])
                self.refresh_whitelist_table()
            except (OSError, ValueError) as e:
                QMessageBox.warning(self, "Whitelist", str(e))
        elif chosen is act_wl_path:
            self.whitelist.add_path(f.path, note="from scan")
            self.log(f"whitelist: added path {f.path}")
            self.history.add_event("whitelist", f.path, detail="path")
            self.refresh_whitelist_table()

    def _quarantine_context_menu(self, pos) -> None:
        row = self.q_table.rowAt(pos.y())
        if row < 0:
            return
        eid = self.q_table.item(row, QCOL_ID).data(Qt.UserRole)
        entry = self.quarantine.get(eid)
        if not entry:
            return
        menu = QMenu(self)
        act_restore = menu.addAction(self._t("q_restore"))
        act_copy_hash = menu.addAction(self._t("ctx_copy_hash"))
        act_vt = menu.addAction(self._t("ctx_vt"))
        menu.addSeparator()
        act_del = menu.addAction(self._t("q_delete"))
        chosen = menu.exec(self.q_table.viewport().mapToGlobal(pos))
        if chosen is act_restore:
            self.quarantine_restore()
        elif chosen is act_copy_hash:
            QApplication.clipboard().setText(entry.sha256)
        elif chosen is act_vt:
            QDesktopServices.openUrl(QUrl(f"https://www.virustotal.com/gui/file/{entry.sha256}"))
        elif chosen is act_del:
            self.quarantine_delete()

    # ---- SCAN FOR ALL --------------------------------------------------------
    def start_scan_all(self) -> None:
        if self._busy():
            return
        if not self.drives:
            self.refresh_drives()
        mounts = [d.mountpoint for d in self.drives]
        if not mounts:
            self._inform(APP_NAME, self._t("choose_first"))
            return
        self._last_was_all = True
        deep = self.chk_all_deep.isChecked()
        self.table.setRowCount(0)
        self.findings_filter.clear()
        self._scanall_results = []
        self._all_drives = len(mounts)
        self._all_files = 0
        self.log(f"SCAN FOR ALL ({'DEEP' if deep else 'quick'}) → {', '.join(mounts)}")
        self.statusBar().showMessage(self._t("btn_scanall") + " …")
        self._set_busy(True)
        self.all_worker = ScanAllWorker(self.scanner, mounts, deep=deep, parent=self)
        self.all_worker.progress.connect(self._on_progress)
        self.all_worker.drive_done.connect(self._on_scanall_drive)
        self.all_worker.finished_all.connect(self._on_scanall_done)
        self.all_worker.start()

    def _on_scanall_drive(self, mp, result) -> None:
        if isinstance(result, Exception):
            self.log(f"{mp}: scan failed — {result}")
            return
        self._scanall_results.append(result)
        self._all_files += result.files_scanned
        for f in result.findings:
            self._add_finding_row(f)
        self.log(f"{mp}: {result.files_scanned} file(s), {len(result.findings)} finding(s)")
        self.history.add_event("scan_all", mp, files=result.files_scanned,
                               findings=result.counts_by_severity())

    def _on_scanall_done(self) -> None:
        self._set_busy(False)
        deep = self.chk_all_deep.isChecked()
        combined = ScanResult(target="ALL DRIVES", deep=deep)
        for r in self._scanall_results:
            combined.findings.extend(r.findings)
            combined.files_scanned += r.files_scanned
            combined.errors.extend(r.errors)
            combined.duration_s += r.duration_s
        self.last_result = combined
        threats = combined.threats()
        msg = self._t("scanall_done", d=len(self._scanall_results),
                      f=self._all_files, th=threats)
        self.statusBar().showMessage(msg)
        self.log(msg)
        if threats:
            self._alert_sound()
            self._notify(APP_NAME, self._t("threat_found", n=threats, t="ALL"), error=True)
        self._update_kpis()
        self.refresh_history_table()

    # ==== fix / clean =========================================================
    def _checked_findings(self) -> list:
        out = []
        for row in range(self.table.rowCount()):
            chk = self.table.cellWidget(row, COL_FIX)
            item = self.table.item(row, COL_SEV)
            if chk and chk.isChecked() and item:
                f = item.data(Qt.UserRole)
                if f and f.action:
                    out.append(f)
        return out

    def fix_selected(self) -> None:
        findings = self._checked_findings()
        if not findings:
            self._inform(self._t("fix_title"), self._t("no_fixable"))
            return
        nq = sum(1 for f in findings if f.action == "quarantine")
        nu = sum(1 for f in findings if f.action == "unhide")
        if not self._confirm(self._t("fix_title"), self._t("fix_body", q=nq, u=nu)):
            return
        self._apply_fixes(findings)

    def _apply_fixes(self, findings) -> None:
        self._set_busy(True)
        self.statusBar().showMessage(self._t("fixing"))
        self.worker = CleanWorker(self.cleaner, findings, self)
        self.worker.done.connect(self._on_clean_done)
        self.worker.start()

    def _on_clean_done(self, results) -> None:
        self._set_busy(False)
        ok = sum(1 for a in results if a["status"] in ("quarantined", "unhidden"))
        failed = sum(1 for a in results if a["status"] == "failed")
        self.last_actions = list(results)
        self.statusBar().showMessage(
            self._t("fix_done", ok=ok, n=len(results))
            + (f", {failed} failed" if failed else "")
        )
        target = self.last_result.target if self.last_result else ""
        self.history.add_event("clean", target, actions=ok,
                               detail=f"{ok} ok, {failed} failed")
        self.refresh_quarantine_table()
        self.refresh_history_table()
        # Only auto-vaccinate & re-scan when target is a real single folder/drive (not "ALL DRIVES")
        if results and target and not self._last_was_all and os.path.isdir(target):
            if self._confirm(self._t("vac_q_title"),
                             self._t("vac_q_body", ok=ok, n=len(results), t=target)):
                self._do_vaccinate(target)
            self.log("Re-scanning to confirm the drive is clean…")
            self.target_edit.setText(target)
            self.start_scan(target=target, quiet=True)
        else:
            self._update_kpis()

    # ==== vaccinate ===========================================================
    def vaccinate_clicked(self) -> None:
        target = self.target_edit.text().strip()
        if not target:
            self._inform(self._t("vac_q_title"), self._t("vac_pick"))
            return
        self._do_vaccinate(target)

    def _do_vaccinate(self, target: str) -> None:
        try:
            if vaccinate(target, log=self.log):
                self._inform(self._t("vac_q_title"), self._t("vac_ok", t=target))
                self.history.add_event("vaccinate", target, detail="vaccinated")
            else:
                self._inform(self._t("vac_q_title"), self._t("vac_already", t=target))
        except Exception as e:
            QMessageBox.critical(self, "Vaccinate failed", str(e))
        self._update_vaccine_badge()

    # ==== persistence =========================================================
    def persistence_clicked(self) -> None:
        self._set_busy(True)
        self.statusBar().showMessage(self._t("pers_run"))
        mounts = [d.mountpoint for d in self.drives if d.is_removable]
        self.worker = PersWorker(mounts, self)
        self.worker.done.connect(self._on_pers_done)
        self.worker.start()

    def _on_pers_done(self, findings) -> None:
        self._set_busy(False)
        if isinstance(findings, Exception):
            QMessageBox.critical(self, "Persistence scan failed", str(findings))
            return
        for f in findings:
            self._add_finding_row(Finding(
                path=f.location, category="persistence", severity=f.severity,
                detail=f"{f.name}: {f.command} — {f.reason}", action=None,
            ))
        high = sum(1 for f in findings if f.severity in ("high", "critical", "medium"))
        self.log(f"Persistence scan: {len(findings)} entry(ies), {high} suspicious")
        self.statusBar().showMessage(self._t("pers_done", n=len(findings), h=high))

    # ==== report ==============================================================
    def report_clicked(self, fmt: str) -> None:
        if self.last_result is None:
            self._inform(self._t("btn_report"), self._t("rep_none"))
            return
        from ..report import export_report
        try:
            paths = export_report(self.last_result, self.last_actions,
                                  self.quarantine.list(), fmt=fmt)
        except ImportError as e:
            QMessageBox.warning(self, "Report", str(e))
            return
        for p in paths:
            self.log(self._t("rep_written", p=p))
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(paths[-1].parent)))

    # ==== quarantine tab actions ==============================================
    def refresh_quarantine_table(self) -> None:
        self._q_entries = self.quarantine.list()
        self.q_table.setRowCount(0)
        for e in self._q_entries:
            row = self.q_table.rowCount()
            self.q_table.insertRow(row)
            for col, value in ((QCOL_ID, e.id), (QCOL_DATE, e.timestamp),
                               (QCOL_PATH, e.original_path), (QCOL_CAT, e.category),
                               (QCOL_SEV, e.severity), (QCOL_SIZE, f"{e.size:,} B")):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.UserRole, e.id)
                if col == QCOL_SEV:
                    item.setForeground(QColor(SEV_COLORS.get(e.severity, "#e6e7ea")))
                if col == QCOL_PATH:
                    item.setToolTip(f"{e.original_path}\nSHA-256: {e.sha256}")
                self.q_table.setItem(row, col, item)
        self._filter_quarantine_table(self.q_filter.text())
        self._update_kpis()

    def quarantine_restore(self) -> None:
        rows = {i.row() for i in self.q_table.selectedIndexes()}
        if not rows:
            self._inform(self._t("tab_quarantine"), self._t("q_pick"))
            return
        for row in sorted(rows):
            eid = self.q_table.item(row, QCOL_ID).data(Qt.UserRole)
            try:
                dest = self.quarantine.restore(eid)
                self.log(self._t("q_restored", p=dest))
                self.history.add_event("restore", str(dest), detail=f"id {eid}")
            except (KeyError, FileNotFoundError) as e:
                QMessageBox.warning(self, "Restore", str(e))
        self.refresh_quarantine_table()
        self.refresh_history_table()

    def quarantine_delete(self) -> None:
        rows = sorted({i.row() for i in self.q_table.selectedIndexes()})
        if not rows:
            self._inform(self._t("tab_quarantine"), self._t("q_pick"))
            return
        if not self._confirm(self._t("q_delete"), self._t("q_delete_q", n=len(rows))):
            return
        for row in rows:
            eid = self.q_table.item(row, QCOL_ID).data(Qt.UserRole)
            try:
                entry = self.quarantine.delete(eid)
                self.log(f"quarantine: permanently deleted {entry.id} ({entry.original_path})")
                self.history.add_event("q_delete", entry.original_path, detail=entry.id)
            except KeyError as e:
                QMessageBox.warning(self, "Quarantine", str(e))
        self.refresh_quarantine_table()
        self.refresh_history_table()

    def quarantine_purge(self) -> None:
        n = len(self._q_entries)
        if not n:
            self._inform(self._t("tab_quarantine"), self._t("q_empty"))
            return
        if not self._confirm(self._t("q_purge"), self._t("q_purge_q", n=n)):
            return
        removed = self.quarantine.purge()
        self.log(f"quarantine: purged {removed} item(s)")
        self.history.add_event("q_purge", "(quarantine)", detail=f"{removed} deleted")
        self.refresh_quarantine_table()
        self.refresh_history_table()

    def quarantine_open_folder(self) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.quarantine.store)))

    # ==== whitelist tab actions ===============================================
    def refresh_whitelist_table(self) -> None:
        rows = self.whitelist.list_entries()
        self.wl_table.setRowCount(0)
        for r in rows:
            row = self.wl_table.rowCount()
            self.wl_table.insertRow(row)
            self.wl_table.setItem(row, WCOL_TYPE, QTableWidgetItem(r["kind"].upper()))
            self.wl_table.setItem(row, WCOL_VALUE, QTableWidgetItem(r["value"]))
            self.wl_table.setItem(row, WCOL_ADDED, QTableWidgetItem(r["added"]))
            self.wl_table.setItem(row, WCOL_NOTE, QTableWidgetItem(r["note"]))

    def whitelist_add_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, self._t("wl_add_file"))
        if not path:
            return
        try:
            h = sha256_file(path)
            self.whitelist.add_hash(h, note=os.path.basename(path))
            self.log(f"whitelist: {path} ({h[:16]}…)")
            self.history.add_event("whitelist", path, detail=h[:16])
        except (OSError, ValueError) as e:
            QMessageBox.warning(self, "Whitelist", str(e))
        self.refresh_whitelist_table()

    def whitelist_add_hash(self) -> None:
        text, ok = QInputDialog.getText(self, self._t("wl_add_hash"), self._t("wl_hash_q"))
        if not ok or not text.strip():
            return
        try:
            self.whitelist.add_hash(text.strip())
            self.history.add_event("whitelist", "(hash)", detail=text.strip()[:16])
        except ValueError:
            QMessageBox.warning(self, "Whitelist", self._t("wl_bad_hash"))
        self.refresh_whitelist_table()

    def whitelist_add_path(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, self._t("wl_add_path"))
        if not path:
            return
        self.whitelist.add_path(path, note=os.path.basename(path))
        self.log(f"whitelist: added path {path}")
        self.history.add_event("whitelist", path, detail="path")
        self.refresh_whitelist_table()

    def whitelist_remove(self) -> None:
        rows = {i.row() for i in self.wl_table.selectedIndexes()}
        if not rows:
            self._inform(self._t("tab_whitelist"), self._t("wl_pick"))
            return
        for row in sorted(rows):
            item = self.wl_table.item(row, WCOL_VALUE)
            if item:
                self.whitelist.remove(item.text())
        self.refresh_whitelist_table()

    # ==== history tab actions =================================================
    def refresh_history_table(self) -> None:
        events = self.history.list()
        self.h_table.setRowCount(0)
        for ev in events:
            row = self.h_table.rowCount()
            self.h_table.insertRow(row)
            findings = ev.get("findings") or {}
            detail = " ".join(f"{k}:{v}" for k, v in findings.items() if v)
            values = (ev.get("ts", ""), ev.get("kind", ""), ev.get("target", ""),
                      str(ev.get("files", "")), str(ev.get("threats", "")),
                      detail or ev.get("detail", ""))
            for col, value in enumerate(values):
                self.h_table.setItem(row, col, QTableWidgetItem(str(value)))
        self._filter_history_table(self.h_filter.text())

    def history_clear(self) -> None:
        if not self._confirm(self._t("h_clear"), self._t("h_clear_q")):
            return
        n = self.history.clear()
        self.log(f"history: cleared {n} event(s)")
        self.refresh_history_table()

    # ==== settings ============================================================
    def _load_settings_widgets(self) -> None:
        s = self.settings
        idx = next((i for i, (c, _n) in enumerate(LANGS) if c == s.get("language")), 0)
        self.set_lang_combo.setCurrentIndex(idx)
        self.chk_auto.setChecked(bool(s.get("auto_scan", True)))
        self.chk_auto_deep.setChecked(bool(s.get("auto_scan_deep", False)))
        self.chk_sound.setChecked(bool(s.get("sound", True)))
        self.chk_notify.setChecked(bool(s.get("notify", True)))
        self.chk_tray_close.setChecked(bool(s.get("minimize_to_tray", False)))
        self.chk_check_sig.setChecked(bool(s.get("check_signatures", True)))
        self.edit_vt_key.setText(str(s.get("vt_api_key", "")))
        self.spin_workers.setValue(int(s.get("deep_workers", 8)))
        self._refresh_write_protect_label()
        from .. import startup as startup_mod
        self.chk_startup.setChecked(bool(startup_mod.status()))

    def _refresh_write_protect_label(self) -> None:
        from ..write_protect import get_write_protect
        enabled, msg = get_write_protect()
        self.wp_status_lbl.setText(f"USB Write-Protect: {'ON' if enabled else 'OFF'} ({msg})")

    def toggle_write_protect(self) -> None:
        from ..write_protect import get_write_protect, set_write_protect
        enabled, _ = get_write_protect()
        ok, msg = set_write_protect(not enabled)
        self.log(msg)
        self._refresh_write_protect_label()
        if ok:
            QMessageBox.information(self, APP_NAME, msg)
        else:
            QMessageBox.warning(self, APP_NAME, msg)

    def settings_save(self) -> None:
        s = self.settings
        s["language"] = self.set_lang_combo.currentData() or s.get("language", "fr")
        s["auto_scan"] = self.chk_auto.isChecked()
        s["auto_scan_deep"] = self.chk_auto_deep.isChecked()
        s["sound"] = self.chk_sound.isChecked()
        s["notify"] = self.chk_notify.isChecked()
        s["minimize_to_tray"] = self.chk_tray_close.isChecked()
        s["check_signatures"] = self.chk_check_sig.isChecked()
        s["vt_api_key"] = self.edit_vt_key.text().strip()
        s["deep_workers"] = int(self.spin_workers.value())
        save_settings(s)
        self.scanner.workers = s["deep_workers"]
        self.scanner.check_signatures = s["check_signatures"]
        self.lang = s["language"]
        self.lang_combo.setCurrentIndex(next(
            (i for i, (c, _n) in enumerate(LANGS) if c == self.lang), 0
        ))
        self._retranslate()
        from .. import startup as startup_mod
        try:
            if self.chk_startup.isChecked() and not startup_mod.status():
                startup_mod.enable(log=self.log)
            elif not self.chk_startup.isChecked() and startup_mod.status():
                startup_mod.disable(log=self.log)
        except Exception as e:
            QMessageBox.warning(self, "Startup", str(e))
        self.log(self._t("set_saved"))
        self.statusBar().showMessage(self._t("set_saved"), 4000)

    def update_signatures_from_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, self._t("set_sigs_file"), "", "JSON Files (*.json);;All Files (*)"
        )
        if path:
            self._apply_sig_update(path)

    def update_signatures_from_url(self) -> None:
        url, ok = QInputDialog.getText(self, self._t("set_sigs_url"), self._t("set_sigs_url_q"))
        if ok and url.strip():
            self._apply_sig_update(url.strip())

    def _apply_sig_update(self, source: str | None) -> None:
        try:
            summary = update_signatures(source=source, log=self.log)
        except Exception as e:
            QMessageBox.warning(self, "Signatures", str(e))
            return
        self.history.add_event("update_sigs", source or "", detail=f"v{summary['version']}")
        added_r = summary.get("added_filename_rules", 0) + summary.get("added_autorun_rules", 0)
        self._inform("Signatures", self._t(
            "sig_updated",
            n=summary["version"],
            h=summary.get("added_hashes", 0),
            r=added_r,
        ))
        self.sig = SignatureDB.load_default()
        self.scanner.sig = self.sig
        self.scanner._risky_tuple = tuple(sorted(self.sig.risky_exts))
        self._update_sig_info()
        self.refresh_history_table()

    # ==== about / exit ========================================================
    def _about(self) -> None:
        QMessageBox.about(
            self, APP_NAME,
            self._t("about_body", app=APP_NAME, v=__version__),
        )

    def _browse(self) -> None:
        path = QFileDialog.getExistingDirectory(self, self._t("btn_browse"))
        if path:
            self.target_edit.setText(path)
            self._update_vaccine_badge()

    def closeEvent(self, event) -> None:
        if not self._force_quit and self.settings.get("minimize_to_tray", False) and self.tray.isVisible():
            self.hide()
            self._notify(APP_NAME, self._t("minimized_tray"))
            event.ignore()
            return
        if self._confirm(self._t("exit_title"), self._t("exit_body")):
            self.tray.hide()
            event.accept()
        else:
            event.ignore()
