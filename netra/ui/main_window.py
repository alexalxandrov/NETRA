from __future__ import annotations

from collections import deque

import csv
import hashlib
import json
import os
import re
import shutil
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt, QProcess, QSettings, QTimer
from PySide6.QtGui import QAction, QFont, QBrush, QColor
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QStackedWidget, QTableWidget, QTableWidgetItem, QHeaderView,
    QComboBox, QFileDialog, QMessageBox, QLineEdit, QFormLayout, QDockWidget,
    QGridLayout, QProgressBar, QTabWidget, QDialog, QDialogButtonBox, QSpinBox, QCheckBox, QTextEdit,
)

from netra.core.database import Store
from netra.core.i18n import tr
from netra.core.packet import TsharkStreamParser, classify_packet, parse_tshark_interfaces
from netra.core.nmap import parse_nmap_xml
from netra.core.wifi import parse_nmcli_wifi
from netra.core.targets import validate_target
from netra.core.discovery import detect_interface_networks
from netra.ui.terminal import TerminalPane


DARK_QSS = """
QMainWindow, QWidget { background:#0b111a; color:#dce5f0; font-family:'Inter','Noto Sans',sans-serif; font-size:13px; }
QFrame#sidebar { background:#0e1723; border-right:1px solid #1c2a3a; }
QFrame#topbar, QFrame#card { background:#111d2b; border:1px solid #203147; border-radius:9px; }
QLabel#brand { color:#e9f2ff; font-size:18px; font-weight:800; letter-spacing:2px; }
QLabel#muted { color:#8494a9; }
QLabel#eyebrow { color:#7d94ae; font-size:10px; font-weight:700; letter-spacing:1.5px; }
QLabel#metric { color:#f3f7fc; font-size:26px; font-weight:700; }
QPushButton { background:#17283a; color:#dce8f5; border:1px solid #2b4058; border-radius:6px; padding:8px 12px; }
QPushButton:hover { background:#203a54; border-color:#4c789e; }
QPushButton:disabled { color:#64748b; background:#121d29; }
QPushButton#primary { background:#147d86; border-color:#1aa3a4; color:white; font-weight:700; }
QPushButton#danger { background:#642d3b; border-color:#934253; color:#ffe5e9; }
QPushButton#nav { text-align:left; background:transparent; border:0; padding:10px 12px; color:#aab9cb; }
QPushButton#nav:checked { background:#19334a; color:#8be0e0; border-left:3px solid #24b7b0; }
QPushButton#subtle { background:transparent; border:0; color:#91a5bc; padding:4px 8px; }
QLineEdit, QComboBox { background:#0b1521; border:1px solid #2a3b50; border-radius:6px; padding:8px; color:#e4edf7; }
QTableWidget { background:#0d1723; alternate-background-color:#101e2c; gridline-color:#1e3044; border:1px solid #203147; border-radius:7px; selection-background-color:#24516d; selection-color:#ffffff; outline:0; }
QTableWidget::item { padding:5px 7px; border-bottom:1px solid #172638; }
QTableWidget::item:hover { background:#1a3044; }
QHeaderView::section { background:#142337; color:#93a9c1; padding:10px 8px; border:0; border-bottom:1px solid #2b4058; font-weight:700; }
QTableCornerButton::section { background:#142337; border:0; }
QProgressBar { background:#142337; border:0; border-radius:4px; height:7px; text-align:center; }
QProgressBar::chunk { background:#23aaa5; border-radius:4px; }
QTextEdit#terminal { background:#080d14; color:#d5deea; border:1px solid #1b2a3a; border-radius:7px; font-family:'JetBrains Mono','DejaVu Sans Mono',monospace; font-size:12px; }
QMenuBar, QMenu { background:#0e1723; color:#dce5f0; }
QMenu::item:selected { background:#1c3a52; }
QStatusBar { background:#0e1723; color:#8494a9; border-top:1px solid #1c2a3a; }
QTabWidget::pane { border:1px solid #203147; }
"""

LIGHT_QSS = """
QMainWindow, QWidget { background:#f2f5f8; color:#172638; font-family:'Noto Sans',sans-serif; font-size:13px; }
QFrame#sidebar { background:#e7edf3; border-right:1px solid #ccd7e2; }
QFrame#topbar, QFrame#card { background:white; border:1px solid #d4dee8; border-radius:9px; }
QLabel#brand { color:#142b43; font-size:18px; font-weight:800; letter-spacing:2px; }
QLabel#muted { color:#61758a; }
QLabel#eyebrow { color:#607b96; font-size:10px; font-weight:700; letter-spacing:1.5px; }
QLabel#metric { color:#142b43; font-size:26px; font-weight:700; }
QPushButton { background:#e6edf4; color:#1b344d; border:1px solid #c6d3df; border-radius:6px; padding:8px 12px; }
QPushButton:hover { background:#d7e5f1; }
QPushButton#primary { background:#087f83; color:white; border-color:#087f83; font-weight:700; }
QPushButton#danger { background:#f7e4e7; color:#922f40; border-color:#e2b8c0; }
QPushButton#nav { text-align:left; background:transparent; border:0; padding:10px 12px; color:#435c74; }
QPushButton#nav:checked { background:#d4e6ef; color:#075f68; border-left:3px solid #078a8c; }
QLineEdit, QComboBox { background:white; border:1px solid #c6d3df; border-radius:6px; padding:8px; color:#172638; }
QTableWidget { background:white; alternate-background-color:#f4f7fa; gridline-color:#dce4eb; border:1px solid #d4dee8; border-radius:7px; selection-background-color:#c9e2ef; selection-color:#102b40; outline:0; }
QTableWidget::item { padding:5px 7px; border-bottom:1px solid #e7edf2; }
QTableWidget::item:hover { background:#e9f2f8; }
QHeaderView::section { background:#e8eef4; color:#526a81; padding:10px 8px; border:0; font-weight:700; }
QTextEdit#terminal { background:#101722; color:#d5deea; border:1px solid #26384b; border-radius:7px; font-family:monospace; }
QStatusBar { background:#e7edf3; color:#61758a; }
"""

FIELDS = ["frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
          "ipv6.src", "ipv6.dst", "frame.protocols", "frame.len", "_ws.col.info",
          "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
          "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "arp.dst.hw_mac"]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class MetricCard(QFrame):
    def __init__(self, title: str, value: str = "0"):
        super().__init__()
        self.setObjectName("card")
        box = QVBoxLayout(self)
        label = QLabel(title.upper())
        label.setObjectName("eyebrow")
        self.value = QLabel(value)
        self.value.setObjectName("metric")
        box.addWidget(label)
        box.addWidget(self.value)

    def set_value(self, value):
        self.value.setText(str(value))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = QSettings("NETRA", "NETRA")
        self.language = self.settings.value("language", "ru")
        self.store = Store()
        self.capture = None
        self.capture_path = None
        self.scan = None
        self.nmap_xml_buffer = ""
        self.wifi_buffer = ""
        self.nmap_target = ""
        self.nmap_kind = "discovery"
        self.nmap_started_at = None
        data_home = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
        self.capture_dir = data_home / "netra" / "captures"
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        self.export_dir = self.capture_dir.parent / "exports"
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.capture_dir.parent / "netra.log"
        self.capture_active = False
        self.packet_total = 0
        self.byte_total = 0
        self.packet_stream = TsharkStreamParser()
        self.started_at = None
        self.pending_packet_rows = deque(maxlen=5000)
        self.packet_ui_timer = QTimer(self)
        self.packet_ui_timer.setInterval(150)
        self.packet_ui_timer.timeout.connect(self._flush_packet_ui)
        self.metrics_refresh_timer = QTimer(self)
        self.metrics_refresh_timer.setInterval(1000)
        self.metrics_refresh_timer.timeout.connect(self._refresh_live_views)
        self.setWindowTitle("NETRA — Network Observatory")
        self.resize(1440, 920)
        self.setMinimumSize(1100, 720)
        self._build()
        self._apply_theme()
        self._refresh_metrics()
        self._log("╔══════════════════════════════════════════════════════════════╗", "info")
        self._log("║  N E T R A   /   NETWORK ENVIRONMENT OBSERVATORY            ║", "success")
        self._log("╚══════════════════════════════════════════════════════════════╝", "info")
        self._log("NETRA 0.1.0 · local workspace initialized", "success")

    def t(self, key):
        return tr(key, self.language)

    def _build(self):
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(218)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 18, 14, 14)
        brand = QLabel("NETRA")
        brand.setObjectName("brand")
        side.addWidget(brand)
        sub = QLabel(self.t("observatory"))
        sub.setObjectName("eyebrow")
        side.addWidget(sub)
        side.addSpacing(22)
        self.nav = {}
        self.stack = QStackedWidget()
        self.page_names = ["overview", "capture", "packets", "networks", "devices",
                           "services", "sessions", "forensics", "exports", "settings"]
        for key in self.page_names:
            button = QPushButton(self.t(key))
            button.setObjectName("nav")
            button.setCheckable(True)
            button.clicked.connect(lambda checked=False, k=key: self._navigate(k))
            side.addWidget(button)
            self.nav[key] = button
            self.stack.addWidget(self._make_page(key))
        side.addStretch()
        side.addWidget(QLabel(self.t("local_offline")))
        outer.addWidget(sidebar)

        content = QVBoxLayout()
        content.setContentsMargins(18, 14, 18, 10)
        content.setSpacing(10)
        top = QFrame()
        top.setObjectName("topbar")
        topbox = QHBoxLayout(top)
        self.page_title = QLabel(self.t("overview"))
        self.page_title.setStyleSheet("font-size:18px;font-weight:700")
        self.live_label = QLabel(self.t("live_idle"))
        self.live_label.setObjectName("muted")
        topbox.addWidget(self.page_title)
        topbox.addStretch()
        topbox.addWidget(self.live_label)
        self.lang_button = QPushButton("RU / EN")
        self.lang_button.clicked.connect(self._toggle_language)
        topbox.addWidget(self.lang_button)
        content.addWidget(top)
        content.addWidget(self.stack, 1)
        outer.addLayout(content, 1)

        dock = QDockWidget(self.t("terminal"), self)
        dock.setObjectName("processDock")
        dock.setAllowedAreas(Qt.DockWidgetArea.BottomDockWidgetArea)
        self.terminal = TerminalPane(self.t("terminal"), self.t("terminal_hint"))
        dock.setWidget(self.terminal)
        dock.setMinimumHeight(190)
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, dock)
        self.terminal_dock = dock
        self._build_menus()
        self.statusBar().showMessage(self.t("ready"))
        self.nav["overview"].setChecked(True)

    def _make_page(self, key):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(2, 8, 2, 2)
        layout.setSpacing(12)
        if key == "overview":
            cards = QGridLayout()
            self.metric_packets = MetricCard(self.t("packets_seen"))
            self.metric_devices = MetricCard(self.t("known_devices"))
            self.metric_networks = MetricCard(self.t("known_networks"))
            self.metric_events = MetricCard(self.t("events"))
            for i, card in enumerate([self.metric_packets, self.metric_devices, self.metric_networks, self.metric_events]):
                cards.addWidget(card, 0, i)
            layout.addLayout(cards)
            intro = QFrame()
            intro.setObjectName("card")
            box = QVBoxLayout(intro)
            title = QLabel(self.t("tagline"))
            title.setStyleSheet("font-size:22px;font-weight:700")
            desc = QLabel(self.t("passive") + "  ·  Local SQLite memory  ·  PCAPNG evidence  ·  Explicit active checks")
            desc.setObjectName("muted")
            box.addWidget(title)
            box.addWidget(desc)
            layout.addWidget(intro)
            event_clear_row = QHBoxLayout()
            event_clear_row.addStretch()
            event_clear_button = QPushButton(self.t("clear_events"))
            event_clear_button.setObjectName("danger")
            event_clear_button.clicked.connect(lambda: self._clear_section("overview"))
            event_clear_row.addWidget(event_clear_button)
            layout.addLayout(event_clear_row)
            self.overview_table = self._table([self.t("time_col"), self.t("event_col"), self.t("severity"), self.t("details")])
            layout.addWidget(self.overview_table, 1)
        elif key == "capture":
            card = QFrame()
            card.setObjectName("card")
            form = QVBoxLayout(card)
            form.addWidget(QLabel(self.t("capture_hint")))
            self.passive_discovery_check = QCheckBox(self.t("passive_discovery"))
            self.passive_discovery_check.setChecked(True)
            form.addWidget(self.passive_discovery_check)
            row = QHBoxLayout()
            self.interface_combo = QComboBox()
            self.refresh_button = QPushButton(self.t("refresh"))
            self.refresh_button.clicked.connect(self._refresh_interfaces)
            self.start_button = QPushButton(self.t("start"))
            self.start_button.setObjectName("primary")
            self.start_button.clicked.connect(self._start_capture)
            self.stop_button = QPushButton(self.t("stop"))
            self.stop_button.setObjectName("danger")
            self.stop_button.setEnabled(False)
            self.stop_button.clicked.connect(self._stop_capture)
            row.addWidget(QLabel(self.t("interface")))
            row.addWidget(self.interface_combo, 1)
            row.addWidget(self.refresh_button)
            row.addWidget(self.start_button)
            row.addWidget(self.stop_button)
            form.addLayout(row)
            file_row = QHBoxLayout()
            open_btn = QPushButton(self.t("open_file"))
            open_btn.clicked.connect(self._open_capture)
            file_row.addWidget(open_btn)
            file_row.addStretch()
            self.capture_progress = QProgressBar()
            self.capture_progress.setRange(0, 0)
            self.capture_progress.setVisible(False)
            file_row.addWidget(self.capture_progress, 1)
            form.addLayout(file_row)
            scan_row = QHBoxLayout()
            self.target_input = QLineEdit()
            self.target_input.setPlaceholderText(self.t("target") + "  ·  192.168.1.0/24")
            discover_btn = QPushButton(self.t("discover"))
            discover_btn.clicked.connect(lambda: self._active_scan(self.target_input.text(), service=False))
            self.subnet_scan_button = QPushButton(self.t("scan_local_subnet"))
            self.subnet_scan_button.clicked.connect(self._discover_selected_subnet)
            scan_row.addWidget(QLabel(self.t("active_scan")))
            scan_row.addWidget(self.target_input, 1)
            scan_row.addWidget(discover_btn)
            scan_row.addWidget(self.subnet_scan_button)
            self.scan_progress = QProgressBar()
            self.scan_progress.setRange(0, 100)
            self.scan_progress.setValue(0)
            self.scan_progress.setVisible(False)
            form.addLayout(scan_row)
            form.addWidget(self.scan_progress)
            layout.addWidget(card)
            layout.addWidget(self._table([self.t("time"), self.t("source"), self.t("destination"),
                                          self.t("protocol_col"), self.t("length"), self.t("info")]), 1)
            self.capture_table = layout.itemAt(1).widget()
            self.capture_table.cellClicked.connect(
                lambda row, column: self._show_packet_details(self.capture_table, row)
            )
        elif key == "packets":
            packet_legend = QLabel(self.t("packet_highlight_legend"))
            packet_legend.setObjectName("muted")
            layout.addWidget(packet_legend)
            filters = QHBoxLayout()
            self.packet_search = QLineEdit()
            self.packet_search.setPlaceholderText(self.t("filter_packets"))
            self.packet_search.textChanged.connect(self._filter_packet_rows)
            self.packet_category_filter = QComboBox()
            self.packet_category_filter.addItem(self.t("all_categories"), "all")
            for category in ("critical", "warning", "plaintext", "arp", "dns", "dhcp", "tls",
                             "http", "icmp", "discovery", "services", "secure", "transport", "normal"):
                self.packet_category_filter.addItem(category.upper(), category)
            self.packet_category_filter.currentIndexChanged.connect(self._filter_packet_rows)
            filters.addWidget(self.packet_search, 1)
            filters.addWidget(self.packet_category_filter)
            layout.addLayout(filters)
            self.packet_table = self._table(["#", self.t("time"), self.t("source"), self.t("destination"),
                                             self.t("protocol_col"), self.t("length"), self.t("info")])
            self.packet_table.cellClicked.connect(lambda row, column: self._show_packet_details(self.packet_table, row))
            layout.addWidget(self.packet_table, 1)
        elif key in ("networks", "devices", "services", "sessions"):
            if key == "sessions":
                layout.addWidget(QLabel(self.t("sessions") + " · TCP/UDP conversation history"))
            elif key == "networks":
                layout.addWidget(QLabel(self.t("wifi_cache_hint")))
                wifi_row = QHBoxLayout()
                wifi_refresh = QPushButton(self.t("refresh_wifi_cache"))
                wifi_refresh.clicked.connect(self._refresh_wifi_cache)
                wifi_row.addWidget(wifi_refresh)
                wifi_row.addStretch()
                layout.addLayout(wifi_row)
            headers = {
                "networks": [self.t("in_use"), self.t("ssid"), self.t("bssid"), self.t("channel"), self.t("frequency_mhz"), self.t("signal_pct"), self.t("security"), self.t("first_seen"), self.t("last_seen")],
                "devices": [self.t("ip"), self.t("mac"), self.t("hostname"), self.t("vendor"), self.t("os_guess"), self.t("first_seen"), self.t("last_seen")],
                "services": [self.t("ip"), self.t("protocol_col"), self.t("port"), self.t("state_col"), self.t("service"), self.t("product"), self.t("version")],
                "sessions": [self.t("start_col"), self.t("source_col"), self.t("destination"), self.t("protocol_col"), self.t("packets_col"), self.t("bytes_col")],
            }
            table = self._table(headers[key])
            setattr(self, key + "_table", table)
            layout.addWidget(table, 1)
            if key == "devices":
                table.cellClicked.connect(lambda row, column: self._show_device_details(row))
                btn = QPushButton(self.t("deep_scan"))
                btn.setObjectName("primary")
                btn.clicked.connect(self._scan_selected_device)
                layout.addWidget(btn)
            elif key == "networks":
                table.cellClicked.connect(lambda row, column: self._show_network_details(row))
        elif key == "forensics":
            card = QFrame()
            card.setObjectName("card")
            box = QVBoxLayout(card)
            box.addWidget(QLabel(self.t("offline_workspace")))
            box.addWidget(QLabel(self.t("offline_desc")))
            layout.addWidget(card)
            layout.addWidget(self._table([self.t("artifact"), self.t("type_col"), self.t("sha256"), self.t("source_col"), self.t("status_col")]), 1)
        elif key == "exports":
            card = QFrame()
            card.setObjectName("card")
            box = QVBoxLayout(card)
            box.addWidget(QLabel(self.t("export_profiles")))
            for name, detail in [
                ("MINIMUM", self.t("minimum_desc")),
                ("STANDARD", self.t("standard_desc")),
                ("FULL FORENSIC", self.t("forensic_desc")),
            ]:
                row = QHBoxLayout()
                row.addWidget(QLabel(name + " — " + detail), 1)
                button = QPushButton(self.t("export_json"))
                button.clicked.connect(lambda checked=False, n=name: self._export_json(n))
                row.addWidget(button)
                box.addLayout(row)
            layout.addWidget(card)
            layout.addStretch()
        elif key == "settings":
            card = QFrame()
            card.setObjectName("card")
            form = QFormLayout(card)
            self.language_combo = QComboBox()
            self.language_combo.addItem("Русский", "ru")
            self.language_combo.addItem("English", "en")
            self.language_combo.setCurrentIndex(0 if self.language == "ru" else 1)
            self.language_combo.currentIndexChanged.connect(self._set_language)
            self.theme_combo = QComboBox()
            self.theme_combo.addItem(self.t("dark"), "dark")
            self.theme_combo.addItem(self.t("light"), "light")
            self.theme_combo.setCurrentIndex(0 if self.settings.value("theme", "dark") == "dark" else 1)
            self.theme_combo.currentIndexChanged.connect(self._apply_theme)
            self.capture_file_mb = QSpinBox()
            self.capture_file_mb.setRange(10, 2048)
            self.capture_file_mb.setValue(int(self.settings.value("capture_file_mb", 100)))
            self.capture_file_mb.valueChanged.connect(
                lambda value: self.settings.setValue("capture_file_mb", value))
            self.capture_ring_files = QSpinBox()
            self.capture_ring_files.setRange(2, 100)
            self.capture_ring_files.setValue(int(self.settings.value("capture_ring_files", 10)))
            self.capture_ring_files.valueChanged.connect(
                lambda value: self.settings.setValue("capture_ring_files", value))
            form.addRow(self.t("language"), self.language_combo)
            form.addRow(self.t("theme"), self.theme_combo)
            form.addRow(self.t("capture_file_mb"), self.capture_file_mb)
            form.addRow(self.t("capture_ring_files"), self.capture_ring_files)
            form.addRow(self.t("storage"), QLabel(self.t("capture_retention_hint")))
            form.addRow(self.t("database"), QLabel(self.store.path))
            layout.addWidget(card)
            layout.addStretch()
        if key in ("capture", "packets", "networks", "devices", "services", "sessions", "forensics", "exports"):
            clear_row = QHBoxLayout()
            clear_row.addStretch()
            clear_button = QPushButton(self.t("clear_section"))
            clear_button.setObjectName("danger")
            clear_button.clicked.connect(lambda checked=False, section=key: self._clear_section(section))
            clear_row.addWidget(clear_button)
            layout.insertLayout(0, clear_row)
        elif key == "settings":
            clear_row = QHBoxLayout()
            clear_row.addStretch()
            clear_button = QPushButton(self.t("clear_all_data"))
            clear_button.setObjectName("danger")
            clear_button.clicked.connect(self._clear_all_data)
            clear_row.addWidget(clear_button)
            layout.insertLayout(0, clear_row)

        return page

    def _table(self, headers):
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setMouseTracking(True)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(31)
        table.setSortingEnabled(True)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setStretchLastSection(True)
        return table

    def _build_menus(self):
        bar = self.menuBar()

        file_menu = bar.addMenu(self.t("file"))
        open_action = QAction(self.t("open_file"), self)
        open_action.setShortcut("Ctrl+O")
        open_action.triggered.connect(self._open_capture)
        file_menu.addAction(open_action)
        export_action = QAction(self.t("exports"), self)
        export_action.triggered.connect(lambda: self._navigate("exports"))
        file_menu.addAction(export_action)
        file_menu.addSeparator()
        quit_action = QAction(self.t("quit"), self)
        quit_action.setShortcut("Ctrl+Q")
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        view_menu = bar.addMenu(self.t("view"))
        terminal_action = QAction(self.t("terminal"), self)
        terminal_action.setShortcut("Ctrl+Shift+T")
        terminal_action.setCheckable(True)
        terminal_action.setChecked(True)
        terminal_action.triggered.connect(self.terminal_dock.setVisible)
        view_menu.addAction(terminal_action)
        settings_action = QAction(self.t("settings"), self)
        settings_action.triggered.connect(lambda: self._navigate("settings"))
        view_menu.addAction(settings_action)

        tools_menu = bar.addMenu(self.t("tools"))
        refresh_action = QAction(self.t("refresh"), self)
        refresh_action.triggered.connect(self._refresh_interfaces)
        tools_menu.addAction(refresh_action)
        wifi_action = QAction(self.t("refresh_wifi_cache"), self)
        wifi_action.triggered.connect(self._refresh_wifi_cache)
        tools_menu.addAction(wifi_action)
        scan_action = QAction(self.t("active_scan"), self)
        scan_action.triggered.connect(lambda: self._navigate("capture"))
        tools_menu.addAction(scan_action)

        help_menu = bar.addMenu(self.t("help"))
        about = QAction(self.t("about"), self)
        about.triggered.connect(lambda: QMessageBox.about(self, "NETRA", self.t("about_text")))
        help_menu.addAction(about)

    def _navigate(self, key):
        index = self.page_names.index(key)
        self.stack.setCurrentIndex(index)
        self.page_title.setText(self.t(key))
        for name, button in self.nav.items():
            button.setChecked(name == key)
        if key == "devices":
            self._load_devices()
        elif key == "services":
            self._load_services()
        elif key == "sessions":
            self._load_sessions()
        elif key == "networks":
            self._load_networks()

    def _toggle_language(self):
        self.language = "en" if self.language == "ru" else "ru"
        self.settings.setValue("language", self.language)
        QMessageBox.information(self, "NETRA", self.t("language_restart"))
        self._log("Language changed to " + self.language + " · restart required", "info")

    def _set_language(self):
        if hasattr(self, "language_combo"):
            self.language = self.language_combo.currentData()
            self.settings.setValue("language", self.language)
            QMessageBox.information(self, "NETRA", self.t("language_restart"))

    def _apply_theme(self):
        theme = self.settings.value("theme", "dark")
        if hasattr(self, "theme_combo"):
            theme = self.theme_combo.currentData()
            self.settings.setValue("theme", theme)
        self.setStyleSheet(LIGHT_QSS if theme == "light" else DARK_QSS)

    def _log(self, text, level="normal"):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{stamp}] {text}"
        if hasattr(self, "terminal"):
            self.terminal.append(line, level)
        try:
            with self.log_path.open("a", encoding="utf-8") as log:
                log.write(line + "\n")
        except OSError:
            pass

    def _refresh_interfaces(self):
        if not shutil.which("tshark"):
            QMessageBox.warning(self, "NETRA", self.t("not_installed") + ": tshark")
            return
        self.interface_combo.clear()
        self._run_command("tshark", ["-D"], "interfaces")

    def _process_error(self, proc, mode, error):
        self._log(f"[{mode.upper()}] Process error: {proc.errorString()}", "error")
        if error == QProcess.ProcessError.FailedToStart:
            if mode in ("capture", "offline"):
                self.capture_active = False
                self.start_button.setEnabled(True)
                self.stop_button.setEnabled(False)
                self.capture_progress.setVisible(False)
                self.live_label.setText(self.t("live_idle"))
            if mode == "nmap":
                self.scan_progress.setVisible(False)
                self.scan_progress.setValue(0)

    def _run_command(self, program, args, mode):
        if self.scan and self.scan.state() != QProcess.ProcessState.NotRunning:
            self._log("Another process is already running.", "warning")
            return
        proc = QProcess(self)
        proc.setProgram(program)
        proc.setArguments(args)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        proc.readyReadStandardOutput.connect(lambda p=proc, m=mode: self._process_output(p, m, False))
        proc.readyReadStandardError.connect(lambda p=proc, m=mode: self._process_output(p, m, True))
        proc.finished.connect(lambda code, status, p=proc, m=mode: self._process_finished(p, m, code))
        proc.errorOccurred.connect(lambda error, p=proc, m=mode: self._process_error(p, m, error))
        self.scan = proc
        self._log("$ " + program + " " + " ".join(args), "info")
        proc.start()

    def _process_output(self, proc, mode, is_error):
        raw = bytes(proc.readAllStandardError() if is_error else proc.readAllStandardOutput()).decode(errors="replace")
        if mode == "interfaces":
            for value in parse_tshark_interfaces(raw):
                if value and self.interface_combo.findText(value) < 0:
                    self.interface_combo.addItem(value)
        elif mode == "wifi":
            if not is_error:
                self.wifi_buffer += raw
            elif raw.strip():
                self._log(raw.rstrip(), "warning")
        elif mode == "nmap":
            if not is_error:
                self.nmap_xml_buffer += raw
            else:
                for line in raw.splitlines():
                    match = re.search(r"About\s+([0-9.]+)% done; ETC: (.+?) \((.+?) remaining\)", line)
                    if match:
                        percent = max(0, min(100, int(float(match.group(1)))))
                        self.scan_progress.setValue(percent)
                        self._log(f"[NMAP] {percent}% · ETA {match.group(3)} · finish around {match.group(2)}", "info")
                    elif line.strip():
                        self._log(line.rstrip(), "warning")
        elif mode in ("capture", "offline"):
            if is_error:
                if raw.strip():
                    self._log(raw.rstrip(), "warning")
            else:
                self._consume_capture(raw, source_file=self.offline_file if mode == "offline" else "")

    def _process_finished(self, proc, mode, code):
        if mode in ("capture", "offline"):
            self._consume_capture("", source_file=self.offline_file if mode == "offline" else "", final=True)
            self.capture_active = False
            self.start_button.setEnabled(True)
            self.stop_button.setEnabled(False)
            self.capture_progress.setVisible(False)
            self.live_label.setText(self.t("live_idle"))
            self._log(self.t("capture_stopped") + f" · exit={code}", "success" if code == 0 else "warning")
        else:
            if mode == "wifi":
                try:
                    networks = parse_nmcli_wifi(self.wifi_buffer)
                    self.store.observe_networks(networks)
                    self._log(f"[WIFI] Cached observations imported · {len(networks)} BSSIDs · no rescan requested", "success")
                    self._load_networks()
                    self._refresh_metrics()
                except (ValueError, TypeError) as exc:
                    self._log(f"[WIFI] Could not import cached observations: {exc}", "error")
                self.wifi_buffer = ""
            if mode == "nmap":
                self.scan_progress.setVisible(False)
                self.scan_progress.setValue(0)
                try:
                    hosts = parse_nmap_xml(self.nmap_xml_buffer)
                    summary = self.store.record_nmap_results(
                        self.nmap_target, self.nmap_kind, hosts, code, self.nmap_started_at)
                    self._log(f"[NMAP] Inventory stored · {summary['hosts']} hosts · {summary['services']} services", "success")
                    self._load_devices()
                    self._load_services()
                except (ValueError, TypeError) as exc:
                    self._log(f"[NMAP] Could not import scan results: {exc}", "error")
                self.nmap_xml_buffer = ""
            self._log(f"Process finished · exit={code}", "success" if code == 0 else "warning")
        if mode == "interfaces" and self.interface_combo.count() == 0:
            self._log("No interfaces reported by TShark.", "warning")
        self._refresh_metrics()

    def _capture_args(self, interface, output_path):
        file_mb = int(self.settings.value("capture_file_mb", 100))
        ring_files = int(self.settings.value("capture_ring_files", 10))
        args = ["-n", "-l", "-b", f"filesize:{file_mb * 1024}",
                "-b", f"files:{ring_files}", "-i", interface,
                "-w", str(output_path), "-P", "-T", "fields",
                "-E", "separator=/t", "-E", "quote=d"]
        for field in FIELDS:
            args.extend(["-e", field])
        return args

    def _start_capture(self):
        if not shutil.which("tshark"):
            QMessageBox.warning(self, "NETRA", self.t("not_installed") + ": tshark")
            return
        if self.capture_active:
            return
        interface = self.interface_combo.currentText().strip()
        if not interface:
            QMessageBox.warning(self, "NETRA", self.t("no_interface"))
            return
        self.packet_total = 0
        self.byte_total = 0
        self.packet_stream.reset()
        self.pending_packet_rows.clear()
        self.capture_active = True
        self.started_at = time.monotonic()
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        self.capture_path = self.capture_dir / f"capture-{stamp}.pcapng"
        self.capture = QProcess(self)
        self.capture.setProgram("tshark")
        self.capture.setArguments(self._capture_args(interface, self.capture_path))
        self.capture.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        self.capture.readyReadStandardOutput.connect(
            lambda: self._process_output(self.capture, "capture", False))
        self.capture.readyReadStandardError.connect(
            lambda: self._process_output(self.capture, "capture", True))
        self.capture.errorOccurred.connect(
            lambda error: self._process_error(self.capture, "capture", error))
        self.capture.finished.connect(
            lambda code, status: self._process_finished(self.capture, "capture", code))
        self.capture.start()
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.capture_progress.setVisible(True)
        self.live_label.setText(self.t("live_capture"))
        self._log(f"[PCAPNG] TShark is retaining original packets: {self.capture_path}", "success")
        self._log(f"[CAPTURE] {self.t('capture_started')} · interface={interface}", "success")
        self.store.event("capture", "Live capture started")
        if self.passive_discovery_check.isChecked():
            self._log("[DISCOVERY] Passive ARP discovery enabled. No probes are sent; capture stays active until manually stopped or TShark exits.", "success")

    def _stop_capture(self):
        if self.capture and self.capture.state() != QProcess.ProcessState.NotRunning:
            self.capture.terminate()
            if not self.capture.waitForFinished(1500):
                self.capture.kill()
        self.capture_active = False
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.capture_progress.setVisible(False)
        self.live_label.setText(self.t("live_idle"))
        self.store.event("capture", "Live capture stopped")
        self._log(self.t("capture_stopped"), "warning")

    def _open_capture(self):
        if not shutil.which("tshark"):
            QMessageBox.warning(self, "NETRA", self.t("not_installed") + ": tshark")
            return
        path, _ = QFileDialog.getOpenFileName(self, self.t("open_file"), str(Path.home()),
                                               "Captures (*.pcap *.pcapng *.cap);;All files (*)")
        if not path:
            return
        if self.capture_active:
            QMessageBox.warning(self, "NETRA", "Stop live capture before opening an offline file.")
            return
        self.offline_file = path
        self.packet_stream.reset()
        self.packet_total = 0
        self.byte_total = 0
        args = ["-n", "-r", path, "-T", "fields", "-E", "separator=\t", "-E", "quote=d"]
        for field in FIELDS:
            args.extend(["-e", field])
        self._log(f"[OFFLINE] {self.t('offline_loaded')}: {path}", "success")
        self._run_command("tshark", args, "offline")

    def _consume_capture(self, raw, source_file="", final=False):
        rows = self.packet_stream.feed(raw, source_file, final=final)
        if not rows:
            return
        self.store.packet_many(rows)
        if self.passive_discovery_check.isChecked():
            identified = self.store.observe_arp_devices(rows)
            if identified:
                self._log(f"[DISCOVERY] {identified} new IPv4/MAC observation(s) learned passively from ARP", "success")
        previous_total = self.packet_total
        self.packet_total += len(rows)
        self.byte_total += sum(int(row.get("length") or 0) for row in rows)
        # Bound GUI work; all decoded packets are already safely stored in SQLite.
        self.pending_packet_rows.extend(rows)
        if self.packet_total // 500 > previous_total // 500:
            elapsed = max(0.1, time.monotonic() - (self.started_at or time.monotonic()))
            rate = self.packet_total / elapsed
            self._log(f"[CAPTURE] {self.packet_total:,} packets · {self.byte_total:,} bytes · {rate:.1f} pkt/s", "info")
        if self.pending_packet_rows and not self.packet_ui_timer.isActive():
            self.packet_ui_timer.start()
        if not self.metrics_refresh_timer.isActive():
            self.metrics_refresh_timer.start()

    def _filter_packet_rows(self, *_):
        table = getattr(self, "packet_table", None)
        if table is None:
            return
        query = self.packet_search.text().strip().casefold()
        category = self.packet_category_filter.currentData()
        for index in range(table.rowCount()):
            values = " ".join(table.item(index, col).text()
                              for col in range(table.columnCount()) if table.item(index, col)).casefold()
            first = table.item(index, 0)
            record = first.data(Qt.ItemDataRole.UserRole) if first else {}
            row_category = classify_packet(record) if isinstance(record, dict) else "normal"
            table.setRowHidden(index, (bool(query) and query not in values) or
                               (category != "all" and category != row_category))

    def _show_details_dialog(self, title, details):
        dialog = QDialog(self)
        dialog.setWindowTitle(title)
        dialog.resize(760, 560)
        layout = QVBoxLayout(dialog)
        view = QTextEdit()
        view.setReadOnly(True)
        view.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        view.setPlainText(details)
        layout.addWidget(view, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def _show_packet_details(self, table, row_index):
        first = table.item(row_index, 0)
        record = first.data(Qt.ItemDataRole.UserRole) if first else None
        if not isinstance(record, dict):
            return
        details = [
            f"Frame: {record.get('number', '')}", f"Timestamp (UTC): {record.get('time', '')}",
            f"Source: {record.get('src', '')}  {record.get('src_mac', '')}",
            f"Destination: {record.get('dst', '')}  {record.get('dst_mac', '')}",
            f"Protocol: {record.get('protocol', '')}",
            f"Protocol stack: {record.get('protocol_stack', '')}",
            f"Ports: {record.get('src_port', '')} → {record.get('dst_port', '')}",
            f"Length: {record.get('length', '')} bytes", f"Triage: {classify_packet(record)}",
            "", "DECODED SUMMARY", record.get("info", ""),
            "", f"Capture source: {record.get('source_file', '') or 'Live capture'}",
        ]
        self._show_details_dialog(f"Packet #{record.get('number') or row_index + 1}", "\n".join(details))

    def _show_device_details(self, row_index):
        if row_index < 0:
            return
        item = self.devices_table.item(row_index, 0)
        if item is None:
            return
        address = item.text()
        record = next((dict(x) for x in self.store.devices() if x["address"] == address), None)
        if not record:
            return
        related = [x for x in self.store.services(2000) if x["address"] == address]
        details = [
            f"IP address: {record.get('address') or ''}", f"MAC address: {record.get('mac') or 'Not observed'}",
            f"Hostname: {record.get('hostname') or 'Unknown'}", f"Vendor: {record.get('vendor') or 'Unknown'}",
            f"OS estimate: {record.get('os_guess') or 'Unknown'}",
            f"Observation source: {record.get('source') or 'Unknown'}",
            f"First seen: {record.get('first_seen') or ''}", f"Last seen: {record.get('last_seen') or ''}",
            "", f"DISCOVERED SERVICES ({len(related)})",
        ]
        details.extend(f"{x['protocol']}/{x['port']}  {x['state']}  {x['name'] or ''}  {x['product'] or ''} {x['version'] or ''}" for x in related)
        self._show_details_dialog(f"Device · {address}", "\n".join(details))

    def _show_network_details(self, row_index):
        if row_index < 0:
            return
        item = self.networks_table.item(row_index, 2)
        if item is None:
            return
        bssid = item.text()
        record = next((dict(x) for x in self.store.networks(1000) if x["bssid"] == bssid), None)
        if record:
            self._show_details_dialog(f"Wireless network · {bssid}",
                                      "\n".join(f"{key}: {value}" for key, value in record.items()))

    def _packet_table_item(self, value, row):
        item = QTableWidgetItem(str(value))
        category = classify_packet(row)
        palettes = {
            "critical": ("#602833", "#fff0f2", "#ffe0e5", "#501c25", "Possible malformed packet or error indicator"),
            "warning": ("#59451f", "#fff5d8", "#fff0c2", "#513900", "TCP/network event that may need review"),
            "arp": ("#203d58", "#eaf5ff", "#dceeff", "#15334d", "ARP address-resolution traffic"),
            "dns": ("#17483f", "#eafff8", "#d8f5ec", "#143f35", "DNS name-resolution traffic"),
            "dhcp": ("#44386d", "#f3edff", "#e9e0ff", "#392b61", "DHCP address-configuration traffic"),
            "tls": ("#254936", "#eaffef", "#dcf2e2", "#1e412d", "TLS/SSL encrypted-session traffic"),
            "http": ("#5a4327", "#fff3df", "#ffebcf", "#513819", "HTTP/QUIC web traffic"),
            "icmp": ("#344a70", "#eef3ff", "#e3ebff", "#293d63", "ICMP diagnostic/control traffic"),
            "plaintext": ("#713b27", "#fff0e6", "#ffe0d2", "#65301f", "Clear-text protocol or service; inspect exposure"),
            "discovery": ("#38566b", "#edf8ff", "#dceefa", "#29475b", "Local service discovery traffic"),
            "services": ("#59436e", "#f8edff", "#eee0fa", "#49365e", "Remote service or administration traffic"),
            "secure": ("#245447", "#eafff5", "#d8f2e8", "#1d463a", "SSH or encrypted remote administration traffic"),
            "transport": ("#354456", "#edf3f9", "#e0e8f0", "#293849", "TCP/UDP transport without deeper dissection"),
        }
        if category in palettes:
            dark = self.settings.value("theme", "dark") != "light"
            bg, fg = palettes[category][:2] if dark else palettes[category][2:4]
            item.setBackground(QBrush(QColor(bg)))
            item.setForeground(QBrush(QColor(fg)))
            item.setToolTip(palettes[category][4])
            item.setData(Qt.ItemDataRole.UserRole, category)
        return item

    def _flush_packet_ui(self):
        if not self.pending_packet_rows:
            self.packet_ui_timer.stop()
            return
        batch = [self.pending_packet_rows.popleft()
                 for _ in range(min(160, len(self.pending_packet_rows)))]
        for table_name in ("capture_table", "packet_table"):
            table = getattr(self, table_name, None)
            if table is None:
                continue
            sorting_was_enabled = table.isSortingEnabled()
            table.setSortingEnabled(False)
            table.setUpdatesEnabled(False)
            try:
                for row in batch:
                    index = table.rowCount()
                    table.insertRow(index)
                    values = [
                        row.get("number") or "", row.get("time", ""),
                        row.get("src", ""), row.get("dst", ""),
                        row.get("protocol", ""), row.get("length", ""),
                        row.get("info", ""),
                    ]
                    if table.columnCount() == 6:
                        values = values[1:]
                    for column, value in enumerate(values[:table.columnCount()]):
                        table.setItem(index, column, self._packet_table_item(value, row))
                    if table.columnCount() and table.item(index, 0):
                        table.item(index, 0).setData(Qt.ItemDataRole.UserRole, row)
                overflow = max(0, table.rowCount() - 1000)
                for _ in range(overflow):
                    table.removeRow(0)
            finally:
                table.setSortingEnabled(sorting_was_enabled)
                table.setUpdatesEnabled(True)
                table.viewport().update()
        self._filter_packet_rows()
        if not self.pending_packet_rows:
            self.packet_ui_timer.stop()

    def _refresh_live_views(self):
        self._refresh_metrics()
        current = self.page_names[self.stack.currentIndex()]
        if current == "sessions":
            self._load_sessions()
        elif current == "devices":
            self._load_devices()
        if not self.capture_active and not self.pending_packet_rows:
            self.metrics_refresh_timer.stop()

    def _refresh_metrics(self):
        counts = self.store.counts()
        if hasattr(self, "metric_packets"):
            self.metric_packets.set_value(f"{counts['packets']:,}")
            self.metric_devices.set_value(f"{counts['devices']:,}")
            self.metric_networks.set_value(f"{counts['networks']:,}")
            self.metric_events.set_value(f"{counts['events']:,}")
        if (hasattr(self, "overview_table")
                and self.stack.currentIndex() == self.page_names.index("overview")):
            self.overview_table.setRowCount(0)
            for event in self.store.events(100):
                row = self.overview_table.rowCount()
                self.overview_table.insertRow(row)
                values = [event["ts"], event["kind"], event["severity"], event["summary"]]
                for column, value in enumerate(values):
                    self.overview_table.setItem(row, column, QTableWidgetItem(str(value or "")))

    def _load_devices(self):
        if not hasattr(self, "devices_table"):
            return
        rows = self.store.devices()
        self.devices_table.setRowCount(0)
        for row in rows:
            r = self.devices_table.rowCount()
            self.devices_table.insertRow(r)
            for c, value in enumerate([row["address"], row["mac"], row["hostname"], row["vendor"],
                                       row["os_guess"], row["first_seen"], row["last_seen"]]):
                self.devices_table.setItem(r, c, QTableWidgetItem(str(value or "")))

    def _load_networks(self):
        table = getattr(self, "networks_table", None)
        if table is None:
            return
        table.setSortingEnabled(False)
        table.setRowCount(0)
        for item in self.store.networks(1000):
            row = table.rowCount()
            table.insertRow(row)
            values = ["●" if item["in_use"] else "", item["ssid"], item["bssid"],
                      item["channel"], item["frequency"], item["signal"], item["security"],
                      item["first_seen"], item["last_seen"]]
            for col, value in enumerate(values):
                table.setItem(row, col, QTableWidgetItem(str(value if value is not None else "")))
        table.setSortingEnabled(True)

    def _refresh_wifi_cache(self):
        if not shutil.which("nmcli"):
            QMessageBox.warning(self, "NETRA", self.t("not_installed") + ": nmcli")
            return
        self.wifi_buffer = ""
        args = ["-t", "--escape", "yes", "-f",
                "IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY",
                "dev", "wifi", "list", "--rescan", "yes"]
        self._log("[WIFI] Requesting a normal NetworkManager scan of nearby access points", "info")
        self._run_command("nmcli", args, "wifi")

    def _load_services(self):
        table = getattr(self, "services_table", None)
        if table is None:
            return
        table.setSortingEnabled(False)
        table.setRowCount(0)
        for item in self.store.services(2000):
            row = table.rowCount()
            table.insertRow(row)
            values = [item["address"], item["protocol"], item["port"], item["state"],
                      item["name"], item["product"], item["version"]]
            for col, value in enumerate(values):
                table.setItem(row, col, QTableWidgetItem(str(value if value is not None else "")))
        table.setSortingEnabled(True)

    def _load_sessions(self):
        table = getattr(self, "sessions_table", None)
        if table is None:
            return
        table.setSortingEnabled(False)
        table.setRowCount(0)
        for item in self.store.sessions(1000):
            row = table.rowCount()
            table.insertRow(row)
            values = [item["first_seen"], item["src"], item["dst"], item["protocol"],
                      item["packets"], item["bytes"]]
            for col, value in enumerate(values):
                table.setItem(row, col, QTableWidgetItem(str(value if value is not None else "")))
        table.setSortingEnabled(True)

    def _data_operation_allowed(self):
        if self.capture_active:
            QMessageBox.information(self, "NETRA", self.t("stop_capture_before_clear"))
            return False
        if self.scan and self.scan.state() != QProcess.ProcessState.NotRunning:
            QMessageBox.information(self, "NETRA", self.t("stop_process_before_clear"))
            return False
        return True

    def _delete_capture_files(self):
        deleted = 0
        for pattern in ("*.pcapng", "*.pcap", "*.cap"):
            for path in self.capture_dir.glob(pattern):
                try:
                    path.unlink()
                    deleted += 1
                except OSError as exc:
                    self._log(f"[DELETE] Could not remove {path}: {exc}", "error")
        return deleted

    def _delete_export_files(self):
        deleted = 0
        for pattern in ("*.json", "*.zip"):
            for path in self.export_dir.glob(pattern):
                try:
                    path.unlink()
                    deleted += 1
                except OSError as exc:
                    self._log(f"[DELETE] Could not remove {path}: {exc}", "error")
        return deleted

    def _clear_section(self, section):
        if not self._data_operation_allowed():
            return
        labels = {
            "overview": self.t("clear_events"), "capture": self.t("clear_capture_history"),
            "packets": self.t("clear_packets"), "networks": self.t("clear_networks"),
            "devices": self.t("clear_devices"), "services": self.t("clear_services"),
            "sessions": self.t("clear_sessions"), "forensics": self.t("clear_capture_files"),
            "exports": self.t("clear_exports"),
        }
        answer = QMessageBox.warning(
            self, "NETRA",
            self.t("confirm_section_clear").format(section=labels.get(section, section)),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        removed = 0
        if section == "overview":
            removed = self.store.clear_events()
        elif section == "capture":
            removed = self.store.clear_packets() + self.store.clear_sessions()
        elif section == "packets":
            removed = self.store.clear_packets()
        elif section == "networks":
            removed = self.store.clear_networks()
        elif section == "devices":
            removed = self.store.clear_devices()
        elif section == "services":
            removed = self.store.clear_services() + self.store.clear_scan_runs()
        elif section == "sessions":
            removed = self.store.clear_sessions()
        elif section == "forensics":
            removed = self._delete_capture_files()
        elif section == "exports":
            removed = self._delete_export_files()
        if section in ("capture", "packets"):
            self.pending_packet_rows.clear()
            self.packet_ui_timer.stop()
            for name in ("capture_table", "packet_table"):
                table = getattr(self, name, None)
                if table is not None:
                    table.setRowCount(0)
            self.packet_total = 0
            self.byte_total = 0
        elif section == "overview":
            self.overview_table.setRowCount(0)
        elif section == "networks":
            self._load_networks()
        elif section == "devices":
            self._load_devices()
        elif section == "services":
            self._load_services()
        elif section == "sessions":
            self._load_sessions()
        self._refresh_metrics()
        self._log(self.t("section_cleared").format(section=labels.get(section, section), count=removed), "warning")

    def _clear_all_data(self):
        if not self._data_operation_allowed():
            return
        answer = QMessageBox.warning(
            self, "NETRA", self.t("confirm_clear_all_data"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.pending_packet_rows.clear()
        self.packet_ui_timer.stop()
        self.metrics_refresh_timer.stop()
        counts = self.store.clear_all()
        deleted_captures = self._delete_capture_files()
        deleted_exports = self._delete_export_files()
        self.packet_total = 0
        self.byte_total = 0
        for name in ("overview_table", "capture_table", "packet_table", "networks_table",
                     "devices_table", "services_table", "sessions_table"):
            table = getattr(self, name, None)
            if table is not None:
                table.setRowCount(0)
        self.log_path.write_text("", encoding="utf-8")
        self._refresh_metrics()
        self._log(self.t("all_data_cleared").format(
            records=sum(counts.values()), captures=deleted_captures, exports=deleted_exports
        ), "warning")

    def _discover_selected_subnet(self):
        interface = self.interface_combo.currentText().strip()
        if not interface:
            QMessageBox.warning(self, "NETRA", self.t("no_interface"))
            return
        try:
            networks = detect_interface_networks(interface)
        except (RuntimeError, ValueError) as exc:
            QMessageBox.warning(self, "NETRA", str(exc))
            return
        if not networks:
            QMessageBox.information(self, "NETRA", self.t("no_local_subnet"))
            return
        if len(networks) == 1:
            target = networks[0]
        else:
            from PySide6.QtWidgets import QInputDialog
            target, accepted = QInputDialog.getItem(
                self, "NETRA", self.t("select_subnet"), networks, 0, False
            )
            if not accepted:
                return
        self.target_input.setText(target)
        self._active_scan(target, service=False)

    def _scan_selected_device(self):
        row = self.devices_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "NETRA", self.t("select_device"))
            return
        address = self.devices_table.item(row, 0).text()
        self._active_scan(address, service=True)

    def _active_scan(self, target, service=False):
        if not shutil.which("nmap"):
            QMessageBox.warning(self, "NETRA", self.t("not_installed") + ": nmap")
            return
        try:
            target = validate_target(target)
        except ValueError:
            QMessageBox.warning(self, "NETRA", self.t("invalid_target"))
            return
        answer = QMessageBox.warning(self, "NETRA", self.t("confirm_scan"),
                                     QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                                     QMessageBox.StandardButton.Cancel)
        if answer != QMessageBox.StandardButton.Yes:
            self._log(self.t("scan_cancelled"), "warning")
            return
        args = ["-n", "-v", "--stats-every", "2s", "-oX", "-"]
        if service:
            args.extend(["-sV", "--top-ports", "100"])
        else:
            # Host discovery only, with several standard probes to handle networks
            # that suppress ICMP echo. This is not a port scan.
            args.extend(["-sn", "-PE", "-PS22,80,443,445", "-PA80,443", "-PU53,161"])
        args.append(target)
        self.scan_progress.setValue(0)
        self.scan_progress.setVisible(True)
        self.nmap_xml_buffer = ""
        self.nmap_target = target
        self.nmap_kind = "service" if service else "discovery"
        self.nmap_started_at = datetime.now(timezone.utc).isoformat()
        self._log(f"[NMAP] {self.t('scan_started')} · {target}", "warning")
        self.store.event("scan", f"Nmap scan started: {target}", "warning")
        self._run_command("nmap", args, "nmap")

    def _export_json(self, profile):
        if profile == "FULL FORENSIC" and self.capture_active:
            QMessageBox.warning(self, "NETRA", "Stop live capture before creating a consistent full forensic archive.")
            return
        if profile == "FULL FORENSIC":
            path, _ = QFileDialog.getSaveFileName(self, "Export full NETRA archive", str(self.export_dir / "netra-full-forensic.zip"), "ZIP archive (*.zip)")
            if not path:
                return
            manifest = []
            self.store.checkpoint()
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for source in [Path(self.store.path), self.log_path]:
                    if source.exists():
                        digest = sha256_file(source)
                        archive.write(source, source.name)
                        manifest.append({"file": source.name, "sha256": digest, "bytes": source.stat().st_size})
                for source in sorted(self.capture_dir.glob("*.pcapng")):
                    digest = sha256_file(source)
                    archive.write(source, "captures/" + source.name, compress_type=zipfile.ZIP_STORED)
                    manifest.append({"file": "captures/" + source.name, "sha256": digest, "bytes": source.stat().st_size})
                archive.writestr("manifest.json", json.dumps({"created_at": time.time(), "files": manifest}, indent=2))
            self._log(f"[EXPORT] FULL FORENSIC archive written: {path}", "success")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export NETRA data", str(self.export_dir / f"netra-{profile.lower()}.json"), "JSON (*.json)")
        if not path:
            return
        data = {"profile": profile, "exported_at": time.time(), "counts": self.store.counts(),
                "devices": [dict(r) for r in self.store.devices()],
                "events": [dict(r) for r in self.store.events(10000)]}
        if profile == "STANDARD":
            data["packets"] = [dict(r) for r in self.store.recent_packets(100000)]
        Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        self._log(f"[EXPORT] {profile} archive written: {path}", "success")

    def closeEvent(self, event):
        for proc in (self.capture, self.scan):
            if proc and proc.state() != QProcess.ProcessState.NotRunning:
                proc.terminate()
                if not proc.waitForFinished(1000):
                    proc.kill()
        event.accept()
