import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from netra.ui.main_window import MainWindow


def test_main_window_builds_with_read_only_console(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    assert window.page_names == [
        "overview", "capture", "packets", "networks", "devices",
        "services", "sessions", "forensics", "exports", "settings",
    ]
    assert window.terminal.view.isReadOnly()
    assert window.sessions_table.columnCount() == 6
    assert window.devices_table.columnCount() == 7
    assert window.services_table.columnCount() == 7
    assert window.networks_table.columnCount() == 9
    assert window.passive_discovery_check.isChecked()
    assert window.packet_search.placeholderText()
    assert window.packet_category_filter.count() >= 10
    assert window.subnet_scan_button.text()
    assert window._capture_args("lo", tmp_path / "sample.pcapng").count("arp.src.proto_ipv4") == 1
    capture_args = window._capture_args("lo", tmp_path / "sample.pcapng")
    assert "-b" in capture_args and "files:10" in capture_args and "-w" in capture_args
    window.close()
    app.processEvents()
