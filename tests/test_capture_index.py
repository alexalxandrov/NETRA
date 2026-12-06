import io

from netra.core.capture_index import index_capture
from netra.core.database import Store
from netra.core.fieldrun import Report
from netra.core.packet import FIELDS


def test_streaming_capture_index_persists_packet_dns_and_tls(tmp_path, monkeypatch):
    monkeypatch.setattr("netra.core.capture_index.get_supported_tshark_fields", lambda: FIELDS)
    monkeypatch.setattr("netra.core.capture_index._capture_frame_count", lambda _pcap: None)
    values = [
        "1", "1767225600.0", "", "", "192.0.2.1", "198.51.100.2",
        "", "", "eth:ip:udp:dns", "96", "Standard query", "", "", "53000", "53",
        "", "", "", "", "example.org", "www.example.org",
    ]
    line = ("\t".join(values) + "\n").encode()
    class FakeProcess:
        def __init__(self):
            self.stdout = io.BytesIO(line)
        def wait(self):
            return 0
        def poll(self):
            return 0

    monkeypatch.setattr(
        "netra.core.capture_index.subprocess.Popen",
        lambda *args, **kwargs: FakeProcess(),
    )
    pcap = tmp_path / "capture.pcapng"
    pcap.write_bytes(b"test")
    store = Store(str(tmp_path / "netra.sqlite3"))
    report = Report(tmp_path / "report.txt")
    report.packet_detail = True
    rc, summary = index_capture(pcap, store, report, batch_size=1, run_tag="test-run")
    report.close()

    assert rc == 0
    assert summary["packets"] == 1
    assert summary["dns_queries"] == [("example.org", 1)]
    assert summary["tls_names"] == [("www.example.org", 1)]
    packet = store.recent_packets(1)[0]
    assert packet["category"] == "dns"
    assert packet["dns_names"] == '["example.org"]'
    assert packet["tls_names"] == '["www.example.org"]'
    saved_report = (tmp_path / "report.txt").read_text(encoding="utf-8")
    diagnostics = (tmp_path / "diagnostics.log").read_text(encoding="utf-8")
    assert "КАДР 1" in diagnostics
    assert "example.org" in saved_report
    assert "APPLICATION ACTIVITY" in saved_report
    assert "DNS:" in saved_report


def test_russian_packet_explanations_continue_without_sqlite(tmp_path, monkeypatch):
    monkeypatch.setattr("netra.core.capture_index.get_supported_tshark_fields", lambda: FIELDS)
    monkeypatch.setattr("netra.core.capture_index._capture_frame_count", lambda _pcap: None)
    values = [
        "2", "1767225600.0", "", "", "192.0.2.1", "198.51.100.2",
        "", "", "eth:ip:udp:dns", "96", "Standard query", "", "", "53000", "53",
        "", "", "", "", "example.org", "",
    ]
    line = ("\t".join(values) + "\n").encode()

    class FakeProcess:
        def __init__(self):
            self.stdout = io.BytesIO(line)
        def wait(self):
            return 0
        def poll(self):
            return 0

    monkeypatch.setattr(
        "netra.core.capture_index.subprocess.Popen",
        lambda *args, **kwargs: FakeProcess(),
    )
    pcap = tmp_path / "capture.pcapng"
    pcap.write_bytes(b"test")
    report = Report(tmp_path / "report.txt")
    report.packet_detail = True
    rc, summary = index_capture(pcap, None, report, batch_size=1)
    report.close()

    assert rc == 0
    assert summary["packets"] == 1
    saved = (tmp_path / "report.txt").read_text(encoding="utf-8")
    details = (tmp_path / "diagnostics.log").read_text(encoding="utf-8")
    assert "КАДР 2" in details
    assert "192.0.2.1" in details


def test_index_capture_filters_selected_wifi_bssid(tmp_path, monkeypatch):
    monkeypatch.setattr("netra.core.capture_index.get_supported_tshark_fields", lambda: FIELDS)
    monkeypatch.setattr("netra.core.capture_index._capture_frame_count", lambda _pcap: None)
    captured = {}
    class FakeProcess:
        def __init__(self):
            self.stdout = io.BytesIO(b"")
        def wait(self):
            return 0
        def poll(self):
            return 0

    def fake_popen(command, **kwargs):
        captured["command"] = command
        return FakeProcess()

    monkeypatch.setattr("netra.core.capture_index.subprocess.Popen", fake_popen)
    pcap = tmp_path / "wifi.pcapng"
    pcap.write_bytes(b"test")
    report = Report(tmp_path / "report.txt")
    rc, summary = index_capture(
        pcap, None, report, wifi_bssid="AA:BB:CC:DD:EE:01"
    )
    report.close()
    command = captured["command"]
    assert rc == 0
    assert command[command.index("-Y") + 1] == "wlan.bssid == aa:bb:cc:dd:ee:01"
    assert summary["packets"] == 0


def test_index_capture_rejects_invalid_wifi_bssid(tmp_path):
    pcap = tmp_path / "wifi.pcapng"
    pcap.write_bytes(b"test")
    report = Report(tmp_path / "report.txt")
    try:
        try:
            index_capture(pcap, None, report, wifi_bssid="not-a-bssid")
        except ValueError as exc:
            assert "BSSID" in str(exc)
        else:
            raise AssertionError("invalid BSSID must be rejected")
    finally:
        report.close()
