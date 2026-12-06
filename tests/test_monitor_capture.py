from pathlib import Path

from netra.core import fieldrun


SAMPLE_CSV = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:01,2026-12-06 10:00:00,2026-12-06 10:01:00,6,54,OPN,,, -42,20,0,0.0.0.0,8,CafeOpen,
Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
"""


class FakeReport:
    def __init__(self):
        self.wifi_networks = []
        self.messages = []
        self.calls = []

    def section(self, title):
        self.messages.append(title)

    def write(self, value=""):
        self.messages.append(value)

    def stream_command(self, label, command, timeout=300, **kwargs):
        self.calls.append((label, command, timeout, kwargs))
        if label == "Passive Wi-Fi channel survey":
            prefix = Path(command[command.index("--write") + 1])
            Path(str(prefix) + "-01.csv").write_text(SAMPLE_CSV, encoding="utf-8")
            Path(str(prefix) + "-01.cap").write_bytes(b"fake capture")
        elif label == "Convert 802.11 capture to final PCAPNG":
            Path(command[command.index("-w") + 1]).write_bytes(b"\x00" * 128)
        return 0


def test_monitor_capture_passes_exact_duration_and_stores_ap_inventory(tmp_path, monkeypatch):
    report = FakeReport()
    pcap = tmp_path / "traffic_capture.pcapng"

    monkeypatch.setattr(fieldrun.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(fieldrun, "yes_no", lambda _prompt: True)
    monkeypatch.setattr(fieldrun, "_privileged", lambda command: command)
    monkeypatch.setattr(
        fieldrun, "_monitor_interfaces",
        iter([set(), {"wlan0mon"}, {"wlan0mon"}]).__next__,
    )
    monkeypatch.setattr(
        fieldrun, "_probe_text",
        lambda command: (
            "active" if command[:2] == ["systemctl", "is-active"]
            else "enabled" if command[-2:] == ["WIFI", "radio"]
            else "--"
        ),
    )

    rc = fieldrun.capture_monitor(report, "wlan0", 60, pcap)

    survey_calls = [call for call in report.calls if call[0] == "Passive Wi-Fi channel survey"]
    assert len(survey_calls) == 1
    _label, _command, timeout, options = survey_calls[0]
    assert timeout == 60
    assert options["interrupt_on_timeout"] is True
    assert options["interrupt_grace_seconds"] == 2
    assert options["terminate_grace_seconds"] == 2
    assert options["kill_grace_seconds"] == 1
    assert rc == 0
    assert pcap.exists()
    assert report.wifi_networks[0]["ssid"] == "CafeOpen"
    assert report.wifi_networks[0]["is_open"] is True
    assert any(label == "Stop monitor mode" for label, *_ in report.calls)
