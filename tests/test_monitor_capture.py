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

    def write_raw(self, value):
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
    labels = [label for label, *_ in report.calls]
    assert "Stop monitor mode" in labels
    assert labels.index("Stop monitor mode") < labels.index("Convert 802.11 capture to final PCAPNG")


def test_open_ap_association_requires_permission_and_uses_selected_bssid(monkeypatch):
    report = FakeReport()
    approvals = iter([True, True])
    prompts = []
    monkeypatch.setattr(fieldrun.shutil, "which", lambda name: "/usr/bin/nmcli" if name == "nmcli" else None)
    monkeypatch.setattr(fieldrun, "yes_no", lambda prompt: (prompts.append(prompt), next(approvals))[1])
    monkeypatch.setattr(fieldrun, "detect_scopes", lambda _report, _interface: ["192.168.88.0/24"])
    monkeypatch.setattr(fieldrun, "select_scopes", lambda _report, scopes: scopes)

    scopes = fieldrun.connect_to_open_access_point(
        report,
        "wlan0",
        {
            "ssid": "LabOpen",
            "bssid": "aa:bb:cc:dd:ee:01",
            "is_open": True,
            "security": "OPN",
        },
    )

    assert scopes == ["192.168.88.0/24"]
    assert len(prompts) == 2
    join = next(call for call in report.calls if call[0] == "Associate to operator-selected open AP")
    command = join[1]
    assert "LabOpen" in command
    assert "aa:bb:cc:dd:ee:01" in command
    assert "wlan0" in command


def test_protected_ap_is_never_associated_by_open_ap_helper(monkeypatch):
    report = FakeReport()
    monkeypatch.setattr(fieldrun.shutil, "which", lambda _name: "/usr/bin/nmcli")
    scopes = fieldrun.connect_to_open_access_point(
        report,
        "wlan0",
        {
            "ssid": "Protected",
            "bssid": "aa:bb:cc:dd:ee:02",
            "is_open": False,
            "security": "WPA2 CCMP PSK",
        },
    )
    assert scopes == []
    assert report.calls == []


def test_disconnected_wifi_adapter_without_ipv4_is_still_selectable(monkeypatch, capsys):
    class InterfaceReport:
        def __init__(self):
            self.output = []

        def section(self, _title):
            pass

        def write(self, value=""):
            self.output.append(value)

        def capture_command(self, label, command, timeout=300):
            if label == "List Linux network interfaces":
                return 0, '[{"ifname":"wlan1","operstate":"DOWN"},{"ifname":"eth0","operstate":"UP"}]', ""
            if label == "List TShark capture devices":
                return 0, "1. eth0" + chr(10), ""
            raise AssertionError(label)

    def probe(command, timeout=10):
        if command == ["ip", "-j", "-4", "addr", "show"]:
            return 0, "[]"
        if command == ["iw", "dev"]:
            return 0, "phy#0" + chr(10) + "\tInterface wlan1" + chr(10) + "\t\ttype managed" + chr(10)
        if command == ["ip", "-j", "route", "show", "default"]:
            return 0, "[]"
        raise AssertionError(command)

    report = InterfaceReport()
    monkeypatch.setattr(fieldrun, "_probe", probe)
    monkeypatch.setattr(fieldrun, "prompt_integer", lambda *_args: 1)

    interface, wireless = fieldrun.select_interface(report)

    assert interface == "wlan1"
    assert wireless is True
    assert "wlan1 | DOWN | Wi-Fi | IPv4 не назначен" in capsys.readouterr().out


def test_ap_names_cannot_inject_terminal_escape_sequences(capsys):
    from netra.core.wifi import parse_airodump_csv, select_captured_network

    raw = (
        "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
        "AA:BB:CC:DD:EE:03,2026-12-06 10:00:00,2026-12-06 10:01:00,1,54,OPN,,, -40,10,0,0.0.0.0,8,"
        + "Bad" + chr(27) + "[31mSSID,\n"
    )
    networks = parse_airodump_csv(raw)
    select_captured_network(networks, ask_input=lambda _prompt: "1")
    output = capsys.readouterr().out
    assert "\x1b[31m" not in output
    assert "Bad" in output
