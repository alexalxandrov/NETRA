import json
import pytest

from netra.cli import create_run_dir, main
from netra.core.fieldrun import (Report, detect_interface, detect_scopes, discover_hosts, parse_nmap_xml, potential_entry_points, quick_port_scan, validate_scope)


@pytest.mark.parametrize("value,expected", [
    ("192.168.1.0/24", "192.168.1.0/24"),
    ("10.0.0.7", "10.0.0.7/32"),
    ("172.16.0.0/20", "172.16.0.0/20"),
])
def test_validate_scope_accepts_bounded_private_ipv4(value, expected):
    assert validate_scope(value) == expected


@pytest.mark.parametrize("value", [
    "example.com", "8.8.8.8", "192.168.0.0/16", "10.0.0.0/8", "",
    "192.168.1.1; id", "2001:4860:4860::8888",
])
def test_validate_scope_rejects_out_of_scope_or_oversized_targets(value):
    with pytest.raises(ValueError):
        validate_scope(value)


def test_cli_module_does_not_import_qt():
    import sys
    assert "PySide6" not in sys.modules


def test_create_run_dir_uses_visible_default_not_local(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("NETRA_OUTPUT_DIR", raising=False)

    result = create_run_dir()

    assert result.parent == tmp_path / "NETRA_Results"
    assert ".local" not in str(result)
    assert result.is_dir()
    assert result.stat().st_mode & 0o777 == 0o700


def test_nmap_xml_parser_extracts_service_versions():
    xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.1.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.24"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
    records = parse_nmap_xml(xml)
    assert records[0]["address"] == "192.168.1.20"
    assert records[0]["services"][0]["port"] == 443
    assert records[0]["services"][0]["product"] == "nginx"
    assert records[0]["services"][0]["version"] == "1.24"


def test_potential_entry_points_are_embedded_in_the_single_report(tmp_path):
    report_path = tmp_path / "report.txt"
    report = Report(report_path)
    records = [{
        "address": "192.168.1.20",
        "services": [
            {"state": "open", "port": 23, "protocol": "tcp", "name": "telnet",
             "product": "BusyBox", "version": "1.0"},
            {"state": "open", "port": 443, "protocol": "tcp", "name": "https",
             "product": "nginx", "version": "1.24"},
            {"state": "closed", "port": 3389, "protocol": "tcp", "name": "ms-wbt-server"},
        ],
    }]
    potential_entry_points(report, records)
    report.close()

    content = report_path.read_text()
    assert "192.168.1.20:23" in content
    assert "TELNET" in content
    assert "192.168.1.20:443" in content
    assert "192.168.1.20:3389" not in content
    assert list(tmp_path.iterdir()) == [report_path]


def test_detect_scopes_auto_reads_subnet_from_selected_default_route_interface(tmp_path, monkeypatch):
    report = Report(tmp_path / "report.txt")

    def fake_capture(label, command, timeout=300):
        assert command == ["ip", "-j", "-4", "addr", "show", "dev", "wlan0"]
        return 0, json.dumps([{
            "ifname": "wlan0",
            "addr_info": [
                {"family": "inet", "scope": "global", "local": "192.168.50.10", "prefixlen": 24}
            ],
        }]), ""

    monkeypatch.setattr(report, "capture_command", fake_capture)
    scopes = detect_scopes(report, "wlan0")
    report.close()

    assert scopes == ["192.168.50.0/24"]

def test_interface_auto_selects_default_route_device(tmp_path, monkeypatch):
    import netra.core.fieldrun as fieldrun

    report = Report(tmp_path / "report.txt")
    monkeypatch.setattr(
        fieldrun, "_probe",
        lambda command, timeout=10: (0, '[{"dev":"wlan0","metric":100}]')
    )
    monkeypatch.setattr(
        report, "capture_command",
        lambda label, command, timeout=300: (0, "1. wlan0 (Linux cooked)", ""),
    )

    assert detect_interface(report) == "wlan0"
    report.close()


def test_discovery_uses_nmap_sn_before_any_port_inventory(tmp_path, monkeypatch):
    import netra.core.fieldrun as fieldrun

    report = Report(tmp_path / "report.txt")
    xml = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.168.1.21" addrtype="ipv4"/></host></nmaprun>"""

    def fake_capture(label, command, timeout=300):
        assert command[command.index("-sn")] == "-sn"
        assert "-p" not in command
        return 0, xml, ""

    monkeypatch.setattr(report, "capture_command", fake_capture)
    monkeypatch.setattr(fieldrun.shutil, "which", lambda name: None)
    assert discover_hosts(report, ["192.168.1.0/24"], "wlan0") == ["192.168.1.21"]
    report.close()


def test_fast_port_scan_uses_nmap_fast_profile_and_service_detection(tmp_path):
    report = Report(tmp_path / "report.txt")
    xml = """<?xml version="1.0"?>
<nmaprun><host><address addr="192.168.1.21" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH" version="9.2"/></port></ports></host></nmaprun>"""

    def fake_capture(label, command, timeout=300):
        assert "-F" in command
        assert "-sV" in command
        assert "--top-ports" not in command
        return 0, xml, ""

    report.capture_command = fake_capture
    records = quick_port_scan(report, ["192.168.1.21"])
    report.close()
    assert records[0]["services"][0]["product"] == "OpenSSH"



@pytest.mark.parametrize("arguments", [
    ["--version"],
    ["--monitor"],
    ["--duration-minutes", "10"],
    ["--interface", "eth0"],
    ["--target", "192.168.1.0/24"],
    ["--output-dir", "/tmp/netra"],
    ["unexpected-positional"],
])
def test_cli_rejects_all_command_line_arguments(arguments, capsys):
    assert main(arguments) == 2
    captured = capsys.readouterr()
    assert "не принимает аргументы" in captured.err
    assert "netra" in captured.err
