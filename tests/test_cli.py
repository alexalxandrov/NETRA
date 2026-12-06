import json
import sys
import pytest

from netra.cli import create_run_dir, main, prompt_output_root
from netra.core.fieldrun import (Report, detect_scopes, discover_hosts, parse_nmap_xml, potential_entry_points, prompt_integer, prompt_wifi_credentials, quick_port_scan, render_nmap_scan_summary, extended_scans, select_scopes, select_interface, validate_scope, yes_no, logged_yes_no)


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


def test_create_run_dir_uses_explicit_operator_path(tmp_path):
    root = tmp_path / "operator-selected-results"
    result = create_run_dir(root)

    assert result.parent == root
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
    assert {item.name for item in tmp_path.iterdir()} == {"report.txt", "diagnostics.log"}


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

def test_interface_selection_requires_explicit_number(tmp_path, monkeypatch):
    report = Report(tmp_path / "report.txt")

    def fake_capture(label, command, timeout=300):
        if command == ["ip", "-j", "link", "show"]:
            return 0, json.dumps([{"ifname": "wlan0", "operstate": "UP"}]), ""
        if command == ["tshark", "-D"]:
            return 0, "1. wlan0 (Linux cooked)", ""
        raise AssertionError(command)

    def fake_probe(command, timeout=10):
        if command == ["ip", "-j", "-4", "addr", "show"]:
            return 0, json.dumps([{
                "ifname": "wlan0",
                "addr_info": [{"family": "inet", "local": "192.168.50.10", "prefixlen": 24}],
            }])
        if command == ["iw", "dev"]:
            return 0, "phy#0\n    Interface wlan0\n        type managed"
        if command == ["ip", "-j", "route", "show", "default"]:
            return 0, json.dumps([{"dev": "wlan0"}])
        raise AssertionError(command)

    monkeypatch.setattr(report, "capture_command", fake_capture)
    monkeypatch.setattr("netra.core.fieldrun._probe", fake_probe)
    monkeypatch.setattr("builtins.input", lambda _: "1")
    assert select_interface(report) == ("wlan0", True)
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


def test_yes_no_requires_explicit_nonempty_answer(monkeypatch, capsys):
    answers = iter(["", "maybe", "да"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert yes_no("Разрешить?") is True
    captured = capsys.readouterr()
    assert "Пустой ответ не принимается" in captured.out


def test_yes_no_accepts_explicit_no(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "нет")
    assert yes_no("Разрешить?") is False


def test_prompt_integer_rejects_blank_and_out_of_range(monkeypatch, capsys):
    answers = iter(["", "0", "15"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert prompt_integer("Duration", 1, 20) == 15
    captured = capsys.readouterr()
    assert "Пустой ответ не принимается" in captured.out


def test_select_scopes_automatically_includes_all_detected_networks(tmp_path):
    report = Report(tmp_path / "report.txt")
    selected = select_scopes(report, ["192.168.10.0/24", "10.0.0.0/24"])
    report.close()
    assert selected == ["192.168.10.0/24", "10.0.0.0/24"]


def test_select_scopes_returns_empty_when_no_networks_detected(tmp_path):
    report = Report(tmp_path / "report.txt")
    assert select_scopes(report, []) == []
    report.close()


def test_prompt_output_root_rejects_blank_and_relative_path(tmp_path, monkeypatch):
    answers = iter(["", "relative/path", str(tmp_path / "chosen")])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    selected = prompt_output_root()
    assert selected == tmp_path / "chosen"
    assert selected.is_dir()


def test_stream_command_mirrors_tool_output_to_terminal_and_report(tmp_path, capsys):
    report = Report(tmp_path / "report.txt")
    command = [
        sys.executable, "-c",
        "import sys; print('TOOL_STDOUT_MARKER'); print('TOOL_STDERR_MARKER', file=sys.stderr)",
    ]

    result = report.stream_command("Live output test", command, timeout=10)
    report.close()

    terminal = capsys.readouterr().out
    saved = (tmp_path / "report.txt").read_text()
    assert result == 0
    assert "TOOL_STDOUT_MARKER" in terminal
    assert "TOOL_STDERR_MARKER" in terminal
    assert "TOOL_STDOUT_MARKER" in saved
    assert "TOOL_STDERR_MARKER" in saved


def test_capture_command_mirrors_human_stdout_and_stderr(tmp_path, capsys):
    report = Report(tmp_path / "report.txt")
    command = [
        sys.executable, "-c",
        "import sys; print('CAPTURE_STDOUT_MARKER'); print('CAPTURE_STDERR_MARKER', file=sys.stderr)",
    ]

    result, stdout, stderr = report.capture_command("Capture output test", command, timeout=10)
    report.close()

    terminal = capsys.readouterr().out
    saved = (tmp_path / "report.txt").read_text()
    assert result == 0
    assert "CAPTURE_STDOUT_MARKER" in terminal
    assert "CAPTURE_STDERR_MARKER" in terminal
    assert "CAPTURE_STDOUT_MARKER" in stdout
    assert "CAPTURE_STDERR_MARKER" in stderr
    assert "CAPTURE_STDOUT_MARKER" in saved
    assert "CAPTURE_STDERR_MARKER" in saved


def test_capture_command_keeps_machine_xml_off_terminal_but_in_diagnostics(tmp_path, capsys):
    report = Report(tmp_path / "report.txt")
    helper = tmp_path / "fake_nmap.py"
    helper.write_text(
        "import sys\n"
        "print('<nmaprun><host/></nmaprun>')\n"
        "print('NMAP_PROGRESS_MARKER', file=sys.stderr)\n",
        encoding="utf-8",
    )
    command = [sys.executable, str(helper), "-oX", "-"]

    result, stdout, stderr = report.capture_command("Nmap XML output test", command, timeout=10)
    report.close()

    terminal = capsys.readouterr().out
    saved = (tmp_path / "report.txt").read_text()
    diagnostics = (tmp_path / "diagnostics.log").read_text()
    assert result == 0
    assert "<nmaprun>" in stdout
    assert "NMAP_PROGRESS_MARKER" in stderr
    assert "<nmaprun>" not in terminal
    assert "NMAP_PROGRESS_MARKER" in terminal
    assert "<nmaprun>" in diagnostics
    assert "<nmaprun>" not in saved


def test_nmap_parser_and_russian_summary_include_compressed_port_states(tmp_path):
    xml = """<?xml version="1.0"?>
<nmaprun>
  <scaninfo type="syn" protocol="tcp" numservices="100"/>
  <host>
    <status state="up"/>
    <address addr="192.168.1.21" addrtype="ipv4"/>
    <ports>
      <extraports state="closed" count="97">
        <extrareasons reason="reset" count="97" proto="tcp" ports="1-20,22-79,81-99"/>
      </extraports>
      <extraports state="filtered" count="2">
        <extrareasons reason="no-response" count="2" proto="tcp" ports="100-101"/>
      </extraports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="10.0"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
    records = parse_nmap_xml(xml)
    assert records[0]["extra_port_states"][0]["state"] == "closed"
    assert records[0]["extra_port_states"][0]["count"] == 97

    report = Report(tmp_path / "report.txt")
    render_nmap_scan_summary(report, "Полный TCP sweep 1–65535", records)
    report.close()
    saved = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "TCP — закрыто: 97" in saved
    assert "TCP — фильтруется: 2" in saved
    assert "tcp/22 [открыто" in saved
    assert "TCP PORT LIST [закрыто" in saved
    assert "1-20,22-79,81-99" in saved
    assert "OpenSSH 10.0" in saved


def test_prompt_wifi_credentials_uses_existing_validator_without_import_error(monkeypatch, tmp_path):
    report = Report(tmp_path / "report.txt")
    monkeypatch.setattr("netra.core.fieldrun.yes_no", lambda prompt: True)
    monkeypatch.setattr("netra.core.fieldrun.getpass.getpass", lambda prompt: "strong-passphrase")

    credentials = prompt_wifi_credentials(
        report,
        monitor_mode=True,
        selected_network={
            "ssid": "Lab: 5G",
            "security": "WPA2 CCMP PSK",
            "is_open": False,
        },
    )
    report.close()

    assert credentials == ("Lab: 5G", "strong-passphrase")
    saved = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "WPA/WPA2 key and SSID supplied" in saved
    assert "strong-passphrase" not in saved


def test_extended_scans_runs_full_tcp_and_udp_ranges_and_reports_both(tmp_path, monkeypatch, capsys):
    report = Report(tmp_path / "report.txt")
    answers = iter([True, True])
    monkeypatch.setattr("netra.core.fieldrun.yes_no", lambda prompt: next(answers))
    commands = []

    def fake_capture(label, command, timeout=300):
        commands.append((label, command, timeout))
        protocol = "udp" if "-sU" in command else "tcp"
        xml = f"""<?xml version="1.0"?>
<nmaprun>
  <scaninfo type="{'udp' if protocol == 'udp' else 'syn'}" protocol="{protocol}" numservices="65535"/>
  <host>
    <status state="up"/>
    <address addr="192.168.1.21" addrtype="ipv4"/>
    <ports>
      <extraports state="closed" count="65534">
        <extrareasons reason="reset" count="65534" proto="{protocol}" ports="1-65535"/>
      </extraports>
      <port protocol="{protocol}" portid="53">
        <state state="open" reason="open"/>
        <service name="domain"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
        return 0, xml, ""

    monkeypatch.setattr(report, "capture_command", fake_capture)
    records = extended_scans(report, ["192.168.1.21"])
    report.close()

    assert len(commands) == 2
    assert "-p-" in commands[0][1]
    assert "-sU" not in commands[0][1]
    assert "-p-" in commands[1][1]
    assert "-sU" in commands[1][1]
    assert len(records) == 2
    saved = (tmp_path / "report.txt").read_text(encoding="utf-8")
    terminal = capsys.readouterr().out
    assert "TCP — закрыто: 65534" in saved
    assert "UDP — закрыто: 65534" in saved
    assert "TCP PORT LIST" in saved
    assert "UDP PORT LIST" in saved
    assert "Полный TCP sweep 1–65535" in terminal
    assert "Полный UDP sweep 1–65535" in terminal


def test_stream_command_can_suppress_large_output_from_terminal_but_keep_report(tmp_path, capsys):
    report = Report(tmp_path / "report.txt")
    command = [sys.executable, "-c", "print('LARGE_VERBOSE_OUTPUT_MARKER')"]

    result = report.stream_command(
        "Suppressed verbose output test", command, timeout=10, terminal_output=False
    )
    report.close()

    terminal = capsys.readouterr().out
    saved = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert result == 0
    assert terminal.count("LARGE_VERBOSE_OUTPUT_MARKER") == 1  # only the echoed command, not child output
    assert "LARGE_VERBOSE_OUTPUT_MARKER" in saved
    assert "дублирование в терминал отключено" in terminal


def test_logged_yes_no_persists_prompt_and_operator_answer(tmp_path, monkeypatch):
    report = Report(tmp_path / "report.txt")
    monkeypatch.setattr("builtins.input", lambda _: "да")

    assert logged_yes_no(report, "Выполнить полный TCP scan?") is True
    report.close()

    saved = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "[OPERATOR PROMPT] Выполнить полный TCP scan?" in saved
    assert "[OPERATOR ANSWER] да" in saved
