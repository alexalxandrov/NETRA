from io import StringIO

from netra.core.terminal_ui import render_terminal_overview


def test_terminal_overview_renders_map_inventory_protocols_flows_and_findings():
    output = StringIO()
    stats = render_terminal_overview(
        version="0.9.2",
        run_tag="test-run",
        interface="wlan0",
        scopes=["192.168.10.0/24"],
        hosts=["192.168.10.20", "192.168.10.1"],
        records=[{
            "address": "192.168.10.1",
            "hostname": "router",
            "mac": "00:11:22:33:44:55",
            "vendor": "Example Vendor",
            "services": [{
                "protocol": "tcp", "port": 443, "state": "open", "name": "https"
            }],
        }],
        packet_summary={
            "packets": 120,
            "bytes": 24576,
            "protocols": [("tcp", 80), ("dns", 40)],
            "application_activities": [
                ("DNS: 192.168.10.20 запросил example.test", 3),
                ("HTTP: 192.168.10.20 -> example.test — GET /index", 1),
            ],
            "classes": [("encrypted", 75), ("plaintext", 15)],
            "top_flows": [{
                "source": "192.168.10.20", "source_port": 51000,
                "destination": "192.168.10.1", "destination_port": 443,
                "protocol": "tcp", "packets": 65, "bytes": 20000,
            }],
        },
        findings=[{
            "severity": "Высокая", "title": "Telnet доступен",
            "evidence": "TCP/23 open",
            "recommendation": "Проверить необходимость службы",
        }],
        selected_hosts=["192.168.10.1"],
        wifi_networks=[{
            "ssid": "LabNet", "bssid": "00:11:22:33:44:55",
            "channel": 6, "signal_dbm": -42, "security": "OPN",
            "clients": [{"mac": "aa:bb:cc:dd:ee:ff"}],
        }],
        selected_wifi={
            "ssid": "LabNet", "bssid": "00:11:22:33:44:55", "security": "OPN"
        },
        scan_coverage={
            "192.168.10.1": {"tcp": "full 1-65535", "udp": "top-100"},
            "192.168.10.20": {"tcp": "top-100", "udp": "not scanned"},
        },
        stream=output,
    )
    rendered = output.getvalue()
    assert "FIELD INTELLIGENCE CONSOLE" in rendered
    assert "192.168.10.0/24" in rendered
    assert "192.168.10.1" in rendered
    assert "router" in rendered
    assert "tcp/443" in rendered
    assert "full 1-65535" in rendered
    assert "top-100" in rendered
    assert "PROTOCOL MATRIX" in rendered
    assert "TOP CAPTURED FLOWS" in rendered
    assert "APPLICATION ACTIVITY" in rendered
    assert "DNS: 192.168.10.20 запросил example.test" in rendered
    assert "LabNet" in rendered
    assert "FOCUSED AP" in rendered
    assert "Telnet доступен" in rendered
    assert stats == {
        "hosts": 2, "packets": 120, "bytes": 24576,
        "open_services": 1, "findings": 1, "flows": 1,
    }


def test_terminal_overview_handles_empty_inputs():
    output = StringIO()
    stats = render_terminal_overview(
        version="0.9.1", run_tag="empty-run", interface="wlan0",
        scopes=[], hosts=[], records=[], stream=output,
    )
    rendered = output.getvalue()
    assert "узлы не обнаружены" in rendered
    assert "Устройства не обнаружены." in rendered
    assert "потоки не зафиксированы" in rendered
    assert stats["hosts"] == 0
    assert stats["packets"] == 0


def test_network_metadata_cannot_inject_terminal_escape_sequences():
    output = StringIO()
    render_terminal_overview(
        version="0.9.1", run_tag="test", interface="wlan0",
        scopes=["192.168.1.0/24"], hosts=["192.168.1.2"],
        records=[{
            "address": "192.168.1.2",
            "hostname": "\x1b[31mBAD\x1b[0m",
            "services": [],
        }],
        stream=output,
    )
    rendered = output.getvalue()
    assert "\x1b[31mBAD" not in rendered
    assert "BAD" in rendered
