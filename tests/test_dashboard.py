from netra.core.dashboard import build_dashboard_data, render_dashboard, write_dashboard


def test_dashboard_contains_discovered_hosts_services_and_scan_coverage():
    data = build_dashboard_data(
        version="0.9.0",
        run_tag="test-run",
        interface="wlan0",
        scopes=["192.168.1.0/24"],
        hosts=["192.168.1.1", "192.168.1.20"],
        records=[{
            "address": "192.168.1.1",
            "hostname": "router",
            "mac": "00:11:22:33:44:55",
            "vendor": "Example Vendor",
            "services": [{
                "protocol": "tcp", "port": 443, "state": "open",
                "name": "https", "product": "nginx", "version": "1.24",
            }],
        }],
        packet_summary={
            "packets": 100,
            "bytes": 20480,
            "protocols": [("tcp", 70), ("dns", 30)],
            "classes": [("encrypted", 50), ("plaintext", 10)],
            "top_flows": [{
                "source": "192.168.1.20", "source_port": 50000,
                "destination": "192.168.1.1", "destination_port": 443,
                "protocol": "tcp", "classification": "encrypted",
                "packets": 50, "bytes": 18000,
            }],
        },
        findings=[{
            "severity": "Средняя", "title": "Тестовая гипотеза",
            "evidence": "port evidence", "recommendation": "review service",
            "confidence": "medium", "subject": "192.168.1.1",
        }],
        selected_hosts=["192.168.1.1"],
        scan_coverage={
            "192.168.1.1": {"tcp": "full 1-65535", "udp": "top-100"},
            "192.168.1.20": {"tcp": "top-100", "udp": "not scanned"},
        },
    )
    assert data["stats"] == {
        "hosts": 2, "packets": 100, "bytes": 20480,
        "open_services": 1, "findings": 1,
    }
    router = data["assets"][0]
    assert router["address"] == "192.168.1.1"
    assert router["hostname"] == "router"
    assert router["selected"] is True
    assert router["scan"]["tcp"] == "full 1-65535"
    assert router["services"][0]["port"] == 443
    assert data["flows"][0]["destination"] == "192.168.1.1"


def test_dashboard_is_standalone_dark_and_xss_safe():
    data = build_dashboard_data(
        version="0.9.0",
        run_tag="test",
        interface="wlan0",
        scopes=["192.168.1.0/24"],
        hosts=["192.168.1.2"],
        records=[{
            "address": "192.168.1.2",
            "hostname": "</script><script>alert(1)</script>",
            "services": [],
        }],
    )
    page = render_dashboard(data)
    assert "Network Environment // Reconnaissance Archive" in page
    assert "ASSET INVENTORY" in page
    assert "PROTOCOL MATRIX" in page
    assert "--bg:#05090b" in page
    assert "</script><script>alert(1)</script>" not in page
    assert 'src="http' not in page
    assert 'href="http' not in page
    assert "const DATA = " in page


def test_write_dashboard_creates_self_contained_html(tmp_path):
    target = tmp_path / "network_map.html"
    stats = write_dashboard(
        target,
        version="0.9.0",
        run_tag="test",
        interface="wlan0",
        scopes=["192.168.1.0/24"],
        hosts=["192.168.1.2"],
        records=[],
    )
    assert target.exists()
    assert stats["hosts"] == 1
    assert stats["bytes"] == target.stat().st_size
    assert "OFFLINE INTELLIGENCE GRID" in target.read_text(encoding="utf-8")
