from netra.core.correlation import correlate_evidence
from netra.core.vendor import OUIResolver


def test_correlation_joins_ap_client_and_active_scan_mac_evidence(tmp_path):
    db = tmp_path / "manuf"
    db.write_text("00:11:22 Example Vendor\n", encoding="utf-8")
    resolver = OUIResolver([db])
    summary = {
        "mac_observations": [{"mac": "00:11:22:33:44:55", "frames": 7}],
        "activity_samples": [{"activity": "Wi-Fi MANAGEMENT Beacon"}],
    }
    networks = [{
        "bssid": "00:11:22:aa:bb:cc", "ssid": "Lab AP", "security": "WPA2",
        "clients": [{"mac": "00:11:22:33:44:55"}], "captured_frames": 25,
    }]
    scans = [{
        "address": "192.0.2.10", "mac": "00:11:22:33:44:55",
        "hostname": "lab-node", "services": [{"port": 22, "protocol": "tcp", "name": "ssh", "state": "open"}],
    }]
    result = correlate_evidence(summary, networks, scans, resolver)
    assert result["device_count"] == 2
    client = next(x for x in result["devices"] if x["mac"] == "00:11:22:33:44:55")
    assert client["vendor"] == "Example Vendor"
    assert client["ips"] == ["192.0.2.10"]
    assert "Wi-Fi-клиент" in client["roles"]
    assert result["access_points"][0]["ssid"] == "Lab AP"
