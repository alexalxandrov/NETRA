from netra.core.database import Store


def test_run_tagged_packets_and_wifi_observations_are_persisted(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    row = {
        "time": "2026-12-06T00:00:00+00:00",
        "number": 1,
        "src": "aa:bb:cc:dd:ee:01",
        "dst": "ff:ff:ff:ff:ff:ff",
        "src_mac": "aa:bb:cc:dd:ee:01",
        "dst_mac": "ff:ff:ff:ff:ff:ff",
        "wlan_bssid": "aa:bb:cc:dd:ee:01",
        "protocol": "wlan",
        "length": 100,
        "info": "Beacon",
        "source_file": "traffic_capture.pcapng",
        "category": "wifi_management",
    }
    store.packet_many([row], run_tag="run-123")
    with store.connect() as db:
        packet = db.execute("SELECT run_tag,wlan_bssid,src_mac FROM packets").fetchone()
    assert packet["run_tag"] == "run-123"
    assert packet["wlan_bssid"] == "aa:bb:cc:dd:ee:01"

    count = store.record_networks([{
        "bssid": "aa:bb:cc:dd:ee:01", "ssid": "Lab", "security": "UNKNOWN",
        "clients": [{"mac": "aa:bb:cc:dd:ee:02"}], "captured_frames": 8,
    }], "run-123")
    assert count == 1
    assert len(store.network_observations_for_run("run-123")) == 1
    assert store.networks()[0]["ssid"] == "Lab"
    assert store.counts()["networks"] == 1

    store.record_mac_observations("run-123", [{"mac": "aa:bb:cc:dd:ee:02", "frames": 3}])
    assert len(store.mac_observations_for_run("run-123")) == 1
