from netra.core.database import Store


def test_packet_batch_persists_packets_devices_and_sessions(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    store.packet_many([
        {"time":"2026-01-01T00:00:00Z","number":1,"src":"192.0.2.1","dst":"198.51.100.2",
         "protocol":"tcp","length":60,"src_mac":"aa:bb","src_port":1234,"dst_port":443},
        {"time":"2026-01-01T00:00:01Z","number":2,"src":"192.0.2.1","dst":"198.51.100.2",
         "protocol":"tcp","length":70,"src_mac":"aa:bb","src_port":1234,"dst_port":443},
    ])
    assert store.counts() == {"packets":2,"devices":2,"events":0,"sessions":1,"networks":0}
    session = store.sessions()[0]
    assert session["packets"] == 2
    assert session["bytes"] == 130
    source_device = next(row for row in store.devices() if row["address"] == "192.0.2.1")
    assert source_device["mac"] == ""  # Ethernet next-hop MAC is not an IP/MAC proof.


def test_event_and_checkpoint(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    store.event("capture", "started")
    assert store.events()[0]["summary"] == "started"
    store.checkpoint()


def test_packets_without_ports_share_one_session(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    rows = [{"time":"2026-01-01T00:00:00Z","src":"192.0.2.1","dst":"198.51.100.2","protocol":"icmp","length":64},
            {"time":"2026-01-01T00:00:01Z","src":"192.0.2.1","dst":"198.51.100.2","protocol":"icmp","length":72}]
    store.packet_many(rows)
    assert store.counts()["sessions"] == 1
    assert store.sessions()[0]["packets"] == 2


def test_migrates_early_packet_schema(tmp_path):
    import sqlite3
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE packets (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, number INTEGER, src TEXT, dst TEXT, protocol TEXT, length INTEGER, info TEXT, source_file TEXT)")
    store = Store(str(path))
    with store.connect() as db:
        columns = {row["name"] for row in db.execute("PRAGMA table_info(packets)")}
    assert {"src_port", "dst_port"} <= columns
    store.packet({"time":"now","src":"a","dst":"b","protocol":"icmp","length":1})
    assert store.counts()["packets"] == 1


def test_nmap_results_update_inventory_and_services(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    result = store.record_nmap_results(
        "192.0.2.0/24", "service",
        [{"address":"192.0.2.10","mac":"aa:bb:cc:dd:ee:ff","hostname":"router",
          "vendor":"Example","os_guess":"Linux",
          "services":[{"protocol":"tcp","port":22,"state":"open","name":"ssh","product":"OpenSSH","version":"9.0"}]}],
        0, "2026-01-01T00:00:00+00:00")
    assert result == {"hosts":1,"services":1}
    device = store.devices()[0]
    assert device["hostname"] == "router"
    assert device["os_guess"] == "Linux"
    service = store.services()[0]
    assert service["port"] == 22
    assert service["name"] == "ssh"
    assert store.scan_runs()[0]["target"] == "192.0.2.0/24"


def test_wifi_observations_update_by_bssid(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    store.observe_networks([{"bssid":"aa:bb:cc:dd:ee:ff","ssid":"Lab","channel":36,
                             "frequency":5180,"signal":80,"security":"WPA2","in_use":True}])
    store.observe_networks([{"bssid":"aa:bb:cc:dd:ee:ff","ssid":"Lab","channel":36,
                             "frequency":5180,"signal":72,"security":"WPA2","in_use":False}])
    assert store.counts()["networks"] == 1
    network = store.networks()[0]
    assert network["signal"] == 72
    assert network["in_use"] == 0


def test_passive_arp_observation_learns_ipv4_mac_mapping(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    observations = [{
        "arp_src_ip": "192.0.2.25", "arp_src_mac": "02:11:22:33:44:55",
        "arp_dst_ip": "192.0.2.1", "arp_dst_mac": "00:00:00:00:00:00",
    }]
    assert store.observe_arp_devices(observations) == 1
    learned = next(row for row in store.devices() if row["address"] == "192.0.2.25")
    assert learned["mac"] == "02:11:22:33:44:55"
    assert learned["source"] == "passive-arp"
    assert store.observe_arp_devices(observations) == 0


def test_clear_all_removes_all_database_sections(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    store.event("capture", "started")
    store.device("192.0.2.10")
    store.packet({"time": "now", "src": "192.0.2.10", "dst": "198.51.100.2",
                  "protocol": "tcp", "length": 60})
    removed = store.clear_all()
    assert removed["events"] == 1
    assert store.counts() == {
        "packets": 0, "devices": 0, "events": 0, "sessions": 0, "networks": 0
    }
    assert store.services() == []
    assert store.scan_runs() == []


def test_persists_dns_tls_packet_metadata_and_finding(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    store.packet_many([{
        "time": "2026-01-01T00:00:00Z", "number": 1,
        "src": "192.0.2.1", "dst": "198.51.100.2",
        "protocol": "tls", "length": 90,
        "dns_names": ["example.org"], "tls_names": ["www.example.org"],
        "category": "tls",
    }])
    packet = store.recent_packets(1)[0]
    assert packet["dns_names"] == '["example.org"]'
    assert packet["tls_names"] == '["www.example.org"]'
    assert packet["category"] == "tls"

    store.start_assessment("run-1", "eth0", ["192.0.2.0/24"], "capture.pcapng")
    store.record_finding("run-1", "192.0.2.1", {
        "category": "service", "severity": "high", "title": "Telnet visible",
        "confidence": "medium", "evidence": "tcp/23 open",
        "recommendation": "disable telnet",
    })
    assert store.findings("run-1")[0]["evidence"] == "tcp/23 open"
    store.finish_assessment("run-1", "completed")
    assert store.assessments()[0]["status"] == "completed"


def test_compares_scan_results_with_persistent_inventory_baseline(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    current = [{
        "address": "192.0.2.10",
        "hostname": "new-host",
        "mac": "aa:bb:cc:dd:ee:ff",
        "services": [
            {"protocol": "tcp", "port": 23, "state": "open",
             "name": "telnet", "product": "BusyBox", "version": "1.0"},
        ],
    }]
    first = store.compare_inventory(current)
    assert [item["category"] for item in first] == ["inventory", "inventory"]
    assert "новое сетевое устройство" in first[0]["title"].lower()
    assert "новая открытая" in first[1]["title"].lower()

    store.record_nmap_results(
        "192.0.2.0/24", "baseline", current, 0, "2026-01-01T00:00:00+00:00"
    )
    changed = [{
        "address": "192.0.2.10",
        "services": [
            {"protocol": "tcp", "port": 23, "state": "open",
             "name": "telnet", "product": "BusyBox", "version": "2.0"},
        ],
    }]
    delta = store.compare_inventory(changed)
    assert len(delta) == 1
    assert delta[0]["title"] == "Изменился fingerprint сетевой службы"
    assert "1.0" in delta[0]["evidence"]
    assert "2.0" in delta[0]["evidence"]


def test_baseline_detects_service_no_longer_open(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    host = {
        "address": "192.0.2.30",
        "services": [
            {"protocol": "tcp", "port": 22, "state": "open",
             "name": "ssh", "product": "OpenSSH", "version": "9.0"},
        ],
    }
    store.record_nmap_results(
        "192.0.2.0/24", "baseline", [host], 0, "2026-01-01T00:00:00+00:00"
    )
    later = {
        "address": "192.0.2.30",
        "services": [
            {"protocol": "tcp", "port": 22, "state": "closed",
             "name": "ssh", "product": "OpenSSH", "version": "9.0"},
        ],
    }
    findings = store.compare_inventory([later])
    assert len(findings) == 1
    assert findings[0]["title"] == "Служба больше не определяется как открытая"
    assert findings[0]["subject"] == "192.0.2.30"


def test_default_archive_directory_and_database_are_private(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    store = Store()
    import pathlib
    parent = pathlib.Path(store.path).parent
    assert parent.stat().st_mode & 0o777 == 0o700
    assert pathlib.Path(store.path).stat().st_mode & 0o777 == 0o600


def test_baseline_detects_service_reopening(tmp_path):
    store = Store(str(tmp_path / "netra.sqlite3"))
    host = {
        "address": "192.0.2.40",
        "services": [
            {"protocol": "tcp", "port": 443, "state": "closed",
             "name": "https", "product": "nginx", "version": "1.24"},
        ],
    }
    store.record_nmap_results(
        "192.0.2.0/24", "baseline", [host], 0, "2026-01-01T00:00:00+00:00"
    )
    current = {
        "address": "192.0.2.40",
        "services": [
            {"protocol": "tcp", "port": 443, "state": "open",
             "name": "https", "product": "nginx", "version": "1.24"},
        ],
    }
    findings = store.compare_inventory([current])
    assert len(findings) == 1
    assert findings[0]["title"] == "Сетевая служба снова стала доступной"
