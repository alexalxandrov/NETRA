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
    assert store.devices()[0]["mac"] == "aa:bb"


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
