from netra.core.wifi import parse_nmcli_wifi


def test_parse_nmcli_cached_wifi_rows_and_escaped_ssid():
    raw = "*:Office\\: 5G:AA\\:BB\\:CC\\:DD\\:EE\\:FF:36:5180:82:WPA2\n:Guest:11\\:22\\:33\\:44\\:55\\:66:6:2437:41:WPA1 WPA2"
    rows = parse_nmcli_wifi(raw)
    assert len(rows) == 2
    assert rows[0]["ssid"] == "Office: 5G"
    assert rows[0]["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert rows[0]["in_use"] is True
    assert rows[0]["frequency"] == 5180
    assert rows[1]["signal"] == 41


def test_ignore_malformed_wifi_rows():
    assert parse_nmcli_wifi("garbage\n::::") == []


from netra.core.wifi import parse_airodump_csv, select_captured_network


SAMPLE = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:01,2026-12-06 10:00:00,2026-12-06 10:01:00,6,54,OPN,,, -42,20,0,0.0.0.0,8,CafeOpen,
AA:BB:CC:DD:EE:02,2026-12-06 10:00:00,2026-12-06 10:01:00,11,130,WPA2,CCMP,PSK,-65,12,0,0.0.0.0,8,HomeNet,
Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
11:22:33:44:55:66,2026-12-06 10:00:10,2026-12-06 10:01:00,-50,15,AA:BB:CC:DD:EE:01,
"""


def test_parse_airodump_access_points_and_clients():
    networks = parse_airodump_csv(SAMPLE)
    assert len(networks) == 2
    assert networks[0]["bssid"] == "aa:bb:cc:dd:ee:01"
    assert networks[0]["ssid"] == "CafeOpen"
    assert networks[0]["is_open"] is True
    assert networks[0]["signal_dbm"] == -42
    assert networks[0]["clients"][0]["mac"] == "11:22:33:44:55:66"
    secured = next(item for item in networks if item["ssid"] == "HomeNet")
    assert secured["is_open"] is False
    assert secured["security"] == "WPA2 CCMP PSK"


def test_select_captured_network_returns_selected_ap(capsys):
    networks = parse_airodump_csv(SAMPLE)
    selected = select_captured_network(networks, ask_input=lambda _prompt: "2")
    assert selected["ssid"] == "HomeNet"
    assert "CAPTURED WI-FI ACCESS POINTS" in capsys.readouterr().out


def test_zero_keeps_multi_ap_passive_inventory():
    networks = parse_airodump_csv(SAMPLE)
    assert select_captured_network(networks, ask_input=lambda _prompt: "0") is None


def test_invalid_bssid_rows_are_discarded():
    raw = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
not-a-mac,date,date,6,54,OPN,,, -42,20,0,0.0.0.0,8,Bad,
"""
    assert parse_airodump_csv(raw) == []
