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
