from netra.core.explain import explain_packet, summarize_packet_activity


def test_http_activity_describes_request_without_query_secrets():
    row = {
        "src": "192.0.2.5",
        "http_methods": ["POST"],
        "http_hosts": ["example.test"],
        "http_uris": ["/login?password=should-not-be-printed"],
    }
    activity = summarize_packet_activity(row)
    assert "192.0.2.5" in activity
    assert "POST /login" in activity
    assert "should-not-be-printed" not in activity


def test_dns_activity_describes_lookup_and_response():
    activity = summarize_packet_activity({
        "src": "192.0.2.20",
        "dns_names": ["updates.example.test"],
        "dns_answers": ["203.0.113.4"],
    })
    assert "DNS" in activity
    assert "updates.example.test" in activity
    assert "203.0.113.4" in activity


def test_protected_wifi_data_is_not_claimed_to_be_decoded():
    row = {
        "number": 7,
        "src": "aa:bb:cc:dd:ee:11",
        "dst": "ff:ff:ff:ff:ff:ff",
        "protocol": "data",
        "protocol_stack": "wlan:data",
        "wlan_protected": "1",
        "wlan_bssid": "aa:bb:cc:dd:ee:01",
        "category": "wifi_encrypted",
    }
    explanation = explain_packet(row)
    assert "защищённый Wi-Fi-кадр" in explanation
    assert "без WPA/WEP-ключа" in explanation
    assert summarize_packet_activity(row).startswith("Wi-Fi:")


def test_dns_activity_distinguishes_query_from_response():
    from netra.core.explain import summarize_packet_activity

    query = summarize_packet_activity({
        "src": "192.0.2.10",
        "dns_names": ["api.example.test"],
        "dns_response": False,
    })
    response = summarize_packet_activity({
        "src": "192.0.2.53",
        "dns_names": ["api.example.test"],
        "dns_answers": ["203.0.113.7"],
        "dns_response": True,
    })
    assert "клиент 192.0.2.10 запросил" in query
    assert "сервер 192.0.2.53 отправил ответ" in response
    assert "203.0.113.7" in response
