from netra.core.explain import explain_packet


def test_packet_explanation_is_russian_and_includes_evidence_fields():
    line = explain_packet({
        "number": 42,
        "time": "2026-12-06T12:00:00+00:00",
        "src": "192.0.2.10",
        "dst": "198.51.100.2",
        "src_port": 53000,
        "dst_port": 53,
        "src_mac": "00:11:22:33:44:55",
        "dst_mac": "aa:bb:cc:dd:ee:ff",
        "protocol": "dns",
        "protocol_stack": "eth:ip:udp:dns",
        "length": 96,
        "dns_names": ["example.org"],
        "tls_names": [],
        "info": "Standard query A example.org",
        "arp_src_ip": "192.0.2.10",
        "arp_src_mac": "00:11:22:33:44:55",
        "decoded_fields": {
            "tcp.flags": "0x0018",
            "vendor.private_field": "raw-value",
        },
    })
    assert "КАДР 42" in line
    assert "источник:" in line
    assert "DNS" in line
    assert "example.org" in line
    assert "96 байт" in line
    assert "управляющие флаги TCP [tcp.flags] = 0x0018" in line
    assert "дополнительное поле dissector без словаря [vendor.private_field] = raw-value" in line
    assert "ARP:" in line


def test_unknown_protocol_is_preserved_instead_of_fabricating_translation():
    line = explain_packet({
        "protocol": "vendorproto",
        "protocol_stack": "eth:vendorproto",
        "length": 60,
    })
    assert "vendorproto" in line
    assert "описание в словаре отсутствует" in line
