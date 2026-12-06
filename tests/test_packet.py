from netra.core.packet import TsharkStreamParser, parse_tshark_line, parse_tshark_output


def test_parse_ipv4_tcp_packet():
    line = '7\tJan 01, 2026 00:00:00.000000000 UTC\taa:bb:cc:dd:ee:ff\t11:22:33:44:55:66\t192.168.1.2\t1.1.1.1\t\t\teth:ethertype:ip:tcp\t60\t443 → 51000 [SYN, ACK]\t443\t51000\t\t'
    row = parse_tshark_line(line)
    assert row["src"] == "192.168.1.2"
    assert row["dst"] == "1.1.1.1"
    assert row["protocol"] == "tcp"
    assert row["src_port"] == 443
    assert row["length"] == 60


def test_parse_ipv6_and_source_file():
    line = '8\ttime\t\t\t\t\t2001:db8::1\t2001:db8::2\tipv6:udp\t80\tdata\t\t\t53\t5353'
    row = parse_tshark_line(line, "sample.pcapng")
    assert row["src"] == "2001:db8::1"
    assert row["source_file"] == "sample.pcapng"


def test_ignores_malformed_and_empty_records():
    assert parse_tshark_line("garbage") is None
    assert parse_tshark_output("\n".join(["garbage", ""])) == []


def test_stream_parser_handles_split_records():
    parser = TsharkStreamParser()
    line = '9\ttime\taa:bb\t11:22\t192.0.2.1\t198.51.100.1\t\t\tip:tcp\t60\tSYN\t1234\t443\t\t'
    assert parser.feed(line[:24]) == []
    rows = parser.feed(line[24:] + "\n")
    assert len(rows) == 1
    assert rows[0]["src"] == "192.0.2.1"


def test_stream_parser_flushes_final_unterminated_record():
    parser = TsharkStreamParser()
    line = '10\ttime\t\t\t192.0.2.1\t198.51.100.1\t\t\tip:icmp\t64\techo\t\t\t\t'
    assert parser.feed(line, final=True)[0]["protocol"] == "icmp"
    assert parser.buffer == ""


def test_epoch_timestamp_is_normalized_to_utc():
    line = '11\t1767225600.000000\t\t\t192.0.2.1\t198.51.100.1\t\t\tip:udp\t64\tdns\t\t\t53\t53000'
    row = parse_tshark_line(line)
    assert row["time"] == "2026-01-01T00:00:00.000000+00:00"


def test_parser_accepts_arp_columns_and_classifies_packets():
    from netra.core.packet import parse_tshark_line, classify_packet
    values = [
        "21", "1767225600.0", "02:11:22:33:44:55", "ff:ff:ff:ff:ff:ff",
        "", "", "", "", "eth:ethertype:arp", "60", "Who has 192.0.2.1?",
        "", "", "", "", "192.0.2.2", "02:11:22:33:44:55",
        "192.0.2.1", "00:00:00:00:00:00",
    ]
    row = parse_tshark_line("\t".join(values))
    assert row["arp_src_ip"] == "192.0.2.2"
    assert row["arp_src_mac"] == "02:11:22:33:44:55"
    assert row["arp_dst_ip"] == "192.0.2.1"
    assert classify_packet({"protocol": "arp"}) == "arp"
    assert classify_packet({"protocol": "dns"}) == "dns"
    assert classify_packet({"protocol": "tcp", "info": "TCP Retransmission"}) == "warning"
    assert classify_packet({"protocol": "tcp", "info": "Malformed Packet"}) == "critical"


def test_parser_still_accepts_legacy_15_column_rows():
    from netra.core.packet import parse_tshark_line
    row = parse_tshark_line("7\ttime\t\t\t192.0.2.1\t198.51.100.1\t\t\tip:tcp\t60\tSYN\t1234\t443\t\t")
    assert row is not None
    assert row["arp_src_ip"] == ""


def test_parse_tshark_interface_list_with_optional_descriptions():
    from netra.core.packet import parse_tshark_interfaces
    assert parse_tshark_interfaces(
        "1. wlan0\n2. any\n3. lo (Loopback)\n4) wwan0\n"
    ) == ["wlan0", "any", "lo", "wwan0"]


def test_packet_triage_uses_protocol_stack_and_well_known_ports():
    from netra.core.packet import classify_packet
    assert classify_packet({"protocol": "tcp", "protocol_stack": "eth:ip:tcp:tls", "dst_port": 443}) == "tls"
    assert classify_packet({"protocol": "tcp", "src_port": 23}) == "plaintext"
    assert classify_packet({"protocol": "tcp", "dst_port": 445}) == "services"
    assert classify_packet({"protocol": "tcp", "info": "TCP Retransmission"}) == "warning"


def test_parser_extracts_dns_and_tls_metadata_columns():
    values = [
        "12", "1767225600.0", "", "", "192.0.2.1", "198.51.100.1",
        "", "", "ip:udp:dns", "80", "Standard query", "", "", "53000", "53",
        "", "", "", "", "example.org,cdn.example.org", "www.example.org",
    ]
    row = parse_tshark_line("\t".join(values))
    assert row["dns_names"] == ["example.org", "cdn.example.org"]
    assert row["tls_names"] == ["www.example.org"]


def test_generic_data_payload_is_not_classified_as_normal():
    from netra.core.packet import classify_packet
    assert classify_packet({
        "protocol": "data",
        "protocol_stack": "eth:ethertype:ip:tcp:data",
        "src_port": 54628,
        "dst_port": 30196,
    }) == "unclassified_payload"


def test_parser_extracts_extended_transport_http_tls_and_wifi_fields():
    from netra.core.packet import EXTRA_FIELDS, parse_tshark_line

    values = [
        "42", "1765022400.0", "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff",
        "192.0.2.10", "198.51.100.20", "", "", "eth:ip:tcp:http",
        "512", "GET /index.html", "53000", "80", "", "",
        "", "", "", "", "example.org", "www.example.org",
    ]
    extra = {name: "" for name in EXTRA_FIELDS}
    extra.update({
        "tcp.stream": "7",
        "tcp.flags": "0x0018",
        "ip.ttl": "64",
        "http.host": "example.org",
        "http.request.method": "GET",
        "http.request.uri": "/index.html",
        "http.response.code": "200",
        "wlan.sa": "00:11:22:33:44:55",
        "wlan.da": "aa:bb:cc:dd:ee:ff",
        "wlan.bssid": "02:11:22:33:44:55",
        "radiotap.dbm_antsignal": "-51",
        "radiotap.channel.freq": "5180",
    })
    row = parse_tshark_line("\t".join(values + [extra[name] for name in EXTRA_FIELDS]))

    assert row["stream_id"] == "7"
    assert row["tcp_flags"] == "0x0018"
    assert row["ttl"] == "64"
    assert row["http_hosts"] == ["example.org"]
    assert row["http_methods"] == ["GET"]
    assert row["http_uris"] == ["/index.html"]
    assert row["http_status"] == ["200"]
    assert row["wlan_bssid"] == "02:11:22:33:44:55"
    assert row["wifi_signal"] == "-51"
    assert row["wifi_frequency"] == "5180"


def test_parser_extracts_application_activity_and_classifies_protected_wifi():
    from netra.core.packet import EXTRA_FIELDS, classify_packet, parse_tshark_line

    values = [
        "99", "1767225600.0", "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff",
        "192.0.2.10", "198.51.100.20", "", "", "eth:ip:tcp:http",
        "512", "POST /api/login", "53000", "80", "", "",
        "", "", "", "", "", "",
    ]
    extra = {name: "" for name in EXTRA_FIELDS}
    extra.update({
        "http.host": "example.test",
        "http.request.method": "POST",
        "http.request.uri": "/api/login?token=never-log-this",
        "http.user_agent": "ExampleClient/1.0",
        "http.request.version": "HTTP/1.1",
        "http.content_type": "application/json",
        "http.response.code": "200",
        "tls.handshake.extensions_alpn_str": "h2",
        "dhcp.option.hostname": "lab-client",
        "dhcp.type": "DISCOVER",
        "smb2.cmd": "8",
        "sip.Method": "INVITE",
    })
    row = parse_tshark_line(
        "\t".join(values + [extra[name] for name in EXTRA_FIELDS])
    )
    assert row["http_methods"] == ["POST"]
    assert row["http_uris"] == ["/api/login?token=never-log-this"]
    assert row["http_user_agents"] == ["ExampleClient/1.0"]
    assert row["http_content_types"] == ["application/json"]
    assert row["tls_alpn"] == ["h2"]
    assert row["dhcp_hostnames"] == ["lab-client"]
    assert row["dhcp_message_types"] == ["DISCOVER"]
    assert row["smb2_commands"] == ["8"]
    assert row["sip_methods"] == ["INVITE"]

    assert classify_packet({
        "protocol": "data",
        "protocol_stack": "radiotap:wlan:wlan_data:data",
        "wlan_protected": "1",
    }) == "wifi_encrypted"
    assert classify_packet({
        "protocol": "data",
        "protocol_stack": "radiotap:wlan:wlan_data:data",
        "wlan_protected": "0",
    }) == "wifi_data"


def test_ssdp_activity_uses_standard_http_dissector_metadata():
    from netra.core.explain import summarize_packet_activity

    activity = summarize_packet_activity({
        "src": "192.0.2.30",
        "protocol": "ssdp",
        "protocol_stack": "eth:ip:udp:ssdp",
        "info": "M-SEARCH * HTTP/1.1",
        "http_methods": ["M-SEARCH"],
        "http_uris": ["*"],
    })
    assert "UPnP/SSDP" in activity
    assert "M-SEARCH" in activity


def test_llmnr_activity_uses_dns_query_metadata():
    from netra.core.explain import summarize_packet_activity

    activity = summarize_packet_activity({
        "src": "192.0.2.30",
        "protocol": "llmnr",
        "protocol_stack": "eth:ip:udp:llmnr",
        "dns_names": ["printer.local"],
    })
    assert "LLMNR" in activity
    assert "printer.local" in activity



def test_supported_tshark_registry_expands_protocol_metadata_without_secrets(monkeypatch):
    from types import SimpleNamespace
    from netra.core.packet import FIELDS, get_supported_tshark_fields

    rows = [chr(9).join(("F", name, name, "FT_STRING")) for name in FIELDS[:15]]
    rows.extend([
        chr(9).join(("F", "Modbus function code", "modbus.func_code", "FT_UINT8")),
        chr(9).join(("F", "MQTT client identifier", "mqtt.clientid", "FT_STRING")),
        chr(9).join(("F", "HTTP authorization", "http.authorization", "FT_STRING")),
        chr(9).join(("F", "HTTP file data", "http.file_data", "FT_BYTES")),
        chr(9).join(("F", "TLS private key", "tls.private_key", "FT_BYTES")),
        chr(9).join(("F", "Unknown protocol field", "unknown_proto.field", "FT_STRING")),
    ])
    monkeypatch.setattr(
        "netra.core.packet.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=chr(10).join(rows)),
    )

    selected = get_supported_tshark_fields()
    assert "modbus.func_code" in selected
    assert "mqtt.clientid" in selected
    assert "http.authorization" not in selected
    assert "http.file_data" not in selected
    assert "tls.private_key" not in selected
    assert "unknown_proto.field" not in selected


def test_dynamic_protocol_fields_are_retained_in_decoded_metadata():
    from netra.core.packet import FIELDS, parse_tshark_line

    fields = list(FIELDS[:15]) + ["modbus.func_code", "mqtt.clientid"]
    values = [
        "7", "1767225600.0", "", "", "192.0.2.10", "192.0.2.20",
        "", "", "eth:ip:tcp:modbus", "80", "Read Holding Registers",
        "50000", "502", "", "",
        "3", "sensor-gateway-01",
    ]
    row = parse_tshark_line(chr(9).join(values), fields=fields)
    assert row["decoded_fields"]["modbus.func_code"] == "3"
    assert row["decoded_fields"]["mqtt.clientid"] == "sensor-gateway-01"
