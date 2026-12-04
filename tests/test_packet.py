from netra.core.packet import parse_tshark_line, parse_tshark_output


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
