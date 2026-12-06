from netra.core.fieldrun import (
    parse_arp_scan_stdout,
    parse_fping_alive_stdout,
)


def test_fping_alive_parser_accepts_only_single_alive_ip_lines():
    stdout = """192.168.0.1
192.168.0.6
192.168.0.8
ICMP Host Unreachable from 192.168.0.6 for ICMP Echo sent to 192.168.0.2
192.168.0.3 is unreachable
"""
    assert parse_fping_alive_stdout(stdout, "192.168.0.0/24") == {
        "192.168.0.1", "192.168.0.6", "192.168.0.8"
    }


def test_fping_parser_rejects_out_of_scope_and_ipv6_addresses():
    stdout = "192.168.0.1\n192.168.1.1\n2001:db8::1\ninvalid\n"
    assert parse_fping_alive_stdout(stdout, "192.168.0.0/24") == {"192.168.0.1"}


def test_arp_scan_parser_requires_a_valid_mac_and_scope():
    stdout = """Interface: wlan0, type: EN10MB, MAC: aa:bb:cc:dd:ee:ff
192.168.0.1  00:11:22:33:44:55  Router Vendor
192.168.0.6  aa:bb:cc:dd:ee:ff  Workstation Vendor
192.168.1.7  aa:bb:cc:dd:ee:ff  Outside scope
192.168.0.2  not-a-mac  Invalid record
"""
    assert parse_arp_scan_stdout(stdout, "192.168.0.0/24") == {
        "192.168.0.1", "192.168.0.6"
    }
