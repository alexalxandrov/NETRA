import pytest
from netra.core.targets import validate_target


def test_accepts_ip_and_cidr():
    assert validate_target("192.168.1.1") == "192.168.1.1"
    assert validate_target("192.168.1.9/24") == "192.168.1.0/24"


@pytest.mark.parametrize("value", ["example.com", "192.168.1.1;id", "", "10.0.0.1 && whoami"])
def test_rejects_non_ip_targets(value):
    with pytest.raises(ValueError):
        validate_target(value)


def test_parse_interface_networks_filters_loopback_and_bounds_scan_size():
    import json
    from netra.core.discovery import parse_interface_networks
    document = json.dumps([
        {"ifname": "lo", "operstate": "UNKNOWN", "addr_info": [
            {"family": "inet", "scope": "host", "local": "127.0.0.1", "prefixlen": 8}]},
        {"ifname": "wlan0", "operstate": "UP", "addr_info": [
            {"family": "inet", "scope": "global", "local": "192.168.50.23", "prefixlen": 24}]},
    ])
    assert parse_interface_networks(document) == ["192.168.50.0/24"]


def test_parse_interface_networks_rejects_oversized_subnet():
    import json
    import pytest
    from netra.core.discovery import parse_interface_networks
    document = json.dumps([{"ifname": "eth0", "operstate": "UP", "addr_info": [
        {"family": "inet", "scope": "global", "local": "10.0.0.2", "prefixlen": 8}]}])
    with pytest.raises(ValueError):
        parse_interface_networks(document)
