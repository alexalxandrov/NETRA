import pytest

from netra.core.device_analysis import (
    choose_analysis_targets,
    packet_display_filter,
    parse_asset_selection,
    render_asset_selection,
    summarize_device_findings,
    traffic_analysis_commands,
)


def test_asset_selection_all_selects_every_discovered_host():
    hosts = ["192.168.1.2", "192.168.1.20"]
    assert parse_asset_selection("all", hosts) == hosts
    assert parse_asset_selection("A", hosts) == hosts


def test_asset_selection_supports_multiple_indices_and_ranges():
    hosts = ["192.168.1.2", "192.168.1.20", "192.168.1.21", "192.168.1.22"]
    assert parse_asset_selection("1,3", hosts) == [hosts[0], hosts[2]]
    assert parse_asset_selection("2-4", hosts) == hosts[1:4]
    assert parse_asset_selection("1,2-3,3", hosts) == hosts[:3]


def test_asset_selection_none_disables_expensive_scan():
    assert parse_asset_selection("none", ["192.168.1.2"]) == []


@pytest.mark.parametrize("value", ["", "5", "0", "3-1", "1,,2", "router", "1-3,99"])
def test_asset_selection_rejects_invalid_indices(value):
    assert parse_asset_selection(value, ["192.168.1.2", "192.168.1.3"]) is None


def test_asset_selector_prints_visible_device_inventory_and_selects_all(capsys):
    answers = iter(["bad", "all"])
    hosts, focused = choose_analysis_targets(
        ["192.168.1.20", "192.168.1.2"],
        lambda prompt: next(answers),
        [
            {
                "address": "192.168.1.2",
                "hostname": "router",
                "mac": "00:11:22:33:44:55",
                "vendor": "Example",
                "services": [
                    {"protocol": "tcp", "port": 80, "state": "open", "name": "http"}
                ],
            }
        ],
    )
    output = capsys.readouterr().out
    assert hosts == ["192.168.1.2", "192.168.1.20"]
    assert focused is True
    assert "DISCOVERED ASSET GRID" in output
    assert "192.168.1.2" in output
    assert "router" in output
    assert "tcp/80" in output
    assert "Неверный выбор" in output


def test_asset_selector_none_keeps_quick_inventory_only(capsys):
    hosts, focused = choose_analysis_targets(
        ["192.168.1.2"],
        lambda prompt: "none",
    )
    assert hosts == []
    assert focused is True  # explicit NONE blocks the later all-host extended-scan fallback
    assert "только быстрое обнаружение" in capsys.readouterr().out

def test_packet_filter_matches_both_directions_for_ipv4_and_ipv6():
    assert "ip.addr == 192.0.2.10" in packet_display_filter("192.0.2.10")
    assert "arp.src.proto_ipv4 == 192.0.2.10" in packet_display_filter("192.0.2.10")
    assert "arp.dst.proto_ipv4 == 192.0.2.10" in packet_display_filter("192.0.2.10")
    assert packet_display_filter("2001:db8::10") == "ipv6.addr == 2001:db8::10"


def test_device_traffic_commands_include_both_endpoints_and_dns_tls():
    jobs = traffic_analysis_commands("capture.pcapng", "192.0.2.10")
    assert len(jobs) >= 5
    assert all("ip.addr == 192.0.2.10" in " ".join(command) for _, command in jobs)
    labels = [label for label, _ in jobs]
    assert any("DNS" in label for label in labels)
    assert any("TLS" in label for label in labels)


def test_exposure_hypotheses_are_not_claimed_as_confirmed_vulnerabilities():
    findings = summarize_device_findings([
        {"state": "open", "port": 23, "name": "telnet", "product": "BusyBox", "version": "1.0"},
        {"state": "open", "port": 443, "name": "https", "product": "nginx", "version": "1.24"},
    ])
    assert len(findings) == 1
    assert findings[0]["severity"] == "Высокая"
    assert "не подтверждена" in findings[0]["confidence"]


def test_unscanned_ip_is_rejected_then_operator_can_select_valid_host(capsys):
    answers = iter(["192.168.1.200", "192.168.1.2"])
    selected, focused = choose_analysis_targets(
        ["192.168.1.2"],
        lambda prompt: True,
        lambda prompt: next(answers),
    )
    assert selected == ["192.168.1.2"]
    assert focused is True
    assert "не найден" in capsys.readouterr().out
