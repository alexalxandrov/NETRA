import pytest

from netra.core.device_analysis import (
    choose_analysis_targets,
    packet_display_filter,
    summarize_device_findings,
    traffic_analysis_commands,
)


def test_blank_ip_after_yes_selects_all_discovered_devices():
    answers = iter([""])
    selected, focused = choose_analysis_targets(
        ["192.168.1.20", "192.168.1.2"],
        lambda prompt: True,
        lambda prompt: next(answers),
    )
    assert selected == ["192.168.1.2", "192.168.1.20"]
    assert focused is True


def test_no_to_specific_device_keeps_all_hosts_without_focus():
    selected, focused = choose_analysis_targets(
        ["192.168.1.20", "192.168.1.2"],
        lambda prompt: False,
    )
    assert selected == ["192.168.1.2", "192.168.1.20"]
    assert focused is False


def test_specific_ip_must_be_in_discovered_inventory():
    answers = iter(["192.168.1.99", "192.168.1.20"])
    selected, focused = choose_analysis_targets(
        ["192.168.1.20"],
        lambda prompt: True,
        lambda prompt: next(answers),
    )
    assert selected == ["192.168.1.20"]
    assert focused is True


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
