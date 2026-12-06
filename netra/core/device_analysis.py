"""Focused device workflow for authorized local-network assessments.

No LLMs or remote services are used. All conclusions are deterministic and
must be tied to packet-capture or scanner evidence.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Iterable

from .targets import validate_target
from .decryption import tshark_decryption_options


def choose_analysis_targets(
    discovered_hosts: Iterable[str],
    ask_yes_no,
    ask_input=input,
) -> tuple[list[str], bool]:
    """Ask whether to focus one device; blank IP means all discovered devices.

    Returns (targets, focus_enabled). An explicit IP is accepted only if it was
    discovered in the current authorized host inventory.
    """
    hosts = sorted(
        {str(ipaddress.ip_address(host)) for host in discovered_hosts},
        key=lambda value: (ipaddress.ip_address(value).version,
                           int(ipaddress.ip_address(value))),
    )
    if not ask_yes_no(
        "Выбрать конкретное обнаруженное устройство для полного TCP-сканирования 1–65535 "
        "и отдельного выбора UDP-профиля?"
    ):
        return hosts, False

    while True:
        raw = ask_input(
            "Введите IP одного обнаруженного устройства (Enter — ВСЕ устройства; это дольше): "
        ).strip()
        if not raw:
            return hosts, True
        try:
            target = validate_target(raw)
            address = ipaddress.ip_address(target)
        except ValueError:
            print("Введите корректный одиночный IP-адрес; CIDR здесь не принимается.")
            continue
        if "/" in target:
            print("Нужен один IP-адрес, не подсеть.")
            continue
        if target not in hosts:
            print("Этот IP не найден среди устройств текущего обнаружения. "
                  "Сначала проверьте область сканирования.")
            continue
        return [target], True


def packet_display_filter(address: str) -> str:
    """Return a Wireshark display filter matching either endpoint."""
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        return (
            f"(ip.addr == {ip.compressed}) || "
            f"(arp.src.proto_ipv4 == {ip.compressed}) || "
            f"(arp.dst.proto_ipv4 == {ip.compressed})"
        )
    return f"ipv6.addr == {ip.compressed}"


def validate_discovered_target(address: str, discovered_hosts: Iterable[str]) -> str:
    value = validate_target(address)
    if "/" in value:
        raise ValueError("Expected one IP address, not a network.")
    if value not in {str(ipaddress.ip_address(host)) for host in discovered_hosts}:
        raise ValueError("Target is not in the discovered host inventory.")
    return value


def target_scan_command(address: str) -> list[str]:
    """Comprehensive but non-exploitative TCP inventory for one authorized host."""
    target = str(ipaddress.ip_address(address))
    return [
        "nmap", "-n", "-Pn", "-p-", "-sV", "--version-light", "--reason",
        "-T3", "--max-retries", "2", "--host-timeout", "30m", "-oX", "-", target,
    ]


def traffic_analysis_commands(
    pcap: str, address: str, tls_keylog: str | None = None,
    wifi_credentials: tuple[str, str] | None = None,
) -> list[tuple[str, list[str]]]:
    """Commands that analyze all captured packets involving the selected IP."""
    display_filter = packet_display_filter(address)
    base = ["tshark", "-n", *tshark_decryption_options(
        Path(tls_keylog) if tls_keylog else None, wifi_credentials
    )]
    base.extend(["-r", pcap])
    fields = [
        "-T", "fields", "-E", "header=y", "-E", "separator=/t",
        "-E", "quote=d", "-E", "occurrence=a",
        "-e", "frame.number", "-e", "frame.time_epoch",
        "-e", "ip.src", "-e", "ip.dst", "-e", "ipv6.src", "-e", "ipv6.dst",
        "-e", "eth.src", "-e", "eth.dst", "-e", "frame.protocols",
        "-e", "frame.len", "-e", "tcp.srcport", "-e", "tcp.dstport",
        "-e", "udp.srcport", "-e", "udp.dstport",
        "-e", "dns.qry.name", "-e", "dns.a", "-e", "dns.aaaa",
        "-e", "http.host", "-e", "http.request.method", "-e", "http.request.uri",
        "-e", "tls.handshake.extensions_server_name",
    ]
    return [
        ("Полный список пакетов с участием выбранного IP",
         [*base, "-Y", display_filter, *fields]),
        ("Иерархия протоколов выбранного устройства",
         [*base, "-Y", display_filter, "-q", "-z", "io,phs"]),
        ("TCP-соединения выбранного устройства",
         [*base, "-Y", display_filter, "-q", "-z", "conv,tcp"]),
        ("UDP-соединения выбранного устройства",
         [*base, "-Y", display_filter, "-q", "-z", "conv,udp"]),
        ("DNS-активность выбранного устройства",
         [*base, "-Y", f"({display_filter}) && dns",
          "-T", "fields", "-E", "separator=/t",
          "-e", "frame.time", "-e", "ip.src", "-e", "ip.dst",
          "-e", "dns.qry.name", "-e", "dns.a", "-e", "dns.aaaa"]),
        ("TLS SNI выбранного устройства",
         [*base, "-Y", f"({display_filter}) && tls.handshake.extensions_server_name",
          "-T", "fields", "-E", "separator=\\t",
          "-e", "frame.time", "-e", "ip.src", "-e", "ip.dst",
          "-e", "tls.handshake.extensions_server_name"]),
    ]


def summarize_device_findings(services: list[dict]) -> list[dict[str, str]]:
    """Deterministic exposure hypotheses; never label a port alone as a CVE."""
    labels = {
        21: ("FTP доступен", "Средняя", "Проверить необходимость FTP и возможность перехода на SFTP/FTPS."),
        23: ("Telnet доступен", "Высокая", "Telnet обычно передаёт данные без шифрования; отключить или изолировать."),
        445: ("SMB доступен", "Средняя", "Проверить SMBv1, signing, гостевой доступ и сетевую сегментацию."),
        2375: ("Docker API без TLS может быть доступен", "Критическая", "Проверить аутентификацию и ограничить доступ к Docker API."),
        3389: ("RDP доступен", "Средняя", "Проверить MFA, NLA, обновления и ограничения источников."),
        5900: ("VNC доступен", "Средняя", "Проверить шифрование, аутентификацию и сетевую изоляцию."),
        6379: ("Redis доступен", "Высокая", "Проверить bind, ACL, TLS и отсутствие публичного доступа."),
        9200: ("Elasticsearch API доступен", "Высокая", "Проверить аутентификацию, TLS и сетевые ACL."),
        27017: ("MongoDB доступна", "Высокая", "Проверить авторизацию, bind и сетевые ACL."),
    }
    findings = []
    for service in services:
        if service.get("state") != "open":
            continue
        item = labels.get(service.get("port"))
        if item:
            title, severity, recommendation = item
            findings.append({
                "title": title, "severity": severity,
                "evidence": f"TCP/{service['port']} открыт; служба={service.get('name','unknown')}; "
                            f"продукт={service.get('product','unknown')} "
                            f"{service.get('version','')}".strip(),
                "recommendation": recommendation,
                "confidence": "Высокая для факта доступности; уязвимость не подтверждена",
            })
    return findings
