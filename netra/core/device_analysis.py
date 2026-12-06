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


def render_asset_selection(
    discovered_hosts: Iterable[str],
    service_records: Iterable[dict] = (),
) -> list[str]:
    """Print a compact cyber-terminal inventory and return its ordered IP list."""
    hosts = sorted(
        {str(ipaddress.ip_address(host)) for host in discovered_hosts},
        key=lambda value: (ipaddress.ip_address(value).version,
                           int(ipaddress.ip_address(value))),
    )
    details = {
        str(item.get("address")): item
        for item in service_records
        if item.get("address")
    }
    green, cyan, amber, reset = (
        "\\033[92m", "\\033[96m", "\\033[93m", "\\033[0m"
    )
    print()
    print(f"{cyan}╔══════════════════════════════════════════════════════════════════════════════════════╗")
    print(f"║  NETRA // DISCOVERED ASSET GRID                                      {len(hosts):>3} HOSTS  ║")
    print(f"╚══════════════════════════════════════════════════════════════════════════════════════╝{reset}")
    print(f"{green} ID  IP ADDRESS        HOSTNAME                 MAC / VENDOR         OPEN SERVICES{reset}")
    print(" ──  ───────────────── ──────────────────────── ──────────────────── ─────────────────────────")
    for index, address in enumerate(hosts, 1):
        item = details.get(address, {})
        hostname = str(item.get("hostname") or "—")[:24]
        mac = str(item.get("mac") or "—")[:17]
        vendor = str(item.get("vendor") or "")
        mac_vendor = (mac + (" / " + vendor if vendor else ""))[:20]
        services = [
            f"{service.get('protocol','tcp')}/{service.get('port')}"
            for service in item.get("services", [])
            if service.get("state") == "open"
        ]
        service_text = ", ".join(services[:4]) or "не определены"
        if len(services) > 4:
            service_text += f" +{len(services)-4}"
        print(
            f" {amber}{index:>2}{reset}  {green}{address:<17}{reset} "
            f"{hostname:<24} {mac_vendor:<20} {service_text}"
        )
    print()
    print(" Выбор: ALL / A — все найденные узлы | 1,3,5 — несколько | 2-6 — диапазон")
    print("       NONE / N — только быстрое обнаружение, без полного TCP/UDP аудита")
    return hosts


def parse_asset_selection(raw: str, hosts: list[str]) -> list[str] | None:
    """Parse all/none, comma-separated indices and ranges. None means invalid."""
    value = raw.strip().lower()
    if value in {"all", "a", "*", "все", "всё"}:
        return list(hosts)
    if value in {"none", "n", "нет", "skip", "пропустить"}:
        return []
    if not value:
        return None

    selected_indices: set[int] = set()
    try:
        for part in value.replace(" ", "").split(","):
            if not part:
                return None
            if "-" in part:
                left, right = part.split("-", 1)
                first, last = int(left), int(right)
                if first < 1 or last < first or last > len(hosts):
                    return None
                selected_indices.update(range(first, last + 1))
            else:
                index = int(part)
                if index < 1 or index > len(hosts):
                    return None
                selected_indices.add(index)
    except ValueError:
        return None
    return [hosts[index - 1] for index in sorted(selected_indices)]


def choose_analysis_targets(
    discovered_hosts: Iterable[str],
    ask_input=input,
    service_records: Iterable[dict] = (),
) -> tuple[list[str], bool]:
    """Show all discovered devices and select one, several, all or none.

    Returns (targets, full_scan_enabled). The selection can only contain IPs
    discovered in the current approved local-network inventory.
    """
    hosts = render_asset_selection(discovered_hosts, service_records)
    if not hosts:
        print("NETRA: активные устройства не обнаружены; расширенный аудит пропущен.")
        return [], False

    while True:
        try:
            raw = ask_input("NETRA // выбрать узлы для полного TCP/UDP аудита: ").strip()
        except EOFError as exc:
            raise RuntimeError("Не получен выбор устройств для расширенного аудита.") from exc
        selected = parse_asset_selection(raw, hosts)
        if selected is None:
            print(
                f"Неверный выбор. Используйте ALL, NONE, номера от 1 до {len(hosts)} "
                "или диапазон вроде 2-5."
            )
            continue
        if not selected:
            print("Расширенный аудит не выбран; останется быстрая инвентаризация.")
            return [], False
        print(f"{green if False else ''}", end="") if False else None
        print(f"NETRA // выбрано узлов для расширенного аудита: {len(selected)}")
        for address in selected:
            print(f"  [TARGET] {address}")
        return selected, True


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
