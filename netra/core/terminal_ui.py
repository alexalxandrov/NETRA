"""Render the run's intelligence summary directly in the terminal."""
from __future__ import annotations

import ipaddress
import sys
from collections import defaultdict
from typing import Any, TextIO

_CYAN = "\033[96m"
_GREEN = "\033[92m"
_AMBER = "\033[93m"
_RED = "\033[91m"
_MUTED = "\033[90m"
_RESET = "\033[0m"


def _clean(value: Any) -> str:
    """Strip control characters so network metadata cannot inject terminal escapes."""
    text = str(value if value is not None else "").replace("\r", " ").replace("\n", " ")
    return "".join(char if char.isprintable() else " " for char in text).strip()


def _clip(value: Any, width: int) -> str:
    text = _clean(value)
    return text if len(text) <= width else text[: max(0, width - 1)] + "…"


def _ip_key(value: str) -> tuple[int, int | str]:
    try:
        address = ipaddress.ip_address(value)
        return address.version, int(address)
    except ValueError:
        return 9, value


def _fmt_bytes(value: Any) -> str:
    try:
        amount = float(value or 0)
    except (TypeError, ValueError):
        amount = 0
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(amount) < 1024 or unit == "TiB":
            return f"{int(amount):,} B" if unit == "B" else f"{amount:,.1f} {unit}"
        amount /= 1024
    return f"{amount:,.1f} TiB"


def _normalise_assets(hosts, records, selected_hosts, scan_coverage):
    assets: dict[str, dict[str, Any]] = {}
    for address in hosts:
        assets[str(address)] = {
            "address": str(address), "hostname": "", "mac": "", "vendor": "",
            "services": [],
        }
    for record in records:
        address = _clean(record.get("address"))
        if not address:
            continue
        item = assets.setdefault(address, {
            "address": address, "hostname": "", "mac": "", "vendor": "",
            "services": [],
        })
        for key in ("hostname", "mac", "vendor"):
            value = _clean(record.get(key))
            if value:
                item[key] = value
        known = {(s.get("protocol"), s.get("port"), s.get("state")) for s in item["services"]}
        for service in record.get("services", []) or []:
            key = (service.get("protocol"), service.get("port"), service.get("state"))
            if key in known:
                continue
            item["services"].append({
                "protocol": _clean(service.get("protocol") or "tcp"),
                "port": service.get("port"),
                "state": _clean(service.get("state") or "unknown"),
                "name": _clean(service.get("name")),
                "product": _clean(service.get("product")),
                "version": _clean(service.get("version")),
            })
            known.add(key)
    selected = set(selected_hosts)
    for item in assets.values():
        item["services"].sort(key=lambda s: (
            _clean(s.get("protocol")),
            int(s.get("port") or 0) if str(s.get("port") or "0").isdigit() else 0,
            _clean(s.get("state")),
        ))
        item["open_services"] = sum(s["state"] == "open" for s in item["services"])
        item["selected"] = item["address"] in selected
        item["scan"] = dict(scan_coverage.get(item["address"], {}))
    return sorted(assets.values(), key=lambda item: _ip_key(item["address"]))


def _scope_groups(assets, scopes):
    networks = []
    for raw in scopes:
        try:
            network = ipaddress.ip_network(raw, strict=False)
            networks.append((str(network), network))
        except ValueError:
            continue
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for asset in assets:
        try:
            address = ipaddress.ip_address(asset["address"])
        except ValueError:
            groups["DISCOVERED / UNMAPPED"].append(asset)
            continue
        label = next((name for name, network in networks if address in network),
                     "DISCOVERED / UNMAPPED")
        groups[label].append(asset)
    result = [(name, groups[name]) for name, _network in networks if name in groups]
    if "DISCOVERED / UNMAPPED" in groups:
        result.append(("DISCOVERED / UNMAPPED", groups["DISCOVERED / UNMAPPED"]))
    return result


def _bar(value: int, maximum: int, width: int = 22) -> str:
    if maximum <= 0 or value <= 0:
        return "·" * width
    filled = max(1, min(width, round(value / maximum * width)))
    return "█" * filled + "░" * (width - filled)


def _render_bars(out: TextIO, title: str, rows: list[tuple[str, int]]) -> None:
    print(f"{_CYAN}{title}{_RESET}", file=out)
    valid = sorted(
        [(str(name), int(count)) for name, count in rows if int(count) >= 0],
        key=lambda row: (-row[1], row[0]),
    )[:8]
    if not valid:
        print("  данных нет", file=out)
        return
    maximum = max((count for _name, count in valid), default=0)
    for name, count in valid:
        print(f"  {_clip(name, 15):<15} {_GREEN}{_bar(count, maximum)}{_RESET} {count:>8,}",
              file=out)


def render_terminal_overview(
    *, version: str, run_tag: str, interface: str, scopes: list[str],
    hosts: list[str], records: list[dict[str, Any]],
    packet_summary: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
    selected_hosts: list[str] | None = None,
    scan_coverage: dict[str, dict[str, str]] | None = None,
    wifi_networks: list[dict[str, Any]] | None = None,
    selected_wifi: dict[str, Any] | None = None,
    stream: TextIO | None = None,
) -> dict[str, int]:
    """Print a cyber-console overview without creating an output file."""
    out = stream or sys.stdout
    packet_summary = packet_summary or {}
    findings = findings or []
    assets = _normalise_assets(hosts, records, selected_hosts or [], scan_coverage or {})
    protocols = [(str(n), int(v)) for n, v in packet_summary.get("protocols", [])]
    classes = [(str(n), int(v)) for n, v in packet_summary.get("classes", [])]
    flows = list(packet_summary.get("top_flows", []) or [])
    activities = [
        (str(activity), int(count))
        for activity, count in packet_summary.get("application_activities", [])
    ]
    wifi_networks = wifi_networks or []
    packets = int(packet_summary.get("packets") or 0)
    byte_count = int(packet_summary.get("bytes") or 0)
    opened = sum(asset["open_services"] for asset in assets)
    border = "═" * 86

    print(f"\n{_CYAN}╔{border}╗", file=out)
    print(f"║  {_GREEN}N E T R A  //  FIELD INTELLIGENCE CONSOLE{_CYAN}"
          f"{' ' * 23}v{_clean(version):<8}║", file=out)
    print(f"╚{border}╝{_RESET}", file=out)
    print(f" RUN {_clean(run_tag)}  |  IFACE {_clean(interface)}  |  "
          f"SCOPES {', '.join(_clean(x) for x in scopes) or '—'}", file=out)
    print(f" HOSTS {len(assets):,}  │  PACKETS {packets:,}  │  "
          f"TRAFFIC {_fmt_bytes(byte_count)}  │  OPEN SERVICES {opened:,}  │  "
          f"FINDINGS {len(findings):,}", file=out)

    print(f"\n{_AMBER}[01] WI-FI RF INVENTORY{_RESET}", file=out)
    if wifi_networks:
        for network in wifi_networks[:12]:
            is_selected = selected_wifi is not None and (
                network.get("bssid") == selected_wifi.get("bssid")
            )
            marker = "*" if is_selected else " "
            ssid = _clip(network.get("ssid") or "<hidden>", 22)
            bssid = _clip(network.get("bssid") or "?", 17)
            channel = network.get("channel") or "?"
            signal = network.get("signal_dbm")
            security = _clip(network.get("security") or "UNKNOWN", 18)
            clients = len(network.get("clients", []) or [])
            print(
                f"  {_GREEN}{marker}{_RESET} {ssid:<22} {bssid:<17} "
                f"CH {str(channel):>3}  {str(signal if signal is not None else '?'):>4} dBm  "
                f"{security:<18} {clients:>3} clients",
                file=out,
            )
        if len(wifi_networks) > 12:
            print(f"  … ещё {len(wifi_networks) - 12} точек в report.txt", file=out)
    else:
        print("  Wi-Fi AP inventory not collected in this session.", file=out)
    if selected_wifi is not None:
        print(
            f"  FOCUSED AP: {_clip(selected_wifi.get('ssid') or '<hidden>', 30)} "
            f"({_clip(selected_wifi.get('bssid'), 17)}); "
            f"security={_clip(selected_wifi.get('security') or 'UNKNOWN', 40)}",
            file=out,
        )

    print(f"\n{_AMBER}[02] LOGICAL SCOPE MAP{_RESET}", file=out)
    print("     IP сгруппированы по подсети; линии не означают физические соединения.",
          file=out)
    groups = _scope_groups(assets, scopes)
    if not groups:
        print("  └─ узлы не обнаружены", file=out)
    for scope, members in groups:
        print(f"  {_CYAN}◈ {scope}{_RESET}  [{len(members)} hosts]", file=out)
        for index, asset in enumerate(members[:18]):
            branch = "└─" if index == min(18, len(members)) - 1 else "├─"
            mark = "*" if asset["selected"] else " "
            host = f"  {_clip(asset['hostname'], 22)}" if asset["hostname"] else ""
            services = ",".join(
                f"{s['protocol']}/{s['port']}" for s in asset["services"]
                if s["state"] == "open"
            )
            suffix = f"  [{_clip(services, 24)}]" if services else ""
            print(f"    {branch} {_GREEN}{mark} {asset['address']}{_RESET}{host}{suffix}",
                  file=out)
        if len(members) > 18:
            print(f"    └─ … ещё {len(members)-18} узлов в подсети", file=out)

    print(f"\n{_AMBER}[03] ASSET / PORT AUDIT{_RESET}", file=out)
    print(f"  {'#':>3} {'IP ADDRESS':<16} {'HOSTNAME':<19} {'MAC / VENDOR':<22} "
          f"{'OPEN SERVICES':<22} {'TCP':<15} {'UDP':<15}", file=out)
    print("  " + "─" * 114, file=out)
    for index, asset in enumerate(assets[:30], 1):
        mac_vendor = asset["mac"] + (f" / {asset['vendor']}" if asset["vendor"] else "")
        ports = ",".join(
            f"{s['protocol']}/{s['port']}" for s in asset["services"] if s["state"] == "open"
        ) or "—"
        tcp = _clean(asset["scan"].get("tcp") or "not scanned")
        udp = _clean(asset["scan"].get("udp") or "not scanned")
        print(f"  {index:>3} {_GREEN}{'*' if asset['selected'] else ' '}"
              f"{asset['address']:<15}{_RESET} {_clip(asset['hostname'] or '—',19):<19} "
              f"{_clip(mac_vendor or '—',22):<22} {_clip(ports,22):<22} "
              f"{_clip(tcp,15):<15} {_clip(udp,15):<15}", file=out)
    if len(assets) > 30:
        print(f"  … показаны 30 из {len(assets)}; полный список — в report.txt", file=out)
    if not assets:
        print("  Устройства не обнаружены.", file=out)

    print(f"\n{_AMBER}[04] PROTOCOL MATRIX{_RESET}", file=out)
    _render_bars(out, "  PROTOCOLS", protocols)
    _render_bars(out, "  TRAFFIC CLASSES", classes)

    print(f"\n{_AMBER}[05] APPLICATION ACTIVITY / ЧТО ДЕЛАЛИ УСТРОЙСТВА{_RESET}", file=out)
    if not activities:
        print(
            "  прикладные действия не распознаны; возможно WPA/TLS/QUIC шифрование "
            "или недостаточно данных",
            file=out,
        )
    for activity, count in activities[:10]:
        print(
            f"  {_GREEN}{count:>7,}x{_RESET} {_clip(activity, 160)}",
            file=out,
        )

    print(f"\n{_AMBER}[06] TOP CAPTURED FLOWS{_RESET}", file=out)
    if not flows:
        print("  потоки не зафиксированы", file=out)
    for flow in flows[:6]:
        src, dst = _clean(flow.get("source") or "?"), _clean(flow.get("destination") or "?")
        src_port, dst_port = _clean(flow.get("source_port")), _clean(flow.get("destination_port"))
        print(f"  {_GREEN}{_clip(src,35)}:{src_port}{_RESET} -> "
              f"{_CYAN}{_clip(dst,35)}:{dst_port}{_RESET} "
              f"{_clean(flow.get('protocol') or 'unknown').upper():<7} "
              f"{int(flow.get('packets') or 0):>7,} pkt  "
              f"{_fmt_bytes(flow.get('bytes') or 0)}", file=out)

    print(f"\n{_AMBER}[07] EVIDENCE FINDINGS{_RESET}", file=out)
    if not findings:
        print("  автоматические правила не сформировали находок", file=out)
    for item in findings[:10]:
        severity = _clean(item.get("severity") or "info")
        color = _RED if severity.lower() in {"critical", "критическая", "высокая"} else _AMBER
        print(f"  {color}[{severity}]{_RESET} {_clip(item.get('title') or 'Без названия',68)}",
              file=out)
        if item.get("evidence"):
            print(f"      evidence: {_clip(item['evidence'],145)}", file=out)
        if item.get("recommendation"):
            print(f"      next: {_clip(item['recommendation'],145)}", file=out)

    print(f"\n{_GREEN}NETRA // terminal overview complete{_RESET} "
          f"{_MUTED}(selection marker: *){_RESET}\n", file=out)
    return {
        "hosts": len(assets), "packets": packets, "bytes": byte_count,
        "open_services": opened, "findings": len(findings), "flows": len(flows),
    }
