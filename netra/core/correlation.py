"""Cross-source device identity and activity correlation for one NETRA run."""
from __future__ import annotations

import re

from .vendor import OUIResolver, normalize_mac
from .fingerprint import analyze_device_profile


def _safe(value, limit=180):
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    return "".join(char if char.isprintable() else " " for char in text)[:limit]


def _device_kind(services: list[dict], names: list[str]) -> tuple[str, str]:
    ports = {int(item.get("port") or 0) for item in services}
    names_text = " ".join(str(item).lower() for item in names)
    if ports & {9100, 515, 631}:
        return "вероятно принтер", "средняя: обнаружены службы печати"
    if ports & {554, 8554, 37777, 8000} and any(x in names_text for x in ("rtsp", "camera", "hikvision", "dahua")):
        return "вероятно камера / видеорегистратор", "средняя: службы потокового видео или видеовендор"
    if ports & {445, 139}:
        return "файловая служба / Windows-совместимое устройство", "средняя: SMB-порты открыты"
    if ports & {22}:
        return "узел с SSH-службой", "низкая: по одной службе нельзя подтвердить ОС или роль"
    if ports & {53, 67, 68, 80, 443, 1900}:
        return "сетевое или встроенное устройство — кандидат", "низкая: набор служб типичен, но не уникален"
    return "тип не установлен", "недостаточно независимых признаков"


def correlate_evidence(
    packet_summary: dict,
    wifi_networks: list[dict] | None,
    scan_records: list[dict] | None,
    resolver: OUIResolver | None = None,
) -> dict:
    resolver = resolver or OUIResolver()
    profiles: dict[str, dict] = {}

    def profile(mac: str, role: str = "unknown"):
        mac = normalize_mac(mac)
        if not mac:
            return None
        if mac not in profiles:
            profiles[mac] = {
                "mac": mac, "vendor": resolver.lookup(mac), "roles": set(),
                "ips": set(), "hostnames": set(), "os": set(), "services": [],
                "ssids": set(), "security": set(), "evidence": set(), "frames": 0,
                "type_guess": "тип не установлен", "type_confidence": "",
                "hardware_facts": set(),
            }
        profiles[mac]["roles"].add(role)
        return profiles[mac]

    for item in packet_summary.get("mac_observations", []):
        p = profile(item.get("mac", ""), "наблюдался в PCAPNG")
        if p:
            p["frames"] += int(item.get("frames") or 0)
            p["evidence"].add("PCAPNG: MAC-адрес встречается в кадрах")

    aps = []
    for network in wifi_networks or []:
        bssid = str(network.get("bssid") or "").lower()
        p = profile(bssid, "точка доступа Wi-Fi")
        ap = {
            "ssid": _safe(network.get("ssid") or "<hidden>", 64),
            "bssid": bssid,
            "channel": network.get("channel"),
            "frequency": network.get("frequency"),
            "signal_dbm": network.get("signal_dbm"),
            "security": _safe(network.get("security") or "UNKNOWN", 48),
            "vendor": (p or {}).get("vendor") or _safe(network.get("vendor")),
            "clients": len(network.get("clients") or []),
            "captured_frames": network.get("captured_frames", network.get("beacons", 0)),
        }
        aps.append(ap)
        if p:
            p["ssids"].add(ap["ssid"])
            p["security"].add(ap["security"])
            p["evidence"].add("Wi-Fi: BSSID/Beacon/Probe Response")
        for client in network.get("clients") or []:
            cp = profile(client.get("mac", ""), "Wi-Fi-клиент")
            if cp:
                cp["evidence"].add("Wi-Fi: MAC наблюдался рядом с точкой доступа")
                cp["ssids"].add(ap["ssid"])

    for host in scan_records or []:
        mac = normalize_mac(host.get("mac") or "")
        p = profile(mac, "активно обнаруженный IP-узел") if mac else None
        if not p:
            continue
        if host.get("address"):
            p["ips"].add(str(host["address"]))
        if host.get("hostname"):
            p["hostnames"].add(str(host["hostname"]))
        if host.get("os_guess"):
            p["os"].add(str(host["os_guess"]))
        for service in host.get("services", []):
            p["services"].append({
                "port": service.get("port"), "protocol": service.get("protocol", "tcp"),
                "name": service.get("name"), "product": service.get("product"),
                "version": service.get("version"), "state": service.get("state"),
            })
        p["evidence"].add("Nmap: IP/MAC и обнаруженные сетевые службы")
        nmap_vendor = str(host.get("vendor") or host.get("mac_vendor") or "")
        if nmap_vendor:
            p["vendor"] = nmap_vendor

    ip_to_profile = {
        address: item for item in profiles.values() for address in item["ips"]
    }
    unattached_hardware = []
    for observation in packet_summary.get("hardware_observations", []):
        entity = str(observation.get("entity") or "")
        mac = normalize_mac(entity)
        target = profile(mac, "идентификация по прикладным протоколам") if mac else ip_to_profile.get(entity)
        facts = [str(value)[:180] for value in observation.get("facts", [])[:40]]
        if target is not None:
            target["hardware_facts"].update(facts)
            if facts:
                target["evidence"].add("DHCP/LLDP/CDP/SNMP/SSDP/HTTP/TLS fingerprint")
        elif facts:
            unattached_hardware.append({"entity": entity, "facts": facts})

    # Add devices even when no scan IP exists. OUI alone is vendor evidence, not a model ID.
    for p in profiles.values():
        p.update(analyze_device_profile(p))
        if p["hardware_facts"]:
            p["evidence"].add("Обнаружены аппаратные/сетевые протокольные атрибуты")
        p["roles"] = sorted(p["roles"])
        p["ips"] = sorted(p["ips"])
        p["hostnames"] = sorted(p["hostnames"])
        p["os"] = sorted(p["os"])
        p["ssids"] = sorted(p["ssids"])
        p["security"] = sorted(p["security"])
        p["evidence"] = sorted(p["evidence"])
        p["hardware_facts"] = sorted(p["hardware_facts"])
        p["services"].sort(key=lambda item: (int(item.get("port") or 0), str(item.get("name") or "")))

    profiles_list = sorted(
        profiles.values(),
        key=lambda item: (not bool(item["ips"]), -item["frames"], item["mac"]),
    )
    return {
        "access_points": sorted(aps, key=lambda item: (item["ssid"].casefold(), item["bssid"])),
        "devices": profiles_list,
        "device_count": len(profiles_list),
        "identified_vendors": sum(bool(item.get("vendor")) for item in profiles_list),
        "unidentified_vendors": sum(not bool(item.get("vendor")) for item in profiles_list),
        "mac_database": resolver.evidence(),
        "activity_samples": packet_summary.get("activity_samples", [])[:300],
        "unattached_hardware_observations": unattached_hardware[:500],
        "cross_source_note": (
            "Сопоставление выполняется по BSSID/MAC и IP из наблюдений. "
            "Совпадение по одному вендору или имени не доказывает, что это одна физическая модель."
        ),
    }


def render_correlation_report(report, result: dict, *, terminal: bool = True) -> None:
    report.section("DEVICE / WI-FI / SCAN EVIDENCE CORRELATION")
    header = (
        f"Устройств по MAC/IP: {result['device_count']}; вендор определён: "
        f"{result['identified_vendors']}; неизвестен: {result['unidentified_vendors']}."
    )
    report.write_live(header) if terminal and hasattr(report, "write_live") else report.write(header)
    db = result["mac_database"]
    report.write(
        f"Локальная база OUI: {db['vendor_prefixes_loaded']:,} префиксов; "
        f"источники: {', '.join(db['databases']) or 'не найдены'}."
    )
    report.write(f"Обнаружено Wi-Fi AP: {len(result['access_points'])}.")
    report.write(f"Профилей MAC/IP: {len(result['devices'])}; неподвязанных protocol-facts: {len(result['unattached_hardware_observations'])}.")
    report.write("Полная таблица идентификации и аппаратных фактов: diagnostics.log.")
    lines = ["===== COMPLETE DEVICE / AP CORRELATION =====", "ACCESS POINTS"]
    for ap in result["access_points"]:
        lines.append(
            f"AP | {ap['ssid']} | {ap['bssid']} | {ap['vendor'] or 'vendor unknown'} | "
            f"CH={ap['channel'] or '?'} | {ap['security']} | clients={ap['clients']} | "
            f"frames={ap['captured_frames']}"
        )
    lines.append("DEVICE PROFILES")
    for item in result["devices"]:
        lines.append(
            f"DEVICE | {item['mac']} | {item['vendor'] or 'vendor unknown'} | "
            f"{item['type_guess']} | IP={','.join(item['ips']) or '—'} | "
            f"SSID={','.join(item['ssids']) or '—'} | confidence={item['type_confidence']}"
        )
        lines.extend("  EVIDENCE | " + fact for fact in item["evidence"])
        lines.extend("  HARDWARE | " + fact for fact in item["hardware_facts"])
        for classification in item.get("device_classifications", []):
            lines.append(
                f"  CLASSIFICATION | {classification['label']} | {classification['confidence']} | "
                f"rule_score={classification['rule_score']} | "
                f"sources={','.join(classification['evidence_sources'])}"
            )
            lines.extend("    WHY | " + reason for reason in classification["evidence"])
        for service in item.get("services", []):
            lines.append(
                f"  SERVICE | {service.get('protocol')}/{service.get('port')} "
                f"{service.get('name') or ''} {service.get('product') or ''} "
                f"{service.get('version') or ''}".strip()
            )
            if service.get("knowledge_description"):
                lines.append("    PURPOSE | " + service["knowledge_description"])
                lines.append("    CONTEXT | " + service["knowledge_context"])
                lines.append("    BASIS | " + service["knowledge_basis"])
    for item in result["unattached_hardware_observations"]:
        lines.append(f"UNATTACHED | {item['entity']}")
        lines.extend("  FACT | " + fact for fact in item["facts"])
    if hasattr(report, "write_raw"):
        report.write_raw("\n" + "\n".join(lines) + "\n")
    if terminal:
        print("\nNETRA // DEVICE CORRELATION — TOP OBSERVATIONS")
        for ap in result["access_points"][:30]:
            print(
                f"  AP {ap['ssid'] or '<hidden>'} | {ap['bssid']} | "
                f"{ap['vendor'] or 'vendor ?'} | CH={ap['channel'] or '?'} | {ap['security']}"
            )
        for item in result["devices"][:50]:
            print(
                f"  {item['mac']} | {item['vendor'] or 'vendor ?'} | "
                f"{item['type_guess']} | IP={','.join(item['ips']) or '—'}"
            )
        print("  Полная инвентаризация: diagnostics.log")
    report.write(result["cross_source_note"])
