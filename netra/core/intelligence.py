"""Deterministic packet and service intelligence; no model or remote API."""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from .packet import classify_packet


def analyze_packets(rows: list[dict]) -> dict:
    protocols = Counter()
    classes = Counter()
    hosts = Counter()
    peers = defaultdict(Counter)
    ports_by_source = defaultdict(set)
    dns_queries = Counter()
    tls_names = Counter()
    packet_count = byte_count = 0
    warnings = []

    for row in rows:
        packet_count += 1
        byte_count += max(0, int(row.get("length") or 0))
        protocol = str(row.get("protocol") or "UNKNOWN").lower()
        protocols[protocol] += 1
        classes[classify_packet(row)] += 1
        src, dst = row.get("src", ""), row.get("dst", "")
        for address in (src, dst):
            try:
                ipaddress.ip_address(address)
                hosts[address] += 1
            except ValueError:
                pass
        if src and dst:
            peers[src][dst] += 1
            if row.get("dst_port") is not None:
                ports_by_source[src].add(int(row["dst_port"]))
        info = str(row.get("info") or "")
        bucket = classify_packet(row)
        if bucket in {"critical", "warning", "plaintext"}:
            warnings.append({
                "category": bucket,
                "src": src,
                "dst": dst,
                "protocol": protocol,
                "info": info[:300],
            })
        for name in row.get("dns_names", []):
            if name:
                dns_queries[str(name).lower()] += 1
        for name in row.get("tls_names", []):
            if name:
                tls_names[str(name).lower()] += 1

    port_sweep = [
        {"source": src, "distinct_destination_ports": len(ports)}
        for src, ports in ports_by_source.items() if len(ports) >= 20
    ]
    return {
        "packets": packet_count,
        "bytes": byte_count,
        "protocols": protocols.most_common(30),
        "classes": classes.most_common(),
        "hosts": hosts.most_common(100),
        "top_peers": [
            {"source": src, "destination": dst, "packets": count}
            for src, destinations in peers.items()
            for dst, count in destinations.most_common(5)
        ][:100],
        "dns_queries": dns_queries.most_common(100),
        "tls_names": tls_names.most_common(100),
        "warnings": warnings[:500],
        "port_sweep_hypotheses": port_sweep,
    }


class PacketAccumulator:
    """Bounded-memory traffic counters for very large captures."""
    def __init__(self):
        self.protocols = Counter()
        self.classes = Counter()
        self.hosts = Counter()
        self.ports_by_source = defaultdict(set)
        self.dns_queries = Counter()
        self.tls_names = Counter()
        self.warnings = []
        self.packet_count = 0
        self.byte_count = 0

    def add(self, row: dict):
        self.packet_count += 1
        self.byte_count += max(0, int(row.get("length") or 0))
        protocol = str(row.get("protocol") or "UNKNOWN").lower()
        bucket = classify_packet(row)
        self.protocols[protocol] += 1
        self.classes[bucket] += 1
        src, dst = row.get("src", ""), row.get("dst", "")
        for address in (src, dst):
            try:
                ipaddress.ip_address(address)
                self.hosts[address] += 1
            except ValueError:
                pass
        if src and row.get("dst_port") is not None:
            self.ports_by_source[src].add(int(row["dst_port"]))
        for name in row.get("dns_names", []):
            if name:
                self.dns_queries[str(name).lower()] += 1
        for name in row.get("tls_names", []):
            if name:
                self.tls_names[str(name).lower()] += 1
        if bucket in {"critical", "warning", "plaintext"} and len(self.warnings) < 500:
            self.warnings.append({
                "category": bucket, "src": src, "dst": dst,
                "frame": row.get("number"), "time": row.get("time", ""),
                "protocol": protocol, "info": str(row.get("info") or "")[:300],
            })

    def summary(self) -> dict:
        return {
            "packets": self.packet_count,
            "bytes": self.byte_count,
            "protocols": self.protocols.most_common(30),
            "classes": self.classes.most_common(),
            "hosts": self.hosts.most_common(100),
            "dns_queries": self.dns_queries.most_common(100),
            "tls_names": self.tls_names.most_common(100),
            "warnings": list(self.warnings),
            "port_sweep_hypotheses": [
                {"source": src, "distinct_destination_ports": len(ports)}
                for src, ports in self.ports_by_source.items() if len(ports) >= 20
            ],
        }


def findings_from_packet_summary(summary: dict) -> list[dict[str, str]]:
    findings = []
    classes = dict(summary.get("classes", []))
    if classes.get("plaintext", 0):
        findings.append({
            "category": "traffic",
            "severity": "high",
            "title": "Наблюдался потенциально незашифрованный прикладной трафик",
            "confidence": "Средняя: классификация по протоколу/порту, содержимое не подтверждено",
            "evidence": f"Пакетов в классах plaintext: {classes['plaintext']}",
            "recommendation": "Проверить фактическое содержимое, заменить устаревшие протоколы защищёнными аналогами.",
        })
    if classes.get("critical", 0):
        findings.append({
            "category": "traffic",
            "severity": "high",
            "title": "TShark отметил malformed/error-пакеты",
            "confidence": "Средняя: зависит от экспертной диагностики анализатора",
            "evidence": f"Пакетов с критическими признаками: {classes['critical']}",
            "recommendation": "Проверить соответствующие кадры в PCAPNG и исключить ошибки захвата/сетевого адаптера.",
        })
    if classes.get("warning", 0):
        findings.append({
            "category": "traffic",
            "severity": "medium",
            "title": "Обнаружены транспортные предупреждения",
            "confidence": "Средняя: ретрансляции и сбросы не доказывают атаку",
            "evidence": f"Пакетов с предупреждающими признаками: {classes['warning']}",
            "recommendation": "Сопоставить ретрансляции, RST и unreachable с потерями, перегрузкой и журналами узлов.",
        })
    for item in summary.get("port_sweep_hypotheses", []):
        findings.append({
            "category": "behavior",
            "severity": "medium",
            "title": "Источник обращался к большому числу TCP/UDP-портов",
            "confidence": "Низкая/средняя: эвристика по видимому захвату",
            "evidence": f"{item['source']} обращался к {item['distinct_destination_ports']} различным портам назначения",
            "recommendation": "Проверить, является ли узел сканером/мониторингом или неизвестным устройством.",
        })
    return findings


def render_intelligence(report, summary: dict, findings: list[dict]) -> None:
    report.section("DETERMINISTIC TRAFFIC INTELLIGENCE")
    report.write(f"Пакетов проиндексировано: {summary['packets']}")
    report.write(f"Объём проиндексированных пакетов: {summary['bytes']} байт")
    report.write("Частые протоколы:")
    for name, count in summary.get("protocols", []):
        report.write(f"  {name}: {count}")
    report.write("Категории анализа:")
    for name, count in summary.get("classes", []):
        report.write(f"  {name}: {count}")
    report.write("Частые DNS-имена:")
    for name, count in summary.get("dns_queries", [])[:30]:
        report.write(f"  {name}: {count}")
    report.write("TLS SNI:")
    for name, count in summary.get("tls_names", [])[:30]:
        report.write(f"  {name}: {count}")
    report.write("Наиболее активные IP:")
    for address, count in summary.get("hosts", [])[:30]:
        report.write(f"  {address}: {count} пакетов/упоминаний")
    report.write("Выборка экспертных предупреждений (до 50 строк):")
    for item in summary.get("warnings", [])[:50]:
        report.write(
            f"  frame={item.get('frame')} time={item.get('time')} "
            f"{item['category']} {item['src']} -> {item['dst']} "
            f"{item['protocol']}: {item['info']}"
        )
    report.section("EVIDENCE-BACKED FINDINGS AND HYPOTHESES")
    if not findings:
        report.write("Автоматические правила не сформировали находок. Это не доказывает отсутствие уязвимостей.")
    for finding in findings:
        report.write(
            f"[{finding['severity'].upper()}] {finding['title']} | "
            f"уверенность: {finding['confidence']}"
        )
        report.write(f"  Доказательство: {finding['evidence']}")
        report.write(f"  Рекомендация: {finding['recommendation']}")
    report.write("Гипотезы не являются подтверждением компрометации или CVE.")
