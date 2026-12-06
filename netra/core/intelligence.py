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
        self.class_bytes = Counter()
        # Keep a bounded top-flow candidate set so long captures do not grow
        # memory linearly with every new 5-tuple.
        self.flows: dict[tuple, list[int]] = {}
        self.flow_tracking_truncated = False
        self.packet_count = 0
        self.byte_count = 0

    def add(self, row: dict):
        self.packet_count += 1
        self.byte_count += max(0, int(row.get("length") or 0))
        protocol = str(row.get("protocol") or "UNKNOWN").lower()
        bucket = classify_packet(row)
        self.protocols[protocol] += 1
        self.classes[bucket] += 1
        length = max(0, int(row.get("length") or 0))
        self.class_bytes[bucket] += length
        src, dst = row.get("src", ""), row.get("dst", "")
        flow_key = (
            src, row.get("src_port"), dst, row.get("dst_port"), protocol, bucket,
        )
        if flow_key in self.flows:
            self.flows[flow_key][0] += 1
            self.flows[flow_key][1] += length
        elif len(self.flows) < 10000:
            self.flows[flow_key] = [1, length]
        else:
            self.flow_tracking_truncated = True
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
            "class_bytes": self.class_bytes.most_common(),
            "flow_tracking_truncated": self.flow_tracking_truncated,
            "hosts": self.hosts.most_common(100),
            "top_flows": [
                {
                    "source": key[0], "source_port": key[1],
                    "destination": key[2], "destination_port": key[3],
                    "protocol": key[4], "classification": key[5],
                    "packets": value[0], "bytes": value[1],
                }
                for key, value in sorted(
                    self.flows.items(), key=lambda item: (item[1][1], item[1][0]),
                    reverse=True,
                )[:30]
            ],
            "unclassified_flows": [
                {
                    "source": key[0], "source_port": key[1],
                    "destination": key[2], "destination_port": key[3],
                    "protocol": key[4], "packets": value[0], "bytes": value[1],
                }
                for key, value in sorted(
                    (
                        (key, value) for key, value in self.flows.items()
                        if key[5] == "unclassified_payload"
                    ),
                    key=lambda item: (item[1][1], item[1][0]),
                    reverse=True,
                )[:20]
            ],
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
    if classes.get("unclassified_payload", 0):
        sample_flows = summary.get("unclassified_flows", [])[:5]
        flow_text = "; ".join(
            f"{item['source']}:{item.get('source_port') or '?'} -> "
            f"{item['destination']}:{item.get('destination_port') or '?'} "
            f"({item['packets']} pkts/{item['bytes']} B)"
            for item in sample_flows
        ) or "потоки не удалось выделить"
        findings.append({
            "category": "traffic",
            "severity": "info",
            "title": "Обнаружена неинтерпретированная полезная нагрузка",
            "confidence": (
                "Высокая для факта классификации TShark как generic data; "
                "смысл, шифрование и безопасность содержимого не установлены"
            ),
            "evidence": (
                f"Кадров с классификацией unclassified_payload: "
                f"{classes['unclassified_payload']}; байт: "
                f"{dict(summary.get('class_bytes', [])).get('unclassified_payload', 0)}. "
                f"Примеры потоков: {flow_text}"
            ),
            "recommendation": (
                "Сопоставить адреса и порты с владельцами процессов через ss/lsof; "
                "учесть неполный захват TCP-сеанса. При необходимости исследовать поток "
                "с подходящим dissector или предоставить корректные ключи сессии. "
                "Не считать generic data доказательством шифрования или вредоносной активности."
            ),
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
    report.section("АНАЛИЗ СЕТЕВОГО ТРАФИКА")
    report.write(f"Пакетов проиндексировано: {summary['packets']}")
    report.write(f"Объём проиндексированных пакетов: {summary['bytes']} байт")
    report.write("Частые протоколы:")
    for name, count in summary.get("protocols", []):
        report.write(f"  {name}: {count}")
    report.write("Категории анализа:")
    for name, count in summary.get("classes", []):
        report.write(f"  {name}: {count}")
    report.write("Байты по категориям:")
    for name, count in summary.get("class_bytes", []):
        report.write(f"  {name}: {count} байт")
    if summary.get("flow_tracking_truncated"):
        report.write(
            "Внимание: достигнут лимит 10000 уникальных потоков; "
            "счётчики по уже сохранённым потокам продолжают обновляться, "
            "но новые уникальные потоки не включаются в top-flow таблицу."
        )
    report.write("Наиболее объёмные сетевые потоки (до 30):")
    for item in summary.get("top_flows", []):
        report.write(
            f"  {item['source']}:{item.get('source_port') or '?'} -> "
            f"{item['destination']}:{item.get('destination_port') or '?'} "
            f"{item['protocol']}/{item['classification']}: "
            f"{item['packets']} пакетов, {item['bytes']} байт"
        )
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
    report.section("НАХОДКИ И ГИПОТЕЗЫ НА ОСНОВЕ ДОКАЗАТЕЛЬСТВ")
    if not findings:
        report.write("Автоматические правила не сформировали находок. Это не доказывает отсутствие уязвимостей.")
    for finding in findings:
        severity_ru = {
            "critical": "КРИТИЧЕСКИЙ",
            "high": "ВЫСОКИЙ",
            "medium": "СРЕДНИЙ",
            "low": "НИЗКИЙ",
            "info": "ИНФОРМАЦИОННЫЙ",
        }.get(str(finding.get("severity", "")).lower(), str(finding.get("severity", "")).upper())
        report.write(
            f"[{severity_ru}] {finding['title']} | "
            f"уверенность: {finding['confidence']}"
        )
        report.write(f"  Доказательство: {finding['evidence']}")
        report.write(f"  Рекомендация: {finding['recommendation']}")
    report.write("Гипотезы не являются подтверждением компрометации или CVE.")
