from __future__ import annotations

import csv
import re
from datetime import datetime, timezone

FIELDS = [
    "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ipv6.src", "ipv6.dst", "frame.protocols", "frame.len", "_ws.col.info",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "arp.dst.hw_mac",
]
BASE_FIELD_COUNT = 15


def parse_tshark_interfaces(raw: str) -> list[str]:
    """Parse numbered TShark interfaces, ignoring optional descriptions."""
    names = []
    for line in raw.splitlines():
        match = re.match(r"^\\s*\\d+[.)]\\s+(\\S+)", line)
        if match:
            names.append(match.group(1))
    return names


def classify_packet(row: dict) -> str:
    """Conservative visual triage category, not a security verdict."""
    protocol = str(row.get("protocol") or "").lower()
    info = str(row.get("info") or "").lower()
    critical = (
        "malformed", "bad checksum", "checksum incorrect", "expert info: error",
        "invalid length", "duplicate address",
    )
    warning = (
        "retransmission", "duplicate ack", "out-of-order", "reset",
        "[rst", "rst,", "destination unreachable", "port unreachable",
        "time-to-live exceeded",
    )
    if any(marker in info for marker in critical):
        return "critical"
    if any(marker in info for marker in warning):
        return "warning"
    if protocol in {"arp", "rarp"}:
        return "arp"
    if protocol in {"dns", "mdns", "llmnr"}:
        return "dns"
    if protocol in {"dhcp", "bootp", "dhcpv6"}:
        return "dhcp"
    if protocol in {"tls", "ssl", "dtls"}:
        return "tls"
    if protocol in {"http", "http2", "http3", "quic"}:
        return "http"
    if protocol in {"icmp", "icmpv6", "igmp"}:
        return "icmp"
    return "normal"


def parse_tshark_line(line: str, source_file: str = "") -> dict | None:
    """Parse one TShark -T fields TSV record; malformed rows are ignored."""
    try:
        values = next(csv.reader([line], delimiter="\t", quotechar='"'))
        if len(values) < BASE_FIELD_COUNT:
            return None
        (number, stamp, eth_src, eth_dst, ip_src, ip_dst, ip6_src, ip6_dst,
         protocols, length, info, tcp_sp, tcp_dp, udp_sp, udp_dp) = values[:15]
        arp_values = (values[15:19] + ["", "", "", ""])[:4]
        arp_src_ip, arp_src_mac, arp_dst_ip, arp_dst_mac = arp_values
        try:
            stamp = datetime.fromtimestamp(float(stamp), timezone.utc).isoformat(timespec="microseconds")
        except (ValueError, OverflowError, OSError):
            pass
        src = ip_src or ip6_src or eth_src
        dst = ip_dst or ip6_dst or eth_dst
        if not src and not dst:
            return None
        protocol = protocols.split(":")[-1] if protocols else "UNKNOWN"
        src_port = tcp_sp or udp_sp
        dst_port = tcp_dp or udp_dp
        return {
            "number": int(number) if number.isdigit() else None,
            "time": stamp, "src": src, "dst": dst, "protocol": protocol,
            "length": int(length) if length.isdigit() else 0,
            "info": info[:1000], "source_file": source_file,
            "src_mac": eth_src, "dst_mac": eth_dst,
            "arp_src_ip": arp_src_ip, "arp_src_mac": arp_src_mac,
            "arp_dst_ip": arp_dst_ip, "arp_dst_mac": arp_dst_mac,
            "src_port": int(src_port) if src_port.isdigit() else None,
            "dst_port": int(dst_port) if dst_port.isdigit() else None,
        }
    except (ValueError, csv.Error, IndexError):
        return None


def parse_tshark_output(raw: str, source_file: str = "") -> list[dict]:
    return [row for line in raw.splitlines()
            if (row := parse_tshark_line(line, source_file)) is not None]


class TsharkStreamParser:
    """Preserve partial records across asynchronous QProcess output chunks."""
    def __init__(self):
        self.buffer = ""

    def feed(self, chunk: str, source_file: str = "", final: bool = False) -> list[dict]:
        self.buffer += chunk
        parts = self.buffer.split("\n")
        if final:
            complete = parts
            self.buffer = ""
        else:
            complete = parts[:-1]
            self.buffer = parts[-1]
        rows = []
        for line in complete:
            row = parse_tshark_line(line.rstrip("\r"), source_file)
            if row is not None:
                rows.append(row)
        return rows

    def reset(self):
        self.buffer = ""
