from __future__ import annotations

import csv
import re
from datetime import datetime, timezone

FIELDS = [
    "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ipv6.src", "ipv6.dst", "frame.protocols", "frame.len", "_ws.col.info",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "arp.dst.hw_mac",
    "dns.qry.name", "tls.handshake.extensions_server_name",
]
BASE_FIELD_COUNT = 15


def parse_tshark_interfaces(raw: str) -> list[str]:
    """Parse numbered TShark interfaces, ignoring optional descriptions."""
    names = []
    for line in raw.splitlines():
        match = re.match(r"^\s*\d+[.)]\s+(\S+)", line)
        if match:
            names.append(match.group(1))
    return names


def classify_packet(row: dict) -> str:
    """Traffic triage for visual grouping; categories are leads, never verdicts."""
    protocol = str(row.get("protocol") or "").lower()
    stack = {part.lower() for part in str(row.get("protocol_stack") or "").split(":")}
    info = str(row.get("info") or "").lower()
    ports = {int(row.get(key) or 0) for key in ("src_port", "dst_port")}
    if any(x in info for x in ("malformed", "bad checksum", "checksum incorrect",
                               "expert info: error", "invalid length", "duplicate address",
                               "illegal", "malformed packet")):
        return "critical"
    if any(x in info for x in ("retransmission", "duplicate ack", "out-of-order",
                               "reset", "[rst", "rst,", "destination unreachable",
                               "port unreachable", "time-to-live exceeded",
                               "zero window", "connection refused")):
        return "warning"
    if protocol in {"telnet", "ftp", "ftp-data", "pop", "pop3", "imap", "smtp"} or ports & {21, 23, 25, 110, 143}:
        return "plaintext"
    if protocol in {"arp", "rarp"} or "arp" in stack:
        return "arp"
    if protocol in {"dns", "mdns", "llmnr", "nbns"} or stack & {"dns", "mdns", "llmnr", "nbns"}:
        return "dns"
    if protocol in {"dhcp", "bootp", "dhcpv6"} or stack & {"dhcp", "bootp", "dhcpv6"}:
        return "dhcp"
    if protocol in {"tls", "ssl", "dtls"} or stack & {"tls", "ssl", "dtls"} or ports & {443, 853, 636, 993, 995}:
        return "tls"
    if protocol in {"http", "http2", "http3", "quic"} or stack & {"http", "http2", "http3", "quic"} or ports & {80, 8080, 8000, 8443}:
        return "http"
    if protocol in {"icmp", "icmpv6", "igmp"} or stack & {"icmp", "icmpv6", "igmp"}:
        return "icmp"
    if protocol in {"ssdp", "lldp", "stp"}:
        return "discovery"
    if protocol in {"smb", "smb2", "smb3", "rpc", "dcerpc"} or ports & {135, 139, 445, 3389, 5900}:
        return "services"
    if protocol == "ssh" or 22 in ports:
        return "secure"
    # TShark's generic "data" dissector means the payload was not identified;
    # it does not establish that the bytes are encrypted or malicious.
    if protocol == "data" or "data" in stack:
        return "unclassified_payload"
    if protocol in {"tcp", "udp"}:
        return "transport"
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
        dns_names = [item for item in (values[19].split(",") if len(values) > 19 else []) if item]
        tls_names = [item for item in (values[20].split(",") if len(values) > 20 else []) if item]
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
            "protocol_stack": protocols,
            "dns_names": dns_names,
            "tls_names": tls_names,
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
