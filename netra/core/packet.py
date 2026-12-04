from __future__ import annotations

import csv
from typing import Iterable

FIELDS = [
    "frame.number", "frame.time", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ipv6.src", "ipv6.dst", "frame.protocols", "frame.len", "frame.info",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
]


def parse_tshark_line(line: str, source_file: str = "") -> dict | None:
    """Parse one TShark -T fields TSV record; malformed rows are ignored."""
    try:
        values = next(csv.reader([line], delimiter="\t", quotechar='"'))
        if len(values) < len(FIELDS):
            return None
        (number, stamp, eth_src, eth_dst, ip_src, ip_dst, ip6_src, ip6_dst,
         protocols, length, info, tcp_sp, tcp_dp, udp_sp, udp_dp) = values[:15]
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
            "src_port": int(src_port) if src_port.isdigit() else None,
            "dst_port": int(dst_port) if dst_port.isdigit() else None,
        }
    except (ValueError, csv.Error, IndexError):
        return None


def parse_tshark_output(raw: str, source_file: str = "") -> list[dict]:
    return [row for line in raw.splitlines()
            if (row := parse_tshark_line(line, source_file)) is not None]
