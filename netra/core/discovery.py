"""Local interface subnet detection for explicitly authorized inventory scans."""
from __future__ import annotations
import ipaddress
import json
import shutil
import subprocess


def parse_interface_networks(document: str) -> list[str]:
    """Return usable IPv4 CIDRs from iproute2 JSON output."""
    try:
        interfaces = json.loads(document)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid output from iproute2") from exc
    networks = []
    for interface in interfaces:
        if interface.get("ifname") == "lo" or interface.get("operstate") == "DOWN":
            continue
        for address in interface.get("addr_info", []):
            if address.get("family") != "inet" or address.get("scope") != "global":
                continue
            try:
                network = ipaddress.ip_interface(
                    f"{address.get('local')}/{address.get('prefixlen')}"
                ).network
            except (ValueError, TypeError):
                continue
            if network.is_loopback or network.is_link_local or network.is_multicast:
                continue
            if network.prefixlen < 16 or network.num_addresses > 4096:
                raise ValueError(
                    f"Detected network {network} is too large for automatic discovery; enter a narrower authorized CIDR."
                )
            value = str(network)
            if value not in networks:
                networks.append(value)
    return networks


def detect_interface_networks(interface: str) -> list[str]:
    if not interface or not shutil.which("ip"):
        raise RuntimeError("iproute2 is required to detect the selected interface subnet")
    result = subprocess.run(
        ["ip", "-j", "-4", "addr", "show", "dev", interface],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Could not inspect interface address")
    return parse_interface_networks(result.stdout)
