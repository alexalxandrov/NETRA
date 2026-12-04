from __future__ import annotations

import xml.etree.ElementTree as ET


def parse_nmap_xml(document: str) -> list[dict]:
    """Parse Nmap XML output into stable host/service records."""
    if not document.strip():
        return []
    try:
        root = ET.fromstring(document)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Nmap XML: {exc}") from exc
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addresses = host.findall("address")
        ip = next((a.get("addr", "") for a in addresses
                   if a.get("addrtype") in ("ipv4", "ipv6")), "")
        mac = next((a.get("addr", "") for a in addresses
                    if a.get("addrtype") == "mac"), "")
        if not ip:
            continue
        mac_node = next((a for a in addresses if a.get("addrtype") == "mac"), None)
        vendor = mac_node.get("vendor", "") if mac_node is not None else ""
        names = [n.get("name", "") for n in host.findall("./hostnames/hostname") if n.get("name")]
        os_match = host.find("./os/osmatch")
        os_guess = os_match.get("name", "") if os_match is not None else ""
        services = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None:
                continue
            service = port.find("service")
            services.append({
                "protocol": port.get("protocol", ""),
                "port": int(port.get("portid", "0")),
                "state": state.get("state", ""),
                "name": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
                "extra": service.get("extrainfo", "") if service is not None else "",
                "tunnel": service.get("tunnel", "") if service is not None else "",
            })
        hosts.append({"address": ip, "mac": mac, "vendor": vendor,
                      "hostname": names[0] if names else "", "os_guess": os_guess,
                      "services": services})
    return hosts
