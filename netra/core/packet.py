from __future__ import annotations

import csv
import re
import subprocess
from datetime import datetime, timezone

FIELDS = [
    "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ipv6.src", "ipv6.dst", "frame.protocols", "frame.len", "_ws.col.info",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "arp.dst.hw_mac",
    "dns.qry.name", "tls.handshake.extensions_server_name",
    "tcp.stream", "udp.stream", "tcp.flags", "tcp.window_size_value", "tcp.len",
    "udp.length", "ip.ttl", "ipv6.hlim", "arp.opcode", "dns.qry.type",
    "dns.flags.rcode", "tls.record.version", "tls.handshake.type",
    "http.host", "http.request.method", "http.request.uri", "http.response.code",
    "quic.version", "icmp.type", "icmpv6.type", "wlan.sa", "wlan.da",
    "wlan.bssid", "wlan.fc.type_subtype", "wlan.fc.protected", "wlan.seq",
    "radiotap.dbm_antsignal", "radiotap.channel.freq", "eapol.type",
    "http.user_agent", "http.request.version", "http.server", "http.content_type",
    "tls.handshake.extensions_alpn_str", "tls.handshake.extensions.supported_version",
    "dhcp.option.hostname", "dhcp.option.vendor_class_id", "dhcp.type",
    "dns.a", "dns.aaaa", "dns.flags.response", "nbns.name",
    "ftp.request.command", "ssh.protocol", "smb2.cmd", "sip.Method",
    "wlan.ta", "wlan.ra", "wlan.fc.type", "wlan.ssid",
    "wlan.ds.current_channel", "wlan.fixed.capabilities.privacy",
    "wlan.rsn.akms.type", "wlan.rsn.pcs.type",
    "lldp.system.name", "lldp.system.desc", "lldp.chassis.id", "lldp.port.id",
    "cdp.deviceid", "cdp.platform", "cdp.software_version",
    "dhcp.option.request_list", "dhcp.option.domain_name",
    "dns.ptr.domain_name", "ssdp.server",
    "snmp.name", "snmp.value.oid", "snmp.value.string",
    "ntp.flags.mode", "mqtt.msgtype", "mqtt.clientid", "stun.type",
    "tcp.analysis.retransmission", "tcp.analysis.duplicate_ack",
    "tcp.analysis.out_of_order", "tcp.analysis.zero_window",
    "ip.dsfield.dscp", "ip.dsfield.ecn",
]
BASE_FIELD_COUNT = 15
LEGACY_FIELD_COUNT = 21
EXTRA_FIELDS = FIELDS[LEGACY_FIELD_COUNT:]

# Expand beyond the hand-picked summary fields using the local Wireshark registry.
# Only protocol metadata families are selected; payload blobs and credential-bearing
# fields are excluded before they can enter SQLite or diagnostics.
DEEP_FIELD_PREFIXES = (
    "frame.", "eth.", "vlan.", "ip.", "ipv6.", "tcp.", "udp.", "icmp.",
    "icmpv6.", "arp.", "dns.", "mdns.", "llmnr.", "nbns.", "tls.", "ssl.",
    "dtls.", "http.", "http2.", "http3.", "quic.", "wlan.", "radiotap.",
    "eap.", "eapol.", "dhcp.", "bootp.", "dhcpv6.", "lldp.", "cdp.",
    "snmp.", "ssdp.", "upnp.", "smb.", "smb2.", "ftp.", "ssh.", "smtp.",
    "imap.", "pop.", "sip.", "rtsp.", "rtp.", "rtcp.", "mqtt.", "ntp.",
    "stun.", "ike.", "ipsec.", "esp.", "gre.", "vxlan.", "geneve.",
    "ospf.", "bgp.", "rip.", "modbus.", "bacnet.", "dnp3.", "iec104.",
    "opcua.", "coap.", "nfs.", "rpc.", "dcerpc.", "tftp.", "telnet.",
    "mysql.", "pgsql.", "redis.", "ldap.", "kerberos.", "radius.",
    "rdp.", "vnc.", "socks.",
)
SENSITIVE_FIELD_MARKERS = (
    "password", "passwd", "credential", "authorization", "cookie",
    "set_cookie", "token", "secret", "private_key", "session_key",
    "keylog", "payload", "file_data", "raw_data", "decrypted_data",
)
MAX_DEEP_FIELDS = 1500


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
    if "wlan" in stack:
        frame_type = str(row.get("wlan_fc_type") or "").strip()
        if "eapol" in stack:
            return "wifi_authentication"
        if frame_type == "0":
            return "wifi_management"
        if frame_type == "1":
            return "wifi_control"
        if frame_type == "2":
            protected = str(row.get("wlan_protected") or "").strip().lower()
            return "wifi_encrypted" if protected in {"1", "true", "yes", "set"} else "wifi_data"
    # A generic data record on TCP/443 is still not proof that TLS was decoded.
    if "wlan" in stack and (protocol == "data" or "data" in stack):
        protected = str(row.get("wlan_protected") or "").strip().lower()
        if protected in {"1", "true", "yes", "set"}:
            return "wifi_encrypted"
        return "wifi_data"
    if protocol == "data" or "data" in stack:
        return "unclassified_payload"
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
    if protocol in {"tcp", "udp"}:
        return "transport"
    return "normal"


def decode_wifi_ssid(value: str) -> str:
    """Decode TShark's hex-rendered SSID field when it is unambiguously hex."""
    raw = str(value or "").strip()
    if len(raw) >= 2 and len(raw) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", raw) and any(ch.isdigit() for ch in raw):
        try:
            decoded = bytes.fromhex(raw).decode("utf-8", "replace")
            if decoded and all(char.isprintable() for char in decoded):
                return decoded
        except ValueError:
            pass
    return raw


def get_supported_tshark_fields(binary: str = "tshark") -> list[str]:
    """Use only fields advertised by the installed Wireshark build.

    This prevents one newer/optional field from making an otherwise valid full
    capture index fail on an older Kali/Debian TShark version.
    """
    try:
        result = subprocess.run(
            [binary, "-G", "fields"], capture_output=True, text=True,
            errors="replace", timeout=45, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return list(FIELDS)
    if result.returncode != 0 or not result.stdout:
        return list(FIELDS)
    available = set()
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] == "F":
            available.add(parts[2])
    mandatory = FIELDS[:BASE_FIELD_COUNT]
    if not all(field in available for field in mandatory):
        return list(FIELDS)
    selected = [field for field in FIELDS if field in available]
    selected_set = set(selected)
    deep_candidates = sorted(
        field for field in available
        if field not in selected_set
        and field.startswith(DEEP_FIELD_PREFIXES)
        and not any(marker in field.lower() for marker in SENSITIVE_FIELD_MARKERS)
    )
    selected.extend(deep_candidates[:MAX_DEEP_FIELDS])
    return selected if len(selected) >= BASE_FIELD_COUNT else list(FIELDS)


def parse_tshark_line(
    line: str, source_file: str = "", fields: list[str] | tuple[str, ...] | None = None
) -> dict | None:
    """Parse one TShark TSV row using its exact requested field order.

    L2-only Wi-Fi frames are retained even when no Ethernet/IP source exists.
    Frames with no endpoint are still retained when TShark identified a frame
    number or protocol stack.
    """
    try:
        values = next(csv.reader([line], delimiter="\t", quotechar='"'))
        field_order = list(fields or FIELDS)
        if len(values) < min(BASE_FIELD_COUNT, len(field_order)):
            return None
        field_map = {
            name: values[index] for index, name in enumerate(field_order)
            if index < len(values)
        }

        def value(name: str) -> str:
            return str(field_map.get(name) or "")

        number = value("frame.number")
        stamp = value("frame.time_epoch")
        eth_src, eth_dst = value("eth.src"), value("eth.dst")
        ip_src, ip_dst = value("ip.src"), value("ip.dst")
        ip6_src, ip6_dst = value("ipv6.src"), value("ipv6.dst")
        protocols = value("frame.protocols")
        length, info = value("frame.len"), value("_ws.col.info")
        tcp_sp, tcp_dp = value("tcp.srcport"), value("tcp.dstport")
        udp_sp, udp_dp = value("udp.srcport"), value("udp.dstport")
        arp_src_ip, arp_src_mac = value("arp.src.proto_ipv4"), value("arp.src.hw_mac")
        arp_dst_ip, arp_dst_mac = value("arp.dst.proto_ipv4"), value("arp.dst.hw_mac")
        dns_names = [item for item in value("dns.qry.name").split(",") if item]
        tls_names = [item for item in value("tls.handshake.extensions_server_name").split(",") if item]
        core_fields = set(FIELDS[:BASE_FIELD_COUNT])
        extra = {
            name: field_value
            for name, field_value in field_map.items()
            if name not in core_fields and field_value
        }

        try:
            stamp = datetime.fromtimestamp(float(stamp), timezone.utc).isoformat(timespec="microseconds")
        except (ValueError, OverflowError, OSError):
            pass

        wlan_sa = value("wlan.sa")
        wlan_da = value("wlan.da")
        wlan_ta = value("wlan.ta")
        wlan_ra = value("wlan.ra")
        wlan_bssid = value("wlan.bssid")
        # IEEE 802.11 does not have Ethernet eth.src/eth.dst fields.
        src_mac = eth_src or wlan_sa or wlan_ta
        dst_mac = eth_dst or wlan_da or wlan_ra
        src = ip_src or ip6_src or eth_src or wlan_sa or wlan_ta
        dst = ip_dst or ip6_dst or eth_dst or wlan_da or wlan_ra
        if not src and not dst and not (number or protocols):
            return None

        protocol = protocols.split(":")[-1] if protocols else "UNKNOWN"
        src_port = tcp_sp or udp_sp
        dst_port = tcp_dp or udp_dp
        wlan_fc_type = value("wlan.fc.type")
        wlan_subtype = value("wlan.fc.type_subtype")
        wlan_ssid = decode_wifi_ssid(value("wlan.ssid"))
        wlan_channel = value("wlan.ds.current_channel")
        signal = value("radiotap.dbm_antsignal")
        frequency = value("radiotap.channel.freq")
        return {
            "number": int(number) if number.isdigit() else None,
            "time": stamp, "src": src, "dst": dst, "protocol": protocol,
            "length": int(length) if length.isdigit() else 0,
            "info": info[:1000], "source_file": source_file,
            "src_mac": src_mac, "dst_mac": dst_mac,
            "arp_src_ip": arp_src_ip, "arp_src_mac": arp_src_mac,
            "arp_dst_ip": arp_dst_ip, "arp_dst_mac": arp_dst_mac,
            "protocol_stack": protocols,
            "dns_names": dns_names,
            "tls_names": tls_names,
            "src_port": int(src_port) if src_port.isdigit() else None,
            "dst_port": int(dst_port) if dst_port.isdigit() else None,
            "stream_id": extra.get("tcp.stream") or extra.get("udp.stream") or "",
            "tcp_flags": extra.get("tcp.flags", ""),
            "tcp_window": extra.get("tcp.window_size_value", ""),
            "tcp_payload_length": extra.get("tcp.len", ""),
            "udp_length": extra.get("udp.length", ""),
            "ttl": extra.get("ip.ttl") or extra.get("ipv6.hlim") or "",
            "arp_opcode": extra.get("arp.opcode", ""),
            "dns_query_types": [x for x in extra.get("dns.qry.type", "").split(",") if x],
            "dns_response_codes": [x for x in extra.get("dns.flags.rcode", "").split(",") if x],
            "tls_versions": [x for x in extra.get("tls.record.version", "").split(",") if x],
            "tls_handshake_types": [x for x in extra.get("tls.handshake.type", "").split(",") if x],
            "http_hosts": [x for x in extra.get("http.host", "").split(",") if x],
            "http_methods": [x for x in extra.get("http.request.method", "").split(",") if x],
            "http_uris": [x for x in extra.get("http.request.uri", "").split(",") if x],
            "http_status": [x for x in extra.get("http.response.code", "").split(",") if x],
            "quic_versions": [x for x in extra.get("quic.version", "").split(",") if x],
            "icmp_type": extra.get("icmp.type") or extra.get("icmpv6.type") or "",
            "wlan_sa": wlan_sa, "wlan_da": wlan_da,
            "wlan_ta": wlan_ta, "wlan_ra": wlan_ra,
            "wlan_bssid": wlan_bssid,
            "wlan_subtype": wlan_subtype,
            "wlan_fc_type": wlan_fc_type,
            "wlan_ssid": wlan_ssid,
            "wlan_channel": wlan_channel,
            "wlan_protected": extra.get("wlan.fc.protected", ""),
            "wlan_sequence": extra.get("wlan.seq", ""),
            "wifi_signal": signal,
            "wifi_frequency": frequency,
            "eapol_type": extra.get("eapol.type", ""),
            "http_user_agents": [x for x in extra.get("http.user_agent", "").split(",") if x],
            "http_versions": [x for x in extra.get("http.request.version", "").split(",") if x],
            "http_servers": [x for x in extra.get("http.server", "").split(",") if x],
            "http_content_types": [x for x in extra.get("http.content_type", "").split(",") if x],
            "tls_alpn": [x for x in extra.get("tls.handshake.extensions_alpn_str", "").split(",") if x],
            "tls_supported_versions": [x for x in extra.get("tls.handshake.extensions.supported_version", "").split(",") if x],
            "dhcp_hostnames": [x for x in extra.get("dhcp.option.hostname", "").split(",") if x],
            "dhcp_vendor_classes": [x for x in extra.get("dhcp.option.vendor_class_id", "").split(",") if x],
            "dhcp_message_types": [x for x in extra.get("dhcp.type", "").split(",") if x],
            "dns_answers": [x for x in (extra.get("dns.a", "") + "," + extra.get("dns.aaaa", "")).split(",") if x],
            "dns_response": extra.get("dns.flags.response", "") in {"1", "true", "True"},
            "nbns_names": [x for x in extra.get("nbns.name", "").split(",") if x],
            "ftp_commands": [x for x in extra.get("ftp.request.command", "").split(",") if x],
            "ssh_versions": [x for x in extra.get("ssh.protocol", "").split(",") if x],
            "smb2_commands": [x for x in extra.get("smb2.cmd", "").split(",") if x],
            "sip_methods": [x for x in extra.get("sip.Method", "").split(",") if x],
            "lldp_system_names": [x for x in extra.get("lldp.system.name", "").split(",") if x],
            "lldp_system_descriptions": [x for x in extra.get("lldp.system.desc", "").split(",") if x],
            "lldp_chassis_ids": [x for x in extra.get("lldp.chassis.id", "").split(",") if x],
            "lldp_port_ids": [x for x in extra.get("lldp.port.id", "").split(",") if x],
            "cdp_device_ids": [x for x in extra.get("cdp.deviceid", "").split(",") if x],
            "cdp_platforms": [x for x in extra.get("cdp.platform", "").split(",") if x],
            "cdp_software_versions": [x for x in extra.get("cdp.software_version", "").split(",") if x],
            "dhcp_request_lists": [x for x in extra.get("dhcp.option.request_list", "").split(",") if x],
            "dhcp_domains": [x for x in extra.get("dhcp.option.domain_name", "").split(",") if x],
            "dns_ptr_names": [x for x in extra.get("dns.ptr.domain_name", "").split(",") if x],
            "ssdp_servers": [x for x in extra.get("ssdp.server", "").split(",") if x],
            "snmp_names": [x for x in extra.get("snmp.name", "").split(",") if x],
            "snmp_oids": [x for x in extra.get("snmp.value.oid", "").split(",") if x],
            "snmp_strings": [x for x in extra.get("snmp.value.string", "").split(",") if x],
            "ntp_modes": [x for x in extra.get("ntp.flags.mode", "").split(",") if x],
            "mqtt_types": [x for x in extra.get("mqtt.msgtype", "").split(",") if x],
            "mqtt_client_ids": [x for x in extra.get("mqtt.clientid", "").split(",") if x],
            "stun_types": [x for x in extra.get("stun.type", "").split(",") if x],
            "tcp_analysis": {
                name: extra.get(name, "") for name in (
                    "tcp.analysis.retransmission", "tcp.analysis.duplicate_ack",
                    "tcp.analysis.out_of_order", "tcp.analysis.zero_window",
                ) if extra.get(name, "")
            },
            "dscp": extra.get("ip.dsfield.dscp", ""),
            "decoded_fields": extra,
        }
    except (ValueError, csv.Error, IndexError):
        return None

def parse_tshark_output(raw: str, source_file: str = "", fields=None) -> list[dict]:
    return [row for line in raw.splitlines()
            if (row := parse_tshark_line(line, source_file, fields=fields)) is not None]


class TsharkStreamParser:
    """Preserve partial records across asynchronous QProcess output chunks."""
    def __init__(self):
        self.buffer = ""

    def feed(self, chunk: str, source_file: str = "", final: bool = False, fields=None) -> list[dict]:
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
            row = parse_tshark_line(line.rstrip("\r"), source_file, fields=fields)
            if row is not None:
                rows.append(row)
        return rows

    def reset(self):
        self.buffer = ""
