"""Extended Kali tool inventory and defensive diagnostics for NETRA.

The registry is intentionally unbounded: adding another ToolSpec adds another
inventory entry. Only commands explicitly implemented in the safe adapters
below are eligible for automatic execution.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import platform
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

# name, category, execution policy, purpose
TOOL_CATALOG: tuple[tuple[str, str, str, str], ...] = (
    ("tshark", "Traffic", "automatic", "PCAPNG analysis and protocol dissection"),
    ("dumpcap", "Traffic", "automatic", "Packet capture backend"),
    ("tcpdump", "Traffic", "automatic", "Offline packet inspection / capture"),
    ("capinfos", "Traffic", "automatic", "Capture metadata and statistics"),
    ("editcap", "Traffic", "manual-only", "Capture file transformation"),
    ("mergecap", "Traffic", "manual-only", "Capture file merge"),
    ("text2pcap", "Traffic", "manual-only", "Convert packet hex dumps"),
    ("termshark", "Traffic", "manual-only", "Interactive terminal packet viewer"),
    ("nmap", "Network", "approved", "Host discovery, port and service inventory"),
    ("arp-scan", "Network", "approved", "Local-L2 neighbour discovery"),
    ("netdiscover", "Network", "approved", "Passive/active local network discovery"),
    ("fping", "Network", "approved", "Reachability checks for approved local targets"),
    ("ping", "Network", "approved", "Basic reachability diagnostics"),
    ("arping", "Network", "manual-only", "ARP reachability probes"),
    ("ip", "Network", "automatic", "Interfaces, routes and neighbour table"),
    ("ss", "Network", "automatic", "Local listening sockets and connections"),
    ("lsof", "Network", "automatic", "Local process-to-socket mapping"),
    ("iperf3", "Network", "manual-only", "Throughput tests requiring a peer"),
    ("mtr", "Network", "approved", "Route quality diagnostics"),
    ("traceroute", "Network", "approved", "Network path diagnostics"),
    ("tracepath", "Network", "approved", "Path MTU and route diagnostics"),
    ("nc", "Network", "manual-only", "Raw TCP/UDP connectivity utility"),
    ("socat", "Network", "manual-only", "Socket relay utility"),
    ("curl", "Web/TLS", "approved", "HTTP headers and endpoint diagnostics"),
    ("wget", "Web/TLS", "manual-only", "HTTP retrieval"),
    ("openssl", "Web/TLS", "approved", "Certificate and TLS handshake inspection"),
    ("sslscan", "Web/TLS", "approved", "TLS configuration inspection"),
    ("testssl.sh", "Web/TLS", "approved", "Extended TLS posture checks"),
    ("sslyze", "Web/TLS", "approved", "TLS configuration assessment"),
    ("whatweb", "Web", "approved", "Web technology fingerprinting"),
    ("wafw00f", "Web", "approved", "Web application firewall fingerprinting"),
    ("nikto", "Web", "approved", "Web server posture checks"),
    ("gobuster", "Web", "manual-only", "Content/path enumeration; not auto-run"),
    ("feroxbuster", "Web", "manual-only", "Content/path enumeration; not auto-run"),
    ("dirb", "Web", "manual-only", "Content/path enumeration; not auto-run"),
    ("dirsearch", "Web", "manual-only", "Content/path enumeration; not auto-run"),
    ("ffuf", "Web", "manual-only", "Fuzzing utility; not auto-run"),
    ("nuclei", "Web/Vulnerability", "manual-only", "Template-driven active checks; review templates first"),
    ("dig", "DNS", "automatic", "DNS query diagnostics"),
    ("host", "DNS", "automatic", "DNS lookup utility"),
    ("nslookup", "DNS", "automatic", "DNS lookup utility"),
    ("resolvectl", "DNS", "automatic", "Local resolver state"),
    ("whois", "OSINT", "manual-only", "Registration data lookup"),
    ("dnsrecon", "DNS/OSINT", "manual-only", "DNS reconnaissance; explicit domain scope required"),
    ("dnsenum", "DNS/OSINT", "manual-only", "DNS enumeration; explicit domain scope required"),
    ("theHarvester", "OSINT", "manual-only", "Public-source collection; explicit domain scope required"),
    ("iw", "Wireless", "automatic", "Wireless interface and capability inventory"),
    ("iwconfig", "Wireless", "automatic", "Wireless interface diagnostics"),
    ("airmon-ng", "Wireless", "automatic", "Monitor mode management"),
    ("airodump-ng", "Wireless", "approved", "Passive 802.11 survey"),
    ("aircrack-ng", "Wireless", "manual-only", "Offline wireless capture analysis"),
    ("wavemon", "Wireless", "manual-only", "Interactive wireless monitor"),
    ("rfkill", "Wireless", "automatic", "Radio block state"),
    ("nmcli", "Wireless", "automatic", "NetworkManager device and connection state"),
    ("wash", "Wireless", "manual-only", "WPS discovery; not auto-run"),
    ("reaver", "Wireless", "manual-only", "WPS attack utility; not auto-run"),
    ("bully", "Wireless", "manual-only", "WPS attack utility; not auto-run"),
    ("bettercap", "Network Security", "manual-only", "Active network manipulation; not auto-run"),
    ("ettercap", "Network Security", "manual-only", "Active interception utility; not auto-run"),
    ("responder", "Network Security", "manual-only", "Credential interception utility; not auto-run"),
    ("hping3", "Network Security", "manual-only", "Packet crafting / stress testing; not auto-run"),
    ("masscan", "Network", "manual-only", "High-rate port scanner; not auto-run"),
    ("zmap", "Network", "manual-only", "High-rate scanner; not auto-run"),
    ("lynis", "Host Audit", "approved", "Local host security audit"),
    ("chkrootkit", "Host Audit", "approved", "Local rootkit indicator checks"),
    ("rkhunter", "Host Audit", "approved", "Local rootkit indicator checks"),
    ("clamscan", "Host Audit", "manual-only", "Antivirus scan; requires explicit filesystem target"),
    ("yara", "Host Audit", "manual-only", "Rule-based file scanning; requires reviewed rules"),
    ("searchsploit", "Vulnerability Reference", "automatic", "Offline product/version reference search"),
    ("msfconsole", "Vulnerability Framework", "approved", "NETRA-only auxiliary version identification; other modules are never auto-run"),
    ("hydra", "Credentials", "manual-only", "Credential attack utility; not auto-run"),
    ("medusa", "Credentials", "manual-only", "Credential attack utility; not auto-run"),
    ("john", "Credentials", "manual-only", "Offline password audit; requires approved hashes"),
    ("hashcat", "Credentials", "manual-only", "Offline password audit; requires approved hashes"),
    ("sqlmap", "Web/Vulnerability", "manual-only", "Active injection testing; not auto-run"),
    ("commix", "Web/Vulnerability", "manual-only", "Active injection testing; not auto-run"),
    ("rpcinfo", "Services", "approved", "RPC service inventory"),
    ("showmount", "Services", "approved", "NFS export inventory"),
    ("smbclient", "Services", "approved", "SMB share posture query"),
    ("rpcclient", "Services", "manual-only", "SMB/RPC enumeration; manual review"),
    ("ldapsearch", "Services", "manual-only", "LDAP queries; explicit directory scope required"),
    ("snmpwalk", "Services", "manual-only", "SNMP queries; explicit community and scope required"),
    ("enum4linux-ng", "Services", "manual-only", "SMB/RPC enumeration; manual review"),
)

VERSION_ARGS = {
    "tshark": ["--version"], "dumpcap": ["--version"], "tcpdump": ["--version"],
    "capinfos": ["--version"], "nmap": ["--version"], "arp-scan": ["--version"],
    "ip": ["-Version"], "ss": ["-V"], "curl": ["--version"], "openssl": ["version"],
    "dig": ["-v"], "whois": ["--version"], "iw": ["--version"], "aircrack-ng": ["--help"],
    "nikto": ["-Version"], "whatweb": ["--version"], "wafw00f": ["--version"],
    "lynis": ["--version"], "chkrootkit": ["-V"], "rkhunter": ["--version"],
    "searchsploit": ["-h"], "msfconsole": ["--version"],
}


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n",
                    encoding="utf-8")


def _catalog_rows() -> list[dict[str, str]]:
    return [
        {"name": name, "category": category, "policy": policy, "purpose": purpose}
        for name, category, policy, purpose in TOOL_CATALOG
    ]


def collect_tool_inventory(out: Path) -> dict[str, Any]:
    """Inventory known Kali utilities and all installed Debian packages."""
    rows = _catalog_rows()
    available = 0
    for row in rows:
        row["path"] = shutil.which(row["name"]) or ""
        row["status"] = "AVAILABLE" if row["path"] else "MISSING"
        available += bool(row["path"])

    versions: dict[str, str] = {}
    version_probes: list[dict[str, Any]] = []
    for row in rows:
        name = row["name"]
        if not row["path"] or name not in VERSION_ARGS:
            continue
        command = [row["path"], *VERSION_ARGS[name]]
        probe_started = time.monotonic()
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=4, check=False,
            )
            first = (result.stdout or result.stderr).strip().splitlines()
            version = first[0][:240] if first else f"exit={result.returncode}"
            versions[name] = version
            version_probes.append({
                "tool": name, "command": command, "exit_code": result.returncode,
                "duration_seconds": round(time.monotonic() - probe_started, 3),
                "version": version,
            })
        except (OSError, subprocess.SubprocessError) as exc:
            version = f"probe_error: {type(exc).__name__}: {exc}"
            versions[name] = version
            version_probes.append({
                "tool": name, "command": command,
                "duration_seconds": round(time.monotonic() - probe_started, 3),
                "error": version,
            })

    packages_rc = 127
    if shutil.which("dpkg-query"):
        packages = subprocess.run(
            ["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n"],
            capture_output=True, text=True, timeout=60, check=False,
        )
        packages_rc = packages.returncode
        (out / "installed_packages.txt").write_text(
            packages.stdout + (("\n[stderr]\n" + packages.stderr) if packages.stderr else ""),
            encoding="utf-8", errors="replace",
        )

    report = {
        "generated": dt.datetime.now().astimezone().isoformat(),
        "catalog_entries": len(rows),
        "available": int(available),
        "missing": len(rows) - int(available),
        "tools": rows,
        "versions": versions,
        "version_probes": version_probes,
        "package_inventory_exit_code": packages_rc,
    }
    _write_json(out / "tool_inventory.json", report)
    for probe in version_probes:
        _record_debug(out, {"label": "tool_version_probe", **probe})

    lines = [
        "NETRA — KALI TOOL INVENTORY",
        "=" * 90,
        f"Generated: {report['generated']}",
        f"Catalog entries: {len(rows)} | Available: {available} | Missing: {len(rows) - available}",
        "",
    ]
    categories: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        categories.setdefault(row["category"], []).append(row)
    for category, entries in categories.items():
        lines.extend([f"[{category}]", "-" * 90])
        for row in entries:
            version = versions.get(row["name"], "")
            suffix = f" — {version}" if version else ""
            lines.append(
                f"{row['status']:<9} {row['name']:<20} policy={row['policy']:<12} "
                f"{row['path'] or 'not installed'}{suffix}"
            )
            lines.append(f"          {row['purpose']}")
        lines.append("")
    (out / "tool_inventory.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def _record_debug(out: Path, item: dict[str, Any]) -> None:
    with (out / "tool_debug.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(item, ensure_ascii=False, default=str) + "\n")


def record_tool_event(
    out: Path, label: str, command: list[str], started: str,
    duration_seconds: float, exit_code: int, details: dict[str, Any] | None = None,
) -> None:
    """Record a long-running/custom process managed by the capture workflow."""
    item = {
        "label": label,
        "command": command,
        "command_display": shlex.join(command),
        "started": started,
        "finished": dt.datetime.now().astimezone().isoformat(),
        "duration_seconds": round(duration_seconds, 3),
        "exit_code": exit_code,
        "details": details or {},
    }
    _record_debug(out, item)
    safe_label = "".join(ch if ch.isalnum() else "_" for ch in label)
    _write_json(out / f"{safe_label}.debug.txt", item)


def run_logged_command(
    command: list[str], output: Path, timeout: int = 180,
    *, label: str | None = None, sudo: bool = False,
) -> int:
    """Run one allowlisted adapter and retain stdout, stderr and execution metadata."""
    output.parent.mkdir(parents=True, exist_ok=True)
    actual = list(command)
    if sudo and os.geteuid() != 0:
        if not shutil.which("sudo"):
            actual = []
        else:
            actual = ["sudo", "-n", *actual]

    started_at = dt.datetime.now().astimezone()
    started = time.monotonic()
    stderr_path = output.with_name(output.stem + ".stderr.txt")
    debug_path = output.with_name(output.stem + ".debug.txt")
    rc = 127
    error = ""
    with output.open("w", encoding="utf-8", errors="replace") as stdout, \
            stderr_path.open("w", encoding="utf-8", errors="replace") as stderr:
        stdout.write("$ " + (shlex.join(actual) if actual else "sudo unavailable") + "\n\n")
        try:
            if not actual:
                error = "sudo executable not available"
            else:
                proc = subprocess.Popen(actual, stdout=stdout, stderr=stderr, text=True,
                                        start_new_session=True)
                try:
                    rc = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    rc = 124
                    error = f"timeout after {timeout}s; process terminated"
        except OSError as exc:
            rc = 127
            error = f"{type(exc).__name__}: {exc}"
        stdout.write(f"\n[NETRA exit code: {rc}]\n")
        if error:
            stdout.write(f"[NETRA error: {error}]\n")

    finished = dt.datetime.now().astimezone()
    duration = round(time.monotonic() - started, 3)
    metadata = {
        "label": label or output.stem,
        "command": actual,
        "command_display": shlex.join(actual) if actual else "",
        "started": started_at.isoformat(),
        "finished": finished.isoformat(),
        "duration_seconds": duration,
        "exit_code": rc,
        "stdout_file": output.name,
        "stderr_file": stderr_path.name,
        "stdout_bytes": output.stat().st_size if output.exists() else 0,
        "stderr_bytes": stderr_path.stat().st_size if stderr_path.exists() else 0,
        "error": error,
    }
    _write_json(debug_path, metadata)
    _record_debug(output.parent, metadata)
    return rc


def run_system_diagnostics(out: Path, interface: str) -> dict[str, int]:
    """Collect local state without sending probes to external networks."""
    commands: list[tuple[str, list[str]]] = [
        ("system_uname", ["uname", "-a"]),
        ("system_identity", ["id"]),
        ("system_uptime", ["uptime"]),
        ("system_date", ["date", "--iso-8601=seconds"]),
        ("network_addresses", ["ip", "-j", "addr", "show"]),
        ("network_links", ["ip", "-s", "link", "show"]),
        ("network_routes", ["ip", "route", "show", "table", "all"]),
        ("network_neighbours", ["ip", "neigh", "show"]),
        ("listening_sockets", ["ss", "-tulpen"]),
        ("process_socket_map", ["lsof", "-nP", "-i"]),
        ("wireless_interfaces", ["iw", "dev"]),
        ("wireless_capabilities", ["iw", "list"]),
        ("wireless_radio_block", ["rfkill", "list"]),
        ("networkmanager_general", ["nmcli", "general", "status"]),
        ("networkmanager_devices", ["nmcli", "device", "status"]),
        ("resolver_status", ["resolvectl", "status"]),
        ("interface_details", ["ethtool", interface]),
    ]
    results: dict[str, int] = {}
    for name, command in commands:
        if not shutil.which(command[0]):
            results[name] = 127
            _record_debug(out, {"label": name, "command": command, "status": "MISSING"})
            continue
        results[name] = run_logged_command(command, out / f"debug_{name}.txt", timeout=45, label=name)

    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        (out / "debug_resolv_conf.txt").write_text(
            resolv.read_text(encoding="utf-8", errors="replace"), encoding="utf-8"
        )
    snapshot = {
        "timestamp": dt.datetime.now().astimezone().isoformat(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "effective_uid": os.geteuid() if hasattr(os, "geteuid") else None,
        "selected_interface": interface,
        "environment": {
            "PATH": os.environ.get("PATH", ""),
            "LANG": os.environ.get("LANG", ""),
            "LC_ALL": os.environ.get("LC_ALL", ""),
            "TERM": os.environ.get("TERM", ""),
        },
        "diagnostic_exit_codes": results,
    }
    _write_json(out / "debug_environment.json", snapshot)
    lines = ["NETRA — LOCAL SYSTEM DIAGNOSTICS", "=" * 72,
             f"Timestamp: {snapshot['timestamp']}", f"Platform: {snapshot['platform']}",
             f"Python: {snapshot['python']}", f"Selected interface: {interface}", ""]
    lines.extend(f"{name}: exit={rc}" for name, rc in results.items())
    (out / "debug_environment.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return results


def write_tool_execution_matrix(out: Path) -> dict[str, int]:
    """Summarize whether each catalogued utility ran, was skipped or is manual-only."""
    inventory_path = out / "tool_inventory.json"
    if not inventory_path.exists():
        return {}
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    invoked: set[str] = set()
    journal = out / "tool_debug.jsonl"
    if journal.exists():
        for line in journal.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("label") == "tool_version_probe":
                continue
            command = event.get("command") or []
            if command:
                binary = Path(str(command[0])).name
                if binary == "sudo" and len(command) > 2:
                    binary = Path(str(command[2])).name
                invoked.add(binary)

    counts: dict[str, int] = {}
    lines = [
        "NETRA — TOOL EXECUTION MATRIX",
        "=" * 96,
        "EXECUTED means an adapter command was actually recorded in this run.",
        "NOT_APPLICABLE means the service/condition was not present or approval was declined.",
        "MANUAL_ONLY utilities are inventoried but never auto-launched.",
        "",
    ]
    for row in inventory.get("tools", []):
        name = row["name"]
        if row.get("status") != "AVAILABLE":
            status = "MISSING"
        elif row.get("policy") == "manual-only":
            status = "MANUAL_ONLY"
        elif name in invoked:
            status = "EXECUTED"
        elif row.get("policy") == "approved":
            status = "NOT_APPLICABLE_OR_NOT_APPROVED"
        else:
            status = "AVAILABLE_NOT_USED"
        counts[status] = counts.get(status, 0) + 1
        lines.append(
            f"{status:<28} {name:<20} {row.get('category', ''):<24} "
            f"{row.get('path') or 'not installed'}"
        )
    lines.extend(["", "TOTALS"])
    lines.extend(f"{name}: {count}" for name, count in sorted(counts.items()))
    (out / "tool_execution_matrix.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return counts


def run_offline_capture_utilities(pcap: Path, out: Path) -> dict[str, int]:
    """Run independent, read-only capture metadata/header passes on the saved PCAPNG."""
    results: dict[str, int] = {}
    if not pcap.exists():
        return results
    if shutil.which("capinfos"):
        results["capinfos"] = run_logged_command(
            ["capinfos", str(pcap)], out / "capinfos_capture.txt",
            timeout=300, label="offline_capinfos",
        )
    if shutil.which("tcpdump"):
        results["tcpdump"] = run_logged_command(
            ["tcpdump", "-nn", "-r", str(pcap), "-c", "2000"],
            out / "tcpdump_capture_headers.txt", timeout=900,
            label="offline_tcpdump_first_2000_packets",
        )
    return results


def _service_url(host: str, port: int, tls: bool) -> str:
    scheme = "https" if tls else "http"
    default = 443 if tls else 80
    return f"{scheme}://{host}" if port == default else f"{scheme}://{host}:{port}"


def run_supplemental_checks(
    records: list[dict[str, Any]], out: Path, interface: str = "", target: str = "",
) -> None:
    """Offline exploit-reference correlation and explicitly approved service probes."""
    # Independent host-discovery adapters stay inside the already confirmed local scope.
    try:
        ipv4_scope = bool(target) and ipaddress.ip_network(target, strict=False).version == 4
    except ValueError:
        ipv4_scope = False
    discovery_tools = []
    if ipv4_scope and shutil.which("fping"):
        discovery_tools.append("fping")
    if ipv4_scope and interface and shutil.which("arp-scan"):
        discovery_tools.append("arp-scan")
    if discovery_tools:
        print("Дополнительные discovery-адаптеры: " + ", ".join(discovery_tools))
        if input("Запустить дополнительное обнаружение в уже подтверждённом локальном диапазоне? [y/N]: ").strip().lower() in {"y", "yes", "д", "да"}:
            if "fping" in discovery_tools:
                run_logged_command(
                    ["fping", "-a", "-q", "-g", target],
                    out / "fping_alive_hosts.txt", timeout=900,
                    label=f"fping_local_scope:{target}",
                )
            if "arp-scan" in discovery_tools:
                run_logged_command(
                    ["arp-scan", "--interface", interface, target],
                    out / "arp_scan_local_scope.txt", timeout=900,
                    label=f"arp_scan_local_scope:{target}", sudo=True,
                )

    # Protocol-specific metadata calls only target services already discovered by Nmap.
    service_tasks: list[tuple[str, list[str], str]] = []
    for host in records:
        address = str(host.get("address", ""))
        open_ports = {
            int(service.get("port", 0))
            for service in host.get("services", [])
            if service.get("state") == "open"
        }
        if 111 in open_ports and shutil.which("rpcinfo"):
            service_tasks.append(("rpcinfo", ["rpcinfo", "-p", address], address))
        if 2049 in open_ports and shutil.which("showmount"):
            service_tasks.append(("showmount", ["showmount", "-e", address], address))
        if 445 in open_ports and shutil.which("smbclient"):
            service_tasks.append(("smbclient", ["smbclient", "-L", f"//{address}", "-N", "-g"], address))
    if service_tasks:
        print(f"RPC/NFS/SMB metadata tasks: {len(service_tasks)}")
        if input("Запросить доступные метаданные только у обнаруженных RPC/NFS/SMB-служб? [y/N]: ").strip().lower() in {"y", "yes", "д", "да"}:
            for name, command, address in service_tasks:
                run_logged_command(
                    command, out / f"{name}_{address.replace(':', '_')}.txt",
                    timeout=90, label=f"{name}_metadata:{address}",
                )

    # SearchSploit uses its local database; it does not contact or attack the host.
    if shutil.which("searchsploit"):
        unique: set[str] = set()
        for host in records:
            for service in host.get("services", []):
                if service.get("state") != "open":
                    continue
                product = str(service.get("product") or service.get("name") or "").strip()
                version = str(service.get("version") or "").strip()
                query = " ".join(part for part in (product, version) if part).strip()
                if not query or query in unique:
                    continue
                unique.add(query)
                safe_name = "".join(ch if ch.isalnum() else "_" for ch in query)[:72]
                run_logged_command(
                    ["searchsploit", "--json", query],
                    out / f"searchsploit_{safe_name}.txt", timeout=45,
                    label=f"offline_searchsploit:{query}",
                )
        (out / "searchsploit_status.txt").write_text(
            f"local_database_queries={len(unique)}\nnetwork_access=no\nexploit_execution=no\n",
            encoding="utf-8",
        )
    else:
        (out / "searchsploit_status.txt").write_text("MISSING: searchsploit\n", encoding="utf-8")

    web_targets: set[tuple[str, int, bool]] = set()
    tls_targets: set[tuple[str, int]] = set()
    for host in records:
        address = host.get("address", "")
        for service in host.get("services", []):
            if service.get("state") != "open":
                continue
            port = int(service.get("port", 0))
            name = str(service.get("name") or "").lower()
            tls = name in {"https", "ssl", "imaps", "pop3s", "smtps"} or port in {
                443, 465, 636, 853, 990, 993, 995, 8443, 9443,
            }
            if tls:
                tls_targets.add((address, port))
            if name in {"http", "https", "http-proxy"} or port in {
                80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443,
            }:
                web_targets.add((address, port, tls))

    if tls_targets and (shutil.which("sslscan") or shutil.which("testssl.sh")):
        print(f"TLS endpoints available for approved checks: {len(tls_targets)}")
        if input("Run supplemental TLS posture checks against these approved local endpoints? [y/N]: ").strip().lower() in {"y", "yes", "д", "да"}:
            for host, port in sorted(tls_targets):
                target = f"{host}:{port}"
                safe_name = f"{host.replace(':', '_')}_{port}"
                if shutil.which("sslscan"):
                    run_logged_command(
                        ["sslscan", "--no-colour", target],
                        out / f"sslscan_{safe_name}.txt", timeout=240,
                        label=f"sslscan:{target}",
                    )
                elif shutil.which("testssl.sh"):
                    run_logged_command(
                        ["testssl.sh", "--fast", "--warnings", "off", "--quiet", target],
                        out / f"testssl_{safe_name}.txt", timeout=900,
                        label=f"testssl:{target}",
                    )
    elif tls_targets:
        (out / "tls_tools_status.txt").write_text(
            "MISSING: install sslscan or testssl.sh for supplemental TLS checks\n",
            encoding="utf-8",
        )

    if web_targets and (shutil.which("whatweb") or shutil.which("wafw00f")):
        print(f"Web endpoints available for fingerprinting: {len(web_targets)}")
        if input("Run WhatWeb/WAFW00F fingerprinting against these approved local endpoints? [y/N]: ").strip().lower() in {"y", "yes", "д", "да"}:
            for host, port, tls in sorted(web_targets):
                url = _service_url(host, port, tls)
                safe_name = f"{host.replace(':', '_')}_{port}"
                if shutil.which("whatweb"):
                    run_logged_command(
                        ["whatweb", "--color=never", "--no-errors", url],
                        out / f"whatweb_{safe_name}.txt", timeout=120,
                        label=f"whatweb:{url}",
                    )
                if shutil.which("wafw00f"):
                    run_logged_command(
                        ["wafw00f", url],
                        out / f"wafw00f_{safe_name}.txt", timeout=120,
                        label=f"wafw00f:{url}",
                    )

    local_auditors = [
        ("lynis", ["lynis", "audit", "system", "--quick", "--no-colors"]),
        ("chkrootkit", ["chkrootkit", "-q"]),
        ("rkhunter", ["rkhunter", "--check", "--sk", "--nocolors"]),
    ]
    available = [(name, command) for name, command in local_auditors if shutil.which(name)]
    if available:
        print("Local host audit tools available: " + ", ".join(name for name, _ in available))
        if input("Run local system posture/rootkit indicator checks on THIS machine? [y/N]: ").strip().lower() in {"y", "yes", "д", "да"}:
            for name, command in available:
                run_logged_command(command, out / f"host_audit_{name}.txt",
                                   timeout=1800, label=f"local_host_audit:{name}")
