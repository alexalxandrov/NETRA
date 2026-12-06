"""Curated Metasploit auxiliary scanners only; no exploit or payload modules."""
from __future__ import annotations

from collections.abc import Iterable


SERVICE_MODULES = {
    "http": (
        "auxiliary/scanner/http/http_version",
        "auxiliary/scanner/http/http_header",
        "auxiliary/scanner/http/http_options",
        "auxiliary/scanner/http/title",
        "auxiliary/scanner/http/robots_txt",
    ),
    "https": ("auxiliary/scanner/ssl/ssl_version", "auxiliary/scanner/http/http_version"),
    "ssh": ("auxiliary/scanner/ssh/ssh_version",),
    "smb": (
        "auxiliary/scanner/smb/smb_version",
        "auxiliary/scanner/smb/smb_enumshares",
    ),
    "ftp": ("auxiliary/scanner/ftp/ftp_version",),
    "smtp": ("auxiliary/scanner/smtp/smtp_version",),
    "telnet": ("auxiliary/scanner/telnet/telnet_version",),
    "mysql": ("auxiliary/scanner/mysql/mysql_version",),
    "postgresql": ("auxiliary/scanner/postgres/postgres_version",),
    "rdp": ("auxiliary/scanner/rdp/rdp_scanner",),
    "mssql": ("auxiliary/scanner/mssql/mssql_ping",),
    "snmp": ("auxiliary/scanner/snmp/snmp_enum",),
    "vnc": ("auxiliary/scanner/vnc/vnc_none_auth",),
    "redis": ("auxiliary/scanner/redis/redis_server",),
    "ldap": ("auxiliary/scanner/ldap/ldap_server_info",),
    "nfs": ("auxiliary/scanner/nfs/nfsmount",),
}

HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 3000}
TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 8443, 9443}


def _service_family(service: dict) -> str:
    name = str(service.get("name") or "").lower()
    port = int(service.get("port") or 0)
    tunnel = str(service.get("tunnel") or "").lower()
    if name in {"http", "http-alt", "http-proxy", "httpd"} or port in HTTP_PORTS:
        return "http"
    if name in {"https", "ssl", "imaps", "pop3s", "smtps"} or tunnel == "ssl" or port in TLS_PORTS:
        return "https"
    if name in {"ssh"} or port == 22:
        return "ssh"
    if name in {"microsoft-ds", "netbios-ssn", "smb"} or port in {139, 445}:
        return "smb"
    if name.startswith("ftp") or port in {20, 21}:
        return "ftp"
    if name in {"smtp", "submission", "smtps"} or port in {25, 465, 587}:
        return "smtp"
    if name in {"telnet"} or port == 23:
        return "telnet"
    if name in {"mysql"} or port == 3306:
        return "mysql"
    if name in {"postgresql", "postgres"} or port == 5432:
        return "postgresql"
    if name in {"ms-wbt-server", "rdp"} or port == 3389:
        return "rdp"
    if name in {"ms-sql-s", "mssql"} or port == 1433:
        return "mssql"
    if name == "snmp" or port in {161, 162}:
        return "snmp"
    if name == "vnc" or port in {5900, 5901, 5902}:
        return "vnc"
    if name == "redis" or port == 6379:
        return "redis"
    if name in {"ldap", "ldaps"} or port in {389, 636}:
        return "ldap"
    if name in {"nfs", "mountd"} or port == 2049:
        return "nfs"
    return ""


def plan_safe_auxiliaries(records: Iterable[dict]) -> list[tuple[str, str, int]]:
    tasks = set()
    for host in records:
        address = str(host.get("address") or "")
        for service in host.get("services", []):
            if service.get("state") != "open" or str(service.get("protocol") or "tcp").lower() != "tcp":
                continue
            family = _service_family(service)
            for module in SERVICE_MODULES.get(family, ()):
                if module.startswith("auxiliary/scanner/"):
                    tasks.add((module, address, int(service.get("port") or 0)))
    return sorted(task for task in tasks if task[1] and task[2])[:60]


def plan_safe_vulnerability_checks(records: Iterable[dict]) -> list[tuple[str, str, int]]:
    """Only an auxiliary protocol check with no exploit/payload: SMB MS17-010 indicator."""
    tasks = set()
    for host in records:
        address = str(host.get("address") or "")
        for service in host.get("services", []):
            port = int(service.get("port") or 0)
            name = str(service.get("name") or "").lower()
            if (
                service.get("state") == "open"
                and str(service.get("protocol") or "tcp").lower() == "tcp"
                and (port == 445 or name in {"microsoft-ds", "netbios-ssn", "smb"})
            ):
                tasks.add(("auxiliary/scanner/smb/smb_ms17_010", address, port))
    return sorted(task for task in tasks if task[1] and task[2])[:20]


def build_resource_script(tasks: Iterable[tuple[str, str, int]]) -> list[str]:
    commands: list[str] = []
    for module, host, port in tasks:
        if not module.startswith("auxiliary/scanner/"):
            raise ValueError(f"Non-allowlisted Metasploit module rejected: {module}")
        if any(ch in host for ch in "\r\n; "):
            raise ValueError("Invalid Metasploit target address")
        commands.extend([
            f"use {module}",
            f"set RHOSTS {host}",
            f"set RPORT {int(port)}",
            "set THREADS 2",
            "set ConnectTimeout 5",
            "run",
            "back",
        ])
    commands.append("exit -y")
    return commands
