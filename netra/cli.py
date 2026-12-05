from __future__ import annotations

import argparse
import csv
import datetime as dt
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import TextIO

from .core.toolbox import (collect_tool_inventory, record_tool_event, run_logged_command, run_offline_capture_utilities, run_supplemental_checks, run_system_diagnostics, write_tool_execution_matrix)

APP = "NETRA"
VERSION = "0.4.0"
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[96m"
BLUE = "\033[94m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"


class Tee:
    def __init__(self, *streams: TextIO):
        self.streams = streams

    def write(self, value: str):
        for stream in self.streams:
            stream.write(value)
            stream.flush()
        return len(value)

    def flush(self):
        for stream in self.streams:
            stream.flush()


def banner():
    print(f"""{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════════════════════╗
║  NETRA  //  FIELD NETWORK OBSERVATORY                                   ║
║  NETWORK ENVIRONMENT TRACKING & RECONNAISSANCE ARCHIVE                  ║
║  TERMINAL CONTROL PLANE  ·  v{VERSION:<8}                                  ║
╚══════════════════════════════════════════════════════════════════════════╝
{RESET}{DIM}CAPTURE  /  DPI  /  ASSET DISCOVERY  /  SERVICE AUDIT  /  EVIDENCE{RESET}
""")


def panel(title: str, rows: list[str]):
    width = min(112, max(76, max((len(row) for row in rows), default=0) + 4))
    print(f"{CYAN}┏{'━' * (width - 2)}┓{RESET}")
    heading = f"  {title}"
    print(f"{CYAN}┃{BOLD}{heading:<{width - 2}}{RESET}{CYAN}┃{RESET}")
    print(f"{CYAN}┣{'━' * (width - 2)}┫{RESET}")
    for row in rows:
        clipped = row if len(row) <= width - 4 else row[:width - 7] + "..."
        print(f"{CYAN}┃{RESET}  {clipped:<{width - 4}}{CYAN}┃{RESET}")
    print(f"{CYAN}┗{'━' * (width - 2)}┛{RESET}")


def section(title: str):
    print(f"\n{CYAN}{BOLD}━━━ {title} {'━' * max(2, 54 - len(title))}{RESET}")


def ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    value = input(f"{BOLD}{prompt}{RESET}{suffix}: ").strip()
    return value if value else (default or "")


def yes_no(prompt: str, default: bool = False) -> bool:
    marker = "Y/n" if default else "y/N"
    value = input(f"{prompt} [{marker}]: ").strip().lower()
    return value in {"y", "yes", "д", "да"} if value else default


def choose(prompt: str, options: list[str], default: int = 1) -> str:
    print(f"\n{BOLD}{prompt}{RESET}")
    for i, option in enumerate(options, 1):
        marker = f"{GREEN}›{RESET}" if i == default else " "
        print(f"  {marker} {i}. {option}")
    while True:
        raw = ask("Выбор", str(default))
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1]
        print(f"{RED}Введите номер от 1 до {len(options)}.{RESET}")


def run_to_file(command: list[str], output: Path, timeout: int | None = None) -> int:
    """Execute a tool with separate stdout, stderr and machine-readable debug traces."""
    return run_logged_command(
        command, output, timeout=timeout or 7200, label=output.stem
    )


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def tshark_interfaces() -> list[str]:
    result = subprocess.run(["tshark", "-D"], capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "tshark -D failed")
    interfaces = []
    for line in result.stdout.splitlines():
        match = re.match(r"^\s*\d+[.)]\s+(\S+)", line)
        if match:
            interfaces.append(match.group(1))
    return interfaces


def monitor_interfaces() -> set[str]:
    if not command_exists("iw"):
        return set()
    result = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=10)
    current = None
    found = set()
    for line in result.stdout.splitlines():
        name = re.match(r"\s*Interface\s+(\S+)", line)
        if name:
            current = name.group(1)
        if current and re.match(r"\s*type\s+monitor\b", line):
            found.add(current)
    return found



def wireless_interfaces() -> list[str]:
    if not command_exists("iw"):
        return []
    result = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=10)
    return re.findall(r"^\s*Interface\s+(\S+)", result.stdout, re.MULTILINE)


def privileged(command: list[str]) -> list[str]:
    return command if os.geteuid() == 0 else ["sudo", *command]


def capture_monitor_auto(interface: str, seconds: int, pcapng: Path, out: Path) -> int:
    """Passive Wi-Fi survey with rollback even when monitor-mode startup partially fails."""
    if not command_exists("airmon-ng") or not command_exists("airodump-ng"):
        print(f"{RED}Нужен пакет aircrack-ng (airmon-ng + airodump-ng).{RESET}")
        return 127

    before = monitor_interfaces()
    restore = interface not in before
    monitor_if = interface
    nm_active = subprocess.run(
        ["systemctl", "is-active", "NetworkManager"],
        capture_output=True, text=True, check=False,
    ).stdout.strip() == "active"
    radio, connection = "enabled", ""
    start_rc = 0
    if restore:
        print(f"{YELLOW}Wi-Fi адаптер временно потеряет managed-подключение.{RESET}")
        if not yes_no("Разрешаешь автоматический переход в monitor и обратное восстановление?", False):
            return 0
        if command_exists("nmcli"):
            q = subprocess.run(
                ["nmcli", "-t", "-f", "WIFI", "radio"],
                capture_output=True, text=True, check=False,
            )
            if q.returncode == 0:
                radio = q.stdout.strip().lower()
            q = subprocess.run(
                ["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", interface],
                capture_output=True, text=True, check=False,
            )
            if q.returncode == 0 and q.stdout.strip() not in {"", "--"}:
                connection = q.stdout.strip()

        start_command = privileged(["airmon-ng", "start", interface])
        start_time = dt.datetime.now().astimezone().isoformat()
        start_clock = time.monotonic()
        started = subprocess.run(
            start_command, capture_output=True, text=True, timeout=60, check=False,
        )
        start_rc = started.returncode
        (out / "airmon_start.txt").write_text(
            "$ " + shlex.join(start_command) + "\n" + started.stdout + started.stderr,
            encoding="utf-8",
        )
        after = monitor_interfaces()
        created = sorted(after - before)
        if interface in after:
            monitor_if = interface
        elif created:
            monitor_if = created[0]
        else:
            match = re.search(
                r"monitor mode vif enabled for \[[^\]]+\](\S+)",
                started.stdout + started.stderr,
            )
            monitor_if = match.group(1) if match else ""
        record_tool_event(
            out, "airmon_start", start_command, start_time,
            time.monotonic() - start_clock, start_rc,
            {"interface": interface, "monitor_interface": monitor_if,
             "monitor_interfaces_before": sorted(before),
             "monitor_interfaces_after": sorted(after),
             "stdout_file": "airmon_start.txt"},
        )

        if start_rc != 0 or not monitor_if:
            print(f"{RED}Не удалось корректно включить monitor mode; выполняю rollback.{RESET}")
            rollback_if = monitor_if or interface
            stop_command = privileged(["airmon-ng", "stop", rollback_if])
            stop_time = dt.datetime.now().astimezone().isoformat()
            stop_clock = time.monotonic()
            stopped = subprocess.run(
                stop_command, capture_output=True, text=True, timeout=60, check=False,
            )
            (out / "airmon_rollback.txt").write_text(
                "$ " + shlex.join(stop_command) + "\n" + stopped.stdout + stopped.stderr,
                encoding="utf-8",
            )
            record_tool_event(
                out, "airmon_rollback", stop_command, stop_time,
                time.monotonic() - stop_clock, stopped.returncode,
                {"interface": rollback_if, "reason": "monitor startup failed"},
            )
            restore_results = []
            if command_exists("nmcli") and radio == "enabled":
                restore_results.append(subprocess.run(
                    ["nmcli", "radio", "wifi", "on"], capture_output=True, text=True, check=False
                ).returncode)
                restore_results.append(subprocess.run(
                    ["nmcli", "device", "set", interface, "managed", "yes"],
                    capture_output=True, text=True, check=False,
                ).returncode)
                if connection:
                    restore_results.append(subprocess.run(
                        ["nmcli", "connection", "up", "id", connection, "ifname", interface],
                        capture_output=True, text=True, timeout=60, check=False,
                    ).returncode)
            if nm_active:
                restore_results.append(subprocess.run(
                    ["systemctl", "start", "NetworkManager"],
                    capture_output=True, text=True, check=False,
                ).returncode)
            (out / "wireless_restore_status.txt").write_text(
                f"startup_failed=true\nrollback_interface={rollback_if}\n"
                f"airmon_rollback_exit={stopped.returncode}\n"
                f"NetworkManager_was_active={nm_active}\n"
                f"saved_connection={connection or 'none'}\n"
                f"restore_command_exit_codes={restore_results}\n",
                encoding="utf-8",
            )
            return start_rc or 1

    prefix = out / "wifi_survey"
    command = privileged([
        "airodump-ng", "--band", "abg", "--write", str(prefix),
        "--output-format", "pcap,csv,netxml", "--write-interval", "5", monitor_if,
    ])
    log = (out / "airodump_process.txt").open("w", encoding="utf-8")
    process, rc = None, 0
    airodump_started_at = dt.datetime.now().astimezone().isoformat()
    airodump_started = time.monotonic()
    try:
        log.write("$ " + shlex.join(command) + "\n")
        log.flush()
        process = subprocess.Popen(
            command, stdout=subprocess.DEVNULL, stderr=log,
            start_new_session=True, text=True,
        )
        start = time.monotonic()
        while process.poll() is None:
            elapsed = int(time.monotonic() - start)
            remaining = max(0, seconds - elapsed)
            filled = min(30, int(30 * elapsed / max(1, seconds)))
            print(f"\r{CYAN}[{'█' * filled}{'░' * (30-filled)}] {remaining:>4}s{RESET}", end="", flush=True)
            if remaining == 0:
                break
            time.sleep(1)
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        process.wait(timeout=25)
        rc = process.returncode or 0
    except KeyboardInterrupt:
        rc = 130
        if process and process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    except (OSError, subprocess.SubprocessError) as exc:
        log.write(f"\nNETRA error: {exc}\n")
        rc = 1
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    finally:
        log.write(f"\n[exit={rc}]\n")
        log.close()
        record_tool_event(
            out, "airodump_capture", command, airodump_started_at,
            time.monotonic() - airodump_started, rc,
            {"interface": monitor_if, "duration_seconds_requested": seconds,
             "process_started": process is not None, "log_file": "airodump_process.txt"},
        )
        if restore:
            stop_command = privileged(["airmon-ng", "stop", monitor_if])
            stop_time = dt.datetime.now().astimezone().isoformat()
            stop_clock = time.monotonic()
            stopped = subprocess.run(
                stop_command, capture_output=True, text=True, timeout=60, check=False,
            )
            (out / "airmon_stop.txt").write_text(
                "$ " + shlex.join(stop_command) + "\n" + stopped.stdout + stopped.stderr,
                encoding="utf-8",
            )
            record_tool_event(
                out, "airmon_stop", stop_command, stop_time,
                time.monotonic() - stop_clock, stopped.returncode,
                {"monitor_interface": monitor_if, "stdout_file": "airmon_stop.txt"},
            )
            restore_results = []
            if command_exists("nmcli") and radio == "enabled":
                restore_results.append(subprocess.run(
                    ["nmcli", "radio", "wifi", "on"], capture_output=True, text=True, check=False
                ).returncode)
                restore_results.append(subprocess.run(
                    ["nmcli", "device", "set", interface, "managed", "yes"],
                    capture_output=True, text=True, check=False,
                ).returncode)
                if connection:
                    restore_results.append(subprocess.run(
                        ["nmcli", "connection", "up", "id", connection, "ifname", interface],
                        capture_output=True, text=True, timeout=60, check=False,
                    ).returncode)
            if nm_active:
                restore_results.append(subprocess.run(
                    ["systemctl", "start", "NetworkManager"],
                    capture_output=True, text=True, check=False,
                ).returncode)
            (out / "wireless_restore_status.txt").write_text(
                f"startup_failed=false\nairmon_stop_exit={stopped.returncode}\n"
                f"NetworkManager_was_active={nm_active}\n"
                f"saved_connection={connection or 'none'}\n"
                f"restore_command_exit_codes={restore_results}\n",
                encoding="utf-8",
            )

    caps = sorted(out.glob("wifi_survey-*.cap"))
    for i, path in enumerate(sorted(out.glob("wifi_survey-*.csv")), 1):
        path.replace(out / f"wifi_inventory_{i:02d}.txt")
    for i, path in enumerate(sorted(out.glob("wifi_survey-*.netxml")), 1):
        path.replace(out / f"wifi_inventory_netxml_{i:02d}.txt")
    if not caps:
        print(f"{RED}Нет PCAP от airodump-ng; см. airodump_process.txt{RESET}")
        return rc or 1
    converted = run_to_file(
        ["tshark", "-n", "-r", str(caps[0]), "-w", str(pcapng)],
        out / "pcapng_conversion.txt", timeout=1800,
    )
    for path in caps:
        path.unlink(missing_ok=True)
    return converted if converted else (0 if rc in (0, 130, -2) else rc)


def safe_nse_checks(records: list[dict], out: Path):
    if not records:
        return
    hosts = sorted({host["address"] for host in records})
    ports = sorted({svc["port"] for host in records for svc in host["services"]
                    if svc["state"] == "open" and svc["protocol"] == "tcp"})
    if not ports:
        return
    section("SAFE NSE SECURITY POSTURE")
    print("Запускаются только Nmap NSE scripts категории safe, без exploit/brute-force/DoS.")
    if not yes_no("Выполнить безопасные проверки служб и конфигурации?", True):
        (out / "nmap_safe_nse.txt").write_text("skipped_by_user\n", encoding="utf-8")
        return
    command = ["nmap", "-n", "-sV", "-T3", "--script", "safe",
               "-p", ",".join(map(str, ports)), *hosts]
    rc = run_to_file(command, out / "nmap_safe_nse.txt", timeout=7200)
    (out / "nmap_safe_nse_status.txt").write_text(f"exit_code={rc}\nscript_category=safe\n", encoding="utf-8")


def write_potential_entry_points(records: list[dict], out: Path):
    labels = {
        21: "FTP — проверь anonymous access и TLS",
        22: "SSH — проверь доверенные источники и аутентификацию",
        23: "TELNET — незашифрованное удалённое управление",
        80: "HTTP — проверь TLS redirect, заголовки и админ-панели",
        139: "NETBIOS — проверь файловые службы и сегментацию",
        443: "HTTPS — проверь TLS, сертификат и приложение",
        445: "SMB — проверь SMBv1, signing, guest и сегментацию",
        1433: "MSSQL — проверь ACL и сетевую доступность",
        3306: "MYSQL — проверь ACL и сетевую доступность",
        3389: "RDP — проверь MFA, NLA, VPN и ограничения источников",
        5432: "POSTGRESQL — проверь pg_hba.conf, TLS и ACL",
        5900: "VNC — проверь шифрование и аутентификацию",
        6379: "REDIS — проверь ACL и bind",
        8080: "WEB-ALT — проверь админ-панели",
        9200: "ELASTICSEARCH — проверь authentication",
        27017: "MONGODB — проверь authentication и bind",
    }
    lines = ["NETRA — POTENTIAL ENTRY POINTS", "=" * 72,
             "Эвристика по открытым портам, не доказательство уязвимости.", ""]
    for host in records:
        for svc in host["services"]:
            if svc["state"] == "open" and svc["port"] in labels:
                lines.append(f"{host['address']}:{svc['port']} — {labels[svc['port']]}")
    (out / "potential_entry_points.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def private_target(raw: str) -> str:
    raw = raw.strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise ValueError("Пустой или некорректный диапазон.")
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise ValueError("Допустим только IP/CIDR, без доменов и имён хостов.") from exc
    if not (network.is_private or network.is_link_local):
        raise ValueError("В этой версии разрешены только частные или link-local сети.")
    if network.num_addresses > 4096:
        raise ValueError("Диапазон больше 4096 адресов. Укажи более узкую подсеть.")
    return str(network)


def detect_interface_scopes(interface: str) -> list[str]:
    """Infer local IPv4 CIDRs from the selected interface; never guess from other links."""
    if not command_exists("ip"):
        return []
    try:
        result = subprocess.run(["ip", "-j", "-4", "addr", "show", "dev", interface],
                                capture_output=True, text=True, timeout=5, check=False)
        if result.returncode:
            return []
        document = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []
    scopes = []
    for item in document:
        for address in item.get("addr_info", []):
            if address.get("family") != "inet" or address.get("scope") != "global":
                continue
            try:
                network = ipaddress.ip_interface(
                    f"{address['local']}/{address['prefixlen']}"
                ).network
                normalized = private_target(str(network))
            except (KeyError, ValueError):
                continue
            if normalized not in scopes:
                scopes.append(normalized)
    return scopes


def create_run_dir(base: Path | None = None) -> Path:
    """Create a visible, user-controlled results directory (never under .local)."""
    root = (base or Path(os.environ.get("NETRA_OUTPUT_DIR", Path.home() / "NETRA_Results"))).expanduser()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = dt.datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    path = root / f"NETRA_{stamp}"
    suffix = 1
    while path.exists():
        path = root / f"NETRA_{stamp}_{suffix:02d}"
        suffix += 1
    path.mkdir(mode=0o700)
    return path


def capture(interface: str, seconds: int, pcap: Path, mode: str) -> int:
    command = ["tshark", "-i", interface, "-a", f"duration:{seconds}", "-w", str(pcap)]
    capture_log = pcap.with_name("capture_process.txt")
    section("PHASE 1 / TRAFFIC ACQUISITION")
    print(f"Interface : {GREEN}{interface}{RESET}")
    print(f"Mode      : {GREEN}{mode}{RESET}")
    print(f"Duration  : {GREEN}{seconds // 60} min {seconds % 60} sec{RESET}")
    print(f"Raw file  : {pcap}")
    print(f"\n{YELLOW}Во время захвата NETRA НЕ запускает DPI, Nmap или другие анализаторы.{RESET}")
    print("Сначала фиксируется трафик. Разбор начнётся только после остановки TShark.")
    print(f"\n{DIM}$ {shlex.join(command)}{RESET}")
    with capture_log.open("w", encoding="utf-8") as log:
        log.write("$ " + shlex.join(command) + "\n")
        log.flush()
        try:
            process = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                                       stderr=log, start_new_session=True)
        except OSError as exc:
            print(f"{RED}Не удалось запустить TShark: {exc}{RESET}")
            return 127
        started = time.monotonic()
        interrupted = False
        try:
            while process.poll() is None:
                elapsed = int(time.monotonic() - started)
                remaining = max(0, seconds - elapsed)
                filled = min(30, int(30 * elapsed / max(1, seconds)))
                bar = "█" * filled + "░" * (30 - filled)
                print(f"\r{CYAN}[{bar}] {remaining:>4}s remaining{RESET}", end="", flush=True)
                if remaining <= 0:
                    break
                time.sleep(1)
        except KeyboardInterrupt:
            interrupted = True
            print(f"\n{YELLOW}Получен Ctrl+C — корректно завершаю захват.{RESET}")
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        print()
        log.write(f"\n[exit={process.returncode}; interrupted={interrupted}]\n")
    if pcap.exists():
        print(f"{GREEN}PCAPNG сохранён: {pcap.stat().st_size:,} bytes{RESET}")
    else:
        print(f"{RED}Файл захвата не создан.{RESET}")
        return process.returncode or 1
    return 0 if process.returncode in (0, 2, 130) else process.returncode


def analyze_capture(pcap: Path, out: Path) -> dict:
    section("PHASE 2 / OFFLINE DPI & TRAFFIC ANALYSIS")
    print("Читаю только завершённый PCAPNG. Сетевые пробы на этом этапе не выполняются.")
    reports = {}
    jobs = [
        ("protocol_hierarchy.txt", ["-q", "-z", "io,phs"]),
        ("tcp_conversations.txt", ["-q", "-z", "conv,tcp"]),
        ("udp_conversations.txt", ["-q", "-z", "conv,udp"]),
        ("ip_endpoints.txt", ["-q", "-z", "endpoints,ip"]),
        ("expert_diagnostics.txt", ["-q", "-z", "expert"]),
    ]
    for filename, extra in jobs:
        path = out / filename
        rc = run_to_file(["tshark", "-n", "-r", str(pcap), *extra], path, timeout=1800)
        reports[filename] = rc
        status = GREEN + "OK" + RESET if rc == 0 else YELLOW + f"exit {rc}" + RESET
        print(f"  {filename:<32} {status}")
    detail_path = out / "packet_dissection.txt"
    rc = run_to_file(["tshark", "-n", "-r", str(pcap), "-V"], detail_path, timeout=3600)
    reports["packet_dissection.txt"] = rc
    print(f"  {'packet_dissection.txt':<32} " +
          (GREEN + "OK" + RESET if rc == 0 else YELLOW + f"exit {rc}" + RESET))
    fields = [
        "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
        "ipv6.src", "ipv6.dst", "frame.protocols", "frame.len", "_ws.col.info",
        "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
        "dns.qry.name", "http.host", "http.request.uri", "tls.handshake.extensions_server_name",
    ]
    packet_path = out / "packets_index.txt"
    cmd = ["tshark", "-n", "-r", str(pcap), "-T", "fields", "-E", "header=y",
           "-E", "separator=\\t", "-E", "quote=d", "-E", "occurrence=a"]
    for field in fields:
        cmd.extend(["-e", field])
    rc = run_to_file(cmd, packet_path, timeout=1800)
    reports["packets_index.txt"] = rc
    print(f"  {'packets_index.txt':<32} " +
          (GREEN + "OK" + RESET if rc == 0 else YELLOW + f"exit {rc}" + RESET))
    return reports


def discover_hosts(target: str, out: Path) -> list[str]:
    section("PHASE 3 / AUTHORIZED HOST DISCOVERY")
    print(f"Scope: {YELLOW}{target}{RESET}")
    if not yes_no("Подтверждаешь, что владеешь этой сетью или имеешь разрешение на её проверку?", False):
        print("Сетевое сканирование пропущено.")
        return []
    normal = out / "nmap_discovery.txt"
    grepable = out / "nmap_discovery_grepable.txt"
    command = ["nmap", "-n", "-sn", "-PE", "-PS22,80,443,445", "-PA80,443",
               "-PU53,161", "-oN", str(normal), "-oG", str(grepable), target]
    rc = run_to_file(command, out / "nmap_discovery_console.txt", timeout=1800)
    (out / "nmap_discovery_status.txt").write_text(f"exit_code={rc}\ntarget={target}\n", encoding="utf-8")
    hosts = []
    if grepable.exists():
        for line in grepable.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.match(r"Host:\s+(\S+)\s+\(", line)
            if match:
                try:
                    ip = str(ipaddress.ip_address(match.group(1)))
                except ValueError:
                    continue
                if ip not in hosts:
                    hosts.append(ip)
    print(f"Обнаружено активных узлов: {GREEN}{len(hosts)}{RESET}")
    (out / "hosts_up.txt").write_text("\n".join(hosts) + ("\n" if hosts else ""), encoding="utf-8")
    return hosts


def comprehensive_nmap(hosts: list[str], out: Path) -> Path | None:
    if not hosts:
        return None
    section("PHASE 4 / COMPREHENSIVE SERVICE & PORT INVENTORY")
    print(f"Узлов для проверки: {len(hosts)} (лимит одного запуска: 256)")
    print("Проверка TCP-портов 1–65535, определение служб/версий и ограниченная оценка ОС.")
    print("NSE-скрипты, brute force и эксплуатация уязвимостей не запускаются.")
    if not yes_no("Запустить полный TCP port scan всех найденных узлов?", False):
        return None
    normal = out / "nmap_comprehensive.txt"
    xml = out / "nmap_comprehensive_xml.txt"
    command = ["nmap", "-n", "-sV", "--version-light", "-O", "--osscan-limit",
               "-p-", "-T3", "--reason", "-oN", str(normal), "-oX", str(xml), *hosts]
    rc = run_to_file(command, out / "nmap_comprehensive_console.txt", timeout=21600)
    (out / "nmap_comprehensive_status.txt").write_text(
        f"exit_code={rc}\nhosts={len(hosts)}\nports=tcp/1-65535\n", encoding="utf-8")
    return xml if xml.exists() else None


def parse_nmap_xml(path: Path) -> list[dict]:
    import xml.etree.ElementTree as ET
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return []
    records = []
    for host in root.findall("host"):
        address = next((x.get("addr", "") for x in host.findall("address")
                        if x.get("addrtype") in {"ipv4", "ipv6"}), "")
        if not address:
            continue
        services = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            service = port.find("service")
            services.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                "state": state.get("state", "") if state is not None else "",
                "name": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
            })
        records.append({"address": address, "services": services})
    return records


def nikto_checks(records: list[dict], out: Path):
    candidates = []
    for host in records:
        for service in host["services"]:
            name = service["name"].lower()
            port = service["port"]
            if service["state"] == "open" and (name in {"http", "https", "http-proxy"} or port in {80, 443, 8000, 8080, 8443, 8888}):
                candidates.append((host["address"], port, name))
    section("PHASE 5 / NIKTO WEB SERVICE CHECKS")
    if not command_exists("nikto"):
        print(f"{YELLOW}Nikto не установлен — этап пропущен. Установить: sudo apt install nikto{RESET}")
        (out / "nikto_status.txt").write_text("not_installed\n", encoding="utf-8")
        return
    if not candidates:
        print("Открытых HTTP(S)-служб по результатам Nmap не найдено.")
        (out / "nikto_status.txt").write_text("no_http_services\n", encoding="utf-8")
        return
    print(f"HTTP(S) endpoints: {len(candidates)}")
    if not yes_no("Запустить Nikto на найденных веб-службах? Проверка создаёт HTTP-запросы.", False):
        (out / "nikto_status.txt").write_text("skipped_by_user\n", encoding="utf-8")
        return
    status = []
    for index, (host, port, name) in enumerate(candidates, 1):
        filename = f"nikto_{host.replace(':', '_')}_{port}.txt"
        path = out / filename
        scheme = "https" if port in {443, 8443} or name == "https" else "http"
        print(f"  [{index}/{len(candidates)}] {scheme}://{host}:{port}")
        rc = run_to_file(["nikto", "-host", f"{scheme}://{host}:{port}",
                          "-output", str(path), "-Format", "txt", "-nointeractive"],
                         out / f"{filename}.console.txt", timeout=900)
        status.append(f"{host}:{port} exit={rc}")
    (out / "nikto_status.txt").write_text("\n".join(status) + "\n", encoding="utf-8")


def metasploit_checks(records: list[dict], out: Path):
    section("PHASE 6 / METASPLOIT AUXILIARY VERSION CHECKS")
    if not command_exists("msfconsole"):
        print(f"{YELLOW}Metasploit Framework не установлен — этап пропущен.{RESET}")
        (out / "metasploit_status.txt").write_text("not_installed\n", encoding="utf-8")
        return
    modules = {
        "http": "auxiliary/scanner/http/http_version",
        "https": "auxiliary/scanner/http/http_version",
        "ssh": "auxiliary/scanner/ssh/ssh_version",
        "smb": "auxiliary/scanner/smb/smb_version",
    }
    tasks = []
    for host in records:
        for service in host["services"]:
            module = modules.get(service["name"].lower())
            if module and service["state"] == "open":
                tasks.append((module, host["address"], service["port"]))
    if not tasks:
        (out / "metasploit_status.txt").write_text("no_supported_services\n", encoding="utf-8")
        print("Подходящих HTTP/SSH/SMB служб не найдено.")
        return
    print(f"Подготовлено безопасных auxiliary version checks: {len(tasks)}")
    print("Только идентификация версий. Никаких exploit/payload, паролей или brute force.")
    if not yes_no("Запустить эти Metasploit auxiliary scanner modules?", False):
        (out / "metasploit_status.txt").write_text("skipped_by_user\n", encoding="utf-8")
        return
    lines = ["spool " + str(out / "metasploit_auxiliary_console.txt")]
    for module, host, port in tasks:
        lines.extend([f"use {module}", f"set RHOSTS {host}", f"set RPORT {port}",
                      "set THREADS 4", "run", "back"])
    lines.extend(["spool off", "exit"])
    resource = out / "metasploit_auxiliary_resource.txt"
    resource.write_text("\n".join(lines) + "\n", encoding="utf-8")
    rc = run_to_file(["msfconsole", "-q", "-r", str(resource)],
                     out / "metasploit_launcher.txt", timeout=3600)
    (out / "metasploit_status.txt").write_text(f"exit_code={rc}\nmodules={len(tasks)}\n", encoding="utf-8")


def write_summary(out: Path, pcap: Path, target: str, hosts: list[str], reports: dict):
    section("FINAL / REPORT")
    lines = [
        "NETRA — NETWORK ASSESSMENT SUMMARY",
        "=" * 72,
        f"Generated: {dt.datetime.now(dt.timezone.utc).isoformat()}",
        f"Capture: {pcap.name}",
        f"Capture size: {pcap.stat().st_size if pcap.exists() else 0} bytes",
        f"Authorized scope: {target or 'not scanned'}",
        f"Hosts discovered: {len(hosts)}",
        "",
        "CAPTURE & DPI OUTPUTS",
    ]
    for name, rc in reports.items():
        lines.append(f"- {name}: {'OK' if rc == 0 else f'FAILED/INCOMPLETE (exit {rc})'}")
    lines.extend(["", "DISCOVERED HOSTS", *([f"- {x}" for x in hosts] or ["- none / discovery skipped"]),
                  "", "SCAN ARTIFACTS", "- nmap_discovery.txt / .gnmap",
                  "- nmap_comprehensive.txt / .xml (if approved)",
                  "- nikto_*.txt (if approved and installed)",
                  "- metasploit_auxiliary_console.txt (if approved and installed)",
                  "", "INTERPRETATION NOTES",
                  "- Capture visibility is limited to the selected interface and its link-layer mode.",
                  "- A missing host does not prove that the host is absent; filtering and sleeping hosts affect discovery.",
                  "- Service/version fingerprints are heuristic and may be incomplete or misleading.",
                  "- This report is evidence of tool output, not a certification or proof of compromise.",
                  "", "FILES", *[f"- {p.name}" for p in sorted(out.iterdir()) if p.is_file() and p.name != "summary.txt"]])
    (out / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{GREEN}{BOLD}Сводка: {out / 'summary.txt'}{RESET}")
    print(f"{GREEN}{BOLD}Все материалы: {out}{RESET}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netra", description="NETRA terminal network observatory")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument(
        "--output-dir", type=Path, default=None,
        help="visible results root (default: ~/NETRA_Results; also NETRA_OUTPUT_DIR)",
    )
    args = parser.parse_args(argv)
    if not sys.stdin.isatty():
        parser.error("NETRA interactive workflow requires a terminal (TTY).")
    banner()
    section("PRE-FLIGHT")
    required = ["tshark"]
    missing = [x for x in required if not command_exists(x)]
    if missing:
        print(f"{RED}Не найдены обязательные инструменты: {', '.join(missing)}{RESET}")
        return 2
    for tool in ("nmap", "nikto", "msfconsole", "iw"):
        state = GREEN + "available" + RESET if command_exists(tool) else DIM + "not installed" + RESET
        print(f"  {tool:<12} {state}")
    try:
        interfaces = tshark_interfaces()
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        print(f"{RED}Не удалось получить интерфейсы TShark: {exc}{RESET}")
        return 2
    if not interfaces:
        print(f"{RED}TShark не обнаружил интерфейсов.{RESET}")
        return 2

    section("CAPTURE CONFIGURATION")
    mode = choose("Режим работы", [
        "Network — обычный IP-трафик",
        "Wi-Fi Monitor AUTO — временно включить monitor, пассивно просканировать эфир и восстановить managed mode",
    ], 1)
    monitor = mode.startswith("Wi-Fi")
    if monitor:
        candidates = wireless_interfaces()
        if not candidates:
            print(f"{RED}iw не обнаружил Wi-Fi интерфейсов.{RESET}")
            return 2
        if not command_exists("airmon-ng") or not command_exists("airodump-ng"):
            print(f"{RED}Установи aircrack-ng: sudo apt install aircrack-ng{RESET}")
            return 2
    else:
        candidates = [x for x in interfaces if x != "any" and x not in monitor_interfaces()]
    if not candidates:
        print(f"{RED}Нет подходящих интерфейсов.{RESET}")
        return 2
    interface = choose("Выбери интерфейс", candidates, 1)
    if monitor:
        print(f"{YELLOW}Wi-Fi соединение адаптера временно прервётся; NETRA затем восстановит режим.{RESET}")
    else:
        print(f"{DIM}Network mode не меняет режим интерфейса.{RESET}")
    while True:
        raw = ask("Длительность захвата в минутах", "5")
        try:
            minutes = int(raw)
            if 1 <= minutes <= 1440:
                break
        except ValueError:
            pass
        print("Допустимо от 1 до 1440 минут.")
    seconds = minutes * 60
    out = create_run_dir(args.output_dir)
    log = (out / "terminal.log").open("w", encoding="utf-8", buffering=1)
    sys.stdout = Tee(sys.__stdout__, log)
    sys.stderr = Tee(sys.__stderr__, log)
    pcap = out / "traffic_capture.pcapng"
    metadata = [
        f"NETRA {VERSION}", f"started={dt.datetime.now().astimezone().isoformat()}",
        f"interface={interface}", f"mode={'monitor' if monitor else 'network'}",
        f"duration_seconds={seconds}",
    ]
    (out / "run_metadata.txt").write_text("\n".join(metadata) + "\n", encoding="utf-8")
    print(f"\n{GREEN}Каталог сеанса создан: {out}{RESET}")
    print(f"{CYAN}Собираю инвентарь Kali-утилит и локальные диагностические данные...{RESET}")
    tool_inventory = collect_tool_inventory(out)
    print(
        f"  Инструментов в каталоге: {tool_inventory['catalog_entries']} | "
        f"доступно: {GREEN}{tool_inventory['available']}{RESET} | "
        f"не установлено: {YELLOW}{tool_inventory['missing']}{RESET}"
    )
    panel("ACTIVE OPERATION", [
        f"VERSION   : NETRA {VERSION}",
        f"INTERFACE : {interface}",
        f"MODE      : {'WI-FI MONITOR AUTO' if monitor else 'NETWORK CAPTURE'}",
        f"DURATION  : {minutes} minute(s)",
        f"OUTPUT    : {out}",
    ])
    print(f"  Полный список: {out / 'tool_inventory.txt'}")
    diagnostic_results = run_system_diagnostics(out, interface)
    print(
        f"  Локальная диагностика: {sum(rc == 0 for rc in diagnostic_results.values())}/"
        f"{len(diagnostic_results)} команд завершились успешно"
    )
    capture_started_at = dt.datetime.now().astimezone().isoformat()
    capture_started_clock = time.monotonic()
    capture_rc = (capture_monitor_auto(interface, seconds, pcap, out) if monitor
                  else capture(interface, seconds, pcap, "network"))
    capture_command = (
        ["NETRA-WIFI-MONITOR-AUTO", "--interface", interface, "--duration-seconds", str(seconds)]
        if monitor else
        ["tshark", "-i", interface, "-a", f"duration:{seconds}", "-w", str(pcap)]
    )
    record_tool_event(
        out, "traffic_capture", capture_command, capture_started_at,
        time.monotonic() - capture_started_clock, capture_rc,
        {"mode": "monitor" if monitor else "network",
         "pcapng": str(pcap), "pcapng_exists": pcap.exists(),
         "pcapng_bytes": pcap.stat().st_size if pcap.exists() else 0},
    )
    if capture_rc not in (0, 2, 130):
        print(f"{YELLOW}TShark завершился с кодом {capture_rc}; проверяю, остался ли пригодный PCAPNG.{RESET}")
    if not pcap.exists() or pcap.stat().st_size < 64:
        print(f"{RED}Захват не содержит пригодного PCAPNG. Анализ остановлен.{RESET}")
        log.close()
        return 3
    if not yes_no("Захват завершён. Перейти к офлайн-анализу PCAPNG?", True):
        print("Анализ отложен. PCAPNG и логи сохранены.")
        log.close()
        return 0
    reports = analyze_capture(pcap, out)
    extra_capture_reports = run_offline_capture_utilities(pcap, out)
    reports.update({f"{name}_capture.txt": rc for name, rc in extra_capture_reports.items()})

    target = ""
    hosts: list[str] = []
    if command_exists("nmap") and yes_no("После анализа выполнить разведку всех хостов в локальной сети?", True):
        detected = detect_interface_scopes(interface)
        if len(detected) == 1:
            suggested = detected[0]
            print(f"Подсеть выбранного интерфейса обнаружена автоматически: {CYAN}{suggested}{RESET}")
            raw = ask("Сканируемая локальная подсеть / IP", suggested)
        elif len(detected) > 1:
            suggested = choose("Выбери подсеть именно этого интерфейса", detected, 1)
            raw = ask("Сканируемая локальная подсеть / IP", suggested)
        else:
            raw = ask("Локальная подсеть / IP (пример 192.168.1.0/24)")
        while True:
            try:
                target = private_target(raw)
                break
            except ValueError as exc:
                print(f"{RED}{exc}{RESET}")
                raw = ask("Введи корректный локальный диапазон")
        hosts = discover_hosts(target, out)
        xml = comprehensive_nmap(hosts, out)
        records = parse_nmap_xml(xml) if xml else []
        if records:
            write_potential_entry_points(records, out)
            safe_nse_checks(records, out)
            nikto_checks(records, out)
            metasploit_checks(records, out)
        else:
            print(f"{YELLOW}Нет XML с результатами полного Nmap scan — Nikto/Metasploit этапы пропущены.{RESET}")
    else:
        records = []
    run_supplemental_checks(records, out, interface=interface, target=target)
    write_tool_execution_matrix(out)
    write_summary(out, pcap, target, hosts, reports)
    sys.stdout = sys.__stdout__
    sys.stderr = sys.__stderr__
    log.close()
    print(f"\n{MAGENTA}Сеанс NETRA завершён. Исходный PCAPNG не изменялся.{RESET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
