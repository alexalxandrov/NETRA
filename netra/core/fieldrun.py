"""Single-report / single-PCAPNG NETRA field workflow."""
from __future__ import annotations

import codecs
import datetime as dt
import getpass
import ipaddress
import json
import os
import re
import selectors
import shlex
import shutil
import signal
import sys
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, TextIO

from .toolbox import TOOL_CATALOG
from .capture_index import index_capture
from .database import Store
from .decryption import (
    TsharkDecryptionProfile, redact_tshark_command,
    tshark_decryption_options, validate_wifi_credentials,
)
from .privileges import SudoLease
from .intelligence import findings_from_packet_summary, render_intelligence
from .device_analysis import (
    choose_analysis_targets, traffic_analysis_commands,
    summarize_device_findings,
)
from .terminal_ui import render_terminal_overview
from .wifi import parse_airodump_csv, select_captured_network, discover_networks_from_pcap
from .vendor import OUIResolver
from .correlation import correlate_evidence, render_correlation_report
from .local_ai import run_local_ai_analysis
from .metasploit import plan_safe_auxiliaries, plan_safe_vulnerability_checks, build_resource_script

VERSION = "0.9.3"
MAX_SCOPE_ADDRESSES = 4096
MIN_CAPTURE_FREE_BYTES = 1024 ** 3
PACKAGE_TOOLS: dict[str, tuple[str, ...]] = {
    "tshark": ("tshark",), "wireshark-common": ("dumpcap", "capinfos"),
    "tcpdump": ("tcpdump",), "nmap": ("nmap",), "iproute2": ("ip", "ss"),
    "iputils-ping": ("ping",), "aircrack-ng": ("airmon-ng", "airodump-ng"),
    "iw": ("iw",), "rfkill": ("rfkill",), "network-manager": ("nmcli",),
    "arp-scan": ("arp-scan",), "netdiscover": ("netdiscover",), "fping": ("fping",),
    "traceroute": ("traceroute",), "mtr-tiny": ("mtr",), "dnsutils": ("dig", "host", "nslookup"),
    "whois": ("whois",), "ethtool": ("ethtool",), "lsof": ("lsof",),
    "curl": ("curl",), "openssl": ("openssl",), "sslscan": ("sslscan",),
    "testssl.sh": ("testssl.sh",), "whatweb": ("whatweb",), "wafw00f": ("wafw00f",),
    "nikto": ("nikto",), "lynis": ("lynis",), "chkrootkit": ("chkrootkit",),
    "rkhunter": ("rkhunter",), "exploitdb": ("searchsploit",),
    "metasploit-framework": ("msfconsole",), "smbclient": ("smbclient",),
    "rpcbind": ("rpcinfo",), "nfs-common": ("showmount",),
}


class Report:
    """Append-only report with live terminal mirroring of tool output."""

    def __init__(self, path: Path):
        self.path = path
        self.stream: TextIO = path.open("w", encoding="utf-8", errors="replace", buffering=1)
        self.details_path = path.with_name("diagnostics.log")
        self.details_stream: TextIO = self.details_path.open(
            "w", encoding="utf-8", errors="replace", buffering=1
        )
        self.child_env: dict[str, str] | None = None
        self.decryption_profile: TsharkDecryptionProfile | None = None
        self.assessment_store: Store | None = None
        self.assessment_tag: str | None = None
        self.sudo_lease: SudoLease | None = None
        self.packet_detail = False
        self.scan_coverage: dict[str, dict[str, str]] = {}
        self.selected_hosts: list[str] = []
        self.wifi_networks: list[dict[str, Any]] = []

    def close(self) -> None:
        if self.assessment_store is not None and self.assessment_tag:
            try:
                current = next(
                    (row for row in self.assessment_store.assessments(100)
                     if row["run_tag"] == self.assessment_tag),
                    None,
                )
                if current is not None and current["status"] == "running":
                    self.assessment_store.finish_assessment(
                        self.assessment_tag, "interrupted_or_aborted"
                    )
                    self.write("SQLite: assessment closed as interrupted_or_aborted.")
            except Exception as exc:
                self.write(f"SQLite assessment shutdown error: {type(exc).__name__}: {exc}")
        if self.sudo_lease is not None:
            sudo_error = self.sudo_lease.close()
            if sudo_error:
                self.write("[DEBUG] sudo ticket refresh stopped: " + sudo_error)
            self.sudo_lease = None
        self.stream.flush()
        self.stream.close()
        self.details_stream.flush()
        self.details_stream.close()
        if self.decryption_profile is not None:
            self.decryption_profile.close()
            self.decryption_profile = None
        self.child_env = None

    def write(self, value: str = "") -> None:
        self.stream.write(value)
        if not value.endswith("\n"):
            self.stream.write("\n")
        self.stream.flush()

    def write_raw(self, value: str) -> None:
        """Write verbose/raw evidence to diagnostics.log, keeping report.txt concise."""
        if value:
            self.details_stream.write(value)
            self.details_stream.flush()

    def write_live(self, value: str) -> None:
        """Write a structured summary to the report and mirror it to the terminal."""
        self.write(value)
        print(value, flush=True)

    def section(self, title: str) -> None:
        translations = {
            "NETRA FIELD SESSION": "СЕАНС NETRA",
            "KALI TOOLCHAIN INVENTORY": "ИНВЕНТАРИЗАЦИЯ ИНСТРУМЕНТОВ",
            "INSTALLED PACKAGE DATABASE": "УСТАНОВЛЕННЫЕ ПАКЕТЫ",
            "MISSING TOOL INSTALLATION": "УСТАНОВКА ОТСУТСТВУЮЩИХ ИНСТРУМЕНТОВ",
            "POST-INSTALL CHECK": "ПРОВЕРКА ПОСЛЕ УСТАНОВКИ",
            "INTERFACE SELECTION": "ВЫБОР СЕТЕВОГО ИНТЕРФЕЙСА",
            "AUTOMATIC SCAN SCOPE SELECTION": "ВЫБОР ОБЛАСТИ СКАНИРОВАНИЯ",
            "LOCAL SUBNET DISCOVERY": "ОБНАРУЖЕНИЕ ЛОКАЛЬНЫХ ПОДСЕТЕЙ",
            "LOCAL NETWORK TOPOLOGY": "ТОПОЛОГИЯ ЛОКАЛЬНОЙ СЕТИ",
            "LOCAL HOST AND NETWORK DIAGNOSTICS": "ДИАГНОСТИКА СИСТЕМЫ И СЕТИ",
            "/etc/resolv.conf": "НАСТРОЙКИ DNS (/etc/resolv.conf)",
            "PHASE 1 — TRAFFIC CAPTURE": "ЭТАП 1 — ЗАХВАТ СЕТЕВОГО ТРАФИКА",
            "WIRELESS RESTORATION": "ВОССТАНОВЛЕНИЕ РЕЖИМА WI-FI",
            "EXPOSURE AND POTENTIAL ENTRY-POINT REVIEW": "АНАЛИЗ ОТКРЫТЫХ СЛУЖБ И ТОЧЕК ДОСТУПА",
            "SUPPLEMENTAL SERVICE RECONNAISSANCE": "ДОПОЛНИТЕЛЬНОЕ ИССЛЕДОВАНИЕ СЛУЖБ",
            "PHASE 2 — OFFLINE DPI AND PCAPNG ANALYSIS": "ЭТАП 2 — АНАЛИЗ ЗАХВАТА И DPI",
            "PHASE 3 — NMAP HOST DISCOVERY (NO PORTS)": "ЭТАП 3 — ОБНАРУЖЕНИЕ УСТРОЙСТВ",
            "PHASE 4 — FAST TCP SERVICE INVENTORY": "ЭТАП 4 — БЫСТРАЯ ИНВЕНТАРИЗАЦИЯ TCP-СЛУЖБ",
            "FOCUSED DEVICE ANALYSIS": "УГЛУБЛЁННЫЙ АНАЛИЗ ВЫБРАННЫХ УСТРОЙСТВ",
            "ACTIVE LOCAL NETWORK ASSESSMENT": "АКТИВНАЯ ПРОВЕРКА ЛОКАЛЬНОЙ СЕТИ",
            "OPTIONAL TLS DECRYPTION": "РАСШИФРОВКА TLS (ПО ЖЕЛАНИЮ)",
            "OPTIONAL WPA/WPA2 DECRYPTION": "РАСШИФРОВКА WPA/WPA2 (ПО ЖЕЛАНИЮ)",
            "ИТОГОВАЯ ОЦЕНКА": "ИТОГОВЫЙ ОТЧЁТ",
            "SQLITE EVIDENCE ARCHIVE SUMMARY": "СВОДКА ЛОКАЛЬНОГО АРХИВА SQLITE",
        }
        title = translations.get(title, title)
        if title.startswith("TRAFFIC ASSOCIATED WITH "):
            title = "ТРАФИК, СВЯЗАННЫЙ С УСТРОЙСТВОМ " + title.removeprefix("TRAFFIC ASSOCIATED WITH ")
        if title.startswith("PASSIVE WI-FI INVENTORY"):
            title = title.replace("PASSIVE WI-FI INVENTORY", "ПАССИВНАЯ ИНВЕНТАРИЗАЦИЯ WI-FI")
        if title.startswith("PASSIVE WI-FI NETXML"):
            title = title.replace("PASSIVE WI-FI NETXML", "ПАССИВНЫЕ ДАННЫЕ WI-FI NETXML")
        line = "═" * 14 + f" {title} " + "═" * 14
        self.write("\n" + line)
        print(f"\n\033[96m\033[1m{line}\033[0m")

    @staticmethod
    def _signal_group(proc: subprocess.Popen, sig: int) -> None:
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass

    def _pump_process(
        self,
        proc: subprocess.Popen,
        label: str,
        timeout: int | None,
        *,
        interrupt_on_timeout: bool = False,
        capture: bool = False,
        hide_machine_stdout: bool = False,
        terminal_output: bool = True,
        disk_guard_path: Path | None = None,
        minimum_free_bytes: int = MIN_CAPTURE_FREE_BYTES,
        interrupt_grace_seconds: int = 20,
        terminate_grace_seconds: int = 5,
        kill_grace_seconds: int = 5,
    ) -> tuple[int, str, str, bool, bool]:
        """Relay child output live, retain raw output in diagnostics.log, optionally return it."""
        selector = selectors.DefaultSelector()
        channels: dict[str, object] = {}
        decoders: dict[str, object] = {}
        buffers: dict[str, list[str]] = {"stdout": [], "stderr": []}
        byte_counts = {"stdout": 0, "stderr": 0}
        last_output_char = {"stdout": "", "stderr": ""}
        separate_stderr = proc.stderr is not None
        last_display_channel: str | None = None

        if proc.stdout is not None:
            channels["stdout"] = proc.stdout
            decoders["stdout"] = codecs.getincrementaldecoder("utf-8")("replace")
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
        if proc.stderr is not None:
            channels["stderr"] = proc.stderr
            decoders["stderr"] = codecs.getincrementaldecoder("utf-8")("replace")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")

        timed_out = False
        disk_guard_triggered = False
        termination_stage = 0
        termination_deadline = 0.0
        deadline = time.monotonic() + timeout if timeout is not None else None
        last_progress = time.monotonic()

        if terminal_output:
            print(f"\n[TOOL OUTPUT] {label}")
            if hide_machine_stdout:
                print("[TOOL OUTPUT] Machine-readable stdout is retained in diagnostics.log; raw XML is hidden.")
        else:
            print(f"\n[TOOL OUTPUT] {label} — подробный вывод сохраняется в diagnostics.log; дублирование в терминал отключено.")

        try:
            while selector.get_map() or proc.poll() is None:
                now = time.monotonic()
                if now - last_progress >= 1.0 and sys.stdout.isatty():
                    elapsed = now - (deadline - timeout) if deadline is not None and timeout is not None else now - last_progress
                    status = (
                        f"\r[PROGRESS] {label[:42]:<42} | "
                        f"{now - last_progress:.0f}s tick | "
                        f"stdout {byte_counts['stdout']:,} B / stderr {byte_counts['stderr']:,} B"
                    )
                    sys.stdout.write(status[:150])
                    sys.stdout.flush()
                    last_progress = now
                if termination_stage == 0 and deadline is not None and now >= deadline:
                    timed_out = True
                    termination_stage = 1
                    self._signal_group(proc, signal.SIGINT if interrupt_on_timeout else signal.SIGTERM)
                    termination_deadline = now + (
                        interrupt_grace_seconds if interrupt_on_timeout
                        else terminate_grace_seconds
                    )
                if (
                    termination_stage == 0
                    and disk_guard_path is not None
                ):
                    try:
                        free_bytes = shutil.disk_usage(disk_guard_path).free
                    except OSError:
                        free_bytes = minimum_free_bytes + 1
                    if free_bytes < minimum_free_bytes:
                        disk_guard_triggered = True
                        termination_stage = 1
                        self.write(
                            f"[SAFETY] Free space below {minimum_free_bytes:,} bytes; "
                            "sending SIGINT for graceful capture shutdown."
                        )
                        print("\n[SAFETY] Недостаточно свободного места; захват завершается корректно.")
                        self._signal_group(proc, signal.SIGINT)
                        termination_deadline = time.monotonic() + interrupt_grace_seconds
                elif termination_stage == 1 and now >= termination_deadline:
                    termination_stage = 2
                    self._signal_group(proc, signal.SIGTERM)
                    termination_deadline = now + terminate_grace_seconds
                elif termination_stage == 2 and now >= termination_deadline:
                    termination_stage = 3
                    self._signal_group(proc, signal.SIGKILL)
                    termination_deadline = now + kill_grace_seconds

                wait_for = 0.2
                if termination_stage == 0 and deadline is not None:
                    wait_for = min(wait_for, max(0.01, deadline - now))
                elif termination_stage in {1, 2}:
                    wait_for = min(wait_for, max(0.01, termination_deadline - now))

                try:
                    selected_events = selector.select(wait_for)
                except KeyboardInterrupt:
                    self.write("[OPERATOR] Ctrl+C received; asking child process to stop gracefully.")
                    self._signal_group(proc, signal.SIGINT)
                    termination_stage = 1
                    termination_deadline = time.monotonic() + interrupt_grace_seconds
                    selected_events = []
                for key, _ in selected_events:
                    channel = key.data
                    try:
                        chunk = os.read(key.fd, 8192)
                    except OSError:
                        chunk = b""

                    if chunk:
                        byte_counts[channel] += len(chunk)
                        text = decoders[channel].decode(chunk)
                        if not text:
                            continue
                        last_output_char[channel] = text[-1]
                        if capture:
                            buffers[channel].append(text)
                        if not capture:
                            self.write_raw(text)
                        show_on_terminal = terminal_output and not (channel == "stdout" and hide_machine_stdout)
                        if show_on_terminal:
                            if separate_stderr and last_display_channel != channel:
                                sys.stdout.write(f"\n[TOOL {channel.upper()}]\n")
                            last_display_channel = channel
                            sys.stdout.write(text)
                            sys.stdout.flush()
                    else:
                        tail = decoders[channel].decode(b"", final=True)
                        if tail:
                            last_output_char[channel] = tail[-1]
                            if capture:
                                buffers[channel].append(tail)
                            if not capture:
                                self.write_raw(tail)
                            show_on_terminal = terminal_output and not (channel == "stdout" and hide_machine_stdout)
                            if show_on_terminal:
                                if separate_stderr and last_display_channel != channel:
                                    sys.stdout.write(f"\n[TOOL {channel.upper()}]\n")
                                last_display_channel = channel
                                sys.stdout.write(tail)
                                sys.stdout.flush()
                        try:
                            selector.unregister(key.fileobj)
                        except Exception:
                            pass
                        key.fileobj.close()
        finally:
            selector.close()

        rc = proc.wait()
        if rc == -signal.SIGINT and not timed_out:
            rc = 0
        if timed_out and interrupt_on_timeout and rc == -signal.SIGINT:
            rc = 0
        elif timed_out and rc == 0:
            rc = 124

        stdout = "".join(buffers["stdout"]) if capture else ""
        stderr = "".join(buffers["stderr"]) if capture else ""
        self.write(
            f"[DEBUG] {label}: returncode={rc}; stdout={byte_counts['stdout']:,} bytes; "
            f"stderr={byte_counts['stderr']:,} bytes; timed_out={timed_out}; "
            f"disk_guard={disk_guard_triggered}"
        )
        if capture:
            if stdout and not stdout.endswith("\n") and not hide_machine_stdout:
                sys.stdout.write("\n")
                sys.stdout.flush()
            if stderr and not stderr.endswith("\n"):
                sys.stdout.write("\n")
                sys.stdout.flush()
        else:
            for channel in ("stdout", "stderr"):
                if byte_counts[channel] and last_output_char[channel] != "\n":
                    self.write_raw("\n")
        return rc, stdout, stderr, timed_out, disk_guard_triggered

    def stream_command(
        self, label: str, command: list[str], timeout: int | None = 300,
        *, interrupt_on_timeout: bool = False,
        disk_guard_path: Path | None = None,
        minimum_free_bytes: int = MIN_CAPTURE_FREE_BYTES,
        terminal_output: bool = True,
        interrupt_grace_seconds: int = 20,
        terminate_grace_seconds: int = 5,
        kill_grace_seconds: int = 5,
    ) -> int:
        self.write(f"\n[COMMAND] {label}")
        safe_command = shlex.join(redact_tshark_command(command))
        self.write("$ " + safe_command)
        print(f"\033[90m[COMMAND]\033[0m $ {safe_command}")
        print(f"\033[96m[RUN]\033[0m {label}")
        started = time.monotonic()
        started_at = dt.datetime.now().astimezone().isoformat()
        rc, error = 127, ""
        try:
            proc = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=None,
                text=False,
                bufsize=0,
                start_new_session=False,
                process_group=0,
                env=self.child_env,
            )
            rc, _, _, timed_out, disk_guard_triggered = self._pump_process(
                proc, label, timeout,
                interrupt_on_timeout=interrupt_on_timeout,
                capture=False,
                disk_guard_path=disk_guard_path,
                minimum_free_bytes=minimum_free_bytes,
                terminal_output=terminal_output,
                interrupt_grace_seconds=interrupt_grace_seconds,
                terminate_grace_seconds=terminate_grace_seconds,
                kill_grace_seconds=kill_grace_seconds,
            )
            if disk_guard_triggered:
                error = f"capture stopped to preserve {minimum_free_bytes:,} bytes of free disk space"
            elif timed_out:
                error = f"duration/timeout limit reached at {timeout}s; process group stopped"
        except OSError as exc:
            rc, error = 127, f"{type(exc).__name__}: {exc}"
        self.write(
            f"[RESULT] {label}: exit={rc}; duration={time.monotonic()-started:.2f}s; "
            f"started={started_at}; finished={dt.datetime.now().astimezone().isoformat()}"
        )
        if error:
            self.write("[ERROR] " + error)
            print(f"\n[TOOL ERROR] {label}: {error}")
        return rc

    def capture_command(
        self, label: str, command: list[str], timeout: int = 300
    ) -> tuple[int, str, str]:
        """Capture parser output while displaying human-readable tool output live."""
        self.write(f"\n[COMMAND] {label}")
        safe_command = shlex.join(redact_tshark_command(command))
        self.write("$ " + safe_command)
        print(f"\033[90m[COMMAND]\033[0m $ {safe_command}")
        print(f"\033[96m[RUN]\033[0m {label}")
        started = time.monotonic()
        started_at = dt.datetime.now().astimezone().isoformat()
        rc, stdout, stderr, error = 127, "", "", ""
        machine_xml = "-oX" in command and "-" in command
        try:
            proc = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=None,
                text=False,
                bufsize=0,
                start_new_session=False,
                process_group=0,
                env=self.child_env,
            )
            rc, stdout, stderr, timed_out, _disk_guard_triggered = self._pump_process(
                proc, label, timeout,
                capture=True,
                hide_machine_stdout=machine_xml,
            )
            if timed_out:
                error = f"timeout after {timeout}s; process group stopped"
        except OSError as exc:
            error = f"{type(exc).__name__}: {exc}"

        self.write_raw(f"\n\n===== {label} / STDOUT ({len(stdout.encode('utf-8', 'replace')):,} bytes) =====\n")
        if stdout:
            self.write_raw(stdout if stdout.endswith("\n") else stdout + "\n")
        if stderr:
            self.write_raw(f"\n===== {label} / STDERR ({len(stderr.encode('utf-8', 'replace')):,} bytes) =====\n")
            self.write_raw(stderr if stderr.endswith("\n") else stderr + "\n")
        self.write(
            f"[DETAILS] Полный stdout/stderr сохранён в {self.details_path.name}; "
            f"объём: {len(stdout.encode('utf-8', 'replace')) + len(stderr.encode('utf-8', 'replace')):,} байт."
        )
        if stdout and not machine_xml:
            preview = "\n".join(stdout.splitlines()[:10])
            if preview:
                self.write("Предпросмотр stdout (неполный):")
                self.write(preview[:1800])
        if stderr:
            self.write("Предпросмотр stderr (неполный):")
            self.write("\n".join(stderr.splitlines()[:6])[:900])
        self.write(
            f"[RESULT] {label}: exit={rc}; duration={time.monotonic()-started:.2f}s; "
            f"started={started_at}; finished={dt.datetime.now().astimezone().isoformat()}"
        )
        if error:
            self.write("[ERROR] " + error)
            print(f"\n[TOOL ERROR] {label}: {error}")
        return rc, stdout, stderr

def _decode(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def yes_no(prompt: str) -> bool:
    """Require a literal yes/no answer; blank input never selects a value."""
    while True:
        try:
            value = input(f"{prompt} [да/нет]: ").strip().lower()
        except EOFError as exc:
            raise RuntimeError("Не получен обязательный ответ да/нет.") from exc
        if value in {"y", "yes", "д", "да"}:
            return True
        if value in {"n", "no", "н", "нет"}:
            return False
        print("Введите «да» или «нет». Пустой ответ не принимается.")




def logged_yes_no(report: Report, prompt: str) -> bool:
    """Ask an operator decision and persist both the question and answer."""
    report.write(f"[OPERATOR PROMPT] {prompt}")
    answer = yes_no(prompt)
    report.write(f"[OPERATOR ANSWER] {'да' if answer else 'нет'}")
    return answer


def logged_input(report: Report, prompt: str) -> str:
    """Read and persist a non-secret operator selection such as a discovered IP."""
    report.write(f"[OPERATOR PROMPT] {prompt}")
    value = input(prompt).strip()
    report.write(f"[OPERATOR INPUT] {value if value else '<все обнаруженные устройства>'}")
    return value


def prompt_integer(prompt: str, minimum: int, maximum: int) -> int:
    """Read a required integer with explicit range validation."""
    while True:
        try:
            raw = input(f"{prompt} ({minimum}–{maximum}): ").strip()
        except EOFError as exc:
            raise RuntimeError("Не получено обязательное числовое значение.") from exc
        if not raw:
            print("Пустой ответ не принимается.")
            continue
        try:
            value = int(raw)
        except ValueError:
            print("Введите целое число.")
            continue
        if minimum <= value <= maximum:
            return value
        print(f"Значение должно быть в диапазоне {minimum}–{maximum}.")


def _probe(command: list[str], timeout: int = 10) -> tuple[int, str]:
    try:
        result = subprocess.run(command, capture_output=True, text=True, errors="replace",
                                timeout=timeout, check=False)
        return result.returncode, result.stdout
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def _local_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
        return address.version == 4 and (address.is_private or address.is_link_local)
    except ValueError:
        return False


def _privileged(command: list[str]) -> list[str]:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return command
    return ["sudo", *command] if shutil.which("sudo") else command


def package_inventory(report: Report) -> dict[str, list[str]]:
    report.section("KALI TOOLCHAIN INVENTORY")
    missing: dict[str, list[str]] = {}
    for package, binaries in PACKAGE_TOOLS.items():
        absent = [name for name in binaries if not shutil.which(name)]
        if absent:
            missing[package] = absent
    installed = 0
    for name, category, policy, purpose in TOOL_CATALOG:
        path = shutil.which(name)
        state = "AVAILABLE" if path else "MISSING"
        installed += bool(path)
        report.write(f"{state:<9} {name:<20} {category:<22} policy={policy:<12} {path or '-'}")
    report.write(f"TOOL CATALOG: {len(TOOL_CATALOG)} entries; {installed} binaries available.")
    report.section("INSTALLED PACKAGE DATABASE")
    if shutil.which("dpkg-query"):
        report.stream_command("Complete dpkg package/version list", ["dpkg-query", "-W"], timeout=90)
    else:
        report.write("dpkg-query unavailable.")
    return missing


def offer_install(report: Report, missing: dict[str, list[str]]) -> None:
    if not missing:
        report.write("All recommended diagnostic packages are installed.")
        return
    rc, output = _probe(["apt-cache", "pkgnames"], timeout=45)
    available = set(output.splitlines()) if rc == 0 else set()
    packages = sorted(
        package for package in missing
        if not available or package in available
    )
    report.section("MISSING TOOL INSTALLATION")
    for package in packages:
        report.write(f"{package}: missing {', '.join(missing[package])}")
    unavailable = sorted(set(missing) - set(packages))
    if unavailable:
        report.write("Not present in APT index: " + ", ".join(unavailable))
    if not packages:
        return
    if not yes_no(
        f"Установить ВСЕ отсутствующие рекомендуемые диагностические пакеты ({len(packages)})?"
    ):
        report.write("Automatic package installation declined.")
        return
    if not shutil.which("apt-get") or not shutil.which("sudo"):
        report.write("APT or sudo unavailable; install missing packages manually.")
        return
    update_rc = report.stream_command(
        "Обновление индексов APT",
        ["sudo", "apt-get", "update"], timeout=900,
    )
    if update_rc != 0:
        report.write(
            f"УСТАНОВКА ОСТАНОВЛЕНА: apt-get update завершился с кодом {update_rc}. "
            "Установка пакетов не запускалась; проверьте сеть, репозитории и права sudo."
        )
        return
    install_rc = report.stream_command(
        "Установка отсутствующих диагностических пакетов",
        ["sudo", "apt-get", "install", "-y", *packages], timeout=3600,
    )
    if install_rc != 0:
        report.write(
            f"УСТАНОВКА ЗАВЕРШИЛАСЬ С ОШИБКОЙ: apt-get install exit={install_rc}. "
            "Состав пакетов после установки будет проверен ниже."
        )
    report.section("POST-INSTALL CHECK")
    for package, binaries in PACKAGE_TOOLS.items():
        absent = [name for name in binaries if not shutil.which(name)]
        report.write(f"{package}: " + ("MISSING " + ", ".join(absent) if absent else "READY"))


def select_interface(report: Report) -> tuple[str, bool]:
    """List capture-capable interfaces and require the operator to choose one."""
    report.section("INTERFACE SELECTION")
    rc, output, _ = report.capture_command(
        "List Linux network interfaces", ["ip", "-j", "link", "show"], timeout=15,
    )
    if rc:
        raise RuntimeError("Не удалось получить список сетевых интерфейсов.")
    try:
        links = json.loads(output)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Система вернула некорректный список интерфейсов.") from exc

    addr_rc, addr_output = _probe(["ip", "-j", "-4", "addr", "show"])
    addresses: dict[str, list[str]] = {}
    if addr_rc == 0:
        try:
            for item in json.loads(addr_output):
                addresses[item.get("ifname", "")] = [
                    f"{entry.get('local')}/{entry.get('prefixlen')}"
                    for entry in item.get("addr_info", [])
                    if entry.get("family") == "inet"
                ]
        except (ValueError, TypeError, json.JSONDecodeError):
            addresses = {}

    tshark_devices: set[str] = set()
    rc, tshark_output, _ = report.capture_command(
        "List TShark capture devices", ["tshark", "-D"], timeout=15,
    )
    if rc == 0:
        for line in tshark_output.splitlines():
            match = re.match(r"^\s*\d+[.)]\s+(\S+)", line)
            if match:
                tshark_devices.add(match.group(1))

    wireless: set[str] = set()
    iw_rc, iw_output = _probe(["iw", "dev"])
    if iw_rc == 0:
        wireless = {
            match.group(1)
            for match in re.finditer(r"^\s*Interface\s+(\S+)", iw_output, re.MULTILINE)
        }

    candidates: list[tuple[str, str, list[str], bool]] = []
    for item in links:
        name = str(item.get("ifname", ""))
        state = str(item.get("operstate", "UNKNOWN")).upper()
        is_wireless = name in wireless
        # A disconnected/down Wi-Fi adapter remains a valid monitor-mode candidate:
        # it does not need an IP address or an active association.
        if not name or name == "lo" or (state == "DOWN" and not is_wireless):
            continue
        if tshark_devices and name not in tshark_devices and not is_wireless:
            continue
        candidates.append((name, state, addresses.get(name, []), is_wireless))

    if not candidates:
        raise RuntimeError("Нет доступных TShark сетевых интерфейсов для захвата.")

    # Prefer the interface carrying the system default route.
    route_rc, route_output = _probe(["ip", "-j", "route", "show", "default"])
    if route_rc == 0:
        try:
            route_devices = list(dict.fromkeys(
                str(route.get("dev", "")) for route in json.loads(route_output)
                if route.get("dev")
            ))
        except (ValueError, TypeError, json.JSONDecodeError):
            route_devices = []
        virtual_prefixes = (
            "tun", "tap", "wg", "zt", "nb", "tailscale", "docker",
            "br-", "virbr", "veth", "podman", "lxc",
        )
        preferred = [
            item for item in candidates
            if item[0] in route_devices
            and not item[0].lower().startswith(virtual_prefixes)
        ]
        if len(preferred) == 1:
            name, state, ips, is_wireless = preferred[0]
            report.write(
                f"AUTO-SELECTED DEFAULT-ROUTE INTERFACE: {name}; state={state}; "
                f"wireless={is_wireless}; ipv4={','.join(ips)}"
            )
            print(f"Автоматически выбран интерфейс основного маршрута: {name}")
            return name, is_wireless

    print("\nДоступные интерфейсы:")
    for index, (name, state, ips, is_wireless) in enumerate(candidates, start=1):
        kind = "Wi-Fi" if is_wireless else "проводной/виртуальный"
        print(
            f"  {index}. {name} | {state} | {kind} | "
            f"{', '.join(ips) if ips else 'IPv4 не назначен'}"
        )
    choice = prompt_integer("Номер интерфейса для захвата", 1, len(candidates))
    name, state, ips, is_wireless = candidates[choice - 1]
    report.write(
        f"OPERATOR SELECTED INTERFACE: {name}; state={state}; "
        f"wireless={is_wireless}; ipv4={','.join(ips)}"
    )
    return name, is_wireless


def select_capture_mode(interface: str, is_wireless: bool) -> bool:
    """Require an explicit selection of managed or monitor capture."""
    print("\nРежим захвата:")
    print("  1. Обычный managed mode")
    monitor_available = (
        is_wireless and bool(shutil.which("airmon-ng")) and bool(shutil.which("airodump-ng"))
    )
    if monitor_available:
        print("  2. Wi-Fi monitor mode (обычное Wi-Fi-соединение будет прервано)")
        return prompt_integer("Выберите режим", 1, 2) == 2
    if is_wireless:
        print("Monitor mode недоступен: отсутствуют airmon-ng и/или airodump-ng.")
    else:
        print(f"Monitor mode недоступен для {interface}: выбранный интерфейс не Wi-Fi.")
    prompt_integer("Выберите режим (1 — managed mode)", 1, 1)
    return False


def select_scopes(report: Report, detected_scopes: list[str]) -> list[str]:
    """Automatically include every detected bounded local subnet."""
    report.section("AUTOMATIC SCAN SCOPE SELECTION")
    if not detected_scopes:
        print("На интерфейсе не обнаружено допустимых локальных подсетей.")
        report.write("No private/link-local scan scopes were detected.")
        return []
    scopes = list(dict.fromkeys(detected_scopes))
    print("\\nАвтоматически выбраны все обнаруженные локальные подсети:")
    for scope in scopes:
        print(f"  • {scope}")
        report.write(f"AUTO-SELECTED LOCAL SCAN SCOPE: {scope}")
    report.write("All detected bounded local scopes will be included in active discovery.")
    return scopes


def validate_scope(raw: str) -> str:
    network = ipaddress.ip_network(raw, strict=False)
    if network.version != 4 or not (network.is_private or network.is_link_local):
        raise ValueError("Only private or link-local IPv4 scopes are allowed.")
    if network.num_addresses > MAX_SCOPE_ADDRESSES:
        raise ValueError(f"{network} exceeds the {MAX_SCOPE_ADDRESSES}-address scan limit.")
    return str(network)


def detect_scopes(report: Report, interface: str) -> list[str]:
    """Enumerate safe private/link-local IPv4 scopes on the selected interface."""
    report.section("LOCAL SUBNET DISCOVERY")
    rc, output, _ = report.capture_command(
        f"Read IPv4 CIDRs on {interface}",
        ["ip", "-j", "-4", "addr", "show", "dev", interface], timeout=10,
    )
    if rc:
        report.write("Subnet discovery failed.")
        return []
    scopes: list[str] = []
    try:
        for item in json.loads(output):
            for address in item.get("addr_info", []):
                if address.get("family") != "inet" or address.get("scope") != "global":
                    continue
                try:
                    scope = validate_scope(
                        str(ipaddress.ip_interface(
                            f"{address['local']}/{address['prefixlen']}"
                        ).network)
                    )
                except (KeyError, ValueError, TypeError):
                    continue
                if scope not in scopes:
                    scopes.append(scope)
    except (ValueError, TypeError, json.JSONDecodeError):
        pass
    for scope in scopes:
        report.write(f"DETECTED PRIVATE/LINK-LOCAL SUBNET: {scope}")
    if not scopes:
        report.write("No bounded private/link-local subnet detected.")
    return scopes


def summarize_interface_topology(
    report: Report, interface: str, scopes: list[str]
) -> dict[str, Any]:
    """Record selected-interface addressing, MAC identity and directly connected routes."""
    report.section("LOCAL NETWORK TOPOLOGY")
    topology: dict[str, Any] = {
        "interface": interface, "scopes": list(scopes), "addresses": [],
        "mac": "", "gateways": [], "routes": [],
    }
    rc, output = _probe(["ip", "-j", "addr", "show", "dev", interface])
    if rc == 0:
        try:
            items = json.loads(output)
            if items:
                topology["mac"] = str(items[0].get("address", ""))
                topology["operstate"] = str(items[0].get("operstate", ""))
                topology["mtu"] = items[0].get("mtu")
                for address in items[0].get("addr_info", []):
                    value = f"{address.get('local','')}/{address.get('prefixlen','')}"
                    topology["addresses"].append(value)
        except (ValueError, TypeError, json.JSONDecodeError):
            report.write("Не удалось разобрать JSON-адреса выбранного интерфейса.")
    rc, output = _probe(["ip", "-j", "route", "show", "dev", interface])
    if rc == 0:
        try:
            for route in json.loads(output):
                item = {
                    "destination": route.get("dst", "default"),
                    "gateway": route.get("gateway", ""),
                    "source": route.get("prefsrc", ""),
                    "metric": route.get("metric"),
                    "protocol": route.get("protocol", ""),
                }
                topology["routes"].append(item)
                if item["gateway"]:
                    topology["gateways"].append(item["gateway"])
        except (ValueError, TypeError, json.JSONDecodeError):
            report.write("Не удалось разобрать таблицу маршрутов.")
    rc, neighbours = _probe(["ip", "-j", "neigh", "show", "dev", interface])
    if rc == 0:
        try:
            topology["neighbours"] = [
                {
                    "address": item.get("dst", ""),
                    "mac": item.get("lladdr", ""),
                    "state": item.get("state", []),
                }
                for item in json.loads(neighbours)
            ]
        except (ValueError, TypeError, json.JSONDecodeError):
            topology["neighbours"] = []
    report.write(f"Интерфейс: {interface}; MAC: {topology['mac'] or 'не определён'}")
    report.write(f"Состояние: {topology.get('operstate', 'не определено')}; MTU: {topology.get('mtu', 'не определено')}")
    report.write("Адреса интерфейса: " + (", ".join(topology["addresses"]) or "не определены"))
    report.write("Локальные сканируемые подсети: " + (", ".join(scopes) or "нет"))
    report.write("Шлюзы: " + (", ".join(dict.fromkeys(topology["gateways"])) or "не определены"))
    for route in topology["routes"]:
        report.write(
            f"Маршрут {route['destination']} via {route['gateway'] or 'direct'} "
            f"source={route['source'] or '-'} metric={route['metric']}"
        )
    report.write(f"Соседи из ARP/NDP cache: {len(topology.get('neighbours', []))}")
    return topology


def local_diagnostics(report: Report, interface: str) -> None:
    report.section("LOCAL HOST AND NETWORK DIAGNOSTICS")
    commands = [
        ("System", ["uname", "-a"]), ("Identity", ["id"]), ("Uptime", ["uptime"]),
        ("Interface counters", ["ip", "-s", "link", "show"]),
        ("All IP addresses", ["ip", "-j", "addr", "show"]),
        ("Routing tables", ["ip", "route", "show", "table", "all"]),
        ("ARP/neighbor cache", ["ip", "neigh", "show"]),
        ("Listening sockets", ["ss", "-tulpen"]), ("All sockets", ["ss", "-tunap"]),
        ("Process/socket map", ["lsof", "-nP", "-i"]),
        ("Wi-Fi state", ["iw", "dev"]), ("Wi-Fi capabilities", ["iw", "list"]),
        ("RFKill", ["rfkill", "list"]), ("NetworkManager", ["nmcli", "general", "status"]),
        ("NetworkManager devices", ["nmcli", "device", "status"]),
        ("DNS resolver", ["resolvectl", "status"]), ("Interface hardware", ["ethtool", interface]),
    ]
    for label, command in commands:
        if shutil.which(command[0]):
            report.stream_command(label, command, timeout=45)
        else:
            report.write(f"[SKIPPED] {label}: {command[0]} unavailable")
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        report.section("/etc/resolv.conf")
        report.write(resolv.read_text(encoding="utf-8", errors="replace"))


def capture_network(report: Report, interface: str, seconds: int | None, pcap: Path) -> int:
    report.section("PHASE 1 — TRAFFIC CAPTURE")
    command = ["tshark", "-n", "-i", interface]
    if seconds is not None:
        command.extend(["-a", f"duration:{seconds}"])
        timeout = seconds + 10
        print(f"Capture: {interface} for {seconds // 60} minute(s)")
    else:
        timeout = None
        print(f"Capture: {interface} until Ctrl+C (no artificial runtime limit)")
    command.extend(["-w", str(pcap)])
    return report.stream_command(
        "TShark live capture", command, timeout=timeout,
        disk_guard_path=pcap.parent,
    )


def capture_monitor(report: Report, interface: str, seconds: int | None, pcap: Path) -> int:
    """Run a bounded passive Wi-Fi survey, restore the radio, then convert its capture."""
    if not shutil.which("airmon-ng") or not shutil.which("airodump-ng"):
        report.write("Monitor mode unavailable: install aircrack-ng.")
        return 127
    if not yes_no(f"Переключить {interface} в monitor mode? Wi-Fi временно отключится."):
        report.write("Monitor mode was declined.")
        return 130

    before = _monitor_interfaces()
    nm_active = _probe_text(["systemctl", "is-active", "NetworkManager"]) == "active"
    radio = _probe_text(["nmcli", "-t", "-f", "WIFI", "radio"]) or "enabled"
    connection = _probe_text(["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", interface])
    if connection in {"", "--"}:
        connection = ""

    rc = 1
    monitor_if = ""
    capture_source: Path | None = None
    with tempfile.TemporaryDirectory(prefix="netra-wireless-", dir=pcap.parent) as tmp:
        work = Path(tmp)
        try:
            start_rc = report.stream_command(
                "Enable monitor mode", _privileged(["airmon-ng", "start", interface]), timeout=90,
            )
            monitor_if = _detect_monitor(before, interface)
            if start_rc or not monitor_if:
                report.write("Monitor mode startup incomplete; rollback requested.")
                rc = start_rc or 1
                return rc

            prefix = work / "survey"
            report.write(
                f"Wi-Fi RF survey deadline: {seconds} seconds."
                if seconds is not None
                else "Wi-Fi RF survey has no wall-clock deadline; Ctrl+C stops it."
            )
            rc = report.stream_command(
                "Passive Wi-Fi channel survey",
                _privileged([
                    "airodump-ng", "--band", "abg", "--write", str(prefix),
                    "--output-format", "pcap,csv,netxml", "--write-interval", "5", monitor_if,
                ]),
                timeout=seconds,
                interrupt_on_timeout=True,
                interrupt_grace_seconds=2,
                terminate_grace_seconds=2,
                kill_grace_seconds=1,
                disk_guard_path=pcap.parent,
            )
            for path in sorted(work.glob("survey-*.csv")):
                csv_text = path.read_text(encoding="utf-8", errors="replace")
                parsed_networks = parse_airodump_csv(csv_text)
                if parsed_networks:
                    existing = {item["bssid"]: item for item in report.wifi_networks}
                    for network in parsed_networks:
                        current = existing.get(network["bssid"])
                        if current is None:
                            existing[network["bssid"]] = network
                        else:
                            current.update({key: value for key, value in network.items() if key != "clients"})
                            known_clients = {client["mac"] for client in current["clients"]}
                            current["clients"].extend(
                                client for client in network["clients"] if client["mac"] not in known_clients
                            )
                    report.wifi_networks = list(existing.values())
                report.section(f"PASSIVE WI-FI INVENTORY — {path.name}")
                report.write(f"Разобрано точек доступа: {len(parsed_networks)}.")
                for network in parsed_networks[:100]:
                    report.write(
                        f"AP {network.get('ssid') or '<hidden>'} | {network['bssid']} | "
                        f"CH={network.get('channel') or '?'} | "
                        f"{network.get('security') or 'UNKNOWN'} | "
                        f"clients={len(network.get('clients', []))}"
                    )
                report.write_raw(f"\n===== RAW AIRODUMP CSV: {path.name} =====\n{csv_text}\n")
            for path in sorted(work.glob("survey-*.netxml")):
                xml_text = path.read_text(encoding="utf-8", errors="replace")
                report.write(f"Дополнительные NETXML-свидетельства сохранены в diagnostics.log: {path.name} ({len(xml_text):,} символов).")
                report.write_raw(f"\n===== RAW AIRODUMP NETXML: {path.name} =====\n{xml_text}\n")
            caps = sorted(work.glob("survey-*.cap"))
            if caps:
                capture_source = caps[0]
            else:
                report.write("No airodump-ng capture file was produced.")
                rc = rc or 1
        except KeyboardInterrupt:
            report.write("Operator interrupted Wi-Fi survey; cleanup and adapter restoration requested.")
            rc = 130
        finally:
            current = _monitor_interfaces()
            if not monitor_if:
                created = sorted(current - before)
                monitor_if = interface if interface in current else (created[0] if created else "")
            if monitor_if:
                report.stream_command(
                    "Stop monitor mode",
                    _privileged(["airmon-ng", "stop", monitor_if]),
                    timeout=90,
                )
            restore_wifi(report, interface, radio, connection, nm_active)

        # This is post-processing, not RF capture: the radio has already returned
        # to managed mode and the user can reconnect/use the adapter during conversion.
        if capture_source is not None:
            report.write(
                "RF capture has stopped and Wi-Fi monitor mode is restored. "
                "Converting the saved capture to PCAPNG; no further scanning is occurring."
            )
            converted = report.stream_command(
                "Convert 802.11 capture to final PCAPNG",
                ["tshark", "-n", "-r", str(capture_source), "-w", str(pcap)],
                timeout=1800,
                disk_guard_path=pcap.parent,
            )
            if converted:
                rc = converted
    return rc


def _privileged(command: list[str]) -> list[str]:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return command
    return ["sudo", *command] if shutil.which("sudo") else command


def _probe_text(command: list[str]) -> str:
    rc, output = _probe(command, timeout=10)
    return output.strip() if rc == 0 else ""


def _monitor_interfaces() -> set[str]:
    rc, output = _probe(["iw", "dev"])
    if rc:
        return set()
    current, result = "", set()
    for line in output.splitlines():
        match = re.match(r"\s*Interface\s+(\S+)", line)
        if match:
            current = match.group(1)
        if current and re.match(r"\s*type\s+monitor\b", line):
            result.add(current)
    return result


def _detect_monitor(before: set[str], interface: str) -> str:
    after = _monitor_interfaces()
    created = sorted(after - before)
    if interface in after:
        return interface
    return created[0] if created else ""


def restore_wifi(
    report: Report, interface: str, radio: str, connection: str, nm_active: bool,
) -> None:
    report.section("WIRELESS RESTORATION")
    if shutil.which("nmcli"):
        if radio.lower() == "enabled":
            report.stream_command("Enable Wi-Fi radio", ["nmcli", "radio", "wifi", "on"], timeout=30)
        report.stream_command(
            "Return adapter to managed mode",
            ["nmcli", "device", "set", interface, "managed", "yes"], timeout=30,
        )
        if connection:
            report.stream_command(
                "Restore saved Wi-Fi connection",
                ["nmcli", "connection", "up", "id", connection, "ifname", interface],
                timeout=90,
            )
    if nm_active:
        report.stream_command(
            "Ensure NetworkManager is active",
            ["systemctl", "start", "NetworkManager"], timeout=30,
        )


def analyze_capture(
    report: Report, pcap: Path, tls_keylog: Path | None = None,
    wifi_credentials: tuple[str, str] | None = None,
    wifi_bssid: str | None = None,
) -> dict[str, int]:
    report.section("PHASE 2 — OFFLINE DPI AND PCAPNG ANALYSIS")
    results: dict[str, int] = {}
    tshark_base = ["tshark", "-n", *tshark_decryption_options(tls_keylog, wifi_credentials)]
    wifi_filter = (
        ["-Y", f"wlan.bssid == {wifi_bssid.lower()}"]
        if wifi_bssid else []
    )
    if wifi_bssid and not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", wifi_bssid):
        raise ValueError("Invalid Wi-Fi BSSID filter")
    if tls_keylog is not None:
        report.write("TLS session-key decryption enabled for offline dissection.")
    if wifi_credentials is not None:
        report.write("WPA/WPA2 decryption attempted with operator-supplied credentials.")
    if tls_keylog is None and wifi_credentials is None:
        report.write("No decryption keys supplied; encrypted payloads remain opaque.")
    jobs = [
        ("Protocol hierarchy", ["-q", "-z", "io,phs"]),
        ("TCP conversations", ["-q", "-z", "conv,tcp"]),
        ("UDP conversations", ["-q", "-z", "conv,udp"]),
        ("IP endpoints", ["-q", "-z", "endpoints,ip"]),
        ("Expert diagnostics", ["-q", "-z", "expert"]),
    ]
    for label, args in jobs:
        results[label] = report.stream_command(
            label, [*tshark_base, "-r", str(pcap), *wifi_filter, *args], timeout=1800,
        )
    report.write(
        "Полная индексация всех кадров в SQLite выполняется отдельным потоковым этапом; "
        "дублировать каждую строку пакета в report.txt не требуется."
    )
    if getattr(report, "packet_detail", False):
        report.write(
            "Включён полный разбор: TShark -V обработает все кадры PCAPNG; "
            "дополнительно выполняется русское детерминированное пояснение каждого кадра."
        )
        results["Verbose packet dissection"] = report.stream_command(
            "Полная структурная расшифровка ВСЕХ кадров TShark -V",
            [*tshark_base, "-r", str(pcap), *wifi_filter, "-V"],
            timeout=7200, disk_guard_path=pcap.parent, terminal_output=False,
        )
    elif yes_no(
        "Выполнить подробный TShark -V для первых 3000 кадров? "
        "Полный разбор всех кадров можно включить отдельным подтверждением."
    ):
        results["Verbose packet dissection"] = report.stream_command(
            "Подробная структурная расшифровка первых 3000 кадров",
            [*tshark_base, "-r", str(pcap), *wifi_filter, "-c", "3000", "-V"],
            timeout=1800, disk_guard_path=pcap.parent, terminal_output=False,
        )
    else:
        report.write("Подробная структурная расшифровка TShark -V пропущена оператором.")

    for binary, command in [
        ("capinfos", ["capinfos", str(pcap)]),
        ("tcpdump", ["tcpdump", "-nn", "-r", str(pcap), "-c", "2000"]),
    ]:
        if shutil.which(binary):
            results[binary] = report.stream_command(
                f"Independent PCAPNG inspection — {binary}", command, timeout=900,
            )
    return results


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    scaninfo = root.find("./scaninfo")
    scan_protocol = scaninfo.get("protocol", "") if scaninfo is not None else ""
    records = []
    for host in root.findall("host"):
        address_element = next(
            (item for item in host.findall("address")
             if item.get("addrtype") in {"ipv4", "ipv6"}), None
        )
        address = address_element.get("addr", "") if address_element is not None else ""
        if not address:
            continue
        mac_element = next(
            (item for item in host.findall("address") if item.get("addrtype") == "mac"),
            None,
        )
        hostname_element = host.find("./hostnames/hostname")
        os_element = host.find("./os/osmatch")
        status_element = host.find("status")
        host_scripts = [
            {"id": item.get("id", ""), "output": item.get("output", "")}
            for item in host.findall("./hostscript/script")
        ]
        extra_port_states = []
        for extra in host.findall("./ports/extraports"):
            reason_rows = [
                {
                    "reason": item.get("reason", ""),
                    "count": int(item.get("count", "0") or 0),
                    "protocol": item.get("proto", scan_protocol),
                    "ports": item.get("ports", ""),
                }
                for item in extra.findall("extrareasons")
            ]
            protocol = next(
                (item["protocol"] for item in reason_rows if item.get("protocol")),
                scan_protocol,
            )
            extra_port_states.append({
                "protocol": protocol or "unknown",
                "state": extra.get("state", ""),
                "count": int(extra.get("count", "0") or 0),
                "reasons": reason_rows,
            })
        services = []
        for port in host.findall("./ports/port"):
            state, service = port.find("state"), port.find("service")
            scripts = [
                {"id": item.get("id", ""), "output": item.get("output", "")}
                for item in port.findall("./script")
            ]
            services.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                "state": state.get("state", "") if state is not None else "",
                "reason": state.get("reason", "") if state is not None else "",
                "name": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
                "extrainfo": service.get("extrainfo", "") if service is not None else "",
                "tunnel": service.get("tunnel", "") if service is not None else "",
                "method": service.get("method", "") if service is not None else "",
                "conf": service.get("conf", "") if service is not None else "",
                "cpe": [item.text or "" for item in service.findall("cpe")] if service is not None else [],
                "scripts": scripts,
            })
        records.append({
            "address": address,
            "status": status_element.get("state", "") if status_element is not None else "",
            "status_reason": status_element.get("reason", "") if status_element is not None else "",
            "mac": mac_element.get("addr", "") if mac_element is not None else "",
            "vendor": mac_element.get("vendor", "") if mac_element is not None else "",
            "hostname": hostname_element.get("name", "") if hostname_element is not None else "",
            "os_guess": os_element.get("name", "") if os_element is not None else "",
            "os_accuracy": os_element.get("accuracy", "") if os_element is not None else "",
            "host_scripts": host_scripts,
            "services": services,
            "extra_port_states": extra_port_states,
        })
    return records


def parse_targets_sniffer_xml(xml_text: str, scopes: list[str]) -> tuple[set[str], int]:
    """Return only IPv4 targets-sniffer observations inside explicitly approved CIDRs."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return set(), 0
    allowed: set[str] = set()
    rejected = 0
    for script in root.findall("./prescript/script"):
        if script.get("id") != "targets-sniffer":
            continue
        output = script.get("output", "")
        for candidate in re.findall(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])", output):
            try:
                address = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            if address in {"0.0.0.0", "255.255.255.255"}:
                continue
            if any(_in_scope(address, scope) for scope in scopes):
                allowed.add(address)
            else:
                rejected += 1
    return allowed, rejected


def expand_targets_with_nse(
    report: Report, scopes: list[str], interface: str, existing_hosts: list[str]
) -> list[str]:
    """Passively sniff with NSE newtargets, then enforce local CIDR scope before active scans."""
    if not scopes:
        report.write("Пассивное расширение списка целей пропущено: разрешённые подсети не заданы.")
        return existing_hosts
    if not shutil.which("nmap"):
        report.write("Пассивное расширение списка целей пропущено: Nmap не установлен.")
        return existing_hosts
    report.section("РАСШИРЕНИЕ ОБНАРУЖЕНИЯ — NSE NEWTARGETS")
    report.write(
        "Nmap targets-sniffer слушает выбранный интерфейс 5 секунд. "
        "Режим -sL не выполняет проверку портов; все адреса повторно фильтруются по разрешённым CIDR."
    )
    command = _privileged([
        "nmap", "-n", "-e", interface, "-sL",
        "--script=targets-sniffer",
        "--script-args=newtargets,max-newtargets=256,"
        f"targets-sniffer.timeout=5s,targets-sniffer.interface={interface}",
        "-oX", "-",
    ])
    rc, xml, _ = report.capture_command(
        "Nmap NSE targets-sniffer — пассивное обнаружение новых адресов",
        command, timeout=45,
    )
    discovered, rejected = parse_targets_sniffer_xml(xml, scopes)
    merged = sorted(
        set(existing_hosts) | discovered,
        key=lambda value: int(ipaddress.ip_address(value)),
    )
    added = sorted(
        discovered - set(existing_hosts),
        key=lambda value: int(ipaddress.ip_address(value)),
    )
    report.write(f"Результат targets-sniffer: exit={rc}; адресов в разрешённых CIDR={len(discovered)}.")
    report.write(f"Новых адресов добавлено после проверки области: {len(added)}.")
    if added:
        report.write("Добавленные адреса: " + ", ".join(added))
    report.write(f"Адресов за пределами разрешённых CIDR отклонено: {rejected}.")
    report.write(f"Итоговый список целей после объединения: {len(merged)}.")
    if rc != 0:
        report.write("ПРЕДУПРЕЖДЕНИЕ: targets-sniffer завершился с ошибкой или неполным результатом; базовое обнаружение сохранено.")
    return merged


def discover_hosts(report: Report, scopes: list[str], interface: str) -> list[str]:
    report.section("PHASE 3 — NMAP HOST DISCOVERY (NO PORTS)")
    found: set[str] = set()
    for scope in scopes:
        command = [
            "nmap", "-n", "-sn", "-PE", "-PP", "-PM",
            "-PS21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443,9200,27017",
            "-PA80,443,445", "-PU53,123,161", "-PR", "-T4",
            "--max-retries", "1", "--host-timeout", "120s", "-oX", "-", scope,
        ]
        rc, xml, _ = report.capture_command(
            f"Nmap -sn discovery — {scope}", command, timeout=1200,
        )
        for host in parse_nmap_xml(xml):
            found.add(host["address"])
        if shutil.which("arp-scan"):
            arp_rc, arp_out, arp_err = report.capture_command(
                f"ARP discovery cross-check — {scope}",
                _privileged(["arp-scan", "--interface", interface, scope, "--retry=2"]),
                timeout=900,
            )
            for address in parse_arp_scan_stdout(arp_out, scope):
                found.add(address)
            if arp_err.strip():
                report.write(f"arp-scan diagnostics (not used as host evidence): {arp_err.strip()[:1000]}")
        if shutil.which("fping"):
            fp_rc, fp_out, fp_err = report.capture_command(
                f"fping cross-check — {scope}", ["fping", "-a", "-g", scope], timeout=900,
            )
            # fping STDERR contains diagnostic text such as
            # "Host Unreachable ... sent to 192.168.0.2". Those destination
            # addresses are failed probes, not live hosts. Only its -a stdout
            # (one alive IP per line) is admissible discovery evidence.
            alive = parse_fping_alive_stdout(fp_out, scope)
            found.update(alive)
            if fp_err.strip():
                report.write(f"fping diagnostics (not used as host evidence): {fp_err.strip()[:1000]}")
        report.write(f"Scope {scope}: nmap exit={rc}; merged live hosts={len(found)}")
    hosts = sorted(found, key=lambda value: int(ipaddress.ip_address(value)))
    report.write(f"DISCOVERED HOSTS: {len(hosts)}")
    for host in hosts:
        report.write(f"HOST {host}")
    return hosts


def parse_fping_alive_stdout(stdout: str, scope: str) -> set[str]:
    """Parse only fping -a's one-live-address-per-line stdout."""
    alive: set[str] = set()
    for line in stdout.splitlines():
        candidate = line.strip()
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 4 and _in_scope(str(address), scope):
            alive.add(str(address))
    return alive


def parse_arp_scan_stdout(stdout: str, scope: str) -> set[str]:
    """Parse arp-scan rows from stdout; diagnostics/stderr are never host evidence."""
    alive: set[str] = set()
    for line in stdout.splitlines():
        fields = line.split()
        if len(fields) < 2 or not re.fullmatch(
            r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", fields[1], re.IGNORECASE
        ):
            continue
        try:
            address = str(ipaddress.ip_address(fields[0]))
        except ValueError:
            continue
        if _in_scope(address, scope):
            alive.add(address)
    return alive


def _in_scope(address: str, scope: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(scope, strict=False)
    except ValueError:
        return False


def quick_port_scan(report: Report, hosts: list[str]) -> list[dict[str, Any]]:
    """Fast profile uses Nmap -F: the 100 most common TCP ports."""
    if not hosts:
        report.write("No discovered hosts; fast port scan skipped.")
        return []
    report.section("PHASE 4 — FAST TCP SERVICE INVENTORY")
    command = [
        "nmap", "-n", "-F", "-sV", "--version-light", "--reason",
        "-T4", "--max-retries", "1", "--max-rate", "500",
        "--host-timeout", "120s", "-oX", "-", *hosts,
    ]
    rc, xml, _ = report.capture_command(
        "Nmap fast scan — top 100 common TCP ports", command,
        timeout=max(900, 180 * len(hosts)),
    )
    records = parse_nmap_xml(xml)
    report.write(f"Fast TCP scan exit={rc}; returned hosts={len(records)}")
    render_nmap_scan_summary(report, "Быстрый TCP scan", records)
    for host in records:
        opened = [service for service in host["services"] if service["state"] == "open"]
        report.write(f"{host['address']}: {len(opened)} open TCP service(s)")
        for service in opened:
            report.write(
                f"  tcp/{service['port']} {service['name']} "
                f"{service['product']} {service['version']} {service['extrainfo']}".rstrip()
            )
    return records


def render_nmap_scan_summary(
    report: Report, label: str, records: list[dict[str, Any]],
) -> None:
    """Render Nmap port state totals and explicit open/filtered service records."""
    state_ru = {
        "open": "открыто", "closed": "закрыто", "filtered": "фильтруется",
        "open|filtered": "открыто|фильтруется",
        "closed|filtered": "закрыто|фильтруется",
        "unfiltered": "не фильтруется",
    }
    for host in records:
        counts: dict[tuple[str, str], int] = {}
        for service in host.get("services", []):
            protocol = str(service.get("protocol") or "unknown")
            state = str(service.get("state") or "unknown")
            key = (protocol, state)
            counts[key] = counts.get(key, 0) + 1
        for item in host.get("extra_port_states", []):
            protocol = str(item.get("protocol") or "unknown")
            state = str(item.get("state") or "unknown")
            key = (protocol, state)
            counts[key] = counts.get(key, 0) + int(item.get("count") or 0)
        state_text = "; ".join(
            f"{protocol.upper()} — {state_ru.get(state, state)}: {count}"
            for (protocol, state), count in sorted(counts.items())
        ) or "сведения о состояниях портов отсутствуют"
        report.write_live(f"{label} — {host['address']}: {state_text}")
        for item in host.get("extra_port_states", []):
            protocol = str(item.get("protocol") or "unknown").upper()
            state = state_ru.get(str(item.get("state") or "unknown"), str(item.get("state") or "unknown"))
            for reason in item.get("reasons", []):
                port_list = str(reason.get("ports") or "").strip()
                if port_list:
                    report.write_live(
                        f"  {protocol} PORT LIST [{state}; count={reason.get('count', 0)}; "
                        f"reason={reason.get('reason') or 'не указана'}]: {port_list}"
                    )
        for service in sorted(
            host.get("services", []),
            key=lambda item: (item.get("protocol", "tcp"), int(item.get("port") or 0)),
        ):
            state = str(service.get("state") or "")
            if state not in {"open", "open|filtered", "filtered"}:
                continue
            detail = " ".join(
                value for value in (
                    str(service.get("name") or ""), str(service.get("product") or ""),
                    str(service.get("version") or ""), str(service.get("extrainfo") or ""),
                ) if value
            ) or "служба не идентифицирована"
            report.write_live(
                f"  {service.get('protocol', 'tcp')}/{service.get('port')} "
                f"[{state_ru.get(state, state)}; причина={service.get('reason') or 'не указана'}] — {detail}"
            )


def potential_entry_points(report: Report, records: list[dict[str, Any]]) -> None:
    labels = {
        20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
        53: "DNS", 69: "TFTP", 80: "HTTP", 110: "POP3", 111: "RPCBIND",
        123: "NTP", 135: "MS-RPC", 139: "NETBIOS", 143: "IMAP",
        161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
        465: "SMTPS", 514: "SYSLOG", 587: "SMTP-SUBMISSION", 631: "IPP",
        636: "LDAPS", 873: "RSYNC", 993: "IMAPS", 995: "POP3S",
        1080: "SOCKS", 1433: "MSSQL", 1521: "ORACLE", 1883: "MQTT",
        2049: "NFS", 2375: "DOCKER-API", 2376: "DOCKER-TLS",
        3306: "MYSQL", 3389: "RDP", 4444: "ALT-REMOTE",
        5000: "HTTP-ALT", 5432: "POSTGRESQL", 5900: "VNC",
        5985: "WINRM-HTTP", 5986: "WINRM-HTTPS", 6379: "REDIS",
        6443: "KUBERNETES-API", 8000: "HTTP-ALT", 8080: "HTTP-ALT",
        8081: "HTTP-ALT", 8443: "HTTPS-ALT", 8888: "HTTP-ALT",
        9000: "HTTP-ALT", 9090: "COCKPIT/HTTP-ALT", 9200: "ELASTICSEARCH",
        9300: "ELASTICSEARCH-CLUSTER", 11211: "MEMCACHED",
        15672: "RABBITMQ-MGMT", 27017: "MONGODB",
    }
    report.section("EXPOSURE AND POTENTIAL ENTRY-POINT REVIEW")
    total = 0
    for host in records:
        for service in host["services"]:
            if service["state"] != "open":
                continue
            label = labels.get(service["port"], service.get("name", "unknown").upper())
            report.write(
                f"{host['address']}:{service['port']}/{service['protocol']} "
                f"{label} — {service.get('product', '')} {service.get('version', '')}".rstrip()
            )
            total += 1
    report.write(f"Open services reviewed: {total}")
    report.write("Exposure indicators are not proof of a vulnerability.")


def metasploit_checks(report: Report, records: list[dict[str, Any]]) -> None:
    """Run only allowlisted auxiliary scanners after explicit operator approval."""
    if not shutil.which("msfconsole"):
        report.write("Metasploit not installed; auxiliary checks skipped.")
        return

    tasks = plan_safe_auxiliaries(records)
    if tasks:
        report.section("METASPLOIT — SAFE AUXILIARY SERVICE IDENTIFICATION")
        report.write(f"Подготовлено безопасных auxiliary scanner-задач: {len(tasks)}.")
        for module, host, port in tasks[:40]:
            report.write(f"  {module} -> {host}:{port}")
        if len(tasks) > 40:
            report.write(f"  … ещё {len(tasks) - 40} задач в diagnostics.log.")
        if yes_no(
            f"Запустить {len(tasks)} Metasploit auxiliary scanner-проверок версий/конфигураций "
            "на устройствах текущей разрешённой области?"
        ):
            commands = build_resource_script(tasks)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix="netra-msf-safe-", suffix=".rc", delete=False,
            ) as stream:
                stream.write("\n".join(commands) + "\n")
                resource = Path(stream.name)
            try:
                report.stream_command(
                    "Metasploit allowlisted auxiliary service identification",
                    ["msfconsole", "-q", "-r", str(resource)], timeout=2400,
                )
            finally:
                resource.unlink(missing_ok=True)
        else:
            report.write("Metasploit auxiliary identification declined.")
    else:
        report.write("No supported service endpoints for the configured Metasploit auxiliary scanners.")

    vuln_tasks = plan_safe_vulnerability_checks(records)
    if vuln_tasks:
        report.section("METASPLOIT — NON-DESTRUCTIVE VULNERABILITY CHECKS")
        report.write(
            "Доступны только ограниченные scanner-модули проверки признаков уязвимости; "
            "exploit-модули, payload, brute force и изменение состояния цели запрещены."
        )
        for module, host, port in vuln_tasks:
            report.write(f"  {module} -> {host}:{port}")
        if yes_no(
            f"Отдельно выполнить {len(vuln_tasks)} неразрушающих Metasploit scanner-проверок "
            "(например SMB MS17-010) на разрешённых целях?"
        ):
            commands = build_resource_script(vuln_tasks)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix="netra-msf-check-", suffix=".rc", delete=False,
            ) as stream:
                stream.write("\n".join(commands) + "\n")
                resource = Path(stream.name)
            try:
                report.stream_command(
                    "Metasploit non-destructive vulnerability scanner checks",
                    ["msfconsole", "-q", "-r", str(resource)], timeout=1200,
                )
            finally:
                resource.unlink(missing_ok=True)
        else:
            report.write("Metasploit vulnerability checks declined.")



def supplemental_services(report: Report, records: list[dict[str, Any]]) -> None:
    report.section("SUPPLEMENTAL SERVICE RECONNAISSANCE")
    web: set[tuple[str, int, bool]] = set()
    tls: set[tuple[str, int]] = set()
    count = 0
    for host in records:
        address = host["address"]
        ports = {
            service["port"] for service in host["services"]
            if service["state"] == "open" and service["protocol"] == "tcp"
        }
        if 111 in ports and shutil.which("rpcinfo"):
            report.stream_command(f"RPC program inventory — {address}", ["rpcinfo", "-p", address], timeout=90)
            count += 1
        if 2049 in ports and shutil.which("showmount"):
            report.stream_command(f"NFS export metadata — {address}", ["showmount", "-e", address], timeout=90)
            count += 1
        if 445 in ports and shutil.which("smbclient"):
            report.stream_command(
                f"SMB share metadata — {address}",
                ["smbclient", "-L", f"//{address}", "-N", "-g"], timeout=120,
            )
            count += 1
        for service in host["services"]:
            if service["state"] != "open" or service["protocol"] != "tcp":
                continue
            port, name = service["port"], service["name"].lower()
            secure = name in {"https", "ssl", "imaps", "pop3s", "smtps"} or port in {
                443, 465, 636, 853, 990, 993, 995, 8443, 9443,
            }
            if secure:
                tls.add((address, port))
            if name in {"http", "https", "http-proxy"} or port in {
                80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443,
            }:
                web.add((address, port, secure))

    for address, port in sorted(tls):
        if shutil.which("sslscan"):
            report.stream_command(
                f"TLS posture — {address}:{port}",
                ["sslscan", "--no-colour", f"{address}:{port}"], timeout=240,
            )
            count += 1
        elif shutil.which("testssl.sh"):
            report.stream_command(
                f"TLS posture — {address}:{port}",
                ["testssl.sh", "--fast", "--warnings", "off", "--quiet", f"{address}:{port}"],
                timeout=600,
            )
            count += 1
    for address, port, secure in sorted(web):
        scheme = "https" if secure or port in {443, 8443, 9443} else "http"
        url = f"{scheme}://{address}:{port}"
        if shutil.which("whatweb"):
            report.stream_command(
                f"Web fingerprint — {url}", ["whatweb", "--color=never", "--no-errors", url],
                timeout=120,
            )
            count += 1
        if shutil.which("wafw00f"):
            report.stream_command(f"WAF fingerprint — {url}", ["wafw00f", url], timeout=120)
            count += 1

    if shutil.which("searchsploit"):
        queries = set()
        for host in records:
            for service in host["services"]:
                if service["state"] != "open":
                    continue
                product = str(service.get("product") or service.get("name") or "").strip()
                version = str(service.get("version") or "").strip()
                query = " ".join(item for item in (product, version) if item).strip()
                if query:
                    queries.add(query)
        for query in sorted(queries)[:40]:
            report.stream_command(
                f"Offline SearchSploit reference lookup — {query}",
                ["searchsploit", query], timeout=45,
            )
            count += 1
    report.write(f"Supplemental service checks executed: {count}")


def safe_nse(report: Report, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run a curated safe NSE allowlist selected from observed open TCP services."""
    hosts = sorted({host["address"] for host in records})
    scripts_by_port = {
        22: ["ssh-hostkey", "ssh2-enum-algos"],
        53: ["dns-nsid"],
        80: ["http-title", "http-headers", "http-methods", "http-server-header"],
        443: ["ssl-cert", "ssl-enum-ciphers", "http-title", "http-headers"],
        445: ["smb-protocols", "smb-security-mode", "smb-os-discovery"],
        3389: ["rdp-enum-encryption"],
        139: ["smb-protocols", "smb-security-mode", "smb-os-discovery"],
        8443: ["ssl-cert", "ssl-enum-ciphers", "http-title", "http-headers"],
        8080: ["http-title", "http-headers", "http-methods", "http-server-header"],
        8000: ["http-title", "http-headers", "http-methods", "http-server-header"],
        8888: ["http-title", "http-headers", "http-methods", "http-server-header"],
    }
    selected: set[str] = set()
    ports: set[int] = set()
    for host in records:
        for service in host.get("services", []):
            port = service.get("port")
            if service.get("state") == "open" and service.get("protocol") == "tcp":
                ports.add(port)
                selected.update(scripts_by_port.get(port, []))
                if service.get("tunnel") == "ssl":
                    selected.add("ssl-cert")
    if not hosts or not ports or not selected:
        report.write("NSE-проверки пропущены: нет подходящих открытых TCP-служб.")
        return []
    if not yes_no(
        f"Запустить ограниченный набор безопасных NSE-проверок ({len(selected)} сценариев) "
        f"на {len(hosts)} узлах? Полный набор категории safe не запускается."
    ):
        report.write("Оператор отказался от NSE-проверок.")
        return []
    command = [
        "nmap", "-n", "-sV", "-T3", "--max-retries", "1",
        "--script", ",".join(sorted(selected)),
        "-p", ",".join(map(str, sorted(ports))), "-oX", "-", *hosts,
    ]
    rc, xml, _ = report.capture_command(
        "Nmap — ограниченный список безопасных NSE-проверок",
        command, timeout=max(900, 240 * len(hosts)),
    )
    nse_records = parse_nmap_xml(xml)
    report.write(f"Результат NSE: exit={rc}; узлов с XML-результатами={len(nse_records)}.")
    for host in nse_records:
        for script in host.get("host_scripts", []):
            report.write(f"УЗЕЛ {host['address']} / {script['id']}: {script['output']}")
        for service in host.get("services", []):
            for script in service.get("scripts", []):
                report.write(
                    f"УЗЕЛ {host['address']} / {service['protocol']}/{service['port']} "
                    f"/ {script['id']}: {script['output']}"
                )
    return nse_records


def extended_scans(report: Report, hosts: list[str]) -> list[dict[str, Any]]:
    """Optional long-running full TCP and UDP sweeps; always after Metasploit."""
    if not hosts:
        return []
    extended: list[dict[str, Any]] = []
    if logged_yes_no(report, 
        f"Запустить полный TCP sweep портов 1–65535 для {len(hosts)} узлов? Это долгая команда."
    ):
        command = [
            "nmap", "-n", "-p-", "-sV", "--version-light", "--reason",
            "-T4", "--max-retries", "1", "--max-rate", "1000",
            "--host-timeout", "5m", "-oX", "-", *hosts,
        ]
        rc, xml, _ = report.capture_command(
            "Nmap full TCP sweep — ports 1-65535", command,
            timeout=max(1800, 420 * len(hosts)),
        )
        full_records = parse_nmap_xml(xml)
        extended.extend(full_records)
        report.write(f"Полный TCP sweep exit={rc}; узлов в XML={len(full_records)}")
        render_nmap_scan_summary(report, "Полный TCP sweep 1–65535", full_records)
        for address in hosts:
            report.scan_coverage.setdefault(address, {})["tcp"] = (
                "full 1-65535" if rc == 0 else f"failed (exit={rc})"
            )
    if logged_yes_no(report, 
        f"Запустить полный UDP sweep портов 1–65535 для {len(hosts)} узлов? "
        "Это очень долгая проверка; UDP может занять десятки минут или часы."
    ):
        command = [
            "nmap", "-n", "-sU", "-p-", "-sV", "--version-light", "--reason",
            "-T3", "--max-retries", "1", "--host-timeout", "30m", "-oX", "-", *hosts,
        ]
        rc, xml, _ = report.capture_command(
            "Nmap FULL UDP sweep — ports 1-65535", command,
            timeout=max(3600, 2400 * len(hosts)),
        )
        udp_records = parse_nmap_xml(xml)
        extended.extend(udp_records)
        report.write(f"Полный UDP sweep exit={rc}; узлов в XML={len(udp_records)}")
        render_nmap_scan_summary(report, "Полный UDP sweep 1–65535", udp_records)
        for address in hosts:
            report.scan_coverage.setdefault(address, {})["udp"] = (
                "full 1-65535" if rc == 0 else f"failed (exit={rc})"
            )
    return extended


def nikto_checks(report: Report, records: list[dict[str, Any]]) -> None:
    if not shutil.which("nikto"):
        report.write("Nikto unavailable; not installed.")
        return
    targets = set()
    for host in records:
        for service in host["services"]:
            name, port = service["name"].lower(), service["port"]
            if service["state"] == "open" and (
                name in {"http", "https", "http-proxy"} or port in {80, 443, 8000, 8080, 8443, 8888}
            ):
                scheme = "https" if name == "https" or port in {443, 8443} else "http"
                targets.add((host["address"], port, scheme))
    if not targets:
        report.write("Nikto: no web endpoints.")
        return
    if not yes_no(
        f"Запустить Nikto для {len(targets)} web endpoints? Это может занять много времени."
    ):
        report.write("Nikto declined.")
        return
    for host, port, scheme in sorted(targets):
        url = f"{scheme}://{host}:{port}"
        report.stream_command(
            f"Nikto web posture scan — {url}",
            ["nikto", "-host", url, "-nointeractive", "-maxtime", "5m"], timeout=360,
        )


def local_audit(report: Report) -> None:
    tasks = []
    if shutil.which("lynis"):
        tasks.append(("Lynis", ["lynis", "audit", "system", "--quick", "--no-colors"]))
    if shutil.which("chkrootkit"):
        tasks.append(("chkrootkit", ["chkrootkit", "-q"]))
    if shutil.which("rkhunter"):
        tasks.append(("rkhunter", ["rkhunter", "--check", "--sk", "--nocolors"]))
    if not tasks:
        report.write("No local host security-audit utilities installed.")
        return
    if not yes_no(
        f"Запустить локальный аудит Kali ({', '.join(x[0] for x in tasks)})? Это долгая команда."
    ):
        report.write("Local host audit declined.")
        return
    for label, command in tasks:
        report.stream_command(f"Local host audit — {label}", command, timeout=1800)


def write_summary(
    report: Report, interface: str, scopes: list[str], hosts: list[str],
    records: list[dict[str, Any]], pcap: Path,
) -> None:
    report.section("ИТОГОВАЯ ОЦЕНКА")
    report.write(f"NETRA {VERSION}")
    report.write(f"Интерфейс: {interface}")
    report.write("Обнаруженные локальные подсети: " + (", ".join(scopes) if scopes else "не обнаружены"))
    report.write(f"Обнаружено активных узлов: {len(hosts)}")
    report.write(f"Узлов с результатами инвентаризации: {len(records)}")
    total = sum(
        service["state"] == "open"
        for host in records for service in host["services"]
    )
    report.write(f"Обнаружено открытых служб: {total}")
    report.write("ПОДРОБНО: ЧТО ИМЕННО НАЙДЕНО")
    by_address = {host["address"]: host for host in records}
    for address in hosts:
        host = by_address.get(address, {"services": []})
        identity = " ".join(
            value for value in (host.get("hostname", ""), host.get("vendor", "")) if value
        )
        os_guess = host.get("os_guess", "")
        if os_guess:
            identity = (identity + "; " if identity else "") + f"предположение об ОС: {os_guess}"
            if host.get("os_accuracy"):
                identity += f" (точность Nmap {host['os_accuracy']}%)"
        report.write(f"УСТРОЙСТВО {address}" + (f" — {identity}" if identity else ""))
        opened = [
            item for item in host.get("services", [])
            if item.get("state") == "open"
        ]
        if not opened:
            report.write("  Открытые службы не подтверждены в выполненных проверках.")
        for service in sorted(opened, key=lambda item: (item.get("protocol", "tcp"), item.get("port", 0))):
            details = " ".join(
                value for value in (
                    service.get("name", ""), service.get("product", ""),
                    service.get("version", ""), service.get("extrainfo", ""),
                ) if value
            )
            report.write(
                f"  {service.get('protocol', 'tcp')}/{service.get('port')} — "
                f"{details or 'служба не идентифицирована'}"
                + (f"; причина состояния: {service['reason']}" if service.get("reason") else "")
            )
            for cpe in service.get("cpe", []):
                if cpe:
                    report.write(f"    CPE: {cpe}")
            for script in service.get("scripts", []):
                report.write(f"    NSE {script.get('id', '')}: {script.get('output', '')}")
        for script in host.get("host_scripts", []):
            report.write(f"  NSE {script.get('id', '')}: {script.get('output', '')}")
    report.write(f"Размер исходного PCAPNG: {pcap.stat().st_size if pcap.exists() else 0} байт")
    report.write("Файлы сессии: report.txt и traffic_capture.pcapng.")
    report.write("SQLite хранит метаданные пакетов, инвентарь, службы, сессии и доказательные находки отдельно от каталога сессии.")
    report.write("Признаки экспозиции и эвристики требуют проверки; сами по себе они не подтверждают CVE или компрометацию.")
    report.write("Не запускались exploit-модули, payload, подбор паролей, brute force, deauth, инъекции или DoS.")
    report.write("Проверка ограничена видимостью выбранного интерфейса, длительностью/полнотой захвата и доступностью служб.")
    report.write("Завершено: " + dt.datetime.now().astimezone().isoformat())



def prompt_tls_keylog(report: Report) -> Path | None:
    """Accept only an operator-specified NSS/Wireshark TLS key log."""
    report.section("OPTIONAL TLS DECRYPTION")
    if not yes_no("Есть NSS/Wireshark TLS key log для расшифровки собственного трафика?"):
        report.write("TLS decryption keys were not supplied; encrypted application payload remains encrypted.")
        return None
    while True:
        try:
            raw = input("Абсолютный путь к TLS key log (содержимое файла не читается в отчёт): ").strip()
        except EOFError as exc:
            raise RuntimeError("Не получен путь к TLS key log.") from exc
        path = Path(raw).expanduser()
        if not raw or not path.is_absolute():
            print("Укажите абсолютный путь к существующему файлу.")
            continue
        try:
            if path.is_file() and os.access(path, os.R_OK):
                resolved = path.resolve(strict=True)
                report.write("TLS key log supplied by operator; secret contents are never printed or copied.")
                return resolved
        except OSError:
            pass
        print("Файл не найден, не является обычным файлом или недоступен для чтения.")


def prompt_wifi_credentials(
    report: Report, monitor_mode: bool, selected_network: dict | None = None
) -> tuple[str, str] | None:
    """Request a key only for the selected protected AP; never guess or crack credentials."""
    if not monitor_mode or selected_network is None:
        report.write("Wi-Fi key decryption skipped: no protected AP was selected.")
        return None
    security = str(selected_network.get("security") or "").upper()
    ssid = str(selected_network.get("ssid") or "")
    if selected_network.get("is_open"):
        report.write("Selected AP is open; WPA/WPA2 key is not required.")
        return None
    if "WPA" not in security or "PSK" not in security or "SAE" in security or "EAP" in security or not ssid:
        report.write(
            f"Selected AP security={security or 'unknown'}; automatic offline key input "
            "supports only named WPA/WPA2-Personal PSK networks. WPA3-SAE and 802.1X/EAP "
            "are not treated as PSK networks."
        )
        return None
    report.section("OPTIONAL WPA/WPA2 DECRYPTION")
    if not yes_no(
        f"Есть пароль этой сети {ssid!r} для локальной попытки расшифровки захваченных кадров?"
    ):
        report.write(
            "No Wi-Fi decryption key supplied; protected 802.11 DATA remains metadata-only."
        )
        return None
    while True:
        passphrase = getpass.getpass("WPA/WPA2 passphrase (ввод скрыт): ")
        try:
            validate_wifi_credentials(ssid, passphrase)
            report.write(
                "WPA/WPA2 key and SSID supplied by operator. Secret is not written to report or SQLite."
            )
            report.write(
                "Decryption requires a captured four-way handshake and applicable data frames; "
                "no forced reconnect, deauthentication, credential guessing or cracking is performed."
            )
            return ssid, passphrase
        except ValueError as exc:
            print(f"Некорректные данные: {exc}")


def connect_to_open_access_point(
    report: Report, interface: str, network: dict
) -> list[str]:
    """Connect only to an operator-selected open AP after an explicit authorization check."""
    if not network.get("is_open") or not network.get("ssid") or not network.get("bssid"):
        report.write("Open-network association skipped: AP is protected, hidden or incomplete.")
        return []
    ssid = str(network["ssid"])
    bssid = str(network["bssid"])
    report.section("OPTIONAL OPEN WI-FI ASSOCIATION")
    if not yes_no(
        f"Подтверждаете, что сеть {ssid!r} ({bssid}) принадлежит вам "
        "или у вас есть разрешение на её исследование?"
    ):
        report.write("Open Wi-Fi association and active checks declined by operator.")
        return []
    if not yes_no(
        f"Подключить {interface} к выбранной открытой сети {ssid!r} "
        "без пароля, чтобы получить локальную конфигурацию?"
    ):
        report.write("Operator chose passive Wi-Fi analysis only.")
        return []
    if not shutil.which("nmcli"):
        report.write("Cannot associate with the open AP: NetworkManager/nmcli is unavailable.")
        return []
    report.stream_command(
        "Refresh NetworkManager Wi-Fi scan cache",
        ["nmcli", "device", "wifi", "rescan", "ifname", interface],
        timeout=30,
    )
    rc = report.stream_command(
        "Associate to operator-selected open AP",
        [
            "nmcli", "--wait", "30", "device", "wifi", "connect",
            ssid, "bssid", bssid, "ifname", interface,
        ],
        timeout=35,
        interrupt_on_timeout=True,
        interrupt_grace_seconds=2,
        terminate_grace_seconds=2,
        kill_grace_seconds=1,
    )
    if rc:
        report.write(
            f"Connection to open AP failed (exit={rc}); no IP-range scan will be attempted."
        )
        return []
    detected = detect_scopes(report, interface)
    scopes = select_scopes(report, detected)
    if not scopes:
        report.write(
            "Open AP association produced no eligible private/link-local IPv4 scope; "
            "active host scanning remains disabled."
        )
    return scopes


def merge_service_records(*record_sets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for records in record_sets:
        for host in records:
            current = merged.setdefault(host["address"], {
                "address": host["address"], "services": [], "host_scripts": [],
                "extra_port_states": [],
            })
            for field in ("mac", "vendor", "hostname", "os_guess", "os_accuracy", "status", "status_reason"):
                if host.get(field):
                    current[field] = host[field]
            known_host_scripts = {
                (item.get("id"), item.get("output")) for item in current["host_scripts"]
            }
            for item in host.get("host_scripts", []):
                key = (item.get("id"), item.get("output"))
                if key not in known_host_scripts:
                    current["host_scripts"].append(item)
                    known_host_scripts.add(key)
            services = {
                (item.get("protocol", "tcp"), item.get("port")): item
                for item in current["services"]
            }
            for service in host.get("services", []):
                key = (service.get("protocol", "tcp"), service.get("port"))
                previous = services.get(key, {})
                combined = {**previous, **service}
                combined["scripts"] = list({
                    (item.get("id"), item.get("output")): item
                    for item in [*previous.get("scripts", []), *service.get("scripts", [])]
                }.values())
                services[key] = combined
            current["services"] = list(services.values())
            for item in host.get("extra_port_states", []):
                if item not in current["extra_port_states"]:
                    current["extra_port_states"].append(item)
    return [merged[address] for address in sorted(merged, key=lambda x: (ipaddress.ip_address(x).version, int(ipaddress.ip_address(x))))]


def persist_scan_results(
    report: Report, store: Store | None, run_tag: str, target: str,
    kind: str, records: list[dict[str, Any]], exit_code: int,
) -> None:
    if store is None:
        return
    started = dt.datetime.now().astimezone().isoformat()
    normalized = []
    for host in records:
        normalized.append({
            "address": host["address"],
            "mac": host.get("mac", ""),
            "hostname": host.get("hostname", ""),
            "vendor": host.get("vendor", ""),
            "os_guess": host.get("os_guess", ""),
            "services": [
                {**service, "extra": service.get("extra", service.get("extrainfo", ""))}
                for service in host.get("services", [])
            ],
        })
    try:
        deltas = store.compare_inventory(normalized)
        for finding in deltas:
            subject = str(finding.get("subject") or finding.get("evidence", "").split(":", 1)[0])
            store.record_finding(run_tag, subject, finding)
            report.write(
                f"[BASELINE/{finding['severity'].upper()}] {finding['title']}: "
                f"{finding['evidence']} | {finding['recommendation']}"
            )
        result = store.record_nmap_results(target, kind, normalized, exit_code, started, run_tag=run_tag)
        nse_count = 0
        for host in records:
            evidence_items = [
                (None, item) for item in host.get("host_scripts", [])
            ]
            for service in host.get("services", []):
                evidence_items.extend((service, item) for item in service.get("scripts", []))
            for service, script in evidence_items:
                script_id = script.get("id", "unknown-script")
                port_label = (
                    f"{service.get('protocol', 'tcp')}/{service.get('port')}"
                    if service else "уровень узла"
                )
                store.record_finding(run_tag, host["address"], {
                    "category": "nse",
                    "severity": "info",
                    "title": f"Результат Nmap NSE: {script_id}",
                    "confidence": "Высокая для факта получения вывода; интерпретация зависит от содержимого сценария",
                    "evidence": f"{host['address']} / {port_label}: {script.get('output', '')}",
                    "recommendation": "Проверить вывод сценария и подтвердить значимые сведения независимым способом; сам запуск NSE не означает наличие уязвимости.",
                })
                nse_count += 1
        report.write(
            f"SQLite: сохранён результат {kind}: {result['hosts']} узлов, "
            f"{result['services']} служб, NSE-свидетельств={nse_count}; "
            f"изменений baseline={len(deltas)}."
        )
    except Exception as exc:
        report.write(f"SQLite scan persistence error: {type(exc).__name__}: {exc}")


def persist_findings(report: Report, store: Store | None, run_tag: str, records: list[dict[str, Any]]) -> list[dict]:
    findings: list[dict] = []
    for host in records:
        for finding in summarize_device_findings(host.get("services", [])):
            item = {**finding, "subject": host["address"]}
            findings.append(item)
            report.write(
                f"[{item['severity']}] {host['address']}: {item['title']} — "
                f"{item['evidence']}; уверенность: {item['confidence']}"
            )
            if store is not None:
                try:
                    store.record_finding(run_tag, host["address"], item)
                except Exception as exc:
                    report.write(f"SQLite finding persistence error: {type(exc).__name__}: {exc}")
    return findings

def run_field_session(report: Report, output_dir: Path) -> int:
    """Run capture, evidence indexing, active inventory and deterministic assessment."""
    pcap = output_dir / "traffic_capture.pcapng"
    run_tag = dt.datetime.now().astimezone().strftime("%Y%m%dT%H%M%S_%f")
    report.section("NETRA FIELD SESSION")
    report.write(f"Version: {VERSION}")
    report.write(f"Run tag: {run_tag}")
    report.write(f"Started: {dt.datetime.now().astimezone().isoformat()}")
    report.write(f"Output directory: {output_dir}")
    report.write("[DEBUG] NETRA остаётся обычным пользователем; sudo-ticket запрашивается в основном терминале.")
    report.sudo_lease = SudoLease()
    sudo_ok, sudo_message = report.sudo_lease.start()
    if sudo_ok:
        report.write("[DEBUG] sudo-ticket получен; фоновое обновление разрешений включено.")
    else:
        report.write("[WARNING] sudo недоступен; привилегированные операции могут завершаться ошибкой: " + sudo_message)
    report.write("Output contract: concise report.txt + original traffic_capture.pcapng + verbose diagnostics.log; SQLite archive is outside the session folder.")

    try:
        store: Store | None = Store()
        report.write(f"SQLite evidence archive: {store.path}")
    except Exception as exc:
        store = None
        report.write(f"SQLite archive unavailable: {type(exc).__name__}: {exc}")

    missing = package_inventory(report)
    offer_install(report, missing)
    if not shutil.which("tshark"):
        report.write("FATAL: TShark remains unavailable. No capture was started.")
        return 2

    interface, is_wireless = select_interface(report)
    timed_capture = yes_no("Ограничить захват по времени?")
    duration_minutes = (
        prompt_integer("Длительность захвата в минутах", 1, 525600)
        if timed_capture else None
    )
    monitor = select_capture_mode(interface, is_wireless)
    if monitor:
        # Monitor mode has no assumed IP scope: there may be no association or DHCP lease.
        scopes: list[str] = []
        topology = summarize_interface_topology(report, interface, scopes)
        report.write(
            "Monitor-mode policy: no IPv4 subnet is inferred or scanned before an "
            "operator-selected AP is identified and, for an open AP, explicitly joined."
        )
    else:
        detected_scopes = detect_scopes(report, interface)
        scopes = select_scopes(report, detected_scopes)
        topology = summarize_interface_topology(report, interface, scopes)
    tls_keylog = prompt_tls_keylog(report)
    wifi_credentials: tuple[str, str] | None = None
    selected_wifi: dict | None = None
    wifi_bssid: str | None = None

    report.write("SESSION CONFIGURATION")
    report.write(f"Интерфейс: {interface}")
    report.write(
        f"Ограничение времени: {duration_minutes} мин."
        if duration_minutes is not None
        else "Ограничение времени: отсутствует; остановка оператором через Ctrl+C."
    )
    report.write(f"Режим захвата: {'Wi-Fi monitor' if monitor else 'managed'}")
    report.write("Автоматически обнаруженные локальные подсети: " + (", ".join(scopes) if scopes else "нет"))
    report.write("TLS key log: предоставлен оператором" if tls_keylog else "TLS key log: не предоставлен")
    local_diagnostics(report, interface)

    available_bytes = shutil.disk_usage(output_dir).free
    report.write(
        f"Свободное место перед захватом: {available_bytes:,} байт; "
        f"резерв безопасности: {MIN_CAPTURE_FREE_BYTES:,} байт."
    )
    if available_bytes < MIN_CAPTURE_FREE_BYTES:
        report.write("FATAL: свободного места меньше резерва безопасности; захват не начат.")
        if store is not None:
            store.finish_assessment(run_tag, "insufficient_disk_space")
        return 4

    if not yes_no(
        f"Начать захват на {interface}"
        + (f" на {duration_minutes} минут?" if duration_minutes is not None else " без ограничения времени?")
    ):
        report.write("Capture declined; no PCAPNG was produced.")
        if store is not None:
            store.finish_assessment(run_tag, "capture_declined")
        return 0

    if store is not None:
        try:
            store.start_assessment(run_tag, interface, scopes, str(pcap))
            report.assessment_store = store
            report.assessment_tag = run_tag
            store.event("capture", f"started on {interface}", details=run_tag)
        except Exception as exc:
            report.write(f"SQLite assessment start error: {type(exc).__name__}: {exc}")

    seconds = duration_minutes * 60 if duration_minutes is not None else None
    capture_rc = (
        capture_monitor(report, interface, seconds, pcap)
        if monitor else capture_network(report, interface, seconds, pcap)
    )
    if monitor and not report.wifi_networks and pcap.exists():
        print("[PROGRESS] Extracting Wi-Fi AP inventory from the saved 802.11 PCAPNG...", flush=True)
        report.wifi_networks = discover_networks_from_pcap(pcap)
        report.write(
            f"Fallback AP inventory from PCAPNG: {len(report.wifi_networks)} access point(s)."
        )
    if monitor:
        selected_wifi = select_captured_network(report.wifi_networks)
        if selected_wifi is not None:
            wifi_bssid = str(selected_wifi["bssid"]).lower()
            report.write(
                "Selected Wi-Fi AP: "
                f"SSID={selected_wifi.get('ssid') or '<hidden>'}; "
                f"BSSID={wifi_bssid}; "
                f"channel={selected_wifi.get('channel')}; "
                f"security={selected_wifi.get('security')}; "
                f"clients-observed={len(selected_wifi.get('clients', []))}."
            )
            report.write(
                "Only captured frames for this BSSID will be used in the primary DPI/index summary."
            )
            wifi_credentials = prompt_wifi_credentials(report, True, selected_wifi)
            if selected_wifi.get("is_open") and not wifi_credentials:
                scopes = connect_to_open_access_point(report, interface, selected_wifi)
                topology = summarize_interface_topology(report, interface, scopes)
            elif not selected_wifi.get("is_open"):
                report.write(
                    "Protected AP selected: supplied WPA key (if any) is used only for offline "
                    "decryption of this BSSID. This run does not associate to protected APs; "
                    "no IP-scope discovery or active host scan is attempted."
                )
        else:
            report.write(
                "No individual AP selected. The capture remains a passive multi-AP survey; "
                "no association or IP-subnet discovery is attempted."
            )
        if wifi_credentials is not None:
            profile = TsharkDecryptionProfile(wifi_credentials).start()
            report.decryption_profile = profile
            report.child_env = profile.env
    if not pcap.exists() or pcap.stat().st_size < 64:
        report.write(f"FATAL: capture did not produce a valid PCAPNG (exit={capture_rc}).")
        if store is not None:
            store.finish_assessment(run_tag, "capture_failed")
        return 3

    report.write(f"Capture stopped; exit={capture_rc}; PCAPNG size={pcap.stat().st_size} bytes.")
    report.packet_detail = yes_no(
        "Сохранить подробное русское пояснение КАЖДОГО кадра и полный TShark -V в diagnostics.log? "
        "Это может создать большой диагностический файл."
    )
    analyze_capture(
        report, pcap, tls_keylog=tls_keylog,
        wifi_credentials=wifi_credentials, wifi_bssid=wifi_bssid,
    )

    packet_summary: dict[str, Any] = {}
    traffic_findings: list[dict[str, Any]] = []
    try:
        index_rc, packet_summary = index_capture(
            pcap, store, report, tls_keylog=tls_keylog,
            wifi_credentials=wifi_credentials, wifi_bssid=wifi_bssid, run_tag=run_tag,
        )
        report.write(f"Полная индексация PCAPNG завершена, код TShark: {index_rc}.")
        if index_rc == 0:
            traffic_findings = findings_from_packet_summary(packet_summary)
            render_intelligence(report, packet_summary, traffic_findings)
            if store is not None:
                for finding in traffic_findings:
                    try:
                        store.record_finding(run_tag, "network", finding)
                    except Exception as exc:
                        report.write(f"SQLite finding persistence error: {type(exc).__name__}: {exc}")
        else:
            report.write("ПРЕДУПРЕЖДЕНИЕ: TShark не подтвердил полную индексацию захвата.")
    except Exception as exc:
        report.write(f"PCAPNG indexing failed: {type(exc).__name__}: {exc}")
    if store is None:
        report.write(
            "SQLite недоступна: метаданные не сохраняются долговременно, "
            "но потоковый DPI и русское пояснение кадров продолжаются."
        )

    report.section("ACTIVE LOCAL NETWORK ASSESSMENT")
    report.write("Local scope(s): " + (", ".join(scopes) if scopes else "none"))
    hosts: list[str] = []
    records: list[dict[str, Any]] = []
    focused_mode = False
    device_targets: list[str] = []

    if not scopes:
        report.write("Active checks skipped: no bounded local subnet was detected.")
    elif not shutil.which("nmap"):
        report.write("Active checks unavailable: Nmap is not installed.")
    elif not yes_no("Разрешить активную инвентаризацию обнаруженных локальных подсетей?"):
        report.write("Operator declined active checks.")
    else:
        hosts = discover_hosts(report, scopes, interface)
        hosts = expand_targets_with_nse(report, scopes, interface, hosts)
        records = quick_port_scan(report, hosts)
        report.scan_coverage = {
            address: {"tcp": "top-100", "udp": "not scanned"}
            for address in hosts
        }
        potential_entry_points(report, records)
        persist_scan_results(report, store, run_tag, ", ".join(scopes), "fast-tcp-top-100", records, 0)

        device_targets, focused_mode = choose_analysis_targets(
            hosts,
            lambda prompt: logged_input(report, prompt),
            records,
        )
        report.selected_hosts = list(device_targets)
        analysis_records = records
        if focused_mode and device_targets:
            report.section("FOCUSED DEVICE ANALYSIS")
            report.write("Устройства для углублённого исследования: " + ", ".join(device_targets))
            deep_command = [
                "nmap", "-n", "-Pn", "-p-", "-sV", "--version-light", "--reason",
                "-O", "--osscan-guess", "-T3", "--max-retries", "2",
                "--host-timeout", "30m", "-oX", "-", *device_targets,
            ]
            deep_rc, deep_xml, _ = report.capture_command(
                "Полная TCP-инвентаризация портов 1–65535 выбранных устройств",
                deep_command, timeout=max(1800, 1800 * len(device_targets)),
            )
            deep_records = parse_nmap_xml(deep_xml)
            report.write(f"Полный TCP sweep: exit={deep_rc}; устройств в XML={len(deep_records)}")
            render_nmap_scan_summary(report, "Полный TCP sweep 1–65535", deep_records)
            for address in device_targets:
                report.scan_coverage.setdefault(address, {})["tcp"] = (
                    "full 1-65535" if deep_rc == 0 else f"failed (exit={deep_rc})"
                )
            persist_scan_results(
                report, store, run_tag, ", ".join(device_targets),
                "focused-full-tcp", deep_records, deep_rc,
            )

            full_udp = logged_yes_no(
                report,
                f"Проверить ВСЕ UDP-порты 1–65535 на {len(device_targets)} выбранных устройствах? "
                "Это существенно дольше top-100 и может занять десятки минут на узел."
            )
            udp_ports = ["-p-"] if full_udp else ["--top-ports", "100"]
            udp_label = (
                "Полная UDP-инвентаризация портов 1–65535"
                if full_udp else "UDP inventory — top 100 ports"
            )
            udp_command = [
                "nmap", "-n", "-Pn", "-sU", *udp_ports, "-sV",
                "--version-light", "--reason", "-T3", "--max-retries", "1",
                "--host-timeout", "30m", "-oX", "-", *device_targets,
            ]
            udp_rc, udp_xml, _ = report.capture_command(
                udp_label, udp_command,
                timeout=max(3600, 2400 * len(device_targets)) if full_udp
                else max(1800, 1800 * len(device_targets)),
            )
            udp_records = parse_nmap_xml(udp_xml)
            report.write(f"UDP inventory: exit={udp_rc}; устройств в XML={len(udp_records)}")
            render_nmap_scan_summary(report, udp_label, udp_records)
            udp_profile = "full 1-65535" if full_udp else "top-100"
            for address in device_targets:
                report.scan_coverage.setdefault(address, {})["udp"] = (
                    udp_profile if udp_rc == 0 else f"failed (exit={udp_rc})"
                )
            persist_scan_results(
                report, store, run_tag, ", ".join(device_targets),
                "focused-full-udp" if full_udp else "focused-udp-top-100",
                udp_records, udp_rc,
            )
            analysis_records = merge_service_records(records, deep_records, udp_records)
            potential_entry_points(report, analysis_records)

            if len(device_targets) == 1:
                analyze_related = logged_yes_no(
                    report,
                    f"Проанализировать ВЕСЬ захваченный трафик, где {device_targets[0]} "
                    "является источником ИЛИ получателем?"
                )
            else:
                analyze_related = logged_yes_no(
                    report,
                    f"Проанализировать весь захваченный трафик отдельно для каждого из "
                    f"{len(device_targets)} устройств? Это займёт дополнительное время."
                )
            if analyze_related:
                for address in device_targets:
                    report.section(f"TRAFFIC ASSOCIATED WITH {address}")
                    for label, command in traffic_analysis_commands(str(pcap), address, tls_keylog=tls_keylog, wifi_credentials=wifi_credentials):
                        report.stream_command(label, command, timeout=3600)
            else:
                report.write("Per-device packet dissection declined; global capture index remains available.")

        # These checks are bounded to the current explicitly approved inventory.
        metasploit_checks(report, analysis_records)
        nse_records = safe_nse(report, analysis_records)
        if nse_records:
            persist_scan_results(
                report, store, run_tag, ", ".join(host["address"] for host in nse_records),
                "safe-nse", nse_records, 0,
            )
            analysis_records = merge_service_records(analysis_records, nse_records)
        supplemental_services(report, analysis_records)
        nikto_checks(report, analysis_records)
        local_audit(report)
        if focused_mode and device_targets:
            report.write(
                "Дополнительные full TCP/UDP sweep пропущены: для выбранных устройств "
                "уже выполнены полный TCP 1–65535 и UDP-профиль, выбранный оператором "
                "(top-100 или полный диапазон 1–65535)."
            )
            extended_records = []
        elif focused_mode:
            report.write(
                "Расширенные TCP/UDP sweep пропущены: оператор выбрал NONE; "
                "сохранена только быстрая TCP-инвентаризация top-100."
            )
            extended_records = []
        else:
            extended_records = extended_scans(report, hosts)
        if extended_records:
            persist_scan_results(
                report, store, run_tag,
                ", ".join(device_targets if focused_mode else hosts),
                "extended-tcp-udp", extended_records, 0,
            )
            analysis_records = merge_service_records(analysis_records, extended_records)
            potential_entry_points(report, extended_records)
            extra_nse_records = safe_nse(report, extended_records)
            if extra_nse_records:
                persist_scan_results(
                    report, store, run_tag,
                    ", ".join(host["address"] for host in extra_nse_records),
                    "safe-nse-extended", extra_nse_records, 0,
                )
                analysis_records = merge_service_records(analysis_records, extra_nse_records)
        records = analysis_records

    # Vendor lookup and cross-source correlation are tied to this run_tag.
    print("[PROGRESS] Correlating PCAPNG, Wi-Fi, OUI and active-scan evidence...", flush=True)
    resolver = OUIResolver()
    for network in report.wifi_networks:
        network["vendor"] = resolver.lookup(str(network.get("bssid") or ""))
    for host in records:
        mac = str(host.get("mac") or "")
        if mac and not (host.get("vendor") or host.get("mac_vendor")):
            host["vendor"] = resolver.lookup(mac)
    if store is not None:
        try:
            saved_networks = store.record_networks(report.wifi_networks, run_tag)
            report.write(f"SQLite: Wi-Fi access-point observations linked to run: {saved_networks}.")
            mac_observations = []
            for item in packet_summary.get("mac_observations", []):
                mac = str(item.get("mac") or "")
                mac_observations.append({
                    "mac": mac, "vendor": resolver.lookup(mac),
                    "frames": item.get("frames", 0), "role": "observed",
                })
            saved_macs = store.record_mac_observations(run_tag, mac_observations)
            report.write(f"SQLite: MAC observations linked to run: {saved_macs}.")
        except Exception as exc:
            report.write(f"SQLite Wi-Fi/MAC persistence error: {type(exc).__name__}: {exc}")
    correlated = correlate_evidence(packet_summary, report.wifi_networks, records, resolver)
    render_correlation_report(report, correlated)
    ai_endpoint = os.environ.get("NETRA_OLLAMA_URL", "").strip()
    ai_model = os.environ.get("NETRA_OLLAMA_MODEL", "").strip()
    if ai_endpoint and ai_model:
        if yes_no(
            f"Запустить локальный Ollama-анализ ({ai_model})? В модель уйдут только метаданные "
            "и классифицированные события, не исходные payload/пароли."
        ):
            run_local_ai_analysis(
                report, run_tag, packet_summary, correlated,
                endpoint=ai_endpoint, model=ai_model,
            )
        else:
            report.write("Local AI analysis declined by operator.")
    else:
        report.write(
            "Локальный нейросетевой анализ не настроен. Для включения задайте "
            "NETRA_OLLAMA_URL и NETRA_OLLAMA_MODEL; облачные AI API не используются."
        )

    device_findings = persist_findings(report, store, run_tag, records)
    if device_findings:
        report.write(f"Правил анализа экспозиции сработало: {len(device_findings)}.")
    else:
        report.write("По обнаруженным службам автоматические правила экспозиции не сработали; это не доказывает отсутствие уязвимостей.")

    write_summary(report, interface, scopes, hosts, records, pcap)
    try:
        overview_stats = render_terminal_overview(
            version=VERSION,
            run_tag=run_tag,
            interface=interface,
            scopes=scopes,
            hosts=hosts,
            records=records,
            packet_summary=packet_summary,
            findings=[*traffic_findings, *device_findings],
            selected_hosts=report.selected_hosts,
            scan_coverage=report.scan_coverage,
            wifi_networks=report.wifi_networks,
            selected_wifi=selected_wifi,
        )
        report.write(
            "Terminal intelligence overview rendered: "
            f"{overview_stats['hosts']} hosts; "
            f"{overview_stats['open_services']} open services; "
            f"{overview_stats['findings']} findings."
        )
    except Exception as exc:
        report.write(f"Terminal overview render error: {type(exc).__name__}: {exc}")
    if store is not None:
        try:
            counts = store.counts()
            report.section("SQLITE EVIDENCE ARCHIVE SUMMARY")
            for key, value in counts.items():
                report.write(f"{key}: {value}")
            report.write(f"Находок текущего запуска: {len(store.findings(run_tag))}")
            store.finish_assessment(run_tag, "completed")
            store.checkpoint()
            report.write(f"Persistent local archive: {store.path}")
        except Exception as exc:
            report.write(f"SQLite finalization error: {type(exc).__name__}: {exc}")
    return 0
