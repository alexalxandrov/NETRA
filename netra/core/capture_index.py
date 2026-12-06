"""Streaming PCAPNG indexing into the local SQLite evidence archive."""
from __future__ import annotations

import os
import re
from collections import Counter
import signal
import subprocess
import tempfile
import time
from pathlib import Path
import sys

from .database import Store
from .decryption import redact_tshark_command, tshark_decryption_options
from .intelligence import PacketAccumulator
from .packet import FIELDS, get_supported_tshark_fields, classify_packet, parse_tshark_line
from .explain import explain_packet, summarize_packet_activity


def _capture_frame_count(pcap: Path) -> int | None:
    """Ask capinfos for the expected frame count so the index stage can show percent."""
    try:
        result = subprocess.run(
            ["capinfos", "-c", str(pcap)], capture_output=True,
            text=True, errors="replace", timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"Number of packets:\s*([0-9,]+)", result.stdout)
    if not match:
        match = re.search(r"([0-9,]+)\s+packets", result.stdout, re.IGNORECASE)
    try:
        return int(match.group(1).replace(",", "")) if match else None
    except ValueError:
        return None


def index_capture(
    pcap: Path,
    store: Store | None,
    report,
    *,
    tls_keylog: Path | None = None,
    wifi_credentials: tuple[str, str] | None = None,
    batch_size: int = 1000,
    wifi_bssid: str | None = None,
    run_tag: str | None = None,
) -> tuple[int, dict]:
    """Read every frame once, persist packet metadata in bounded batches.

    The original PCAPNG remains the raw evidence. SQLite stores metadata only;
    packet payloads and credentials are not copied into the database.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    field_order = get_supported_tshark_fields()
    command = [
        "tshark", "-n", *tshark_decryption_options(tls_keylog, wifi_credentials),
        "-r", str(pcap),
    ]
    command.extend([
        "-T", "fields", "-E", "separator=/t", "-E", "quote=d",
        "-E", "occurrence=a",
    ])
    if wifi_bssid is not None:
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", wifi_bssid):
            raise ValueError("Invalid Wi-Fi BSSID filter")
        command.extend(["-Y", f"wlan.bssid == {wifi_bssid.lower()}"])
    for field in field_order:
        command.extend(["-e", field])

    report.section("STREAMING PCAPNG INDEX — SQLITE")
    report.write(f"Indexing metadata from: {pcap.name}")
    report.write(f"TLS key log supplied: {'yes' if tls_keylog else 'no'}")
    report.write(f"WPA/WPA2 key supplied: {'yes' if wifi_credentials else 'no'}")
    safe_command = redact_tshark_command(command)
    if tls_keylog is not None:
        safe_command = [
            "tls.keylog_file:[provided]" if item == f"tls.keylog_file:{tls_keylog}" else item
            for item in safe_command
        ]
    report.write("$ " + " ".join(safe_command))
    accumulator = PacketAccumulator()
    stored = 0
    batch: list[dict] = []
    detail_batch: list[str] = []
    activity_counts: Counter[str] = Counter()
    activity_samples: list[dict] = []
    mac_counts: Counter[str] = Counter()
    wifi_observations: dict[str, dict] = {}
    hardware_facts: dict[str, set[str]] = {}

    with tempfile.TemporaryFile(mode="w+b") as stderr_file:
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                stdin=subprocess.DEVNULL,
                bufsize=0,
                env=getattr(report, "child_env", None),
                start_new_session=True,
            )
        except OSError as exc:
            report.write(f"PCAPNG indexing could not start: {type(exc).__name__}: {exc}")
            return 127, accumulator.summary()

        interrupted = False
        started = time.monotonic()
        last_progress = started
        total_frames = _capture_frame_count(pcap)
        try:
            assert process.stdout is not None
            for raw_line in iter(process.stdout.readline, b""):
                row = parse_tshark_line(
                    raw_line.decode("utf-8", "replace").rstrip("\r\n"),
                    source_file=pcap.name,
                    fields=field_order,
                )
                if row is None:
                    continue
                row["category"] = classify_packet(row)
                activity = summarize_packet_activity(row)
                row["activity"] = activity or ""
                if activity:
                    activity_counts[activity] += 1
                    if len(activity_samples) < 300:
                        activity_samples.append({
                            "frame": row.get("number"), "time": row.get("time"),
                            "source": row.get("src") or row.get("src_mac") or "",
                            "destination": row.get("dst") or row.get("dst_mac") or "",
                            "protocol": row.get("protocol") or "UNKNOWN",
                            "activity": activity,
                        })
                for mac in (row.get("src_mac"), row.get("dst_mac"), row.get("wlan_bssid")):
                    if mac and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", str(mac)):
                        mac_counts[str(mac).lower()] += 1
                bssid = str(row.get("wlan_bssid") or "").lower()
                if bssid and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", bssid):
                    ap = wifi_observations.setdefault(bssid, {
                        "bssid": bssid, "ssid": row.get("wlan_ssid") or "",
                        "channel": int(row["wlan_channel"]) if str(row.get("wlan_channel") or "").isdigit() else None,
                        "frequency": int(row["wifi_frequency"]) if str(row.get("wifi_frequency") or "").isdigit() else None,
                        "signal_dbm": int(row["wifi_signal"]) if str(row.get("wifi_signal") or "").lstrip("-").isdigit() else None,
                        "security": "UNKNOWN", "clients": [], "captured_frames": 0,
                    })
                    ap["captured_frames"] += 1
                    if not ap.get("ssid") and row.get("wlan_ssid"):
                        ap["ssid"] = row["wlan_ssid"]
                actor = str(row.get("src_mac") or row.get("src") or "")
                fact_fields = (
                    "dhcp_hostnames", "dhcp_vendor_classes", "dhcp_domains",
                    "lldp_system_names", "lldp_system_descriptions",
                    "cdp_device_ids", "cdp_platforms", "cdp_software_versions",
                    "ssdp_servers", "http_servers", "snmp_names", "snmp_oids",
                    "snmp_strings", "mqtt_client_ids", "ssh_versions", "tls_names",
                )
                facts = hardware_facts.setdefault(actor, set()) if actor else set()
                for fact_name in fact_fields:
                    for fact_value in row.get(fact_name, []) or []:
                        if fact_value:
                            facts.add(f"{fact_name}={str(fact_value)[:160]}")
                accumulator.add(row)
                batch.append(row)
                if getattr(report, "packet_detail", False):
                    detail_batch.append(explain_packet(row))
                if len(detail_batch) >= 250:
                    report.write_raw("\n".join(detail_batch) + "\n")
                    detail_batch.clear()
                if time.monotonic() - last_progress >= 1.0:
                    elapsed = max(time.monotonic() - started, 0.001)
                    if total_frames:
                        progress = min(100.0, accumulator.packet_count * 100.0 / total_frames)
                        label = f"{accumulator.packet_count:,}/{total_frames:,} frames ({progress:.1f}%)"
                    else:
                        label = f"{accumulator.packet_count:,} frames"
                    line = f"[DPI INDEX] {label} | {elapsed:.1f}s | {accumulator.byte_count:,} bytes"
                    if sys.stdout.isatty():
                        print("\r" + line, end="", flush=True)
                    else:
                        print(line, flush=True)
                    last_progress = time.monotonic()
                if len(batch) >= batch_size:
                    if store is not None:
                        store.packet_many(batch, run_tag=run_tag)
                        store.observe_arp_devices(batch)
                    stored += len(batch)
                    batch.clear()
                if accumulator.packet_count and accumulator.packet_count % 50000 == 0:
                    elapsed = max(time.monotonic() - started, 0.001)
                    print(
                        f"[INDEX] {accumulator.packet_count:,} packets parsed; "
                        f"{stored:,} committed; {elapsed:.1f}s"
                    )
            rc = process.wait()
        except KeyboardInterrupt:
            interrupted = True
            report.write("Operator interrupted offline index; stopping TShark and preserving completed batches.")
            try:
                os.killpg(process.pid, signal.SIGINT)
                process.wait(timeout=20)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
            rc = 130
        except Exception:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
            raise
        finally:
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()

        if sys.stdout.isatty():
            print("\r[DPI INDEX] Завершено" + " " * 32, flush=True)
        stderr_file.seek(0)
        stderr = stderr_file.read().decode("utf-8", "replace")

    if batch:
        if store is not None:
            store.packet_many(batch, run_tag=run_tag)
            store.observe_arp_devices(batch)
        stored += len(batch)
    if detail_batch:
        report.write_raw("\n".join(detail_batch) + "\n")
        detail_batch.clear()
    summary = accumulator.summary()
    summary["application_activities"] = activity_counts.most_common(20)
    summary["activity_samples"] = activity_samples
    summary["hardware_observations"] = [
        {"entity": entity, "facts": sorted(facts)[:40]}
        for entity, facts in hardware_facts.items() if facts
    ][:2000]
    summary["mac_observations"] = [
        {"mac": mac, "frames": count} for mac, count in mac_counts.most_common(2000)
    ]
    summary["wifi_networks_from_capture"] = list(wifi_observations.values())
    summary["run_tag"] = run_tag or ""
    report.section("APPLICATION ACTIVITY / ЧТО ДЕЛАЛИ УСТРОЙСТВА")
    if wifi_bssid:
        report.write(f"Фильтр Wi-Fi BSSID: {wifi_bssid.lower()}")
    if activity_counts:
        report.write(
            f"Извлечено описаний действий: {sum(activity_counts.values()):,}; "
            f"уникальных типов/событий: {len(activity_counts):,}."
        )
        for activity, count in activity_counts.most_common(20):
            report.write(f"[{count:,} раз] {activity}")
        if len(activity_counts) > 20:
            report.write(f"В report.txt показаны 20 наиболее частых действий из {len(activity_counts)} типов; полный перечень доступен в локальном архиве и diagnostics.log.")
    else:
        report.write(
            "В захвате нет распознанных прикладных действий (например HTTP/DNS/SSDP/SMB). "
            "Возможны шифрование WPA/TLS/QUIC, отсутствие нужного handshake, "
            "недостаточный захват или неизвестный dissector."
        )
    report.write(f"TShark indexing exit code: {rc}")
    if interrupted:
        report.write("Индексация прервана оператором; в SQLite сохранена обработанная часть захвата.")
    if store is not None:
        report.write(f"Packets written to SQLite: {stored}")
    else:
        report.write(f"Пакетов проанализировано без SQLite: {stored}")
    report.write(f"Bytes represented by packet metadata: {summary['bytes']}")
    if stderr.strip():
        report.write("TShark indexing diagnostics:")
        report.write(stderr[-8000:])
    return rc, summary
