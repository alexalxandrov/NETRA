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

from .database import Store
from .decryption import redact_tshark_command, tshark_decryption_options
from .intelligence import PacketAccumulator
from .packet import FIELDS, classify_packet, parse_tshark_line
from .explain import explain_packet, summarize_packet_activity


def index_capture(
    pcap: Path,
    store: Store | None,
    report,
    *,
    tls_keylog: Path | None = None,
    wifi_credentials: tuple[str, str] | None = None,
    batch_size: int = 1000,
    wifi_bssid: str | None = None,
) -> tuple[int, dict]:
    """Read every frame once, persist packet metadata in bounded batches.

    The original PCAPNG remains the raw evidence. SQLite stores metadata only;
    packet payloads and credentials are not copied into the database.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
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
    for field in FIELDS:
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
        try:
            assert process.stdout is not None
            for raw_line in iter(process.stdout.readline, b""):
                row = parse_tshark_line(
                    raw_line.decode("utf-8", "replace").rstrip("\r\n"),
                    source_file=pcap.name,
                )
                if row is None:
                    continue
                row["category"] = classify_packet(row)
                activity = summarize_packet_activity(row)
                if activity:
                    activity_counts[activity] += 1
                accumulator.add(row)
                batch.append(row)
                if getattr(report, "packet_detail", False):
                    detail_batch.append(explain_packet(row))
                if len(detail_batch) >= 250:
                    report.write_raw("\n".join(detail_batch) + "\n")
                    detail_batch.clear()
                if len(batch) >= batch_size:
                    if store is not None:
                        store.packet_many(batch)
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

        stderr_file.seek(0)
        stderr = stderr_file.read().decode("utf-8", "replace")

    if batch:
        if store is not None:
            store.packet_many(batch)
            store.observe_arp_devices(batch)
        stored += len(batch)
    if detail_batch:
        report.write_raw("\n".join(detail_batch) + "\n")
        detail_batch.clear()
    summary = accumulator.summary()
    summary["application_activities"] = activity_counts.most_common(12)
    report.section("APPLICATION ACTIVITY / ЧТО ДЕЛАЛИ УСТРОЙСТВА")
    if wifi_bssid:
        report.write(f"Фильтр Wi-Fi BSSID: {wifi_bssid.lower()}")
    if activity_counts:
        report.write(
            f"Извлечено описаний действий: {sum(activity_counts.values()):,}; "
            f"уникальных типов/событий: {len(activity_counts):,}."
        )
        for activity, count in activity_counts.most_common(300):
            report.write(f"[{count:,} раз] {activity}")
        if len(activity_counts) > 300:
            report.write(
                f"Ограничение отчёта: показаны первые 300 из {len(activity_counts)} "
                "уникальных описаний; остальная статистика осталась в сводке."
            )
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
