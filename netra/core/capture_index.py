"""Streaming PCAPNG indexing into the local SQLite evidence archive."""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from .database import Store
from .decryption import redact_tshark_command, tshark_decryption_options
from .intelligence import PacketAccumulator
from .packet import FIELDS, classify_packet, parse_tshark_line
from .explain import explain_packet


def index_capture(
    pcap: Path,
    store: Store | None,
    report,
    *,
    tls_keylog: Path | None = None,
    wifi_credentials: tuple[str, str] | None = None,
    batch_size: int = 1000,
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
