"""Streaming PCAPNG indexing into the local SQLite evidence archive."""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from .database import Store
from .intelligence import PacketAccumulator
from .packet import FIELDS, classify_packet, parse_tshark_line


def index_capture(
    pcap: Path,
    store: Store,
    report,
    *,
    tls_keylog: Path | None = None,
    batch_size: int = 1000,
) -> tuple[int, dict]:
    """Read every frame once, persist packet metadata in bounded batches.

    The original PCAPNG remains the raw evidence. SQLite stores metadata only;
    packet payloads and credentials are not copied into the database.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    command = ["tshark", "-n", "-r", str(pcap)]
    if tls_keylog is not None:
        if not tls_keylog.is_file():
            raise ValueError("TLS key log must be an existing regular file")
        command.extend(["-o", f"tls.keylog_file:{tls_keylog}"])
    command.extend([
        "-T", "fields", "-E", "separator=/t", "-E", "quote=d",
        "-E", "occurrence=a",
    ])
    for field in FIELDS:
        command.extend(["-e", field])

    report.section("STREAMING PCAPNG INDEX — SQLITE")
    report.write(f"Indexing metadata from: {pcap.name}")
    report.write(f"TLS key log supplied: {'yes' if tls_keylog else 'no'}")
    report.write("$ " + " ".join(
        "tshark -o tls.keylog_file:[provided]" if item.startswith("tls.keylog_file:") else item
        for item in command
    ))
    accumulator = PacketAccumulator()
    stored = 0
    batch: list[dict] = []

    with tempfile.TemporaryFile(mode="w+b") as stderr_file:
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                stdin=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError as exc:
            report.write(f"PCAPNG indexing could not start: {type(exc).__name__}: {exc}")
            return 127, accumulator.summary()

        assert process.stdout is not None
        for raw_line in iter(process.stdout.readline, b""):
            row = parse_tshark_line(raw_line.decode("utf-8", "replace").rstrip("\r\n"),
                                    source_file=pcap.name)
            if row is None:
                continue
            row["category"] = classify_packet(row)
            accumulator.add(row)
            batch.append(row)
            if len(batch) >= batch_size:
                store.packet_many(batch)
                store.observe_arp_devices(batch)
                stored += len(batch)
                batch.clear()
        rc = process.wait()
        process.stdout.close()
        stderr_file.seek(0)
        stderr = stderr_file.read().decode("utf-8", "replace")

    if batch:
        store.packet_many(batch)
        store.observe_arp_devices(batch)
        stored += len(batch)
    summary = accumulator.summary()
    report.write(f"TShark indexing exit code: {rc}")
    report.write(f"Packets written to SQLite: {stored}")
    report.write(f"Bytes represented by packet metadata: {summary['bytes']}")
    if stderr.strip():
        report.write("TShark indexing diagnostics:")
        report.write(stderr[-8000:])
    return rc, summary
