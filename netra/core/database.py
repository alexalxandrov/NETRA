from __future__ import annotations

import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from PySide6.QtCore import QStandardPaths


class Store:
    def __init__(self, path: str | None = None):
        base = Path(path) if path else Path(QStandardPaths.writableLocation(
            QStandardPaths.StandardLocation.AppDataLocation
        ) or Path.home() / ".local/share/netra")
        if path is None:
            base.mkdir(parents=True, exist_ok=True)
            base = base / "netra.sqlite3"
        else:
            base.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(base)
        self._init()

    def connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        return db

    def _init(self):
        with self.connect() as db:
            db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'info', summary TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY, address TEXT NOT NULL UNIQUE,
                mac TEXT, hostname TEXT, vendor TEXT, first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'passive'
            );
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY, ts TEXT NOT NULL, number INTEGER,
                src TEXT, dst TEXT, protocol TEXT, length INTEGER,
                info TEXT, source_file TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts);
            CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src);
            CREATE INDEX IF NOT EXISTS idx_packets_dst ON packets(dst);
            """)

    def event(self, kind: str, summary: str, severity: str = "info", details: str = "{}"):
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("INSERT INTO events(ts,kind,severity,summary,details) VALUES(?,?,?,?,?)",
                       (now, kind, severity, summary, details))

    def packet(self, row: dict):
        with self.connect() as db:
            db.execute("""INSERT INTO packets(ts,number,src,dst,protocol,length,info,source_file)
                VALUES(?,?,?,?,?,?,?,?)""",
                (row.get("time", ""), row.get("number"), row.get("src", ""),
                 row.get("dst", ""), row.get("protocol", ""), row.get("length", 0),
                 row.get("info", ""), row.get("source_file", "")))

    def device(self, address: str, mac: str = "", source: str = "passive"):
        if not address:
            return
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("""INSERT INTO devices(address,mac,first_seen,last_seen,source)
                VALUES(?,?,?,?,?) ON CONFLICT(address) DO UPDATE SET
                mac=CASE WHEN excluded.mac='' THEN devices.mac ELSE excluded.mac END,
                last_seen=excluded.last_seen""", (address, mac, now, now, source))

    def counts(self) -> dict:
        with self.connect() as db:
            return {
                "packets": db.execute("SELECT COUNT(*) FROM packets").fetchone()[0],
                "devices": db.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
                "events": db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            }

    def recent_packets(self, limit: int = 500):
        with self.connect() as db:
            return db.execute("SELECT * FROM packets ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def devices(self):
        with self.connect() as db:
            return db.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()

    def events(self, limit: int = 100):
        with self.connect() as db:
            return db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def checkpoint(self):
        with self.connect() as db:
            db.execute("PRAGMA wal_checkpoint(FULL)")
