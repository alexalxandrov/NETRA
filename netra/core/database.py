from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class Store:
    """Local SQLite archive. Batch writes keep packet capture responsive."""
    def __init__(self, path: str | None = None):
        if path is None:
            base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
            base = base / "netra"
            base.mkdir(parents=True, exist_ok=True)
            base = base / "netra.sqlite3"
        else:
            base = Path(path)
            base.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(base)
        self._init()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000")
        db.execute("PRAGMA foreign_keys=ON")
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
                mac TEXT, hostname TEXT, vendor TEXT, os_guess TEXT, first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'passive'
            );
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY, ts TEXT NOT NULL, number INTEGER,
                src TEXT, dst TEXT, protocol TEXT, length INTEGER,
                info TEXT, source_file TEXT, src_port INTEGER, dst_port INTEGER
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL,
                protocol TEXT NOT NULL, src_port INTEGER NOT NULL DEFAULT -1, dst_port INTEGER NOT NULL DEFAULT -1,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                packets INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
                UNIQUE(src,dst,protocol,src_port,dst_port)
            );
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY, address TEXT NOT NULL, protocol TEXT NOT NULL,
                port INTEGER NOT NULL, state TEXT NOT NULL, name TEXT, product TEXT,
                version TEXT, extra TEXT, tunnel TEXT, first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'nmap',
                UNIQUE(address,protocol,port)
            );
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY, target TEXT NOT NULL, kind TEXT NOT NULL,
                started_at TEXT NOT NULL, completed_at TEXT NOT NULL,
                exit_code INTEGER NOT NULL, hosts_up INTEGER NOT NULL DEFAULT 0,
                services_found INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS networks (
                id INTEGER PRIMARY KEY, bssid TEXT NOT NULL UNIQUE, ssid TEXT,
                channel INTEGER, frequency INTEGER, signal INTEGER, security TEXT,
                in_use INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'nmcli-cache'
            );
            CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts);
            CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src);
            CREATE INDEX IF NOT EXISTS idx_packets_dst ON packets(dst);
            CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions(last_seen);
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
            """)
            # Forward-compatible migration for databases created by early NETRA builds.
            packet_columns = {row["name"] for row in db.execute("PRAGMA table_info(packets)")}
            if "src_port" not in packet_columns:
                db.execute("ALTER TABLE packets ADD COLUMN src_port INTEGER")
            if "dst_port" not in packet_columns:
                db.execute("ALTER TABLE packets ADD COLUMN dst_port INTEGER")
            device_columns = {row["name"] for row in db.execute("PRAGMA table_info(devices)")}
            if "os_guess" not in device_columns:
                db.execute("ALTER TABLE devices ADD COLUMN os_guess TEXT")

    def event(self, kind: str, summary: str, severity: str = "info", details: str = "{}"):
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("INSERT INTO events(ts,kind,severity,summary,details) VALUES(?,?,?,?,?)",
                       (now, kind, severity, summary, details))

    def packet(self, row: dict):
        self.packet_many([row])

    def packet_many(self, rows: list[dict]):
        if not rows:
            return
        now = datetime.now(timezone.utc).isoformat()
        packets = []
        devices = {}
        sessions = {}
        for row in rows:
            stamp = row.get("time") or now
            src, dst = row.get("src", ""), row.get("dst", "")
            protocol = row.get("protocol", "UNKNOWN")
            length = max(0, int(row.get("length") or 0))
            sp = row.get("src_port") if row.get("src_port") is not None else -1
            dp = row.get("dst_port") if row.get("dst_port") is not None else -1
            packets.append((stamp, row.get("number"), src, dst, protocol, length,
                            row.get("info", ""), row.get("source_file", ""), sp, dp))
            for address, mac in ((src, row.get("src_mac", "")), (dst, row.get("dst_mac", ""))):
                if address:
                    old = devices.get(address, "")
                    devices[address] = mac or old
            if src and dst:
                key = (src, dst, protocol, sp, dp)
                state = sessions.setdefault(key, [stamp, stamp, 0, 0])
                state[0] = min(state[0], stamp)
                state[1] = max(state[1], stamp)
                state[2] += 1
                state[3] += length
        with self.connect() as db:
            db.executemany("""INSERT INTO packets
                (ts,number,src,dst,protocol,length,info,source_file,src_port,dst_port)
                VALUES(?,?,?,?,?,?,?,?,?,?)""", packets)
            db.executemany("""INSERT INTO devices(address,mac,first_seen,last_seen,source)
                VALUES(?,?,?,?, 'passive') ON CONFLICT(address) DO UPDATE SET
                mac=CASE WHEN excluded.mac='' THEN devices.mac ELSE excluded.mac END,
                last_seen=excluded.last_seen""",
                [(addr, mac, now, now) for addr, mac in devices.items()])
            db.executemany("""INSERT INTO sessions
                (src,dst,protocol,src_port,dst_port,first_seen,last_seen,packets,bytes)
                VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(src,dst,protocol,src_port,dst_port) DO UPDATE SET
                first_seen=MIN(sessions.first_seen,excluded.first_seen),
                last_seen=MAX(sessions.last_seen,excluded.last_seen),
                packets=sessions.packets+excluded.packets,
                bytes=sessions.bytes+excluded.bytes""",
                [(key[0], key[1], key[2], key[3], key[4], *state) for key, state in sessions.items()])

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
                "sessions": db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0],
                "networks": db.execute("SELECT COUNT(*) FROM networks").fetchone()[0],
            }

    def recent_packets(self, limit: int = 500):
        with self.connect() as db:
            return db.execute("SELECT * FROM packets ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def devices(self):
        with self.connect() as db:
            return db.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()

    def sessions(self, limit: int = 500):
        with self.connect() as db:
            return db.execute("SELECT * FROM sessions ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()

    def record_nmap_results(self, target: str, kind: str, hosts: list[dict],
                            exit_code: int, started_at: str):
        completed = datetime.now(timezone.utc).isoformat()
        service_count = sum(len(host.get("services", [])) for host in hosts)
        with self.connect() as db:
            db.execute("""INSERT INTO scan_runs
                (target,kind,started_at,completed_at,exit_code,hosts_up,services_found)
                VALUES(?,?,?,?,?,?,?)""",
                (target, kind, started_at, completed, exit_code, len(hosts), service_count))
            for host in hosts:
                address = host["address"]
                db.execute("""INSERT INTO devices
                    (address,mac,hostname,vendor,os_guess,first_seen,last_seen,source)
                    VALUES(?,?,?,?,?,?,?,'nmap')
                    ON CONFLICT(address) DO UPDATE SET
                    mac=CASE WHEN excluded.mac='' THEN devices.mac ELSE excluded.mac END,
                    hostname=CASE WHEN excluded.hostname='' THEN devices.hostname ELSE excluded.hostname END,
                    vendor=CASE WHEN excluded.vendor='' THEN devices.vendor ELSE excluded.vendor END,
                    os_guess=CASE WHEN excluded.os_guess='' THEN devices.os_guess ELSE excluded.os_guess END,
                    last_seen=excluded.last_seen,
                    source=CASE WHEN devices.source='passive' THEN 'passive+nmap' ELSE devices.source END""",
                    (address, host.get("mac", ""), host.get("hostname", ""),
                     host.get("vendor", ""), host.get("os_guess", ""), completed, completed))
                for service in host.get("services", []):
                    db.execute("""INSERT INTO services
                        (address,protocol,port,state,name,product,version,extra,tunnel,first_seen,last_seen,source)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,'nmap')
                        ON CONFLICT(address,protocol,port) DO UPDATE SET
                        state=excluded.state,name=excluded.name,product=excluded.product,
                        version=excluded.version,extra=excluded.extra,tunnel=excluded.tunnel,
                        last_seen=excluded.last_seen""",
                        (address, service["protocol"], service["port"], service["state"],
                         service.get("name", ""), service.get("product", ""),
                         service.get("version", ""), service.get("extra", ""),
                         service.get("tunnel", ""), completed, completed))
            db.execute("""INSERT INTO events(ts,kind,severity,summary,details)
                VALUES(?,?,?,?,?)""",
                (completed, "scan", "info",
                 f"Nmap {kind} completed: {len(hosts)} hosts, {service_count} services",
                 target))
        return {"hosts": len(hosts), "services": service_count}

    def services(self, limit: int = 2000):
        with self.connect() as db:
            return db.execute("""SELECT * FROM services
                ORDER BY address,port LIMIT ?""", (limit,)).fetchall()

    def scan_runs(self, limit: int = 100):
        with self.connect() as db:
            return db.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def observe_networks(self, rows: list[dict]):
        if not rows:
            return
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.executemany("""INSERT INTO networks
                (bssid,ssid,channel,frequency,signal,security,in_use,first_seen,last_seen,source)
                VALUES(?,?,?,?,?,?,?,?,?,'nmcli-cache')
                ON CONFLICT(bssid) DO UPDATE SET
                ssid=excluded.ssid,channel=excluded.channel,frequency=excluded.frequency,
                signal=excluded.signal,security=excluded.security,in_use=excluded.in_use,
                last_seen=excluded.last_seen""",
                [(row["bssid"],row.get("ssid",""),row.get("channel"),row.get("frequency"),
                  row.get("signal"),row.get("security",""),int(bool(row.get("in_use"))),now,now)
                 for row in rows])

    def networks(self, limit: int = 1000):
        with self.connect() as db:
            return db.execute("SELECT * FROM networks ORDER BY in_use DESC,last_seen DESC LIMIT ?",
                              (limit,)).fetchall()

    def events(self, limit: int = 100):
        with self.connect() as db:
            return db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def checkpoint(self):
        with self.connect() as db:
            db.execute("PRAGMA wal_checkpoint(FULL)")
