from __future__ import annotations

import ipaddress
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class Store:
    """Local SQLite archive. Batch writes keep packet capture responsive."""
    def __init__(self, path: str | None = None):
        if path is None:
            base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
            base = base / "netra"
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(base, 0o700)
            base = base / "netra.sqlite3"
        else:
            base = Path(path)
            base.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(base)
        self._init()
        os.chmod(self.path, 0o600)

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
                info TEXT, source_file TEXT, src_port INTEGER, dst_port INTEGER,
                dns_names TEXT NOT NULL DEFAULT '[]', tls_names TEXT NOT NULL DEFAULT '[]',
                category TEXT NOT NULL DEFAULT '',
                run_tag TEXT NOT NULL DEFAULT '',
                src_mac TEXT NOT NULL DEFAULT '',
                dst_mac TEXT NOT NULL DEFAULT '',
                wlan_bssid TEXT NOT NULL DEFAULT '',
                protocol_stack TEXT NOT NULL DEFAULT '',
                activity TEXT NOT NULL DEFAULT '',
                decoded_fields TEXT NOT NULL DEFAULT '{}',
                wlan_ssid TEXT NOT NULL DEFAULT ''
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
                services_found INTEGER NOT NULL DEFAULT 0,
                run_tag TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS networks (
                id INTEGER PRIMARY KEY, bssid TEXT NOT NULL UNIQUE, ssid TEXT,
                channel INTEGER, frequency INTEGER, signal INTEGER, security TEXT,
                in_use INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'nmcli-cache',
                vendor TEXT NOT NULL DEFAULT '',
                run_tag TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS network_observations (
                run_tag TEXT NOT NULL, bssid TEXT NOT NULL, ssid TEXT,
                channel INTEGER, frequency INTEGER, signal INTEGER, security TEXT,
                vendor TEXT NOT NULL DEFAULT '', clients TEXT NOT NULL DEFAULT '[]',
                captured_frames INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'pcapng',
                PRIMARY KEY(run_tag,bssid)
            );
            CREATE TABLE IF NOT EXISTS mac_observations (
                run_tag TEXT NOT NULL, mac TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT '',
                frames INTEGER NOT NULL DEFAULT 0, role TEXT NOT NULL DEFAULT 'observed',
                source TEXT NOT NULL DEFAULT 'pcapng',
                PRIMARY KEY(run_tag,mac,role)
            );
            CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts);
            CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src);
            CREATE INDEX IF NOT EXISTS idx_packets_dst ON packets(dst);
            CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions(last_seen);
            CREATE TABLE IF NOT EXISTS assessments (
                run_tag TEXT PRIMARY KEY, started_at TEXT NOT NULL,
                completed_at TEXT, interface TEXT NOT NULL DEFAULT '',
                scopes TEXT NOT NULL DEFAULT '[]', capture_path TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'running'
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY, run_tag TEXT NOT NULL,
                ts TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL, severity TEXT NOT NULL,
                title TEXT NOT NULL, confidence TEXT NOT NULL,
                evidence TEXT NOT NULL, recommendation TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_tag);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
            """)
            # Forward-compatible migration for databases created by early NETRA builds.
            packet_columns = {row["name"] for row in db.execute("PRAGMA table_info(packets)")}
            if "src_port" not in packet_columns:
                db.execute("ALTER TABLE packets ADD COLUMN src_port INTEGER")
            if "dst_port" not in packet_columns:
                db.execute("ALTER TABLE packets ADD COLUMN dst_port INTEGER")
            for column, declaration in (
                ("run_tag", "TEXT NOT NULL DEFAULT ''"),
                ("src_mac", "TEXT NOT NULL DEFAULT ''"),
                ("dst_mac", "TEXT NOT NULL DEFAULT ''"),
                ("wlan_bssid", "TEXT NOT NULL DEFAULT ''"),
            ):
                if column not in packet_columns:
                    db.execute(f"ALTER TABLE packets ADD COLUMN {column} {declaration}")
            for column, declaration in (
                ("dns_names", "TEXT NOT NULL DEFAULT '[]'"),
                ("tls_names", "TEXT NOT NULL DEFAULT '[]'"),
                ("category", "TEXT NOT NULL DEFAULT ''"),
                ("protocol_stack", "TEXT NOT NULL DEFAULT ''"),
                ("activity", "TEXT NOT NULL DEFAULT ''"),
                ("decoded_fields", "TEXT NOT NULL DEFAULT '{}'"),
                ("wlan_ssid", "TEXT NOT NULL DEFAULT ''"),
            ):
                if column not in packet_columns:
                    db.execute(f"ALTER TABLE packets ADD COLUMN {column} {declaration}")
            scan_columns = {row["name"] for row in db.execute("PRAGMA table_info(scan_runs)")}
            if "run_tag" not in scan_columns:
                db.execute("ALTER TABLE scan_runs ADD COLUMN run_tag TEXT NOT NULL DEFAULT ''")
            db.execute("CREATE INDEX IF NOT EXISTS idx_scan_runs_run_tag ON scan_runs(run_tag)")
            network_columns = {row["name"] for row in db.execute("PRAGMA table_info(networks)")}
            for column, declaration in (
                ("vendor", "TEXT NOT NULL DEFAULT ''"),
                ("run_tag", "TEXT NOT NULL DEFAULT ''"),
            ):
                if column not in network_columns:
                    db.execute(f"ALTER TABLE networks ADD COLUMN {column} {declaration}")
            db.execute("CREATE INDEX IF NOT EXISTS idx_packets_run_tag ON packets(run_tag)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_network_observations_run ON network_observations(run_tag)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_mac_observations_run ON mac_observations(run_tag)")
            device_columns = {row["name"] for row in db.execute("PRAGMA table_info(devices)")}
            if "os_guess" not in device_columns:
                db.execute("ALTER TABLE devices ADD COLUMN os_guess TEXT")

    def start_assessment(self, run_tag: str, interface: str, scopes: list[str], capture_path: str):
        import json
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO assessments
                   (run_tag,started_at,completed_at,interface,scopes,capture_path,status)
                   VALUES(?,?,NULL,?,?,?,'running')""",
                (run_tag, now, interface, json.dumps(scopes), capture_path),
            )

    def finish_assessment(self, run_tag: str, status: str = "completed"):
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute(
                "UPDATE assessments SET completed_at=?,status=? WHERE run_tag=?",
                (now, status, run_tag),
            )

    def record_finding(self, run_tag: str, subject: str, finding: dict):
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute(
                """INSERT INTO findings
                   (run_tag,ts,subject,category,severity,title,confidence,evidence,recommendation)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (run_tag, now, subject, finding.get("category", "general"),
                 finding.get("severity", "info"), finding.get("title", ""),
                 finding.get("confidence", ""), finding.get("evidence", ""),
                 finding.get("recommendation", "")),
            )

    def findings(self, run_tag: str | None = None, limit: int = 1000):
        with self.connect() as db:
            if run_tag is None:
                return db.execute(
                    "SELECT * FROM findings ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            return db.execute(
                "SELECT * FROM findings WHERE run_tag=? ORDER BY id", (run_tag,)
            ).fetchall()

    def assessments(self, limit: int = 100):
        with self.connect() as db:
            return db.execute(
                "SELECT * FROM assessments ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()

    def event(self, kind: str, summary: str, severity: str = "info", details: str = "{}"):
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("INSERT INTO events(ts,kind,severity,summary,details) VALUES(?,?,?,?,?)",
                       (now, kind, severity, summary, details))

    def packet(self, row: dict):
        self.packet_many([row])

    def packet_many(self, rows: list[dict], run_tag: str = ""):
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
            import json
            decoded = {}
            sensitive_markers = ("password", "passwd", "cookie", "authorization", "credential", "secret", "token")
            for field_name, field_value in (row.get("decoded_fields") or {}).items():
                if field_value in (None, "") or any(marker in str(field_name).lower() for marker in sensitive_markers):
                    continue
                safe_value = str(field_value)
                if field_name == "http.request.uri":
                    safe_value = safe_value.split("?", 1)[0]
                decoded[str(field_name)] = safe_value[:1000]
            import re
            safe_info = re.sub(r"([?&][^=\s&]+)=([^&\s]+)", r"\1=[REDACTED]", str(row.get("info") or ""))
            packets.append((
                stamp, row.get("number"), src, dst, protocol, length,
                safe_info[:1000], row.get("source_file", ""), sp, dp,
                json.dumps(row.get("dns_names", []), ensure_ascii=False),
                json.dumps(row.get("tls_names", []), ensure_ascii=False),
                row.get("category", ""), run_tag,
                row.get("src_mac", ""), row.get("dst_mac", ""),
                row.get("wlan_bssid", ""), row.get("protocol_stack", ""),
                row.get("activity", ""), json.dumps(decoded, ensure_ascii=False),
                row.get("wlan_ssid", ""),
            ))
            for address in (src, dst):
                if not address:
                    continue
                try:
                    ipaddress.ip_address(address)
                except ValueError:
                    # Ethernet MACs are not separate IP inventory entries.
                    continue
                # The Ethernet next hop can be the gateway, not the IP endpoint.
                # Learn IP/MAC pairs only from explicit ARP observations below.
                devices.setdefault(address, "")
            if src and dst:
                key = (src, dst, protocol, sp, dp)
                state = sessions.setdefault(key, [stamp, stamp, 0, 0])
                state[0] = min(state[0], stamp)
                state[1] = max(state[1], stamp)
                state[2] += 1
                state[3] += length
        with self.connect() as db:
            db.executemany("""INSERT INTO packets
                (ts,number,src,dst,protocol,length,info,source_file,src_port,dst_port,
                 dns_names,tls_names,category,run_tag,src_mac,dst_mac,wlan_bssid,
                 protocol_stack,activity,decoded_fields,wlan_ssid)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", packets)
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

    def observe_arp_devices(self, rows: list[dict]) -> int:
        """Learn IPv4/MAC pairs passively from captured ARP packets only."""
        observations = {}
        for row in rows:
            for ip_key, mac_key in (("arp_src_ip", "arp_src_mac"),
                                    ("arp_dst_ip", "arp_dst_mac")):
                ip_text = str(row.get(ip_key) or "").strip()
                mac_text = str(row.get(mac_key) or "").strip().lower()
                if not ip_text or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac_text):
                    continue
                try:
                    address = ipaddress.ip_address(ip_text)
                except ValueError:
                    continue
                if address.version != 4 or address.is_unspecified or address.is_multicast or address.is_loopback:
                    continue
                first_octet = int(mac_text.split(":", 1)[0], 16)
                if first_octet & 1 or mac_text == "00:00:00:00:00:00":
                    continue
                observations[str(address)] = mac_text
        if not observations:
            return 0

        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            placeholders = ",".join("?" for _ in observations)
            existing = {
                row["address"]: row["mac"]
                for row in db.execute(
                    f"SELECT address,mac FROM devices WHERE address IN ({placeholders})",
                    tuple(observations),
                )
            }
            newly_identified = sum(
                1 for address, mac in observations.items()
                if address not in existing or (existing[address] or "").lower() != mac
            )
            db.executemany(
                """INSERT INTO devices(address,mac,first_seen,last_seen,source)
                   VALUES(?,?,?,?,'passive-arp')
                   ON CONFLICT(address) DO UPDATE SET
                   mac=excluded.mac,last_seen=excluded.last_seen,
                   source=CASE WHEN devices.source LIKE '%nmap%' THEN devices.source
                               ELSE 'passive-arp' END""",
                [(address, mac, now, now) for address, mac in observations.items()],
            )
        return newly_identified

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

    def compare_inventory(self, hosts: list[dict]) -> list[dict]:
        """Compare fresh Nmap observations with the existing local inventory."""
        if not hosts:
            return []
        known_devices = {row["address"] for row in self.devices()}
        known_services = {
            (row["address"], row["protocol"], row["port"]): {
                "state": row["state"], "name": row["name"] or "",
                "product": row["product"] or "", "version": row["version"] or "",
            }
            for row in self.services(limit=100000)
        }
        findings: list[dict] = []
        for host in hosts:
            address = str(host.get("address", ""))
            if not address:
                continue
            if address not in known_devices:
                findings.append({
                    "category": "inventory",
                    "subject": address,
                    "severity": "info",
                    "title": "Обнаружено новое сетевое устройство",
                    "confidence": "Высокая: IP отсутствовал в локальной истории NETRA",
                    "evidence": (
                        f"IP={address}; hostname={host.get('hostname') or 'не определён'}; "
                        f"MAC={host.get('mac') or 'не определён'}"
                    ),
                    "recommendation": "Установить владельца устройства и проверить, ожидается ли его появление в сети.",
                })
            for service in host.get("services", []):
                key = (address, service.get("protocol", "tcp"), int(service.get("port", 0)))
                previous = known_services.get(key)
                current = {
                    "state": service.get("state", ""),
                    "name": service.get("name", "") or "",
                    "product": service.get("product", "") or "",
                    "version": service.get("version", "") or "",
                }
                if current["state"] != "open":
                    if previous is not None and previous["state"] == "open":
                        findings.append({
                            "category": "inventory",
                            "subject": address,
                            "severity": "info",
                            "title": "Служба больше не определяется как открытая",
                            "confidence": "Средняя: результат зависит от охвата, фильтрации и доступности узла во время сканирования",
                            "evidence": (
                                f"{address}:{key[2]}/{key[1]}; раньше=open; "
                                f"сейчас={current['state'] or 'неизвестно'}"
                            ),
                            "recommendation": "Проверить изменение сетевых правил, состояние службы и доступность устройства.",
                        })
                    continue
                if previous is None:
                    findings.append({
                        "category": "inventory",
                        "subject": address,
                        "severity": "medium",
                        "title": "Новая открытая сетевая служба",
                        "confidence": "Высокая: служба не была записана в предыдущей инвентаризации",
                        "evidence": (
                            f"{address}:{key[2]}/{key[1]} {current['name']} "
                            f"{current['product']} {current['version']}".strip()
                        ),
                        "recommendation": "Проверить назначение службы, необходимость доступности и правила межсетевого экрана.",
                    })
                    continue
                if previous["state"] != "open":
                    findings.append({
                        "category": "inventory",
                        "subject": address,
                        "severity": "medium",
                        "title": "Сетевая служба снова стала доступной",
                        "confidence": "Высокая: состояние порта изменилось с не-open на open",
                        "evidence": (
                            f"{address}:{key[2]}/{key[1]}; "
                            f"раньше={previous['state']}; сейчас=open"
                        ),
                        "recommendation": "Проверить, является ли повторное появление службы ожидаемым и разрешённым.",
                    })
                    continue
                changed = [
                    field for field in ("name", "product", "version")
                    if current[field] and current[field] != previous[field]
                ]
                if changed:
                    findings.append({
                        "category": "inventory",
                        "subject": address,
                        "severity": "info",
                        "title": "Изменился fingerprint сетевой службы",
                        "confidence": "Высокая: результат сканирования отличается от сохранённой записи",
                        "evidence": (
                            f"{address}:{key[2]}/{key[1]}; "
                            f"раньше={previous['product']} {previous['version']} "
                            f"({previous['name']}); сейчас={current['product']} "
                            f"{current['version']} ({current['name']})"
                        ),
                        "recommendation": "Проверить, соответствует ли изменение плановому обновлению или перенастройке.",
                    })
        return findings

    def record_nmap_results(self, target: str, kind: str, hosts: list[dict],
                            exit_code: int, started_at: str, run_tag: str = ""):
        completed = datetime.now(timezone.utc).isoformat()
        service_count = sum(len(host.get("services", [])) for host in hosts)
        with self.connect() as db:
            db.execute("""INSERT INTO scan_runs
                (target,kind,started_at,completed_at,exit_code,hosts_up,services_found,run_tag)
                VALUES(?,?,?,?,?,?,?,?)""",
                (target, kind, started_at, completed, exit_code, len(hosts), service_count, run_tag))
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

    def scan_runs_for_run(self, run_tag: str):
        with self.connect() as db:
            return db.execute("SELECT * FROM scan_runs WHERE run_tag=? ORDER BY id", (run_tag,)).fetchall()

    def packets_for_run(self, run_tag: str, limit: int = 100000):
        with self.connect() as db:
            return db.execute(
                "SELECT * FROM packets WHERE run_tag=? ORDER BY id LIMIT ?",
                (run_tag, limit),
            ).fetchall()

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

    def record_networks(self, networks: list[dict], run_tag: str) -> int:
        """Persist both the latest AP inventory and immutable per-run observations."""
        import json
        now = datetime.now(timezone.utc).isoformat()
        saved = 0
        with self.connect() as db:
            for item in networks:
                bssid = str(item.get("bssid") or "").lower()
                if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", bssid):
                    continue
                ssid = str(item.get("ssid") or "")
                channel = item.get("channel")
                frequency = item.get("frequency")
                signal = item.get("signal_dbm", item.get("signal"))
                security = str(item.get("security") or "UNKNOWN")
                vendor = str(item.get("vendor") or "")
                clients = item.get("clients") or []
                clients_json = json.dumps(clients, ensure_ascii=False, default=str)
                captured_frames = int(item.get("captured_frames") or item.get("data_count") or 0)
                db.execute(
                    """INSERT INTO networks
                       (bssid,ssid,channel,frequency,signal,security,in_use,first_seen,last_seen,source,vendor,run_tag)
                       VALUES(?,?,?,?,?,?,0,?,?,?, ?,?)
                       ON CONFLICT(bssid) DO UPDATE SET
                       ssid=CASE WHEN excluded.ssid='' THEN networks.ssid ELSE excluded.ssid END,
                       channel=COALESCE(excluded.channel,networks.channel),
                       frequency=COALESCE(excluded.frequency,networks.frequency),
                       signal=COALESCE(excluded.signal,networks.signal),
                       security=CASE WHEN excluded.security='UNKNOWN' THEN networks.security ELSE excluded.security END,
                       last_seen=excluded.last_seen,
                       source='pcapng',
                       vendor=CASE WHEN excluded.vendor='' THEN networks.vendor ELSE excluded.vendor END,
                       run_tag=excluded.run_tag""",
                    (bssid, ssid, channel, frequency, signal, security, now, now, "pcapng", vendor, run_tag),
                )
                db.execute(
                    """INSERT OR REPLACE INTO network_observations
                       (run_tag,bssid,ssid,channel,frequency,signal,security,vendor,clients,
                        captured_frames,first_seen,source)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,'pcapng')""",
                    (run_tag, bssid, ssid, channel, frequency, signal, security, vendor,
                     clients_json, captured_frames, now),
                )
                saved += 1
        return saved

    def record_mac_observations(self, run_tag: str, observations: list[dict]) -> int:
        """Store per-run MAC observations, including clients that never obtained an IP."""
        now = datetime.now(timezone.utc).isoformat()
        saved = 0
        with self.connect() as db:
            for item in observations:
                mac = str(item.get("mac") or "").lower()
                if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                    continue
                vendor = str(item.get("vendor") or "")
                frames = max(0, int(item.get("frames") or 0))
                role = str(item.get("role") or "observed")
                db.execute(
                    """INSERT INTO mac_observations(run_tag,mac,vendor,frames,role,source)
                       VALUES(?,?,?,?,?,'pcapng')
                       ON CONFLICT(run_tag,mac,role) DO UPDATE SET
                       vendor=excluded.vendor,frames=excluded.frames,source='pcapng'""",
                    (run_tag, mac, vendor, frames, role),
                )
                saved += 1
        return saved

    def network_observations_for_run(self, run_tag: str):
        with self.connect() as db:
            return db.execute(
                "SELECT * FROM network_observations WHERE run_tag=? ORDER BY signal DESC,bssid",
                (run_tag,),
            ).fetchall()

    def mac_observations_for_run(self, run_tag: str):
        with self.connect() as db:
            return db.execute(
                "SELECT * FROM mac_observations WHERE run_tag=? ORDER BY frames DESC,mac",
                (run_tag,),
            ).fetchall()

    def networks(self, limit: int = 1000):
        with self.connect() as db:
            return db.execute("SELECT * FROM networks ORDER BY in_use DESC,last_seen DESC LIMIT ?",
                              (limit,)).fetchall()

    def events(self, limit: int = 100):
        with self.connect() as db:
            return db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def _clear_table(self, table: str) -> int:
        allowed = {"events", "devices", "packets", "sessions", "services", "scan_runs", "networks", "findings", "assessments"}
        if table not in allowed:
            raise ValueError("Unsupported NETRA table")
        with self.connect() as db:
            cursor = db.execute(f"DELETE FROM {table}")
            return max(cursor.rowcount, 0)

    def clear_events(self) -> int:
        return self._clear_table("events")

    def clear_packets(self) -> int:
        return self._clear_table("packets")

    def clear_devices(self) -> int:
        return self._clear_table("devices")

    def clear_networks(self) -> int:
        return self._clear_table("networks")

    def clear_services(self) -> int:
        return self._clear_table("services")

    def clear_sessions(self) -> int:
        return self._clear_table("sessions")

    def clear_scan_runs(self) -> int:
        return self._clear_table("scan_runs")

    def clear_all(self) -> dict[str, int]:
        """Delete all NETRA database records atomically."""
        tables = ("events", "devices", "packets", "sessions", "services", "scan_runs", "networks", "findings", "assessments")
        counts = {}
        with self.connect() as db:
            for table in tables:
                counts[table] = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                db.execute(f"DELETE FROM {table}")
        return counts

    def checkpoint(self):
        with self.connect() as db:
            db.execute("PRAGMA wal_checkpoint(FULL)")
