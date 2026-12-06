from __future__ import annotations

import csv
import io
import re
import shutil
import subprocess
from pathlib import Path


_MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def _terminal_safe(value: object, limit: int = 120) -> str:
    text = str(value if value is not None else "").replace("\r", " ").replace("\n", " ")
    return "".join(char if char.isprintable() else " " for char in text).strip()[:limit]


def _integer(value: str) -> int | None:
    try:
        return int(value.strip())
    except (ValueError, AttributeError):
        return None


def parse_nmcli_wifi(raw: str) -> list[dict]:
    """Parse cached NetworkManager Wi-Fi scan results (no rescan is requested)."""
    networks = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            values = next(csv.reader([line], delimiter=":", escapechar="\\"))
            if len(values) < 7:
                continue
            in_use, ssid, bssid, channel, frequency, signal, security = values[:7]
            if not _MAC.fullmatch(bssid.strip()):
                continue
            networks.append({
                "in_use": in_use.strip() == "*",
                "ssid": ssid,
                "bssid": bssid.lower(),
                "channel": _integer(channel),
                "frequency": _integer(frequency),
                "signal": _integer(signal),
                "security": security,
            })
        except (csv.Error, ValueError):
            continue
    return networks


def parse_airodump_csv(raw: str) -> list[dict]:
    """Parse airodump-ng AP and station sections into a normalized Wi-Fi inventory."""
    rows = list(csv.reader(io.StringIO(raw)))
    aps: dict[str, dict] = {}
    ap_columns: dict[str, int] | None = None
    station_columns: dict[str, int] | None = None

    def column_map(header: list[str]) -> dict[str, int]:
        return {name.strip().lower(): index for index, name in enumerate(header)}

    for row in rows:
        if not row:
            continue
        first = row[0].strip().lower()
        if first == "bssid":
            ap_columns = column_map(row)
            station_columns = None
            continue
        if first == "station mac":
            station_columns = column_map(row)
            ap_columns = None
            continue

        if ap_columns is not None:
            try:
                bssid = row[ap_columns["bssid"]].strip().lower()
                if not _MAC.fullmatch(bssid):
                    continue
                get = lambda key: row[ap_columns[key]].strip() if key in ap_columns and ap_columns[key] < len(row) else ""
                privacy = get("privacy")
                cipher = get("cipher")
                authentication = get("authentication")
                protection = " ".join((privacy, cipher, authentication)).upper()
                is_open = privacy.upper() in {"OPN", "OPEN", "NONE"}
                aps[bssid] = {
                    "ssid": get("essid"),
                    "bssid": bssid,
                    "channel": _integer(get("channel")),
                    "speed": _integer(get("speed")),
                    "privacy": privacy,
                    "cipher": cipher,
                    "authentication": authentication,
                    "security": " ".join(part for part in (privacy, cipher, authentication) if part) or "UNKNOWN",
                    "is_open": is_open,
                    "signal_dbm": _integer(get("power")),
                    "beacons": _integer(get("# beacons")) or 0,
                    "data_count": _integer(get("# iv")) or 0,
                    "clients": [],
                }
            except (KeyError, IndexError):
                continue
            continue

        if station_columns is not None:
            try:
                get = lambda key: row[station_columns[key]].strip() if key in station_columns and station_columns[key] < len(row) else ""
                station_mac = get("station mac").lower()
                if not _MAC.fullmatch(station_mac):
                    continue
                client = {
                    "mac": station_mac,
                    "signal_dbm": _integer(get("power")),
                    "packets": _integer(get("# packets")) or 0,
                    "bssid": get("bssid").lower(),
                    "probed_ssids": [x.strip() for x in get("probed essids").split(",") if x.strip()],
                }
                parent = aps.get(client["bssid"])
                if parent is not None:
                    parent["clients"].append(client)
            except (KeyError, IndexError):
                continue

    return sorted(
        aps.values(),
        key=lambda item: (
            -(item["signal_dbm"] if item["signal_dbm"] is not None else -999),
            item["ssid"].casefold(),
            item["bssid"],
        ),
    )


def select_captured_network(
    networks: list[dict], ask_input=input
) -> dict | None:
    """Present discovered APs and return one chosen AP; 0 keeps all-network passive view."""
    if not networks:
        print("\nNETRA // точек доступа в пассивном захвате не обнаружено.")
        return None

    print("\n\033[96m╔══════════════════════════════════════════════════════════════════════════════╗")
    print("║ NETRA // CAPTURED WI-FI ACCESS POINTS                                      ║")
    print("╚══════════════════════════════════════════════════════════════════════════════╝\033[0m")
    print(f" {'#':>2} {'SSID':<22} {'BSSID':<17} {'CH':>3} {'dBm':>5} {'SECURITY':<20} CLIENTS")
    for index, network in enumerate(networks, 1):
        security = _terminal_safe(network.get("security") or "UNKNOWN", 20)
        signal = network["signal_dbm"]
        signal_text = str(signal) if signal is not None else "?"
        ssid = _terminal_safe(network.get("ssid") or "<hidden>", 22)
        print(
            f" {index:>2} {ssid[:22]:<22} {network['bssid']:<17} "
            f"{str(network['channel'] or '?'):>3} {signal_text:>5} "
            f"{security[:20]:<20} {len(network['clients']):>3}"
        )
    print("  0  Анализировать все обнаруженные сети пассивно; ничего не подключать.")
    while True:
        try:
            raw = ask_input("NETRA // номер сети (0 — только пассивный анализ): ").strip()
        except EOFError as exc:
            raise RuntimeError("Не получен выбор Wi-Fi точки доступа.") from exc
        if raw.isdigit():
            index = int(raw)
            if index == 0:
                return None
            if 1 <= index <= len(networks):
                selected = networks[index - 1]
                print(
                    f"\nSELECTED AP: {_terminal_safe(selected.get('ssid') or '<hidden>', 64)} "
                    f"| {selected['bssid']} | {_terminal_safe(selected.get('security') or 'UNKNOWN', 40)}"
                )
                clients = selected.get("clients", [])
                if clients:
                    print("  OBSERVED CLIENTS:")
                    for client in clients[:40]:
                        probed = _terminal_safe(", ".join(client.get("probed_ssids", [])) or "—", 120)
                        signal = client.get("signal_dbm")
                        print(
                            f"    {client['mac']} | "
                            f"{signal if signal is not None else '?'} dBm | "
                            f"{client.get('packets', 0)} frames | probed: {probed}"
                        )
                    if len(clients) > 40:
                        print(f"    … ещё {len(clients) - 40} клиентов в отчёте")
                return selected
        print(f"Введите 0 или номер от 1 до {len(networks)}.")


def discover_networks_from_pcap(pcap: str | Path) -> list[dict]:
    """Build a minimal AP/client inventory directly from 802.11 management frames."""
    if not shutil.which("tshark"):
        return []
    command = [
        "tshark", "-n", "-r", str(pcap),
        "-Y", "wlan.fc.type == 0 && wlan.bssid",
        "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
        "-e", "wlan.bssid", "-e", "wlan.ssid", "-e", "wlan.fc.type_subtype",
    ]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, errors="replace",
            timeout=45, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    from .packet import decode_wifi_ssid
    networks: dict[str, dict] = {}
    for line in result.stdout.splitlines():
        values = line.split("\t")
        if not values:
            continue
        for bssid in [x.lower() for x in values[0].split(",") if _MAC.fullmatch(x.lower())]:
            ap = networks.setdefault(bssid, {
                "ssid": "", "bssid": bssid, "channel": None, "frequency": None,
                "security": "UNKNOWN", "is_open": False, "signal_dbm": None,
                "beacons": 0, "data_count": 0, "captured_frames": 0, "clients": [],
                "source": "pcapng-management-fallback",
            })
            ssids = values[1].split(",") if len(values) > 1 else []
            if ssids and ssids[0]:
                ap["ssid"] = decode_wifi_ssid(ssids[0])
            ap["captured_frames"] += 1
            subtype = values[2].split(",")[0] if len(values) > 2 else ""
            if subtype in {"0x0008", "8"}:
                ap["beacons"] += 1

    # Associate observed transmitter/source MACs with the AP where possible.
    client_command = [
        "tshark", "-n", "-r", str(pcap),
        "-Y", "wlan.bssid && (wlan.sa || wlan.ta)",
        "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
        "-e", "wlan.bssid", "-e", "wlan.sa", "-e", "wlan.ta",
    ]
    try:
        clients_result = subprocess.run(
            client_command, capture_output=True, text=True, errors="replace",
            timeout=45, check=False,
        )
        if clients_result.returncode == 0:
            for line in clients_result.stdout.splitlines():
                values = line.split("\t")
                if len(values) < 2:
                    continue
                bssid = values[0].split(",")[0].lower()
                parent = networks.get(bssid)
                if not parent:
                    continue
                candidates = []
                for field in values[1:]:
                    candidates.extend(x.lower() for x in field.split(","))
                for mac in candidates:
                    if not _MAC.fullmatch(mac) or mac == bssid:
                        continue
                    if mac.startswith("ff:ff:ff:") or mac[0:2] in {"01", "33"}:
                        continue
                    if not any(item.get("mac") == mac for item in parent["clients"]):
                        parent["clients"].append({
                            "mac": mac, "signal_dbm": None, "packets": 1,
                            "bssid": bssid, "probed_ssids": [],
                        })
    except (OSError, subprocess.SubprocessError):
        pass
    return sorted(networks.values(), key=lambda item: (item["ssid"].casefold(), item["bssid"]))
