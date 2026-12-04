from __future__ import annotations

import csv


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
            if not bssid:
                continue
            networks.append({
                "in_use": in_use.strip() == "*",
                "ssid": ssid,
                "bssid": bssid.lower(),
                "channel": int(channel) if channel.isdigit() else None,
                "frequency": int(frequency) if frequency.isdigit() else None,
                "signal": int(signal) if signal.isdigit() else None,
                "security": security,
            })
        except (csv.Error, ValueError):
            continue
    return networks
