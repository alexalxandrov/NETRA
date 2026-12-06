"""Explicit-key packet decryption options for local evidence analysis."""
from __future__ import annotations

from pathlib import Path
from urllib.parse import quote


def wifi_wpa_options(ssid: str, passphrase: str) -> list[str]:
    """Build TShark WPA-Personal options after strict input validation."""
    if not ssid or len(ssid.encode("utf-8")) > 32:
        raise ValueError("SSID must contain 1–32 UTF-8 bytes")
    if not 8 <= len(passphrase) <= 63:
        raise ValueError("WPA/WPA2 passphrase must contain 8–63 characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in ssid + passphrase):
        raise ValueError("SSID/passphrase cannot contain control characters")
    encoded = f"{quote(passphrase, safe='')}:{quote(ssid, safe='')}"
    return [
        "-o", "wlan.enable_decryption:TRUE",
        "-o", f'uat:80211_keys:"wpa-pwd","{encoded}"',
    ]


def tshark_decryption_options(
    tls_keylog: Path | None = None,
    wifi_credentials: tuple[str, str] | None = None,
) -> list[str]:
    options: list[str] = []
    if tls_keylog is not None:
        if not tls_keylog.is_file():
            raise ValueError("TLS key log must be an existing regular file")
        options.extend(["-o", f"tls.keylog_file:{tls_keylog}"])
        options.extend(["-o", "tcp.desegment_tcp_streams:TRUE"])
    if wifi_credentials is not None:
        ssid, passphrase = wifi_credentials
        options.extend(wifi_wpa_options(ssid, passphrase))
    return options


def redact_tshark_command(command: list[str]) -> list[str]:
    """Redact secret UAT keys and private TLS key-log paths in audit logs."""
    redacted = []
    for item in command:
        if "uat:80211_keys:" in item:
            redacted.append("[REDACTED-WIFI-KEY]")
        elif item.startswith("tls.keylog_file:"):
            redacted.append("tls.keylog_file:[provided]")
        else:
            redacted.append(item)
    return redacted
