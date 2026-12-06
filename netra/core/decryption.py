"""Explicit-key packet decryption options for local evidence analysis."""
from __future__ import annotations

from pathlib import Path
import csv
import hashlib
import os
import tempfile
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


class TsharkDecryptionProfile:
    """Temporary private Wireshark profile so WPA secrets never enter argv."""
    def __init__(self, wifi_credentials: tuple[str, str] | None = None):
        self.wifi_credentials = wifi_credentials
        self._temporary = None
        self.env: dict[str, str] | None = None
        self.arguments: list[str] = []

    def start(self):
        if self.wifi_credentials is None:
            return self
        ssid, passphrase = self.wifi_credentials
        wifi_wpa_options(ssid, passphrase)  # validate before writing the private profile
        self._temporary = tempfile.TemporaryDirectory(prefix="netra-wireshark-")
        root = Path(self._temporary.name)
        config = root / "wireshark" / "profiles" / "NETRA"
        config.mkdir(parents=True, mode=0o700)
        preferences = config / "preferences"
        preferences.write_text("wlan.enable_decryption: TRUE\n", encoding="utf-8")
        preferences.chmod(0o600)
        key_table = config / "80211_keys"
        with key_table.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\n")
            # Derive the 256-bit WPA-Personal PSK locally. The profile contains
            # only the derived key, never the passphrase itself.
            psk = hashlib.pbkdf2_hmac(
                "sha1", passphrase.encode("utf-8"), ssid.encode("utf-8"), 4096, 32
            )
            writer.writerow(["wpa-psk", psk.hex()])
        key_table.chmod(0o600)
        self.env = os.environ.copy()
        self.env["XDG_CONFIG_HOME"] = str(root)
        self.arguments = ["-C", "NETRA"]
        return self

    def close(self):
        if self._temporary is not None:
            self._temporary.cleanup()
            self._temporary = None

def tshark_decryption_options(
    tls_keylog: Path | None = None,
    wifi_credentials: tuple[str, str] | None = None,
) -> list[str]:
    options: list[str] = []
    if wifi_credentials is not None:
        options.extend(["-C", "NETRA"])
    if tls_keylog is not None:
        if not tls_keylog.is_file():
            raise ValueError("TLS key log must be an existing regular file")
        options.extend(["-o", f"tls.keylog_file:{tls_keylog}"])
        options.extend(["-o", "tcp.desegment_tcp_streams:TRUE"])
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
