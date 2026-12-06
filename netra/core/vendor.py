"""Hardware vendor enrichment using installed IEEE, Wireshark and Nmap OUI databases."""
from __future__ import annotations

import re
from pathlib import Path

DEFAULT_DATABASES = (
    Path("/usr/share/wireshark/manuf"),
    Path("/usr/share/nmap/nmap-mac-prefixes"),
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/var/lib/ieee-data/oui.txt"),
    Path("/usr/share/ieee-data/iab.txt"),
)

_MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)


def normalize_mac(value: str) -> str:
    raw = str(value or "").strip().lower().replace("-", ":")
    if not _MAC.fullmatch(raw):
        return ""
    return raw


class OUIResolver:
    """Longest-prefix MAC vendor lookup; database coverage depends on local updates."""

    def __init__(self, paths=None):
        self.paths = tuple(Path(p) for p in (paths or DEFAULT_DATABASES))
        self._vendors: dict[str, str] = {}
        self.loaded_files: list[str] = []
        self._load()

    def _add(self, prefix: str, vendor: str):
        raw_prefix, _, bit_text = prefix.partition("/")
        compact = re.sub(r"[^0-9a-f]", "", raw_prefix.lower())
        if bit_text:
            try:
                bits = int(bit_text)
            except ValueError:
                return
            if bits < 24 or bits > 48:
                return
            compact = compact[: (bits + 3) // 4]
        if len(compact) < 6 or len(compact) > 12:
            return
        if not vendor.strip():
            return
        self._vendors[compact] = vendor.strip()

    def _load(self):
        for path in self.paths:
            if not path.is_file():
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            loaded = 0
            for line in lines:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                # Wireshark manuf and Nmap prefix database.
                parts = stripped.split()
                if parts and re.match(r"^(?:[0-9a-f]{2}[:-]){2,5}[0-9a-f]{2}(?:/[0-9]{1,2})?$", parts[0], re.I):
                    prefix = parts[0]
                    vendor = " ".join(parts[1:]).split("#", 1)[0].strip()
                    self._add(prefix.split("/", 1)[0], vendor)
                    loaded += 1
                    continue
                # IEEE oui.txt: AABBCC (hex) Vendor Name
                match = re.match(r"^([0-9a-f]{6,12})\s+\((?:hex|base 16)\)\s+(.+)$", stripped, re.I)
                if match:
                    self._add(match.group(1), match.group(2))
                    loaded += 1
            if loaded:
                self.loaded_files.append(str(path))

    def lookup(self, mac: str) -> str:
        normalized = normalize_mac(mac)
        if not normalized:
            return ""
        compact = normalized.replace(":", "")
        for width in (12, 10, 9, 8, 7, 6):
            key = compact[:width]
            vendor = self._vendors.get(key)
            if vendor:
                return vendor
        return ""

    @property
    def vendor_count(self) -> int:
        return len(self._vendors)

    def evidence(self) -> dict:
        return {"vendor_prefixes_loaded": self.vendor_count, "databases": list(self.loaded_files)}
