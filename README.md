# NETRA

**NETRA — Network Environment Tracking & Reconnaissance Archive** is a local-first desktop network observatory for Kali Linux and Debian-based systems.

## Implemented foundation

- PySide6 desktop UI with Russian and English navigation, dark/light themes, settings and an output-only process console.
- Passive live packet observation through TShark on an explicitly selected interface.
- Original PCAPNG capture and decoded field output are produced by one TShark process, avoiding duplicate capture of the interface.
- Configurable PCAPNG ring buffer (default: 10 × 100 MB) prevents unlimited disk growth; oldest files are rotated out when full.
- Offline PCAP/PCAPNG import without modifying source files.
- Chunk-safe TShark output parsing, IPv4/IPv6 endpoints, TCP/UDP ports and UTC packet timestamps.
- Packet-table rendering is throttled and batched; decoded packets are persisted to SQLite before GUI rendering.
- Packet triage based on decoded protocol stack, well-known ports and error indicators, with row-level color coding and click-through packet detail dialogs.
- Passive ARP learning of IPv4/MAC pairs during capture, plus explicit Nmap local-subnet host discovery with multiple standard probes and service inventory for selected devices.
- Normal NetworkManager nearby Wi-Fi scan (when supported) alongside passive capture; monitor mode and 802.11 frame analysis remain separate future work.
- Per-section clearing and separately confirmed full local-data removal, preserving NETRA settings.
- SQLite packet archive with batched writes, device memory and aggregated directional sessions.
- NetworkManager Wi-Fi observations, keyed by BSSID. The scan action uses `nmcli ... --rescan yes` to request a normal nearby access-point scan.
- Explicit Nmap host discovery and service inventory, with target validation, confirmation, XML parsing, host/vendor/OS metadata and service history.
- Nmap progress percentage and ETA where the installed Nmap version reports them.
- JSON MINIMUM/STANDARD exports and a FULL FORENSIC ZIP with source files and SHA-256 manifest.
- Kali/Debian installer helper, desktop launcher, application icon and CI tests.
- No AI, cloud service, Docker, telemetry, shell prompt or arbitrary command entry.

## Requirements

- Python 3.11+
- PySide6
- Wireshark CLI tools: `tshark` (which uses the distribution's capture helper)
- Optional: `nmcli` (NetworkManager) for nearby Wi-Fi scanning
- Optional: `nmap` for authorized active inventory

## Run on Kali / Debian

```bash
git clone https://github.com/alexalxandrov/NETRA.git
cd NETRA
bash scripts/install-kali.sh
netra
```

NETRA stores its database and logs under `$XDG_DATA_HOME/netra/` (default `~/.local/share/netra/`), original PCAPNG captures under `captures/`, and managed exports under `exports/`. The installer creates `~/.local/bin/netra` and a desktop-menu entry, using Kali's system Python and APT-managed PySide6. No virtual environment or pip installation is required.

For live packet capture, configure the distribution-managed `dumpcap` permissions according to your local security policy. Do not grant broad capabilities to Python or run the entire GUI as root unless your environment specifically requires it.

## Safety model

- Live packet capture is passive and observes only traffic visible to the selected interface. ARP-based inventory learning is also passive; in ordinary Wi-Fi client mode, visibility of other wireless clients is commonly limited by the access point and driver.
- The Wi-Fi page can request a normal NetworkManager scan of nearby access points. This does not enable monitor mode or capture other clients' unicast traffic.
- On Capture, automatic subnet discovery reads the selected interface's IPv4 CIDR, bounds automatic scans to at most 4096 addresses, then requests explicit authorization before Nmap host discovery. Packet/device/network rows open detail dialogs; packet filters support text and triage category.
- Monitor mode is not yet implemented; availability depends on adapter and driver support and will be handled as a separate subsystem.
- Nmap is a separate active action. It accepts literal IP/CIDR targets only and requires an explicit confirmation. Use it only on networks you own or are authorized to assess.
- NETRA does not implement deauthentication, credential harvesting, brute force, exploitation or traffic injection.

## Current limitations

This is an early but testable desktop foundation, not yet a complete replacement for Wireshark or a full wireless assessment suite. Detailed protocol dissection, TCP stream reconstruction, true monitor-mode control, wireless frame history, richer network fingerprinting, advanced evidence-chain workflows and packaged Debian releases remain future work. The app has been smoke-tested offscreen in CI; real capture behavior and adapter-specific operation still require testing on a Kali laptop.

## Tests and package build

```bash
python -m pip install -e ".[dev]" build
QT_QPA_PLATFORM=offscreen pytest -q
python -m build
```

The GitHub Actions workflow performs TOML validation, Python compilation, parser/database/target tests, an offscreen Qt UI smoke test, and wheel/source archive builds.

## Project status

Early development. Do not treat current metadata as a complete forensic record: packet visibility is constrained by the capture interface, network identity can change, and active scan results are distinct from passive observations.

### Discovery workflow

On the Capture page, select a real interface and use **Discover selected subnet**. NETRA reads that interface's IPv4 CIDR with iproute2, refuses oversized automatic scopes, asks for authorization, and runs Nmap host discovery only (`-sn`) with ICMP/TCP/UDP probes. Device rows open an inspection dialog; discovered service details are shown there, and the service inventory action remains separate. Wi-Fi scanning requests a normal NetworkManager scan; it is not monitor mode. Packet rows open a decoded metadata dialog and use protocol-stack/port-based visual triage. All active scans must be limited to networks you own or are authorized to assess.
