# NETRA

NETRA — Network Environment Tracking & Reconnaissance Archive — is a terminal-first network capture, DPI and authorized local-network assessment workflow for Kali Linux and Debian.

There is no graphical interface and no Python runtime dependency. The interactive terminal UI uses ANSI styling and standard Python only.

## Workflow

1. Select Network mode or Wi-Fi Monitor AUTO.
2. Select the interface and enter capture duration in minutes. Monitor AUTO temporarily switches the adapter into monitor mode, passively channel-hops, then attempts to restore managed mode and the saved NetworkManager connection.
3. NETRA captures traffic to an original PCAPNG. No DPI, Nmap, Nikto or Metasploit analysis runs during this phase.
4. After capture stops, choose whether to start offline analysis.
5. TShark generates protocol hierarchy, TCP/UDP conversations, IP endpoints, expert diagnostics, packet index and verbose packet dissection.
6. NETRA suggests the selected interface's local IPv4 subnet automatically; confirm or override it with an authorized private/local IP or CIDR.
7. Nmap discovers live hosts, then (with separate confirmation) inventories all TCP ports and service versions for discovered hosts.
8. Nmap safe-category NSE checks inspect exposed services/configuration; a separate heuristic report lists potential entry points. If installed and explicitly approved, Nikto checks discovered HTTP(S) services and Metasploit runs only selected auxiliary version-identification scanners for HTTP, SSH and SMB.

No exploit modules, payloads, credential attacks, brute force, deauthentication or traffic injection are run. Potential entry points are review leads, not confirmed vulnerabilities.

## Install

    git clone https://github.com/alexalxandrov/NETRA.git
    cd NETRA
    bash scripts/install-kali.sh
    netra

Optional Metasploit Framework installation (large package):

    NETRA_INSTALL_METASPLOIT=1 bash scripts/install-kali.sh

The installer uses Kali/Debian APT packages and system Python. No venv, Qt, GUI, Docker or pip installation is used. Configure capture permission using the distribution-managed dumpcap/wireshark policy; NETRA should not normally run as root.

## Capture modes

- Network captures on a normal interface.
- Wi-Fi Monitor AUTO uses airmon-ng to enable monitor mode and airodump-ng for passive channel hopping, then calls airmon-ng stop and attempts to restore the original managed connection through NetworkManager. Switching modes temporarily disconnects Wi-Fi and requires confirmation. Recovery depends on the driver and adapter; check wireless_restore_status.txt.
- Monitor-mode visibility depends on adapter, driver, channel and regulatory configuration. A single radio hops between channels, so it does not capture every channel continuously. Encrypted Wi-Fi payloads remain encrypted unless valid decryption material is separately available.

## Output archive

Each run gets a unique directory under:

    ~/.local/share/netra/runs/NETRA_YYYYMMDD_HHMMSS/

Expected files:

- traffic_capture.pcapng — original raw capture.
- capture_process.txt — TShark capture command and process log.
- terminal.log — complete NETRA terminal transcript.
- run_metadata.txt — interface, mode, start time and duration.
- protocol_hierarchy.txt, tcp_conversations.txt, udp_conversations.txt, ip_endpoints.txt.
- expert_diagnostics.txt, packet_dissection.txt, packets_index.txt.
- nmap_*.txt (including the Nmap XML-formatted report stored as text), hosts_up.txt.
- potential_entry_points.txt — heuristic exposure review.
- nmap_safe_nse.txt — Nmap NSE safe-category checks.
- wifi_inventory_*.txt — passive wireless inventory, if Monitor AUTO was selected.
- nikto_*.txt and Metasploit auxiliary output when approved and available.
- summary.txt — final overview and artifact inventory.

All report and scan artifacts are text files; the only binary evidence capture is the original PCAPNG. No evidence file is uploaded to a cloud service.

## Scope and safety

- Active discovery and port/service scans are limited to private or link-local IP/CIDR ranges, up to 4096 addresses.
- NETRA asks for explicit authorization before host discovery, full TCP scan, Nikto and Metasploit auxiliary checks.
- Nmap inventories TCP ports 1–65535 with service/version detection. OS detection may require elevated privileges and may be unavailable for some hosts.
- Nikto creates HTTP(S) requests and can be noisy; run only against systems you are authorized to assess.
- Metasploit integration is restricted to version-identification auxiliary scanner modules. It does not execute exploits or payloads.
- Capture sees only traffic visible to the selected interface. A missing device or flow is not proof that it does not exist.
- Packet inspection may expose credentials, cookies, personal data or other sensitive contents. Protect run directories and PCAPNG files.

## Requirements

- Python 3.11+
- TShark/Wireshark CLI
- Nmap for host discovery and full inventory
- iw and aircrack-ng for automatic monitor-mode switching and passive wireless survey
- Optional: Nikto and Metasploit Framework

## Development

    python -m pip install -e ".[dev]"
    pytest -q
    python -m build

NETRA is an assessment and evidence-collection aid, not a guarantee of complete visibility or a vulnerability verdict.
