# NETRA 0.4.0

NETRA — Network Environment Tracking & Reconnaissance Archive — is a terminal-only network capture, DPI, local-network inventory and defensive assessment workflow for Kali Linux and Debian.

The interface uses ANSI styling and Python's standard library. There is no GUI, Qt, Docker or mandatory Python package dependency.

## Main workflow

1. Select ordinary Network capture or Wi-Fi Monitor AUTO.
2. Select the interface and specify the capture duration in minutes.
3. NETRA captures the original traffic to PCAPNG. Packet analysis and active network discovery do not run during this capture stage.
4. Before capture, NETRA records a local system snapshot and inventories the Kali toolchain.
5. After capture, TShark runs offline DPI and packet analysis.
6. NETRA proposes the selected interface's local IPv4 subnet. The operator confirms the private/link-local target scope.
7. Nmap discovers live hosts and inventories TCP ports/services. Safe NSE checks, potential-entry-point heuristics and the existing optional Nikto/Metasploit version checks follow.
8. Supplemental checks can correlate detected software versions with the local SearchSploit database, inspect TLS and web services, and audit the local Kali host.

## Visible results directory

By default, runs are stored in a normal, visible directory:

    ~/NETRA_Results/NETRA_YYYYMMDD_HHMMSS/

There is no capture/report storage in `.local`.

Choose another directory:

    netra --output-dir ~/Documents/NETRA
    NETRA_OUTPUT_DIR=~/Documents/NETRA netra

Each run creates a separate timestamped directory. Existing runs are never overwritten.

## Tool inventory and debugging

NETRA maintains an extensible catalogue of 70+ Kali/Linux security and diagnostics tools. It records which utilities are installed, their paths, selected version strings, execution policy and purpose. The catalogue has no fixed maximum; new reviewed tool adapters can be added without redesigning the workflow.

Files include:

- `tool_inventory.txt` and `tool_inventory.json` — available/missing tool catalogue.
- `installed_packages.txt` — complete dpkg package/version inventory when dpkg is available.
- `debug_environment.txt/.json` — OS, Python, interface and diagnostic summary.
- `debug_*.txt` — local network, routes, neighbours, sockets, wireless, radio and resolver snapshots.
- `tool_debug.jsonl` — machine-readable command, start/end time, duration, exit code, stdout/stderr filenames and errors for every adapter command.
- `tool_execution_matrix.txt` — final status of every catalogue item: executed, missing, not applicable/not approved, or manual-only.
- `<tool>.debug.txt` and `<tool>.stderr.txt` — per-command execution metadata and separate stderr.
- `terminal.log` — complete interactive terminal transcript.
- `capture_process.txt`, `airmon_*.txt`, `airodump_process.txt` — capture and monitor-mode process logs.
- `traffic_capture.pcapng` — original raw capture.
- `protocol_hierarchy.txt`, `tcp_conversations.txt`, `udp_conversations.txt`, `ip_endpoints.txt`, `expert_diagnostics.txt`, `packet_dissection.txt`, `packets_index.txt` — offline traffic analysis.
- `nmap_*.txt`, `hosts_up.txt`, `potential_entry_points.txt`, `nmap_safe_nse.txt` — network assessment.
- `searchsploit_*.txt` — local exploit-reference matches for detected product/version strings; references only, never executed.
- `fping_alive_hosts.txt`, `arp_scan_local_scope.txt` — alternate discovery passes inside the already confirmed local IPv4 range, if approved and installed.
- `rpcinfo_*.txt`, `showmount_*.txt`, `smbclient_*.txt` — metadata queries only for corresponding services already found by Nmap, after confirmation.
- `capinfos_capture.txt`, `tcpdump_capture_headers.txt` — independent offline inspection of the saved PCAPNG.
- `sslscan_*.txt` / `testssl_*.txt`, `whatweb_*.txt`, `wafw00f_*.txt` — supplemental TLS and web fingerprints, only after confirmation.
- `host_audit_*.txt` — local Lynis/rootkit indicator reports, only after confirmation.
- `summary.txt` — final report and artifact inventory.

The evidence directory is created with owner-only permissions. It may contain packet contents, IP addresses, SSIDs, hostnames and other sensitive information. Protect it accordingly. NETRA does not upload evidence.

## Install

    git clone https://github.com/alexalxandrov/NETRA.git
    cd NETRA
    bash scripts/install-kali.sh
    netra

Install a broader set of optional diagnostics and assessment tools:

    NETRA_INSTALL_EXTENDED_TOOLS=1 bash scripts/install-kali.sh

Optionally install Metasploit Framework (large package):

    NETRA_INSTALL_METASPLOIT=1 bash scripts/install-kali.sh

The extended installer checks the configured repositories and skips package names that are unavailable. The tool inventory will show which tools remain missing.

## Capture modes

- **Network** captures on a normal IP interface.
- **Wi-Fi Monitor AUTO** uses `airmon-ng` to enable monitor mode and `airodump-ng` for passive channel hopping, then attempts to restore the original managed mode and NetworkManager connection. Switching modes temporarily interrupts Wi-Fi and requires confirmation.
- Monitor visibility depends on the adapter, driver, regulatory state and channel. A single radio hops between channels and cannot capture every channel continuously. Encrypted Wi-Fi payloads remain encrypted without valid decryption material.

## Tool execution policy

The inventory is broad, but execution is governed by each tool's policy:

- **automatic** — local snapshots, offline packet analysis and non-invasive local diagnostics.
- **approved** — a relevant, bounded check that NETRA may run after the applicable confirmation and scope checks.
- **manual-only** — detected and documented, but never automatically executed. This includes high-rate scanners, packet-crafting/interception tools, password-attack tools, fuzzers, exploit frameworks and directory brute-force utilities.

NETRA does not automatically run exploits, payloads, credential attacks, brute force, deauthentication, packet injection, DoS or high-rate Internet scans. SearchSploit is used only as a local reference database; no returned exploit is executed.

## Scope

- Active discovery and service inventory remain restricted to private or link-local IP/CIDR scopes, up to 4096 addresses in this release.
- The operator must confirm the local target before host discovery/full TCP inventory.
- Nmap inventories TCP ports 1–65535 with service/version detection. Safe-category NSE scripts are used for additional service posture checks.
- Nikto, TLS and web fingerprint checks create network requests; run them only on systems you are authorized to assess.
- Metasploit integration remains limited to selected auxiliary version-identification modules.
- The number of tool adapters is not capped. Network target scope and scan rates are deliberately bounded rather than unlimited.

## Requirements

- Python 3.11+
- TShark/Wireshark CLI
- Nmap
- Optional: aircrack-ng, arp-scan, netdiscover, fping, mtr/traceroute, DNS utilities, Lynis, chkrootkit, rkhunter, WhatWeb, WAFW00F, sslscan, SearchSploit, Nikto and Metasploit

## Development

    pytest -q
    python -m build

NETRA is an evidence-collection and defensive assessment aid, not a guarantee of complete visibility or a vulnerability verdict.
