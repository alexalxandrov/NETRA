# NETRA 0.5.0

NETRA — Network Environment Tracking & Reconnaissance Archive — is a terminal-only network capture, DPI and authorized local-network assessment workflow for Kali Linux and Debian.

The default run is automated. NETRA selects the interface using the default route, detects the local subnet from that interface, checks the available Kali toolchain and proposes installing missing recommended diagnostic packages.

## Exactly two evidence files

Every successful run directory contains exactly:

- `report.txt` — complete human-readable report, command lines, stdout/stderr, exit codes, duration, tool inventory, local diagnostics, packet analysis and reconnaissance results.
- `traffic_capture.pcapng` — original packet capture (or converted passive Wi-Fi capture in monitor mode).

No individual tool logs, XML files, JSON inventories, debug sidecars or intermediate scan reports are left in the run directory. Nmap XML is parsed in memory and its command output is embedded in the report. Temporary working files are created only under the system temporary directory and removed after use.

Default location:

    ~/NETRA_Results/NETRA_YYYYMMDD_HHMMSS/

Choose another results root:

    netra --output-dir ~/Documents/NETRA

The directory and both evidence files are local. Packet captures and reports can contain sensitive network information.

## Automated workflow

1. Inventory installed Kali tools and the Debian package database.
2. Offer to install all missing recommended diagnostic packages from the configured APT repositories.
3. Select the interface carrying the default route, with fallback to an interface carrying a private IPv4 address.
4. Detect all bounded private/link-local IPv4 subnets assigned to that interface.
5. Collect local system/network diagnostics: addresses, routes, neighbour cache, sockets, processes, wireless capabilities, radio state, NetworkManager and DNS resolver.
6. Capture traffic to PCAPNG. The capture duration defaults to five minutes.
7. Run offline DPI with TShark: protocol hierarchy, TCP/UDP conversations, IP endpoints, expert diagnostics, packet-field index and verbose dissection for the first 3000 frames. Capinfos and tcpdump provide independent capture inspection where installed.
8. Ask once whether to perform active checks against the automatically detected local subnet(s).
9. If approved, Nmap first runs host discovery with `-sn` (no port inventory in this phase). Results are cross-checked with installed `arp-scan` and `fping`.
10. Nmap then runs a quick `-F` service scan of the 100 most common TCP ports, with lightweight version identification.
11. Metasploit's selected auxiliary version-identification modules run directly after the fast service scan, before any optional long port sweeps.
12. The report adds potential exposure indicators, safe-category NSE results, RPC/NFS/SMB metadata, TLS checks, web fingerprints and local SearchSploit references.
13. Optional long-running commands are offered separately: Metasploit, Nikto, local host audit, full TCP 1–65535 sweep and UDP top-50 scan.

## Minimal interaction

NETRA no longer asks the operator to choose menus, interfaces or subnets. It asks only when an operation needs consent:

- Install missing recommended diagnostic packages.
- Start the time-bounded packet capture.
- Approve or decline active local-network assessment.
- Confirm commands expected to run for a long time (Metasploit, Nikto, local host audit, full TCP sweep, UDP sweep).
- With `--monitor`, confirm the temporary Wi-Fi disconnect required to enter monitor mode.

The default capture length is five minutes. Change it without an interactive prompt:

    netra --duration-minutes 10

Use a specific interface or local target only when automatic selection is unsuitable:

    netra --interface eth0
    netra --target 192.168.1.0/24

The target override is still validated as a private/link-local IPv4 range.

## Scan order and performance

The two Nmap phases are deliberately separate:

- Host discovery: `nmap -sn` with ICMP, TCP, UDP and local ARP discovery probes; no port inventory is performed in this phase.
- Fast service inventory: `nmap -F -sV --version-light`, using the 100 most common TCP ports.

This keeps the common service scan short so Metasploit version checks are not queued behind a large port sweep. A full TCP scan of ports 1–65535 and a UDP top-50 scan are separate optional long-running operations, performed only after the quick results and Metasploit checks.

## Tool availability and installation

At startup NETRA checks the tool catalogue and groups missing recommended tools by APT package. One approval installs all supported missing packages. The catalogue includes 80+ Kali/Linux utilities; tools that are not safe or appropriate for automatic operation remain inventory-only.

Examples of diagnostics and adapters include TShark, Nmap, tcpdump, capinfos, arp-scan, netdiscover, fping, iw/aircrack-ng monitor utilities, DNS tools, TLS scanners, WhatWeb, WAFW00F, Nikto, SearchSploit, Metasploit auxiliary version scanners, SMB/RPC/NFS clients and local host auditors.

The report records each command, arguments, start/finish time, duration, exit code, stdout and stderr. This execution detail is embedded in the report rather than emitted as separate debug files.

## Capture modes

Default mode captures on the automatically selected managed interface.

Optional passive Wi-Fi monitor mode:

    netra --monitor

Monitor mode temporarily disconnects the selected Wi-Fi adapter, uses airodump-ng for passive channel hopping, converts the resulting capture to the single final PCAPNG and attempts to restore managed mode and the previous NetworkManager connection. A single radio cannot monitor all channels continuously. Encrypted Wi-Fi payloads remain encrypted without valid decryption material.

## Scope and execution policy

- Active network scans are restricted to automatically detected or explicitly supplied private/link-local IPv4 subnets.
- Each subnet must contain no more than 4096 addresses in this release.
- High-impact or attack-oriented tools are not launched automatically.
- Metasploit is limited to auxiliary version-identification modules. SearchSploit performs local reference lookup only.
- No exploit modules, payloads, credential attacks, brute force, deauthentication, packet injection or DoS checks are run.
- Nmap safe-category scripts and service-specific metadata queries are used only after the operator approves active local-network assessment.
- Full TCP and UDP sweeps require an additional confirmation because they can take significantly longer.
- Exposure findings are indicators for review, not proof of vulnerability or compromise.

## Install

    git clone https://github.com/alexalxandrov/NETRA.git
    cd NETRA
    bash scripts/install-kali.sh
    netra

The installer installs the base capture stack. On first run, NETRA detects and offers to install missing recommended diagnostic packages. It uses system Python; no venv, Qt or Docker is required.

## Development

    pytest -q
    python -m build

NETRA is an evidence collection and defensive assessment aid, not a guarantee of complete visibility or a vulnerability verdict.
