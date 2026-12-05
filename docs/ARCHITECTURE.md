# NETRA 0.5.0 architecture

## Design

- Terminal-only, local-first application.
- A successful run writes exactly two final artifacts: `report.txt` and `traffic_capture.pcapng`.
- All command output, stderr, command arguments, durations, exit codes, diagnostics and tool inventory are embedded in the single report.
- Nmap XML is parsed in memory. Metasploit resource files and monitor-mode intermediate captures live only in system temporary directories and are deleted.
- No individual tool logs, JSON inventories, debug sidecars or scan output files are retained in the run directory.
- Child processes are started using argument arrays rather than shell command strings.

## Modules

- `netra.cli`: command-line arguments, visible session directory, terminal dashboard and final artifact cleanup.
- `netra.core.fieldrun`: report writer, tool inventory, automatic dependency offer, interface/subnet detection, capture lifecycle, DPI, staged Nmap workflow and service checks.
- `netra.core.toolbox`: extensible Kali/Linux tool catalogue and legacy standalone diagnostics utilities.
- `netra.core.packet`: TShark field decoding and chunk-safe streaming parser.
- `netra.core.database`: SQLite schema and historical observations.
- `netra.core.discovery`: network discovery helpers.
- `netra.core.nmap`: XML parsing helpers.
- `netra.core.targets`: target validation.
- `netra.core.i18n`: Russian and English labels.

## Output contract

Default location: `~/NETRA_Results/NETRA_<timestamp>/`.

Exactly:
- `report.txt`
- `traffic_capture.pcapng`

The report is an append-only stream. Most tools write directly to it. Nmap commands whose XML is needed for parsing write XML to stdout, which is captured in memory and embedded in the report. Temporary files are stored outside the result directory and removed.

## Startup and interaction

NETRA checks the Kali/Linux tool catalogue and Debian package inventory at startup. Missing recommended tools are grouped by package name; the user can approve one APT transaction to install all missing supported packages.

The interface is chosen from the system's default route, with a fallback to a non-loopback interface holding a private IPv4 address. Subnets are derived from the selected interface's IPv4 address/prefix. Active scanning is skipped if no private/link-local CIDR within the current 4096-address limit can be identified.

The operator is asked only for consent to start capture, active network assessment, and commands likely to run for an extended period. No menu or subnet entry is required in the normal workflow.

## Capture

Default managed mode uses TShark to write the original PCAPNG. Optional `--monitor` mode:
1. Records the NetworkManager state and saved connection.
2. Asks before interrupting the Wi-Fi connection.
3. Enables monitor mode and performs passive airodump-ng channel hopping in a system temporary directory.
4. Copies the passive capture into the one final PCAPNG.
5. Attempts to restore monitor/managed mode and the saved connection.
6. Removes intermediate CSV, NetXML and CAP files with the temporary directory.

A single wireless radio cannot capture all channels simultaneously. Encrypted payloads remain encrypted without valid decryption material.

## DPI

TShark performs offline protocol hierarchy, TCP/UDP conversation, IP endpoint and expert-diagnostic analysis, plus packet-field indexing and verbose dissection for the first 3000 frames. Capinfos and tcpdump provide independent read-only PCAPNG inspection when installed.

## Staged active assessment

Active assessment is restricted to automatically detected or explicitly supplied private/link-local IPv4 scopes of no more than 4096 addresses.

1. **Host discovery:** Nmap `-sn` with ICMP, TCP, UDP and ARP discovery probes. No port inventory occurs in this phase. The result is cross-checked with arp-scan and fping when installed.
2. **Fast TCP service inventory:** Nmap `-F -sV --version-light` checks the 100 most common TCP ports with bounded retries and rate.
3. **Metasploit version identification:** if installed and approved, only selected HTTP/SSH/SMB auxiliary scanner modules run immediately after the fast scan. This is deliberately before long scans.
4. **Safe service checks:** Nmap NSE `safe` category and service-specific RPC/NFS/SMB metadata, TLS posture, HTTP technology and WAF fingerprints.
5. **Local reference correlation:** SearchSploit queries the local reference database using detected product/version strings. No exploit is executed.
6. **Optional long scans:** after quick service checks and Metasploit, the operator can approve full TCP ports 1–65535 and/or UDP top 50.
7. **Optional host/web audits:** Nikto and local Lynis/rootkit-indicator checks require approval because they can take a long time.

## Safety

- No exploit modules, payloads, credential attacks, brute force, deauthentication, packet injection or DoS tests.
- Manual-only tools remain in the catalogue, never auto-launched.
- Service version matches and open ports are leads for review, not confirmed vulnerabilities.
- The active target scope is derived from the selected local interface and is never expanded to public Internet networks.
