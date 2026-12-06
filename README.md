# NETRA 0.9.4

NETRA — Network Environment Tracking & Reconnaissance Archive — is a terminal-native network capture, DPI and authorized local-network assessment console for Kali Linux and Debian. Device inventory, scan coverage, traffic summaries and findings are visualized directly in the terminal; NETRA does not generate HTML or require a browser.

Start NETRA with exactly one command:

    netra

There are no command-line options. Every operator-configurable session value is requested interactively inside NETRA. No menu item is preselected, and an empty answer never means yes, no, or acceptance of a suggested value.

## Required interactive configuration

Before starting the capture, NETRA explicitly asks the operator to set:

1. **Results directory** — an absolute path. NETRA does not silently choose a home-directory folder.
2. **Capture interface** — NETRA prefers the interface that carries the default route. Known VPN/tunnel/container interfaces are not auto-selected; if routing is ambiguous or only a virtual interface is available, the operator chooses from the displayed interfaces.
3. **Capture duration** — choose a finite duration (1 minute to 1 year) or unlimited capture until Ctrl+C. Unlimited capture has no NETRA wall-clock timeout.
4. **Capture mode** — managed mode or Wi-Fi monitor mode when the selected adapter and required tools support it. A disconnected Wi-Fi adapter without an IP address is still selectable for monitor mode.
5. **Local scan scopes** — in managed mode NETRA enumerates bounded private/link-local IPv4 subnets on the selected interface. In monitor mode it does not invent or auto-select an IP subnet: the scan scope remains empty until a selected open AP is explicitly joined and DHCP/network configuration succeeds. Subnets larger than 4096 addresses are excluded.
6. **Optional decryption keys** — an operator-provided TLS key-log file and, after selecting a captured WPA/WPA2-Personal AP, an optional passphrase entered without echo. Credentials are never written to the report or SQLite.
7. **Capture start** — an explicit yes/no answer. A finite duration is enforced by the process supervisor; monitor-mode surveys receive the exact requested duration, followed by a short interrupt/terminate/kill escalation if the capture process ignores shutdown.
8. **Monitor-mode AP selection** — after a passive Wi-Fi survey NETRA prints the observed SSID/BSSID/channel/signal/security/client inventory. Choose one AP to focus offline DPI, or `0` to keep a passive multi-AP survey. A selected protected AP is not joined and does not trigger IP/subnet scans; without a valid key and captured handshake, protected data remains encrypted. A selected open AP can be joined only after two explicit confirmations (authorization and association). Only after successful association does NETRA discover an assigned local scope and ask separately before active host inventory.
9. **Active network assessment** — an explicit yes/no answer for each discovered local scope.
10. **Asset selection** — after discovery and the fast TCP inventory, NETRA prints a numbered device table with IP, hostname, MAC/vendor when available, and open services. Select every discovered host with `ALL`, multiple hosts with values such as `1,3,5`, a range such as `2-6`, or `NONE` to keep only the fast inventory. No arbitrary IP can be added; every selectable address came from the current approved discovery results.
11. **Full port profile** — every selected host receives a full TCP 1–65535 inventory. Choose full UDP 1–65535 or UDP top-100 for the same selected host set. Selecting `ALL` applies the chosen profile to every discovered host.
12. **Optional operations** — each long-running operation is offered separately and requires an explicit yes/no answer: Metasploit auxiliary version checks, Nmap safe NSE, Nikto, local host audit, full TCP sweep, UDP sweep and verbose packet dissection.
13. **Missing tool installation** — an explicit yes/no answer before installing all missing recommended diagnostic packages.

All yes/no questions require \`да\` or \`нет\`. Pressing Enter without an answer causes the question to be repeated. Numeric fields and menu selections are validated and must be entered explicitly.

## Session artifacts

Each successful run directory contains:

- report.txt — concise run summary, scope, findings, coverage and cross-source conclusions.
- traffic_capture.pcapng — original packet capture and raw evidence.
- diagnostics.log — verbose tool stdout/stderr, airodump CSV/NETXML and optional per-frame explanations.

The terminal is the only user interface. Large tool transcripts and frame-by-frame details are intentionally kept out of the concise report. SQLite stores parsed metadata for every indexed frame under the session run_tag; the PCAPNG remains the source of truth for packet payload evidence.

The session directory is created under the results directory explicitly supplied during interactive setup. Packet captures and reports can contain sensitive network information.

## Wi-Fi monitor mode and application activity

Monitor mode is a passive RF survey first. It lists access points observed during the time-limited capture and allows the operator to focus the saved PCAPNG on a selected BSSID. It does not require the adapter to have an IPv4 address or be associated with a network. If the airodump CSV is absent or incomplete, NETRA reconstructs a minimal SSID/BSSID/client inventory from 802.11 management frames in the saved PCAPNG.

For an open AP, association is optional and requires explicit confirmation that the operator owns the network or has permission to assess it. NETRA then requests a separate confirmation before joining. A successful join may provide an IPv4 scope for the normal explicitly approved host inventory. If joining fails or DHCP does not provide an eligible scope, NETRA does not substitute a guessed subnet.

For a protected AP, NETRA stays passive. If the operator supplies the correct WPA/WPA2-Personal key and the capture contains the necessary four-way handshake and relevant frames, TShark may decrypt the selected BSSID offline. NETRA does not perform deauthentication, forced reconnects, password guessing or cracking. WPA-Enterprise is not handled by the Personal-key prompt.

Application activity summaries are produced during packet indexing even when full per-frame detail is disabled. They can describe visible DNS lookups, unencrypted HTTP methods/paths, TLS SNI/ALPN, DHCP hostnames/message types, LLMNR/NetBIOS lookups, SSDP/UPnP discovery, and selected FTP/SMB2/SIP metadata. HTTP query strings are omitted from activity summaries. The original PCAPNG remains the source evidence.

An open Wi-Fi network is not the same as unencrypted application traffic. HTTPS/TLS and QUIC application contents remain encrypted even on an open AP. Without the appropriate session keys, NETRA can show endpoints, timing, sizes, DNS and visible handshake metadata, but it cannot reconstruct private page contents or application messages. A generic `data` dissector result is not treated as proof of malicious traffic.

## Persistent SQLite evidence archive

Packet metadata is indexed from the entire PCAPNG in bounded batches and written to a local SQLite archive at `~/.local/share/netra/netra.sqlite3` (or under `$XDG_DATA_HOME/netra`). The archive stores packet metadata, IP inventory, passive ARP IP/MAC observations, TCP/UDP conversations, Nmap services, scan history, assessment runs and deterministic findings. Packet payloads and decryption secrets are not copied into SQLite. The archive is outside the per-run output folder; each session folder contains the report and original PCAPNG.

## Asset selection and full device analysis

After fast discovery and top-100 TCP inventory, NETRA displays a numbered asset table. Each row includes the discovered IP address and, when Nmap supplied them, hostname, MAC/vendor and open service list. Select `ALL` to audit every discovered host, a comma-separated set such as `1,3,5`, a range such as `2-6`, or `NONE` to skip extended port scans. Selection is constrained to the current discovered inventory and the approved local CIDRs.

Every selected host receives a full TCP port inventory 1–65535 and OS fingerprinting when privileges allow. The operator then chooses full UDP 1–65535 or UDP top-100 for the selected set. Nmap XML is parsed into Russian summaries of open, closed, filtered and open|filtered states, including compressed `extraports` ranges. The report records the operator's selection, exact commands, progress, stderr, exit codes and durations. Per-device traffic analysis applies a Wireshark display filter to both traffic directions.

If `NONE` is selected, all extended TCP/UDP sweeps are skipped; no fallback all-host sweep is started.

## Terminal intelligence console

The final screen is rendered directly in the terminal with ANSI color and box-drawing characters; no browser or graphical desktop is required. It contains:

- **System metrics:** discovered hosts, captured packets, traffic volume, open services and findings.
- **Logical scope map:** discovered hosts grouped under the approved subnet they belong to. Branches indicate subnet membership only, not physical links, switch ports or routing paths.
- **Asset inventory:** IP, hostname, MAC/vendor, open services, selected audit targets and TCP/UDP scan coverage.
- **Protocol and traffic-class bars:** packet counts from the capture index.
- **Top flows and findings:** endpoint/port pairs and evidence-based review items.

The pre-scan asset selector remains interactive: `ALL` selects every discovered host, `1,3,5` selects individual entries, `2-6` selects a range, and `NONE` skips extended TCP/UDP sweeps. The full TCP sweep and the chosen UDP profile apply to the same selected host set. If the operator chooses `NONE`, NETRA does not silently fall back to an all-host full sweep.

The map is explicitly a logical subnet view. NETRA does not infer physical topology from a list of discovered IP addresses.

## Decryption

TLS decryption is attempted only when an operator supplies an existing NSS/Wireshark key-log file. Wi-Fi WPA/WPA2 Personal decryption is available only in monitor mode with an operator-supplied SSID/passphrase and a suitable captured four-way handshake. NETRA derives the WPA-Personal PSK locally and stores only that 256-bit key in a short-lived mode-0600 Wireshark profile, not the passphrase itself. The key is not placed in command arguments, reports, SQLite or the session folder; the temporary profile is removed when the run closes. No handshake is forced with deauthentication. WPA3 personal traffic needs a connection-specific PMK; a passphrase alone is not sufficient. HTTPS/TLS without applicable session secrets remains encrypted.

## Live tool output

NETRA mirrors human-readable stdout/stderr from launched utilities into the terminal and `report.txt`. Large verbose packet dissections (`TShark -V`) are written incrementally to `report.txt` without mirroring tens of megabytes to the interactive terminal. Each command line is printed before launch. Debug records include return code, byte counts, timeout/disk-guard state, start/end timestamps and elapsed time. Key scan-selection answers are recorded in the report. Python exceptions include a full traceback. NETRA obtains a sudo timestamp from the foreground terminal and refreshes it during long sessions; the NETRA process and its files remain owned by the ordinary user. Do not run `sudo netra`.

Machine-readable Nmap XML is kept in memory and in the report for parsing, but is not dumped raw onto the terminal. Nmap's human-readable diagnostics/progress from stderr remain visible.

## Reconnaissance workflow

NETRA inventories installed Kali tools and Debian packages, then asks once whether to install missing recommended diagnostic packages. If apt-get update fails, package installation is stopped instead of continuing with stale package indexes. It collects system/network diagnostics, captures traffic and runs offline DPI after the operator has selected all session settings.

If active local-network assessment is approved, Nmap first performs host discovery using \`-sn\` without port inventory. It then runs a quick \`-F\` service scan of the 100 most common TCP ports. Metasploit's selected auxiliary version-identification modules run immediately after that fast scan, before optional long port sweeps.

The report can also include potential exposure indicators, curated safe NSE results, RPC/NFS/SMB metadata, TLS checks, web fingerprints and local SearchSploit references. NETRA-authored report headings, findings, device inventory and recommendations are in Russian; third-party utility output, protocol names, product names, CPEs and CVE identifiers retain their original technical wording.

## Full port scans and debug output

After discovery and the fast TCP top-100 inventory, NETRA prints the discovered-device table before asking for the audit target set. The selection is restricted to that current inventory:

- `ALL`: full TCP 1–65535 for every discovered host, then the selected UDP profile for that same set.
- `1,3,5` or `2-6`: full TCP and the selected UDP profile only for those devices.
- `NONE`: keep the fast TCP inventory and skip the extended TCP/UDP sweeps.

For selected hosts, Nmap XML is parsed and complete command lines, progress, stderr, exit codes and structured port-state counts are retained in `report.txt`. Full UDP 1–65535 can take a long time; top-100 is the practical first-pass choice for a live network. The report includes open/open|filtered ports and aggregate closed/filtered counts from Nmap's `extraports` summaries.

## Deterministic Russian protocol explanations — no AI

NETRA uses TShark/Wireshark dissectors plus a local rule-based Russian explanation layer. When enabled, the stream indexer writes a Russian explanation for every captured frame: timestamp, endpoints, MAC/IP addresses, ports, protocol stack, frame length, classification, DNS queries, TLS SNI and supported HTTP/Wi-Fi metadata. Every non-empty extra field collected by NETRA is written into that frame's Russian explanation. Known fields receive Russian labels: TCP flags/streams/windows, IP TTL, DNS query types/response codes, TLS record/handshake metadata, HTTP host/method/URI/status, QUIC version, ICMP types, Wi-Fi BSSID/SA/DA/subtype/protected/sequence, radiotap signal/frequency and EAPOL type. Any field without a local dictionary entry is still retained with its exact Wireshark field identifier and raw value, and is marked as not yet described. `tshark -V` can also be run for every frame to preserve the full dissector tree. NETRA does not invent meanings for unknown fields.

This is deterministic protocol decoding, not an AI model. It can explain the fields exposed by installed Wireshark dissectors, but it cannot infer application semantics that are not present in the capture. Encrypted TLS/HTTPS/QUIC and WPA/WPA2 payloads are decoded only when valid session secrets or the operator's Wi-Fi credentials and a suitable four-way handshake are available. WPA3, missing handshakes, certificate pinning/application encryption, truncated captures and unsupported proprietary protocols can remain opaque. No deauthentication or forced handshake is used.

## Automated evidence and analysis

The final report includes the observed interface topology, addresses, directly connected routes, gateways and neighbour-cache size; protocol counts; DNS names; TLS SNI; active IPs; open services; packet-classification warnings; deterministic exposure hypotheses; changes relative to the existing SQLite inventory; and explicit limitations. Rules distinguish the evidence (for example, an open TCP port) from the hypothesis (for example, a service may be unnecessarily exposed). A port number alone is never reported as a confirmed CVE.

## Scope and execution policy

- Active network scans are restricted to private/link-local IPv4 subnets detected on the selected interface.
- Each subnet must contain no more than 4096 addresses in this release.
- All detected eligible local subnets are selected automatically, but active scanning still requires a separate explicit yes/no approval.
- NSE targets-sniffer runs in a dedicated passive -sL phase with --script-args=newtargets,max-newtargets=256; it does not perform port checks in that phase.
- Every address reported by targets-sniffer is filtered again against the operator-approved local CIDRs before it is added to the active scan inventory. Out-of-scope addresses are rejected and counted.
- The generic safe NSE category is not run as a blanket scan. NETRA selects a bounded allowlist of service-specific, non-exploitative scripts from observed open ports. NSE XML results are parsed and retained as structured evidence.
- A specific device IP must be present in the current discovery results; arbitrary IPs and remote routed ranges are not accepted by the focused-device prompt.
- High-impact or attack-oriented tools are not launched automatically.
- Metasploit is limited to auxiliary version-identification modules. SearchSploit performs local reference lookup only.
- No exploit modules, payloads, credential attacks, brute force, deauthentication, packet injection or DoS checks are run.
- Exposure findings are indicators for review, not proof of vulnerability or compromise.
- No Ollama, local/cloud LLM, cloud API or external AI service is used; Russian explanations are deterministic protocol dissector/rule output.
- Decryption is attempted only with keys explicitly supplied by the operator.
- NETRA stays unprivileged. It acquires and refreshes a sudo timestamp from the controlling terminal for privileged child utilities; if authentication fails, the report records the failure instead of claiming those checks succeeded.

## Install

    git clone https://github.com/alexalxandrov/NETRA.git
    cd NETRA
    bash scripts/install-kali.sh
    netra

The installer installs the base capture stack. On first run, NETRA inventories tools and asks explicitly whether to install missing recommended packages. It uses system Python; no venv, Qt or Docker is required.

## Development and tests

Create an isolated development environment (recommended on Kali because the system Python is externally managed):

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -e ".[dev]"

Run the full unit suite:

    python -m pytest -q

Run the terminal inventory and selection tests only:

    python -m pytest -q tests/test_device_analysis.py

Run the terminal intelligence screen tests only:

    python -m pytest -q tests/test_terminal_ui.py

Run Wi-Fi AP parsing and selection tests:

    python -m pytest -q tests/test_wifi.py tests/test_monitor_capture.py

Run application-activity explanation tests:

    python -m pytest -q tests/test_activity.py

Run the enforced capture-deadline test:

    python -m pytest -q tests/test_capture_timeout.py

Run syntax compilation and package build checks:

    python -m compileall -q netra tests
    python -m pip install build
    python -m build

### Manual test checklist

1. Run `netra` in a real terminal and approve only a local subnet you own or are authorized to assess.
2. Confirm the discovered-device table prints IPs and, when detected, hostname, MAC/vendor and open TCP services.
3. Enter `ALL` on a small lab subnet. Confirm the report contains a full TCP `-p-` command for all discovered hosts and then asks for the UDP profile.
4. Repeat with `1,3` and confirm only those numbered hosts appear in the full TCP and UDP commands.
5. Repeat with `NONE`. Confirm no full TCP/UDP command runs and the report records that the quick inventory was retained.
6. Check the final terminal screen: host/packet/byte/service counters, logical subnet grouping, protocol bars, scan coverage, top flows and findings.
7. Inspect the run directory. It must contain `report.txt` and `traffic_capture.pcapng` only; no `*.html` file should exist.
8. Open `report.txt` and verify each scan's exact command, exit status, duration and operator selection.

Use full UDP 1–65535 only on a controlled lab network and when its runtime is acceptable.

NETRA is an evidence collection and defensive assessment aid, not a guarantee of complete visibility or a vulnerability verdict.


## 0.6.1 — discovery evidence and undecoded payloads

Host discovery now accepts only explicit alive-host lines from `fping -a` stdout and valid address/MAC rows from `arp-scan` stdout. Error output is retained as diagnostics but can never add an IP address to the live-host inventory.

TShark's generic `data` classification is reported separately as `unclassified_payload`, not as ordinary traffic. The report provides bounded top-flow metadata (endpoints, ports, packet counts and bytes) without dumping payload bytes. This classification does not imply encryption, maliciousness or compromise.


## 0.7.0 — scoped NSE discovery, structured service evidence and Russian reports

- Added a dedicated Nmap NSE targets-sniffer phase using --script-args=newtargets, max-newtargets=256, a five-second listen window and the selected interface.
- The NSE phase uses Nmap list-scan mode (-sL); discovered addresses are extracted from Nmap XML and checked against the explicitly approved local CIDRs before they can enter the active host inventory.
- Added a curated service-specific NSE allowlist instead of launching every script in the broad safe category. Results are captured as XML, parsed, merged with service inventory and saved to the SQLite evidence archive.
- Nmap XML parsing now retains host state/reason, OS-match accuracy, service detection method/confidence, CPE identifiers and host/port NSE script output.
- The final report now includes a Russian-language device-by-device inventory with open ports, service/product/version, CPE and NSE evidence. NETRA-authored report headings and severity labels are localized; raw third-party utility output and technical identifiers remain unchanged.
- A failed apt-get update now stops package installation instead of attempting to install against stale indexes.


## 0.9.4 deep evidence analysis

NETRA correlates the PCAPNG capture, Wi-Fi AP inventory, per-run MAC observations, local OUI vendor results and active Nmap inventory under one unique run_tag. The same ID is stored with packet rows, AP/MAC observations, scan-run records, assessments and findings, so one session can be distinguished from older captures and scans.

The streaming DPI indexer intersects its core fields and up to 1,500 additional metadata fields with the field registry advertised by the installed TShark build. It covers broad protocol families including IP/TCP/UDP, DNS, TLS, HTTP, Wi-Fi, DHCP, LLDP/CDP, SNMP, SMB, SIP, MQTT, NTP, STUN, industrial protocols and more when the local dissector supports them. Credential-bearing fields and raw payload blobs are excluded from the metadata index. Unsupported optional fields are skipped rather than invalidating the full index. IEEE 802.11 frames use wlan.sa, wlan.da, wlan.ta, wlan.ra and wlan.bssid when Ethernet/IP addresses are absent. Management, control, data and EAPOL traffic are classified separately. Every indexed frame retains decoded metadata in SQLite; raw payload remains in PCAPNG.

Hardware identification uses installed local vendor sources where available: Wireshark manuf, Nmap MAC-prefix databases and IEEE OUI/IAB files from ieee-data. OUI identifies an address-allocation vendor, not an exact hardware model. Device-role/model hypotheses need additional evidence such as DHCP vendor class, LLDP/CDP, SNMP, UPnP/SSDP, service fingerprints and hostnames. Evidence and confidence are reported separately.

The dissector layer cannot decrypt WPA/WPA2/WPA3, TLS or QUIC by itself. WPA analysis needs the matching key and captured handshake; TLS needs session secrets. Unsupported or proprietary protocols remain opaque. No analyser can explain bytes that were not captured or are cryptographically inaccessible.

### Offline analysis — no Ollama, no cloud, no external AI

NETRA does not connect to Ollama, cloud AI APIs, hosted inference, or external analysis services. This 0.9.4 build does not invoke a neural model; interpretation runs locally through Wireshark/TShark dissectors, protocol-specific parsers, deterministic classification rules, local vendor databases, Nmap/Metasploit results and run-scoped SQLite correlation.

The analysis engine must distinguish:
- **Observed fact** — a field decoded from a captured frame, an AP/client observation, a local OUI record, or a scanner result.
- **Correlation** — multiple independent observations linked to the same run, MAC, BSSID, IP, hostname or service.
- **Hypothesis** — a probable device role, protocol behaviour or security issue with explicit confidence and supporting evidence.
- **Unknown / unavailable** — data not present in the capture, not decoded by the installed dissector, hidden by encryption, or not attributable with sufficient confidence.

No program can literally decode every byte or identify every physical device. WPA/WPA2/WPA3, TLS and QUIC payloads remain cryptographically protected unless the appropriate keys and capture context are available. A manufacturer OUI identifies an address allocation, not a specific model. Proprietary or unsupported protocols must be reported as unknown rather than guessed.

The report is intentionally compact. Full packet metadata remains indexed in the local SQLite archive under the exact run_tag; original payload evidence remains in traffic_capture.pcapng; verbose subprocess output and optional per-frame explanations are stored in diagnostics.log. The terminal displays progress for capture, parsing/indexing, correlation, vendor enrichment and each external scanner stage.

### Metasploit policy

Metasploit includes allowlisted auxiliary/scanner modules for HTTP/HTTPS, SSH, SMB, FTP, SMTP, Telnet, MySQL, PostgreSQL, RDP, Microsoft SQL Server, SNMP, VNC, Redis, LDAP and NFS. HTTP checks include version, headers, OPTIONS, title and robots.txt; SMB share enumeration is read-only and separately consented. SMB MS17-010 indicator checking is offered separately and requires separate operator confirmation. NETRA rejects non-scanner module names in its resource-script builder. It does not run exploit modules, payloads, persistence, brute force, credential guessing, deauthentication or denial-of-service actions.

### Progress and diagnostics

Subprocess stages display elapsed-time/output progress; PCAP indexing displays a frame counter and percentage when capinfos provides a total. report.txt avoids embedding large Nmap XML, tool transcripts and per-frame dumps. Those are retained in diagnostics.log where applicable.

The repository ignores local REPORTS directories, PCAP/PCAPNG, SQLite and diagnostics artifacts. Do not commit real network captures or generated reports.


## 0.9.4 evidence-scored device fingerprinting

The offline expert engine now interprets open services and protocol/device facts with a local rule knowledge base. It covers common infrastructure, Windows/Unix hosts, printers, video devices, NAS/file storage, databases, web services, VoIP, IoT/OT and virtualization platforms. Service explanations include purpose and operational context.

Each device-role hypothesis lists its supporting evidence families (for example DHCP vendor class, LLDP/CDP, SNMP, hostname, OS fingerprint, or open service set). Confidence is categorical and conservative. The internal rule score is an ordering aid, **not a probability**. Competing hypotheses remain visible rather than being forced into one exact model.

A MAC OUI vendor is never used alone to assert a device type or model. A port number is not a vulnerability finding. Service interpretation distinguishes what was observed from context that should be reviewed by the operator. Unsupported service identities remain unknown.

All interpretation is deterministic and local. No neural model, Ollama, cloud AI or external inference service is used.
