# NETRA architecture

## Principles

- Terminal-only interactive application; no graphical interface or desktop launcher.
- Local-first: captures, reports and evidence remain on the user's machine.
- Passive observation by default; active inventory is a separate, explicitly confirmed phase.
- Child processes are started with executable + argument arrays, never through an arbitrary shell.
- Original packet captures are preserved separately from derived analysis.
- Run artifacts are written as text reports plus the original PCAPNG capture.
- Every tool adapter has a declared execution policy and produces inspectable debug output.

## Modules

- `netra.cli`: terminal interface, workflow orchestration, capture lifecycle, analysis, scanning and report generation.
- `netra.core.toolbox`: Kali/Linux tool catalogue, binary/package inventory, local system diagnostics, execution telemetry, offline SearchSploit correlation and explicitly approved supplemental checks.
- `netra.core.packet`: TShark field decoding and chunk-safe streaming parser.
- `netra.core.database`: SQLite schema, forward migrations, batch packet ingestion, device/session/network/service/scan history.
- `netra.core.discovery`: local network discovery helpers.
- `netra.core.nmap`: safe parsing of Nmap XML output.
- `netra.core.wifi`: Wi-Fi data parsing helpers.
- `netra.core.targets`: strict literal IP/CIDR validation.
- `netra.core.i18n`: Russian and English labels.

## Tool catalogue and execution policy

The tool registry is a data catalogue, not a generic shell runner. There is no fixed maximum number of tool definitions. Each record documents binary name, category, purpose and one of three policies:

- `automatic`: local state snapshots and offline analysis.
- `approved`: a relevant, bounded check which needs operator approval and the already-confirmed local scope.
- `manual-only`: inventory-only. This includes exploit frameworks, credential attacks, packet injection/interception, fuzzing, high-rate scanning and brute-force utilities.

No tool is invoked by constructing a shell command string. Adapters use argument arrays, per-command timeouts and separate stdout/stderr files.

## Debug and evidence model

Each run is stored under `~/NETRA_Results/NETRA_YYYYMMDD_HHMMSS/` by default. `--output-dir` and `NETRA_OUTPUT_DIR` allow an explicit alternative path. Directories are owner-only and existing runs are never overwritten.

The run includes:
- `tool_inventory.txt/.json`: available/missing catalogue tools and version probes.
- `installed_packages.txt`: dpkg package/version inventory.
- `debug_environment.txt/.json` and `debug_*.txt`: OS, interface, route, neighbour, socket, wireless and resolver snapshots.
- `tool_debug.jsonl`: structured command metadata, timestamps, duration, exit code and artifact paths.
- `tool_execution_matrix.txt`: final per-tool execution disposition for the full catalogue.
- `*.debug.txt` and `*.stderr.txt`: per-command details and stderr.
- `terminal.log`: interactive terminal transcript.
- original `traffic_capture.pcapng`, process logs and derived analysis/report files.

## Capture workflow

The operator selects either ordinary Network capture or Wi-Fi Monitor AUTO and specifies a duration in minutes. Analysis and active scanning do not run during the capture phase.

Network mode captures on the selected managed interface. Wi-Fi Monitor AUTO uses `airmon-ng` to enable monitor mode and `airodump-ng` for passive channel hopping. If NETRA changed the interface mode, it attempts to stop monitor mode and restore the previous NetworkManager connection. Restoration is driver- and adapter-dependent and is recorded in the run archive.

A single radio hops between channels and therefore cannot capture every channel continuously. Encrypted wireless payloads remain encrypted.

## Analysis and assessment

After capture, TShark derives protocol hierarchy, TCP/UDP conversations, IP endpoints, expert diagnostics, packet indexes and verbose packet dissection.

Nmap discovery and TCP service inventory are restricted to explicitly authorized private or link-local targets. Active stages require confirmation. Safe-category NSE checks and heuristic potential-entry-point reporting are used as defensive review aids. Optional Nikto checks and Metasploit are separately confirmed; Metasploit is limited to auxiliary version-identification scanners.

The toolbox can repeat local host discovery with approved fping/arp-scan adapters, query RPC/NFS/SMB metadata only when Nmap has already found those services, and independently inspect the saved PCAPNG with capinfos/tcpdump. These adapters remain inside the confirmed private/link-local scope.

The toolbox may correlate discovered product/version strings against a local SearchSploit database. This is reference lookup only. TLS and web fingerprinting require separate approval. Local Lynis/rootkit indicator checks also require confirmation. Returned vulnerability references are not proof of exploitability and are never executed by NETRA.

## Known limitations

- Active network scope is currently limited to private/link-local IP/CIDR ranges of at most 4096 addresses.
- Monitor-mode switching and connection restoration depend on adapter, driver and NetworkManager state.
- One wireless radio cannot listen to all channels simultaneously.
- Encrypted traffic cannot be decrypted without valid keys/material.
- Tool inventory breadth does not imply every tool is safe or suitable for automatic execution.
- Potential-entry-point findings and version-based references are leads for review, not confirmed vulnerabilities.
- Visibility is limited to traffic observable by the selected interface.
