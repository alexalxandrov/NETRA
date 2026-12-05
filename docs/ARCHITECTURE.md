# NETRA architecture

## Principles

- Terminal-only interactive application; no graphical interface or desktop launcher.
- Local-first: captures, reports and evidence remain on the user's machine.
- Passive observation by default; active inventory is a separate, explicitly confirmed phase.
- Child processes are started with executable + argument arrays, never through an arbitrary shell.
- Original packet captures are preserved separately from derived analysis.
- Run artifacts are written as text reports plus the original PCAPNG capture.

## Modules

- `netra.cli`: terminal interface, workflow orchestration, capture lifecycle, analysis, scanning and report generation.
- `netra.core.packet`: TShark field decoding and chunk-safe streaming parser.
- `netra.core.database`: SQLite schema, forward migrations, batch packet ingestion, device/session/network/service/scan history.
- `netra.core.discovery`: local network discovery helpers.
- `netra.core.nmap`: safe parsing of Nmap XML output.
- `netra.core.wifi`: Wi-Fi data parsing helpers.
- `netra.core.targets`: strict literal IP/CIDR validation.
- `netra.core.i18n`: Russian and English labels.

## Capture workflow

The operator selects either ordinary Network capture or Wi-Fi Monitor AUTO and specifies a duration in minutes. Analysis and active scanning do not run during the capture phase.

Network mode captures on the selected managed interface. Wi-Fi Monitor AUTO uses `airmon-ng` to enable monitor mode and `airodump-ng` for passive channel hopping. If NETRA changed the interface mode, it attempts to stop monitor mode and restore the previous NetworkManager connection. Restoration is driver- and adapter-dependent and is recorded in the run archive.

A single radio hops between channels and therefore cannot capture every channel continuously. Encrypted wireless payloads remain encrypted.

## Analysis and assessment

After capture, TShark derives protocol hierarchy, TCP/UDP conversations, IP endpoints, expert diagnostics, packet indexes and verbose packet dissection.

Nmap discovery and TCP service inventory are restricted to explicitly authorized private or link-local targets. Active stages require confirmation. Safe-category NSE checks and heuristic potential-entry-point reporting are used as defensive review aids. Optional Nikto checks and Metasploit integrations are separately confirmed; Metasploit is limited to auxiliary version-identification scanners.

NETRA does not run exploit modules, payloads, credential attacks, brute force, deauthentication or traffic injection. Heuristic exposure findings are not confirmed vulnerabilities.

## Evidence archive

Each run is stored under `~/.local/share/netra/runs/` with a unique timestamped directory. The archive includes the original PCAPNG, terminal transcript, process logs, metadata, derived text reports and a final summary. Evidence remains local and is not uploaded to a cloud service.

## Known limitations

- Monitor-mode switching and connection restoration depend on the adapter, driver and NetworkManager state; validate on the target machine.
- One wireless radio cannot listen to all channels simultaneously.
- Encrypted traffic cannot be decrypted without valid keys/material.
- Potential-entry-point findings are heuristic and do not replace authenticated vulnerability assessment.
- Visibility is limited to traffic observable by the selected interface.
