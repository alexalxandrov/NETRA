# NETRA architecture

## Principles

- Local-first; SQLite and PCAPNG remain on the user's machine.
- Passive observation by default.
- Active inventory is a separate, explicit, confirmed operation.
- No arbitrary shell; child processes are started with executable + argument arrays.
- The embedded process console is read-only.
- Original packet captures are kept separate from derived indexes.
- Packet and scan observations retain their source and timestamps.

## Modules

- `netra.ui.main_window`: navigation, Qt widgets, process lifecycle, capture and export flows.
- `netra.ui.terminal`: read-only output view with ANSI color handling and bounded history.
- `netra.core.packet`: TShark field decoding and chunk-safe streaming parser.
- `netra.core.database`: SQLite schema, forward migrations, batch packet ingestion, device/session/network/service/scan history.
- `netra.core.nmap`: safe parsing of Nmap XML output.
- `netra.core.wifi`: parser for cached NetworkManager Wi-Fi rows.
- `netra.core.targets`: strict literal IP/CIDR validation.
- `netra.core.i18n`: Russian and English labels.

## Data model

- `packets`: packet-level metadata; original payload remains in PCAPNG.
- `devices`: observed endpoints and later Nmap enrichment.
- `sessions`: directional endpoint/protocol/port aggregates.
- `networks`: Wi-Fi BSSID observations and signal/security history.
- `services`: Nmap service state and version observations.
- `scan_runs`: active inventory run metadata.
- `events`: application timeline and operational events.

## Capture

NETRA uses one TShark process with `-w`, `-P` and `-T fields`: it writes original PCAPNG packets while emitting decoded fields to stdout. A CI integration test verifies that this combination both preserves a PCAPNG file and emits the requested fields. TShark output is buffered across QProcess chunks before parsing. A configurable ring buffer (default 10 files × 100 MB) caps local capture growth and rotates older files. SQLite writes are batched to avoid a transaction per packet.

## Wi-Fi

The current Wi-Fi workflow reads NetworkManager's existing cache with `nmcli ... --rescan no`. It does not initiate scans or switch interfaces into monitor mode. Raw 802.11 monitor capture and adapter capability detection remain future work.

## Nmap

Nmap is invoked only after strict target validation and a confirmation dialog. Results are requested as XML on stdout; progress and diagnostics are read from stderr. XML is parsed into host, OS guess, MAC/vendor and service observations. No shell interpreter is used.

## Exports

- MINIMUM: counts, devices and events.
- STANDARD: MINIMUM plus recent packet metadata.
- FULL FORENSIC: SQLite database, process log, original PCAPNG files and SHA-256 manifest.

The full archive hashes files in streaming chunks to avoid reading large captures into memory. The archive itself is not encrypted; users should protect their local storage and exports.

## Known gaps

- Monitor-mode switching and rollback.
- Detailed Wi-Fi management and wireless frame indexing.
- Protocol-specific dissectors, TCP stream reconstruction and object extraction.
- Bidirectional session canonicalization and richer session state.
- Storage quotas, ring buffers and capture retention policy.
- Encrypted export and stronger evidence-chain auditability.
- Live testing on supported Kali adapters and distributions.
