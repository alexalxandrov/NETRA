# NETRA architecture

## Design principles

- Local-first: all persistent state is stored under the user's local data directory.
- Passive by default: live capture observes an explicitly selected interface.
- Active inventory is a separate action with a literal IP/CIDR target and a confirmation dialog.
- No arbitrary shell: subprocesses are launched with an executable and argument array; no shell interpreter is used.
- The embedded console is output-only.
- Original live captures are retained as PCAPNG when dumpcap is available. Decoded metadata is indexed in SQLite.
- Offline analysis reads the selected source file without modifying it.

## Components

- netra.ui.main_window: navigation, pages, controls, process lifecycle and presentation.
- netra.ui.terminal: bounded, read-only process output with ANSI color handling.
- netra.core.database: SQLite event, device and packet memory.
- netra.core.targets: strict IP/CIDR validation for active inventory.
- netra.core.i18n: Russian and English interface strings.

## Process model

NETRA starts TShark and dumpcap as separate processes for live decoded display and raw PCAPNG retention. Nmap is only started after explicit target validation and user confirmation. Commands are never passed through shell=True or a shell prompt.

## Current limitations

The first foundation does not yet implement a complete Wi-Fi monitor-mode controller, session reconstruction, protocol-specific forensic dissectors, network fingerprinting, encrypted archive storage, or a full Debian package. These are separate milestones and must be implemented with tests.
