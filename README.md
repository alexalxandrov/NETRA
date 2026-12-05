# NETRA 0.5.0

NETRA — Network Environment Tracking & Reconnaissance Archive — is a terminal-only network capture, DPI and authorized local-network assessment workflow for Kali Linux and Debian.

Start NETRA with exactly one command:

    netra

There are no command-line options. Every operator-configurable session value is requested interactively inside NETRA. No menu item is preselected, and an empty answer never means yes, no, or acceptance of a suggested value.

## Required interactive configuration

Before starting the capture, NETRA explicitly asks the operator to set:

1. **Results directory** — an absolute path. NETRA does not silently choose a home-directory folder.
2. **Capture interface** — selected by number from available TShark-capable interfaces. The menu shows link state, IPv4 addresses and whether the interface is Wi-Fi.
3. **Capture duration** — an explicit integer number of minutes (1–1440).
4. **Capture mode** — managed mode or Wi-Fi monitor mode when the selected adapter and required tools support it.
5. **Scan scope** — one or more of the private/link-local IPv4 subnets discovered on the selected interface, or an explicit selection to skip active scanning.
6. **Capture start** — an explicit yes/no answer.
7. **Active network assessment** — an explicit yes/no answer for the selected scope(s).
8. **Optional operations** — each long-running operation is offered separately and requires an explicit yes/no answer: Metasploit, Nmap safe NSE, Nikto, local host audit, full TCP sweep, UDP sweep and verbose packet dissection.
9. **Missing tool installation** — an explicit yes/no answer before installing all missing recommended diagnostic packages.

All yes/no questions require \`да\` or \`нет\`. Pressing Enter without an answer causes the question to be repeated. Numeric fields and menu selections are validated and must be entered explicitly.

## Exactly two evidence files

Every successful run directory contains exactly:

- \`report.txt\` — complete human-readable report, command lines, stdout/stderr, exit codes, duration, tool inventory, local diagnostics, packet analysis and reconnaissance results.
- \`traffic_capture.pcapng\` — original packet capture.

No individual tool logs, XML files, JSON inventories, debug sidecars or intermediate scan reports are left in the run directory. Nmap XML is parsed in memory and its command output is embedded in the report. Temporary working files are created only under the system temporary directory and removed after use.

The session directory is created under the results directory explicitly supplied during interactive setup. Packet captures and reports can contain sensitive network information.

## Live tool output

NETRA mirrors the live stdout/stderr output of each launched utility directly into the terminal while also saving it in `report.txt`. Tool diagnostics are shown under a `[TOOL OUTPUT]` heading, interleaved with NETRA's own stage/status messages, so the operator can see what Nmap, TShark, APT, Metasploit and other utilities are doing while they run.

Machine-readable Nmap XML is kept in memory and in the report for parsing, but is not dumped raw onto the terminal. Nmap's human-readable diagnostics/progress from stderr remain visible.

## Reconnaissance workflow

NETRA inventories installed Kali tools and Debian packages, then asks once whether to install missing recommended diagnostic packages. It collects system/network diagnostics, captures traffic and runs offline DPI after the operator has selected all session settings.

If active local-network assessment is approved, Nmap first performs host discovery using \`-sn\` without port inventory. It then runs a quick \`-F\` service scan of the 100 most common TCP ports. Metasploit's selected auxiliary version-identification modules run immediately after that fast scan, before optional long port sweeps.

The report can also include potential exposure indicators, safe-category NSE results, RPC/NFS/SMB metadata, TLS checks, web fingerprints and local SearchSploit references.

## Optional long-running checks

Each optional operation is offered separately and requires an explicit answer: Metasploit, Nmap safe NSE, Nikto, local host audit, full TCP ports 1–65535, UDP top-50 and verbose dissection of the first 3000 captured frames.

## Scope and execution policy

- Active network scans are restricted to private/link-local IPv4 subnets detected on the selected interface.
- Each subnet must contain no more than 4096 addresses in this release.
- The operator must explicitly select the exact subnet(s) to scan.
- High-impact or attack-oriented tools are not launched automatically.
- Metasploit is limited to auxiliary version-identification modules. SearchSploit performs local reference lookup only.
- No exploit modules, payloads, credential attacks, brute force, deauthentication, packet injection or DoS checks are run.
- Exposure findings are indicators for review, not proof of vulnerability or compromise.

## Install

    git clone https://github.com/alexalxandrov/NETRA.git
    cd NETRA
    bash scripts/install-kali.sh
    netra

The installer installs the base capture stack. On first run, NETRA inventories tools and asks explicitly whether to install missing recommended packages. It uses system Python; no venv, Qt or Docker is required.

## Development

    pytest -q
    python -m build

NETRA is an evidence collection and defensive assessment aid, not a guarantee of complete visibility or a vulnerability verdict.
