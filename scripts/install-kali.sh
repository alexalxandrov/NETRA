#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This installer targets Kali/Debian systems with apt." >&2
  exit 1
fi

if ! sudo apt-get update; then
  if [[ -f /etc/apt/sources.list.d/kali.sources ]]; then
    sudo apt-get -o Dir::Etc::sourcelist="/etc/apt/sources.list.d/kali.sources" \
      -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0" update
  else
    echo "APT update failed; no standard Kali deb822 source found." >&2
    exit 1
  fi
fi

sudo apt-get install -y python3 python3-setuptools python3-wheel tshark wireshark-common tcpdump nmap iw aircrack-ng nikto

# Optional broader diagnostic toolkit. Only packages present in the configured
# Kali/Debian repositories are selected; unavailable package names are skipped.
if [[ "${NETRA_INSTALL_EXTENDED_TOOLS:-0}" == "1" ]]; then
  extended_packages=(
    arp-scan netdiscover fping iputils-arping traceroute mtr-tiny dnsutils whois ethtool lsof
    lynis chkrootkit rkhunter whatweb wafw00f sslscan testssl.sh sslyze exploitdb
    smbclient nfs-common rpcbind ldap-utils snmp clamav yara iperf3 netcat-openbsd
    socat enum4linux-ng
  )
  available_packages=()
  for package in "${extended_packages[@]}"; do
    if apt-cache show "$package" >/dev/null 2>&1; then
      available_packages+=("$package")
    else
      echo "Skipping unavailable package: $package"
    fi
  done
  if (( ${#available_packages[@]} > 0 )); then
    sudo apt-get install -y "${available_packages[@]}"
  fi
fi

if [[ "${NETRA_INSTALL_METASPLOIT:-0}" == "1" ]]; then
  sudo apt-get install -y metasploit-framework
fi

# Remove the legacy desktop launcher/icon created by older graphical NETRA builds.
rm -f "$HOME/.local/share/applications/netra.desktop"
rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/netra.svg"
rmdir --ignore-fail-on-non-empty "$HOME/.local/share/icons/hicolor/scalable/apps" \
  "$HOME/.local/share/icons/hicolor/scalable" "$HOME/.local/share/icons/hicolor" \
  "$HOME/.local/share/icons" 2>/dev/null || true

install -d "$HOME/.local/bin"
cat > "$HOME/.local/bin/netra" <<EOF
#!/bin/sh
NETRA_ROOT="$ROOT"
export PYTHONPATH="\$NETRA_ROOT\${PYTHONPATH:+:\$PYTHONPATH}"
exec /usr/bin/python3 -m netra "\$@"
EOF
chmod 0755 "$HOME/.local/bin/netra"

echo
echo "NETRA terminal edition installed."
echo "Run: $HOME/.local/bin/netra"
echo "Optional Metasploit install: NETRA_INSTALL_METASPLOIT=1 bash scripts/install-kali.sh"
echo "No GUI, Qt, desktop launcher, venv or pip install is used."
echo "Configure capture permission via the distribution's dumpcap/wireshark policy."
echo "Do not run the entire NETRA process as root unless local policy requires it."
