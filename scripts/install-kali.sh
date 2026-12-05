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

sudo apt-get install -y python3 python3-setuptools python3-wheel tshark wireshark-common nmap iw aircrack-ng nikto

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
