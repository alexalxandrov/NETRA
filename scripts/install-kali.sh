#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This helper targets Kali/Debian systems with apt." >&2
  exit 1
fi

# Prefer a normal system APT update. If unrelated third-party sources fail,
# refresh only the official Kali source without changing or disabling other sources.
if ! sudo apt-get update; then
  if [[ -f /etc/apt/sources.list.d/kali.sources ]]; then
    sudo apt-get \
      -o Dir::Etc::sourcelist="/etc/apt/sources.list.d/kali.sources" \
      -o Dir::Etc::sourceparts="-" \
      -o APT::Get::List-Cleanup="0" \
      update
  else
    echo "APT update failed and the standard Kali deb822 source was not found." >&2
    exit 1
  fi
fi

sudo apt-get install -y python3 python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore python3-setuptools python3-wheel tshark wireshark-common nmap

install -d "$HOME/.local/bin" "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/scalable/apps"
cat > "$HOME/.local/bin/netra" <<EOF
#!/bin/sh
NETRA_ROOT="$ROOT"
export PYTHONPATH="\$NETRA_ROOT\${PYTHONPATH:+:\$PYTHONPATH}"
exec /usr/bin/python3 -m netra "\$@"
EOF
chmod 0755 "$HOME/.local/bin/netra"

sed "s|^Exec=netra$|Exec=$HOME/.local/bin/netra|" data/netra.desktop > "$HOME/.local/share/applications/netra.desktop"
install -m 0644 data/icons/hicolor/scalable/apps/netra.svg "$HOME/.local/share/icons/hicolor/scalable/apps/netra.svg"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME/.local/share/applications" || true
fi

echo
echo "NETRA installed with the system Python and Kali's APT-managed PySide6."
echo "Run: $HOME/.local/bin/netra"
echo "No Python virtual environment is created."
echo "Live capture may require membership in the wireshark group or approved dumpcap capabilities."
echo "Do not run the whole GUI as root unless your local policy specifically requires it."
