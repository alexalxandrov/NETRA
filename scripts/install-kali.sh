#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This helper targets Kali/Debian systems with apt." >&2
  exit 1
fi

sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pyside6.qtwidgets python3-pyside6.qtcore tshark wireshark-common nmap

python3 -m venv --system-site-packages .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install --no-deps -e .

echo
echo "NETRA installed in the project virtual environment."
echo "Run: .venv/bin/netra"
echo "Live capture may require membership in the wireshark group or approved dumpcap capabilities."
echo "Do not run the whole GUI as root unless your local policy specifically requires it."
