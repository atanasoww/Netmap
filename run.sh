#!/usr/bin/env bash
# Linux/macOS: създава venv при първо пускане и стартира NetMap като root (нужно за MAC/ОС).
set -e
cd "$(dirname "$0")"
command -v nmap >/dev/null || { echo "Липсва nmap: sudo apt install nmap  (или brew install nmap)"; exit 1; }
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/python -c "import flask, psutil, zeroconf, waitress" 2>/dev/null || .venv/bin/pip install -q -r requirements.txt
[ -f config.toml ] || cp config.example.toml config.toml
exec sudo .venv/bin/python -m netmap "$@"
