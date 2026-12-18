#!/usr/bin/env bash
# Start InfoHunter on macOS/Linux (equivalent of run.ps1 on Windows).
# Usage: bash run.sh [--install-only] [extra streamlit args...]
set -euo pipefail
cd "$(dirname "$0")"
INSTALL_ONLY=0
if [ "${1:-}" = "--install-only" ]; then INSTALL_ONLY=1; shift; fi
PYTHON_BIN="${PYTHON:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "Python 3.11+ not found (set PYTHON=/path/to/python)."; exit 1; }
"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "Python 3.11+ is required."; exit 1; }
if [ ! -x .venv/bin/python ]; then
  echo "Creando entorno Python / Creating Python environment..."
  "$PYTHON_BIN" -m venv .venv
fi
digest() { if command -v sha256sum >/dev/null 2>&1; then sha256sum requirements.txt | cut -d' ' -f1;
            else shasum -a 256 requirements.txt | cut -d' ' -f1; fi; }
STAMP=.venv/.requirements.sha256
if [ ! -f "$STAMP" ] || [ "$(cat "$STAMP")" != "$(digest)" ]; then
  .venv/bin/python -m pip install -r requirements.txt
  digest > "$STAMP"
fi
[ "$INSTALL_ONLY" = "1" ] && exit 0
exec .venv/bin/python -m streamlit run app.py "$@"
