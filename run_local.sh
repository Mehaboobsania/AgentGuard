#!/usr/bin/env bash
# One-command local development run: creates a venv, installs dependencies,
# seeds the database (idempotent), and starts the console + API.
#
#   ./run_local.sh            # http://127.0.0.1:8000
#   PORT=8010 ./run_local.sh  # custom port
#
# To print the demo API keys: source .venv/bin/activate && cd backend && python seed.py --show-keys
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
if [ ! -d .venv ]; then
  "$PYTHON" -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt

cd backend
python seed.py

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"
echo
echo "AgentGuard starting at http://${HOST}:${PORT}"
echo "Console:   http://${HOST}:${PORT}/"
echo "API docs:  http://${HOST}:${PORT}/docs (unless DOCS_ENABLED=false)"
echo "Demo keys: cd backend && source ../.venv/bin/activate && python seed.py --show-keys"
echo
exec uvicorn main:app --host "$HOST" --port "$PORT" --reload
