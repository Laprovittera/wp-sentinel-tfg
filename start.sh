#!/usr/bin/env bash
# WP Sentinel - start the web UI and API.
# Run: ./start.sh
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  echo "[start] virtualenv missing - running ./setup.sh"
  ./setup.sh
fi
source .venv/bin/activate

# load .env into the environment (without exporting secrets into history)
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

export PATH="$HOME/.local/bin:$PATH"

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"

echo "== WP Sentinel =="
echo "  Web UI : http://$HOST:$PORT"
echo "  (Ctrl+C to stop)"

exec python -m wpsentinel.web.backend
