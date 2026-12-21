#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADAPTER="$ROOT/integrations/desktop-commander"
PYTHON="${DENBOX_V3_PYTHON:-$ROOT/.venv/bin/python}"

[[ -x "$PYTHON" ]] || {
  printf 'Denbox v3 virtualenv is missing. Run: %s/scripts/bootstrap.sh\n' "$ROOT" >&2
  exit 2
}

export DESKTOP_COMMANDER_DISABLE_TELEMETRY=1
export NODE_USE_ENV_PROXY=1

cd "$ADAPTER"
npm ci --ignore-scripts --no-audit --no-fund

PYTHONPATH="$ROOT/src" "$PYTHON" - <<'PY'
from denbox_v3 import desktop_commander

state = desktop_commander.health()
if not state["healthy"]:
    raise SystemExit(f"Desktop Commander adapter failed safety validation: {state}")
print(f"desktop-commander-local {state['version']} ready")
PY
