#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${DENBOX_V3_PYTHON:-$ROOT/.venv/bin/python}"

[[ -x "$PYTHON" ]] || {
  printf 'Denbox v3 virtualenv is missing. Run: %s/scripts/bootstrap.sh\n' "$ROOT" >&2
  exit 2
}

mkdir -p "$ROOT/.scratch"
STAGE="$(mktemp -d "$ROOT/.scratch/installed-desktop-commander-smoke.XXXXXX")"
RUNTIME="$STAGE/opt/denbox-v3/runtime"
cleanup() {
  rm -rf -- "$STAGE"
}
trap cleanup EXIT

"$ROOT/scripts/install.sh" "$STAGE"
[[ ! -e "$RUNTIME/.venv" ]]
[[ -f "$RUNTIME/src/denbox_v3/desktop_commander.py" ]]
[[ -f "$RUNTIME/scripts/bootstrap-desktop-commander.sh" ]]
[[ -x "$RUNTIME/scripts/desktop-commander-local" ]]
[[ -f "$RUNTIME/integrations/desktop-commander/package-lock.json" ]]

DENBOX_V3_PYTHON="$PYTHON" "$RUNTIME/scripts/bootstrap-desktop-commander.sh"

# This proves the staged installed layout and copied adapter assets. The
# repository installer does not stage an isolated Python runtime here, so the
# smoke intentionally reuses the source checkout virtualenv while importing the
# staged Python modules.
PYTHONPATH="$RUNTIME/src" "$PYTHON" "$RUNTIME/scripts/smoke-desktop-commander.py"

[[ -f "$RUNTIME/integrations/desktop-commander/node_modules/@wonderwhy-er/desktop-commander/dist/index.js" ]]
[[ -f "$RUNTIME/integrations/desktop-commander/config.json" ]]
printf 'staged-installed-layout-desktop-commander-smoke-ok\n'
