#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON_BIN="${DENBOX_V3_PYTHON_BIN:-}"
if [[ -z "$PYTHON_BIN" ]]; then
  for candidate in python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
      PYTHON_BIN="$candidate"
      break
    fi
  done
fi
if [[ -z "$PYTHON_BIN" ]]; then
  echo 'Denbox requires Python 3.11 or newer (Python 3.12 is the tested runtime)' >&2
  exit 2
fi

"$PYTHON_BIN" -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check --require-hashes --only-binary cryptography -r requirements.txt

printf 'Denbox v3 virtualenv ready: %s\n' "$ROOT/.venv"
