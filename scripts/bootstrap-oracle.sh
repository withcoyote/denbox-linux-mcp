#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ORACLE_VERSION="0.18.0"
NODE24_HOME="${NODE24_HOME:-$HOME/.local/node-v24.14.1-linux-x64}"
ORACLE_HOME="${ORACLE_HOME:-$HOME/.local/oracle-$ORACLE_VERSION}"

if [[ ! -x "$NODE24_HOME/bin/node" || ! -x "$NODE24_HOME/bin/npm" ]]; then
  echo "Pinned Node 24 is unavailable at: $NODE24_HOME" >&2
  exit 2
fi

install -d -m 0755 "$ORACLE_HOME" "$HOME/bin"
install -m 0644 "$ROOT/integrations/oracle/package.json" "$ORACLE_HOME/package.json"
install -m 0644 "$ROOT/integrations/oracle/package-lock.json" "$ORACLE_HOME/package-lock.json"
env PATH="$NODE24_HOME/bin:$PATH" \
  npm ci \
  --prefix "$ORACLE_HOME" \
  --ignore-scripts \
  --no-audit \
  --no-fund

install -m 0755 "$ROOT/scripts/oracle-cli" "$HOME/bin/oracle"

actual="$("$HOME/bin/oracle" --version)"
if [[ "$actual" != "$ORACLE_VERSION" ]]; then
  echo "Oracle version mismatch: expected $ORACLE_VERSION, got $actual" >&2
  exit 1
fi
printf 'Oracle %s is ready under Node %s.\n' "$actual" "$("$NODE24_HOME/bin/node" --version)"
