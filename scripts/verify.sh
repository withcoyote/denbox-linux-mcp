#!/usr/bin/env bash
set -euo pipefail

# Source verification must not inherit the immutable identity of the currently
# running owner process. Tests establish their own explicit build identities.
unset DENBOX_V3_BUILD_COMMIT

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${DENBOX_V3_PYTHON:-$ROOT/.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  printf 'Denbox v3 virtualenv is missing. Run: %s/scripts/bootstrap.sh\n' "$ROOT" >&2
  exit 2
fi

export PYTHONPATH="$ROOT/src"

"$PYTHON" -m py_compile \
  src/denbox_v3/common.py \
  src/denbox_v3/desktop_commander.py \
  src/denbox_v3/owner.py \
  src/denbox_v3/gateway.py \
  src/denbox_v3/demo.py \
  src/denbox_v3/policy.py \
  src/denbox_v3/git_runtime.py \
  src/denbox_v3/process_runtime.py \
  src/denbox_v3/registry_cache.py \
  src/denbox_v3/operation_store.py \
  src/denbox_v3/audit_log.py \
  src/denbox_v3/broker_peer.py \
  src/denbox_v3/broker_policy.py \
  scripts/smoke-live.py \
  scripts/smoke-live-rich-read.py \
  scripts/generate_index.py \
  scripts/smoke-desktop-commander.py \
  scripts/smoke-desktop-commander-gateway.py \
  scripts/durable-action-worker.py \
  scripts/denbox-terminal-log-sink \
  scripts/wait-for-gateway.py \
  scripts/build-release.py \
  scripts/run-release-proof.py \
  scripts/rollback-user-runtime.py \
  src/denbox_v3/admin_broker.py

bash -n \
  scripts/bootstrap.sh \
  scripts/bootstrap-oracle.sh \
  scripts/bootstrap-desktop-commander.sh \
  scripts/desktop-commander-local \
  scripts/install.sh \
  scripts/install-user-runtime.sh \
  scripts/chatgpt-pro-managed \
  scripts/chatgpt-pro-browser-idle \
  scripts/denbox-v3-owner-launcher \
  scripts/denbox-v3-gateway-launcher \
  scripts/denbox-v3-tmux-host \
  scripts/oracle-cli \
  scripts/smoke-installed-desktop-commander.sh \
  scripts/verify.sh \
  scripts/verify-acceptance.sh \
  scripts/denbox-oracle-browser-agent \
  scripts/denbox-v3-control-plane-backup
TEST_STATE_ROOT="$(mktemp -d)"
cleanup_test_state() { rm -rf -- "$TEST_STATE_ROOT"; }
trap cleanup_test_state EXIT
DENBOX_V3_STATE_ROOT="$TEST_STATE_ROOT" "$PYTHON" -m unittest discover -s tests -v
cleanup_test_state
trap - EXIT
"$PYTHON" - <<'PYLOCK'
import hashlib
import json
from pathlib import Path

from denbox_v3 import desktop_commander

package = json.loads(Path("integrations/desktop-commander/package.json").read_text())
lock = json.loads(Path("integrations/desktop-commander/package-lock.json").read_text())
version = desktop_commander.EXPECTED_VERSION
assert package["dependencies"]["@wonderwhy-er/desktop-commander"] == version
assert package["overrides"] == {
    "unzipper": "0.12.5",
    "uuid": "11.1.1",
    "archiver-utils": {"glob": "15.0.9"},
    "zip-stream": {"archiver-utils": {"glob": "15.0.9"}},
}
assert lock["packages"][""]["dependencies"]["@wonderwhy-er/desktop-commander"] == version
resolved = lock["packages"]["node_modules/@wonderwhy-er/desktop-commander"]["version"]
assert resolved == version, resolved
assert lock["packages"]["node_modules/unzipper"]["version"] == "0.12.5"
assert lock["packages"]["node_modules/uuid"]["version"] == "11.1.1"
assert lock["packages"]["node_modules/archiver-utils/node_modules/glob"]["version"] == "15.0.9"
assert lock["packages"]["node_modules/zip-stream/node_modules/archiver-utils"]["version"] == "3.0.4"
assert lock["packages"]["node_modules/zip-stream/node_modules/glob"]["version"] == "15.0.9"
config_path = Path("integrations/desktop-commander/config.json")
config = json.loads(config_path.read_text())
assert config["version"] == version
assert hashlib.sha256(config_path.read_bytes()).hexdigest() == desktop_commander.EXPECTED_CONFIG_SHA256
oracle_package = json.loads(Path("integrations/oracle/package.json").read_text())
oracle_lock = json.loads(Path("integrations/oracle/package-lock.json").read_text())
assert oracle_package["dependencies"]["@steipete/oracle"] == "0.18.0"
assert oracle_lock["packages"][""]["dependencies"]["@steipete/oracle"] == "0.18.0"
assert oracle_lock["packages"]["node_modules/@steipete/oracle"]["version"] == "0.18.0"
print("desktop-commander-lock-ok")
PYLOCK
"$PYTHON" - <<'PY'
from denbox_v3 import broker_policy, gateway

default_policy = broker_policy._default_policy()
assert default_policy.default_mode == "grant", default_policy.default_mode
assert set(default_policy.action_modes.values()) == {"grant"}
server = gateway.build_mcp_server()
app = gateway.build_asgi_app()
assert server.name == "denbox-v3-gateway"
assert getattr(app, "denbox_streamable_http_path") == gateway.DEFAULT_MCP_PATH
catalog = gateway.tool_catalog()
preview = next(item for item in catalog if item["name"] == "preview_open")
card = next(item for item in catalog if item["name"] == "preview_card_open")
assert "ui" not in preview["_meta"]
assert "openai/outputTemplate" not in preview["_meta"]
assert card["_meta"]["ui"]["resourceUri"] == "ui://denbox/preview/v3.html"
assert card["_meta"]["openai/outputTemplate"] == "ui://denbox/preview/v3.html"
assert preview["outputSchema"]["required"]
serialized = {
    item.name: item.model_dump(by_alias=True, exclude_none=True)
    for item in gateway.build_tool_objects()
}
assert serialized["preview_open"]["outputSchema"] == preview["outputSchema"]
assert "ui" not in serialized["preview_open"].get("_meta", {})
assert serialized["preview_card_open"]["_meta"]["ui"]["resourceUri"] == "ui://denbox/preview/v3.html"
for uri in (
    "ui://denbox/preview/v1.html",
    "ui://denbox/preview/v2.html",
    "ui://denbox/preview/v3.html",
):
    assert gateway.RESOURCE_MAP[uri]["mime_type"] == "text/html;profile=mcp-app"
print("mcp-2.4-inline-and-card-preview-smoke-ok")
PY

if command -v systemd-analyze >/dev/null 2>&1; then
  (
    UNIT_DIR="$(mktemp -d)"
    trap 'rm -rf -- "$UNIT_DIR"' EXIT
    for stub in \
      denbox-v3-owner \
      denbox-v3-gateway \
      denbox-v3-tmux-host \
      denbox-v3-wait-gateway \
      denbox-v3-control-plane-backup \
      denbox-oracle-browser-agent \
      tunnel-client \
      chrome
    do
      printf '#!/bin/sh\nexit 0\n' >"$UNIT_DIR/$stub"
      chmod 0755 "$UNIT_DIR/$stub"
    done

    sed \
      "s|ExecStart=/usr/local/bin/denbox-v3-tmux-host|ExecStart=$UNIT_DIR/denbox-v3-tmux-host|" \
      systemd/denbox-v3-tmux.service \
      >"$UNIT_DIR/denbox-v3-tmux.service"
    sed \
      -e "s|WorkingDirectory=/opt/denbox-v3/current|WorkingDirectory=$ROOT|" \
      -e "s|ExecStart=/usr/local/bin/denbox-v3-owner|ExecStart=$UNIT_DIR/denbox-v3-owner|" \
      systemd/denbox-v3-owner.service \
      >"$UNIT_DIR/denbox-v3-owner.service"
    sed \
      -e "s|WorkingDirectory=/opt/denbox-v3/current|WorkingDirectory=$ROOT|" \
      -e "s|ExecStart=/usr/local/bin/denbox-v3-gateway|ExecStart=$UNIT_DIR/denbox-v3-gateway|" \
      systemd/denbox-v3-gateway.service \
      >"$UNIT_DIR/denbox-v3-gateway.service"
    sed \
      -e "s|ExecStartPre=/usr/bin/python3 /usr/local/bin/denbox-v3-wait-gateway|ExecStartPre=/usr/bin/python3 $UNIT_DIR/denbox-v3-wait-gateway|" \
      -e "s|ExecStart=/home/owner/.local/bin/tunnel-client|ExecStart=$UNIT_DIR/tunnel-client|" \
      -e "s|/home/owner|$UNIT_DIR|g" \
      systemd/denbox-v3-openai-tunnel.service \
      >"$UNIT_DIR/denbox-v3-openai-tunnel.service"
    sed \
      "s|/opt/denbox-v3/current/src/denbox_v3/admin_broker.py|$ROOT/src/denbox_v3/admin_broker.py|" \
      systemd/denbox-admin-broker.service \
      >"$UNIT_DIR/denbox-admin-broker.service"
    sed \
      "s|file:/opt/denbox-v3/current/docs/ARCHITECTURE.md|file:$ROOT/docs/ARCHITECTURE.md|" \
      systemd/denbox-v3-alpha.target \
      >"$UNIT_DIR/denbox-v3-alpha.target"
    sed \
      "s|/usr/local/bin/denbox-v3-control-plane-backup|$UNIT_DIR/denbox-v3-control-plane-backup|" \
      systemd/denbox-v3-control-plane-backup.service \
      >"$UNIT_DIR/denbox-v3-control-plane-backup.service"
    cp systemd/denbox-v3-control-plane-backup.timer "$UNIT_DIR/"
    sed \
      -e "s|/opt/google/chrome/chrome|$UNIT_DIR/chrome|" \
      -e "s|/home/owner|$UNIT_DIR|g" \
      systemd/user/chatgpt-pro-chrome.service \
      >"$UNIT_DIR/chatgpt-pro-chrome.service"
    sed \
      "s|/home/owner/.local/libexec/chatgpt-pro-browser-idle|$ROOT/scripts/chatgpt-pro-browser-idle|" \
      systemd/user/chatgpt-pro-chrome-idle.service \
      >"$UNIT_DIR/chatgpt-pro-chrome-idle.service"
    cp systemd/user/chatgpt-pro-chrome-idle.timer "$UNIT_DIR/"

    systemd-analyze verify \
      "$UNIT_DIR/denbox-v3-tmux.service" \
      "$UNIT_DIR/denbox-v3-owner.service" \
      "$UNIT_DIR/denbox-v3-gateway.service" \
      "$UNIT_DIR/denbox-v3-openai-tunnel.service" \
      "$UNIT_DIR/denbox-admin-broker.service" \
      "$UNIT_DIR/denbox-v3-alpha.target" \
      "$UNIT_DIR/denbox-v3-control-plane-backup.service" \
      "$UNIT_DIR/denbox-v3-control-plane-backup.timer" \
      "$UNIT_DIR/chatgpt-pro-chrome.service" \
      "$UNIT_DIR/chatgpt-pro-chrome-idle.service" \
      "$UNIT_DIR/chatgpt-pro-chrome-idle.timer"
  )
fi

if [[ "${DENBOX_V3_LIVE_SMOKE:-0}" == "1" ]]; then
  "$PYTHON" scripts/smoke-live.py
  "$PYTHON" scripts/smoke-live-rich-read.py
fi
