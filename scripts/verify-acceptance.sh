#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${DENBOX_V3_PYTHON:-$ROOT/.venv/bin/python}"
[[ -x "$PYTHON" ]] || {
  printf 'Denbox v3 virtualenv is missing. Run: %s/scripts/bootstrap.sh\n' "$ROOT" >&2
  exit 2
}

./scripts/verify.sh
./scripts/smoke-desktop-commander.py
./scripts/smoke-installed-desktop-commander.sh
./scripts/smoke-desktop-commander-gateway.py

STAGED_LAYOUT="$(mktemp -d)"
cleanup_staged_layout() { rm -rf -- "$STAGED_LAYOUT"; }
trap cleanup_staged_layout EXIT
./scripts/install.sh "$STAGED_LAYOUT"

if ./scripts/install.sh / >/dev/null 2>"$STAGED_LAYOUT/root-dest.err"; then
  printf 'install.sh accepted DESTDIR=/\n' >&2
  exit 1
fi
grep -Fq 'refusing DESTDIR that resolves to /' "$STAGED_LAYOUT/root-dest.err"

RUNTIME="$STAGED_LAYOUT/opt/denbox-v3/runtime"
test -f "$RUNTIME/src/denbox_v3/ui/preview-v3.html"
test -f "$RUNTIME/src/denbox_v3/admin_broker.py"
test -x "$RUNTIME/src/denbox_v3/admin_broker.py"
test ! -e "$STAGED_LAYOUT/opt/denbox-v3/admin_broker.py"
test -f "$RUNTIME/docs/ARCHITECTURE.md"
test -f "$RUNTIME/docs/OPERATIONS.md"
test -f "$RUNTIME/docs/DESKTOP_COMMANDER_LOCAL.md"
test -f "$RUNTIME/LICENSE"
test -f "$RUNTIME/THIRD_PARTY_NOTICES.md"
test -f "$RUNTIME/CONTRIBUTING.md"
test -f "$RUNTIME/SECURITY.md"
test -f "$RUNTIME/config/projects.yaml"
test -f "$RUNTIME/examples/denbox.env.example"
test -x "$RUNTIME/scripts/verify.sh"
test -x "$RUNTIME/scripts/verify-acceptance.sh"
test -x "$RUNTIME/scripts/rollback-user-runtime.py"
test -x "$STAGED_LAYOUT/usr/local/bin/denbox-v3-owner"
test -x "$STAGED_LAYOUT/usr/local/bin/denbox-v3-gateway"
test -f "$STAGED_LAYOUT/etc/systemd/system/denbox-admin-broker.service"
test -f "$STAGED_LAYOUT/etc/systemd/system/denbox-v3-gateway.service"
test -f "$STAGED_LAYOUT/etc/systemd/system/denbox-v3-tmux.service"
test ! -e "$STAGED_LAYOUT/etc/systemd/system/denbox-approved-journal-clean.service"
grep -Fq 'ExecStart=/usr/bin/python3 /opt/denbox-v3/current/src/denbox_v3/admin_broker.py' \
  "$STAGED_LAYOUT/etc/systemd/system/denbox-admin-broker.service"
"$PYTHON" - "$STAGED_LAYOUT" "$ROOT" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

staged = Path(sys.argv[1])
root = Path(sys.argv[2])
runtime = staged / "opt/denbox-v3/runtime"
assert (runtime / "LICENSE").read_bytes() == (root / "LICENSE").read_bytes()
assert (runtime / "THIRD_PARTY_NOTICES.md").read_bytes() == (root / "THIRD_PARTY_NOTICES.md").read_bytes()
notices = (runtime / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
for required in ("mcp-types", "httpx2", "cryptography", "@wonderwhy-er/desktop-commander"):
    assert required in notices, required
broker = runtime / "src/denbox_v3/admin_broker.py"
assert broker.is_file() and broker.stat().st_mode & 0o111
unit = (staged / "etc/systemd/system/denbox-admin-broker.service").read_text(encoding="utf-8")
exec_line = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
exec_path = Path(exec_line.split()[-1])
prefix = Path("/opt/denbox-v3/current")
assert exec_path.is_relative_to(prefix), exec_path
staged_target = runtime / exec_path.relative_to(prefix)
assert staged_target.is_file(), staged_target
for relative in (
    "src/denbox_v3/ui/preview-v1.html",
    "src/denbox_v3/ui/preview-v2.html",
    "src/denbox_v3/ui/preview-v3.html",
    "config/projects.yaml",
    "integrations/desktop-commander/config.json",
    "integrations/desktop-commander/package-lock.json",
    "integrations/oracle/package-lock.json",
):
    assert (runtime / relative).is_file(), relative
config = json.loads((runtime / "integrations/desktop-commander/config.json").read_text())
assert config["version"] == json.loads((root / "integrations/desktop-commander/package.json").read_text())["dependencies"]["@wonderwhy-er/desktop-commander"]
assert hashlib.sha256((runtime / "integrations/desktop-commander/config.json").read_bytes()).hexdigest() == hashlib.sha256((root / "integrations/desktop-commander/config.json").read_bytes()).hexdigest()
for required_module in (
    "audit_log.py",
    "broker_peer.py",
    "broker_policy.py",
    "git_runtime.py",
    "operation_store.py",
    "policy.py",
    "process_runtime.py",
    "registry_cache.py",
):
    source_module = root / "src/denbox_v3" / required_module
    staged_module = runtime / "src/denbox_v3" / required_module
    assert source_module.is_file(), required_module
    assert staged_module.is_file(), required_module
    assert staged_module.read_bytes() == source_module.read_bytes(), required_module
    assert staged_module.stat().st_mode & 0o777 == 0o640, required_module
for source_module in sorted((root / "src/denbox_v3").glob("*.py")):
    staged_module = runtime / "src/denbox_v3" / source_module.name
    assert staged_module.is_file(), source_module.name
    assert staged_module.read_bytes() == source_module.read_bytes(), source_module.name
    expected_mode = 0o750 if source_module.name == "admin_broker.py" else 0o640
    assert staged_module.stat().st_mode & 0o777 == expected_mode, source_module.name
unit_dir = staged / "etc/systemd/system"
broker_unit = (unit_dir / "denbox-admin-broker.service").read_text()
assert "Group=denbox-broker" in broker_unit
owner_unit = (unit_dir / "denbox-v3-owner.service").read_text()
assert "SupplementaryGroups=denbox-broker" in owner_unit
for isolated_unit in ("denbox-v3-gateway.service", "denbox-v3-tmux.service"):
    assert "denbox-broker" not in (unit_dir / isolated_unit).read_text(), isolated_unit
print("staged-layout-ok")
PY
cleanup_staged_layout
trap - EXIT

"$PYTHON" ./scripts/build-release.py --help >/dev/null
"$PYTHON" ./scripts/run-release-proof.py --help >/dev/null
"$PYTHON" ./scripts/rollback-user-runtime.py --help >/dev/null
grep -Fq -- '--remote-debugging-port=0' systemd/user/chatgpt-pro-chrome.service
! grep -Fq -- '--remote-debugging-port=9222' systemd/user/chatgpt-pro-chrome.service
grep -Fq 'WorkingDirectory=/opt/denbox-v3/current' systemd/denbox-v3-owner.service
grep -Fq 'WorkingDirectory=/opt/denbox-v3/current' systemd/denbox-v3-gateway.service
grep -Fq 'ExecStart=/usr/bin/python3 /opt/denbox-v3/current/src/denbox_v3/admin_broker.py' systemd/denbox-admin-broker.service

git diff --check
printf 'denbox-v3-alpha24-acceptance-ok\n'
