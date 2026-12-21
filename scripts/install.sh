#!/usr/bin/env bash
set -euo pipefail

DESTDIR="${1:-${DESTDIR:-}}"
if [[ -z "${DESTDIR}" ]]; then
  printf 'usage: %s DESTDIR\n' "$0" >&2
  exit 2
fi
if [[ "${DESTDIR}" != /* ]]; then
  printf 'refusing relative DESTDIR: %s\n' "$DESTDIR" >&2
  exit 2
fi
RESOLVED_DESTDIR="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$DESTDIR")"
if [[ -z "${RESOLVED_DESTDIR}" || "${RESOLVED_DESTDIR}" == "/" ]]; then
  printf 'refusing DESTDIR that resolves to /: %s\n' "$DESTDIR" >&2
  exit 2
fi
if [[ -e "${RESOLVED_DESTDIR}" && ! -d "${RESOLVED_DESTDIR}" ]]; then
  printf 'refusing non-directory DESTDIR: %s\n' "$DESTDIR" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${RESOLVED_DESTDIR}/opt/denbox-v3"
SHAREDIR="${PREFIX}/runtime"
BINDIR="${RESOLVED_DESTDIR}/usr/local/bin"
UNITDIR="${RESOLVED_DESTDIR}/etc/systemd/system"

install -d -m 0755 \
  "$SHAREDIR/src/denbox_v3/ui" \
  "$SHAREDIR/docs" \
  "$SHAREDIR/config" \
  "$SHAREDIR/examples" \
  "$SHAREDIR/integrations/desktop-commander" \
  "$SHAREDIR/integrations/oracle" \
  "$SHAREDIR/scripts" \
  "$SHAREDIR/systemd/user" \
  "$SHAREDIR/tests" \
  "$BINDIR" \
  "$UNITDIR"

for module in "$ROOT"/src/denbox_v3/*.py; do
  name="$(basename "$module")"
  mode="0640"
  if [[ "$name" == "admin_broker.py" ]]; then
    mode="0750"
  fi
  install -m "$mode" "$module" "$SHAREDIR/src/denbox_v3/$name"
done
install -m 0644 "$ROOT/src/denbox_v3/ui/preview-v1.html" "$SHAREDIR/src/denbox_v3/ui/preview-v1.html"
install -m 0644 "$ROOT/src/denbox_v3/ui/preview-v2.html" "$SHAREDIR/src/denbox_v3/ui/preview-v2.html"
install -m 0644 "$ROOT/src/denbox_v3/ui/preview-v3.html" "$SHAREDIR/src/denbox_v3/ui/preview-v3.html"

for file in \
  README.md \
  LICENSE \
  THIRD_PARTY_NOTICES.md \
  CONTRIBUTING.md \
  SECURITY.md \
  AGENTS.md \
  pyproject.toml \
  requirements.txt \
  requirements.in \
  MANIFEST.in
do
  install -m 0644 "$ROOT/$file" "$SHAREDIR/$file"
done
for file in \
  ARCHITECTURE.md \
  AUTOREVIEW.md \
  DESKTOP_COMMANDER_LOCAL.md \
  OPERATIONS.md \
  SKILL_DISCOVERY.md
do
  install -m 0644 "$ROOT/docs/$file" "$SHAREDIR/docs/$file"
done
install -m 0644 "$ROOT/config/projects.yaml" "$SHAREDIR/config/projects.yaml"
install -m 0644 "$ROOT/examples/denbox.env.example" "$SHAREDIR/examples/denbox.env.example"

for file in config.json package.json package-lock.json; do
  install -m 0644 "$ROOT/integrations/desktop-commander/$file" "$SHAREDIR/integrations/desktop-commander/$file"
done
for file in package.json package-lock.json; do
  install -m 0644 "$ROOT/integrations/oracle/$file" "$SHAREDIR/integrations/oracle/$file"
done

for script in \
  bootstrap-desktop-commander.sh \
  bootstrap-oracle.sh \
  bootstrap.sh \
  build-release.py \
  chatgpt-pro-browser-idle \
  chatgpt-pro-managed \
  denbox-oracle-browser-agent \
  denbox-terminal-log-sink \
  denbox-v3-control-plane-backup \
  denbox-v3-gateway-launcher \
  denbox-v3-owner-launcher \
  denbox-v3-tmux-host \
  desktop-commander-local \
  durable-action-worker.py \
  generate_index.py \
  install-user-runtime.sh \
  install.sh \
  oracle-cli \
  rollback-user-runtime.py \
  run-release-proof.py \
  smoke-desktop-commander-gateway.py \
  smoke-desktop-commander.py \
  smoke-installed-desktop-commander.sh \
  smoke-live-rich-read.py \
  smoke-live.py \
  verify-acceptance.sh \
  verify.sh \
  wait-for-gateway.py
do
  install -m 0755 "$ROOT/scripts/$script" "$SHAREDIR/scripts/$script"
done

for unit in \
  denbox-v3-tmux.service \
  denbox-v3-owner.service \
  denbox-v3-gateway.service \
  denbox-v3-openai-tunnel.service \
  denbox-admin-broker.service \
  denbox-v3-alpha.target \
  denbox-v3-control-plane-backup.service \
  denbox-v3-control-plane-backup.timer
do
  install -m 0644 "$ROOT/systemd/$unit" "$SHAREDIR/systemd/$unit"
  install -m 0644 "$ROOT/systemd/$unit" "$UNITDIR/$unit"
done
for unit in chatgpt-pro-chrome.service chatgpt-pro-chrome-idle.service chatgpt-pro-chrome-idle.timer; do
  install -m 0644 "$ROOT/systemd/user/$unit" "$SHAREDIR/systemd/user/$unit"
done

for test in "$ROOT"/tests/test_*.py; do
  install -m 0644 "$test" "$SHAREDIR/tests/$(basename "$test")"
done

install -m 0755 "$ROOT/scripts/denbox-v3-owner-launcher" "$BINDIR/denbox-v3-owner"
install -m 0755 "$ROOT/scripts/denbox-v3-gateway-launcher" "$BINDIR/denbox-v3-gateway"
install -m 0755 "$ROOT/scripts/denbox-v3-tmux-host" "$BINDIR/denbox-v3-tmux-host"
install -m 0755 "$ROOT/scripts/wait-for-gateway.py" "$BINDIR/denbox-v3-wait-gateway"
install -m 0755 "$ROOT/scripts/denbox-v3-control-plane-backup" "$BINDIR/denbox-v3-control-plane-backup"
install -m 0755 "$ROOT/scripts/denbox-oracle-browser-agent" "$BINDIR/denbox-oracle-browser-agent"
