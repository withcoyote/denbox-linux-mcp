#!/usr/bin/env bash
set -euo pipefail

release_input="${1:-/opt/denbox-v3/current}"
release="$(readlink -f "$release_input")"
case "$release" in
  /opt/denbox-v3/releases/*) ;;
  *) echo "managed browser install requires one exact Denbox release" >&2; exit 2 ;;
esac
metadata="$release/release-metadata.json"
[[ -f "$metadata" && ! -L "$metadata" ]] || {
  echo "invalid Denbox release metadata: $metadata" >&2
  exit 2
}
commit="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$metadata")"
[[ "$commit" =~ ^[0-9a-f]{40}$ && "$(basename "$release")" == "$commit" ]] || {
  echo 'release commit or directory identity is invalid' >&2
  exit 2
}
rollback_script="$release/scripts/rollback-user-runtime.py"
[[ -x "$rollback_script" ]] || {
  echo "managed browser rollback helper is unavailable: $rollback_script" >&2
  exit 2
}

OWNER_USER="${DENBOX_OWNER_USER:-owner}"
OWNER_HOME="${DENBOX_OWNER_HOME:-}"
if [[ -z "$OWNER_HOME" ]]; then
  OWNER_HOME="$(python3 - "$OWNER_USER" <<'PY'
import pwd
import sys

try:
    print(pwd.getpwnam(sys.argv[1]).pw_dir)
except KeyError:
    raise SystemExit(2)
PY
)" || {
    echo "owner account is unavailable: $OWNER_USER" >&2
    exit 2
  }
fi
if [[ "$OWNER_HOME" != /* || "$OWNER_HOME" == "/" || "$OWNER_HOME" == *"/../"* || "$OWNER_HOME" == *"/.." ]]; then
  echo "owner home must be an absolute non-root path: $OWNER_HOME" >&2
  exit 2
fi
export DENBOX_OWNER_USER="$OWNER_USER"
export DENBOX_OWNER_HOME="$OWNER_HOME"

if [[ "$(id -un)" != "$OWNER_USER" ]]; then
  echo "managed browser installation must run as the owner account: $OWNER_USER" >&2
  exit 2
fi
command -v systemctl >/dev/null 2>&1 || {
  echo 'systemctl is required to install the managed browser units' >&2
  exit 2
}
owner_uid="$(id -u)"
owner_runtime_dir="${XDG_RUNTIME_DIR:-/run/user/$owner_uid}"
if [[ ! -S "$owner_runtime_dir/bus" ]]; then
  echo "owner user systemd bus is unavailable at $owner_runtime_dir/bus; log in as $OWNER_USER before installing" >&2
  exit 2
fi
export XDG_RUNTIME_DIR="$owner_runtime_dir"

state_root="$OWNER_HOME/.local/state/denbox-v3/user-runtime-installs"
stamp="$(date -u +%Y%m%dT%H%M%S.%NZ)"
dir="$state_root/$stamp-$commit"
pre_state="$dir/pre-state.json"
receipt="$dir/receipt.json"
mkdir -p -m 0700 "$dir/previous" \
  "$OWNER_HOME/.config/systemd/user" \
  "$OWNER_HOME/.local/bin" \
  "$OWNER_HOME/.local/libexec"

python3 - "$pre_state" "$dir" "$release" "$commit" <<'PY'
import hashlib,json,os,shutil,stat,subprocess,sys,tempfile
from datetime import UTC,datetime
from pathlib import Path

out=Path(sys.argv[1]); receipt_dir=Path(sys.argv[2]); release=Path(sys.argv[3]); commit=sys.argv[4]
owner_home=Path(os.environ['DENBOX_OWNER_HOME'])
targets=[
 owner_home/'.local/bin/chatgpt-pro',
 owner_home/'.local/libexec/chatgpt-pro-browser-idle',
 owner_home/'.config/systemd/user/chatgpt-pro-chrome.service',
 owner_home/'.config/systemd/user/chatgpt-pro-chrome-idle.service',
 owner_home/'.config/systemd/user/chatgpt-pro-chrome-idle.timer',
]
def sha(path):
 value=hashlib.sha256()
 with path.open('rb') as stream:
  for chunk in iter(lambda:stream.read(1024*1024),b''): value.update(chunk)
 return value.hexdigest()
def state(unit,verb):
 result=subprocess.run(['/usr/bin/systemctl','--user',verb,unit],capture_output=True,text=True)
 return (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else ('inactive' if verb=='is-active' else 'not-found')
files=[]
for target in targets:
 item={'path':str(target),'existed':target.exists() or target.is_symlink()}
 if item['existed']:
  metadata=target.lstat(); item['mode']=stat.S_IMODE(metadata.st_mode)
  if target.is_symlink():
   item.update({'type':'symlink','link_target':os.readlink(target)})
  elif target.is_file():
   backup=receipt_dir/'previous'/target.relative_to(owner_home)
   backup.parent.mkdir(parents=True,exist_ok=True)
   shutil.copy2(target,backup,follow_symlinks=False); os.chmod(backup,0o600)
   item.update({'type':'file','backup_path':backup.relative_to(receipt_dir).as_posix(),'bytes':backup.stat().st_size,'sha256':sha(backup)})
  else:
   raise SystemExit(f'refusing unsupported existing managed-browser target: {target}')
 files.append(item)
payload={
 'schema':'denbox.user-runtime-pre-state.v1',
 'captured_at':datetime.now(UTC).isoformat(),
 'release':str(release),
 'commit':commit,
 'files':files,
 'units':{
  unit:{'enabled':state(unit,'is-enabled'),'active':state(unit,'is-active')}
  for unit in ('chatgpt-pro-chrome.service','chatgpt-pro-chrome-idle.timer')
 },
}
fd,tmp=tempfile.mkstemp(prefix='.pre-state.',dir=out.parent)
try:
 with os.fdopen(fd,'w',encoding='utf-8') as stream:
  json.dump(payload,stream,indent=2,sort_keys=True); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
 os.chmod(tmp,0o600); os.replace(tmp,out)
finally: Path(tmp).unlink(missing_ok=True)
PY

rollback_on_error() {
  status=$?
  trap - ERR
  "$rollback_script" "$pre_state" --automatic >&2 || true
  exit "$status"
}
trap rollback_on_error ERR

systemctl --user stop chatgpt-pro-chrome.service 2>/dev/null || true
install -m 0755 "$release/scripts/chatgpt-pro-managed" "$OWNER_HOME/.local/bin/chatgpt-pro"
install -m 0755 "$release/scripts/chatgpt-pro-browser-idle" "$OWNER_HOME/.local/libexec/chatgpt-pro-browser-idle"
install -m 0644 "$release/systemd/user/chatgpt-pro-chrome.service" "$OWNER_HOME/.config/systemd/user/chatgpt-pro-chrome.service"
install -m 0644 "$release/systemd/user/chatgpt-pro-chrome-idle.service" "$OWNER_HOME/.config/systemd/user/chatgpt-pro-chrome-idle.service"
install -m 0644 "$release/systemd/user/chatgpt-pro-chrome-idle.timer" "$OWNER_HOME/.config/systemd/user/chatgpt-pro-chrome-idle.timer"
systemctl --user daemon-reload
systemctl --user disable chatgpt-pro-chrome.service >/dev/null 2>&1 || true
systemctl --user enable --now chatgpt-pro-chrome-idle.timer

python3 - "$receipt" "$pre_state" "$release" "$commit" "$rollback_script" <<'PY'
import hashlib,json,os,shlex,subprocess,sys,tempfile
from datetime import UTC,datetime
from pathlib import Path
out=Path(sys.argv[1]); pre_path=Path(sys.argv[2]); release=Path(sys.argv[3]); commit=sys.argv[4]; rollback=Path(sys.argv[5])
owner_home=Path(os.environ['DENBOX_OWNER_HOME'])
paths=[
 owner_home/'.local/bin/chatgpt-pro',
 owner_home/'.local/libexec/chatgpt-pro-browser-idle',
 owner_home/'.config/systemd/user/chatgpt-pro-chrome.service',
 owner_home/'.config/systemd/user/chatgpt-pro-chrome-idle.service',
 owner_home/'.config/systemd/user/chatgpt-pro-chrome-idle.timer',
]
def sha(path):
 value=hashlib.sha256()
 with path.open('rb') as stream:
  for chunk in iter(lambda:stream.read(1024*1024),b''): value.update(chunk)
 return value.hexdigest()
def state(unit,verb):
 result=subprocess.run(['/usr/bin/systemctl','--user',verb,unit],capture_output=True,text=True)
 return (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else ('inactive' if verb=='is-active' else 'not-found')
pre=json.loads(pre_path.read_text())
rollback_argv=[str(rollback),str(out)]
payload={
 'schema':'denbox.user-runtime-install.v2',
 'installed_at':datetime.now(UTC).isoformat(),
 'release':str(release),
 'commit':commit,
 'pre_state':pre,
 'files':[{'path':str(path),'bytes':path.stat().st_size,'sha256':sha(path),'mode':oct(path.stat().st_mode&0o777)} for path in paths],
 'units':{
  unit:{'enabled':state(unit,'is-enabled'),'active':state(unit,'is-active')}
  for unit in ('chatgpt-pro-chrome.service','chatgpt-pro-chrome-idle.timer')
 },
 'service_autostart':False,
 'idle_timer_enabled':True,
 'idle_shutdown_seconds':900,
 'rollback_argv':rollback_argv,
 'rollback_command':shlex.join(rollback_argv),
}
fd,tmp=tempfile.mkstemp(prefix='.receipt.',dir=out.parent)
try:
 with os.fdopen(fd,'w',encoding='utf-8') as stream:
  json.dump(payload,stream,indent=2,sort_keys=True); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
 os.chmod(tmp,0o600); os.replace(tmp,out)
finally: Path(tmp).unlink(missing_ok=True)
print(json.dumps(payload,indent=2,sort_keys=True))
PY

trap - ERR
