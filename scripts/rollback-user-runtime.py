#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

OWNER_HOME = Path(os.environ.get("DENBOX_OWNER_HOME", "/home/owner"))
STATE_ROOT = OWNER_HOME / ".local" / "state" / "denbox-v3" / "user-runtime-installs"
ALLOWED_TARGETS = {
    OWNER_HOME / ".local/bin/chatgpt-pro",
    OWNER_HOME / ".local/libexec/chatgpt-pro-browser-idle",
    OWNER_HOME / ".config/systemd/user/chatgpt-pro-chrome.service",
    OWNER_HOME / ".config/systemd/user/chatgpt-pro-chrome-idle.service",
    OWNER_HOME / ".config/systemd/user/chatgpt-pro-chrome-idle.timer",
}
MANAGED_UNITS = {
    "chatgpt-pro-chrome.service",
    "chatgpt-pro-chrome-idle.timer",
}


def sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"invalid managed-browser recovery receipt: {path}") from error
    if not isinstance(value, dict):
        raise SystemExit("managed-browser recovery receipt must be one object")
    return value


def atomic_bytes(path: Path, raw: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def systemctl(*arguments: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/usr/bin/systemctl", "--user", *arguments],
        check=check,
        capture_output=True,
        text=True,
    )


def restore_file(item: dict[str, Any], receipt_dir: Path) -> dict[str, Any]:
    receipt_dir = receipt_dir.resolve()
    target_value = item.get("path")
    existed = item.get("existed")
    if not isinstance(target_value, str) or Path(target_value) not in ALLOWED_TARGETS:
        raise SystemExit("managed-browser recovery target is outside the allowlist")
    target = Path(target_value)
    if existed is False:
        target.unlink(missing_ok=True)
        return {"path": str(target), "removed": True}
    if existed is not True:
        raise SystemExit("managed-browser recovery existence state is invalid")
    backup_value = item.get("backup_path")
    expected_sha = item.get("sha256")
    mode = item.get("mode")
    kind = item.get("type")
    if not isinstance(mode, int):
        raise SystemExit("managed-browser recovery mode is invalid")
    target.parent.mkdir(parents=True, exist_ok=True)
    if kind == "symlink":
        link_target = item.get("link_target")
        if not isinstance(link_target, str) or not link_target or "\x00" in link_target:
            raise SystemExit("managed-browser symlink recovery target is invalid")
        temporary = target.with_name(f".{target.name}.rollback.{os.getpid()}")
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(link_target)
        os.replace(temporary, target)
        return {"path": str(target), "restored": True, "type": "symlink"}
    if kind != "file" or not isinstance(expected_sha, str) or not isinstance(backup_value, str):
        raise SystemExit("managed-browser file recovery type is invalid")
    backup = (receipt_dir / backup_value).resolve(strict=True)
    if not backup.is_relative_to(receipt_dir):
        raise SystemExit("managed-browser backup escapes its receipt directory")
    if not backup.is_file() or backup.is_symlink() or sha256(backup) != expected_sha:
        raise SystemExit("managed-browser backup hash does not match its receipt")
    atomic_bytes(target, backup.read_bytes(), mode)
    return {"path": str(target), "restored": True, "type": "file", "sha256": sha256(target)}


def restore_unit_state(unit: str, state: dict[str, Any]) -> dict[str, Any]:
    if unit not in MANAGED_UNITS:
        raise SystemExit("managed-browser unit recovery target is outside the allowlist")
    enabled = str(state.get("enabled") or "not-found")
    active = str(state.get("active") or "inactive")
    if enabled in {"enabled", "enabled-runtime", "linked", "linked-runtime"}:
        systemctl("enable", unit, check=True)
    elif enabled == "masked":
        systemctl("mask", unit, check=True)
    else:
        systemctl("disable", unit, check=False)
    if active == "active":
        systemctl("start", unit, check=True)
    else:
        systemctl("stop", unit, check=False)
    return {"unit": unit, "enabled": enabled, "active": active}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--automatic", action="store_true")
    args = parser.parse_args()

    receipt_path = args.receipt.absolute()
    if receipt_path.is_symlink():
        raise SystemExit("managed-browser recovery receipt must not be a symbolic link")
    try:
        receipt_path = receipt_path.resolve(strict=True)
        receipt_dir = receipt_path.parent.resolve(strict=True)
        state_root = STATE_ROOT.resolve(strict=True)
    except FileNotFoundError as error:
        raise SystemExit("managed-browser recovery receipt directory is unavailable") from error
    if not receipt_dir.is_relative_to(state_root):
        raise SystemExit("managed-browser recovery receipt is outside the state root")
    receipt = read_json(receipt_path)
    if receipt.get("schema") not in {
        "denbox.user-runtime-pre-state.v1",
        "denbox.user-runtime-install.v2",
    }:
        raise SystemExit("managed-browser recovery receipt has the wrong schema")
    pre_state = receipt.get("pre_state") if receipt.get("schema") == "denbox.user-runtime-install.v2" else receipt
    if not isinstance(pre_state, dict):
        raise SystemExit("managed-browser pre-state is missing")

    systemctl("stop", "chatgpt-pro-chrome.service", check=False)
    systemctl("stop", "chatgpt-pro-chrome-idle.timer", check=False)
    files = pre_state.get("files")
    units = pre_state.get("units")
    if not isinstance(files, list) or any(not isinstance(item, dict) for item in files):
        raise SystemExit("managed-browser file recovery list is invalid")
    if not isinstance(units, dict):
        raise SystemExit("managed-browser unit recovery state is invalid")
    restored_files = [restore_file(item, receipt_dir) for item in files]
    systemctl("daemon-reload", check=True)
    restored_units = [
        restore_unit_state(unit, state)
        for unit, state in units.items()
        if isinstance(unit, str) and isinstance(state, dict)
    ]
    result = {
        "schema": "denbox.user-runtime-rollback.v1",
        "rolled_back_at": datetime.now(UTC).isoformat(),
        "source_receipt": str(receipt_path),
        "automatic": args.automatic,
        "restored_files": restored_files,
        "restored_units": restored_units,
    }
    output = receipt_dir / "rollback-receipt.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(output, 0o600)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
