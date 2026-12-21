#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

EXACT_SHA = re.compile(r"[0-9a-f]{40}\Z")


def run(argv: list[str], *, cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=cwd,
        check=check,
        text=True,
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
    )


def output(argv: list[str], *, cwd: Path) -> str:
    result = subprocess.run(
        argv,
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
    )
    return result.stdout.strip()


def sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def atomic_json(path: Path, value: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kind", choices=("verification", "acceptance"), required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    commit = args.commit
    if not EXACT_SHA.fullmatch(commit):
        raise SystemExit("commit must be an exact lowercase Git SHA")
    head = output(["git", "rev-parse", "HEAD"], cwd=root)
    if head != commit:
        raise SystemExit(f"release proof expected {commit}, found {head}")
    if output(["git", "status", "--porcelain=v1", "--untracked-files=all"], cwd=root):
        raise SystemExit("release proof requires a clean worktree")

    script = root / "scripts" / (
        "verify.sh" if args.kind == "verification" else "verify-acceptance.sh"
    )
    started_at = datetime.now(UTC).isoformat()
    run(["/bin/bash", str(script)], cwd=root)

    final_head = output(["git", "rev-parse", "HEAD"], cwd=root)
    final_status = output(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"], cwd=root
    )
    if final_head != commit or final_status:
        raise SystemExit("release proof source changed while verification was running")
    completed_at = datetime.now(UTC).isoformat()
    proof = {
        "schema": "denbox.release-proof.v1",
        "kind": args.kind,
        "commit": commit,
        "source_path": str(root),
        "status": "passed",
        "started_at": started_at,
        "completed_at": completed_at,
        "script_path": str(script.relative_to(root)),
        "script_sha256": sha256(script),
        "source_clean_before": True,
        "source_clean_after": True,
        "head_stable": True,
    }
    atomic_json(args.output.resolve(strict=False), proof)
    print(json.dumps(proof, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
