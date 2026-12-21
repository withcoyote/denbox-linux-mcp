#!/usr/bin/env python3
from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

STAGING_ROOT = Path(
    os.environ.get("DENBOX_RELEASE_STAGING_ROOT", "/var/lib/denbox-v3-release-staging")
)
JOB_ROOT = (
    Path(os.environ.get("DENBOX_V3_STATE_ROOT", "/home/owner/.local/state/denbox-v3"))
    / "jobs"
)
EXACT_SHA = re.compile(r"[0-9a-f]{40}\Z")
SAFE_JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")
RELEASE_GROUP_NAME = os.environ.get("DENBOX_RELEASE_GROUP", "chatgpt-mcp-access")
RELEASE_ROOT_MODE = 0o750


def release_group_gid() -> int:
    try:
        return grp.getgrnam(RELEASE_GROUP_NAME).gr_gid
    except KeyError as error:
        raise SystemExit(f"release group does not exist: {RELEASE_GROUP_NAME}") from error


def ensure_release_root_access(path: Path) -> dict[str, object]:
    if path.is_symlink() or not path.is_dir():
        raise SystemExit(f"release root must be one real directory: {path}")
    gid = release_group_gid()
    os.chown(path, -1, gid)
    os.chmod(path, RELEASE_ROOT_MODE)
    current = path.stat()
    mode = current.st_mode & 0o7777
    if mode != RELEASE_ROOT_MODE or current.st_gid != gid:
        raise SystemExit(f"release root access could not be enforced: {path}")
    return {
        "mode": oct(mode),
        "group": RELEASE_GROUP_NAME,
        "gid": gid,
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
        raise SystemExit(f"invalid JSON receipt: {path}") from error
    if not isinstance(value, dict):
        raise SystemExit(f"JSON receipt must be one object: {path}")
    return value


def run(*argv: str, cwd: Path | None = None) -> str:
    result = subprocess.run(
        argv,
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
    )
    return result.stdout.strip()


def copy_entry(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.is_symlink():
        target.symlink_to(os.readlink(source))
    elif source.is_dir():
        target.mkdir(parents=True, exist_ok=True)
        shutil.copystat(source, target, follow_symlinks=False)
    else:
        shutil.copy2(source, target, follow_symlinks=False)


def copy_tree(source: Path, target: Path) -> None:
    if not source.is_dir() or source.is_symlink():
        raise SystemExit(f"dependency directory is missing or unsafe: {source}")
    shutil.copytree(source, target, symlinks=True, copy_function=shutil.copy2)


def manifest_entry(path: Path, root: Path) -> dict[str, Any]:
    relative = path.relative_to(root).as_posix()
    mode = stat.S_IMODE(path.lstat().st_mode)
    if path.is_symlink():
        return {
            "path": relative,
            "type": "symlink",
            "mode": mode,
            "target": os.readlink(path),
        }
    if path.is_dir():
        return {"path": relative, "type": "directory", "mode": mode}
    return {
        "path": relative,
        "type": "file",
        "mode": mode,
        "bytes": path.stat().st_size,
        "sha256": sha256(path),
    }


def job_receipt(
    job_id: str,
    *,
    kind: str,
    commit: str,
    source: Path,
) -> dict[str, Any]:
    if not SAFE_JOB_ID.fullmatch(job_id):
        raise SystemExit(f"invalid {kind} job ID")
    directory = (JOB_ROOT / job_id).resolve(strict=True)
    jobs_root = JOB_ROOT.resolve(strict=True)
    if not directory.is_dir() or not directory.is_relative_to(jobs_root):
        raise SystemExit(f"{kind} job is outside the Denbox job root: {job_id}")
    metadata_path = directory / "metadata.json"
    completion_path = directory / "artifact-completion.json"
    if not metadata_path.is_file() or metadata_path.is_symlink():
        raise SystemExit(f"{kind} job metadata is missing or unsafe: {job_id}")
    if not completion_path.is_file() or completion_path.is_symlink():
        raise SystemExit(f"{kind} job artifact receipt is missing or unsafe: {job_id}")
    metadata = read_json(metadata_path)
    completion = read_json(completion_path)
    if metadata.get("job_id") not in (None, job_id):
        raise SystemExit(f"{kind} job metadata ID does not match: {job_id}")
    if metadata.get("status") != "completed" or metadata.get("exit_code") != 0:
        raise SystemExit(f"{kind} job did not pass: {job_id}")
    cwd = metadata.get("cwd")
    if not isinstance(cwd, str) or Path(cwd).resolve(strict=True) != source:
        raise SystemExit(f"{kind} job did not run in the exact release source: {job_id}")
    if completion.get("schema") != "denbox.job-artifact-completion.v1":
        raise SystemExit(f"{kind} job artifact receipt has the wrong schema: {job_id}")
    artifacts = completion.get("artifacts")
    if not isinstance(artifacts, list):
        raise SystemExit(f"{kind} job artifact receipt is invalid: {job_id}")

    matches: list[tuple[Path, dict[str, Any], dict[str, Any]]] = []
    for item in artifacts:
        if not isinstance(item, dict):
            continue
        if (
            item.get("existed_at_completion") is not True
            or item.get("safe_regular_file") is not True
            or item.get("hash_status") != "computed"
        ):
            continue
        path_value = item.get("path")
        expected_sha = item.get("sha256")
        if not isinstance(path_value, str) or not isinstance(expected_sha, str):
            continue
        proof_path = Path(path_value).resolve(strict=True)
        if not proof_path.is_file() or proof_path.is_symlink() or not proof_path.is_relative_to(source):
            continue
        if sha256(proof_path) != expected_sha:
            raise SystemExit(f"{kind} proof hash differs from completion receipt: {job_id}")
        proof = read_json(proof_path)
        if (
            proof.get("schema") == "denbox.release-proof.v1"
            and proof.get("kind") == kind
            and proof.get("commit") == commit
            and proof.get("status") == "passed"
            and isinstance(proof.get("source_path"), str)
            and Path(str(proof["source_path"])).resolve(strict=True) == source
            and proof.get("source_clean_before") is True
            and proof.get("source_clean_after") is True
            and proof.get("head_stable") is True
        ):
            matches.append((proof_path, proof, item))
    if len(matches) != 1:
        raise SystemExit(
            f"{kind} job must contain exactly one passing commit-bound release proof; found {len(matches)}"
        )
    proof_path, proof, completion_item = matches[0]
    result: dict[str, Any] = {
        "job_id": job_id,
        "kind": kind,
        "status": metadata.get("status"),
        "exit_code": metadata.get("exit_code"),
        "created_at": metadata.get("created_at"),
        "completed_at": metadata.get("completed_at"),
        "cwd": cwd,
        "launch_fingerprint": metadata.get("launch_fingerprint"),
        "proof_path": str(proof_path),
        "proof_sha256": completion_item.get("sha256"),
        "proof_bytes": completion_item.get("bytes"),
        "proof": proof,
    }
    for name in ("stdout.log", "stderr.log", "result.json"):
        path = directory / name
        if path.is_file() and not path.is_symlink():
            result[name.replace(".", "_") + "_sha256"] = sha256(path)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument(
        "--python-venv",
        type=Path,
        default=Path("/home/owner/Projects/active/Denbox/.venv"),
    )
    parser.add_argument(
        "--desktop-commander-node-modules",
        type=Path,
        default=Path(
            "/home/owner/Projects/active/Denbox/integrations/desktop-commander/node_modules"
        ),
    )
    parser.add_argument("--verification-job-id", required=True)
    parser.add_argument("--acceptance-job-id", required=True)
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args()

    source = args.source.resolve(strict=True)
    commit = args.commit
    if not EXACT_SHA.fullmatch(commit):
        raise SystemExit("commit must be an exact lowercase SHA")
    if args.verification_job_id == args.acceptance_job_id:
        raise SystemExit("verification and acceptance must use distinct jobs")
    actual = run("git", "-C", str(source), "rev-parse", "HEAD")
    if actual != commit:
        raise SystemExit(f"source HEAD {actual} does not match {commit}")
    if run("git", "-C", str(source), "status", "--porcelain=v1", "--untracked-files=all"):
        raise SystemExit("release source must be clean")

    verification_job = job_receipt(
        args.verification_job_id,
        kind="verification",
        commit=commit,
        source=source,
    )
    acceptance_job = job_receipt(
        args.acceptance_job_id,
        kind="acceptance",
        commit=commit,
        source=source,
    )

    target = STAGING_ROOT / commit
    if target.exists() or target.is_symlink():
        if not args.replace:
            raise SystemExit(f"staging release already exists: {target}")
        if target.is_symlink() or not target.is_dir():
            raise SystemExit(f"refusing to replace unsafe staging target: {target}")
        shutil.rmtree(target)
    STAGING_ROOT.mkdir(parents=True, exist_ok=True, mode=RELEASE_ROOT_MODE)
    ensure_release_root_access(STAGING_ROOT)
    temporary = Path(tempfile.mkdtemp(prefix=f".{commit}.", dir=STAGING_ROOT))
    ensure_release_root_access(temporary)
    try:
        tracked = run("git", "-C", str(source), "ls-files", "-z")
        for value in tracked.split("\0"):
            if value:
                copy_entry(source / value, temporary / value)
        copy_tree(args.python_venv.resolve(strict=True), temporary / ".venv")
        dc_target = temporary / "integrations/desktop-commander/node_modules"
        if dc_target.exists():
            shutil.rmtree(dc_target)
        copy_tree(
            args.desktop_commander_node_modules.resolve(strict=True),
            dc_target,
        )
        evidence_dir = temporary / "release-evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
        for kind, receipt in (
            ("verification", verification_job),
            ("acceptance", acceptance_job),
        ):
            evidence_path = evidence_dir / f"{kind}.json"
            evidence_payload = dict(receipt)
            evidence_path.write_text(
                json.dumps(evidence_payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.chmod(evidence_path, 0o644)
            receipt["release_evidence_path"] = evidence_path.relative_to(temporary).as_posix()
            receipt["release_evidence_sha256"] = sha256(evidence_path)
        for transient in ("release-manifest.json", "release-metadata.json"):
            (temporary / transient).unlink(missing_ok=True)
        entries = [
            manifest_entry(path, temporary)
            for path in sorted(
                temporary.rglob("*"),
                key=lambda item: item.relative_to(temporary).as_posix(),
            )
        ]
        manifest = {
            "schema": "denbox.release-manifest.v1",
            "commit": commit,
            "entries": entries,
        }
        manifest_path = temporary / "release-manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        metadata = {
            "schema": "denbox.release-metadata.v1",
            "commit": commit,
            "built_at": datetime.now(UTC).isoformat(),
            "source_path": str(source),
            "source_status_sha256": hashlib.sha256(
                run(
                    "git",
                    "-C",
                    str(source),
                    "status",
                    "--porcelain=v1",
                    "--ignored",
                ).encode()
            ).hexdigest(),
            "manifest_sha256": sha256(manifest_path),
            "manifest_entry_count": len(entries),
            "verification_job": verification_job,
            "acceptance_job": acceptance_job,
            "dependencies": {
                "python_venv_source": str(args.python_venv.resolve(strict=True)),
                "desktop_commander_source": str(
                    args.desktop_commander_node_modules.resolve(strict=True)
                ),
            },
        }
        metadata_path = temporary / "release-metadata.json"
        metadata_path.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(manifest_path, 0o644)
        os.chmod(metadata_path, 0o644)
        ensure_release_root_access(temporary)
        os.replace(temporary, target)
        root_access = ensure_release_root_access(target)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)

    receipt = {
        "status": "staged",
        "path": str(target),
        "commit": commit,
        "manifest_sha256": sha256(target / "release-manifest.json"),
        "metadata_sha256": sha256(target / "release-metadata.json"),
        "verification_job_id": args.verification_job_id,
        "acceptance_job_id": args.acceptance_job_id,
        "root_access": root_access,
    }
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
