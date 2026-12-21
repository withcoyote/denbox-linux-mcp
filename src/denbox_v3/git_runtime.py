"""Batched Git repository state collection.

Replaces seven sequential git invocations per repository with two concurrent
calls (``status --porcelain=v2 --branch`` and a collapsed ignored enumeration)
while preserving the public ``git_state`` field contract.
"""

from __future__ import annotations

import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

GIT_BINARY = "/usr/bin/git"
GIT_TIMEOUT_SECONDS = 30.0
_STATUS_OID_HEADING = "# branch.oid "
_STATUS_HEAD_HEADING = "# branch.head "
_STATUS_UPSTREAM_HEADING = "# branch.upstream "
_STATUS_AB_HEADING = "# branch.ab "
_AB_PATTERN = re.compile(r"# branch\.ab \+(\d+) -(\d+)\Z")
_HEX_SHA = re.compile(r"[0-9a-f]{40}\Z")


def _run_git(path: Path, args: list[str], env: dict[str, str] | None) -> tuple[int, str, str]:
    try:
        completed = subprocess.run(
            [GIT_BINARY, "-C", str(path), *args],
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            env=env,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, "", str(error)
    return completed.returncode, completed.stdout, completed.stderr


def parse_status_v2(output: str) -> dict[str, Any]:
    """Parse ``git status --porcelain=v2 --branch`` into git_state fields."""
    branch: str | None = None
    head: str | None = None
    unborn = False
    upstream: str | None = None
    ahead: int | None = None
    behind: int | None = None
    changed = 0
    untracked = 0
    for line in output.splitlines():
        if line.startswith(_STATUS_OID_HEADING):
            value = line[len(_STATUS_OID_HEADING) :].strip()
            if value == "(initial)":
                unborn = True
                head = None
            elif _HEX_SHA.fullmatch(value):
                head = value
        elif line.startswith(_STATUS_HEAD_HEADING):
            name = line[len(_STATUS_HEAD_HEADING) :].strip()
            branch = "(detached)" if name == "(detached)" else name
        elif line.startswith(_STATUS_UPSTREAM_HEADING):
            upstream = line[len(_STATUS_UPSTREAM_HEADING) :].strip() or None
        elif line.startswith(_STATUS_AB_HEADING):
            matched = _AB_PATTERN.fullmatch(line.strip())
            if matched is not None:
                ahead, behind = int(matched.group(1)), int(matched.group(2))
        elif line.startswith("? "):
            untracked += 1
        elif line[:1] in {"1", "2", "u"}:
            changed += 1
    if head is None and not unborn:
        unborn = True
    resolved_branch = branch or "(detached)"
    if unborn:
        status_header = f"## No commits yet on {resolved_branch}"
    elif resolved_branch == "(detached)":
        status_header = "## HEAD (no branch)"
    else:
        status_header = f"## {resolved_branch}"
        if upstream:
            status_header += f"...{upstream}"
        if ahead is not None or behind is not None:
            tracking = []
            if ahead:
                tracking.append(f"ahead {ahead}")
            if behind:
                tracking.append(f"behind {behind}")
            if tracking:
                status_header += " [" + ", ".join(tracking) + "]"
    return {
        "branch": resolved_branch,
        "head": head,
        "short_head": head[:10] if head is not None else None,
        "unborn": unborn,
        "upstream": upstream,
        "changed_count": changed,
        "untracked_count": untracked,
        "clean": changed == 0 and untracked == 0,
        "status_header": status_header,
    }


def collect_git_state_sync(path: Path, *, env: dict[str, str] | None = None) -> dict[str, Any]:
    """Collect one repository's state using two concurrent git processes."""
    status_args = ["status", "--porcelain=v2", "--branch"]
    ignored_args = ["ls-files", "--others", "--ignored", "--exclude-standard", "--directory"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        status_future = pool.submit(_run_git, path, status_args, env)
        ignored_future = pool.submit(_run_git, path, ignored_args, env)
        status_code, status_stdout, _status_stderr = status_future.result()
        ignored_code, ignored_stdout, _ignored_stderr = ignored_future.result()
    if status_code != 0:
        return {"available": False, "path": str(path)}
    parsed = parse_status_v2(status_stdout)
    ignored_count = None
    if ignored_code == 0:
        ignored_count = len([line for line in ignored_stdout.splitlines() if line])
    return {
        "available": True,
        "path": str(path),
        "branch": parsed["branch"],
        "head": parsed["head"],
        "short_head": parsed["short_head"],
        "unborn": parsed["unborn"],
        "upstream": parsed["upstream"],
        "changed_count": parsed["changed_count"],
        "untracked_count": parsed["untracked_count"],
        "ignored_count": ignored_count,
        "ignored_count_mode": "collapsed_directories",
        "clean": parsed["clean"],
        "status_header": parsed["status_header"],
    }
