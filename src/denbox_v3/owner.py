from __future__ import annotations

import asyncio
import base64
import fcntl
import inspect
import json
import mimetypes
import os
import pwd
import re
import shutil
import socket
import struct
import subprocess
import sys
import uuid
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import monotonic
from typing import Any, Iterator

try:
    from .common import (
        API_VERSION,
        ADMIN_SOCKET,
        GATEWAY_USER,
        HOME,
        OWNER_USER,
        MAX_REQUEST,
        PROJECTS_ROOT,
        REGISTRY_PATH,
        SCHEMA_GENERATION,
        SHELL_EXEC_MAX_SECONDS,
        STATE_ROOT,
        DenboxError,
        atomic_write_bytes,
        atomic_write_json,
        atomic_write_text,
        bounded_file_read,
        command_environment,
        execute,
        get_project,
        get_repository,
        is_secret_like,
        is_secret_like_lexical,
        load_registry as _load_registry_uncached,
        registry_sha256 as _registry_sha256_uncached,
        resolve_owner_path,
        sha256_bytes,
        sha256_file,
        shell_join,
        utc_now,
    )
except ImportError:
    from denbox_v3_common import (  # type: ignore
        API_VERSION,
        ADMIN_SOCKET,
        GATEWAY_USER,
        HOME,
        OWNER_USER,
        MAX_REQUEST,
        PROJECTS_ROOT,
        REGISTRY_PATH,
        SCHEMA_GENERATION,
        SHELL_EXEC_MAX_SECONDS,
        STATE_ROOT,
        DenboxError,
        atomic_write_bytes,
        atomic_write_json,
        atomic_write_text,
        bounded_file_read,
        command_environment,
        execute,
        get_project,
        get_repository,
        is_secret_like,
        is_secret_like_lexical,
        load_registry as _load_registry_uncached,
        registry_sha256 as _registry_sha256_uncached,
        resolve_owner_path,
        sha256_bytes,
        sha256_file,
        shell_join,
        utc_now,
    )

try:
    from . import desktop_commander
except ImportError:
    import desktop_commander  # type: ignore

try:
    from . import git_runtime, operation_store, policy, process_runtime, registry_cache
except ImportError:
    import git_runtime  # type: ignore
    import operation_store  # type: ignore
    import policy  # type: ignore
    import process_runtime  # type: ignore
    import registry_cache  # type: ignore

OWNER_SOCKET = Path(os.environ.get("DENBOX_V3_OWNER_SOCKET", "/run/denbox-v3-owner/owner.sock"))
TMUX_SOCKET_DIR = STATE_ROOT / "tmux"
TMUX_SOCKET = Path(os.environ.get("DENBOX_V3_TMUX_SOCKET", str(TMUX_SOCKET_DIR / "tmux.sock")))
TERMINALS = STATE_ROOT / "terminals"
JOBS = STATE_ROOT / "jobs"
AGENT_APPROVALS = STATE_ROOT / "agent-approvals"
WRITER_LEASES = STATE_ROOT / "writer-leases"
OPERATIONS = STATE_ROOT / "operations"
ORACLE_BINARY = Path(
    os.environ.get("DENBOX_ORACLE_BINARY", str(HOME / "bin" / "oracle"))
)
ORACLE_AGENT_RUNNER = Path(
    os.environ.get(
        "DENBOX_ORACLE_AGENT_RUNNER",
        "/usr/local/bin/denbox-oracle-browser-agent",
    )
)
ORACLE_PROFILE = Path(
    os.environ.get(
        "ORACLE_BROWSER_PROFILE_DIR",
        str(HOME / ".oracle" / "browser-profile"),
    )
)
ORACLE_BROWSER_MAX_CONCURRENT = 2
ORACLE_EFFORT_MAP = {
    "low": "light",
    "medium": "standard",
    "high": "extended",
    "xhigh": "extra-high",
    "max": "heavy",
}
OPERATION_IDEMPOTENCY = OPERATIONS / "idempotency"
BACKUPS = STATE_ROOT / "backups"
TRASH = STATE_ROOT / "trash"
LOCKS = STATE_ROOT / "locks"
INSTALL_RECEIPT = Path("/var/lib/denbox-v3/install-receipt.json")
CONTROL_PLANE_BACKUP_STATUS = Path(
    os.environ.get(
        "DENBOX_V3_CONTROL_PLANE_BACKUP_STATUS",
        "/var/lib/denbox-v3-backup/latest.json",
    )
)
CONTROL_PLANE_BACKUP_VERIFICATION = Path(
    os.environ.get(
        "DENBOX_V3_CONTROL_PLANE_BACKUP_VERIFICATION",
        "/var/lib/denbox-v3-backup/latest-verification.json",
    )
)
MAX_TERMINALS = 24
MAX_JOBS = 64
MAX_ACTIVE_AGENTS = 2
MAX_ACTIVE_PROJECT_JOBS = 4
MAX_JOB_LOG_BYTES = 8 * 1024 * 1024
MAX_TERMINAL_LOG_BYTES = 16 * 1024 * 1024
TERMINAL_LOG_SINK = Path(__file__).resolve().parents[2] / "scripts" / "denbox-terminal-log-sink"
MAX_COMPLETION_ARTIFACT_HASH_BYTES = 64 * 1024 * 1024
MAX_ARTIFACT_BYTES = 5 * 1024 * 1024
MAX_JOB_STDERR_CLASSIFICATION_BYTES = 256 * 1024
TERMINAL_STALE_AFTER_SECONDS = 12 * 60 * 60
OPERATION_HEALTH_CACHE_TTL_SECONDS = 5 * 60.0
_OPERATION_HEALTH_CACHE: tuple[float, dict[str, Any]] | None = None
PREVIEW_SERVICE_HINTS = ("preview", "review", "loopback", "static", "autoreview")
TEMPORARY_SERVICE_HINTS = (
    *PREVIEW_SERVICE_HINTS,
    "temporary",
    "one-time",
    "one time",
    "login",
    "jump",
    "vnc",
    "remote-access",
    "remote access",
)
REMOTE_ACCESS_HINTS = ("x11vnc", "vnc", "jump desktop", "remote-access", "remote access")
MAX_TEMPORARY_TERMINAL_SECONDS = 24 * 60 * 60
MAX_REMOTE_ACCESS_TERMINAL_SECONDS = 4 * 60 * 60
MEMORY_EVENT_BASELINES: dict[str, dict[str, int]] = {}
LOOPBACK_URL = re.compile(r"https?://(?P<host>127\.0\.0\.1|localhost)(?::(?P<port>\d{1,5}))?(?:[/\"'\\s]|$)")
OPERATION_GUARDRAIL_HINTS = (
    "writer lease",
    "approval",
    "approved_export",
    "expected_sha256",
    "privacy",
    "local-only",
    "secret-like",
    "outside approved",
    "outside the project",
    "must remain inside",
    "path must remain beneath",
    "worktree contains changed",
    "idempotency_key was already used",
)
OPERATION_PREFLIGHT_HINTS = (
    "does not exist",
    "not found",
    "is unavailable",
    "dependency",
    "local_preview_not_running",
    "unsupported_module",
    "could not resolve",
    "unknown repository",
    "multiple repositories; specify repository",
    "rich_read supports",
    "requires an existing git worktree",
    "paths must be a non-empty",
    "must be an integer",
    "must be one of",
    "action must be one of",
    "unsupported operation",
    "invalid argument",
    "invalid branch name",
)
OPERATION_INFRASTRUCTURE_HINTS = (
    "exceptiongroup",
    "transport endpoint",
    "owner daemon unavailable",
    "maintenance broker unavailable",
    "connection reset",
    "out of memory",
)

UNDICI_EHPA_WARNING = re.compile(
    r"^\(node:\d+\) \[UNDICI-EHPA\] Warning: EnvHttpProxyAgent is experimental, "
    r"expect them to change at any time\.$"
)
UNDICI_TRACE_HINT = re.compile(
    r"^\(Use `node --trace-warnings \.\.\.` to show where the warning was created\)$"
)
AGENT_APPROVAL_TTL_MINUTES = 30
MAX_WRITER_LEASE_SECONDS = 4 * 60 * 60
WRITER_LEASE_HEARTBEAT_SECONDS = 5 * 60
DEFAULT_HISTORY_LIMIT = 20
MAX_HISTORY_LIMIT = 100
FILENAME_SEARCH_SCAN_LIMIT = 20_000
FILENAME_SEARCH_YIELD_INTERVAL = 64
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")
SAFE_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,119}\Z")
ERROR_SECRET_VALUE = re.compile(
    r"(?i)((?:token|secret|password|api[_-]?key|authorization|cookie)\s*(?:=|:)\s*)[^\s,;]+"
)
OUTPUT_SECRET_VALUE = re.compile(
    r"(?i)((?:--(?:token|api[_-]?key|password|secret)|(?:token|secret|password|api[_-]?key|authorization|cookie))\s*(?:=|:|\s)\s*)[^\s,;]+"
)
def _resolve_allowed_uids() -> set[int]:
    uids = {0}
    for env_name, account in (
        ("DENBOX_GATEWAY_UID", GATEWAY_USER),
        ("DENBOX_OWNER_UID", OWNER_USER),
    ):
        explicit = os.environ.get(env_name)
        if explicit:
            if explicit.isdigit():
                uids.add(int(explicit))
            continue
        try:
            uids.add(pwd.getpwnam(account).pw_uid)
        except KeyError:
            continue
    return uids


ALLOWED_UIDS = _resolve_allowed_uids()
EXACT_GIT_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
RUNTIME_BUILD_ENVIRONMENT = "DENBOX_V3_BUILD_COMMIT"
RUNTIME_SOURCE_ROOT = Path(__file__).resolve().parents[2]
OPERATION_RETENTION_DAYS = int(os.environ.get("DENBOX_V3_OPERATION_RETENTION_DAYS", "30"))
OPERATION_RETENTION_MAX = int(os.environ.get("DENBOX_V3_OPERATION_RETENTION_MAX", "2000"))
CAPABILITY_HEALTH_CACHE_SECONDS = float(os.environ.get("DENBOX_V3_CAPABILITY_CACHE_SECONDS", "30"))
_CAPABILITY_HEALTH_CACHE: tuple[float, dict[str, Any]] | None = None
_LAST_OPERATION_PRUNE = 0.0


def load_registry(path: Path | None = None) -> dict[str, Any]:
    return registry_cache.load_registry(
        REGISTRY_PATH if path is None else path,
        loader=_load_registry_uncached,
    )


def registry_sha256(path: Path | None = None) -> str:
    return registry_cache.registry_sha256(REGISTRY_PATH if path is None else path)


def capture_runtime_build_identity(
    source_root: Path | None = None,
    environment: dict[str, str] | None = None,
) -> tuple[str | None, str, str]:
    """Capture one immutable build identity for the lifetime of this process."""
    captured_at = utc_now()
    source_root = (source_root or RUNTIME_SOURCE_ROOT).resolve(strict=False)
    child_environment = dict(os.environ if environment is None else environment)
    explicit = child_environment.get(RUNTIME_BUILD_ENVIRONMENT)
    if explicit is not None:
        if EXACT_GIT_COMMIT.fullmatch(explicit) is None:
            raise DenboxError(
                f"{RUNTIME_BUILD_ENVIRONMENT} must be an exact lowercase Git SHA"
            )
        return explicit, "service-environment", captured_at
    child_environment["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        result = subprocess.run(
            ["/usr/bin/git", "-C", str(source_root), "rev-parse", "HEAD"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
            timeout=20,
            env=child_environment,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, "unavailable", captured_at
    commit = result.stdout.strip()
    if result.returncode != 0 or EXACT_GIT_COMMIT.fullmatch(commit) is None:
        return None, "unavailable", captured_at
    return commit, "service-start-git-head", captured_at


(
    RUNTIME_BUILD_COMMIT,
    RUNTIME_BUILD_SOURCE,
    RUNTIME_BUILD_CAPTURED_AT,
) = capture_runtime_build_identity()


def runtime_build_identity() -> dict[str, Any]:
    return {
        "commit": RUNTIME_BUILD_COMMIT,
        "source": RUNTIME_BUILD_SOURCE,
        "captured_at": RUNTIME_BUILD_CAPTURED_AT,
        "available": RUNTIME_BUILD_COMMIT is not None,
        "immutable_for_process": True,
    }


def require_runtime_build_commit() -> str:
    if (
        not isinstance(RUNTIME_BUILD_COMMIT, str)
        or EXACT_GIT_COMMIT.fullmatch(RUNTIME_BUILD_COMMIT) is None
    ):
        raise DenboxError(
            "the owner process did not capture a valid immutable Denbox build at startup"
        )
    return RUNTIME_BUILD_COMMIT


class DurableActionFailure(DenboxError):
    """One safe, structured durable-action failure."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        stage: str,
        state_changed: bool | None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.safe_message = message
        self.stage = stage
        self.state_changed = state_changed
        self.details = details or {}


def ensure_state() -> None:
    for path in (STATE_ROOT, TMUX_SOCKET_DIR, TERMINALS, JOBS, AGENT_APPROVALS, WRITER_LEASES, OPERATIONS, OPERATION_IDEMPOTENCY, BACKUPS, TRASH, LOCKS):
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path, 0o700)


def peer_uid(writer: asyncio.StreamWriter) -> int:
    transport_socket = writer.get_extra_info("socket")
    if transport_socket is None:
        return -1
    _pid, uid, _gid = struct.unpack(
        "3i",
        transport_socket.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")),
    )
    return uid


def validate_action(value: Any, allowed: set[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise DenboxError(f"action must be one of: {', '.join(sorted(allowed))}")
    return value


def validate_name(value: Any, label: str = "name") -> str:
    if not isinstance(value, str) or not SAFE_NAME.fullmatch(value):
        raise DenboxError(f"{label} must contain only letters, digits, dot, underscore, or hyphen")
    return value


def validate_argv(value: Any) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 256:
        raise DenboxError("argv must contain 1-256 strings")
    if any(not isinstance(item, str) or not item or "\0" in item or len(item) > 16384 for item in value):
        raise DenboxError("argv contains an invalid argument")
    return value


def resolve_agent_sandbox(value: Any) -> tuple[str, str]:
    requested = value if value is not None else "read-only"
    if requested == "host":
        return requested, "danger-full-access"
    if requested in {"read-only", "workspace-write"}:
        return requested, requested
    raise DenboxError("sandbox must be read-only, workspace-write, or host")


def _safe_registry() -> dict[str, Any] | None:
    try:
        return load_registry()
    except Exception:
        return None


def _resolve_structured_path(
    value: Any,
    *,
    must_exist: bool = False,
    directory: bool | None = None,
    for_write: bool = False,
) -> Path:
    path = resolve_owner_path(
        value,
        must_exist=must_exist,
        directory=directory,
        allow_secret=False,
        for_write=for_write,
    )
    if policy.is_secret_path(path):
        raise DenboxError(
            "secret-like paths are unavailable through structured file tools; use an approved credentialed operation"
        )
    return path


def _resolve_design_path(base: Path, value: str, *, must_exist: bool, for_write: bool) -> Path:
    candidate = str(base / value) if not Path(value).is_absolute() else value
    return _resolve_structured_path(
        candidate,
        must_exist=must_exist,
        directory=False if must_exist else None,
        for_write=for_write,
    )


def _policy_classification(
    path: Path,
    *,
    registry: dict[str, Any] | None,
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return policy.classify_path(path, registry=registry, policy=snapshot)


async def _require_gated_approval(
    request: dict[str, Any],
    action_name: str,
    *,
    guardrail_message: str,
    asserted: bool,
    project: str | None = None,
    path: Path | None = None,
    request_sha256: str | None = None,
) -> dict[str, Any]:
    del request, path, request_sha256
    snapshot = policy.load_policy()
    registry = _safe_registry()
    mode = policy.approval_mode(action_name, project=project, registry=registry, policy=snapshot)
    record: dict[str, Any] = {
        "mode": mode,
        "policy_mode": snapshot["mode"],
        "policy_sha256": snapshot["sha256"],
        "action": action_name,
        "caller_asserted": bool(asserted),
        "owner_verified": False,
    }
    if mode == "deny":
        raise DenboxError(f"{action_name} is denied by workstation policy")
    if mode == "guardrail":
        if not asserted:
            raise DenboxError(guardrail_message)
        record.update({"basis": "caller_assertion", "enforced": False})
        return record
    raise DenboxError(
        f"grant mode for owner action {action_name} is not enforceable by the owner daemon: "
        "the root broker consumes grants only for privileged host actions; configure guardrail or deny"
    )


def _maintenance_approval(request: dict[str, Any]) -> dict[str, Any]:
    snapshot = policy.load_policy()
    registry = _safe_registry()
    mode = policy.approval_mode("maintenance_apply", registry=registry, policy=snapshot)
    if mode == "deny":
        raise DenboxError("maintenance_apply is denied by workstation policy")
    grant_id = request.get("grant_id")
    if mode == "grant":
        grant_id = policy.validate_grant_id(grant_id, action="maintenance_apply")
    elif grant_id is not None:
        grant_id = policy.validate_grant_id(grant_id, action="maintenance_apply")
    return {
        "mode": mode,
        "policy_mode": snapshot["mode"],
        "policy_sha256": snapshot["sha256"],
        "action": "maintenance_apply",
        "caller_asserted": request.get("approved") is True,
        "grant_id": grant_id if isinstance(grant_id, str) else None,
        "grant_forwarded": isinstance(grant_id, str),
        "basis": "root_broker_authorization",
        "enforcement": "root-broker",
        "owner_verified": False,
        "note": (
            "The root broker authorizes privileged maintenance actions from its own root-owned "
            "policy and root-minted grants; absent a root policy it requires a grant for "
            "privileged actions, and a trusted host owner may explicitly opt in to broader "
            "allow. The owner daemon records but does not verify or consume a grant."
        ),
    }


def writer_lease_public(metadata: dict[str, Any]) -> dict[str, Any]:
    return {
        key: metadata.get(key)
        for key in (
            "lease_id",
            "project",
            "repository",
            "scope",
            "holder",
            "created_at",
            "renewed_at",
            "heartbeat_at",
            "expires_at",
            "ttl_seconds",
            "released_at",
            "active",
        )
        if key in metadata
    }


@contextmanager
def writer_lease_registry_lock() -> Iterator[None]:
    path = LOCKS / "writer-leases.lock"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("a+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def writer_lease_records(*, include_expired: bool = False) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    records: list[dict[str, Any]] = []
    for path in WRITER_LEASES.glob("*/metadata.json"):
        metadata = read_json(path)
        if not isinstance(metadata, dict):
            continue
        expires_at = parse_utc(metadata.get("expires_at"))
        active = (
            metadata.get("released_at") is None
            and expires_at is not None
            and expires_at > now
        )
        metadata = {**metadata, "active": active}
        if active or include_expired:
            records.append(metadata)
    records.sort(key=lambda item: str(item.get("created_at", "")), reverse=True)
    return records


def writer_lease_by_id(lease_id: str) -> tuple[Path, dict[str, Any]]:
    lease_id = validate_name(lease_id, "lease_id")
    directory = WRITER_LEASES / lease_id
    metadata = read_json(directory / "metadata.json")
    if not isinstance(metadata, dict):
        raise DenboxError("unknown writer lease")
    expires_at = parse_utc(metadata.get("expires_at"))
    metadata = {
        **metadata,
        "active": (
            metadata.get("released_at") is None
            and expires_at is not None
            and expires_at > datetime.now(UTC)
        ),
    }
    return directory, metadata


def writer_lease_ttl_seconds(metadata: dict[str, Any]) -> int:
    explicit = metadata.get("ttl_seconds")
    if isinstance(explicit, int) and 60 <= explicit <= MAX_WRITER_LEASE_SECONDS:
        return explicit
    expires_at = parse_utc(metadata.get("expires_at"))
    baseline = parse_utc(metadata.get("renewed_at")) or parse_utc(metadata.get("created_at"))
    if expires_at is not None and baseline is not None:
        inferred = round((expires_at - baseline).total_seconds())
        return max(60, min(inferred, MAX_WRITER_LEASE_SECONDS))
    return 1800


def heartbeat_writer_lease(metadata: dict[str, Any]) -> dict[str, Any]:
    """Extend one active bound lease while its writer is still making progress."""
    lease_id = str(metadata.get("lease_id") or "")
    now = datetime.now(UTC)
    ttl_seconds = writer_lease_ttl_seconds(metadata)
    expires_at = parse_utc(metadata.get("expires_at"))
    last_activity = (
        parse_utc(metadata.get("heartbeat_at"))
        or parse_utc(metadata.get("renewed_at"))
        or parse_utc(metadata.get("created_at"))
    )
    remaining = (expires_at - now).total_seconds() if expires_at is not None else 0
    elapsed = (now - last_activity).total_seconds() if last_activity is not None else float("inf")
    if elapsed < WRITER_LEASE_HEARTBEAT_SECONDS and remaining > min(
        WRITER_LEASE_HEARTBEAT_SECONDS, ttl_seconds / 2
    ):
        return {**metadata, "ttl_seconds": ttl_seconds}

    with writer_lease_registry_lock():
        directory, current = writer_lease_by_id(lease_id)
        if current.get("active") is not True:
            raise DenboxError(writer_lease_unavailable_message(current))
        heartbeat_at = datetime.now(UTC)
        current = {
            **current,
            "heartbeat_at": heartbeat_at.isoformat(),
            "expires_at": (heartbeat_at + timedelta(seconds=ttl_seconds)).isoformat(),
            "ttl_seconds": ttl_seconds,
            "active": True,
        }
        atomic_write_json(directory / "metadata.json", current)
    return current


def writer_lease_unavailable_message(metadata: dict[str, Any]) -> str:
    lease_id = str(metadata.get("lease_id") or "unknown")
    if metadata.get("released_at") is not None:
        return (
            f"writer lease {lease_id} was released; acquire a new writer lease for this exact "
            "worktree before retrying"
        )
    expires_at = metadata.get("expires_at") or "an unknown time"
    return (
        f"writer lease {lease_id} expired at {expires_at}; acquire a new writer lease for this "
        "exact worktree before retrying"
    )


def writer_lease_status(lease_id: Any) -> dict[str, Any] | None:
    if not isinstance(lease_id, str):
        return None
    try:
        _, metadata = writer_lease_by_id(lease_id)
    except DenboxError:
        return {
            "lease_id": lease_id,
            "active": False,
            "status": "missing",
        }
    if metadata.get("active") is True:
        status = "active"
    elif metadata.get("released_at") is not None:
        status = "released"
    else:
        status = "expired"
    return {
        **writer_lease_public(metadata),
        "status": status,
    }


def enforce_writer_lease(
    path: Path,
    lease_id: Any,
    *,
    protect_lease_descendants: bool = False,
) -> dict[str, Any] | None:
    target = path.resolve(strict=False)
    active = writer_lease_records()
    relevant = []
    for lease in active:
        scope_value = lease.get("scope")
        if not isinstance(scope_value, str):
            continue
        scope = Path(scope_value).resolve(strict=False)
        if (
            target == scope
            or target.is_relative_to(scope)
            or (protect_lease_descendants and scope.is_relative_to(target))
        ):
            relevant.append(lease)
    if lease_id is not None:
        lease_id = validate_name(lease_id, "writer_lease_id")
        _, requested = writer_lease_by_id(lease_id)
        if requested.get("active") is not True:
            raise DenboxError(writer_lease_unavailable_message(requested))
        if not any(item.get("lease_id") == lease_id for item in relevant):
            raise DenboxError("writer lease does not cover this worktree")
    if not relevant:
        return None
    if lease_id is None:
        lease = relevant[0]
        raise DenboxError(
            f"writer lease {lease.get('lease_id')} held by {lease.get('holder')} covers this worktree; "
            "supply writer_lease_id or use a separate worktree"
        )
    matched = next((item for item in relevant if item.get("lease_id") == lease_id), None)
    if matched is None:
        raise DenboxError("a different writer lease covers this worktree")
    return writer_lease_public(heartbeat_writer_lease(matched))


async def git_scope(path: Path) -> tuple[Path, Path]:
    top = await execute(
        ["/usr/bin/git", "-C", str(path), "rev-parse", "--show-toplevel"],
        cwd=path,
        timeout=30,
        extra_env={"GIT_OPTIONAL_LOCKS": "0"},
    )
    common = await execute(
        ["/usr/bin/git", "-C", str(path), "rev-parse", "--path-format=absolute", "--git-common-dir"],
        cwd=path,
        timeout=30,
        extra_env={"GIT_OPTIONAL_LOCKS": "0"},
    )
    if top["exit_code"] != 0 or common["exit_code"] != 0:
        raise DenboxError("writer leases require an existing Git worktree")
    return Path(top["stdout"].strip()).resolve(), Path(common["stdout"].strip()).resolve()


async def registered_git_context(
    project: str,
    cwd: Path,
    *,
    repository_filter: str | None = None,
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    registry = registry or load_registry()
    project_data = get_project(project, registry)
    scope, common = await git_scope(cwd)
    repositories = project_data.get("repositories") or {}
    matches: list[tuple[str, Path]] = []
    for repository_name, repository in repositories.items():
        if repository_filter is not None and repository_name != repository_filter:
            continue
        repository_path = resolve_owner_path(
            repository["path"], must_exist=True, directory=True, allow_secret=True
        )
        try:
            _, registered_common = await git_scope(repository_path)
        except DenboxError:
            continue
        if registered_common == common:
            matches.append((repository_name, repository_path))
    if len(matches) != 1:
        raise DenboxError(
            "worktree does not resolve to exactly one registered project repository"
        )
    repository_name, registered_path = matches[0]
    return {
        "project": project,
        "repository": repository_name,
        "registered_path": registered_path,
        "effective_path": scope,
        "git_common_dir": common,
    }


async def action_writer_lease(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(request.get("operation"), {"acquire", "renew", "release", "list"})
    if operation == "list":
        project = request.get("project")
        leases = writer_lease_records()
        if isinstance(project, str):
            get_project(project, load_registry())
            leases = [item for item in leases if item.get("project") == project]
        return {"leases": [writer_lease_public(item) for item in leases], "active_count": len(leases)}

    holder = request.get("holder")
    if not isinstance(holder, str) or not holder.strip() or len(holder) > 160 or any(ch in holder for ch in "\r\n\0"):
        raise DenboxError("holder must be a non-empty single-line label up to 160 characters")
    holder = holder.strip()
    try:
        ttl_seconds = int(request.get("ttl_seconds", 1800))
    except (TypeError, ValueError) as error:
        raise DenboxError("ttl_seconds must be an integer") from error
    if not 60 <= ttl_seconds <= MAX_WRITER_LEASE_SECONDS:
        raise DenboxError("ttl_seconds must be 60-14400")

    if operation in {"renew", "release"}:
        lease_id = validate_name(request.get("lease_id"), "lease_id")
        with writer_lease_registry_lock():
            directory, metadata = writer_lease_by_id(lease_id)
            if metadata.get("holder") != holder:
                raise DenboxError("holder does not match the writer lease")
            if operation == "release":
                metadata = {**metadata, "released_at": utc_now(), "active": False}
            else:
                if metadata.get("released_at") is not None:
                    raise DenboxError("released writer leases cannot be renewed")
                metadata = {
                    **metadata,
                    "renewed_at": utc_now(),
                    "expires_at": (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat(),
                    "ttl_seconds": ttl_seconds,
                    "active": True,
                }
            atomic_write_json(directory / "metadata.json", metadata)
        return {"operation": operation, "lease": writer_lease_public(metadata)}

    project = request.get("project")
    if not isinstance(project, str):
        raise DenboxError("project is required to acquire a writer lease")
    registry = load_registry()
    project_data = get_project(project, registry)
    cwd = resolve_owner_path(
        request.get("cwd", project_data["path"]),
        must_exist=True,
        directory=True,
        allow_secret=True,
    )
    context = await registered_git_context(
        project,
        cwd,
        repository_filter=request.get("repository"),
        registry=registry,
    )
    scope = context["effective_path"]
    common = context["git_common_dir"]
    repository_name = context["repository"]
    now = datetime.now(UTC)
    with writer_lease_registry_lock():
        existing = [
            item for item in writer_lease_records()
            if Path(str(item.get("scope"))).resolve(strict=False) == scope
        ]
        same = next((item for item in existing if item.get("holder") == holder), None)
        if same is not None:
            directory = WRITER_LEASES / str(same["lease_id"])
            same = {
                **same,
                "renewed_at": now.isoformat(),
                "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
                "ttl_seconds": ttl_seconds,
                "active": True,
            }
            atomic_write_json(directory / "metadata.json", same)
            return {"operation": "acquire", "reused": True, "lease": writer_lease_public(same)}
        if existing:
            lease = existing[0]
            raise DenboxError(
                f"worktree already has writer lease {lease.get('lease_id')} held by {lease.get('holder')}"
            )
        lease_id = uuid.uuid4().hex[:12]
        directory = WRITER_LEASES / lease_id
        directory.mkdir(parents=True, mode=0o700)
        metadata = {
            "lease_id": lease_id,
            "project": project,
            "repository": repository_name,
            "scope": str(scope),
            "git_common_dir": str(common),
            "holder": holder,
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
            "ttl_seconds": ttl_seconds,
            "released_at": None,
            "active": True,
        }
        atomic_write_json(directory / "metadata.json", metadata)
    return {"operation": "acquire", "reused": False, "lease": writer_lease_public(metadata)}


def parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(UTC)


def json_command_result(result: dict[str, Any], label: str) -> dict[str, Any]:
    if result.get("exit_code") != 0:
        raise DenboxError(result.get("stderr") or f"{label} failed")
    try:
        payload = json.loads(result.get("stdout") or "{}")
    except json.JSONDecodeError as error:
        raise DenboxError(f"{label} returned invalid JSON") from error
    if not isinstance(payload, dict):
        raise DenboxError(f"{label} returned an invalid payload")
    return payload


async def opencodex_catalog(
    *,
    provider_filter: str | None = None,
    query: str | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    """Return the live OpenCodex catalog without embedding model names in Denbox."""
    executable = shutil.which("opencodex", path=command_environment()["PATH"])
    if executable is None:
        raise DenboxError("OpenCodex is not installed for the owner execution environment")
    if not 1 <= limit <= 1000:
        raise DenboxError("limit must be 1-1000")
    version_result, health_result, status_result, providers_result, accounts_result, models_result = await asyncio.gather(
        execute([executable, "--version"], timeout=30),
        execute([executable, "health", "--json"], timeout=30),
        execute([executable, "status", "--json"], timeout=30),
        execute([executable, "provider", "list", "--json"], timeout=60),
        execute([executable, "account", "list", "--json"], timeout=60),
        execute([executable, "models", "--json"], timeout=60),
    )
    if version_result.get("exit_code") != 0:
        raise DenboxError(version_result.get("stderr") or "OpenCodex version check failed")
    health = json_command_result(health_result, "OpenCodex health check")
    status = json_command_result(status_result, "OpenCodex status")
    providers_payload = json_command_result(providers_result, "OpenCodex provider listing")
    accounts_payload = json_command_result(accounts_result, "OpenCodex account listing")
    models_payload = json_command_result(models_result, "OpenCodex model listing")

    account_state: dict[str, dict[str, Any]] = {}
    for account in accounts_payload.get("accounts") or []:
        if not isinstance(account, dict) or not isinstance(account.get("provider"), str):
            continue
        state = account_state.setdefault(
            account["provider"],
            {"configured_accounts": 0, "active_accounts": 0, "needs_reauth": False},
        )
        state["configured_accounts"] += 1
        if account.get("active") is True:
            state["active_accounts"] += 1
        if account.get("needsReauth") is True:
            state["needs_reauth"] = True

    providers: list[dict[str, Any]] = []
    for provider in providers_payload.get("configured") or []:
        if not isinstance(provider, dict) or not isinstance(provider.get("name"), str):
            continue
        name = provider["name"]
        providers.append(
            {
                "name": name,
                "adapter": provider.get("adapter"),
                "auth_mode": provider.get("authMode"),
                "is_default": provider.get("isDefault") is True,
                "default_model": provider.get("defaultModel"),
                "advertised_model_count": len(provider.get("models") or []),
                "account_state": account_state.get(
                    name,
                    {"configured_accounts": 0, "active_accounts": 0, "needs_reauth": False},
                ),
            }
        )

    lowered_query = query.casefold() if isinstance(query, str) and query else None
    models: list[dict[str, Any]] = []
    for model in models_payload.get("models") or []:
        if not isinstance(model, dict):
            continue
        provider = model.get("provider")
        model_name = model.get("model")
        if not isinstance(provider, str) or not isinstance(model_name, str):
            continue
        model_id = f"{provider}/{model_name}"
        if provider_filter and provider != provider_filter:
            continue
        if lowered_query and lowered_query not in model_id.casefold():
            continue
        models.append(
            {
                "id": model_id,
                "provider": provider,
                "model": model_name,
                "is_default": model.get("isDefault") is True,
                "context_window": model.get("contextWindow"),
                "input_modalities": model.get("inputModalities") or [],
                "reasoning_efforts": model.get("reasoningEfforts") or [],
            }
        )
    models.sort(key=lambda item: item["id"])
    total_matches = len(models)
    models = models[:limit]
    catalog_projection = {"providers": providers, "models": models_payload.get("models") or []}
    return {
        "runner": "opencodex",
        "version": version_result.get("stdout", "").strip(),
        "healthy": health.get("ok") is True,
        "proxy": {
            "running": bool((status.get("proxy") or {}).get("running")),
            "port": (status.get("listen") or {}).get("port"),
            "reboot_safe": (status.get("startup") or {}).get("rebootSafe"),
            "startup_status": (status.get("startup") or {}).get("status"),
        },
        "default_provider": status.get("defaultProvider"),
        "providers": providers,
        "models": models,
        "total_matches": total_matches,
        "returned_count": len(models),
        "truncated": total_matches > len(models),
        "catalog_sha256": canonical_json_sha256(catalog_projection),
        "source": "live OpenCodex CLI; model names are not embedded in Denbox",
    }


def agent_approval_paths(approval_id: str) -> tuple[Path, Path]:
    approval_id = validate_name(approval_id, "approval_id")
    directory = AGENT_APPROVALS / approval_id
    return directory / "metadata.json", directory / "prompt.txt"


def agent_approval(approval_id: str) -> tuple[Path, Path, dict[str, Any]]:
    metadata_path, prompt_path = agent_approval_paths(approval_id)
    metadata = read_json(metadata_path)
    if not isinstance(metadata, dict):
        raise DenboxError("unknown agent approval_id")
    return metadata_path, prompt_path, metadata


def prune_agent_approvals() -> int:
    removed_prompts = 0
    now = datetime.now(UTC)
    if not AGENT_APPROVALS.is_dir():
        return removed_prompts
    for metadata_path in AGENT_APPROVALS.glob("*/metadata.json"):
        metadata = read_json(metadata_path)
        if not isinstance(metadata, dict) or metadata.get("consumed") is True:
            continue
        expires_at = parse_utc(metadata.get("expires_at"))
        if expires_at is None or expires_at > now:
            continue
        prompt_path = metadata_path.with_name("prompt.txt")
        if prompt_path.is_file():
            prompt_path.unlink()
            removed_prompts += 1
        metadata.update({"expired": True, "expired_at": utc_now()})
        atomic_write_json(metadata_path, metadata)
    return removed_prompts


def project_for_path(path: Path, registry: dict[str, Any]) -> str | None:
    matches: list[tuple[int, str]] = []
    for slug, project in registry["projects"].items():
        base = Path(project["path"]).resolve(strict=False)
        if path == base or path.is_relative_to(base):
            matches.append((len(base.parts), slug))
    return max(matches)[1] if matches else None


@contextmanager
def mutation_lock(path: Path, registry: dict[str, Any]) -> Iterator[dict[str, Any]]:
    project = project_for_path(path.resolve(strict=False), registry) or "home"
    lock_path = LOCKS / f"{project}.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        receipt = {"scope": project, "lock_path": str(lock_path), "acquired_at": utc_now()}
        try:
            yield receipt
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def backup_existing(path: Path, expected_sha256: str | None) -> str | None:
    if not path.exists():
        if expected_sha256 not in (None, ""):
            raise DenboxError("expected_sha256 must be omitted for a new path")
        return None
    if not path.is_file():
        raise DenboxError("existing path is not a regular file")
    current = sha256_file(path)
    if expected_sha256 != current:
        raise DenboxError(f"expected_sha256 must equal current hash {current}")
    relative = path.relative_to(HOME)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    target = BACKUPS / relative.parent / f"{path.name}.{stamp}.{current[:12]}.bak"
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copy2(path, target)
    return str(target)


def tmux_argv(*args: str) -> list[str]:
    return ["/usr/bin/tmux", "-S", str(TMUX_SOCKET), *args]


def tmux_has(session: str) -> bool:
    import subprocess

    completed = subprocess.run(
        tmux_argv("has-session", "-t", session),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=command_environment(),
    )
    return completed.returncode == 0


async def tmux_result(argv: list[str], timeout: int = 30) -> dict[str, Any]:
    return await execute(tmux_argv(*argv), timeout=timeout)


async def tmux_sessions() -> set[str]:
    """Return one bounded snapshot instead of probing every historical record."""
    result = await tmux_result(["list-sessions", "-F", "#{session_name}"])
    if result["exit_code"] == 0:
        return {line.strip() for line in result["stdout"].splitlines() if line.strip()}
    error = f"{result.get('stdout', '')}\n{result.get('stderr', '')}".lower()
    if (
        "no server running" in error
        or "no sessions" in error
        or "no such file or directory" in error
        or "error connecting to" in error
    ):
        return set()
    raise DenboxError(result.get("stderr") or "failed to list tmux sessions")


TMUX_CGROUP_PROCS = Path(
    os.environ.get(
        "DENBOX_V3_TMUX_CGROUP_PROCS",
        "/sys/fs/cgroup/system.slice/denbox-v3-tmux.service/cgroup.procs",
    )
)
MANAGED_BROWSER_STATE = STATE_ROOT / "managed-browsers" / "chatgpt-pro"
CHATGPT_PRO_BROWSER_SERVICE = "chatgpt-pro-chrome.service"


def _proc_cmdline(pid: int) -> list[str]:
    try:
        raw = (Path("/proc") / str(pid) / "cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]


def _proc_cgroup(pid: int) -> str | None:
    try:
        lines = (Path("/proc") / str(pid) / "cgroup").read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except OSError:
        return None
    unified = next((line.split(":", 2)[-1] for line in lines if line.startswith("0::")), None)
    return unified or (lines[0].split(":", 2)[-1] if lines else None)


def _proc_snapshot(pid: int, *, uptime_seconds: float | None = None) -> dict[str, Any] | None:
    proc = Path("/proc") / str(pid)
    try:
        raw_stat = (proc / "stat").read_text(encoding="utf-8", errors="replace")
        suffix = raw_stat.rsplit(")", 1)[1].strip().split()
        ppid = int(suffix[1])
        start_ticks = int(suffix[19])
        statm = (proc / "statm").read_text(encoding="ascii").split()
        rss_bytes = int(statm[1]) * os.sysconf("SC_PAGE_SIZE")
        uid_line = next(
            line for line in (proc / "status").read_text(encoding="utf-8").splitlines()
            if line.startswith("Uid:")
        )
        uid = int(uid_line.split()[1])
    except (OSError, ValueError, IndexError, StopIteration):
        return None
    if uptime_seconds is None:
        try:
            uptime_seconds = float(Path("/proc/uptime").read_text().split()[0])
        except (OSError, ValueError, IndexError):
            uptime_seconds = None
    age_seconds = None
    if uptime_seconds is not None:
        age_seconds = max(0, int(uptime_seconds - start_ticks / os.sysconf("SC_CLK_TCK")))
    argv = _proc_cmdline(pid)
    try:
        executable_path = os.readlink(proc / "exe")
        executable = Path(executable_path).name
    except OSError:
        executable = Path(argv[0]).name if argv else None
    return {
        "pid": pid,
        "ppid": ppid,
        "uid": uid,
        "age_seconds": age_seconds,
        "rss_bytes": rss_bytes,
        "executable": executable,
        "argv": argv,
        "command": command_summary(argv),
        "cgroup": _proc_cgroup(pid),
    }


def _process_table(pids: set[int] | None = None) -> dict[int, dict[str, Any]]:
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        uptime = None
    candidates: set[int]
    if pids is None:
        try:
            candidates = {
                int(path.name) for path in Path("/proc").iterdir() if path.name.isdigit()
            }
        except OSError:
            candidates = set()
    else:
        candidates = set(pids)
    table: dict[int, dict[str, Any]] = {}
    for pid in candidates:
        item = _proc_snapshot(pid, uptime_seconds=uptime)
        if item is not None:
            table[pid] = item
    return table


def _descendants(roots: set[int], table: dict[int, dict[str, Any]]) -> set[int]:
    known = set(roots)
    changed = True
    while changed:
        changed = False
        for pid, item in table.items():
            if pid not in known and item.get("ppid") in known:
                known.add(pid)
                changed = True
    return known


def public_process_warning(code: str, item: dict[str, Any], *, reason: str) -> dict[str, Any]:
    return {
        "code": code,
        "severity": "warning",
        "pid": item.get("pid"),
        "ppid": item.get("ppid"),
        "age_seconds": item.get("age_seconds"),
        "rss_bytes": item.get("rss_bytes"),
        "executable": item.get("executable"),
        "command": item.get("command"),
        "cgroup": item.get("cgroup"),
        "reason": reason,
        "recommended_action": "inspect_exact_process_then_close_or_register",
    }


async def tmux_process_inventory() -> dict[str, Any]:
    if not TMUX_CGROUP_PROCS.is_file():
        return {"status": "unavailable", "warnings": [], "untracked_count": 0}
    try:
        pids = {
            int(value)
            for value in TMUX_CGROUP_PROCS.read_text(encoding="ascii").split()
            if value.isdigit()
        }
    except OSError:
        return {"status": "unavailable", "warnings": [], "untracked_count": 0}
    table = _process_table(pids)
    panes_result = await tmux_result(["list-panes", "-a", "-F", "#{pane_pid}"])
    pane_pids = {
        int(value)
        for value in str(panes_result.get("stdout") or "").split()
        if value.isdigit()
    } if panes_result.get("exit_code") == 0 else set()
    tracked = _descendants(pane_pids, table)
    expected: set[int] = set()
    for pid, item in table.items():
        argv = item.get("argv") or []
        label = " ".join(argv)
        executable = item.get("executable")
        if "denbox-v3-tmux-host" in label or executable in {"tmux", "tmux: server"}:
            expected.add(pid)
            continue
        parent = table.get(int(item.get("ppid") or 0))
        parent_label = " ".join(parent.get("argv") or []) if isinstance(parent, dict) else ""
        if executable == "sleep" and (
            (argv[-1:] == ["infinity"] and ("tmux" in parent_label or pid in tracked))
            or (argv[-1:] == ["5"] and "denbox-v3-tmux-host" in parent_label)
        ):
            expected.add(pid)
    unknown = [
        item for pid, item in sorted(table.items())
        if pid not in tracked and pid not in expected
    ]
    warnings = [
        public_process_warning(
            "UNTRACKED_TMUX_PROCESS",
            item,
            reason="process is inside denbox-v3-tmux.service but not an active tmux pane or keeper",
        )
        for item in unknown
    ]
    return {
        "status": "verified",
        "cgroup_process_count": len(table),
        "pane_root_count": len(pane_pids),
        "tracked_process_count": len(tracked | expected),
        "untracked_count": len(unknown),
        "warnings": warnings,
    }


def _parse_systemd_show(value: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in value.splitlines():
        if "=" in line:
            key, item = line.split("=", 1)
            fields[key] = item
    return fields


async def managed_browser_inventory() -> dict[str, Any]:
    show = await execute(
        [
            "/usr/bin/systemctl",
            "--user",
            "show",
            CHATGPT_PRO_BROWSER_SERVICE,
            "--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,MemoryCurrent,MemoryPeak,MemoryHigh,MemoryMax,NRestarts,Result,ExecMainStartTimestamp",
        ],
        timeout=20,
    )
    fields = _parse_systemd_show(str(show.get("stdout") or ""))
    main_pid = int(fields.get("MainPID", "0") or 0)
    table = _process_table()
    managed = _descendants({main_pid}, table) if main_pid else set()
    owner_uid = pwd.getpwnam(OWNER_USER).pw_uid
    remote_debug: list[dict[str, Any]] = []
    for pid, item in table.items():
        if item.get("uid") != owner_uid:
            continue
        argv = item.get("argv") or []
        executable = str(item.get("executable") or "").lower()
        if "chrome" not in executable and "chromium" not in executable:
            continue
        if not any(
            argument.startswith("--remote-debugging-port")
            or argument == "--remote-debugging-pipe"
            for argument in argv
        ):
            continue
        remote_debug.append(item)
    known: set[int] = set(managed)
    dev_roots = {
        int(item["pid"])
        for item in table.values()
        if any(
            marker in " ".join(item.get("argv") or [])
            for marker in ("/.dev-browser/", "dev-browser")
        )
    }
    known.update(_descendants(dev_roots, table))
    unknown = [item for item in remote_debug if int(item["pid"]) not in known]
    warnings = [
        public_process_warning(
            "UNTRACKED_BROWSER_PROCESS",
            item,
            reason="remote-debugging browser is not owned by the managed ChatGPT browser or dev-browser",
        )
        for item in unknown
    ]
    port_file = HOME / ".chatgpt-pro-codex" / "chrome-profile" / "DevToolsActivePort"
    dynamic_port = None
    if main_pid and port_file.is_file():
        try:
            first = port_file.read_text(encoding="utf-8").splitlines()[0]
            dynamic_port = int(first) if first.isdigit() else None
        except (OSError, ValueError, IndexError):
            dynamic_port = None
    last_use = read_json(MANAGED_BROWSER_STATE / "last-use.json")
    service = {
        "name": CHATGPT_PRO_BROWSER_SERVICE,
        "load_state": fields.get("LoadState"),
        "unit_file_state": fields.get("UnitFileState"),
        "active_state": fields.get("ActiveState"),
        "sub_state": fields.get("SubState"),
        "main_pid": main_pid or None,
        "memory_current_bytes": _systemd_bytes(fields.get("MemoryCurrent")),
        "memory_peak_bytes": _systemd_bytes(fields.get("MemoryPeak")),
        "memory_high_bytes": _systemd_bytes(fields.get("MemoryHigh")),
        "memory_max_bytes": _systemd_bytes(fields.get("MemoryMax")),
        "restart_count": int(fields.get("NRestarts", "0") or 0),
        "result": fields.get("Result"),
        "started_at": fields.get("ExecMainStartTimestamp"),
        "debugging_port": dynamic_port,
        "debugging_port_policy": "ephemeral_loopback_while_service_active",
        "idle_shutdown_seconds": 900,
        "profile_present": (HOME / ".chatgpt-pro-codex" / "chrome-profile").is_dir(),
        "authentication_status": "profile_present_unverified",
        "last_use": last_use if isinstance(last_use, dict) else None,
    }
    return {
        "status": "verified" if show.get("exit_code") == 0 else "unavailable",
        "service": service,
        "remote_debugging_browser_count": len(remote_debug),
        "untracked_count": len(unknown),
        "warnings": warnings,
    }


async def runtime_process_inventory() -> dict[str, Any]:
    tmux, browser = await asyncio.gather(
        tmux_process_inventory(), managed_browser_inventory()
    )
    warnings = [*(tmux.get("warnings") or []), *(browser.get("warnings") or [])]
    return {
        "status": (
            "warning" if warnings else "verified"
            if tmux.get("status") == "verified" and browser.get("status") == "verified"
            else "partial"
        ),
        "tmux": tmux,
        "managed_browser": browser,
        "warnings": warnings,
    }


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def canonical_json_sha256(value: Any) -> str:
    return sha256_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def command_summary(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
        return None
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return {
        "executable": Path(value[0]).name,
        "argument_count": max(0, len(value) - 1),
        "encoded_bytes": len(encoded),
        "sha256": sha256_bytes(encoded),
    }


def file_size_if_present(value: Any) -> int:
    if not isinstance(value, str):
        return 0
    try:
        path = Path(value)
        return path.stat().st_size if path.is_file() else 0
    except OSError:
        return 0


def terminal_public_summary(metadata: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "terminal_id",
        "name",
        "project",
        "cwd",
        "created_at",
        "ended_at",
        "closed_at",
        "status",
        "running",
        "kind",
        "purpose",
        "temporary",
        "ttl_seconds",
        "expires_at",
        "expiry_enforcement",
        "remote_access",
        "remote_access_policy",
        "writer_lease_id",
    )
    summary = {key: metadata.get(key) for key in keys if key in metadata}
    command = command_summary(metadata.get("argv"))
    if command is not None:
        summary["command"] = command
    log_path = Path(metadata["log_path"]) if isinstance(metadata.get("log_path"), str) else None
    summary["log_size"] = file_size_if_present(metadata.get("log_path"))
    compaction_path_value = metadata.get("log_compaction_path")
    if isinstance(compaction_path_value, str):
        compaction = read_json(Path(compaction_path_value))
        if isinstance(compaction, dict):
            summary["log_compaction"] = {
                key: compaction.get(key)
                for key in (
                    "schema",
                    "compaction_count",
                    "last_compacted_at",
                    "cap_bytes",
                    "precompact_bytes",
                    "precompact_sha256",
                    "retained_bytes",
                    "policy",
                )
                if key in compaction
            }
    now = datetime.now(UTC)
    created = parse_utc(metadata.get("created_at"))
    summary["age_seconds"] = max(0, int((now - created).total_seconds())) if created else None
    last_activity = None
    if log_path is not None and log_path.is_file():
        last_activity = datetime.fromtimestamp(log_path.stat().st_mtime, UTC)
    elif created is not None:
        last_activity = created
    summary["idle_seconds"] = max(0, int((now - last_activity).total_seconds())) if last_activity else None
    summary["stale_after_seconds"] = TERMINAL_STALE_AFTER_SECONDS

    running = metadata.get("running") is True
    kind = metadata.get("kind", "shell")
    label = " ".join(
        str(value).lower()
        for value in (metadata.get("name"), metadata.get("purpose"))
        if isinstance(value, str)
    )
    command_label = " ".join(
        item.lower()
        for item in (metadata.get("argv") or [])
        if isinstance(item, str)
    )
    policy_label = f"{label} {command_label}".strip()
    likely_preview_service = kind == "service" and any(
        hint in policy_label for hint in PREVIEW_SERVICE_HINTS
    )
    likely_temporary_service = kind == "service" and any(
        hint in policy_label for hint in TEMPORARY_SERVICE_HINTS
    )
    likely_remote_access = kind == "service" and any(
        hint in policy_label for hint in REMOTE_ACCESS_HINTS
    )
    temporary = metadata.get("temporary") is True or likely_temporary_service or likely_remote_access
    expires_at = parse_utc(metadata.get("expires_at"))
    expired_temporary_service = (
        running and temporary and expires_at is not None and expires_at <= now
    )
    temporary_service_missing_expiry = (
        running and temporary and expires_at is None
    )
    if likely_remote_access and "remote_access" not in summary:
        summary["remote_access"] = True
    if likely_temporary_service and "temporary" not in summary:
        summary["temporary"] = True
    if expired_temporary_service:
        summary["expired"] = True
    lease = writer_lease_status(metadata.get("writer_lease_id"))
    if lease is not None:
        summary["writer_lease"] = lease
        summary["ownership_state"] = (
            "active_writer_lease"
            if lease.get("active") is True
            else f"{lease.get('status', 'inactive')}_writer_lease"
        )
    else:
        summary["ownership_state"] = "unleased"
    inactive_lease_preview_service = (
        running
        and likely_preview_service
        and lease is not None
        and lease.get("active") is not True
    )
    stale_running_terminal = (
        running
        and summary["idle_seconds"] is not None
        and summary["idle_seconds"] >= summary["stale_after_seconds"]
        and (kind == "shell" or likely_preview_service)
    )
    summary["cleanup_candidate"] = not running and kind == "shell"
    summary["stale_candidate"] = (
        stale_running_terminal
        or inactive_lease_preview_service
        or expired_temporary_service
        or temporary_service_missing_expiry
    )
    summary["cleanup_recommended"] = (
        summary["cleanup_candidate"] or summary["stale_candidate"]
    )
    if summary["cleanup_candidate"]:
        summary["cleanup_reason"] = "closed_shell_record"
        summary["recommended_action"] = "cleanup_record"
    elif expired_temporary_service:
        summary["cleanup_reason"] = "expired_temporary_service"
        summary["recommended_action"] = "close_expired_service"
    elif stale_running_terminal and kind == "shell":
        summary["cleanup_reason"] = "idle_shell"
        summary["recommended_action"] = "inspect_then_close"
    elif inactive_lease_preview_service:
        summary["cleanup_reason"] = f"{lease.get('status', 'inactive')}_writer_lease_preview_service"
        summary["recommended_action"] = "verify_superseded_then_close"
    elif temporary_service_missing_expiry:
        summary["cleanup_reason"] = "temporary_service_missing_expiry"
        summary["recommended_action"] = "close_or_replace_with_expiring_service"
    elif stale_running_terminal:
        summary["cleanup_reason"] = "stale_preview_service"
        summary["recommended_action"] = "verify_superseded_then_close"
    return summary


def classify_job_stderr(value: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "status": "empty",
        "known_warnings": [],
        "unclassified_line_count": 0,
    }
    if not isinstance(value, str):
        return base
    path = Path(value)
    try:
        if not path.is_file():
            return base
        size = path.stat().st_size
        if size == 0:
            return base
        if size > MAX_JOB_STDERR_CLASSIFICATION_BYTES:
            return {
                **base,
                "status": "not_classified",
                "reason": "stderr_too_large",
                "bytes": size,
                "classification_limit_bytes": MAX_JOB_STDERR_CLASSIFICATION_BYTES,
            }
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
    except OSError:
        return {**base, "status": "unavailable"}

    warning_count = sum(1 for line in lines if UNDICI_EHPA_WARNING.fullmatch(line))
    trace_hint_count = sum(1 for line in lines if UNDICI_TRACE_HINT.fullmatch(line))
    known_line_count = warning_count + (trace_hint_count if warning_count else 0)
    unclassified_line_count = max(0, len(lines) - known_line_count)
    known_warnings = []
    if warning_count:
        known_warnings.append(
            {
                "code": "UNDICI_EHPA_EXPERIMENTAL",
                "severity": "info",
                "count": warning_count,
            }
        )
    if warning_count and unclassified_line_count == 0:
        status = "known_warnings_only"
    elif warning_count:
        status = "mixed"
    else:
        status = "unclassified"
    return {
        "status": status,
        "known_warnings": known_warnings,
        "unclassified_line_count": unclassified_line_count,
        "bytes": size,
        "complete": True,
    }


def job_public_summary(metadata: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "job_id",
        "name",
        "type",
        "project",
        "cwd",
        "created_at",
        "completed_at",
        "status",
        "running",
        "exit_code",
        "model",
        "reasoning_effort",
        "model_strategy",
        "oracle_thinking_time",
        "oracle_browser_only",
        "file_count",
        "file_manifest_sha256",
        "sandbox",
        "requested_sandbox",
        "codex_sandbox",
        "runner",
        "role",
        "approval_id",
        "depends_on",
        "launch_fingerprint",
        "writer_lease_id",
        "writer_lease_context_at_launch",
        "isolated_codex_home",
        "artifact_root",
    )
    summary = {key: metadata.get(key) for key in keys if key in metadata}
    command = command_summary(metadata.get("argv"))
    if command is not None:
        summary["command"] = command
    for stream in ("stdout", "stderr", "result"):
        path_key = f"{stream}_path"
        if path_key not in metadata:
            continue
        size = file_size_if_present(metadata.get(path_key))
        summary[f"{stream}_size"] = size
        if stream == "result":
            summary["result_available"] = size > 0
    stderr_classification = classify_job_stderr(metadata.get("stderr_path"))
    if stderr_classification["status"] != "empty":
        summary["stderr_classification"] = stderr_classification
    truncation = read_json(JOBS / str(metadata.get("job_id")) / "log-truncation.json")
    if isinstance(truncation, dict):
        summary["log_truncation"] = truncation
    artifact_paths = metadata.get("artifact_paths")
    if isinstance(artifact_paths, list):
        artifacts = []
        for value in artifact_paths[:20]:
            if not isinstance(value, str):
                continue
            path = Path(value)
            exists = path.is_file()
            item = {"path": value, "exists": exists, "size": path.stat().st_size if exists else 0}
            if exists and path.stat().st_size <= 64 * 1024 * 1024:
                item["sha256"] = sha256_file(path)
            artifacts.append(item)
        summary["artifacts"] = artifacts
    completion_path_value = metadata.get("artifact_completion_path")
    if isinstance(completion_path_value, str):
        completion = read_json(Path(completion_path_value))
        if isinstance(completion, dict):
            summary["artifact_completion"] = {
                key: completion.get(key)
                for key in ("schema", "completed_at", "artifact_root", "artifacts")
                if key in completion
            }
    return summary


def history_page(records: list[dict[str, Any]], request: dict[str, Any]) -> tuple[list[dict[str, Any]], int, int | None, int]:
    try:
        cursor = int(request.get("cursor", 0))
        limit = int(request.get("limit", DEFAULT_HISTORY_LIMIT))
    except (TypeError, ValueError) as error:
        raise DenboxError("cursor and limit must be integers") from error
    if cursor < 0 or not 1 <= limit <= MAX_HISTORY_LIMIT:
        raise DenboxError(f"cursor must be non-negative and limit must be 1-{MAX_HISTORY_LIMIT}")
    ordered = sorted(records, key=lambda item: str(item.get("created_at") or ""), reverse=True)
    page = ordered[cursor : cursor + limit]
    next_cursor = cursor + len(page) if cursor + len(page) < len(ordered) else None
    return page, cursor, next_cursor, len(ordered)


def active_activity(records: list[dict[str, Any]], summarizer: Any, *, tool: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    running = sorted(
        (item for item in records if item.get("running") is True),
        key=lambda item: str(item.get("created_at") or ""),
        reverse=True,
    )
    summaries = [summarizer(item) for item in running]
    return summaries, {
        "scope": "running_only",
        "total_count": len(records),
        "running_count": len(running),
        "historical_count": len(records) - len(running),
        "returned_count": len(summaries),
        "history_tool": tool,
    }


def operation_request_digest(request: dict[str, Any]) -> str:
    return canonical_json_sha256({key: value for key, value in request.items() if key != "idempotency_key"})


def operation_request_summary(request: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    safe_scalars = {
        "action",
        "operation",
        "project",
        "repository",
        "path",
        "source",
        "target",
        "trash_path",
        "cwd",
        "name",
        "job_id",
        "terminal_id",
        "branch",
        "commit",
        "profile",
        "page",
        "stream",
        "type",
        "output",
        "input",
        "grant_id",
    }
    for key in safe_scalars:
        value = request.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            if key in request:
                summary[key] = value
    argv = request.get("argv")
    if isinstance(argv, list):
        summary["argv_executable"] = argv[0] if argv and isinstance(argv[0], str) else None
        summary["argv_count"] = len(argv)
        summary["argv_sha256"] = canonical_json_sha256(argv)
    for key in ("content", "data", "prompt", "script", "commands"):
        if key not in request:
            continue
        value = request[key]
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        summary[f"{key}_bytes"] = len(encoded)
        summary[f"{key}_sha256"] = sha256_bytes(encoded)
    return summary


def operation_result_summary(payload: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    safe_keys = {
        "operation",
        "project",
        "repository",
        "path",
        "source",
        "target",
        "trash_path",
        "sha256",
        "output_sha256",
        "preview_sha256",
        "job_id",
        "terminal_id",
        "approval_id",
        "expires_at",
        "runner",
        "model",
        "role",
        "status",
        "running",
        "exit_code",
        "timed_out",
        "branch",
        "head",
        "profile",
        "page",
        "before",
        "after",
        "result_path",
        "log_path",
        "grant_id",
    }
    for key in safe_keys:
        value = payload.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            if key in payload:
                summary[key] = value
    summary["payload_sha256"] = canonical_json_sha256(payload)
    return summary


def operation_error_summary(message: str) -> str:
    normalized = " ".join(message.replace("\x00", "").split())
    return ERROR_SECRET_VALUE.sub(r"\1[REDACTED]", normalized)[:1000]


def classify_operation_failure(metadata: dict[str, Any]) -> str:
    message = str(metadata.get("error_summary") or "").lower()
    error_type = str(metadata.get("error_type") or "").lower()
    if metadata.get("recovery_required") is True or "interruptedoperation" in error_type:
        return "interrupted"
    if "permissionerror" in error_type:
        return "guardrail"
    if "filenotfounderror" in error_type:
        return "preflight"
    if any(hint in message for hint in OPERATION_GUARDRAIL_HINTS):
        return "guardrail"
    if any(hint in message for hint in OPERATION_PREFLIGHT_HINTS):
        return "preflight"
    if any(hint in message or hint in error_type for hint in OPERATION_INFRASTRUCTURE_HINTS):
        return "infrastructure"
    return "execution"


def recent_operation_health(
    *,
    hours: int = 12,
    now: datetime | None = None,
    operations_root: Path | None = None,
) -> dict[str, Any]:
    global _OPERATION_HEALTH_CACHE
    cacheable = now is None and operations_root is None and hours == 12
    if cacheable and _OPERATION_HEALTH_CACHE is not None:
        cached_at, cached_payload = _OPERATION_HEALTH_CACHE
        cache_age = monotonic() - cached_at
        if cache_age < OPERATION_HEALTH_CACHE_TTL_SECONDS:
            result = dict(cached_payload)
            result["cached"] = True
            result["cache_age_seconds"] = round(cache_age, 3)
            return result

    now = now or datetime.now(UTC)
    root = operations_root or OPERATIONS
    cutoff = now - timedelta(hours=hours)
    terminal_states = Counter()
    failure_classes = Counter()
    failed_actions = Counter()
    in_flight = 0
    stuck = 0
    for metadata in operation_store.load_operation_summaries(
        root, projector=operation_public
    ):
        accepted_at = parse_utc(metadata.get("accepted_at"))
        if accepted_at is None or accepted_at < cutoff:
            continue
        state = str(metadata.get("state") or "unknown")
        if state in {"accepted", "running"}:
            in_flight += 1
            updated_at = parse_utc(metadata.get("updated_at")) or accepted_at
            if (now - updated_at).total_seconds() >= 600:
                stuck += 1
            continue
        terminal_states[state] += 1
        if state == "failed":
            category = classify_operation_failure(metadata)
            failure_classes[category] += 1
            failed_actions[str(metadata.get("action") or "unknown")] += 1
    completed = terminal_states["completed"]
    failed = terminal_states["failed"]
    total = completed + failed
    actionable = (
        failure_classes["execution"]
        + failure_classes["infrastructure"]
        + failure_classes["interrupted"]
    )
    result = {
        "window_hours": hours,
        "sampled_at": now.isoformat(),
        "cached": False,
        "cache_age_seconds": 0.0,
        "cache_ttl_seconds": OPERATION_HEALTH_CACHE_TTL_SECONDS,
        "terminal_operation_count": total,
        "completed_count": completed,
        "failed_count": failed,
        "failure_rate": round(failed / total, 4) if total else 0.0,
        "failure_classification": dict(sorted(failure_classes.items())),
        "actionable_failure_count": actionable,
        "expected_guardrail_count": failure_classes["guardrail"],
        "preflight_failure_count": failure_classes["preflight"],
        "in_flight_excluded": in_flight,
        "stuck_nonterminal_count": stuck,
        "top_failed_actions": [
            {"action": action, "count": count}
            for action, count in failed_actions.most_common(5)
        ],
        "interpretation": (
            "expected guardrails and preflight failures are not service crashes; "
            "inspect actionable failures and stuck operations first"
        ),
    }
    if cacheable:
        _OPERATION_HEALTH_CACHE = (monotonic(), result)
    return result


def redact_maintenance_output(value: Any) -> Any:
    if isinstance(value, str):
        return OUTPUT_SECRET_VALUE.sub(r"\1[REDACTED]", value)
    if isinstance(value, list):
        return [redact_maintenance_output(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_maintenance_output(item) for key, item in value.items()}
    return value


def bounded_public_text_fields(payload: dict[str, Any], max_bytes: int = 48 * 1024) -> dict[str, Any]:
    result = dict(payload)
    for key in ("stdout", "stderr"):
        value = result.get(key)
        if not isinstance(value, str):
            continue
        raw = value.encode("utf-8", errors="replace")
        if len(raw) <= max_bytes:
            continue
        half = max_bytes // 2
        marker = (
            f"\n[DENBOX OUTPUT TRUNCATED: original_bytes={len(raw)} "
            f"sha256={sha256_bytes(raw)}]\n"
        ).encode("utf-8")
        retained = raw[:half] + marker + raw[-half:]
        result[key] = retained.decode("utf-8", errors="replace")
        result[f"{key}_truncated"] = True
        result[f"{key}_original_bytes"] = len(raw)
        result[f"{key}_original_sha256"] = sha256_bytes(raw)
    return result


async def admin_request(request: dict[str, Any]) -> dict[str, Any]:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(ADMIN_SOCKET, limit=MAX_REQUEST + 1),
            timeout=10,
        )
    except (OSError, TimeoutError) as error:
        raise DenboxError(f"maintenance broker unavailable: {type(error).__name__}") from error
    try:
        writer.write(json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.readline(), timeout=3700)
    except (OSError, TimeoutError, ValueError) as error:
        raise DenboxError(f"maintenance broker request failed: {type(error).__name__}") from error
    finally:
        writer.close()
        await writer.wait_closed()
    if not raw or len(raw) > MAX_REQUEST:
        raise DenboxError("maintenance broker returned an empty or oversized response")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as error:
        raise DenboxError("maintenance broker returned invalid JSON") from error
    if not isinstance(payload, dict):
        raise DenboxError("maintenance broker returned an invalid response")
    sanitized = redact_maintenance_output(payload)
    if sanitized.get("ok") is False:
        message = str(sanitized.get("error") or "maintenance operation failed")
        code = sanitized.get("error_code")
        if isinstance(code, str) and code:
            message = f"{code}: {message}"
        raise DenboxError(message)
    return sanitized


async def action_maintenance_inspect(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(
        request.get("operation"),
        {"overview", "services", "service_status", "logs", "audit_tail", "backup_verify", "firewall", "release_status"},
    )
    payload = {"action": operation}
    for key in ("service", "pattern", "case_sensitive", "lines", "since", "cursor"):
        if key in request:
            payload[key] = request[key]
    if operation == "backup_verify":
        payload["running_build"] = require_runtime_build_commit()
        if "grant_id" in request:
            payload["grant_id"] = request["grant_id"]
    return bounded_public_text_fields(await admin_request(payload))


async def execute_maintenance_apply(
    request: dict[str, Any], *, approval_verified: bool = False
) -> dict[str, Any]:
    if request.get("approved") is not True:
        raise DenboxError("maintenance_apply requires approved=true after explicit user approval")
    operation = validate_action(
        request.get("operation"),
        {"service_action", "daemon_reload", "package_install", "package_upgrade", "write_config", "release_install", "release_rollback"},
    )
    if approval_verified is not True and not policy.valid_approval_record(
        request.get("_approval_record"), "maintenance_apply"
    ):
        _maintenance_approval(request)
    payload = {"action": operation}
    for key in (
        "service", "verb", "packages", "path", "content", "expected_sha256", "mode",
        "commit", "target_commit", "expected_current", "grant_id",
    ):
        if key in request:
            payload[key] = request[key]
    if operation in {"release_install", "release_rollback"}:
        payload["running_build"] = require_runtime_build_commit()
    return await admin_request(payload)


def operation_event(directory: Path, event: str, **details: Any) -> None:
    payload = {"at": utc_now(), "event": event, **details}
    operation_store.append_event(directory, payload)


@contextmanager
def operation_registry_lock() -> Iterator[None]:
    path = LOCKS / "operations.lock"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("a+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def operation_public(metadata: dict[str, Any]) -> dict[str, Any]:
    result = {
        key: metadata.get(key)
        for key in (
            "operation_id",
            "idempotency_key",
            "action",
            "state",
            "accepted_at",
            "started_at",
            "completed_at",
            "failed_at",
            "updated_at",
            "request_sha256",
            "request_summary",
            "result_summary",
            "error_type",
            "error_summary",
            "error_sha256",
            "reconciled_at",
            "reconciled_from_state",
            "recovery_required",
            "metadata_path",
            "events_path",
        )
        if key in metadata
    }
    if metadata.get("state") == "failed":
        result["failure_classification"] = classify_operation_failure(metadata)
    return result


def operation_by_id(operation_id: str) -> tuple[Path, dict[str, Any]]:
    operation_id = validate_name(operation_id, "operation_id")
    directory = OPERATIONS / operation_id
    metadata = read_json(directory / "metadata.json")
    if not isinstance(metadata, dict):
        raise DenboxError("unknown operation_id")
    return directory, metadata


def operation_by_idempotency_key(key: str) -> tuple[Path, dict[str, Any]]:
    if not isinstance(key, str) or not SAFE_IDEMPOTENCY_KEY.fullmatch(key):
        raise DenboxError("idempotency_key must contain only letters, digits, dot, underscore, colon, or hyphen")
    index_path = OPERATION_IDEMPOTENCY / f"{sha256_bytes(key.encode('utf-8'))}.json"
    index = read_json(index_path)
    if not isinstance(index, dict) or not isinstance(index.get("operation_id"), str):
        raise DenboxError("unknown idempotency_key")
    return operation_by_id(index["operation_id"])


def begin_operation(request: dict[str, Any]) -> tuple[Path, dict[str, Any], bool]:
    action = request.get("action")
    if not isinstance(action, str):
        raise DenboxError("action is required")
    key = request.get("idempotency_key")
    if key is not None and (not isinstance(key, str) or not SAFE_IDEMPOTENCY_KEY.fullmatch(key)):
        raise DenboxError("idempotency_key must contain only letters, digits, dot, underscore, colon, or hyphen")
    digest = operation_request_digest(request)

    def begin_locked() -> tuple[Path, dict[str, Any], bool]:
        if isinstance(key, str):
            index_path = OPERATION_IDEMPOTENCY / f"{sha256_bytes(key.encode('utf-8'))}.json"
            index = read_json(index_path)
            if isinstance(index, dict) and isinstance(index.get("operation_id"), str):
                directory, metadata = operation_by_id(index["operation_id"])
                if metadata.get("request_sha256") != digest:
                    raise DenboxError(
                        "idempotency_key was already used for a different request; keys remain "
                        "bound to the first exact request, including failed attempts, so use a "
                        "fresh key after changing arguments"
                    )
                operation_event(directory, "idempotent_replay", state=metadata.get("state"))
                operation_store.cache_put(OPERATIONS, operation_public(metadata))
                return directory, metadata, True

        operation_id = uuid.uuid4().hex[:16]
        directory = OPERATIONS / operation_id
        directory.mkdir(parents=True, mode=0o700)
        now = utc_now()
        metadata = {
            "operation_id": operation_id,
            "idempotency_key": key,
            "action": action,
            "state": "accepted",
            "accepted_at": now,
            "updated_at": now,
            "request_sha256": digest,
            "request_summary": operation_request_summary(request),
            "metadata_path": str(directory / "metadata.json"),
            "events_path": str(directory / "events.jsonl"),
        }
        atomic_write_json(directory / "metadata.json", metadata)
        operation_event(directory, "accepted", action=action, request_sha256=digest)
        if isinstance(key, str):
            atomic_write_json(
                OPERATION_IDEMPOTENCY / f"{sha256_bytes(key.encode('utf-8'))}.json",
                {"idempotency_key": key, "operation_id": operation_id, "request_sha256": digest},
            )
        operation_store.cache_put(OPERATIONS, operation_public(metadata))
        return directory, metadata, False

    if isinstance(key, str):
        lock_name = f"operation-{sha256_bytes(key.encode('utf-8'))[:32]}"
        with operation_store.keyed_lock(LOCKS, lock_name):
            return begin_locked()
    return begin_locked()


def update_operation(directory: Path, metadata: dict[str, Any], state: str, **details: Any) -> dict[str, Any]:
    now = utc_now()
    metadata = {**metadata, "state": state, "updated_at": now, **details}
    if state == "running":
        metadata.setdefault("started_at", now)
    elif state == "completed":
        metadata["completed_at"] = now
    elif state == "failed":
        metadata["failed_at"] = now
    atomic_write_json(directory / "metadata.json", metadata)
    operation_event(directory, state, **{key: value for key, value in details.items() if key != "result_summary"})
    operation_store.cache_put(directory.parent, operation_public(metadata))
    return metadata


def prune_operations(
    *,
    now: datetime | None = None,
    retention_days: int | None = None,
    max_entries: int | None = None,
) -> dict[str, int]:
    return operation_store.prune_operations(
        OPERATIONS,
        OPERATION_IDEMPOTENCY,
        projector=operation_public,
        now=now,
        retention_days=OPERATION_RETENTION_DAYS if retention_days is None else retention_days,
        max_entries=OPERATION_RETENTION_MAX if max_entries is None else max_entries,
    )


def maybe_prune_operations() -> dict[str, int] | None:
    global _LAST_OPERATION_PRUNE
    current = monotonic()
    if _LAST_OPERATION_PRUNE and current - _LAST_OPERATION_PRUNE < 3600:
        return None
    _LAST_OPERATION_PRUNE = current
    try:
        return prune_operations()
    except Exception:
        return None


def reconcile_interrupted_operations() -> int:
    reconciled = 0
    message = (
        "operation receipt was interrupted by an owner-daemon restart; "
        "verify the target state before retrying the mutation"
    )
    for path in OPERATIONS.glob("*/metadata.json"):
        metadata = read_json(path)
        if not isinstance(metadata, dict) or metadata.get("state") not in {"accepted", "running"}:
            continue
        directory = path.parent
        prior_state = str(metadata.get("state"))
        update_operation(
            directory,
            metadata,
            "failed",
            error_type="InterruptedOperation",
            error_summary=message,
            error_sha256=sha256_bytes(message.encode("utf-8")),
            reconciled_at=utc_now(),
            reconciled_from_state=prior_state,
            recovery_required=True,
        )
        reconciled += 1
    return reconciled


def operation_with_linked_state(metadata: dict[str, Any]) -> dict[str, Any]:
    result = dict(metadata)
    summary = metadata.get("result_summary")
    if isinstance(summary, dict) and isinstance(summary.get("job_id"), str):
        try:
            _, result["linked_job"] = job_metadata(summary["job_id"])
        except DenboxError:
            result["linked_job"] = {"job_id": summary["job_id"], "status": "missing"}
    if isinstance(summary, dict) and isinstance(summary.get("terminal_id"), str):
        try:
            _, result["linked_terminal"] = terminal_metadata(summary["terminal_id"])
        except DenboxError:
            result["linked_terminal"] = {"terminal_id": summary["terminal_id"], "status": "missing"}
    return result


async def action_operation_status(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(request.get("operation", "list"), {"list", "get", "log"})
    if operation == "list":
        state = request.get("state")
        action = request.get("action_filter")
        limit = int(request.get("limit", 50))
        cursor = int(request.get("cursor", 0))
        if state is not None and state not in {"accepted", "running", "completed", "failed"}:
            raise DenboxError("state must be accepted, running, completed, or failed")
        if not 1 <= limit <= 500:
            raise DenboxError("limit must be between 1 and 500")
        if cursor < 0:
            raise DenboxError("cursor must be zero or greater")
        values: list[dict[str, Any]] = []
        summaries = await asyncio.to_thread(
            operation_store.load_operation_summaries,
            OPERATIONS,
            projector=operation_public,
        )
        for metadata in summaries:
            if state is not None and metadata.get("state") != state:
                continue
            if action is not None and metadata.get("action") != action:
                continue
            values.append(metadata)
        values.sort(key=lambda item: str(item.get("updated_at", "")), reverse=True)
        page = values[cursor : cursor + limit]
        next_cursor = cursor + len(page) if cursor + len(page) < len(values) else None
        return {
            "operations": page,
            "returned": len(page),
            "matched": len(values),
            "cursor": cursor,
            "next_cursor": next_cursor,
        }

    operation_id = request.get("operation_id")
    idempotency_key = request.get("idempotency_key")
    if isinstance(operation_id, str):
        directory, metadata = operation_by_id(operation_id)
    elif isinstance(idempotency_key, str):
        directory, metadata = operation_by_idempotency_key(idempotency_key)
    else:
        raise DenboxError("operation_id or idempotency_key is required")
    if operation == "get":
        return operation_with_linked_state(metadata)
    path = directory / "events.jsonl"
    cursor = int(request.get("cursor", 0))
    max_bytes = int(request.get("max_bytes", 256 * 1024))
    if cursor < 0 or not 1 <= max_bytes <= 512 * 1024:
        raise DenboxError("invalid cursor or max_bytes")
    size = path.stat().st_size if path.exists() else 0
    raw = b""
    if path.exists():
        with path.open("rb") as stream:
            stream.seek(min(cursor, size))
            raw = stream.read(max_bytes)
    return {
        **operation_public(metadata),
        "output": raw.decode("utf-8", errors="replace"),
        "cursor": min(cursor, size) + len(raw),
        "log_size": size,
    }


def git_state(path: Path) -> dict[str, Any]:
    return git_runtime.collect_git_state_sync(
        path,
        env=command_environment({"GIT_OPTIONAL_LOCKS": "0"}),
    )


def capability_health() -> dict[str, Any]:
    import subprocess

    def command(name: str) -> str | None:
        return shutil.which(name, path=command_environment()["PATH"])

    def service(name: str) -> str:
        try:
            completed = subprocess.run(
                ["/usr/bin/systemctl", "is-active", name],
                text=True,
                capture_output=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unavailable"
        return completed.stdout.strip() or "unknown"

    def service_enabled(name: str) -> str:
        try:
            completed = subprocess.run(
                ["/usr/bin/systemctl", "is-enabled", name],
                text=True,
                capture_output=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unavailable"
        return completed.stdout.strip() or "unknown"

    try:
        pencil = subprocess.run(
            [str(HOME / "bin" / "pen-safe"), "status"],
            text=True,
            capture_output=True,
            env=command_environment(),
            timeout=30,
        )
        pencil_healthy = pencil.returncode == 0 and "Active" in pencil.stdout
        pencil_status = "healthy" if pencil_healthy else "unavailable"
    except (OSError, subprocess.TimeoutExpired) as error:
        pencil_healthy = False
        pencil_status = f"unavailable:{type(error).__name__}"
    try:
        desktop_commander_health = desktop_commander.health()
    except Exception as error:
        desktop_commander_health = {
            "healthy": False,
            "status": f"unavailable:{type(error).__name__}",
        }
    opencodex_command = command("opencodex")
    opencodex_health: dict[str, Any] = {
        "command": opencodex_command,
        "healthy": False,
        "catalog": "call agent_catalog for current providers and models",
    }
    if opencodex_command:
        try:
            version = subprocess.run(
                [opencodex_command, "--version"],
                text=True,
                capture_output=True,
                env=command_environment(),
                timeout=15,
            )
            health = subprocess.run(
                [opencodex_command, "health", "--json"],
                text=True,
                capture_output=True,
                env=command_environment(),
                timeout=15,
            )
            health_payload = json.loads(health.stdout) if health.returncode == 0 else {}
            opencodex_health.update(
                {
                    "version": version.stdout.strip() if version.returncode == 0 else None,
                    "healthy": isinstance(health_payload, dict) and health_payload.get("ok") is True,
                }
            )
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            opencodex_health["status"] = f"unavailable:{type(error).__name__}"
    oracle_health: dict[str, Any] = {
        "command": str(ORACLE_BINARY),
        "runner": str(ORACLE_AGENT_RUNNER),
        "healthy": False,
        "browser_only": True,
        "max_concurrent": ORACLE_BROWSER_MAX_CONCURRENT,
        "requires_explicit_approval": True,
        "profile_initialized": (
            ORACLE_PROFILE.is_dir()
            and (ORACLE_PROFILE / "Local State").is_file()
            and (ORACLE_PROFILE / "Default").is_dir()
        ),
    }
    if ORACLE_BINARY.is_file() and os.access(ORACLE_BINARY, os.X_OK):
        try:
            version = subprocess.run(
                [str(ORACLE_BINARY), "--version"],
                text=True,
                capture_output=True,
                env=command_environment(),
                timeout=15,
            )
            oracle_health["version"] = version.stdout.strip() if version.returncode == 0 else None
            oracle_health["healthy"] = (
                version.returncode == 0
                and oracle_health["version"] == "0.18.0"
                and ORACLE_AGENT_RUNNER.is_file()
                and os.access(ORACLE_AGENT_RUNNER, os.X_OK)
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            oracle_health["status"] = f"unavailable:{type(error).__name__}"
    agent_modes = _agent_modes_definition()
    return {
        "boot_target": {
            "unit": "denbox-v3-alpha.target",
            "active": service("denbox-v3-alpha.target"),
            "enabled": service_enabled("denbox-v3-alpha.target"),
        },
        "owner_daemon": service("denbox-v3-owner.service"),
        "gateway": service("denbox-v3-gateway.service"),
        "maintenance_daemon": service("denbox-admin-broker.service"),
        "browser": {"command": command("dev-browser"), "daemon_socket": str(HOME / ".dev-browser/daemon.sock"), "healthy": (HOME / ".dev-browser/daemon.sock").exists()},
        "pencil": {
            "command": command("pen"),
            "wrapper": str(HOME / "bin/pen-safe"),
            "healthy": pencil_healthy,
            "status": pencil_status,
        },
        "desktop_commander": desktop_commander_health,
        "codex": {
            "command": command("codex"),
            "healthy": command("codex") is not None,
            "agent_modes": agent_modes,
            "host_recommendation": "Use workspace-write for ordinary project implementation; use host explicitly when the agent needs unrestricted owner-level access to the VM.",
        },
        "opencodex": opencodex_health,
        "oracle": oracle_health,
        "tmux": {"command": command("tmux"), "healthy": command("tmux") is not None},
        "secure_mcp_tunnel": {
            "command": command("tunnel-client"),
            "configured": (HOME / ".config" / "tunnel-client" / "denbox-v3-openai.yaml").is_file(),
            "service": "denbox-v3-openai-tunnel.service",
            "status": service("denbox-v3-openai-tunnel.service"),
        },
    }


def _agent_modes_definition() -> dict[str, Any]:
    return {
        "default": "read-only",
        "recommended": "workspace-write",
        "read-only": {
            "codex_sandbox": "read-only",
            "status": "healthy",
            "summary": "Default API mode for inspection and review. Shell commands run with read-only sandboxing.",
        },
        "workspace-write": {
            "codex_sandbox": "workspace-write",
            "status": "healthy",
            "summary": "Recommended for normal implementation inside a named project or isolated worktree. The dedicated tmux host permits the namespaces Codex requires.",
        },
        "host": {
            "codex_sandbox": "danger-full-access",
            "status": "available_explicitly",
            "summary": "Runs Codex directly as the owner for tasks that legitimately need the whole VM or cannot operate inside Codex sandboxing.",
        },
    }


_SYNC_CAPABILITY_HEALTH = capability_health


async def capability_health_async(*, use_cache: bool = True) -> dict[str, Any]:
    global _CAPABILITY_HEALTH_CACHE
    if use_cache and _CAPABILITY_HEALTH_CACHE is not None:
        cached_at, cached_payload = _CAPABILITY_HEALTH_CACHE
        if monotonic() - cached_at < CAPABILITY_HEALTH_CACHE_SECONDS:
            return dict(cached_payload)
    env = command_environment()

    def command(name: str) -> str | None:
        return shutil.which(name, path=env["PATH"])

    async def service(name: str, verb: str = "is-active") -> str:
        result = await process_runtime.run_probe(
            ["/usr/bin/systemctl", verb, name], timeout=10
        )
        if result["error"]:
            return "unavailable"
        return result["stdout"].strip() or "unknown"

    async def pencil_health() -> dict[str, Any]:
        result = await process_runtime.run_probe(
            [str(HOME / "bin" / "pen-safe"), "status"], env=env, timeout=30
        )
        if result["error"]:
            return {"healthy": False, "status": result["error"]}
        healthy = result["exit_code"] == 0 and "Active" in result["stdout"]
        return {"healthy": healthy, "status": "healthy" if healthy else "unavailable"}

    async def desktop_commander_probe() -> dict[str, Any]:
        try:
            return await asyncio.to_thread(desktop_commander.health)
        except Exception as error:
            return {"healthy": False, "status": f"unavailable:{type(error).__name__}"}

    opencodex_command = command("opencodex")

    async def opencodex_probe() -> dict[str, Any]:
        payload: dict[str, Any] = {
            "command": opencodex_command,
            "healthy": False,
            "catalog": "call agent_catalog for current providers and models",
        }
        if not opencodex_command:
            return payload
        version_result, health_result = await asyncio.gather(
            process_runtime.run_probe([opencodex_command, "--version"], env=env, timeout=15),
            process_runtime.run_probe([opencodex_command, "health", "--json"], env=env, timeout=15),
        )
        failed = next((item for item in (version_result, health_result) if item["error"]), None)
        if failed is not None:
            payload["status"] = failed["error"]
            return payload
        health_payload: Any = {}
        if health_result["exit_code"] == 0:
            try:
                health_payload = json.loads(health_result["stdout"])
            except json.JSONDecodeError:
                payload["status"] = "unavailable:JSONDecodeError"
                payload["version"] = (
                    version_result["stdout"].strip() if version_result["exit_code"] == 0 else None
                )
                return payload
        payload.update(
            {
                "version": version_result["stdout"].strip()
                if version_result["exit_code"] == 0
                else None,
                "healthy": isinstance(health_payload, dict) and health_payload.get("ok") is True,
            }
        )
        return payload

    oracle_health: dict[str, Any] = {
        "command": str(ORACLE_BINARY),
        "runner": str(ORACLE_AGENT_RUNNER),
        "healthy": False,
        "browser_only": True,
        "max_concurrent": ORACLE_BROWSER_MAX_CONCURRENT,
        "requires_explicit_approval": True,
        "profile_initialized": (
            ORACLE_PROFILE.is_dir()
            and (ORACLE_PROFILE / "Local State").is_file()
            and (ORACLE_PROFILE / "Default").is_dir()
        ),
    }

    async def oracle_probe() -> dict[str, Any]:
        payload = dict(oracle_health)
        if not (ORACLE_BINARY.is_file() and os.access(ORACLE_BINARY, os.X_OK)):
            return payload
        result = await process_runtime.run_probe(
            [str(ORACLE_BINARY), "--version"], env=env, timeout=15
        )
        if result["error"]:
            payload["status"] = result["error"]
            return payload
        version = result["stdout"].strip() if result["exit_code"] == 0 else None
        payload["version"] = version
        payload["healthy"] = (
            result["exit_code"] == 0
            and version == "0.18.0"
            and ORACLE_AGENT_RUNNER.is_file()
            and os.access(ORACLE_AGENT_RUNNER, os.X_OK)
        )
        return payload

    (
        pencil_result,
        desktop_commander_health,
        opencodex_health,
        oracle_health_result,
        target_active,
        target_enabled,
        owner_daemon,
        gateway,
        maintenance_daemon,
        tunnel_status,
    ) = await asyncio.gather(
        pencil_health(),
        desktop_commander_probe(),
        opencodex_probe(),
        oracle_probe(),
        service("denbox-v3-alpha.target"),
        service("denbox-v3-alpha.target", "is-enabled"),
        service("denbox-v3-owner.service"),
        service("denbox-v3-gateway.service"),
        service("denbox-admin-broker.service"),
        service("denbox-v3-openai-tunnel.service"),
    )
    result = {
        "boot_target": {
            "unit": "denbox-v3-alpha.target",
            "active": target_active,
            "enabled": target_enabled,
        },
        "owner_daemon": owner_daemon,
        "gateway": gateway,
        "maintenance_daemon": maintenance_daemon,
        "browser": {
            "command": command("dev-browser"),
            "daemon_socket": str(HOME / ".dev-browser/daemon.sock"),
            "healthy": (HOME / ".dev-browser/daemon.sock").exists(),
        },
        "pencil": {
            "command": command("pen"),
            "wrapper": str(HOME / "bin/pen-safe"),
            "healthy": pencil_result["healthy"],
            "status": pencil_result["status"],
        },
        "desktop_commander": desktop_commander_health,
        "codex": {
            "command": command("codex"),
            "healthy": command("codex") is not None,
            "agent_modes": _agent_modes_definition(),
            "host_recommendation": "Use workspace-write for ordinary project implementation; use host explicitly when the agent needs unrestricted owner-level access to the VM.",
        },
        "opencodex": opencodex_health,
        "oracle": oracle_health_result,
        "tmux": {"command": command("tmux"), "healthy": command("tmux") is not None},
        "secure_mcp_tunnel": {
            "command": command("tunnel-client"),
            "configured": (HOME / ".config" / "tunnel-client" / "denbox-v3-openai.yaml").is_file(),
            "service": "denbox-v3-openai-tunnel.service",
            "status": tunnel_status,
        },
    }
    if use_cache:
        _CAPABILITY_HEALTH_CACHE = (monotonic(), result)
    return result


async def _overview_capabilities() -> dict[str, Any]:
    if capability_health is not _SYNC_CAPABILITY_HEALTH:
        value = capability_health()
        if inspect.isawaitable(value):
            return await value
        return value
    return await capability_health_async()


def refresh_terminal_metadata(
    path: Path,
    metadata: dict[str, Any],
    sessions: set[str] | None = None,
) -> dict[str, Any]:
    original = dict(metadata)
    running = metadata["session"] in sessions if sessions is not None else tmux_has(metadata["session"])
    metadata["running"] = running
    if running and metadata.get("status") == "exited_without_close":
        metadata["status"] = "running"
        metadata.pop("ended_at", None)
    elif not running and metadata.get("status") == "running":
        metadata["status"] = "exited_without_close"
        metadata.setdefault("ended_at", utc_now())
    if metadata != original:
        atomic_write_json(path, metadata)
    return metadata


def terminal_metadata(terminal_id: str) -> tuple[Path, dict[str, Any]]:
    path = TERMINALS / terminal_id / "metadata.json"
    metadata = read_json(path)
    if not isinstance(metadata, dict):
        raise DenboxError("unknown terminal_id")
    return path, refresh_terminal_metadata(path, metadata)


def job_metadata(job_id: str, sessions: set[str] | None = None) -> tuple[Path, dict[str, Any]]:
    path = JOBS / job_id / "metadata.json"
    metadata = read_json(path)
    if not isinstance(metadata, dict):
        raise DenboxError("unknown job_id")
    original = dict(metadata)
    exit_path = JOBS / job_id / "exit.json"
    exit_data = read_json(exit_path)
    running = metadata["session"] in sessions if sessions is not None else tmux_has(metadata["session"])
    metadata["running"] = running
    if isinstance(exit_data, dict):
        metadata.update(exit_data)
        metadata["running"] = False
    elif not running and metadata.get("status") == "running":
        metadata["status"] = "lost_without_exit_receipt"
        metadata.setdefault("completed_at", utc_now())
    if metadata != original:
        atomic_write_json(path, metadata)
    return path, metadata


def discover_git_repositories(project: dict[str, Any], *, max_depth: int = 2, limit: int = 100) -> list[dict[str, Any]]:
    base = Path(project["path"]).resolve(strict=False)
    registered = {
        Path(item["path"]).resolve(strict=False)
        for item in (project.get("repositories") or {}).values()
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    found: list[dict[str, Any]] = []
    if not base.is_dir():
        return found
    for root, directories, _files in os.walk(base):
        root_path = Path(root)
        depth = len(root_path.relative_to(base).parts)
        directories[:] = [
            name
            for name in directories
            if name not in {".git", "node_modules", ".next", "dist", "build", "archive", "artifacts"}
            and not name.startswith(".")
        ]
        if (root_path / ".git").exists():
            directories[:] = []
            resolved = root_path.resolve(strict=False)
            if resolved not in registered:
                found.append({"path": str(root_path), "git": git_state(root_path)})
                if len(found) >= limit:
                    break
            continue
        if depth >= max_depth:
            directories[:] = []
    return found


async def project_overview(
    slug: str,
    registry: dict[str, Any],
    *,
    discover_unregistered: bool = True,
) -> dict[str, Any]:
    project = get_project(slug, registry)
    result = dict(project)
    result["slug"] = slug
    result["path_exists"] = Path(project["path"]).exists()
    result["commands"] = project.get("commands") or {}
    result["ports"] = project.get("ports") or {}
    repository_items = list((project.get("repositories") or {}).items())
    discovery_task = (
        asyncio.create_task(asyncio.to_thread(discover_git_repositories, project))
        if discover_unregistered
        else None
    )
    git_states = (
        await asyncio.gather(
            *(
                asyncio.to_thread(git_state, Path(repository["path"]))
                for _name, repository in repository_items
            )
        )
        if repository_items
        else []
    )
    repositories: dict[str, Any] = {
        name: {**repository, "git": state}
        for (name, repository), state in zip(repository_items, git_states)
    }
    result["repositories"] = repositories
    result["unregistered_repositories"] = await discovery_task if discovery_task is not None else []
    result["repository_discovery"] = (
        "included" if discover_unregistered else "deferred_to_project_open"
    )

    async def path_states(entries: list[str], *, require_file: bool) -> list[dict[str, Any]]:
        def inspect(relative: str) -> dict[str, Any]:
            candidate = Path(project["path"]) / relative
            exists = candidate.is_file() if require_file else candidate.exists()
            return {
                "path": str(candidate),
                "exists": exists,
                "sha256": sha256_file(candidate) if candidate.is_file() else None,
            }

        return (
            await asyncio.gather(*(asyncio.to_thread(inspect, relative) for relative in entries))
            if entries
            else []
        )

    authority, design = await asyncio.gather(
        path_states(list(project.get("authority") or []), require_file=False),
        path_states(list(project.get("design") or []), require_file=True),
    )
    result["authority_state"] = authority
    result["design_state"] = design
    return result


def dirty_unleased_repository_warnings(
    project_state: dict[str, Any],
    leases: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    leased_scopes = {
        Path(scope).resolve(strict=False)
        for lease in leases
        if lease.get("active") is True
        and isinstance((scope := lease.get("scope")), str)
    }
    warnings: list[dict[str, Any]] = []
    for name, repository in (project_state.get("repositories") or {}).items():
        if not isinstance(repository, dict):
            continue
        git = repository.get("git")
        path_value = repository.get("path")
        if (
            not isinstance(git, dict)
            or git.get("available") is not True
            or git.get("clean") is not False
            or not isinstance(path_value, str)
        ):
            continue
        repository_path = Path(path_value).resolve(strict=False)
        if repository_path in leased_scopes:
            continue
        warnings.append(
            {
                "code": "DIRTY_CANONICAL_WITHOUT_WRITER_LEASE",
                "repository": name,
                "path": str(repository_path),
                "branch": git.get("branch"),
                "head": git.get("head"),
                "changed_count": git.get("changed_count", 0),
                "untracked_count": git.get("untracked_count", 0),
                "recommended_action": (
                    "Inspect and preserve the existing state; acquire a writer lease "
                    "before mutation."
                ),
            }
        )
    return warnings


def control_plane_backup_status(timer_result: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for line in str(timer_result.get("stdout") or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value
    latest = read_json(CONTROL_PLANE_BACKUP_STATUS)
    latest_public = None
    if isinstance(latest, dict):
        latest_public = {
            key: latest.get(key)
            for key in (
                "status",
                "created_at",
                "backup_path",
                "git_head",
                "working_tree_clean",
                "bundle_sha256",
                "checksum_ledger_sha256",
            )
            if key in latest
        }
    verification = read_json(CONTROL_PLANE_BACKUP_VERIFICATION)
    verification_public = None
    if isinstance(verification, dict):
        verification_public = {
            key: verification.get(key)
            for key in (
                "status",
                "verified",
                "integrity_verified",
                "verified_at",
                "backup_path",
                "backup_head",
                "running_build",
                "running_build_source",
                "head_comparison_available",
                "head_matches_running",
                "bundle_hash_matches",
                "checksum_ledger_hash_matches",
                "checksum_entries_match",
                "bundle_valid",
                "provider_backup_status",
            )
            if key in verification
        }
    verification_matches_latest = (
        isinstance(latest_public, dict)
        and isinstance(verification_public, dict)
        and latest_public.get("backup_path") == verification_public.get("backup_path")
    )
    verification_status = (
        verification_public.get("status")
        if verification_matches_latest and isinstance(verification_public, dict)
        else None
    )
    matching_verification = (
        verification_matches_latest
        and verification_public.get("verified") is True
    )
    failed_verification = verification_status == "mismatch"
    load_state = fields.get("LoadState")
    active_state = fields.get("ActiveState")
    if timer_result.get("exit_code") != 0 or load_state != "loaded":
        status = "not_installed"
    elif active_state != "active":
        status = "inactive"
    elif matching_verification and verification_status == "verified_current":
        status = "verified"
    elif matching_verification and verification_status == "verified_stale":
        status = "verified_stale"
    elif matching_verification and verification_status == "verified_integrity":
        status = "verified_integrity_only"
    elif failed_verification:
        status = "verification_mismatch"
    elif isinstance(latest_public, dict) and latest_public.get("status") == "completed":
        status = "produced_unverified"
    else:
        status = "scheduled_pending_first_run"
    return {
        "status": status,
        "timer_unit": "denbox-v3-control-plane-backup.timer",
        "load_state": load_state,
        "unit_file_state": fields.get("UnitFileState"),
        "active_state": active_state,
        "last_trigger": fields.get("LastTriggerUSec"),
        "next_trigger": fields.get("NextElapseUSecRealtime"),
        "latest_success": latest_public,
        "latest_verification": verification_public,
        "verification_matches_latest": verification_matches_latest,
        "verification_operation": "maintenance_inspect(operation=backup_verify)",
    }


def _admin_command_result(payload: dict[str, Any], name: str) -> dict[str, Any]:
    result = (payload.get("results") or {}).get(name)
    return result if isinstance(result, dict) else {}


def _admin_command_stdout(payload: dict[str, Any], name: str) -> str:
    result = _admin_command_result(payload, name)
    if result.get("exit_code") != 0:
        return ""
    value = result.get("stdout")
    return value if isinstance(value, str) else ""


def _parse_systemd_show_blocks(value: str) -> list[dict[str, str]]:
    blocks: list[dict[str, str]] = []
    for block in value.strip().split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if "=" in line:
                key, item = line.split("=", 1)
                fields[key] = item
        if fields:
            blocks.append(fields)
    return blocks


def _systemd_bytes(value: str | None) -> int | None:
    if not isinstance(value, str) or not value.isdigit():
        return None
    return int(value)


def _parse_memory_events(value: str) -> dict[str, int]:
    events: dict[str, int] = {}
    for line in value.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            events[parts[0]] = int(parts[1])
    return events


def _memory_events_for_service(
    payload: dict[str, Any],
    service: str | None,
) -> tuple[dict[str, int] | None, dict[str, int] | None]:
    command_name = {
        "denbox-v3-owner.service": "owner_memory_events",
        "denbox-v3-tmux.service": "tmux_memory_events",
    }.get(service or "")
    if command_name is None:
        return None, None
    result = _admin_command_result(payload, command_name)
    if result.get("exit_code") != 0:
        return None, None
    current = _parse_memory_events(str(result.get("stdout") or ""))
    if not current:
        return None, None
    previous = MEMORY_EVENT_BASELINES.get(service or "")
    delta = (
        {
            key: max(0, value - previous.get(key, 0))
            for key, value in current.items()
        }
        if isinstance(previous, dict)
        else None
    )
    MEMORY_EVENT_BASELINES[service or ""] = dict(current)
    return current, delta


def host_health_from_admin(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("ok") is not True:
        return {
            "status": "unverified",
            "reason": "maintenance overview was unavailable",
        }
    alerts: list[dict[str, Any]] = []
    memory: dict[str, Any] = {"status": "unverified"}
    free_output = _admin_command_stdout(payload, "memory")
    for line in free_output.splitlines():
        parts = line.split()
        if parts and parts[0] == "Mem:" and len(parts) >= 7:
            total = int(parts[1])
            available = int(parts[6])
            memory = {
                "status": "healthy",
                "total_bytes": total,
                "available_bytes": available,
                "available_ratio": round(available / total, 4) if total else None,
            }
            if total and available / total < 0.15:
                alerts.append(
                    {
                        "code": "HOST_MEMORY_LOW",
                        "severity": "warning",
                        "available_ratio": round(available / total, 4),
                    }
                )
        elif parts and parts[0] == "Swap:" and len(parts) >= 3:
            total = int(parts[1])
            used = int(parts[2])
            memory["swap_total_bytes"] = total
            memory["swap_used_bytes"] = used
            memory["swap_used_ratio"] = round(used / total, 4) if total else 0.0
            if total and used / total >= 0.5:
                alerts.append(
                    {
                        "code": "HOST_SWAP_HIGH",
                        "severity": "warning",
                        "used_ratio": round(used / total, 4),
                    }
                )

    services = []
    for fields in _parse_systemd_show_blocks(
        _admin_command_stdout(payload, "service_resources")
    ):
        maximum = _systemd_bytes(fields.get("MemoryMax"))
        current = _systemd_bytes(fields.get("MemoryCurrent"))
        peak = _systemd_bytes(fields.get("MemoryPeak"))
        item: dict[str, Any] = {
            "service": fields.get("Id"),
            "memory_current_bytes": current,
            "memory_peak_bytes": peak,
            "memory_high_bytes": _systemd_bytes(fields.get("MemoryHigh")),
            "memory_max_bytes": maximum,
            "memory_swap_current_bytes": _systemd_bytes(fields.get("MemorySwapCurrent")),
            "memory_swap_peak_bytes": _systemd_bytes(fields.get("MemorySwapPeak")),
            "restart_count": int(fields.get("NRestarts", "0") or 0),
            "result": fields.get("Result"),
        }
        memory_events, memory_events_delta = _memory_events_for_service(
            payload, fields.get("Id")
        )
        if memory_events is not None:
            item["memory_events"] = memory_events
            item["memory_events_delta"] = memory_events_delta
            if (
                isinstance(memory_events_delta, dict)
                and memory_events_delta.get("max", 0) > 0
            ):
                alerts.append(
                    {
                        "code": "SERVICE_MEMORY_MAX_EVENTS_INCREASED",
                        "severity": "warning",
                        "service": fields.get("Id"),
                        "max_delta": memory_events_delta.get("max", 0),
                    }
                )
        if maximum:
            item["memory_current_ratio"] = round(current / maximum, 4) if current is not None else None
            item["memory_peak_ratio"] = round(peak / maximum, 4) if peak is not None else None
            if current is not None and current / maximum >= 0.8:
                alerts.append(
                    {
                        "code": "SERVICE_MEMORY_HIGH",
                        "severity": "warning",
                        "service": fields.get("Id"),
                        "current_ratio": round(current / maximum, 4),
                    }
                )
            if peak is not None and peak / maximum >= 0.9:
                alerts.append(
                    {
                        "code": "SERVICE_MEMORY_PEAK_NEAR_LIMIT",
                        "severity": "info",
                        "service": fields.get("Id"),
                        "peak_ratio": round(peak / maximum, 4),
                    }
                )
        services.append(item)

    aggregate_current = sum(
        item["memory_current_bytes"]
        for item in services
        if isinstance(item.get("memory_current_bytes"), int)
    )
    aggregate_max = sum(
        item["memory_max_bytes"]
        for item in services
        if isinstance(item.get("memory_max_bytes"), int)
    )
    host_total = memory.get("total_bytes") if isinstance(memory, dict) else None
    service_memory_aggregate = {
        "current_bytes": aggregate_current,
        "configured_max_bytes": aggregate_max,
        "current_ratio_of_host": (
            round(aggregate_current / host_total, 4)
            if isinstance(host_total, int) and host_total
            else None
        ),
        "configured_max_ratio_of_host": (
            round(aggregate_max / host_total, 4)
            if isinstance(host_total, int) and host_total
            else None
        ),
    }
    if isinstance(host_total, int) and host_total and aggregate_current / host_total >= 0.75:
        alerts.append(
            {
                "code": "DENBOX_SERVICE_MEMORY_AGGREGATE_HIGH",
                "severity": "warning",
                "current_ratio_of_host": round(aggregate_current / host_total, 4),
            }
        )
    if isinstance(host_total, int) and host_total and aggregate_max / host_total > 1.0:
        alerts.append(
            {
                "code": "DENBOX_CONFIGURED_MEMORY_LIMITS_EXCEED_HOST",
                "severity": "info",
                "configured_max_ratio_of_host": round(aggregate_max / host_total, 4),
                "interpretation": "service maxima are independent ceilings, not reservations; monitor aggregate current use",
            }
        )
    pressure_result = _admin_command_result(payload, "memory_pressure")
    pressure: dict[str, Any] = {"status": "unverified"}
    pressure_output = _admin_command_stdout(payload, "memory_pressure")
    if pressure_result.get("exit_code") == 0:
        pressure = {
            "status": "available",
            "raw": pressure_output.strip(),
        }

    oom_result = _admin_command_result(payload, "oom_events")
    raw_oom_stdout = oom_result.get("stdout")
    raw_oom_stderr = oom_result.get("stderr")
    oom_output = raw_oom_stdout if isinstance(raw_oom_stdout, str) else ""
    oom_stderr = raw_oom_stderr if isinstance(raw_oom_stderr, str) else ""
    oom_events = [
        line
        for line in oom_output.splitlines()
        if line.strip() and line.strip() != "-- No entries --"
    ]
    no_matching_events = (
        oom_result.get("exit_code") == 1
        and not oom_events
        and not oom_stderr.strip()
    )
    if oom_result.get("exit_code") == 0 or no_matching_events:
        oom_health: dict[str, Any] = {
            "status": "verified",
            "window_hours": 12,
            "count": len(oom_events),
        }
        if oom_events:
            alerts.append(
                {
                    "code": "OOM_EVENTS_OBSERVED",
                    "severity": "warning",
                    "count": len(oom_events),
                    "window_hours": 12,
                }
            )
    else:
        oom_health = {
            "status": "unverified",
            "window_hours": 12,
            "reason": "kernel OOM log query failed",
        }

    service_result = _admin_command_result(payload, "service_resources")
    visibility_complete = (
        memory.get("status") == "healthy"
        and pressure.get("status") == "available"
        and oom_health.get("status") == "verified"
        and service_result.get("exit_code") == 0
    )
    has_warning = any(item.get("severity") == "warning" for item in alerts)
    status = "warning" if has_warning else "healthy" if visibility_complete else "unverified"
    return {
        "status": status,
        "memory": memory,
        "service_resources_status": (
            "available" if service_result.get("exit_code") == 0 else "unverified"
        ),
        "service_resources": services,
        "service_memory_aggregate": service_memory_aggregate,
        "memory_pressure": pressure,
        "oom_events": oom_health,
        "alerts": alerts,
    }


def release_install_status() -> dict[str, Any]:
    current_link = Path("/opt/denbox-v3/current")
    current_path = None
    current_commit = None
    broken = False
    if current_link.is_symlink():
        try:
            current_path = current_link.resolve(strict=True)
            metadata = read_json(current_path / "release-metadata.json")
            commit = metadata.get("commit") if isinstance(metadata, dict) else None
            if isinstance(commit, str) and EXACT_GIT_COMMIT.fullmatch(commit):
                current_commit = commit
        except FileNotFoundError:
            broken = True
    receipt = read_json(INSTALL_RECEIPT)
    build = runtime_build_identity()
    return {
        "status": (
            "active_exact_release"
            if current_commit is not None and current_commit == build.get("commit")
            else "runtime_release_mismatch"
            if current_commit is not None
            else "legacy_checkout_runtime"
        ),
        "current_link": str(current_link),
        "current_path": str(current_path) if isinstance(current_path, Path) else None,
        "current_commit": current_commit,
        "runtime_commit": build.get("commit"),
        "matches_runtime": current_commit is not None and current_commit == build.get("commit"),
        "broken_link": broken,
        "install_receipt": receipt if isinstance(receipt, dict) else None,
        "rollback_available": isinstance(receipt, dict) and isinstance(receipt.get("rollback_request"), dict),
    }


async def action_overview(_request: dict[str, Any]) -> dict[str, Any]:
    registry = load_registry()
    active_leases = writer_lease_records()
    projects = []
    state_warnings: list[dict[str, Any]] = []
    project_rows = sorted(
        registry["projects"].items(),
        key=lambda item: (item[1].get("priority", 99), item[0]),
    )
    project_states = (
        await asyncio.gather(
            *(
                project_overview(slug, registry, discover_unregistered=False)
                for slug, _project in project_rows
            )
        )
        if project_rows
        else []
    )
    for (slug, project), project_state in zip(project_rows, project_states):
        warnings = dirty_unleased_repository_warnings(project_state, active_leases)
        project_warnings = [{**warning, "project": slug} for warning in warnings]
        state_warnings.extend(project_warnings)
        projects.append(
            {
                "slug": slug,
                "name": project_state.get("name"),
                "status": project_state.get("status"),
                "priority": project_state.get("priority"),
                "path": project_state.get("path"),
                "summary": project_state.get("summary"),
                "repositories": {name: value["git"] for name, value in project_state["repositories"].items()},
                "state_warnings": project_warnings,
            }
        )
    build_identity = runtime_build_identity()
    process_inventory = await runtime_process_inventory()
    state_warnings.extend(process_inventory.get("warnings") or [])
    sessions = await tmux_sessions()
    terminal_records = await terminal_list(sessions)
    job_records = await jobs_list(None, sessions)
    terminals, terminal_summary = active_activity(
        terminal_records,
        terminal_public_summary,
        tool="terminal_control(operation=list, limit, cursor)",
    )
    jobs, job_summary = active_activity(
        job_records,
        job_public_summary,
        tool="job_status(operation=list, limit, cursor)",
    )
    backup = await execute(
        [
            "/usr/bin/systemctl",
            "show",
            "denbox-v3-control-plane-backup.timer",
            "--property=LoadState,UnitFileState,ActiveState,LastTriggerUSec,NextElapseUSecRealtime",
        ],
        timeout=20,
    )
    terminal_summary.update(
        {
            "active_limit": MAX_TERMINALS,
            "active_slots_remaining": max(0, MAX_TERMINALS - terminal_summary["running_count"]),
            "cleanup_recommended_count": len(
                [item for item in terminals if item.get("cleanup_recommended") is True]
            ),
            "warning": "terminal capacity is nearly full" if terminal_summary["running_count"] >= MAX_TERMINALS - 3 else None,
        }
    )
    job_summary.update(
        {
            "active_limit": MAX_JOBS,
            "active_agent_limit": MAX_ACTIVE_AGENTS,
            "active_project_limit": MAX_ACTIVE_PROJECT_JOBS,
        }
    )
    try:
        host_health = host_health_from_admin(await admin_request({"action": "overview"}))
    except Exception as error:
        host_health = {
            "status": "unverified",
            "reason": "maintenance overview could not be read",
            "error_type": type(error).__name__,
        }
    operation_health = await asyncio.to_thread(recent_operation_health)
    capabilities = await _overview_capabilities()
    policy_state = policy.public_snapshot(registry)
    return {
        "api_version": API_VERSION,
        "schema_generation": SCHEMA_GENERATION,
        "build_commit": build_identity["commit"],
        "build_identity": build_identity,
        "registry_path": str(REGISTRY_PATH),
        "registry_sha256": registry_sha256(),
        "canonical_home": str(HOME),
        "canonical_projects_root": str(PROJECTS_ROOT),
        "transport": "openai-secure-tunnel",
        "compatibility": {"v2_enabled": False, "v2_status": "retired", "primary_transport": "openai-secure-tunnel"},
        "capabilities": capabilities,
        "policy": policy_state,
        "grants": policy_state["grants"],
        "projects": projects,
        "state_warnings": state_warnings,
        "process_inventory": process_inventory,
        "terminals": terminals,
        "terminal_summary": terminal_summary,
        "jobs": jobs,
        "job_summary": job_summary,
        "host_health": host_health,
        "operation_health": operation_health,
        "release": release_install_status(),
        "backups": {
            "provider_snapshot": {"status": "unverified_from_denbox"},
            "retained_pre_migration_snapshot": {"status": "not_recorded"},
            "local_control_plane": control_plane_backup_status(backup),
        },
    }


async def action_project_open(request: dict[str, Any]) -> dict[str, Any]:
    slug = request.get("project")
    if not isinstance(slug, str):
        raise DenboxError("project is required")
    registry = load_registry()
    result = await project_overview(slug, registry)
    project_root = Path(result["path"]).resolve(strict=False)
    repository_roots = [
        Path(repository["path"]).resolve(strict=False)
        for repository in (result.get("repositories") or {}).values()
        if isinstance(repository, dict) and isinstance(repository.get("path"), str)
    ]
    roots = [project_root, *repository_roots]

    def belongs_to_project(item: dict[str, Any]) -> bool:
        if item.get("project") == slug:
            return True
        cwd_value = item.get("cwd")
        if not isinstance(cwd_value, str):
            return False
        cwd = Path(cwd_value).resolve(strict=False)
        return any(cwd == root or cwd.is_relative_to(root) for root in roots)

    sessions = await tmux_sessions()
    terminals = [
        terminal_public_summary(item)
        for item in await terminal_list(sessions)
        if item.get("running") and belongs_to_project(item)
    ]
    jobs = [
        job_public_summary(item)
        for item in await jobs_list(None, sessions)
        if item.get("running") and belongs_to_project(item)
    ]
    leases = [
        writer_lease_public(item)
        for item in writer_lease_records()
        if item.get("project") == slug
    ]
    handoff_path = None
    configured_handoff = result.get("handoff")
    if isinstance(configured_handoff, str):
        handoff_path = Path(result["path"]) / configured_handoff
    else:
        handoff_path = next(
            (
                Path(item["path"])
                for item in result.get("authority_state", [])
                if isinstance(item.get("path"), str) and Path(item["path"]).name == "HANDOFF.md"
            ),
            None,
        )
    handoff = None
    if handoff_path is not None:
        handoff = {"path": str(handoff_path), "exists": handoff_path.is_file()}
        if handoff_path.is_file():
            stat = handoff_path.stat()
            raw = bounded_file_read(handoff_path, start=0, length=32 * 1024)
            handoff.update(
                {
                    "sha256": sha256_file(handoff_path),
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
                    "excerpt": raw.decode("utf-8", errors="replace"),
                    "excerpt_truncated": len(raw) < stat.st_size,
                }
            )
    result["current_handoff"] = handoff
    result["activity"] = {
        "running_terminals": terminals,
        "running_jobs": jobs,
        "writer_leases": leases,
    }
    result["state_warnings"] = [
        {**warning, "project": slug}
        for warning in dirty_unleased_repository_warnings(result, leases)
    ]
    return result


async def filename_search(
    base: Path,
    query: str,
    limit: int,
    *,
    restricted: Any = None,
) -> dict[str, Any]:
    matches: list[dict[str, str]] = []
    lowered = query.lower()
    scanned = 0

    def blocked(candidate: str) -> bool:
        if is_secret_like_lexical(candidate):
            return True
        return bool(restricted is not None and restricted(candidate))

    def result(*, truncated: bool, reason: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "kind": "filename",
            "query": query,
            "matches": matches,
            "truncated": truncated,
            "scanned_entries": scanned,
        }
        if reason is not None:
            payload["truncation_reason"] = reason
        return payload

    for current, dirs, files in os.walk(base, followlinks=False):
        allowed_dirs: list[str] = []
        for name in sorted(dirs):
            candidate = os.path.join(current, name)
            scanned += 1
            if not blocked(candidate):
                allowed_dirs.append(name)
                if lowered in name.lower():
                    matches.append({"path": candidate, "type": "directory"})
                    if len(matches) >= limit:
                        return result(truncated=True, reason="match_limit")
            if scanned % FILENAME_SEARCH_YIELD_INTERVAL == 0:
                await asyncio.sleep(0)
            if scanned >= FILENAME_SEARCH_SCAN_LIMIT:
                return result(truncated=True, reason="scan_limit")
        dirs[:] = allowed_dirs

        for name in sorted(files):
            candidate = os.path.join(current, name)
            scanned += 1
            if not blocked(candidate) and lowered in name.lower():
                matches.append({"path": candidate, "type": "file"})
                if len(matches) >= limit:
                    return result(truncated=True, reason="match_limit")
            if scanned % FILENAME_SEARCH_YIELD_INTERVAL == 0:
                await asyncio.sleep(0)
            if scanned >= FILENAME_SEARCH_SCAN_LIMIT:
                return result(truncated=True, reason="scan_limit")

    return result(truncated=False)


async def action_files_inspect(request: dict[str, Any]) -> dict[str, Any]:
    subaction = validate_action(request.get("operation"), {"list", "stat", "read", "search", "rich_read"})
    if subaction == "rich_read":
        path = _resolve_structured_path(request.get("path"), must_exist=True, directory=False)
        snapshot = policy.load_policy()
        registry = _safe_registry()
        if policy.effective_privacy(path, None, registry=registry, policy=snapshot)[0] == "local-only":
            raise DenboxError("local-only paths are unavailable to structured file reads")
        if not desktop_commander.supports_path(path):
            raise DenboxError("rich_read supports PDF, DOCX, XLSX/XLSM, and common image files")

        start = int(request.get("start", 0))
        length = int(request.get("length", 1000))
        timeout = int(request.get("timeout", 180))
        if start < 0 or not 1 <= length <= 5000:
            raise DenboxError("rich_read start must be non-negative and length must be 1-5000")
        if not 1 <= timeout <= 600:
            raise DenboxError("rich_read timeout must be 1-600 seconds")

        arguments: dict[str, Any] = {
            "path": str(path),
            "offset": start,
            "length": length,
            "origin": "llm",
        }
        for key in ("sheet", "range"):
            value = request.get(key)
            if value is not None:
                if not isinstance(value, str) or not value or len(value) > 300:
                    raise DenboxError(f"{key} must be a non-empty string up to 300 characters")
                arguments[key] = value

        result = await desktop_commander.call_tool("read_file", arguments, timeout=timeout)
        if result.get("is_error"):
            text = "\n".join(
                item.get("text", "")
                for item in result.get("content", [])
                if item.get("type") == "text"
            )
            raise DenboxError(text or "Desktop Commander rich read failed")
        return {
            "path": str(path),
            "sha256": sha256_file(path),
            "file_size": path.stat().st_size,
            "mime": mimetypes.guess_type(path.name)[0] or "application/octet-stream",
            **result,
        }
    if subaction == "list":
        base = _resolve_structured_path(request.get("path", str(HOME)), must_exist=True, directory=True)
        limit = int(request.get("limit", 200))
        cursor = int(request.get("cursor", 0))
        depth = int(request.get("depth", 1))
        if not 1 <= limit <= 1000 or cursor < 0 or not 0 <= depth <= 8:
            raise DenboxError("invalid list pagination or depth")
        entries: list[dict[str, Any]] = []
        base_depth = len(base.parts)
        snapshot = policy.load_policy()
        registry = _safe_registry()
        restricted = policy.restricted_matcher(policy=snapshot, registry=registry)
        for current, dirs, files in os.walk(base, followlinks=False):
            here = Path(current)
            dirs[:] = sorted(
                name
                for name in dirs
                if not is_secret_like(here / name) and not restricted(here / name)
            )
            if len(here.parts) - base_depth >= depth:
                dirs[:] = []
            for name in sorted(dirs + files):
                path = here / name
                if is_secret_like(path) or restricted(path):
                    continue
                try:
                    stat = path.lstat()
                except OSError:
                    continue
                classification = _policy_classification(path, registry=registry, snapshot=snapshot)
                entries.append(
                    {
                        "path": str(path),
                        "relative": str(path.relative_to(base)),
                        "type": "symlink" if path.is_symlink() else "directory" if path.is_dir() else "file",
                        "size": stat.st_size,
                        "modified": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
                        "privacy": classification["privacy"],
                    }
                )
        page = entries[cursor : cursor + limit]
        next_cursor = cursor + len(page) if cursor + len(page) < len(entries) else None
        return {"path": str(base), "entries": page, "total": len(entries), "cursor": cursor, "next_cursor": next_cursor}

    if subaction == "stat":
        path = _resolve_structured_path(request.get("path"), must_exist=True)
        stat = path.stat()
        snapshot = policy.load_policy()
        registry = _safe_registry()
        privacy_level, privacy_source = policy.effective_privacy(
            path, None, registry=registry, policy=snapshot
        )
        result = {
            "path": str(path),
            "type": "directory" if path.is_dir() else "file",
            "size": stat.st_size,
            "mode": oct(stat.st_mode & 0o777),
            "owner_uid": stat.st_uid,
            "owner_gid": stat.st_gid,
            "modified": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
            "mime": mimetypes.guess_type(path.name)[0] or "application/octet-stream",
            "privacy": privacy_level,
            "privacy_source": privacy_source,
        }
        if path.is_file() and stat.st_size <= 128 * 1024 * 1024:
            result["sha256"] = sha256_file(path)
        return result

    if subaction == "read":
        path = _resolve_structured_path(request.get("path"), must_exist=True, directory=False)
        snapshot = policy.load_policy()
        registry = _safe_registry()
        privacy_level, privacy_source = policy.effective_privacy(
            path, None, registry=registry, policy=snapshot
        )
        if privacy_level == "local-only":
            raise DenboxError("local-only paths are unavailable to structured file reads")
        start = int(request.get("start", 0))
        length = int(request.get("length", 1024 * 1024))
        raw = bounded_file_read(path, start=start, length=length)
        mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        result = {
            "path": str(path),
            "sha256": sha256_file(path),
            "file_size": path.stat().st_size,
            "start": start,
            "bytes": len(raw),
            "next_start": start + len(raw) if start + len(raw) < path.stat().st_size else None,
            "mime": mime,
            "privacy": privacy_level,
            "privacy_source": privacy_source,
        }
        try:
            result["encoding"] = "utf-8"
            result["text"] = raw.decode("utf-8")
        except UnicodeDecodeError:
            result["encoding"] = "base64"
            result["data"] = base64.b64encode(raw).decode("ascii")
        return result

    kind = request.get("kind", "content")
    base = _resolve_structured_path(request.get("path", str(PROJECTS_ROOT)), must_exist=True)
    query = request.get("query")
    if not isinstance(query, str) or not query or len(query) > 1000:
        raise DenboxError("query must contain 1-1000 characters")
    limit = int(request.get("limit", 100))
    if not 1 <= limit <= 500:
        raise DenboxError("limit must be 1-500")
    snapshot = policy.load_policy()
    registry = _safe_registry()
    restricted = policy.restricted_matcher(policy=snapshot, registry=registry)
    if kind == "filename":
        if base.is_file():
            matches = (
                [{"path": str(base), "type": "file"}]
                if query.lower() in base.name.lower()
                and not is_secret_like(base)
                and not restricted(base)
                else []
            )
            return {
                "kind": "filename",
                "query": query,
                "matches": matches,
                "truncated": False,
                "scanned_entries": 1,
            }
        return await filename_search(base, query, limit, restricted=restricted)
    if kind != "content":
        raise DenboxError("search kind must be filename or content")
    argv = ["/usr/bin/rg", "--json", "--max-columns=1000", "--no-messages"]
    if request.get("regex") is not True:
        argv.append("--fixed-strings")
    glob = request.get("glob")
    if glob is not None:
        if not isinstance(glob, str) or len(glob) > 300:
            raise DenboxError("glob is invalid")
        argv += ["--glob", glob]
    argv += ["--", query, str(base)]
    completed = await execute(argv, cwd=base if base.is_dir() else base.parent, timeout=120)
    if completed["exit_code"] not in (0, 1):
        raise DenboxError(completed["stderr"] or "search failed")
    matches = []
    for line in completed["stdout"].splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if item.get("type") != "match":
            continue
        data = item["data"]
        path = data["path"]["text"]
        if is_secret_like(Path(path)) or restricted(Path(path)):
            continue
        matches.append(
            {
                "path": path,
                "line": data.get("line_number"),
                "text": data["lines"]["text"].rstrip("\n")[:2000],
                "submatches": data.get("submatches", []),
            }
        )
        if len(matches) >= limit:
            break
    return {"kind": kind, "query": query, "matches": matches, "truncated": len(matches) >= limit}


async def action_files_mutate(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(request.get("operation"), {"write", "copy", "move", "trash", "restore"})
    registry = load_registry()
    if operation == "write":
        path = _resolve_structured_path(request.get("path"), must_exist=False, for_write=True)
        lease = enforce_writer_lease(
            path,
            request.get("writer_lease_id"),
            protect_lease_descendants=True,
        )
        encoding = request.get("encoding", "utf-8")
        content = request.get("content")
        if not isinstance(content, str):
            raise DenboxError("content must be a string")
        raw = content.encode("utf-8") if encoding == "utf-8" else base64.b64decode(content, validate=True) if encoding == "base64" else None
        if raw is None:
            raise DenboxError("encoding must be utf-8 or base64")
        if len(raw) > 32 * 1024 * 1024:
            raise DenboxError("structured writes are limited to 32 MiB")
        with mutation_lock(path, registry) as lock:
            backup = backup_existing(path, request.get("expected_sha256"))
            if not path.parent.exists():
                if request.get("create_parents") is not True:
                    raise DenboxError("parent does not exist; set create_parents=true")
                path.parent.mkdir(parents=True, mode=0o750)
            mode = (path.stat().st_mode & 0o777) if path.exists() else int(request.get("mode", 0o640))
            atomic_write_bytes(path, raw, mode)
        return {
            "operation": operation,
            "path": str(path),
            "sha256": sha256_file(path),
            "backup": backup,
            "lock": lock,
            "writer_lease": lease,
        }

    if operation in {"copy", "move"}:
        source = _resolve_structured_path(request.get("source"), must_exist=True)
        target = _resolve_structured_path(request.get("target"), must_exist=False, for_write=True)
        source_lease = enforce_writer_lease(
            source,
            request.get("writer_lease_id"),
            protect_lease_descendants=True,
        )
        target_lease = enforce_writer_lease(
            target,
            request.get("writer_lease_id"),
            protect_lease_descendants=True,
        )
        if target.exists():
            raise DenboxError("target already exists")
        with mutation_lock(target, registry) as lock:
            target.parent.mkdir(parents=request.get("create_parents") is True, exist_ok=True, mode=0o750)
            if operation == "move":
                shutil.move(source, target)
            elif source.is_dir():
                shutil.copytree(source, target, symlinks=False)
            else:
                shutil.copy2(source, target)
        return {
            "operation": operation,
            "source": str(source),
            "target": str(target),
            "lock": lock,
            "writer_lease": target_lease or source_lease,
        }

    if operation == "trash":
        source = _resolve_structured_path(request.get("path"), must_exist=True)
        lease = enforce_writer_lease(
            source,
            request.get("writer_lease_id"),
            protect_lease_descendants=True,
        )
        if source == HOME:
            raise DenboxError("home cannot be trashed")
        with mutation_lock(source, registry) as lock:
            target = TRASH / f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}-{source.name}"
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.move(source, target)
            atomic_write_json(target.with_name(target.name + ".restore.json"), {"original": str(source), "trashed_at": utc_now()})
        return {
            "operation": operation,
            "original": str(source),
            "trash_path": str(target),
            "reversible": True,
            "lock": lock,
            "writer_lease": lease,
        }

    source = resolve_owner_path(request.get("trash_path"), must_exist=True, allow_secret=True)
    if not source.is_relative_to(TRASH):
        raise DenboxError("trash_path must be inside Denbox v3 trash")
    target = _resolve_structured_path(request.get("target"), must_exist=False, for_write=True)
    lease = enforce_writer_lease(
            target,
            request.get("writer_lease_id"),
            protect_lease_descendants=True,
        )
    if target.exists():
        raise DenboxError("restore target already exists")
    with mutation_lock(target, registry) as lock:
        target.parent.mkdir(parents=request.get("create_parents") is True, exist_ok=True, mode=0o750)
        shutil.move(source, target)
    return {
        "operation": operation,
        "trash_path": str(source),
        "target": str(target),
        "lock": lock,
        "writer_lease": lease,
    }


async def action_artifact_present(request: dict[str, Any]) -> dict[str, Any]:
    path = _resolve_structured_path(request.get("path"), must_exist=True, directory=False)
    snapshot = policy.load_policy()
    registry = _safe_registry()
    project = policy.find_project(path, registry)
    requested_privacy = request.get("privacy")
    if requested_privacy is not None:
        validate_action(requested_privacy, {"normal", "private", "rights-controlled", "local-only"})
    privacy, privacy_source = policy.effective_privacy(
        path,
        requested_privacy,
        project=project,
        registry=registry,
        policy=snapshot,
    )
    delivery = validate_action(
        request.get("delivery", "metadata"),
        {"metadata", "inline", "download", "both"},
    )
    mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    size = path.stat().st_size
    routing: dict[str, Any] = {
        "visual_review_tool": "preview_open",
        "interactive_preview_tool": "preview_card_open",
        "download_export_tool": "artifact_present",
        "client_materialization_status": "not_observable_from_denbox",
        "automatic_retry_recommended": False,
        "privacy_source": privacy_source,
        "policy": {
            "mode": snapshot["mode"],
            "sha256": snapshot["sha256"],
            "source": snapshot["source"],
        },
    }
    metadata = {
        "path": str(path),
        "name": path.name,
        "mime": mime,
        "size": size,
        "sha256": sha256_file(path),
        "privacy": privacy,
        "delivery": delivery,
        "delivery_explicit": "delivery" in request,
        "review_set": request.get("review_set"),
        "variant": request.get("variant"),
        "viewport": request.get("viewport"),
        "published_by_denbox": False,
        "chat_sharing_status": "not_observable_from_denbox",
        "public_access_status": "not_published_by_denbox",
        "source_copy_retained": True,
        "copy_semantics": "frozen_snapshot_if_presented",
        "chatgpt_library_status": "not_observable_from_denbox",
        "deduplication_guaranteed": False,
        "routing": routing,
    }
    if delivery == "metadata":
        return {**metadata, "presented": False}
    if privacy == "local-only":
        routing["blocked_by_policy"] = True
        return {
            **metadata,
            "presented": False,
            "blocked": True,
            "reason": "local-only artifacts cannot leave Denbox",
        }
    if privacy in {"private", "rights-controlled"}:
        approval = await _require_gated_approval(
            request,
            "export_private",
            guardrail_message=f"{privacy} artifact presentation requires approved_export=true for this exact file",
            asserted=request.get("approved_export") is True,
            project=project,
            path=path,
            request_sha256=canonical_json_sha256(
                {
                    "action": "artifact_present",
                    "path": str(path),
                    "sha256": metadata["sha256"],
                    "privacy": privacy,
                    "delivery": delivery,
                }
            ),
        )
        routing["approval"] = approval
    if size > MAX_ARTIFACT_BYTES:
        raise DenboxError(
            f"artifact is {size} bytes; transferable artifacts are limited to {MAX_ARTIFACT_BYTES} bytes"
        )
    raw = path.read_bytes()
    return {
        **metadata,
        "presented": True,
        "artifact": {
            "name": path.name,
            "mime": mime,
            "data": base64.b64encode(raw).decode("ascii"),
            "sha256": metadata["sha256"],
            "inline": delivery in {"inline", "both"},
            "download": delivery in {"download", "both"},
        },
    }


async def _action_preview(
    request: dict[str, Any],
    *,
    interactive_card: bool,
) -> dict[str, Any]:
    artifact = await action_artifact_present(
        {
            **request,
            "delivery": "inline",
        }
    )
    prepared_at = utc_now()
    delivery_mode = "interactive-card" if interactive_card else "inline-image"
    presented = artifact.get("presented") is True
    preview_delivery: dict[str, Any] = {
        "schema": "denbox.preview-delivery.v2",
        "status": "prepared" if presented else "blocked",
        "prepared_at": prepared_at,
        "delivery_mode": delivery_mode,
        "resource_read_required": interactive_card,
        "inline_image_content": presented,
        "fallback_image_content": interactive_card and presented,
        "private_widget_payload": interactive_card and presented,
        "structured_content_embeds_base64": False,
        "image_bytes": artifact.get("size"),
        "image_sha256": artifact.get("sha256"),
        "host_mount_status": (
            "not_observable_from_denbox" if interactive_card else "not_applicable"
        ),
        "automatic_retry_recommended": False,
        "diagnostic": (
            "A completed preview_card_open proves Denbox prepared the inline fallback and private "
            "widget payload. ChatGPT card mounting remains a client-side event."
            if interactive_card
            else "A completed preview_open proves Denbox prepared a standard inline MCP image. "
            "No MCP App resource read or card mount is required."
        ),
    }
    viewer: dict[str, Any] = {
        "title": request.get("title") or artifact.get("name"),
        "revision": str(artifact.get("sha256", ""))[:12],
        "alt": request.get("title") or artifact.get("name"),
        "frozen_copy": True,
        "live_reference": False,
        "duplicate_export_warning": True,
        "display_mode": delivery_mode,
        "prepared_at": prepared_at,
    }
    if interactive_card:
        preview_delivery.update(
            {
                "resource_uri": "ui://denbox/preview/v3.html",
                "card_version": "3.0.0",
            }
        )
        viewer["card_version"] = "3.0.0"
    return {
        **artifact,
        "preview_delivery": preview_delivery,
        "viewer": viewer,
    }


async def action_preview_open(request: dict[str, Any]) -> dict[str, Any]:
    return await _action_preview(request, interactive_card=False)


async def action_preview_card_open(request: dict[str, Any]) -> dict[str, Any]:
    return await _action_preview(request, interactive_card=True)


async def terminal_list(sessions: set[str] | None = None) -> list[dict[str, Any]]:
    if sessions is None:
        sessions = await tmux_sessions()
    result = []
    for path in sorted(TERMINALS.glob("*/metadata.json")):
        metadata = read_json(path)
        if not isinstance(metadata, dict):
            continue
        result.append(refresh_terminal_metadata(path, metadata, sessions))
    return result


async def action_terminal_start(request: dict[str, Any]) -> dict[str, Any]:
    running = [item for item in await terminal_list() if item.get("running")]
    if len(running) >= MAX_TERMINALS:
        raise DenboxError("persistent terminal limit reached")
    project = request.get("project")
    registry = load_registry()
    if project is not None:
        project_data = get_project(project, registry)
        default_cwd = project_data["path"]
    else:
        default_cwd = str(HOME)
    cwd = resolve_owner_path(request.get("cwd", default_cwd), must_exist=True, directory=True, allow_secret=True)
    lease = enforce_writer_lease(cwd, request.get("writer_lease_id"))
    argv = validate_argv(request.get("argv", ["/bin/bash", "-l"]))
    terminal_id = uuid.uuid4().hex[:12]
    session = f"th-term-{terminal_id}"
    directory = TERMINALS / terminal_id
    directory.mkdir(parents=True, mode=0o700)
    log = directory / "terminal.log"
    log_compaction = directory / "terminal-log-compaction.json"
    start_marker = directory / "start.ready"
    name = request.get("name") or terminal_id
    if not isinstance(name, str) or len(name) > 100:
        raise DenboxError("terminal name must be at most 100 characters")
    kind = validate_action(request.get("kind", "shell"), {"shell", "service"})
    purpose = request.get("purpose")
    if purpose is not None and (not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 240):
        raise DenboxError("terminal purpose must be non-empty and at most 240 characters")
    if "temporary" in request and not isinstance(request.get("temporary"), bool):
        raise DenboxError("temporary must be true or false")
    label = f"{name} {purpose or ''}".lower()
    command_label = " ".join(argv).lower()
    policy_label = f"{label} {command_label}"
    x11vnc_command = "x11vnc" in command_label
    passwordless_x11vnc = x11vnc_command and "-nopw" in command_label
    loopback_x11vnc = (
        "-localhost" in command_label
        or re.search(
            r"-listen(?:=|\s+)[\"']?(?:127(?:\.\d{1,3}){3}|localhost|::1)(?:[\"']?)(?:\s|$)",
            command_label,
        )
        is not None
    )
    inferred_temporary = (
        kind == "service"
        and any(hint in policy_label for hint in TEMPORARY_SERVICE_HINTS)
    ) or x11vnc_command
    remote_access = x11vnc_command or (
        kind == "service"
        and any(hint in policy_label for hint in REMOTE_ACCESS_HINTS)
    )
    temporary = request.get("temporary") is True or inferred_temporary or remote_access
    ttl_value = request.get("ttl_seconds")
    ttl_seconds: int | None = None
    if ttl_value is not None:
        if isinstance(ttl_value, bool):
            raise DenboxError("ttl_seconds must be an integer")
        try:
            ttl_seconds = int(ttl_value)
        except (TypeError, ValueError) as error:
            raise DenboxError("ttl_seconds must be an integer") from error
        if not 60 <= ttl_seconds <= MAX_TEMPORARY_TERMINAL_SECONDS:
            raise DenboxError("ttl_seconds must be 60-86400")
    policy_value = request.get("remote_access_policy")
    policy_public: dict[str, Any] | None = None
    if policy_value is not None:
        if not isinstance(policy_value, dict):
            raise DenboxError("remote_access_policy must be an object")
        mode = policy_value.get("mode")
        approved = policy_value.get("approved")
        reason = policy_value.get("reason")
        if mode != "tailnet-acl" or not isinstance(approved, bool):
            raise DenboxError("remote_access_policy requires mode=tailnet-acl and approved=true or false")
        if reason is not None and (
            not isinstance(reason, str) or not reason.strip() or len(reason) > 240
        ):
            raise DenboxError("remote_access_policy reason must be non-empty and at most 240 characters")
        policy_public = {
            "mode": mode,
            "approved": approved,
            "reason": reason.strip() if isinstance(reason, str) else None,
        }
    remote_access_approval: dict[str, Any] | None = None
    if passwordless_x11vnc and not loopback_x11vnc:
        if (
            ttl_seconds is None
            or ttl_seconds > MAX_REMOTE_ACCESS_TERMINAL_SECONDS
        ):
            raise DenboxError(
                "direct passwordless x11vnc requires ttl_seconds between 60 and 14400"
            )
        if (
            policy_public is None
            or policy_public.get("mode") != "tailnet-acl"
            or policy_public.get("approved") is not True
        ):
            raise DenboxError(
                "direct passwordless x11vnc requires an explicit approved tailnet-acl remote_access_policy"
            )
        remote_access_approval = await _require_gated_approval(
            request,
            "remote_access",
            guardrail_message=(
                "direct passwordless x11vnc requires an explicit approved tailnet-acl remote_access_policy"
            ),
            asserted=True,
            project=project if isinstance(project, str) else None,
            path=cwd,
        )
    if temporary and ttl_seconds is None:
        raise DenboxError(
            "temporary and remote-access services require ttl_seconds; use a durable named service only when it is intentionally retained"
        )
    if remote_access and ttl_seconds is not None and ttl_seconds > MAX_REMOTE_ACCESS_TERMINAL_SECONDS:
        raise DenboxError("remote-access terminal ttl_seconds must not exceed 14400")
    created_at = datetime.now(UTC)
    expires_at = (
        (created_at + timedelta(seconds=ttl_seconds)).isoformat()
        if ttl_seconds is not None
        else None
    )
    if ttl_seconds is not None and not Path("/usr/bin/timeout").is_file():
        raise DenboxError("temporary terminal expiry helper is unavailable")
    ttl_argument = f"{ttl_seconds}s" if ttl_seconds is not None else ""
    bootstrap = [
        "/bin/sh",
        "-c",
        (
            'marker="$1"; ttl="$2"; shift 2; '
            'while [ ! -e "$marker" ]; do /bin/sleep 0.01; done; '
            '/bin/rm -f -- "$marker"; '
            'if [ -n "$ttl" ]; then '
            'exec /usr/bin/timeout --signal=TERM --kill-after=5s "$ttl" "$@"; '
            'fi; exec "$@"'
        ),
        "denbox-terminal-bootstrap",
        str(start_marker),
        ttl_argument,
        *argv,
    ]
    command = tmux_argv("new-session", "-d", "-s", session, "-c", str(cwd), "--", *bootstrap)
    created = await execute(command, cwd=cwd, timeout=30)
    if created["exit_code"] != 0:
        raise DenboxError(created["stderr"] or "tmux terminal creation failed")
    if not TERMINAL_LOG_SINK.is_file() or not os.access(TERMINAL_LOG_SINK, os.X_OK):
        await tmux_result(["kill-session", "-t", session])
        raise DenboxError("bounded terminal log sink is unavailable")
    sink_command = shell_join(
        [
            "/usr/bin/python3",
            str(TERMINAL_LOG_SINK),
            str(log),
            str(MAX_TERMINAL_LOG_BYTES),
            str(log_compaction),
        ]
    )
    pipe = await tmux_result(["pipe-pane", "-o", "-t", session, sink_command])
    if pipe["exit_code"] != 0:
        await tmux_result(["kill-session", "-t", session])
        raise DenboxError(pipe["stderr"] or "terminal logging setup failed")
    metadata = {
        "terminal_id": terminal_id,
        "name": name,
        "session": session,
        "project": project,
        "cwd": str(cwd),
        "argv": argv,
        "created_at": created_at.isoformat(),
        "log_path": str(log),
        "log_compaction_path": str(log_compaction),
        "log_cap_bytes": MAX_TERMINAL_LOG_BYTES,
        "status": "running",
        "running": True,
        "kind": kind,
        "purpose": purpose,
        "temporary": temporary,
        "ttl_seconds": ttl_seconds,
        "expires_at": expires_at,
        "expiry_enforcement": "gnu-timeout-process-group" if ttl_seconds is not None else None,
        "remote_access": remote_access,
        "remote_access_policy": policy_public,
        **(
            {"remote_access_approval": remote_access_approval}
            if remote_access_approval is not None
            else {}
        ),
        "writer_lease_id": lease.get("lease_id") if lease else None,
    }
    try:
        atomic_write_json(directory / "metadata.json", metadata)
        atomic_write_text(start_marker, "ready\n", mode=0o600)
    except Exception:
        await tmux_result(["kill-session", "-t", session])
        raise
    return terminal_public_summary(metadata)


async def action_terminal_control(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(request.get("operation"), {"list", "read", "write", "signal", "close", "cleanup"})
    if operation == "list":
        records, cursor, next_cursor, total = history_page(await terminal_list(), request)
        return {
            "terminals": [terminal_public_summary(item) for item in records],
            "cursor": cursor,
            "next_cursor": next_cursor,
            "total_count": total,
        }
    if operation == "cleanup":
        approval = await _require_gated_approval(
            request,
            "terminal_cleanup",
            guardrail_message="terminal cleanup requires approved=true for the exact terminal IDs",
            asserted=request.get("approved") is True,
        )
        terminal_ids = request.get("terminal_ids")
        if (
            not isinstance(terminal_ids, list)
            or not 1 <= len(terminal_ids) <= 100
            or any(not isinstance(item, str) or not SAFE_NAME.fullmatch(item) for item in terminal_ids)
        ):
            raise DenboxError("terminal_ids must contain 1-100 valid terminal IDs")
        removed: list[str] = []
        skipped: list[dict[str, str]] = []
        for terminal_id in terminal_ids:
            directory = TERMINALS / terminal_id
            metadata = read_json(directory / "metadata.json")
            if not isinstance(metadata, dict):
                skipped.append({"terminal_id": terminal_id, "reason": "not_found"})
                continue
            metadata = refresh_terminal_metadata(directory / "metadata.json", metadata)
            if metadata.get("running") is True:
                skipped.append({"terminal_id": terminal_id, "reason": "still_running"})
                continue
            if metadata.get("kind", "shell") != "shell":
                skipped.append({"terminal_id": terminal_id, "reason": "service_terminal"})
                continue
            shutil.rmtree(directory)
            removed.append(terminal_id)
        return {"removed": removed, "skipped": skipped, "irreversible_metadata_cleanup": True, "approval": approval}
    terminal_id = validate_name(request.get("terminal_id"), "terminal_id")
    metadata_path, metadata = terminal_metadata(terminal_id)
    terminal_cwd = metadata.get("cwd")
    if operation != "read" and isinstance(terminal_cwd, str):
        enforce_writer_lease(Path(terminal_cwd), request.get("writer_lease_id"))
    if operation == "read":
        log = Path(metadata["log_path"])
        cursor = int(request.get("cursor", 0))
        max_bytes = int(request.get("max_bytes", 128 * 1024))
        if cursor < 0 or not 1 <= max_bytes <= 512 * 1024:
            raise DenboxError("invalid cursor or max_bytes")
        raw = b""
        size = 0
        if log.exists():
            size = log.stat().st_size
            with log.open("rb") as stream:
                stream.seek(min(cursor, size))
                raw = stream.read(max_bytes)
        return {**terminal_public_summary(metadata), "output": raw.decode("utf-8", errors="replace"), "cursor": min(cursor, size) + len(raw), "log_size": size, "cursor_was_truncated": cursor > size}
    if not metadata["running"] and operation in {"write", "signal"}:
        raise DenboxError("terminal is not running")
    if operation == "write":
        data = request.get("data")
        if not isinstance(data, str) or len(data.encode("utf-8")) > 256 * 1024:
            raise DenboxError("terminal data must be text no larger than 256 KiB")
        buffer_name = f"th-{terminal_id}"
        set_buffer = await execute(
            tmux_argv("load-buffer", "-b", buffer_name, "-"),
            timeout=30,
            input_text=data,
        )
        if set_buffer["exit_code"] != 0:
            raise DenboxError(set_buffer["stderr"] or "failed to set tmux buffer")
        pasted = await tmux_result(["paste-buffer", "-b", buffer_name, "-t", metadata["session"], "-d"])
        if pasted["exit_code"] != 0:
            raise DenboxError(pasted["stderr"] or "failed to write terminal")
        if request.get("enter") is True:
            await tmux_result(["send-keys", "-t", metadata["session"], "Enter"])
        return {**terminal_public_summary(metadata), "bytes_written": len(data.encode("utf-8"))}
    if operation == "signal":
        signal_name = request.get("signal")
        if signal_name == "INT":
            result = await tmux_result(["send-keys", "-t", metadata["session"], "C-c"])
        elif signal_name in {"TERM", "HUP", "KILL"}:
            result = await tmux_result(["kill-session", "-t", metadata["session"]])
        else:
            raise DenboxError("signal must be INT, TERM, HUP, or KILL")
        if result["exit_code"] != 0:
            raise DenboxError(result["stderr"] or "terminal signal failed")
        return {**terminal_public_summary(metadata), "signal_sent": signal_name}
    result = await tmux_result(["kill-session", "-t", metadata["session"]]) if metadata["running"] else {"exit_code": 0}
    metadata.update({"running": False, "status": "closed", "closed_at": utc_now()})
    atomic_write_json(metadata_path, metadata)
    return {**terminal_public_summary(metadata), "close_exit_code": result.get("exit_code")}


def render_job_runner(
    directory: Path,
    argv: list[str],
    cwd: Path,
    stdin_path: Path | None = None,
    environment: dict[str, str] | None = None,
    artifact_declarations_path: Path | None = None,
) -> str:
    command = shell_join(argv)
    exit_path = directory / "exit.json"
    stdout = directory / "stdout.log"
    stderr = directory / "stderr.log"
    input_setup = ""
    input_redirect = ""
    environment_setup = "".join(
        f"export {key}={shell_join([value])}\n"
        for key, value in sorted((environment or {}).items())
        if re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", key)
    )
    if stdin_path is not None:
        quoted_input = shell_join([str(stdin_path)])
        input_setup = f"cleanup_input() {{ rm -f -- {quoted_input}; }}\ntrap cleanup_input EXIT\n"
        input_redirect = f" < {quoted_input}"
    truncation_path = directory / "log-truncation.json"
    declarations_path = artifact_declarations_path or directory / "artifact-declarations.json"
    artifact_completion_path = directory / "artifact-completion.json"
    return f"""#!/usr/bin/env bash
set +e
{environment_setup}cd {shell_join([str(cwd)])}
started=$(date --iso-8601=seconds)
printf '%s\n' "$started" > {shell_join([str(directory / 'started_at')])}
{input_setup}{command}{input_redirect} > {shell_join([str(stdout)])} 2> {shell_join([str(stderr)])}
rc=$?
completed=$(date --iso-8601=seconds)
python3 - "$rc" "$completed" {shell_join([str(exit_path), str(stdout), str(stderr), str(truncation_path), str(MAX_JOB_LOG_BYTES), str(declarations_path), str(artifact_completion_path), str(cwd), str(MAX_COMPLETION_ARTIFACT_HASH_BYTES)])} <<'PY'
import hashlib, json, os, sys, tempfile
rc = int(sys.argv[1]); completed = sys.argv[2]; path = sys.argv[3]
stdout_path, stderr_path, truncation_path, cap = sys.argv[4], sys.argv[5], sys.argv[6], int(sys.argv[7])
declarations_path, artifact_completion_path = sys.argv[8], sys.argv[9]
artifact_root, artifact_hash_limit = os.path.realpath(sys.argv[10]), int(sys.argv[11])

def truncate_log(log_path):
    if not os.path.isfile(log_path):
        return {{"original_bytes": 0, "retained_bytes": 0, "truncated": False}}
    original_bytes = os.path.getsize(log_path)
    digest = hashlib.sha256()
    with open(log_path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    details = {{"original_bytes": original_bytes, "original_sha256": digest.hexdigest(), "truncated": original_bytes > cap}}
    if original_bytes <= cap:
        details["retained_bytes"] = original_bytes
        return details
    half = cap // 2
    with open(log_path, "rb") as source:
        head = source.read(half)
        source.seek(max(0, original_bytes - half))
        tail = source.read(half)
    marker = f"\\n[DENBOX LOG TRUNCATED: original_bytes={{original_bytes}} sha256={{details['original_sha256']}}]\\n".encode()
    retained = head + marker + tail
    fd, tmp = tempfile.mkstemp(prefix=".log.", dir=os.path.dirname(log_path))
    with os.fdopen(fd, "wb") as target:
        target.write(retained); target.flush(); os.fsync(target.fileno())
    os.replace(tmp, log_path)
    details["retained_bytes"] = len(retained)
    return details

logs = {{"stdout": truncate_log(stdout_path), "stderr": truncate_log(stderr_path)}}
fd, tmp = tempfile.mkstemp(prefix=".logs.", dir=os.path.dirname(truncation_path))
with os.fdopen(fd, "w") as f:
    json.dump(logs, f, indent=2, sort_keys=True); f.write("\\n"); f.flush(); os.fsync(f.fileno())
os.replace(tmp, truncation_path)

def hash_file(file_path):
    value = hashlib.sha256()
    with open(file_path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()

try:
    with open(declarations_path, "r", encoding="utf-8") as source:
        declaration = json.load(source)
except (OSError, ValueError, TypeError):
    declaration = {{}}
artifacts = []
for artifact_path in declaration.get("paths", []) if isinstance(declaration, dict) else []:
    if not isinstance(artifact_path, str):
        continue
    exists = os.path.isfile(artifact_path)
    is_symlink = os.path.islink(artifact_path)
    real_path = os.path.realpath(artifact_path)
    try:
        inside_root = os.path.commonpath([artifact_root, real_path]) == artifact_root
    except ValueError:
        inside_root = False
    safe_regular_file = exists and not is_symlink and inside_root
    item = {{
        "path": artifact_path,
        "existed_at_completion": exists,
        "safe_regular_file": safe_regular_file,
        "is_symlink": is_symlink,
        "bytes": os.path.getsize(artifact_path) if safe_regular_file else 0,
    }}
    if safe_regular_file and item["bytes"] <= artifact_hash_limit:
        item["sha256"] = hash_file(artifact_path)
        item["hash_status"] = "computed"
    elif safe_regular_file:
        item["hash_status"] = "too_large"
        item["hash_limit_bytes"] = artifact_hash_limit
    else:
        item["hash_status"] = "unavailable"
    artifacts.append(item)
artifact_receipt = {{
    "schema": "denbox.job-artifact-completion.v1",
    "completed_at": completed,
    "artifact_root": artifact_root,
    "artifacts": artifacts,
}}
fd, tmp = tempfile.mkstemp(prefix=".artifacts.", dir=os.path.dirname(artifact_completion_path))
with os.fdopen(fd, "w") as f:
    json.dump(artifact_receipt, f, indent=2, sort_keys=True); f.write("\\n"); f.flush(); os.fsync(f.fileno())
os.replace(tmp, artifact_completion_path)
payload = {{"status": "completed" if rc == 0 else "failed", "exit_code": rc, "completed_at": completed}}
fd, tmp = tempfile.mkstemp(prefix=".exit.", dir=os.path.dirname(path))
with os.fdopen(fd, "w") as f:
    json.dump(payload, f, indent=2, sort_keys=True); f.write("\\n"); f.flush(); os.fsync(f.fileno())
os.replace(tmp, path)
PY
receipt_rc=$?
if [[ "$receipt_rc" -ne 0 ]]; then
  exit "$receipt_rc"
fi
exit "$rc"
"""


def resolve_job_artifact_paths(cwd: Path, values: list[str] | None) -> list[str]:
    resolved_artifacts: list[str] = []
    cwd_resolved = cwd.resolve(strict=False)
    for value in values or []:
        if not isinstance(value, str) or not value or len(value) > 4096:
            raise DenboxError("artifact paths must be non-empty strings")
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        resolved = resolve_owner_path(str(candidate), must_exist=False, for_write=True)
        if not resolved.resolve(strict=False).is_relative_to(cwd_resolved):
            suggested_name = candidate.name or "result"
            raise DenboxError(
                f"job artifact path resolves outside cwd {cwd_resolved}: {resolved}. "
                "Use a relative path inside the job working directory, for example "
                f".denbox-artifacts/{suggested_name}, or set cwd to the intended artifact root."
            )
        resolved_artifacts.append(str(resolved))
    return resolved_artifacts


async def start_job(
    *,
    argv: list[str],
    cwd: Path,
    project: str | None,
    name: str,
    job_type: str = "command",
    extra: dict[str, Any] | None = None,
    result_token: str | None = None,
    result_filename: str = "result.md",
    input_text: str | None = None,
    role: str = "command",
    depends_on: list[str] | None = None,
    artifact_paths: list[str] | None = None,
    isolated_codex_home: bool = False,
) -> dict[str, Any]:
    current = [item for item in await jobs_list(None) if item.get("running")]
    if len(current) >= MAX_JOBS:
        raise DenboxError("durable job limit reached")
    if project is not None and len([item for item in current if item.get("project") == project]) >= MAX_ACTIVE_PROJECT_JOBS:
        raise DenboxError(f"active project job limit reached for {project}")
    if job_type == "agent" and len([item for item in current if item.get("type") == "agent"]) >= MAX_ACTIVE_AGENTS:
        raise DenboxError("active agent limit reached; finish or cancel an existing agent first")
    if role not in {"command", "read", "review", "test", "writer", "service"}:
        raise DenboxError("job role is invalid")
    dependencies = depends_on or []
    if len(dependencies) > 20 or any(not isinstance(item, str) or not SAFE_NAME.fullmatch(item) for item in dependencies):
        raise DenboxError("depends_on must contain at most 20 valid job IDs")
    dependency_receipts: list[dict[str, Any]] = []
    for dependency_id in dependencies:
        _, dependency = job_metadata(dependency_id)
        dependency_receipts.append(
            {
                "job_id": dependency_id,
                "status": dependency.get("status"),
                "exit_code": dependency.get("exit_code"),
            }
        )
        if dependency.get("status") != "completed" or dependency.get("exit_code") != 0:
            raise DenboxError(f"dependency {dependency_id} has not completed successfully")
    input_sha256 = sha256_bytes(input_text.encode("utf-8")) if input_text is not None else None
    launch_fingerprint = canonical_json_sha256(
        {
            "argv": argv,
            "cwd": str(cwd),
            "project": project,
            "type": job_type,
            "role": role,
            "input_sha256": input_sha256,
            "depends_on": dependencies,
            "isolated_codex_home": isolated_codex_home,
        }
    )
    duplicate = next((item for item in current if item.get("launch_fingerprint") == launch_fingerprint), None)
    if duplicate is not None:
        raise DenboxError(f"identical job is already running as {duplicate.get('job_id')}")
    if role == "writer":
        for item in current:
            if item.get("role") != "writer" or not isinstance(item.get("cwd"), str):
                continue
            existing = Path(item["cwd"]).resolve(strict=False)
            requested = cwd.resolve(strict=False)
            if existing == requested or existing.is_relative_to(requested) or requested.is_relative_to(existing):
                raise DenboxError(f"writer conflict with active job {item.get('job_id')}")
    resolved_artifacts = resolve_job_artifact_paths(cwd, artifact_paths)
    job_id = uuid.uuid4().hex[:12]
    session = f"th-job-{job_id}"
    directory = JOBS / job_id
    directory.mkdir(parents=True, mode=0o700)
    artifact_declarations_path = directory / "artifact-declarations.json"
    artifact_completion_path = directory / "artifact-completion.json"
    atomic_write_json(
        artifact_declarations_path,
        {
            "schema": "denbox.job-artifact-declarations.v1",
            "artifact_root": str(cwd.resolve(strict=False)),
            "paths": resolved_artifacts,
        },
    )
    job_environment: dict[str, str] = {}
    isolated_home_path: Path | None = None
    if isolated_codex_home:
        auth_source = HOME / ".codex" / "auth.json"
        if not auth_source.is_file():
            raise DenboxError("Codex authentication is unavailable for the isolated agent home")
        isolated_home_path = directory / "codex-home"
        isolated_home_path.mkdir(mode=0o700)
        os.symlink(auth_source, isolated_home_path / "auth.json")
        skills_source = HOME / ".codex" / "skills"
        if skills_source.is_dir():
            os.symlink(skills_source, isolated_home_path / "skills", target_is_directory=True)
        job_environment["CODEX_HOME"] = str(isolated_home_path)
    result_path: Path | None = None
    if result_token is not None:
        if not SAFE_NAME.fullmatch(result_filename):
            raise DenboxError("result filename is invalid")
        result_path = directory / result_filename
        argv = [str(result_path) if item == result_token else item for item in argv]
        if result_token in argv:
            raise DenboxError("agent result token replacement failed")
    stdin_path: Path | None = None
    stdin_sha256: str | None = None
    if input_text is not None:
        stdin_path = directory / "stdin.txt"
        atomic_write_text(stdin_path, input_text, 0o600)
        stdin_sha256 = input_sha256
    runner = directory / "run.sh"
    atomic_write_text(
        runner,
        render_job_runner(
            directory,
            argv,
            cwd,
            stdin_path,
            job_environment,
            artifact_declarations_path,
        ),
        0o700,
    )
    metadata = {
        "job_id": job_id,
        "name": name,
        "type": job_type,
        "session": session,
        "project": project,
        "cwd": str(cwd),
        "argv": argv,
        "created_at": utc_now(),
        "status": "running",
        "running": True,
        "stdout_path": str(directory / "stdout.log"),
        "stderr_path": str(directory / "stderr.log"),
        "result_path": str(result_path) if result_path is not None else None,
        "role": role,
        "depends_on": dependencies,
        "dependency_receipts": dependency_receipts,
        "artifact_paths": resolved_artifacts,
        "artifact_root": str(cwd.resolve(strict=False)),
        "artifact_declarations_path": str(artifact_declarations_path),
        "artifact_completion_path": str(artifact_completion_path),
        "launch_fingerprint": launch_fingerprint,
        "isolated_codex_home": isolated_codex_home,
        "isolated_codex_home_path": str(isolated_home_path) if isolated_home_path is not None else None,
    }
    if stdin_sha256 is not None:
        metadata["stdin_sha256"] = stdin_sha256
    if extra:
        metadata.update(extra)
    atomic_write_json(directory / "metadata.json", metadata)
    result = await execute(
        tmux_argv("new-session", "-d", "-s", session, "-c", str(cwd), "--", "/bin/bash", str(runner)),
        cwd=cwd,
        timeout=30,
    )
    if result["exit_code"] != 0:
        if stdin_path is not None:
            stdin_path.unlink(missing_ok=True)
        metadata.update({"status": "failed_to_start", "running": False, "start_error": result["stderr"]})
        atomic_write_json(directory / "metadata.json", metadata)
        raise DenboxError(result["stderr"] or "job start failed")
    return metadata


async def start_durable_action_job(
    *,
    action_kind: str,
    request: dict[str, Any],
    cwd: Path,
    project: str | None,
    name: str,
) -> dict[str, Any]:
    if action_kind not in {"design", "maintenance"}:
        raise DenboxError("unsupported durable action kind")
    runtime_root = Path(__file__).resolve().parents[2]
    worker = runtime_root / "scripts" / "durable-action-worker.py"
    if not worker.is_file():
        raise DenboxError("durable action worker is unavailable")
    result_token = "__DENBOX_DURABLE_RESULT__"
    payload = {
        key: value
        for key, value in request.items()
        if key not in {"action", "idempotency_key"}
    }
    worker_argv = [sys.executable, str(worker), action_kind, result_token]
    durable_runtime_build = None
    if (
        action_kind == "maintenance"
        and request.get("operation") in {"release_install", "release_rollback"}
    ):
        durable_runtime_build = require_runtime_build_commit()
        worker_argv = [
            "/usr/bin/env",
            f"DENBOX_V3_BUILD_COMMIT={durable_runtime_build}",
            *worker_argv,
        ]
    metadata = await start_job(
        argv=worker_argv,
        cwd=cwd,
        project=project,
        name=name,
        job_type=action_kind,
        extra={
            "durable_action": action_kind,
            "durable_runtime_build": durable_runtime_build,
        },
        result_token=result_token,
        result_filename="result.json",
        input_text=json.dumps(payload, sort_keys=True, separators=(",", ":")),
    )
    return {
        **job_public_summary(metadata),
        "result_stream": "result",
        "recovery": "Poll job_status operation=get, then operation=log with stream=result.",
    }


async def action_maintenance_apply(request: dict[str, Any]) -> dict[str, Any]:
    if request.get("approved") is not True:
        raise DenboxError("maintenance_apply requires approved=true after explicit user approval")
    operation = validate_action(
        request.get("operation"),
        {"service_action", "daemon_reload", "package_install", "package_upgrade", "write_config", "release_install", "release_rollback"},
    )
    approval = _maintenance_approval(request)
    if operation in {
        "service_action",
        "package_install",
        "package_upgrade",
        "release_install",
        "release_rollback",
    }:
        service_label = request.get("service") if operation == "service_action" else None
        verb_label = request.get("verb") if operation == "service_action" else None
        commit_label = (
            request.get("commit")
            if operation == "release_install"
            else request.get("target_commit")
            if operation == "release_rollback"
            else None
        )
        name = (
            f"Denbox {verb_label} {service_label}"
            if isinstance(service_label, str) and isinstance(verb_label, str)
            else f"Denbox {operation.replace('_', ' ')} {str(commit_label)[:12]}"
            if isinstance(commit_label, str)
            else f"Denbox {operation.replace('_', ' ')}"
        )
        return await start_durable_action_job(
            action_kind="maintenance",
            request={**request, "_approval_record": approval},
            cwd=HOME,
            project=None,
            name=name,
        )
    return await execute_maintenance_apply(request, approval_verified=True)


async def jobs_list(job_type: str | None, sessions: set[str] | None = None) -> list[dict[str, Any]]:
    if sessions is None:
        sessions = await tmux_sessions()
    result = []
    for path in sorted(JOBS.glob("*/metadata.json")):
        metadata = read_json(path)
        if not isinstance(metadata, dict) or (job_type and metadata.get("type") != job_type):
            continue
        _, metadata = job_metadata(metadata["job_id"], sessions)
        result.append(metadata)
    return result


async def action_job_status(request: dict[str, Any]) -> dict[str, Any]:
    operation_value = request.get("operation")
    if operation_value is None and request.get("job_id") is not None:
        operation_value = "get"
    if operation_value is None:
        raise DenboxError("operation is required; use list, get, or log")
    operation = validate_action(operation_value, {"list", "get", "log"})
    job_type = request.get("type")
    if operation == "list":
        records, cursor, next_cursor, total = history_page(
            await jobs_list(job_type if isinstance(job_type, str) else None),
            request,
        )
        return {
            "jobs": [job_public_summary(item) for item in records],
            "cursor": cursor,
            "next_cursor": next_cursor,
            "total_count": total,
        }
    job_id = validate_name(request.get("job_id"), "job_id")
    _, metadata = job_metadata(job_id)
    if operation == "get":
        return job_public_summary(metadata)
    stream = request.get("stream", "stdout")
    if stream not in {"stdout", "stderr", "result"}:
        raise DenboxError("stream must be stdout, stderr, or result")
    path_value = metadata.get(f"{stream}_path")
    if not path_value:
        return {**job_public_summary(metadata), "stream": stream, "output": "", "cursor": 0}
    path = Path(path_value)
    cursor = int(request.get("cursor", 0))
    max_bytes = int(request.get("max_bytes", 256 * 1024))
    if cursor < 0 or not 1 <= max_bytes <= 512 * 1024:
        raise DenboxError("invalid cursor or max_bytes")
    if not path.exists():
        return {**job_public_summary(metadata), "stream": stream, "output": "", "cursor": cursor}
    size = path.stat().st_size
    with path.open("rb") as handle:
        handle.seek(min(cursor, size))
        raw = handle.read(max_bytes)
    return {**job_public_summary(metadata), "stream": stream, "output": raw.decode("utf-8", errors="replace"), "cursor": min(cursor, size) + len(raw), "log_size": size}


async def action_shell_exec(request: dict[str, Any]) -> dict[str, Any]:
    project = request.get("project")
    registry = load_registry()
    default_cwd = get_project(project, registry)["path"] if isinstance(project, str) else str(HOME)
    cwd = resolve_owner_path(request.get("cwd", default_cwd), must_exist=True, directory=True, allow_secret=True)
    lease = enforce_writer_lease(cwd, request.get("writer_lease_id"))
    argv = validate_argv(request.get("argv"))
    try:
        timeout = int(request.get("timeout", 60))
    except (TypeError, ValueError) as error:
        raise DenboxError("timeout must be an integer") from error
    if not 1 <= timeout <= SHELL_EXEC_MAX_SECONDS:
        raise DenboxError(
            f"timeout must be 1-{SHELL_EXEC_MAX_SECONDS} seconds; use a durable job for longer work"
        )
    result = await execute(
        argv,
        cwd=cwd,
        timeout=timeout,
        cleanup_descendants=True,
    )
    cleanup = result.get("descendant_cleanup")
    if isinstance(cleanup, dict) and cleanup.get("complete") is not True:
        raise DenboxError(
            "shell_exec descendant cleanup was incomplete; inspect the owner service before retrying"
        )
    status = (
        "timed_out"
        if result["timed_out"]
        else "completed"
        if result["exit_code"] == 0
        else "failed"
    )
    return {
        "project": project,
        "cwd": str(cwd),
        "command": command_summary(argv),
        "status": status,
        "exit_code": result["exit_code"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
        "stdout_truncated": result["stdout_truncated"],
        "stderr_truncated": result["stderr_truncated"],
        "timed_out": result["timed_out"],
        "descendant_cleanup": cleanup,
        "writer_lease": lease,
        "privacy_boundary": dict(policy.SHELL_BOUNDARY),
    }


def job_writer_lease_context(
    project: Any,
    lease: dict[str, Any] | None,
) -> dict[str, Any] | None:
    active = [
        writer_lease_public(item)
        for item in writer_lease_records()
        if isinstance(project, str) and item.get("project") == project
    ]
    if lease is not None:
        bound = writer_lease_public(lease)
        if not any(item.get("lease_id") == bound.get("lease_id") for item in active):
            active.insert(0, bound)
        return {
            "status": "bound",
            "bound_lease": bound,
            "active_project_lease_count": len(active),
            "active_project_leases": active,
        }
    if not isinstance(project, str):
        return None
    if not active:
        return None
    return {
        "status": "unbound_with_active_project_lease",
        "active_project_lease_count": len(active),
        "active_project_leases": active,
        "recovery_recommendation": (
            "inspect the active project writer lease before adopting, restarting, "
            "or cancelling this job"
        ),
    }


async def action_job_control(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(request.get("operation"), {"start", "cancel"})
    if operation == "start":
        project = request.get("project")
        registry = load_registry()
        default_cwd = get_project(project, registry)["path"] if isinstance(project, str) else str(HOME)
        cwd = resolve_owner_path(request.get("cwd", default_cwd), must_exist=True, directory=True, allow_secret=True)
        lease = enforce_writer_lease(cwd, request.get("writer_lease_id"))
        argv = validate_argv(request.get("argv"))
        name = request.get("name") or argv[0]
        if not isinstance(name, str) or len(name) > 120:
            raise DenboxError("job name must be at most 120 characters")
        lease_context = job_writer_lease_context(project, lease)
        metadata = await start_job(
            argv=argv,
            cwd=cwd,
            project=project,
            name=name,
            role=request.get("role", "command"),
            depends_on=request.get("depends_on"),
            artifact_paths=request.get("artifacts"),
            extra={
                "writer_lease_id": lease.get("lease_id") if lease else None,
                "writer_lease_context_at_launch": lease_context,
            },
        )
        return job_public_summary(metadata)
    job_id = validate_name(request.get("job_id"), "job_id")
    metadata_path, metadata = job_metadata(job_id)
    enforce_writer_lease(Path(metadata["cwd"]), request.get("writer_lease_id"))
    if metadata["running"]:
        await tmux_result(["kill-session", "-t", metadata["session"]])
    directory = JOBS / job_id
    atomic_write_json(directory / "exit.json", {"status": "cancelled", "exit_code": None, "completed_at": utc_now()})
    metadata.update({"running": False, "status": "cancelled", "cancelled_at": utc_now()})
    atomic_write_json(metadata_path, metadata)
    return job_public_summary(metadata)


async def action_git_inspect(request: dict[str, Any]) -> dict[str, Any]:
    project = request.get("project")
    if not isinstance(project, str):
        raise DenboxError("project is required")
    registry = load_registry()
    repo_name, repository = get_repository(project, request.get("repository"), registry)
    registered_path = resolve_owner_path(
        repository["path"], must_exist=True, directory=True, allow_secret=True
    )
    operation = validate_action(
        request.get("operation", "status"),
        {"status", "log", "diff", "branches", "remotes", "worktrees"},
    )
    path_value = request.get("path")
    candidate = resolve_owner_path(
        path_value if isinstance(path_value, str) else str(registered_path),
        must_exist=True,
        directory=True,
        allow_secret=True,
    )
    context = await registered_git_context(
        project,
        candidate,
        repository_filter=repo_name,
        registry=registry,
    )
    effective_path = context["effective_path"]
    if operation == "worktrees" and effective_path != registered_path:
        raise DenboxError("worktree listing is repository-wide; omit path or use the registered checkout")
    if operation == "status":
        return {
            "project": project,
            "repository": repo_name,
            "effective_path": str(effective_path),
            "registered_path": str(registered_path),
            "git_common_dir": str(context["git_common_dir"]),
            "git": await asyncio.to_thread(git_state, effective_path),
        }
    commands = {
        "log": ["/usr/bin/git", "-C", str(effective_path), "log", "-20", "--oneline", "--decorate", "--graph"],
        "diff": ["/usr/bin/git", "-C", str(effective_path), "diff", "--stat", "--", "."],
        "branches": ["/usr/bin/git", "-C", str(effective_path), "branch", "--all", "--verbose", "--no-abbrev"],
        "remotes": ["/usr/bin/git", "-C", str(effective_path), "remote", "-v"],
        "worktrees": ["/usr/bin/git", "-C", str(registered_path), "worktree", "list", "--porcelain"],
    }
    command_path = registered_path if operation == "worktrees" else effective_path
    result = await execute(
        commands[operation],
        cwd=command_path,
        timeout=60,
        extra_env={"GIT_OPTIONAL_LOCKS": "0"},
    )
    if result["exit_code"] != 0:
        raise DenboxError(result["stderr"] or "Git inspection failed")
    return {
        "project": project,
        "repository": repo_name,
        "operation": operation,
        "effective_path": str(effective_path),
        "registered_path": str(registered_path),
        "git_common_dir": str(context["git_common_dir"]),
        **result,
    }


def backup_ref_name() -> str:
    return f"refs/denbox/backups/{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"


async def action_git_change(request: dict[str, Any]) -> dict[str, Any]:
    project = request.get("project")
    if not isinstance(project, str):
        raise DenboxError("project is required")
    registry = load_registry()
    repo_name, repository = get_repository(project, request.get("repository"), registry)
    registered_path = resolve_owner_path(
        repository["path"], must_exist=True, directory=True, allow_secret=True
    )
    registered_context = await registered_git_context(
        project,
        registered_path,
        repository_filter=repo_name,
        registry=registry,
    )
    operation = validate_action(
        request.get("operation"),
        {"fetch", "branch_create", "commit", "worktree_create", "worktree_remove", "github_create", "push"},
    )
    worktree_safe = {"branch_create", "commit", "push"}
    target: Path | None = None
    if operation in worktree_safe:
        candidate = resolve_owner_path(
            request.get("path", str(registered_path)),
            must_exist=True,
            directory=True,
            allow_secret=True,
        )
        context = await registered_git_context(
            project,
            candidate,
            repository_filter=repo_name,
            registry=registry,
        )
        effective_path = context["effective_path"]
    elif operation == "worktree_remove":
        target = resolve_owner_path(
            request.get("path"), must_exist=True, directory=True, allow_secret=True
        )
        context = await registered_git_context(
            project,
            target,
            repository_filter=repo_name,
            registry=registry,
        )
        effective_path = context["effective_path"]
        target = effective_path
    else:
        supplied_path = request.get("path")
        if supplied_path is not None:
            supplied = resolve_owner_path(
                supplied_path, must_exist=True, directory=True, allow_secret=True
            )
            supplied_context = await registered_git_context(
                project,
                supplied,
                repository_filter=repo_name,
                registry=registry,
            )
            if supplied_context["effective_path"] != registered_path:
                raise DenboxError(
                    f"Git {operation} is repository-wide; omit path or use the registered checkout"
                )
        context = registered_context
        effective_path = registered_path
    lease = enforce_writer_lease(effective_path, request.get("writer_lease_id"))
    reported_effective_path = effective_path
    recovery: dict[str, Any] | None = None
    gated_approval: dict[str, Any] | None = None
    if request.get("operation") == "github_create":
        gated_approval = await _require_gated_approval(
            request,
            "git_github_create",
            guardrail_message="GitHub repository creation requires approved=true for the exact owner, name, and visibility",
            asserted=request.get("approved") is True,
            project=project,
            path=registered_path,
        )
    elif request.get("operation") == "push":
        gated_approval = await _require_gated_approval(
            request,
            "git_push",
            guardrail_message="push requires approved=true from an explicit external-action approval",
            asserted=request.get("approved") is True,
            project=project,
            path=effective_path,
        )
    with mutation_lock(registered_path, registry) as lock:
        before = await asyncio.to_thread(git_state, effective_path)
        command_cwd = effective_path
        if operation == "fetch":
            argv = ["/usr/bin/git", "-C", str(registered_path), "fetch", "--prune", "--tags"]
            command_cwd = registered_path
        elif operation == "branch_create":
            branch = request.get("branch")
            if not isinstance(branch, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", branch) or ".." in branch:
                raise DenboxError("invalid branch name")
            argv = ["/usr/bin/git", "-C", str(effective_path), "switch", "-c", branch]
        elif operation == "commit":
            message = request.get("message")
            paths = request.get("paths")
            if not isinstance(message, str) or not message.strip() or len(message) > 500:
                raise DenboxError("commit message is required")
            if (
                not isinstance(paths, list)
                or not paths
                or any(
                    not isinstance(item, str)
                    or not item
                    or Path(item).is_absolute()
                    or ".." in Path(item).parts
                    for item in paths
                )
            ):
                raise DenboxError("paths must be a non-empty safe relative list")
            added = await execute(
                ["/usr/bin/git", "-C", str(effective_path), "add", "--", *paths],
                cwd=effective_path,
                timeout=60,
            )
            if added["exit_code"] != 0:
                raise DenboxError(added["stderr"] or "git add failed")
            argv = ["/usr/bin/git", "-C", str(effective_path), "commit", "-m", message]
        elif operation == "worktree_create":
            name = validate_name(request.get("name"), "worktree name")
            commit = request.get("commit")
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit):
                raise DenboxError("commit must be an exact or abbreviated SHA")
            root = Path(registry["machine"]["worktrees_root"])
            root.mkdir(parents=True, exist_ok=True, mode=0o750)
            target = root / f"{project}-{name}"
            if target.exists():
                raise DenboxError("worktree target already exists")
            argv = ["/usr/bin/git", "-C", str(registered_path), "worktree", "add", "--detach", str(target), commit]
            command_cwd = registered_path
            reported_effective_path = target
        elif operation == "worktree_remove":
            assert target is not None
            root = Path(registry["machine"]["worktrees_root"]).resolve(strict=False)
            if not target.resolve().is_relative_to(root):
                raise DenboxError("worktree must be beneath the registered worktrees root")
            if target == registered_path:
                raise DenboxError("the registered checkout cannot be removed as a linked worktree")
            status = await execute(
                ["/usr/bin/git", "-C", str(target), "status", "--porcelain=v1", "--ignored"],
                cwd=target,
                timeout=60,
            )
            if status["exit_code"] != 0 or status["stdout"].strip():
                raise DenboxError("worktree contains changed, untracked, or ignored state; no removal attempted")
            head = await execute(
                ["/usr/bin/git", "-C", str(target), "rev-parse", "HEAD"],
                cwd=target,
                timeout=30,
            )
            if head["exit_code"] != 0:
                raise DenboxError("could not establish worktree HEAD")
            backup_ref = backup_ref_name()
            pinned = await execute(
                ["/usr/bin/git", "-C", str(registered_path), "update-ref", backup_ref, head["stdout"].strip()],
                cwd=registered_path,
                timeout=30,
            )
            if pinned["exit_code"] != 0:
                raise DenboxError("could not create recovery ref")
            pinned_head = head["stdout"].strip()
            restore_argv = [
                "/usr/bin/git",
                "-C",
                str(registered_path),
                "worktree",
                "add",
                "--detach",
                str(target),
                backup_ref,
            ]
            recovery = {
                "schema": "denbox.git-worktree-recovery.v1",
                "backup_ref": backup_ref,
                "pinned_head": pinned_head,
                "removed_path": str(target),
                "restore_argv": restore_argv,
                "restore_command": shell_join(restore_argv),
                "recovery_ref_verified": True,
            }
            argv = ["/usr/bin/git", "-C", str(registered_path), "worktree", "remove", str(target)]
            command_cwd = registered_path
        elif operation == "github_create":
            expected_head = request.get("expected_head")
            if expected_head != before.get("head"):
                raise DenboxError("expected_head does not match current HEAD")
            github = request.get("github")
            if not isinstance(github, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", github):
                raise DenboxError("github must be an exact owner/repository name")
            visibility = validate_action(request.get("visibility"), {"private", "internal", "public"})
            existing_origin = await execute(
                ["/usr/bin/git", "-C", str(registered_path), "remote", "get-url", "origin"],
                cwd=registered_path,
                timeout=30,
                extra_env={"GIT_OPTIONAL_LOCKS": "0"},
            )
            if existing_origin["exit_code"] == 0:
                raise DenboxError("origin already exists; no GitHub repository was created")
            gh = shutil.which("gh", path=command_environment()["PATH"])
            if gh is None:
                raise DenboxError("GitHub CLI is unavailable")
            argv = [gh, "repo", "create", github, f"--{visibility}", "--source", str(registered_path), "--remote", "origin"]
            command_cwd = registered_path
        else:
            expected_head = request.get("expected_head")
            if expected_head != before.get("head"):
                raise DenboxError("expected_head does not match current HEAD")
            branch = before.get("branch")
            default_branch = repository.get("default_branch", "main")
            if branch in {default_branch, "main", "master", "(detached)"}:
                raise DenboxError("default or detached branch push is not allowed")
            argv = ["/usr/bin/git", "-C", str(effective_path), "push", "origin", f"HEAD:refs/heads/{branch}"]
        result = await execute(argv, cwd=command_cwd, timeout=900)
        if result["exit_code"] != 0:
            raise DenboxError(result["stderr"] or f"Git {operation} failed")
        if operation == "worktree_remove":
            after = await asyncio.to_thread(git_state, registered_path)
        elif operation == "worktree_create" and target is not None:
            after = await asyncio.to_thread(git_state, target)
        else:
            after = await asyncio.to_thread(git_state, effective_path)
    return {
        "project": project,
        "repository": repo_name,
        "operation": operation,
        "effective_path": str(reported_effective_path),
        "registered_path": str(registered_path),
        "git_common_dir": str(registered_context["git_common_dir"]),
        "before": before,
        "after": after,
        "lock": lock,
        "command": result,
        "writer_lease": lease,
        **({"recovery": recovery} if recovery is not None else {}),
        **({"approval": gated_approval} if gated_approval is not None else {}),
    }


async def run_dev_browser(profile: str, script: str, timeout: int, headless: bool = True) -> dict[str, Any]:
    validate_name(profile, "browser profile")
    argv = ["dev-browser", "--browser", profile, "--timeout", str(timeout)]
    if headless:
        argv.append("--headless")
    return await execute(argv, cwd=HOME, timeout=timeout + 15, input_text=script)


def bind_browser_page(script: str, page_name: str) -> str:
    """Bind page without conflicting with scripts that declare their own local page."""
    validate_name(page_name, "page")
    return (
        "await (async (page) => {\n"
        "  await (async () => {\n"
        f"{script}\n"
        "  })();\n"
        f"}})(await browser.getPage({json.dumps(page_name)}));"
    )


def loopback_target(value: Any) -> tuple[str, int] | None:
    if not isinstance(value, str):
        return None
    match = LOOPBACK_URL.search(value)
    if match is None:
        return None
    port = int(match.group("port") or 80)
    if not 1 <= port <= 65535:
        raise DenboxError("LOCAL_PREVIEW_INVALID_PORT: The loopback preview port is invalid.")
    return match.group("host"), port


async def preflight_loopback_target(value: Any) -> None:
    target = loopback_target(value)
    if target is None:
        return
    host, port = target
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=1.5,
        )
    except (OSError, TimeoutError) as error:
        raise DenboxError(
            f"LOCAL_PREVIEW_NOT_RUNNING: {host}:{port} is not accepting connections. "
            "Start or recover the recorded loopback service, then retry."
        ) from error
    writer.close()
    await writer.wait_closed()


def browser_failure_message(
    stderr: Any,
    *,
    profile: str = "unknown",
    page: str = "unknown",
    stage: str = "unknown",
) -> str:
    message = stderr if isinstance(stderr, str) else ""
    lowered = message.lower()
    digest = sha256_bytes(message.encode("utf-8", errors="replace"))
    context = (
        f"profile={profile} page={page} stage={stage} error_sha256={digest}"
    )
    if (
        "node:fs/promises" in lowered
        or "cannot find module 'node:" in lowered
        or "require is not defined" in lowered
    ):
        return (
            "BROWSER_SCRIPT_UNSUPPORTED_MODULE: Browser scripts cannot load Node filesystem "
            "modules. Use shell_exec or a durable job for filesystem work. "
            f"{context}"
        )
    if any(
        value in lowered
        for value in ("econnrefused", "err_connection_refused", "connection refused")
    ):
        return (
            "LOCAL_PREVIEW_NOT_RUNNING: The requested loopback preview is not accepting "
            "connections. Start or recover its recorded service, then retry. "
            f"{context}"
        )
    if "timeout" in lowered and any(
        value in lowered for value in ("font", "screenshot", "page.goto")
    ):
        return (
            "BROWSER_CAPTURE_TIMEOUT: The page did not reach the requested capture state. "
            "Check the recorded profile and page, then retry once with a bounded longer timeout. "
            f"{context}"
        )
    if any(
        value in lowered
        for value in (
            "target page, context or browser has been closed",
            "browser has disconnected",
            "session closed",
            "websocket is not open",
        )
    ):
        return (
            "BROWSER_SESSION_CLOSED: The selected browser session closed during the action. "
            "Inspect browser status and page listing before retrying. "
            f"{context}"
        )
    if any(
        value in lowered
        for value in ("strict mode violation", "resolved to 0 elements", "locator")
    ):
        return (
            "BROWSER_TARGET_NOT_FOUND: The requested page target was unavailable or ambiguous. "
            "Take a fresh snapshot before retrying the action. "
            f"{context}"
        )
    return (
        "BROWSER_ACTION_FAILED: Browser execution failed. Inspect the recorded profile, page, "
        f"stage, and local service state before retrying. {context}"
    )


async def action_browser_inspect(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(request.get("operation", "status"), {"status", "list_pages", "snapshot", "screenshot"})
    if operation == "status":
        result = await execute(["dev-browser", "status"], timeout=30)
        return {"operation": operation, **result}
    profile = request.get("profile", "denbox-v3")
    page_name = request.get("page", "main")
    validate_name(page_name, "page")
    if operation == "list_pages":
        script = "const value = await browser.listPages(); console.log(JSON.stringify(value));"
    else:
        url = request.get("url")
        await preflight_loopback_target(url)
        viewport = request.get("viewport") or {"width": 1440, "height": 1000}
        width = int(viewport.get("width", 1440)); height = int(viewport.get("height", 1000))
        if not 200 <= width <= 4096 or not 200 <= height <= 4096:
            raise DenboxError("viewport is out of range")
        navigation = f"await page.goto({json.dumps(url)}, {{waitUntil:'networkidle', timeout:15000}});" if isinstance(url, str) else ""
        if operation == "snapshot":
            script = f"const page = await browser.getPage({json.dumps(page_name)}); await page.setViewportSize({{width:{width},height:{height}}}); {navigation} const value = await page.snapshotForAI({{track:{json.dumps(page_name)},timeout:5000}}); console.log(JSON.stringify(value));"
        else:
            full_page = "true" if request.get("full_page") is True else "false"
            filename = f"denbox-v3-{profile}-{page_name}-{uuid.uuid4().hex[:8]}.png"
            script = f"const page = await browser.getPage({json.dumps(page_name)}); await page.setViewportSize({{width:{width},height:{height}}}); {navigation} const path = await saveScreenshot(await page.screenshot({{fullPage:{full_page}}}), {json.dumps(filename)}); console.log(JSON.stringify({{path}}));"
    result = await run_dev_browser(profile, script, int(request.get("timeout", 30)))
    if result["exit_code"] != 0:
        raise DenboxError(
            browser_failure_message(
                result.get("stderr"),
                profile=profile,
                page=page_name,
                stage=operation,
            )
        )
    payload: Any = None
    for line in reversed(result["stdout"].splitlines()):
        try:
            payload = json.loads(line)
            break
        except json.JSONDecodeError:
            continue
    response = {"operation": operation, "profile": profile, "result": payload, "stdout": result["stdout"]}
    if operation == "screenshot" and isinstance(payload, dict) and isinstance(payload.get("path"), str):
        path = _resolve_structured_path(payload["path"], must_exist=True, directory=False)
        snapshot = policy.load_policy()
        registry = _safe_registry()
        privacy_level, privacy_source = policy.effective_privacy(
            path, None, registry=registry, policy=snapshot
        )
        if privacy_level == "local-only":
            raise DenboxError(
                "local-only screenshot paths cannot be returned inline through structured browser inspection"
            )
        raw = path.read_bytes()
        response["privacy"] = privacy_level
        response["privacy_source"] = privacy_source
        response["image"] = {"mime": "image/png", "data": base64.b64encode(raw).decode("ascii"), "sha256": sha256_bytes(raw), "path": str(path)}
    return response


async def action_browser_act(request: dict[str, Any]) -> dict[str, Any]:
    script = request.get("script")
    if not isinstance(script, str) or not script.strip() or len(script.encode("utf-8")) > 512 * 1024:
        raise DenboxError("script must be non-empty and no larger than 512 KiB")
    profile = request.get("profile", "denbox-v3")
    page_name = request.get("page", "main")
    if not isinstance(page_name, str):
        raise DenboxError("page must be a valid browser page name")
    await preflight_loopback_target(script)
    bound_script = bind_browser_page(script, page_name)
    result = await run_dev_browser(
        profile,
        bound_script,
        int(request.get("timeout", 60)),
        request.get("headless", True) is not False,
    )
    if result["exit_code"] != 0:
        raise DenboxError(
            browser_failure_message(
                result.get("stderr"),
                profile=profile,
                page=page_name,
                stage="act",
            )
        )
    return {"profile": profile, "page": page_name, **result}


async def action_design_inspect(request: dict[str, Any]) -> dict[str, Any]:
    operation = validate_action(request.get("operation", "status"), {"status", "list"})
    if operation == "status":
        status = await execute([str(HOME / "bin/pen-safe"), "status"], timeout=45)
        version = await execute([str(HOME / "bin/pen-safe"), "version"], timeout=15)
        return {"status": status, "version": version, "healthy": status["exit_code"] == 0 and "Active" in status["stdout"]}
    project = request.get("project")
    if not isinstance(project, str):
        raise DenboxError("project is required")
    registry = load_registry()
    base = Path(get_project(project, registry)["path"])
    snapshot = policy.load_policy()
    files = []
    for path in base.rglob("*.pen"):
        if path.is_file():
            if policy.is_secret_path(path, policy=snapshot):
                continue
            privacy_level, privacy_source = policy.effective_privacy(
                path, None, project=project, registry=registry, policy=snapshot
            )
            files.append({"path": str(path), "relative": str(path.relative_to(base)), "size": path.stat().st_size, "sha256": sha256_file(path), "privacy": privacy_level, "privacy_source": privacy_source})
    return {"project": project, "files": sorted(files, key=lambda item: item["relative"])}


def design_command_failure(
    result: dict[str, Any],
    staged_output_path: Path,
) -> DurableActionFailure | None:
    stderr = str(result.get("stderr") or "")
    output_exists = staged_output_path.is_file()
    output_size = staged_output_path.stat().st_size if output_exists else 0
    details = {
        "exit_code": result.get("exit_code"),
        "timed_out": result.get("timed_out") is True,
        "output_created": output_exists,
        "output_bytes": output_size,
        "stderr_bytes": len(stderr.encode("utf-8", errors="replace")),
        "stderr_sha256": sha256_bytes(stderr.encode("utf-8", errors="replace")),
    }
    if result.get("timed_out") is True:
        return DurableActionFailure(
            "PENCIL_TIMEOUT",
            "Pencil did not finish before the bounded timeout. No verified design was promoted.",
            stage="pencil_execute",
            state_changed=False,
            details=details,
        )
    if result.get("exit_code") != 0:
        return DurableActionFailure(
            "PENCIL_COMMAND_FAILED",
            "Pencil returned a nonzero exit. No verified design was promoted.",
            stage="pencil_execute",
            state_changed=False,
            details=details,
        )
    if "[ERROR]" in stderr or "Error:" in stderr:
        return DurableActionFailure(
            "PENCIL_REPORTED_ERROR",
            "Pencil reported an error. No verified design was promoted.",
            stage="pencil_validate",
            state_changed=False,
            details=details,
        )
    if not output_exists:
        return DurableActionFailure(
            "PENCIL_OUTPUT_MISSING",
            "Pencil did not create the expected design output. No design was promoted.",
            stage="pencil_validate",
            state_changed=False,
            details=details,
        )
    if output_size == 0:
        return DurableActionFailure(
            "PENCIL_OUTPUT_EMPTY",
            "Pencil created an empty design output. No design was promoted.",
            stage="pencil_validate",
            state_changed=False,
            details=details,
        )
    return None


async def execute_design_edit(request: dict[str, Any]) -> dict[str, Any]:
    project = request.get("project")
    if not isinstance(project, str):
        raise DenboxError("project is required")
    registry = load_registry()
    base = Path(get_project(project, registry)["path"])
    base_resolved = base.resolve(strict=False)
    operation = validate_action(request.get("operation", "interactive"), {"interactive", "prompt"})
    input_value = request.get("input")
    input_path: Path | None = None
    if input_value not in (None, ""):
        if not isinstance(input_value, str):
            raise DenboxError("design input must be a path string")
        input_path = _resolve_design_path(base, input_value, must_exist=True, for_write=False)
        if not input_path.resolve(strict=False).is_relative_to(base_resolved):
            raise DenboxError("design input must remain inside the project")
    output_value = request.get("output")
    if not isinstance(output_value, str):
        raise DenboxError("output is required")
    output_path = _resolve_design_path(base, output_value, must_exist=False, for_write=True)
    if not output_path.resolve(strict=False).is_relative_to(base_resolved):
        raise DenboxError("design output must remain inside the project")
    preview_value = request.get("preview") or str(output_path.with_suffix(".preview.png"))
    if not isinstance(preview_value, str):
        raise DenboxError("design preview must be a path string")
    preview_path = _resolve_design_path(base, preview_value, must_exist=False, for_write=True)
    if not preview_path.resolve(strict=False).is_relative_to(base_resolved):
        raise DenboxError("design preview must remain inside the project")
    staging_token = uuid.uuid4().hex
    staged_output_path = output_path.parent / f".{output_path.stem}.{staging_token}.stage{output_path.suffix}"
    staged_preview_path = preview_path.parent / f".{preview_path.stem}.{staging_token}.stage{preview_path.suffix}"
    result: dict[str, Any] | None = None
    with mutation_lock(output_path, registry) as lock:
        backup = backup_existing(output_path, request.get("expected_sha256"))
        output_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        preview_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        try:
            if operation == "interactive":
                commands = request.get("commands")
                if not isinstance(commands, list) or not commands or any(not isinstance(item, str) for item in commands):
                    raise DenboxError("commands must be a non-empty string list")
                command_text = "\n".join(commands) + "\nsave()\nexit()\n"
                argv = [str(HOME / "bin/pen-safe"), "interactive"]
                if input_path:
                    argv += ["--in", str(input_path)]
                argv += ["--out", str(staged_output_path), "--preview-output", str(staged_preview_path), "--enable-preview"]
                result = await execute(argv, cwd=base, timeout=int(request.get("timeout", 600)), input_text=command_text)
            else:
                prompt = request.get("prompt")
                if not isinstance(prompt, str) or not prompt.strip():
                    raise DenboxError("prompt is required")
                argv = [str(HOME / "bin/pen-safe")]
                if input_path:
                    argv += ["--in", str(input_path)]
                argv += ["--out", str(staged_output_path), "--prompt", prompt, "--model", request["model"], "--preview-output", str(staged_preview_path), "--enable-preview"]
                result = await execute(argv, cwd=base, timeout=int(request.get("timeout", 1200)))
            failure = design_command_failure(result, staged_output_path)
            if failure is not None:
                raise failure
            os.replace(staged_output_path, output_path)
            if staged_preview_path.is_file() and staged_preview_path.stat().st_size > 0:
                os.replace(staged_preview_path, preview_path)
        finally:
            staged_output_path.unlink(missing_ok=True)
            staged_preview_path.unlink(missing_ok=True)
    snapshot = policy.load_policy()
    preview_privacy = "normal"
    preview_privacy_source = "default"
    for candidate in (output_path, preview_path, *([input_path] if input_path is not None else [])):
        level, source = policy.effective_privacy(
            candidate, None, project=project, registry=registry, policy=snapshot
        )
        if policy.PRIVACY_RANK[level] > policy.PRIVACY_RANK[preview_privacy]:
            preview_privacy, preview_privacy_source = level, source
    response = {
        "project": project,
        "operation": operation,
        "output": str(output_path),
        "output_sha256": sha256_file(output_path),
        "preview": str(preview_path) if preview_path.is_file() else None,
        "preview_sha256": sha256_file(preview_path) if preview_path.is_file() else None,
        "preview_privacy": preview_privacy,
        "preview_privacy_source": preview_privacy_source,
        "backup": backup,
        "lock": lock,
        "command": result,
    }
    if preview_privacy == "local-only":
        response["preview_blocked"] = True
        response["preview_blocked_reason"] = (
            "local-only material cannot be returned through structured design previews"
        )
    elif preview_path.is_file() and preview_path.stat().st_size <= 16 * 1024 * 1024:
        raw = preview_path.read_bytes()
        response["image"] = {"mime": "image/png", "data": base64.b64encode(raw).decode("ascii"), "sha256": sha256_bytes(raw)}
    return response


async def action_design_edit(request: dict[str, Any]) -> dict[str, Any]:
    project = request.get("project")
    if not isinstance(project, str):
        raise DenboxError("project is required")
    registry = load_registry()
    base = Path(get_project(project, registry)["path"])
    base_resolved = base.resolve(strict=False)
    operation = validate_action(request.get("operation", "interactive"), {"interactive", "prompt"})
    input_value = request.get("input")
    if input_value not in (None, ""):
        if not isinstance(input_value, str):
            raise DenboxError("design input must be a path string")
        input_path = _resolve_design_path(base, input_value, must_exist=True, for_write=False)
        if not input_path.resolve(strict=False).is_relative_to(base_resolved):
            raise DenboxError("design input must remain inside the project")
    output = request.get("output")
    if not isinstance(output, str):
        raise DenboxError("output is required")
    output_path = _resolve_design_path(base, output, must_exist=False, for_write=True)
    if not output_path.resolve(strict=False).is_relative_to(base_resolved):
        raise DenboxError("design output must remain inside the project")
    preview_value = request.get("preview") or str(output_path.with_suffix(".preview.png"))
    if not isinstance(preview_value, str):
        raise DenboxError("design preview must be a path string")
    preview_path = _resolve_design_path(base, preview_value, must_exist=False, for_write=True)
    if not preview_path.resolve(strict=False).is_relative_to(base_resolved):
        raise DenboxError("design preview must remain inside the project")
    enforce_writer_lease(output_path, request.get("writer_lease_id"))
    if operation == "interactive":
        commands = request.get("commands")
        if (
            not isinstance(commands, list)
            or not 1 <= len(commands) <= 2000
            or any(not isinstance(item, str) or not item or len(item) > 8192 for item in commands)
        ):
            raise DenboxError("commands must contain 1-2000 non-empty strings no larger than 8192 characters")
    else:
        prompt = request.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt.encode("utf-8")) > 256 * 1024:
            raise DenboxError("prompt must be non-empty and no larger than 256 KiB")
        model = request.get("model")
        if not isinstance(model, str) or not model or len(model) > 200:
            raise DenboxError("prompt-based Pencil edits require an explicit current model")
    timeout = int(request.get("timeout", 600 if operation == "interactive" else 1200))
    if not 1 <= timeout <= 1800:
        raise DenboxError("timeout must be 1-1800 seconds")
    return await start_durable_action_job(
        action_kind="design",
        request={**request, "timeout": timeout},
        cwd=base,
        project=project,
        name=f"Pencil {operation}: {output_path.name}",
    )


async def oracle_browser_catalog() -> dict[str, Any]:
    version_result = (
        await execute([str(ORACLE_BINARY), "--version"], timeout=30)
        if ORACLE_BINARY.is_file() and os.access(ORACLE_BINARY, os.X_OK)
        else {"exit_code": 1, "stdout": "", "stderr": "Oracle is not installed"}
    )
    profile_initialized = (
        ORACLE_PROFILE.is_dir()
        and (ORACLE_PROFILE / "Local State").is_file()
        and (ORACLE_PROFILE / "Default").is_dir()
    )
    running_agent_jobs = [
        item
        for item in await jobs_list("agent")
        if item.get("running")
    ]
    running_oracle_jobs = [
        item
        for item in running_agent_jobs
        if item.get("runner") == "oracle-browser"
    ]
    version = version_result.get("stdout", "").strip()
    healthy = (
        version_result.get("exit_code") == 0
        and version == "0.18.0"
        and ORACLE_AGENT_RUNNER.is_file()
        and os.access(ORACLE_AGENT_RUNNER, os.X_OK)
    )
    result = {
        "runner": "oracle-browser",
        "healthy": healthy,
        "browser_only": True,
        "version": version or None,
        "required_version": "0.18.0",
        "binary": str(ORACLE_BINARY),
        "runner_command": str(ORACLE_AGENT_RUNNER),
        "profile_path": str(ORACLE_PROFILE),
        "profile_initialized": profile_initialized,
        "authentication_status": (
            "profile_present_unverified"
            if profile_initialized
            else "one_time_login_required"
        ),
        "model_discovery": (
            "select verifies the requested alias against the live ChatGPT picker; "
            "current explicitly preserves the active picker state and does not claim an exact model"
        ),
        "model_strategy": ["select", "current"],
        "reasoning_efforts": list(ORACLE_EFFORT_MAP),
        "reasoning_effort_mapping": ORACLE_EFFORT_MAP,
        "max_concurrent": ORACLE_BROWSER_MAX_CONCURRENT,
        "running_count": len(running_oracle_jobs),
        "running_agent_count_total": len(running_agent_jobs),
        "available_slots": min(
            max(0, ORACLE_BROWSER_MAX_CONCURRENT - len(running_oracle_jobs)),
            max(0, MAX_ACTIVE_AGENTS - len(running_agent_jobs)),
        ),
        "requires_files": True,
        "requires_explicit_approval": True,
        "api_fallback": False,
    }
    result["catalog_sha256"] = canonical_json_sha256(result)
    return result


def oracle_file_manifest(
    values: Any,
    *,
    cwd: Path,
    allowed_root: Path,
) -> list[dict[str, Any]]:
    if (
        not isinstance(values, list)
        or not 1 <= len(values) <= 64
        or any(not isinstance(item, str) or not item or len(item) > 4096 for item in values)
    ):
        raise DenboxError("Oracle requires 1-64 exact file paths")
    manifest: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for value in values:
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        path = _resolve_structured_path(
            str(candidate), must_exist=True, directory=False
        )
        if not path.is_relative_to(allowed_root):
            raise DenboxError(
                "Oracle files must remain inside the registered project checkout or validated linked worktree"
            )
        if path in seen:
            raise DenboxError("Oracle file paths must be unique")
        seen.add(path)
        size = path.stat().st_size
        if size > 1024 * 1024:
            raise DenboxError("Oracle files must be no larger than 1 MiB each")
        manifest.append({"path": str(path), "bytes": size, "sha256": sha256_file(path)})
    return manifest


async def action_agent_catalog(request: dict[str, Any]) -> dict[str, Any]:
    prune_agent_approvals()
    runner = request.get("runner")
    if runner == "oracle-browser":
        if request.get("provider") is not None or request.get("query") is not None:
            raise DenboxError("provider and query apply only to the OpenCodex catalog")
        return await oracle_browser_catalog()
    if runner not in {None, "opencodex"}:
        raise DenboxError("runner must be opencodex or oracle-browser")
    provider = request.get("provider")
    query = request.get("query")
    if provider is not None and (not isinstance(provider, str) or not SAFE_NAME.fullmatch(provider)):
        raise DenboxError("provider is invalid")
    if query is not None and (not isinstance(query, str) or not query or len(query) > 200):
        raise DenboxError("query must be non-empty and at most 200 characters")
    try:
        limit = int(request.get("limit", 500))
    except (TypeError, ValueError) as error:
        raise DenboxError("limit must be an integer") from error
    return await opencodex_catalog(provider_filter=provider, query=query, limit=limit)


async def action_agent_prepare(request: dict[str, Any]) -> dict[str, Any]:
    prune_agent_approvals()
    project = request.get("project")
    if not isinstance(project, str):
        raise DenboxError("project is required")
    registry = load_registry()
    project_data = get_project(project, registry)
    cwd_value = request.get("cwd") or project_data["path"]
    cwd = resolve_owner_path(cwd_value, must_exist=True, directory=True, allow_secret=True)
    prompt = request.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt.encode("utf-8")) > 1024 * 1024:
        raise DenboxError("prompt must be non-empty and no larger than 1 MiB")
    sandbox, codex_sandbox = resolve_agent_sandbox(request.get("sandbox"))
    runner = validate_action(request.get("runner"), {"native-codex", "opencodex", "oracle-browser"})
    model = request.get("model")
    if not isinstance(model, str) or not model or len(model) > 200:
        raise DenboxError("model is invalid")
    reasoning_effort = request.get("reasoning_effort")
    if reasoning_effort is not None:
        reasoning_effort = validate_action(
            reasoning_effort, {"low", "medium", "high", "xhigh", "max", "ultra"})
    role = validate_action(request.get("role", "review"), {"read", "review", "test", "writer"})
    lease = (
        enforce_writer_lease(cwd, request.get("writer_lease_id"))
        if role == "writer"
        else None
    )
    name = request.get("name") or f"{runner} {project}"
    if not isinstance(name, str) or not name.strip() or len(name) > 120:
        raise DenboxError("agent name must be non-empty and at most 120 characters")
    catalog_sha256 = None
    oracle_manifest: list[dict[str, Any]] | None = None
    oracle_allowed_root: Path | None = None
    oracle_thinking_time = None
    model_strategy = None
    if runner == "opencodex":
        if "/" not in model:
            raise DenboxError("OpenCodex models must use the current provider/model ID from agent_catalog")
        provider, _model_name = model.split("/", 1)
        catalog = await opencodex_catalog(provider_filter=provider, query=model, limit=1000)
        model_entry = next(
            (item for item in catalog.get("models") or [] if item.get("id") == model),
            None,
        )
        if model_entry is None:
            raise DenboxError("model is not present in the current OpenCodex catalog")
        if reasoning_effort is not None and reasoning_effort not in model_entry.get("reasoning_efforts", []):
            raise DenboxError("reasoning_effort is not supported by the selected OpenCodex model")
        catalog_sha256 = catalog.get("catalog_sha256")
    elif runner == "oracle-browser":
        if sandbox != "read-only" or role not in {"read", "review"}:
            raise DenboxError("Oracle browser runs are read-only and support read or review roles")
        if reasoning_effort not in ORACLE_EFFORT_MAP:
            raise DenboxError(
                "Oracle reasoning_effort must be low, medium, high, xhigh, or max"
            )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", model):
            raise DenboxError("Oracle model alias is invalid")
        model_strategy = validate_action(
            request.get("model_strategy", "select"), {"select", "current"}
        )
        project_root = resolve_owner_path(
            project_data["path"], must_exist=True, directory=True, allow_secret=True
        )
        if cwd == project_root or cwd.is_relative_to(project_root):
            oracle_allowed_root = project_root
        else:
            oracle_context = await registered_git_context(
                project,
                cwd,
                repository_filter=request.get("repository"),
                registry=registry,
            )
            oracle_allowed_root = oracle_context["effective_path"]
        oracle_manifest = oracle_file_manifest(
            request.get("files"),
            cwd=cwd,
            allowed_root=oracle_allowed_root,
        )
        oracle_thinking_time = ORACLE_EFFORT_MAP[reasoning_effort]
        oracle_catalog = await oracle_browser_catalog()
        if oracle_catalog.get("healthy") is not True:
            raise DenboxError("Oracle browser runner is unavailable or not at version 0.18.0")
        if oracle_catalog.get("profile_initialized") is not True:
            raise DenboxError("Oracle requires the one-time dedicated browser-profile login")
        catalog_sha256 = oracle_catalog.get("catalog_sha256")
    elif request.get("files") is not None or request.get("model_strategy") is not None:
        raise DenboxError("files and model_strategy apply only to Oracle browser runs")
    approval_id = uuid.uuid4().hex[:12]
    metadata_path, prompt_path = agent_approval_paths(approval_id)
    metadata_path.parent.mkdir(parents=True, mode=0o700)
    created_at = datetime.now(UTC)
    metadata = {
        "approval_id": approval_id,
        "created_at": created_at.isoformat(),
        "expires_at": (created_at + timedelta(minutes=AGENT_APPROVAL_TTL_MINUTES)).isoformat(),
        "project": project,
        "cwd": str(cwd),
        "runner": runner,
        "model": model,
        "reasoning_effort": reasoning_effort,
        "sandbox": sandbox,
        "codex_sandbox": codex_sandbox,
        "role": role,
        "name": name,
        "writer_lease_id": lease.get("lease_id") if lease else None,
        "prompt_sha256": sha256_bytes(prompt.encode("utf-8")),
        "prompt_bytes": len(prompt.encode("utf-8")),
        "files": oracle_manifest,
        "oracle_allowed_root": str(oracle_allowed_root) if oracle_allowed_root is not None else None,
        "file_count": len(oracle_manifest or []),
        "file_manifest_sha256": canonical_json_sha256(oracle_manifest or []),
        "model_strategy": model_strategy,
        "oracle_thinking_time": oracle_thinking_time,
        "catalog_sha256": catalog_sha256,
        "consumed": False,
        "policy": "one-time exact launch; no nested delegation; Oracle is browser-only and read-only",
    }
    atomic_write_text(prompt_path, prompt, 0o600)
    atomic_write_json(metadata_path, metadata)
    return {
        **metadata,
        "prepared_only": True,
        "agent_launched": False,
        "next_step": f"Show this plan to the owner. Launch only after the owner explicitly approves ID {approval_id}.",
    }


async def action_agent_start(request: dict[str, Any]) -> dict[str, Any]:
    if request.get("approved") is not True:
        raise DenboxError("agent_start requires approved=true after explicit approval of the exact approval_id")
    approval_id = validate_name(request.get("approval_id"), "approval_id")
    metadata_path, prompt_path, approval = agent_approval(approval_id)
    if approval.get("consumed") is True:
        raise DenboxError("agent approval has already been consumed")
    expires_at = parse_utc(approval.get("expires_at"))
    if expires_at is None or expires_at <= datetime.now(UTC):
        raise DenboxError("agent approval has expired; prepare a new exact launch")
    if not prompt_path.is_file():
        raise DenboxError("agent approval prompt is unavailable")
    prompt = prompt_path.read_text(encoding="utf-8")
    if sha256_bytes(prompt.encode("utf-8")) != approval.get("prompt_sha256"):
        raise DenboxError("agent approval prompt hash mismatch")
    runner = approval.get("runner")
    model = approval.get("model")
    reasoning_effort = approval.get("reasoning_effort")
    if runner not in {"native-codex", "opencodex", "oracle-browser"} or not isinstance(model, str):
        raise DenboxError("agent approval is malformed")
    if reasoning_effort is not None and reasoning_effort not in {
        "low", "medium", "high", "xhigh", "max", "ultra"
    }:
        raise DenboxError("agent approval reasoning_effort is malformed")
    if approval.get("role") == "writer":
        enforce_writer_lease(Path(approval["cwd"]), approval.get("writer_lease_id"))
    if runner == "oracle-browser":
        if approval.get("role") not in {"read", "review"}:
            raise DenboxError("Oracle approval role is malformed")
        oracle_thinking_time = approval.get("oracle_thinking_time")
        model_strategy = approval.get("model_strategy")
        if oracle_thinking_time not in set(ORACLE_EFFORT_MAP.values()):
            raise DenboxError("Oracle approval thinking level is malformed")
        if model_strategy not in {"select", "current"}:
            raise DenboxError("Oracle approval model strategy is malformed")
        file_manifest = approval.get("files")
        if not isinstance(file_manifest, list) or not file_manifest:
            raise DenboxError("Oracle approval file manifest is unavailable")
        for item in file_manifest:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                raise DenboxError("Oracle approval file manifest is malformed")
            path = _resolve_structured_path(
                item["path"], must_exist=True, directory=False
            )
            if path.stat().st_size != item.get("bytes") or sha256_file(path) != item.get("sha256"):
                raise DenboxError(
                    "An approved Oracle file changed; prepare a new exact launch"
                )
        oracle_catalog = await oracle_browser_catalog()
        if oracle_catalog.get("healthy") is not True:
            raise DenboxError("Oracle browser runner is unavailable or not at version 0.18.0")
        if oracle_catalog.get("profile_initialized") is not True:
            raise DenboxError("Oracle requires the one-time dedicated browser-profile login")
        result_token = "__DENBOX_ORACLE_RESULT__"
        argv = [
            str(ORACLE_AGENT_RUNNER),
            "--model",
            model,
            "--thinking-time",
            oracle_thinking_time,
            "--model-strategy",
            model_strategy,
            "--max-concurrent-tabs",
            str(ORACLE_BROWSER_MAX_CONCURRENT),
            "--slug",
            f"denbox-{approval_id}",
            "--result",
            result_token,
        ]
        for item in file_manifest:
            argv.extend(["--file", item["path"]])
        approval_record = await _require_gated_approval(
            request,
            "agent_start",
            guardrail_message="agent_start requires approved=true after explicit approval of the exact approval_id",
            asserted=True,
            project=approval.get("project") if isinstance(approval.get("project"), str) else None,
        )
        approval.update({"consumed": True, "consumed_at": utc_now(), "launch_state": "starting"})
        atomic_write_json(metadata_path, approval)
        policy_prefix = (
            "Denbox Oracle policy: provide independent analysis of only the supplied prompt and files. "
            "This is a browser-only, read-only review. Do not claim live repository or tool access, "
            "do not request credentials, and do not delegate to another model.\n\n"
        )
        try:
            job = await start_job(
                argv=argv,
                cwd=Path(approval["cwd"]),
                project=approval["project"],
                name=approval["name"],
                job_type="agent",
                extra={
                    "runner": runner,
                    "model": model,
                    "reasoning_effort": reasoning_effort,
                    "model_strategy": model_strategy,
                    "oracle_thinking_time": oracle_thinking_time,
                    "oracle_browser_only": True,
                    "file_count": len(file_manifest),
                    "file_manifest_sha256": approval.get("file_manifest_sha256"),
                    "approval_id": approval_id,
                    "sandbox": "read-only",
                    "requested_sandbox": "read-only",
                    "writer_lease_id": None,
                    "launch_approval": approval_record,
                },
                result_token=result_token,
                result_filename="oracle-result.md",
                input_text=policy_prefix + prompt,
                role=approval["role"],
            )
        except Exception as error:
            approval.update({"launch_state": "failed", "launch_error_type": type(error).__name__})
            atomic_write_json(metadata_path, approval)
            prompt_path.unlink(missing_ok=True)
            raise
        approval.update({"launch_state": "started", "job_id": job["job_id"]})
        atomic_write_json(metadata_path, approval)
        prompt_path.unlink(missing_ok=True)
        return {**job_public_summary(job), "approval": approval_record}
    codex = shutil.which("codex", path=command_environment()["PATH"])
    if codex is None:
        raise DenboxError("Codex CLI is unavailable")
    proxy_port = None
    if runner == "opencodex":
        opencodex = shutil.which("opencodex", path=command_environment()["PATH"])
        ensured = await execute([opencodex, "ensure"], timeout=120) if opencodex else {"exit_code": 1, "stderr": "OpenCodex unavailable"}
        if ensured.get("exit_code") != 0:
            raise DenboxError(ensured.get("stderr") or "OpenCodex could not be prepared")
        provider = model.split("/", 1)[0]
        catalog = await opencodex_catalog(provider_filter=provider, query=model, limit=1000)
        model_entry = next(
            (item for item in catalog.get("models") or [] if item.get("id") == model),
            None,
        )
        if not catalog.get("healthy") or model_entry is None:
            raise DenboxError("approved model is no longer available in the live OpenCodex catalog")
        if reasoning_effort is not None and reasoning_effort not in model_entry.get("reasoning_efforts", []):
            raise DenboxError("approved reasoning_effort is no longer available for the OpenCodex model")
        proxy = catalog.get("proxy") or {}
        proxy_port = proxy.get("port")
        if proxy.get("running") is not True or not isinstance(proxy_port, int) or not 1 <= proxy_port <= 65535:
            raise DenboxError("OpenCodex proxy is not available on a valid loopback port")
    result_token = "__DENBOX_RESULT__"
    argv = [codex, "exec", "--ignore-user-config"]
    if runner == "opencodex":
        argv.extend(
            [
                "-c",
                'model_provider="opencodex"',
                "-c",
                'model_providers.opencodex.name="OpenCodex Proxy"',
                "-c",
                f'model_providers.opencodex.base_url="http://127.0.0.1:{proxy_port}/v1"',
                "-c",
                'model_providers.opencodex.wire_api="responses"',
                "-c",
                "model_providers.opencodex.requires_openai_auth=true",
            ]
        )
    if reasoning_effort is not None:
        argv.extend(["-c", f'model_reasoning_effort="{reasoning_effort}"'])
    argv.extend(
        [
            "--ephemeral",
            "--skip-git-repo-check",
            "-s",
            approval["codex_sandbox"],
            "-m",
            model,
            "-C",
            approval["cwd"],
            "-o",
            result_token,
            "-",
        ]
    )
    approval_record = await _require_gated_approval(
        request,
        "agent_start",
        guardrail_message="agent_start requires approved=true after explicit approval of the exact approval_id",
        asserted=True,
        project=approval.get("project") if isinstance(approval.get("project"), str) else None,
    )
    approval.update({"consumed": True, "consumed_at": utc_now(), "launch_state": "starting"})
    atomic_write_json(metadata_path, approval)
    policy_prefix = (
        "Denbox delegation policy: perform only the assigned work. Do not launch subagents, Codex, OpenCodex, "
        "or other model processes. Preserve unrelated state and report exact evidence.\n\n"
    )
    try:
        job = await start_job(
            argv=argv,
            cwd=Path(approval["cwd"]),
            project=approval["project"],
            name=approval["name"],
            job_type="agent",
            extra={
                "runner": runner,
                "model": model,
                "reasoning_effort": reasoning_effort,
                "sandbox": approval["sandbox"],
                "requested_sandbox": approval["sandbox"],
                "codex_sandbox": approval["codex_sandbox"],
                "approval_id": approval_id,
                "isolated_user_config": True,
                "writer_lease_id": approval.get("writer_lease_id"),
                "launch_approval": approval_record,
            },
            result_token=result_token,
            input_text=policy_prefix + prompt,
            role=approval["role"],
            isolated_codex_home=True,
        )
    except Exception as error:
        approval.update({"launch_state": "failed", "launch_error_type": type(error).__name__})
        atomic_write_json(metadata_path, approval)
        prompt_path.unlink(missing_ok=True)
        raise
    approval.update({"launch_state": "started", "job_id": job["job_id"]})
    atomic_write_json(metadata_path, approval)
    prompt_path.unlink(missing_ok=True)
    return {**job_public_summary(job), "approval": approval_record}


async def action_agent_inspect(request: dict[str, Any]) -> dict[str, Any]:
    operation_value = request.get("operation")
    if operation_value is None and request.get("job_id") is not None:
        operation_value = "get"
    if operation_value is None:
        raise DenboxError("operation is required; use list, get, log, or result")
    operation = validate_action(operation_value, {"list", "get", "log", "result"})
    if operation == "list":
        page = await action_job_status(
            {
                "operation": "list",
                "type": "agent",
                "cursor": request.get("cursor", 0),
                "limit": request.get("limit", DEFAULT_HISTORY_LIMIT),
            }
        )
        return {"agents": page.pop("jobs"), **page}
    job_id = validate_name(request.get("job_id"), "job_id")
    _, metadata = job_metadata(job_id)
    if metadata.get("type") != "agent":
        raise DenboxError("agent inspection accepts only agent job IDs")
    stream = "result" if operation == "result" else request.get("stream", "stderr" if operation == "log" else "stdout")
    if operation == "get":
        return job_public_summary(metadata)
    return await action_job_status({"operation": "log", "job_id": job_id, "stream": stream, "cursor": request.get("cursor", 0), "max_bytes": request.get("max_bytes", 256 * 1024)})


async def action_agent_cancel(request: dict[str, Any]) -> dict[str, Any]:
    job_id = validate_name(request.get("job_id"), "job_id")
    _, metadata = job_metadata(job_id)
    if metadata.get("type") != "agent":
        raise DenboxError("agent cancellation accepts only agent job IDs")
    return await action_job_control({"operation": "cancel", "job_id": job_id})


async def action_agent_control(request: dict[str, Any]) -> dict[str, Any]:
    """Compatibility route for cached pre-alpha.8 clients; not publicly advertised."""
    operation_value = request.get("operation")
    if operation_value is None and request.get("job_id") is not None:
        operation_value = "get"
    if operation_value is None:
        raise DenboxError("operation is required; use list, get, log, result, or cancel")
    if operation_value == "cancel":
        return await action_agent_cancel(request)
    return await action_agent_inspect({**request, "operation": operation_value})


ACTIONS = {
    "overview": action_overview,
    "project_open": action_project_open,
    "writer_lease": action_writer_lease,
    "files_inspect": action_files_inspect,
    "files_mutate": action_files_mutate,
    "artifact_present": action_artifact_present,
    "preview_open": action_preview_open,
    "preview_card_open": action_preview_card_open,
    "terminal_start": action_terminal_start,
    "terminal_control": action_terminal_control,
    "shell_exec": action_shell_exec,
    "job_status": action_job_status,
    "job_control": action_job_control,
    "git_inspect": action_git_inspect,
    "git_change": action_git_change,
    "browser_inspect": action_browser_inspect,
    "browser_act": action_browser_act,
    "design_inspect": action_design_inspect,
    "design_edit": action_design_edit,
    "agent_catalog": action_agent_catalog,
    "agent_prepare": action_agent_prepare,
    "agent_start": action_agent_start,
    "agent_inspect": action_agent_inspect,
    "agent_cancel": action_agent_cancel,
    "agent_control": action_agent_control,
    "operation_status": action_operation_status,
    "maintenance_inspect": action_maintenance_inspect,
    "maintenance_apply": action_maintenance_apply,
}


async def dispatch(request: dict[str, Any]) -> dict[str, Any]:
    action = request.get("action")
    handler = ACTIONS.get(action)
    if handler is None:
        raise DenboxError(f"unsupported action: {action}")
    if action == "operation_status":
        payload = await handler(request)
        return {"ok": True, "action": action, "payload": payload}

    directory, metadata, replay = begin_operation(request)
    if replay:
        return {
            "ok": True,
            "action": action,
            "payload": {
                "idempotent_replay": True,
                "operation_receipt": operation_public(metadata),
                "result_summary": metadata.get("result_summary"),
            },
        }

    metadata = update_operation(directory, metadata, "running")
    try:
        payload = await handler(request)
    except Exception as error:
        message = str(error)
        update_operation(
            directory,
            metadata,
            "failed",
            error_type=type(error).__name__,
            error_summary=operation_error_summary(message),
            error_sha256=sha256_bytes(message.encode("utf-8", errors="replace")),
        )
        maybe_prune_operations()
        raise
    metadata = update_operation(directory, metadata, "completed", result_summary=operation_result_summary(payload))
    maybe_prune_operations()
    payload = {**payload, "operation_receipt": operation_public(metadata)}
    return {"ok": True, "action": action, "payload": payload}


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        if peer_uid(writer) not in ALLOWED_UIDS:
            raise DenboxError("caller identity is not allowed")
        raw = await reader.readline()
        if not raw or len(raw) > MAX_REQUEST:
            raise DenboxError("request is empty or too large")
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise DenboxError("request must be an object")
        response = await dispatch(request)
    except (DenboxError, OSError, ValueError, json.JSONDecodeError, asyncio.TimeoutError) as error:
        response = {"ok": False, "error": str(error)}
    except Exception as error:
        response = {
            "ok": False,
            "error": "owner daemon internal error",
            "error_type": type(error).__name__,
        }
    try:
        writer.write(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")
        await writer.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (BrokenPipeError, ConnectionResetError):
            pass


async def serve() -> None:
    ensure_state()
    reconcile_interrupted_operations()
    operation_store.rebuild_index(OPERATIONS, projector=operation_public)
    OWNER_SOCKET.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    OWNER_SOCKET.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(
        handle,
        path=str(OWNER_SOCKET),
        limit=MAX_REQUEST + 1,
    )
    os.chmod(OWNER_SOCKET, 0o660)
    async with server:
        await server.serve_forever()


def main() -> None:
    asyncio.run(serve())


if __name__ == "__main__":
    main()
