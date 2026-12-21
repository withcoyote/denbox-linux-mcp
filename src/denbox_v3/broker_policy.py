"""Root-controlled authorization policy and grants for the admin broker.

The broker runs as root and must not treat caller-supplied booleans (such as
``approved``) or Unix-socket group membership as authority. Privileged actions
require an independent root-owned policy decision: absent a root policy file,
built-in defaults require a root-minted grant. A trusted host owner can opt
into broader access explicitly by writing the root-owned policy file
(``default_mode: allow`` or per-action ``allow``). Grants are single-use or
bounded-use files stored in a root-owned, private directory; anything
unreadable, malformed, untrusted or expired fails closed.

A grant that passes validation is consumed and durably recorded before the
action executes. Failed actions do not restore grant uses; retrying a failed
privileged action requires a fresh root-minted grant (and, on the owner side,
a fresh idempotency key because the prior failed receipt remains bound).
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

POLICY_PATH = Path(os.environ.get("DENBOX_BROKER_POLICY", "/etc/denbox/broker-policy.yaml"))
GRANTS_DIR = Path(os.environ.get("DENBOX_BROKER_GRANTS_DIR", "/var/lib/denbox/grants"))
SCHEMA_VERSION = 1
GRANT_SCHEMA = "denbox.broker-grant.v1"
GRANT_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")
MODES = frozenset({"allow", "grant", "deny"})
PRIVILEGED_ACTIONS = frozenset(
    {
        "backup_verify",
        "service_action",
        "daemon_reload",
        "package_install",
        "package_upgrade",
        "write_config",
        "release_install",
        "release_rollback",
    }
)
SAFE_WRITE_MODES = frozenset({0o644, 0o640, 0o600, 0o755})
DEFAULT_WRITE_ROOTS = ("/etc/systemd/system", "/etc/tinyproxy")
DEFAULT_WRITE_MODES = tuple(sorted(SAFE_WRITE_MODES))
DEFAULT_ACTION_MODE = "grant"
DEFAULT_ACTION_MODES = {action: DEFAULT_ACTION_MODE for action in sorted(PRIVILEGED_ACTIONS)}
GRANT_CONSTRAINT_FIELDS = frozenset(
    {
        "service",
        "verb",
        "packages",
        "path",
        "commit",
        "target_commit",
        "expected_current",
        "running_build",
    }
)
GRANT_FIELDS = frozenset(
    {
        "schema",
        "grant_id",
        "action",
        "constraints",
        "issued_at",
        "expires_at",
        "max_uses",
        "used",
        "used_at",
    }
)
POLICY_FIELDS = frozenset({"schema_version", "default_mode", "actions", "write_config"})
WRITE_CONFIG_FIELDS = frozenset({"roots", "modes"})
MAX_POLICY_BYTES = 256 * 1024
MAX_GRANT_BYTES = 64 * 1024
MAX_GRANT_USES = 10_000


def _trusted_uid() -> int:
    if os.geteuid() == 0:
        return 0
    raw = os.environ.get("DENBOX_BROKER_TRUSTED_UID")
    if raw is None:
        return 0
    try:
        value = int(raw)
    except ValueError:
        return 0
    return value if value >= 0 else 0


TRUSTED_UID = _trusted_uid()


class PolicyError(ValueError):
    pass


class GrantError(ValueError):
    pass


def _read_fd_bounded(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit + 1
    while remaining > 0:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if len(data) > limit:
        raise ValueError("file exceeds size limit")
    return data


def _parse_document(raw: bytes, suffix: str, label: str, error_cls: type[Exception]) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise error_cls(f"{label} is not valid UTF-8") from error
    if not text.strip():
        raise error_cls(f"{label} is empty")
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None
        if yaml is not None:
            try:
                return yaml.safe_load(text)
            except Exception as error:  # noqa: BLE001 - YAML parser errors vary
                raise error_cls(f"{label} is not valid YAML") from error
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        if suffix in {".yaml", ".yml"}:
            raise error_cls(
                f"{label} is not valid JSON and PyYAML is unavailable in this interpreter"
            ) from error
        raise error_cls(f"{label} is not valid JSON") from error


def _open_trusted_file(
    path: Path,
    *,
    error_cls: type[Exception],
    label: str,
    max_bytes: int,
    require_private: bool = False,
) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise error_cls(f"{label} may not be a symbolic link") from error
        raise error_cls(f"{label} could not be opened safely: {type(error).__name__}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise error_cls(f"{label} must be a regular file")
        if info.st_uid != TRUSTED_UID:
            raise error_cls(f"{label} must be owned by uid {TRUSTED_UID}")
        forbidden = 0o077 if require_private else 0o022
        if info.st_mode & forbidden:
            requirement = (
                "private (no group or other permissions)"
                if require_private
                else "not group- or world-writable"
            )
            raise error_cls(f"{label} must be {requirement}")
        if info.st_size > max_bytes:
            raise error_cls(f"{label} exceeds the size limit")
    except Exception:
        os.close(fd)
        raise
    return fd, info


@dataclass(frozen=True)
class BrokerPolicy:
    source: str
    sha256: str
    default_mode: str
    action_modes: dict[str, str]
    write_roots: tuple[Path, ...]
    write_modes: frozenset[int]
    schema_version: int = SCHEMA_VERSION

    def mode_for(self, action: str) -> str:
        return self.action_modes.get(action, self.default_mode)


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
    decision: str
    mode: str
    action: str
    policy_sha256: str | None = None
    grant_id: str | None = None


def _validated_policy_root(value: Any) -> Path:
    if not isinstance(value, str) or not value or "\0" in value or len(value) > 4096:
        raise PolicyError("policy write_config roots must be absolute directory paths")
    raw_parts = value.split("/")
    if raw_parts[0] != "" or any(part in {"", ".", ".."} for part in raw_parts[1:]):
        raise PolicyError("policy write_config roots must be normalized absolute paths")
    return Path(value)


def _build_policy(document: Any, *, source: str, sha256: str) -> BrokerPolicy:
    if not isinstance(document, dict):
        raise PolicyError("policy root must be a mapping")
    unknown = set(document) - POLICY_FIELDS
    if unknown:
        raise PolicyError(f"policy contains unknown keys: {', '.join(sorted(map(str, unknown)))}")
    schema = document.get("schema_version")
    if type(schema) is not int or schema != SCHEMA_VERSION:
        raise PolicyError("policy schema_version must be 1")
    default_mode = document.get("default_mode", DEFAULT_ACTION_MODE)
    if not isinstance(default_mode, str) or default_mode not in MODES:
        raise PolicyError("policy default_mode must be allow, grant, or deny")
    actions_raw = document.get("actions", {})
    if not isinstance(actions_raw, dict):
        raise PolicyError("policy actions must be a mapping")
    configured_actions: dict[str, str] = {}
    for key, value in actions_raw.items():
        if not isinstance(key, str) or key not in PRIVILEGED_ACTIONS:
            raise PolicyError(f"policy actions contains an unknown action: {key!r}")
        if not isinstance(value, str) or value not in MODES:
            raise PolicyError(f"policy mode for {key} must be allow, grant, or deny")
        configured_actions[key] = value
    action_modes = {
        action: configured_actions.get(action, default_mode)
        for action in sorted(PRIVILEGED_ACTIONS)
    }
    write_roots = tuple(Path(value) for value in DEFAULT_WRITE_ROOTS)
    write_modes = frozenset(SAFE_WRITE_MODES)
    write_raw = document.get("write_config", {})
    if write_raw is None:
        write_raw = {}
    if not isinstance(write_raw, dict):
        raise PolicyError("policy write_config must be a mapping")
    unknown_write = set(write_raw) - WRITE_CONFIG_FIELDS
    if unknown_write:
        raise PolicyError(
            "policy write_config contains unknown keys: "
            + ", ".join(sorted(map(str, unknown_write)))
        )
    if "roots" in write_raw:
        roots_raw = write_raw["roots"]
        if not isinstance(roots_raw, list) or not 1 <= len(roots_raw) <= 32:
            raise PolicyError("policy write_config roots must contain 1-32 absolute directories")
        parsed_roots: list[Path] = []
        for value in roots_raw:
            root = _validated_policy_root(value)
            if root not in parsed_roots:
                parsed_roots.append(root)
        write_roots = tuple(parsed_roots)
    if "modes" in write_raw:
        modes_raw = write_raw["modes"]
        if not isinstance(modes_raw, list) or not 1 <= len(modes_raw) <= len(SAFE_WRITE_MODES):
            raise PolicyError("policy write_config modes must be a non-empty list of safe modes")
        parsed_modes: set[int] = set()
        for value in modes_raw:
            if type(value) is not int or value not in SAFE_WRITE_MODES:
                raise PolicyError(
                    "policy write_config modes must be a subset of 0644, 0640, 0600, 0755"
                )
            parsed_modes.add(value)
        write_modes = frozenset(parsed_modes)
    return BrokerPolicy(
        source=source,
        sha256=sha256,
        default_mode=default_mode,
        action_modes=action_modes,
        write_roots=write_roots,
        write_modes=write_modes,
    )


def _default_policy() -> BrokerPolicy:
    document = {"schema_version": SCHEMA_VERSION, "default_mode": DEFAULT_ACTION_MODE}
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _build_policy(
        document,
        source="default",
        sha256=hashlib.sha256(canonical).hexdigest(),
    )


def load_policy(path: Path | None = None) -> BrokerPolicy:
    target = POLICY_PATH if path is None else path
    try:
        target.lstat()
    except FileNotFoundError:
        return _default_policy()
    except OSError as error:
        raise PolicyError(f"policy file is unavailable: {type(error).__name__}") from error
    fd, info = _open_trusted_file(
        target,
        error_cls=PolicyError,
        label="policy file",
        max_bytes=MAX_POLICY_BYTES,
    )
    try:
        raw = _read_fd_bounded(fd, MAX_POLICY_BYTES)
    except (OSError, ValueError) as error:
        raise PolicyError("policy file could not be read") from error
    finally:
        os.close(fd)
    document = _parse_document(raw, target.suffix.lower(), "policy file", PolicyError)
    return _build_policy(
        document,
        source=str(target),
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def describe_policy() -> dict[str, Any]:
    try:
        policy = load_policy()
    except PolicyError as error:
        return {
            "source": str(POLICY_PATH),
            "status": "invalid",
            "error": str(error),
            "sha256": None,
            "default_mode": "deny",
            "action_modes": {action: "deny" for action in sorted(PRIVILEGED_ACTIONS)},
            "write_roots": [],
            "write_modes": [],
        }
    return {
        "source": policy.source,
        "status": "default" if policy.source == "default" else "loaded",
        "error": None,
        "sha256": policy.sha256,
        "default_mode": policy.default_mode,
        "action_modes": dict(policy.action_modes),
        "write_roots": [str(root) for root in policy.write_roots],
        "write_modes": [oct(mode) for mode in sorted(policy.write_modes)],
    }


def _parse_timestamp(value: Any, label: str, error_cls: type[Exception]) -> datetime:
    if not isinstance(value, str) or not value:
        raise error_cls(f"{label} must be an ISO-8601 timestamp with a timezone")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as error:
        raise error_cls(f"{label} must be an ISO-8601 timestamp with a timezone") from error
    if parsed.tzinfo is None:
        raise error_cls(f"{label} must include a timezone")
    return parsed.astimezone(UTC)


def _validate_grant_document(
    document: Any,
    *,
    expected_grant_id: str | None = None,
) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise GrantError("grant record must be a JSON object")
    unknown = set(document) - GRANT_FIELDS
    if unknown:
        raise GrantError(f"grant record contains unknown keys: {', '.join(sorted(map(str, unknown)))}")
    if document.get("schema") != GRANT_SCHEMA:
        raise GrantError(f"grant schema must be {GRANT_SCHEMA}")
    grant_id = document.get("grant_id")
    if not isinstance(grant_id, str) or not GRANT_ID_PATTERN.fullmatch(grant_id):
        raise GrantError("grant_id is invalid")
    if expected_grant_id is not None and grant_id != expected_grant_id:
        raise GrantError("grant_id does not match its record path")
    action = document.get("action")
    if not isinstance(action, str) or action not in PRIVILEGED_ACTIONS:
        raise GrantError("grant action is not a privileged broker action")
    constraints = document.get("constraints", {})
    if constraints is None:
        constraints = {}
    if not isinstance(constraints, dict):
        raise GrantError("grant constraints must be an object")
    unknown_constraints = set(constraints) - GRANT_CONSTRAINT_FIELDS
    if unknown_constraints:
        raise GrantError(
            "grant constraints contain unknown fields: "
            + ", ".join(sorted(map(str, unknown_constraints)))
        )
    if "issued_at" in document and document["issued_at"] is not None:
        _parse_timestamp(document["issued_at"], "grant issued_at", GrantError)
    if "expires_at" in document and document["expires_at"] is not None:
        _parse_timestamp(document["expires_at"], "grant expires_at", GrantError)
    max_uses = document.get("max_uses", 1)
    if type(max_uses) is not int or not 1 <= max_uses <= MAX_GRANT_USES:
        raise GrantError(f"grant max_uses must be an integer between 1 and {MAX_GRANT_USES}")
    used = document.get("used", 0)
    if type(used) is not int or not 0 <= used <= max_uses:
        raise GrantError("grant used count must be an integer between 0 and max_uses")
    if "used_at" in document and document["used_at"] is not None:
        _parse_timestamp(document["used_at"], "grant used_at", GrantError)
    normalized: dict[str, Any] = {
        "schema": GRANT_SCHEMA,
        "grant_id": grant_id,
        "action": action,
        "constraints": constraints,
        "max_uses": max_uses,
        "used": used,
    }
    for key in ("issued_at", "expires_at", "used_at"):
        if document.get(key) is not None:
            normalized[key] = document[key]
    return normalized


def _grants_root(grants_dir: Path | None = None) -> Path:
    root = GRANTS_DIR if grants_dir is None else grants_dir
    try:
        info = root.lstat()
    except FileNotFoundError as error:
        raise GrantError("root grant store is not provisioned") from error
    except OSError as error:
        raise GrantError(f"root grant store is unavailable: {type(error).__name__}") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise GrantError("root grant store is not a real directory")
    if info.st_uid != TRUSTED_UID:
        raise GrantError(f"root grant store must be owned by uid {TRUSTED_UID}")
    if info.st_mode & 0o077:
        raise GrantError("root grant store must be private (0700)")
    return root


def _grant_constraints_match(constraints: dict[str, Any], request: dict[str, Any]) -> str | None:
    for key, expected in constraints.items():
        if key not in request:
            return f"grant requires {key} constraint to be present"
        if json.dumps(request[key], sort_keys=True, separators=(",", ":")) != json.dumps(
            expected, sort_keys=True, separators=(",", ":")
        ):
            return f"grant {key} constraint does not match the request"
    return None


def mint_grant(
    record: dict[str, Any],
    *,
    grants_dir: Path | None = None,
    create_root: bool = True,
) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise GrantError("grant record must be a JSON object")
    document = dict(record)
    document.setdefault("schema", GRANT_SCHEMA)
    if "used" not in document:
        document["used"] = 0
    if "issued_at" not in document:
        document["issued_at"] = datetime.now(UTC).isoformat()
    normalized = _validate_grant_document(document)
    root = GRANTS_DIR if grants_dir is None else grants_dir
    try:
        info = root.lstat()
    except FileNotFoundError:
        if not create_root:
            raise GrantError("root grant store is not provisioned") from None
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(root, 0o700)
        info = root.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise GrantError("root grant store is not a real directory")
    if info.st_uid != TRUSTED_UID:
        raise GrantError(f"root grant store must be owned by uid {TRUSTED_UID}")
    if info.st_mode & 0o077:
        raise GrantError("root grant store must be private (0700)")
    target = root / f"{normalized['grant_id']}.json"
    try:
        payload = (json.dumps(normalized, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    except (TypeError, ValueError) as error:
        raise GrantError("grant record is not JSON serializable") from error
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError as error:
        raise GrantError("grant already exists; refusing to overwrite") from error
    except OSError as error:
        raise GrantError(f"grant could not be created: {type(error).__name__}") from error
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, payload)
        os.fsync(fd)
    except OSError as error:
        raise GrantError(f"grant could not be written safely: {type(error).__name__}") from error
    finally:
        os.close(fd)
    if not _fsync_directory(root):
        raise GrantError("grant directory could not be durably updated")
    return normalized


def _fsync_directory(path: Path) -> bool:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return False
    try:
        os.fsync(fd)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def _read_grant_file(root: Path, grant_id: str) -> dict[str, Any]:
    target = root / f"{grant_id}.json"
    try:
        target.lstat()
    except FileNotFoundError as error:
        raise GrantError("grant does not exist") from error
    except OSError as error:
        raise GrantError(f"grant is unavailable: {type(error).__name__}") from error
    fd, _info = _open_trusted_file(
        target,
        error_cls=GrantError,
        label="grant file",
        max_bytes=MAX_GRANT_BYTES,
        require_private=True,
    )
    try:
        raw = _read_fd_bounded(fd, MAX_GRANT_BYTES)
    except (OSError, ValueError) as error:
        raise GrantError("grant file could not be read") from error
    finally:
        os.close(fd)
    document = _parse_document(raw, ".json", "grant file", GrantError)
    return _validate_grant_document(document, expected_grant_id=grant_id)


def _write_grant_atomic(root: Path, grant_id: str, document: dict[str, Any]) -> None:
    payload = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=f".{grant_id}.", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, root / f"{grant_id}.json")
    except OSError as error:
        raise GrantError(f"grant consumption could not be recorded: {type(error).__name__}") from error
    finally:
        Path(temporary).unlink(missing_ok=True)
    if not _fsync_directory(root):
        raise GrantError("grant consumption could not be durably recorded")


def consume_grant(
    grant_id: Any,
    action: str,
    request: dict[str, Any],
    *,
    now: datetime | None = None,
    grants_dir: Path | None = None,
) -> dict[str, Any]:
    if not isinstance(grant_id, str) or not GRANT_ID_PATTERN.fullmatch(grant_id):
        raise GrantError("grant_id is invalid")
    if action not in PRIVILEGED_ACTIONS:
        raise GrantError("action is not a privileged broker action")
    root = _grants_root(grants_dir)
    lock_path = root / ".lock"
    try:
        lock_fd = os.open(
            lock_path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError as error:
        raise GrantError(f"grant store lock is unavailable: {type(error).__name__}") from error
    try:
        try:
            os.fchmod(lock_fd, 0o600)
        except OSError:
            pass
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        try:
            document = _read_grant_file(root, grant_id)
            if document["action"] != action:
                raise GrantError("grant action does not match the requested action")
            mismatch = _grant_constraints_match(document["constraints"], request)
            if mismatch is not None:
                raise GrantError(mismatch)
            current = (now or datetime.now(UTC)).astimezone(UTC)
            if "expires_at" in document:
                if current >= _parse_timestamp(document["expires_at"], "grant expires_at", GrantError):
                    raise GrantError("grant is expired")
            if document["used"] >= document["max_uses"]:
                raise GrantError("grant has already been consumed")
            updated = dict(document)
            updated["used"] = document["used"] + 1
            updated["used_at"] = current.isoformat()
            _write_grant_atomic(root, grant_id, updated)
            return updated
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def authorize_privileged_action(
    action: str,
    request: dict[str, Any],
    *,
    now: datetime | None = None,
    policy_path: Path | None = None,
    grants_dir: Path | None = None,
) -> AuthorizationDecision:
    if action not in PRIVILEGED_ACTIONS:
        return AuthorizationDecision(
            allowed=False,
            reason=f"action {action!r} is not a privileged broker action",
            decision="deny",
            mode="deny",
            action=str(action),
        )
    try:
        policy = load_policy(policy_path)
    except PolicyError as error:
        return AuthorizationDecision(
            allowed=False,
            reason=f"root policy is invalid; privileged actions are refused: {error}",
            decision="error",
            mode="error",
            action=action,
        )
    mode = policy.mode_for(action)
    if mode == "allow":
        return AuthorizationDecision(
            allowed=True,
            reason="allowed by root-controlled broker policy",
            decision="allow",
            mode="allow",
            action=action,
            policy_sha256=policy.sha256,
        )
    if mode == "deny":
        return AuthorizationDecision(
            allowed=False,
            reason="denied by root-controlled broker policy",
            decision="deny",
            mode="deny",
            action=action,
            policy_sha256=policy.sha256,
        )
    payload = request if isinstance(request, dict) else {}
    grant_id = payload.get("grant_id")
    if not isinstance(grant_id, str) or not GRANT_ID_PATTERN.fullmatch(grant_id):
        return AuthorizationDecision(
            allowed=False,
            reason=(
                "root policy requires a valid grant_id for this action; "
                "caller-supplied approval flags are not authority"
            ),
            decision="deny",
            mode="grant",
            action=action,
            policy_sha256=policy.sha256,
        )
    try:
        consume_grant(grant_id, action, payload, now=now, grants_dir=grants_dir)
    except GrantError as error:
        return AuthorizationDecision(
            allowed=False,
            reason=f"root-minted grant rejected: {error}",
            decision="deny",
            mode="grant",
            action=action,
            policy_sha256=policy.sha256,
            grant_id=grant_id,
        )
    return AuthorizationDecision(
        allowed=True,
        reason="authorized by root-minted grant",
        decision="grant",
        mode="grant",
        action=action,
        policy_sha256=policy.sha256,
        grant_id=grant_id,
    )
