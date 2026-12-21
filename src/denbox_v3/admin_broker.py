"""Audited, recoverable Denbox host-administration broker.

This is intentionally not a root shell. It covers the operations needed to
maintain the VPS while keeping credential stores and identity services outside
ordinary model-readable paths.
"""

from __future__ import annotations

import asyncio
import grp
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from . import audit_log, broker_peer, broker_policy
except ImportError:  # pragma: no cover - standalone script and spec-based test loader

    def _load_sibling(module_name: str) -> Any:
        cached = sys.modules.get(f"denbox_v3_{module_name}")
        if cached is not None:
            return cached
        module_path = Path(__file__).with_name(f"{module_name}.py")
        spec = importlib.util.spec_from_file_location(f"denbox_v3_{module_name}", module_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load broker module {module_name}")
        loaded = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = loaded
        spec.loader.exec_module(loaded)
        return loaded

    audit_log = _load_sibling("audit_log")
    broker_peer = _load_sibling("broker_peer")
    broker_policy = _load_sibling("broker_policy")

SOCKET = Path(os.environ.get("DENBOX_ADMIN_SOCKET", "/run/denbox-admin-broker/admin.sock"))
AUDIT = Path(os.environ.get("DENBOX_ADMIN_AUDIT", "/var/log/denbox-owner-admin.jsonl"))
MAX_AUDIT_BYTES = 8 * 1024 * 1024
BACKUPS = Path("/var/backups/denbox-owner")
CONTROL_PLANE_BACKUP_ROOT = Path(
    os.environ.get("DENBOX_CONTROL_PLANE_BACKUP_ROOT", "/var/backups/denbox-v3-control-plane")
)
CONTROL_PLANE_BACKUP_STATUS = Path(
    os.environ.get("DENBOX_CONTROL_PLANE_BACKUP_STATUS", "/var/lib/denbox-v3-backup/latest.json")
)
CONTROL_PLANE_BACKUP_VERIFICATION = Path(
    os.environ.get(
        "DENBOX_CONTROL_PLANE_BACKUP_VERIFICATION",
        "/var/lib/denbox-v3-backup/latest-verification.json",
    )
)
OWNER_HOME = os.environ.get("DENBOX_OWNER_HOME", f"/home/{os.environ.get('DENBOX_OWNER_USER', 'owner')}")
CONTROL_PLANE_REPOSITORY = Path(
    os.environ.get("DENBOX_CONTROL_PLANE_REPOSITORY", f"{OWNER_HOME}/Projects/active/Denbox")
)
RELEASE_STAGING_ROOT = Path(
    os.environ.get("DENBOX_RELEASE_STAGING_ROOT", "/var/lib/denbox-v3-release-staging")
)
RELEASES_ROOT = Path(
    os.environ.get("DENBOX_RELEASES_ROOT", "/opt/denbox-v3/releases")
)
CURRENT_RELEASE = Path(
    os.environ.get("DENBOX_CURRENT_RELEASE", "/opt/denbox-v3/current")
)
INSTALL_RECEIPT = Path(
    os.environ.get("DENBOX_INSTALL_RECEIPT", "/var/lib/denbox-v3/install-receipt.json")
)
RELEASE_RECEIPTS = Path(
    os.environ.get("DENBOX_RELEASE_RECEIPTS", "/var/lib/denbox-v3/releases")
)
EXACT_GIT_SHA = re.compile(r"[0-9a-f]{40}\Z")
RELEASE_GROUP_NAME = os.environ.get("DENBOX_RELEASE_GROUP", "chatgpt-mcp-access")
RELEASE_ROOT_MODE = 0o750
MAX_RELEASE_ENTRIES = 200_000
ALLOWED_RELEASE_RUNTIME_ROOTS = tuple(
    Path(value).resolve(strict=True)
    for value in ("/usr/bin", "/usr/lib", "/lib", "/lib64")
    if Path(value).exists()
)
MAX_REQUEST = 2 * 1024 * 1024
MAX_OUTPUT = 256 * 1024
MAX_CONFIG = 2 * 1024 * 1024
PROXY = os.environ.get("DENBOX_PROXY", "http://127.77.77.1:8888")
SERVICE = re.compile(r"[A-Za-z0-9@_.:-]{1,180}\Z")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}\Z")
WRITABLE_ROOTS = tuple(
    Path(value) for value in broker_policy.DEFAULT_WRITE_ROOTS
)  # retained alias; root broker policy is authoritative
DENIED_PATHS = tuple(Path(value) for value in (
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d",
    "/etc/ssh", "/root", "/home", "/var/lib/cloudflared",
))


class RequestError(ValueError):
    code: str | None = None

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class AuthorizationError(RequestError):
    def __init__(self, message: str, *, code: str | None = "BROKER_AUTHORIZATION_DENIED") -> None:
        super().__init__(message, code=code)


def now() -> str:
    return datetime.now(UTC).isoformat()


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(128 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def _audit_redact(request: Any) -> dict[str, Any] | None:
    if not isinstance(request, dict):
        return None
    safe: dict[str, Any] = {}
    for key, value in request.items():
        if key == "content":
            if isinstance(value, str):
                raw = value.encode("utf-8", errors="replace")
                safe["content_bytes"] = len(raw)
                safe["content_sha256"] = hashlib.sha256(raw).hexdigest()
            else:
                safe["content_present"] = True
            continue
        safe[key] = value
    return safe


def _audit_record(
    action: Any,
    request: Any,
    result: str,
    *,
    ok: bool,
    peer: dict[str, Any] | None,
    authorization: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "at": now(),
        "action": action if isinstance(action, str) else None,
        "request": _audit_redact(request),
        "result": result,
        "ok": ok,
        "peer": peer,
        "authorization": authorization,
    }


def _open_audit_stream() -> int:
    AUDIT.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    try:
        info = AUDIT.lstat()
    except FileNotFoundError:
        info = None
    except OSError:
        info = None
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise OSError("audit log may not be a symbolic link")
        if info.st_size >= MAX_AUDIT_BYTES:
            rotated = AUDIT.with_name(f"{AUDIT.name}.1")
            try:
                os.replace(AUDIT, rotated)
            except OSError:
                pass
    return os.open(
        AUDIT,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
        0o640,
    )


def _write_audit_fd(fd: int, record: dict[str, Any]) -> None:
    os.write(fd, (json.dumps(record, separators=(",", ":"), default=str) + "\n").encode("utf-8"))
    try:
        os.fsync(fd)
    except OSError:
        pass


def _safe_audit_record(record: dict[str, Any]) -> bool:
    try:
        fd = _open_audit_stream()
    except OSError:
        return False
    try:
        _write_audit_fd(fd, record)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def _safe_audit(
    action: Any,
    request: Any,
    result: str,
    *,
    ok: bool,
    peer: dict[str, Any] | None = None,
    authorization: dict[str, Any] | None = None,
) -> None:
    _safe_audit_record(
        _audit_record(
            action,
            request,
            result,
            ok=ok,
            peer=peer,
            authorization=authorization,
        )
    )


def audit(
    action: str,
    request: dict[str, Any],
    result: str,
    *,
    peer: dict[str, Any] | None = None,
    authorization: dict[str, Any] | None = None,
) -> None:
    ok = not str(result).startswith(("error", "denied", "rejected", "failed"))
    _safe_audit(action, request, result, ok=ok, peer=peer, authorization=authorization)


def broker_environment() -> dict[str, str]:
    return {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "DEBIAN_FRONTEND": "noninteractive",
        "HTTP_PROXY": PROXY,
        "HTTPS_PROXY": PROXY,
        "http_proxy": PROXY,
        "https_proxy": PROXY,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
    }


async def command(
    argv: list[str],
    timeout: int = 900,
    *,
    output_mode: str = "head",
) -> dict[str, Any]:
    if output_mode not in {"head", "tail"}:
        raise ValueError("output_mode must be head or tail")
    environment = broker_environment()
    process = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env=environment,
    )
    timed_out = False
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except TimeoutError:
        timed_out = True
        process.terminate()
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10)
        except TimeoutError:
            process.kill()
            stdout, stderr = await process.communicate()

    def retain(value: bytes) -> tuple[bytes, bool]:
        if len(value) <= MAX_OUTPUT:
            return value, False
        if output_mode == "tail":
            return value[-MAX_OUTPUT:], True
        return value[:MAX_OUTPUT], True

    retained_stdout, stdout_truncated = retain(stdout)
    retained_stderr, stderr_truncated = retain(stderr)
    return {
        "exit_code": process.returncode,
        "stdout": retained_stdout.decode(errors="replace"),
        "stderr": retained_stderr.decode(errors="replace"),
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "stdout_original_bytes": len(stdout),
        "stderr_original_bytes": len(stderr),
        "output_mode": output_mode,
        "timed_out": timed_out,
    }


def _journal_text(record: dict[str, Any]) -> str:
    timestamp = record.get("__REALTIME_TIMESTAMP")
    try:
        at = datetime.fromtimestamp(int(str(timestamp)) / 1_000_000, UTC).isoformat()
    except (TypeError, ValueError, OSError):
        at = "unknown-time"
    identifier = record.get("SYSLOG_IDENTIFIER") or record.get("_COMM") or "journal"
    pid = record.get("_PID")
    source = f"{identifier}[{pid}]" if pid not in (None, "") else str(identifier)
    message = record.get("MESSAGE")
    if isinstance(message, list):
        message = " ".join(str(item) for item in message)
    message_text = str(message or "").replace("\x00", "").replace("\r", "")
    return f"{at} {source}: {message_text}"


async def journal_json_page(
    argv: list[str],
    *,
    limit: int,
    timeout: int = 60,
) -> dict[str, Any]:
    """Read the first bounded journal page without skipping unseen cursor entries."""
    process = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=broker_environment(),
    )
    assert process.stdout is not None
    assert process.stderr is not None
    records: list[dict[str, Any]] = []
    stderr_task = asyncio.create_task(process.stderr.read())
    timed_out = False
    stopped_early = False
    parse_errors = 0
    try:
        async with asyncio.timeout(timeout):
            while True:
                line = await process.stdout.readline()
                if not line:
                    break
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    parse_errors += 1
                    continue
                if isinstance(value, dict):
                    records.append(value)
                if len(records) >= limit + 1:
                    stopped_early = True
                    try:
                        process.terminate()
                    except ProcessLookupError:
                        pass
                    break
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
    except TimeoutError:
        timed_out = True
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.wait()
    stderr = await stderr_task
    has_more = len(records) > limit
    delivered = records[:limit]
    text = "\n".join(_journal_text(record) for record in delivered)
    if text:
        text += "\n"
    first_cursor = delivered[0].get("__CURSOR") if delivered else None
    next_cursor = delivered[-1].get("__CURSOR") if delivered else None
    logical_exit = 0 if stopped_early or (process.returncode == 1 and not delivered and not stderr.strip()) else process.returncode
    ok = not timed_out and logical_exit == 0 and parse_errors == 0
    error = None
    error_code = None
    if not ok:
        error_code = "JOURNAL_QUERY_FAILED"
        if timed_out:
            error = "journal query timed out"
        elif parse_errors:
            error = f"journal returned {parse_errors} invalid JSON record(s)"
        else:
            error = stderr.decode("utf-8", errors="replace").strip() or f"journalctl exited {logical_exit}"
    return {
        "ok": ok,
        "error_code": error_code,
        "error": error,
        "exit_code": logical_exit,
        "journal_process_exit_code": process.returncode,
        "stdout": text,
        "stderr": stderr.decode("utf-8", errors="replace"),
        "stdout_truncated": False,
        "stderr_truncated": False,
        "stdout_original_bytes": len(text.encode("utf-8")),
        "stderr_original_bytes": len(stderr),
        "output_mode": "forward",
        "timed_out": timed_out,
        "record_count": len(delivered),
        "has_more": has_more,
        "first_cursor": first_cursor,
        "next_cursor": next_cursor,
        "parse_error_count": parse_errors,
    }


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def atomic_json(path: Path, value: dict[str, Any], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def backup_ledger_entries(backup: Path, ledger: Path) -> tuple[list[dict[str, Any]], list[str]]:
    entries: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        lines = ledger.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as error:
        return [], [f"checksum ledger could not be read: {type(error).__name__}"]
    if not 1 <= len(lines) <= 512:
        return [], ["checksum ledger must contain 1-512 entries"]
    root = backup.resolve(strict=True)
    for line_number, line in enumerate(lines, start=1):
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if match is None:
            errors.append(f"invalid checksum ledger line {line_number}")
            continue
        relative = Path(match.group(2))
        if relative.is_absolute() or ".." in relative.parts:
            errors.append(f"unsafe checksum ledger path at line {line_number}")
            continue
        try:
            target = (backup / relative).resolve(strict=True)
        except FileNotFoundError:
            errors.append(f"missing checksum target at line {line_number}")
            continue
        if not target.is_relative_to(root) or not target.is_file():
            errors.append(f"invalid checksum target at line {line_number}")
            continue
        expected = match.group(1)
        computed = digest(target)
        matches = expected == computed
        if not matches:
            errors.append(f"checksum mismatch at line {line_number}")
        entries.append(
            {
                "path": str(relative),
                "expected_sha256": expected,
                "computed_sha256": computed,
                "matches": matches,
                "bytes": target.stat().st_size,
            }
        )
    return entries, errors


async def verify_control_plane_backup(request: dict[str, Any]) -> dict[str, Any]:
    status = read_json(CONTROL_PLANE_BACKUP_STATUS)
    verified_at = now()
    running_build = request.get("running_build")
    if running_build is not None and (
        not isinstance(running_build, str)
        or re.fullmatch(r"[0-9a-f]{40}", running_build) is None
    ):
        raise RequestError("running_build must be an exact lowercase Git SHA")
    if status is None or status.get("status") != "completed":
        receipt = {
            "schema": "denbox.control-plane-backup-verification.v1",
            "status": "unavailable",
            "verified": False,
            "verified_at": verified_at,
            "reason": "completed backup status is unavailable",
        }
        atomic_json(CONTROL_PLANE_BACKUP_VERIFICATION, receipt)
        return {"ok": True, **receipt}
    backup_value = status.get("backup_path")
    if not isinstance(backup_value, str):
        raise RequestError("backup status does not contain a valid backup_path")
    try:
        backup = Path(backup_value).resolve(strict=True)
        backup_root = CONTROL_PLANE_BACKUP_ROOT.resolve(strict=True)
    except FileNotFoundError as error:
        raise RequestError("recorded backup path is unavailable") from error
    if not backup.is_dir() or not backup.is_relative_to(backup_root):
        raise RequestError("recorded backup path is outside the control-plane backup root")
    bundle = backup / "denbox-all-refs.bundle"
    ledger = backup / "SHA256SUMS"
    if not bundle.is_file() or not ledger.is_file():
        raise RequestError("recorded backup is missing its bundle or checksum ledger")
    computed_bundle = digest(bundle)
    computed_ledger = digest(ledger)
    entries, ledger_errors = backup_ledger_entries(backup, ledger)
    with tempfile.TemporaryDirectory(
        prefix="denbox-bundle-verify-",
        dir="/var/tmp",
    ) as temporary:
        bare_repository = Path(temporary) / "repository.git"
        bare_init = await command(
            ["/usr/bin/git", "init", "--bare", str(bare_repository)],
            30,
        )
        if bare_init.get("exit_code") == 0:
            bundle_verify = await command(
                [
                    "/usr/bin/git",
                    "-C",
                    str(bare_repository),
                    "bundle",
                    "verify",
                    str(bundle),
                ],
                120,
            )
        else:
            bundle_verify = {
                "exit_code": bare_init.get("exit_code"),
                "stdout": "",
                "stderr": bare_init.get("stderr", ""),
                "timed_out": bare_init.get("timed_out") is True,
            }
    bundle_heads = await command(
        ["/usr/bin/git", "bundle", "list-heads", str(bundle)],
        60,
    )
    stored_bundle = status.get("bundle_sha256")
    stored_ledger = status.get("checksum_ledger_sha256")
    backup_head = status.get("git_head")
    bundle_hash_matches = isinstance(stored_bundle, str) and stored_bundle == computed_bundle
    ledger_hash_matches = isinstance(stored_ledger, str) and stored_ledger == computed_ledger
    ledger_matches = bool(entries) and not ledger_errors and all(item["matches"] for item in entries)
    bundle_valid = bundle_verify.get("exit_code") == 0 and bundle_verify.get("timed_out") is not True
    integrity_verified = all(
        (
            bundle_hash_matches,
            ledger_hash_matches,
            ledger_matches,
            bundle_valid,
        )
    )
    head_comparison_available = isinstance(running_build, str)
    head_matches_running = (
        isinstance(backup_head, str)
        and head_comparison_available
        and backup_head == running_build
    )
    if not integrity_verified:
        verification_status = "mismatch"
    elif not head_comparison_available:
        verification_status = "verified_integrity"
    elif head_matches_running:
        verification_status = "verified_current"
    else:
        verification_status = "verified_stale"
    bundle_verify_stderr = str(bundle_verify.get("stderr") or "")
    receipt = {
        "schema": "denbox.control-plane-backup-verification.v1",
        "status": verification_status,
        "verified": integrity_verified,
        "integrity_verified": integrity_verified,
        "verified_at": verified_at,
        "backup_path": str(backup),
        "backup_created_at": status.get("created_at"),
        "backup_head": backup_head,
        "running_build": running_build,
        "running_build_source": "owner-runtime" if running_build is not None else None,
        "head_comparison_available": head_comparison_available,
        "head_matches_running": head_matches_running,
        "stored_bundle_sha256": stored_bundle,
        "computed_bundle_sha256": computed_bundle,
        "bundle_hash_matches": bundle_hash_matches,
        "stored_checksum_ledger_sha256": stored_ledger,
        "computed_checksum_ledger_sha256": computed_ledger,
        "checksum_ledger_hash_matches": ledger_hash_matches,
        "checksum_entry_count": len(entries),
        "checksum_entries_match": ledger_matches,
        "checksum_errors": ledger_errors[:20],
        "bundle_valid": bundle_valid,
        "bundle_verify_exit_code": bundle_verify.get("exit_code"),
        "bundle_verify_timed_out": bundle_verify.get("timed_out") is True,
        "bundle_verify_stderr_bytes": len(bundle_verify_stderr.encode("utf-8", errors="replace")),
        "bundle_verify_stderr_sha256": hashlib.sha256(
            bundle_verify_stderr.encode("utf-8", errors="replace")
        ).hexdigest(),
        "bundle_verify_error_summary": " ".join(bundle_verify_stderr.split())[:500],
        "bundle_heads": [line for line in str(bundle_heads.get("stdout") or "").splitlines() if line][:200],
        "local_scope": "committed Denbox Git refs, unit definitions, and install receipt",
        "provider_backup_status": "separate",
    }
    atomic_json(CONTROL_PLANE_BACKUP_VERIFICATION, receipt)
    return {"ok": True, **receipt}


def release_group_gid() -> int:
    try:
        return grp.getgrnam(RELEASE_GROUP_NAME).gr_gid
    except KeyError as error:
        raise RequestError(f"release group does not exist: {RELEASE_GROUP_NAME}") from error


def release_root_access(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_dir():
        raise RequestError("release root must be one real directory")
    current = path.stat()
    mode = current.st_mode & 0o7777
    gid = release_group_gid()
    return {
        "mode": mode,
        "mode_text": oct(mode),
        "gid": current.st_gid,
        "group": RELEASE_GROUP_NAME if current.st_gid == gid else None,
        "required_mode": RELEASE_ROOT_MODE,
        "required_gid": gid,
        "valid": mode == RELEASE_ROOT_MODE and current.st_gid == gid,
    }


def require_release_root_access(path: Path) -> dict[str, Any]:
    access = release_root_access(path)
    if access["valid"] is not True:
        raise RequestError(
            "release root must be group-readable and non-public: "
            f"expected {oct(RELEASE_ROOT_MODE)} group {RELEASE_GROUP_NAME}, "
            f"found {access['mode_text']} gid {access['gid']}"
        )
    return access


def ensure_release_root_access(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_dir():
        raise RequestError("release root must be one real directory")
    os.chown(path, -1, release_group_gid())
    os.chmod(path, RELEASE_ROOT_MODE)
    return require_release_root_access(path)


def _safe_release_path(root: Path, relative_value: Any) -> Path:
    if not isinstance(relative_value, str) or not relative_value or "\x00" in relative_value:
        raise RequestError("release manifest contains an invalid path")
    relative = Path(relative_value)
    if relative.is_absolute() or ".." in relative.parts:
        raise RequestError("release manifest path is unsafe")
    root = root.resolve(strict=True)
    target = root / relative
    if not target.absolute().is_relative_to(root):
        raise RequestError("release manifest path escapes the release root")
    return target


def _release_actual_paths(root: Path) -> set[str]:
    paths: set[str] = set()
    for current, directories, files in os.walk(root, followlinks=False):
        base = Path(current)
        for name in [*directories, *files]:
            paths.add((base / name).relative_to(root).as_posix())
    return paths


def verify_release_tree(root: Path, expected_commit: str) -> dict[str, Any]:
    if not EXACT_GIT_SHA.fullmatch(expected_commit):
        raise RequestError("release commit must be an exact lowercase Git SHA")
    candidate = root.absolute()
    if candidate.is_symlink():
        raise RequestError("release root must not be a symbolic link")
    try:
        root = candidate.resolve(strict=True)
    except FileNotFoundError as error:
        raise RequestError("release staging directory is unavailable") from error
    if not root.is_dir():
        raise RequestError("release root must be one real directory")
    root_access = require_release_root_access(root)
    metadata_path = root / "release-metadata.json"
    manifest_path = root / "release-manifest.json"
    metadata = read_json(metadata_path)
    manifest = read_json(manifest_path)
    if metadata is None or metadata.get("schema") != "denbox.release-metadata.v1":
        raise RequestError("release metadata is invalid")
    if manifest is None or manifest.get("schema") != "denbox.release-manifest.v1":
        raise RequestError("release manifest is invalid")
    if metadata.get("commit") != expected_commit or manifest.get("commit") != expected_commit:
        raise RequestError("release commit identity does not match the requested commit")
    if metadata.get("manifest_sha256") != digest(manifest_path):
        raise RequestError("release manifest hash does not match metadata")
    source_path = metadata.get("source_path")
    if not isinstance(source_path, str) or not source_path.startswith(f"{OWNER_HOME}/"):
        raise RequestError("release source path is invalid")
    for receipt_name, expected_kind in (
        ("verification_job", "verification"),
        ("acceptance_job", "acceptance"),
    ):
        receipt = metadata.get(receipt_name)
        if (
            not isinstance(receipt, dict)
            or receipt.get("status") != "completed"
            or receipt.get("exit_code") != 0
            or receipt.get("kind") != expected_kind
            or receipt.get("cwd") != source_path
        ):
            raise RequestError(f"release {receipt_name} receipt is not a passing exact-source job")
        proof = receipt.get("proof")
        proof_sha = receipt.get("proof_sha256")
        evidence_path_value = receipt.get("release_evidence_path")
        evidence_sha = receipt.get("release_evidence_sha256")
        if (
            not isinstance(proof, dict)
            or proof.get("schema") != "denbox.release-proof.v1"
            or proof.get("kind") != expected_kind
            or proof.get("commit") != expected_commit
            or proof.get("status") != "passed"
            or proof.get("source_path") != source_path
            or proof.get("source_clean_before") is not True
            or proof.get("source_clean_after") is not True
            or proof.get("head_stable") is not True
            or not isinstance(proof_sha, str)
            or re.fullmatch(r"[0-9a-f]{64}", proof_sha) is None
            or not isinstance(evidence_path_value, str)
            or not isinstance(evidence_sha, str)
            or re.fullmatch(r"[0-9a-f]{64}", evidence_sha) is None
        ):
            raise RequestError(f"release {receipt_name} proof is not bound to the exact commit")
        embedded_proof_sha = hashlib.sha256(
            (json.dumps(proof, indent=2, sort_keys=True) + "\n").encode("utf-8")
        ).hexdigest()
        if embedded_proof_sha != proof_sha:
            raise RequestError(f"release {receipt_name} embedded proof hash is inconsistent")
        evidence_path = _safe_release_path(root, evidence_path_value)
        if (
            not evidence_path.is_file()
            or evidence_path.is_symlink()
            or digest(evidence_path) != evidence_sha
            or read_json(evidence_path) != {
                key: value
                for key, value in receipt.items()
                if key not in {"release_evidence_path", "release_evidence_sha256"}
            }
        ):
            raise RequestError(f"release {receipt_name} evidence file does not match metadata")
    entries = manifest.get("entries")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_RELEASE_ENTRIES:
        raise RequestError("release manifest entry count is invalid")
    expected_paths: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise RequestError("release manifest entry is invalid")
        relative = entry.get("path")
        target = _safe_release_path(root, relative)
        if relative in expected_paths:
            raise RequestError("release manifest contains duplicate paths")
        expected_paths.add(str(relative))
        kind = entry.get("type")
        mode = entry.get("mode")
        if not isinstance(mode, int) or not 0 <= mode <= 0o7777:
            raise RequestError("release manifest mode is invalid")
        try:
            actual_mode = target.lstat().st_mode & 0o7777
        except FileNotFoundError as error:
            raise RequestError(f"release manifest target is missing: {relative}") from error
        if actual_mode != mode:
            raise RequestError(f"release mode mismatch: {relative}")
        if kind == "directory":
            if not target.is_dir() or target.is_symlink():
                raise RequestError(f"release directory mismatch: {relative}")
            if not target.resolve(strict=True).is_relative_to(root):
                raise RequestError(f"release directory escapes the release root: {relative}")
        elif kind == "file":
            if not target.is_file() or target.is_symlink():
                raise RequestError(f"release file mismatch: {relative}")
            if not target.resolve(strict=True).is_relative_to(root):
                raise RequestError(f"release file escapes the release root: {relative}")
            if entry.get("bytes") != target.stat().st_size or entry.get("sha256") != digest(target):
                raise RequestError(f"release file hash mismatch: {relative}")
        elif kind == "symlink":
            if not target.is_symlink() or entry.get("target") != os.readlink(target):
                raise RequestError(f"release symlink mismatch: {relative}")
            link_target = str(entry.get("target") or "")
            if not link_target or "\x00" in link_target:
                raise RequestError(f"release symlink target is invalid: {relative}")
            if os.path.isabs(link_target):
                lexical_target = Path(link_target)
            else:
                lexical_target = (target.parent / link_target).absolute()
                if not lexical_target.is_relative_to(root):
                    raise RequestError(f"release symlink escapes the release root: {relative}")
            try:
                resolved = lexical_target.resolve(strict=True)
            except FileNotFoundError as error:
                raise RequestError(f"release symlink target is unavailable: {relative}") from error
            if not resolved.is_relative_to(root) and not any(
                resolved == allowed or resolved.is_relative_to(allowed)
                for allowed in ALLOWED_RELEASE_RUNTIME_ROOTS
            ):
                raise RequestError(f"release symlink resolves outside approved runtimes: {relative}")
        else:
            raise RequestError("release manifest entry type is invalid")
    actual = _release_actual_paths(root) - {"release-metadata.json", "release-manifest.json"}
    if actual != expected_paths:
        missing = sorted(expected_paths - actual)[:5]
        extra = sorted(actual - expected_paths)[:5]
        raise RequestError(f"release tree differs from its manifest; missing={missing} extra={extra}")
    return {
        "root": root,
        "metadata": metadata,
        "manifest": manifest,
        "manifest_sha256": digest(manifest_path),
        "metadata_sha256": digest(metadata_path),
        "root_access": root_access,
    }


def _release_commit(path: Path) -> str | None:
    metadata = read_json(path / "release-metadata.json") if path.is_dir() else None
    commit = metadata.get("commit") if isinstance(metadata, dict) else None
    return commit if isinstance(commit, str) and EXACT_GIT_SHA.fullmatch(commit) else None


def _current_release_state() -> dict[str, Any]:
    if not CURRENT_RELEASE.is_symlink():
        return {"present": False, "path": None, "commit": None, "broken": False, "unsafe": False}
    try:
        path = CURRENT_RELEASE.resolve(strict=True)
        releases_root = RELEASES_ROOT.resolve(strict=True)
    except FileNotFoundError:
        return {"present": True, "path": None, "commit": None, "broken": True, "unsafe": False}
    unsafe = not path.is_dir() or not path.is_relative_to(releases_root)
    commit = None if unsafe else _release_commit(path)
    if commit is not None and path.name != commit:
        unsafe = True
        commit = None
    return {
        "present": True,
        "path": str(path),
        "commit": commit,
        "broken": False,
        "unsafe": unsafe,
    }


RELEASE_FILE_MAP = {
    "scripts/denbox-v3-owner-launcher": Path("/usr/local/bin/denbox-v3-owner"),
    "scripts/denbox-v3-gateway-launcher": Path("/usr/local/bin/denbox-v3-gateway"),
    "scripts/denbox-v3-tmux-host": Path("/usr/local/bin/denbox-v3-tmux-host"),
    "scripts/wait-for-gateway.py": Path("/usr/local/bin/denbox-v3-wait-gateway"),
    "scripts/denbox-v3-control-plane-backup": Path("/usr/local/bin/denbox-v3-control-plane-backup"),
    "scripts/denbox-oracle-browser-agent": Path("/usr/local/bin/denbox-oracle-browser-agent"),
    "systemd/denbox-v3-tmux.service": Path("/etc/systemd/system/denbox-v3-tmux.service"),
    "systemd/denbox-v3-owner.service": Path("/etc/systemd/system/denbox-v3-owner.service"),
    "systemd/denbox-v3-gateway.service": Path("/etc/systemd/system/denbox-v3-gateway.service"),
    "systemd/denbox-v3-openai-tunnel.service": Path("/etc/systemd/system/denbox-v3-openai-tunnel.service"),
    "systemd/denbox-admin-broker.service": Path("/etc/systemd/system/denbox-admin-broker.service"),
    "systemd/denbox-v3-alpha.target": Path("/etc/systemd/system/denbox-v3-alpha.target"),
    "systemd/denbox-v3-control-plane-backup.service": Path("/etc/systemd/system/denbox-v3-control-plane-backup.service"),
    "systemd/denbox-v3-control-plane-backup.timer": Path("/etc/systemd/system/denbox-v3-control-plane-backup.timer"),
}


def _validated_release_host_records(
    items: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    allowed_targets = set(RELEASE_FILE_MAP.values())
    receipts_root = RELEASE_RECEIPTS.resolve(strict=True)
    validated: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            raise RequestError("release host-file recovery record is invalid")
        path_value = item.get("path")
        previous = item.get("previous")
        if not isinstance(path_value, str) or not isinstance(previous, dict):
            raise RequestError("release host-file recovery record is invalid")
        target = Path(path_value)
        if target not in allowed_targets:
            raise RequestError("release host-file recovery target is outside the release file map")
        existed = previous.get("existed")
        if not isinstance(existed, bool):
            raise RequestError("release host-file recovery state is invalid")
        record: dict[str, Any] = {
            "target": target,
            "existed": existed,
        }
        if existed:
            backup_value = previous.get("backup_path")
            expected_sha = previous.get("sha256")
            expected_mode = previous.get("mode")
            if (
                not isinstance(backup_value, str)
                or not isinstance(expected_sha, str)
                or re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None
                or not isinstance(expected_mode, int)
                or not 0 <= expected_mode <= 0o777
            ):
                raise RequestError("release host-file backup receipt is incomplete")
            backup = Path(backup_value).resolve(strict=True)
            if not backup.is_relative_to(receipts_root):
                raise RequestError("release host-file backup is outside the release receipt root")
            if not backup.is_file() or backup.is_symlink() or digest(backup) != expected_sha:
                raise RequestError("release host-file backup hash does not match its receipt")
            record.update(
                {
                    "backup": backup,
                    "sha256": expected_sha,
                    "mode": expected_mode,
                }
            )
        validated.append(record)
    return validated


def _restore_release_host_records(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    restored: list[dict[str, Any]] = []
    for record in reversed(_validated_release_host_records(items)):
        target = record["target"]
        if record["existed"]:
            backup = record["backup"]
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as output, backup.open("rb") as input_stream:
                    shutil.copyfileobj(input_stream, output)
                    output.flush()
                    os.fsync(output.fileno())
                os.chmod(temporary, record["mode"])
                os.replace(temporary, target)
            finally:
                Path(temporary).unlink(missing_ok=True)
            restored.append({"path": str(target), "restored": True, "sha256": digest(target)})
        else:
            target.unlink(missing_ok=True)
            restored.append({"path": str(target), "restored": False, "removed": True})
    return restored


def _install_release_owned_files(
    release: Path,
    backup_root: Path,
) -> list[dict[str, Any]]:
    backup_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    plans: list[dict[str, Any]] = []
    for relative, target in RELEASE_FILE_MAP.items():
        source = release / relative
        if not source.is_file() or source.is_symlink():
            raise RequestError(f"release-owned host file is missing: {relative}")
        previous: dict[str, Any] = {"existed": target.exists() or target.is_symlink()}
        if previous["existed"]:
            if not target.is_file() or target.is_symlink():
                raise RequestError(f"existing release-owned host target is not one regular file: {target}")
            backup = backup_root / target.relative_to("/")
            backup.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copy2(target, backup)
            os.chmod(backup, 0o600)
            previous.update(
                {
                    "backup_path": str(backup),
                    "sha256": digest(backup),
                    "bytes": backup.stat().st_size,
                    "mode": target.stat().st_mode & 0o777,
                }
            )
        plans.append(
            {
                "source": relative,
                "source_path": source,
                "path": str(target),
                "previous": previous,
            }
        )

    installed: list[dict[str, Any]] = []
    try:
        for plan in plans:
            source = plan["source_path"]
            target = Path(plan["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as output, source.open("rb") as input_stream:
                    shutil.copyfileobj(input_stream, output)
                    output.flush()
                    os.fsync(output.fileno())
                mode = source.stat().st_mode & 0o777
                os.chmod(temporary, mode)
                os.replace(temporary, target)
            finally:
                Path(temporary).unlink(missing_ok=True)
            installed.append(
                {
                    "source": plan["source"],
                    "path": str(target),
                    "mode": oct(target.stat().st_mode & 0o777),
                    "bytes": target.stat().st_size,
                    "sha256": digest(target),
                    "previous": plan["previous"],
                }
            )
    except Exception as error:
        recovery_items = [
            {
                "path": plan["path"],
                "previous": plan["previous"],
            }
            for plan in plans
        ]
        try:
            _restore_release_host_records(recovery_items)
        except Exception as recovery_error:
            raise RequestError(
                f"release host-file installation failed and exact restoration also failed: {type(recovery_error).__name__}"
            ) from error
        raise RequestError("release host-file installation failed; exact prior files were restored") from error
    return installed


def _restore_bootstrap_host_files(receipt: dict[str, Any]) -> list[dict[str, Any]]:
    items = receipt.get("installed_files")
    if not isinstance(items, list) or not items or any(not isinstance(item, dict) for item in items):
        raise RequestError("bootstrap install receipt has no valid host-file recovery records")
    return _restore_release_host_records(items)


async def rollback_bootstrap_release(request: dict[str, Any]) -> dict[str, Any]:
    target_commit = request.get("target_commit")
    expected_current = request.get("expected_current")
    receipt = read_json(INSTALL_RECEIPT)
    if not isinstance(receipt, dict) or receipt.get("schema") != "denbox.install-receipt.v2":
        raise RequestError("bootstrap install receipt is unavailable")
    if receipt.get("bootstrap_from_checkout") is not True:
        raise RequestError("current install was not bootstrapped from a checkout")
    if receipt.get("commit") != expected_current or receipt.get("previous_commit") != target_commit:
        raise RequestError("bootstrap rollback request does not match the install receipt")
    if not isinstance(target_commit, str) or not EXACT_GIT_SHA.fullmatch(target_commit):
        raise RequestError("bootstrap rollback target commit is invalid")
    if not isinstance(expected_current, str) or not EXACT_GIT_SHA.fullmatch(expected_current):
        raise RequestError("bootstrap rollback current commit is invalid")
    current = _current_release_state()
    if current.get("commit") != expected_current or current.get("unsafe") is True:
        raise RequestError("expected_current does not match the active exact release")
    current_path_value = current.get("path")
    if not isinstance(current_path_value, str):
        raise RequestError("active exact release path is unavailable")
    current_release = Path(current_path_value).resolve(strict=True)
    verify_release_tree(current_release, expected_current)

    status = await command(
        [
            "/usr/bin/git",
            "-C",
            str(CONTROL_PLANE_REPOSITORY),
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
        ],
        60,
    )
    if status.get("exit_code") != 0 or str(status.get("stdout") or "").strip():
        raise RequestError("canonical Denbox checkout must be clean before bootstrap rollback")
    head_result = await command(
        ["/usr/bin/git", "-C", str(CONTROL_PLANE_REPOSITORY), "rev-parse", "HEAD"],
        30,
    )
    original_head = str(head_result.get("stdout") or "").strip()
    if head_result.get("exit_code") != 0 or not EXACT_GIT_SHA.fullmatch(original_head):
        raise RequestError("could not establish canonical Denbox HEAD before bootstrap rollback")
    if original_head not in {expected_current, target_commit}:
        raise RequestError("canonical Denbox HEAD is outside the recorded bootstrap rollback chain")
    reachable = await command(
        [
            "/usr/bin/git",
            "-C",
            str(CONTROL_PLANE_REPOSITORY),
            "cat-file",
            "-e",
            f"{target_commit}^{{commit}}",
        ],
        30,
    )
    if reachable.get("exit_code") != 0:
        raise RequestError("recorded bootstrap rollback commit is not reachable")

    items = receipt.get("installed_files")
    if not isinstance(items, list) or not items or any(not isinstance(item, dict) for item in items):
        raise RequestError("bootstrap install receipt has no valid host-file recovery records")
    _validated_release_host_records(items)
    current_host_snapshots = [
        {
            "path": str(target),
            "snapshot": _snapshot_optional_regular_file(target),
        }
        for target in RELEASE_FILE_MAP.values()
    ]
    install_receipt_snapshot = _snapshot_optional_regular_file(INSTALL_RECEIPT)
    rolled_back_at = now()
    history_path = RELEASE_RECEIPTS / (
        f"{rolled_back_at.replace(':', '').replace('+00:00', 'Z')}"
        "-release_rollback_bootstrap.json"
    )
    canonical_changed = False
    current_removed = False
    restored_files: list[dict[str, Any]] = []
    rollback_receipt: dict[str, Any] | None = None
    try:
        if original_head != target_commit:
            reset = await command(
                [
                    "/usr/bin/git",
                    "-C",
                    str(CONTROL_PLANE_REPOSITORY),
                    "reset",
                    "--hard",
                    target_commit,
                ],
                120,
            )
            if reset.get("exit_code") != 0:
                raise RequestError(reset.get("stderr") or "canonical rollback reset failed")
            canonical_changed = True
        restored_files = _restore_release_host_records(items)
        CURRENT_RELEASE.unlink(missing_ok=True)
        current_removed = True
        reload_result = await command(["/usr/bin/systemctl", "daemon-reload"], 60)
        if reload_result.get("exit_code") != 0:
            raise RequestError(reload_result.get("stderr") or "systemd daemon-reload failed")
        rollback_receipt = {
            "schema": "denbox.install-receipt.v2",
            "action": "release_rollback_bootstrap",
            "installed_at": rolled_back_at,
            "commit": target_commit,
            "previous_commit": expected_current,
            "bootstrap_from_checkout": True,
            "restored_files": restored_files,
            "canonical_reset_to": target_commit,
            "services_to_restart": receipt.get("services_to_restart"),
            "rollback_request": None,
            "rollback_command": None,
        }
        atomic_json(INSTALL_RECEIPT, rollback_receipt, mode=0o644)
        atomic_json(history_path, rollback_receipt, mode=0o644)
    except Exception as error:
        recovery_errors: list[str] = []
        if canonical_changed:
            try:
                reset_back = await command(
                    [
                        "/usr/bin/git",
                        "-C",
                        str(CONTROL_PLANE_REPOSITORY),
                        "reset",
                        "--hard",
                        original_head,
                    ],
                    120,
                )
                if reset_back.get("exit_code") != 0:
                    raise RequestError("canonical recovery reset failed")
            except Exception as recovery_error:
                recovery_errors.append(f"canonical:{type(recovery_error).__name__}")
        try:
            for item in reversed(current_host_snapshots):
                _restore_optional_regular_file(
                    Path(item["path"]),
                    item["snapshot"],
                )
        except Exception as recovery_error:
            recovery_errors.append(f"host-files:{type(recovery_error).__name__}")
        if current_removed or not CURRENT_RELEASE.is_symlink():
            try:
                _atomic_current_link(current_release)
            except Exception as recovery_error:
                recovery_errors.append(f"current-link:{type(recovery_error).__name__}")
        try:
            _restore_optional_regular_file(INSTALL_RECEIPT, install_receipt_snapshot)
        except Exception as recovery_error:
            recovery_errors.append(f"install-receipt:{type(recovery_error).__name__}")
        try:
            history_path.unlink(missing_ok=True)
        except Exception as recovery_error:
            recovery_errors.append(f"history-receipt:{type(recovery_error).__name__}")
        try:
            await command(["/usr/bin/systemctl", "daemon-reload"], 60)
        except Exception as recovery_error:
            recovery_errors.append(f"daemon-reload:{type(recovery_error).__name__}")
        failed_at = now()
        failure_receipt = {
            "schema": "denbox.release-activation-failure.v1",
            "action": "release_rollback_bootstrap",
            "failed_at": failed_at,
            "commit": target_commit,
            "expected_current": expected_current,
            "prior_state_restored": not recovery_errors,
            "recovery_errors": recovery_errors,
            "error_type": type(error).__name__,
        }
        try:
            RELEASE_RECEIPTS.mkdir(parents=True, exist_ok=True, mode=0o755)
            atomic_json(
                RELEASE_RECEIPTS
                / f"{failed_at.replace(':', '').replace('+00:00', 'Z')}"
                "-release_rollback_bootstrap-failed.json",
                failure_receipt,
                mode=0o644,
            )
        except Exception:
            pass
        if recovery_errors:
            raise RequestError(
                "bootstrap rollback failed and exact prior-state restoration was incomplete: "
                + ", ".join(recovery_errors)
            ) from error
        raise RequestError("bootstrap rollback failed; exact prior state was restored") from error

    if rollback_receipt is None:
        raise RequestError("bootstrap rollback completed without a receipt")
    return {"ok": True, **rollback_receipt, "current_release": _current_release_state()}


def _atomic_current_link(release: Path) -> None:
    CURRENT_RELEASE.parent.mkdir(parents=True, exist_ok=True)
    temporary = CURRENT_RELEASE.with_name(
        f".{CURRENT_RELEASE.name}.{os.getpid()}.{datetime.now(UTC).timestamp():.0f}"
    )
    temporary.unlink(missing_ok=True)
    try:
        temporary.symlink_to(release)
        os.replace(temporary, CURRENT_RELEASE)
    finally:
        temporary.unlink(missing_ok=True)


def _snapshot_optional_regular_file(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise RequestError(f"refusing symbolic-link state file: {path}")
    if not path.exists():
        return {"existed": False, "content": None, "mode": None}
    if not path.is_file():
        raise RequestError(f"state path is not one regular file: {path}")
    raw = path.read_bytes()
    if len(raw) > MAX_CONFIG:
        raise RequestError(f"state file exceeds the recovery snapshot limit: {path}")
    return {
        "existed": True,
        "content": raw,
        "mode": path.stat().st_mode & 0o777,
    }


def _restore_optional_regular_file(path: Path, snapshot: dict[str, Any]) -> None:
    existed = snapshot.get("existed")
    if existed is False:
        path.unlink(missing_ok=True)
        return
    raw = snapshot.get("content")
    mode = snapshot.get("mode")
    if existed is not True or not isinstance(raw, bytes) or not isinstance(mode, int):
        raise RequestError("state-file recovery snapshot is invalid")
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


async def activate_release(request: dict[str, Any], *, rollback: bool = False) -> dict[str, Any]:
    commit = request.get("target_commit" if rollback else "commit")
    expected_current = request.get("expected_current")
    running_build = request.get("running_build")
    if not isinstance(commit, str) or not EXACT_GIT_SHA.fullmatch(commit):
        raise RequestError("target release commit must be an exact lowercase Git SHA")
    if not isinstance(expected_current, str) or not EXACT_GIT_SHA.fullmatch(expected_current):
        raise RequestError("expected_current must be an exact lowercase Git SHA")
    current = _current_release_state()
    current_commit = current.get("commit")
    if current.get("present") is True and (current.get("broken") is True or current.get("unsafe") is True):
        raise RequestError("active release pointer is broken or outside the verified release store")
    bootstrap = (
        current.get("present") is False
        and isinstance(running_build, str)
        and running_build == expected_current
    )
    if current_commit != expected_current and not bootstrap:
        raise RequestError(f"expected_current does not match active release: {current_commit}")
    if rollback:
        release = RELEASES_ROOT / commit
        if not release.is_dir():
            return await rollback_bootstrap_release(request)
        ensure_release_root_access(release)
        verified = verify_release_tree(release, commit)
    else:
        staging = RELEASE_STAGING_ROOT / commit
        verified = verify_release_tree(staging, commit)
        RELEASES_ROOT.mkdir(parents=True, exist_ok=True, mode=RELEASE_ROOT_MODE)
        ensure_release_root_access(RELEASES_ROOT)
        release = RELEASES_ROOT / commit
        if release.exists():
            ensure_release_root_access(release)
            verify_release_tree(release, commit)
        else:
            temporary = RELEASES_ROOT / f".{commit}.{os.getpid()}.tmp"
            if temporary.exists() or temporary.is_symlink():
                if temporary.is_symlink() or not temporary.is_dir():
                    raise RequestError("release copy temporary path is unsafe")
                shutil.rmtree(temporary)
            try:
                shutil.copytree(staging, temporary, symlinks=True, copy_function=shutil.copy2)
                ensure_release_root_access(temporary)
                verify_release_tree(temporary, commit)
                os.replace(temporary, release)
                ensure_release_root_access(release)
            finally:
                if temporary.is_symlink():
                    temporary.unlink(missing_ok=True)
                elif temporary.is_dir():
                    shutil.rmtree(temporary)
        verified = verify_release_tree(release, commit)
    installed_at = now()
    backup_stamp = installed_at.replace(":", "").replace("+00:00", "Z")
    backup_root = RELEASE_RECEIPTS / "host-file-backups" / f"{backup_stamp}-before-{commit}"
    previous_commit = current_commit or expected_current
    previous_path = current.get("path")
    installed_files: list[dict[str, Any]] = []
    current_updated = False
    action = "release_rollback" if rollback else "release_install"
    install_receipt_snapshot = _snapshot_optional_regular_file(INSTALL_RECEIPT)
    history_receipt_path = (
        RELEASE_RECEIPTS
        / f"{installed_at.replace(':', '').replace('+00:00', 'Z')}-{action}.json"
    )
    receipt: dict[str, Any] | None = None
    try:
        installed_files = _install_release_owned_files(release, backup_root)
        _atomic_current_link(release)
        current_updated = True
        reload_result = await command(["/usr/bin/systemctl", "daemon-reload"], 60)
        if reload_result.get("exit_code") != 0:
            raise RequestError(reload_result.get("stderr") or "systemd daemon-reload failed")
        rollback_request = (
            None if previous_commit == commit else {
                "operation": "release_rollback",
                "target_commit": previous_commit,
                "expected_current": commit,
                "approved": True,
            }
        )
        receipt = {
            "schema": "denbox.install-receipt.v2",
            "action": action,
            "installed_at": installed_at,
            "commit": commit,
            "release_path": str(release),
            "manifest_sha256": verified["manifest_sha256"],
            "metadata_sha256": verified["metadata_sha256"],
            "previous_commit": previous_commit,
            "previous_release_path": previous_path,
            "bootstrap_from_checkout": bootstrap,
            "installed_files": installed_files,
            "services_to_restart": [
                "denbox-admin-broker.service",
                "denbox-v3-owner.service",
                "denbox-v3-gateway.service",
                "denbox-v3-openai-tunnel.service",
            ],
            "rollback_request": rollback_request,
            "rollback_command": (
                None if rollback_request is None else
                "maintenance_apply(operation=release_rollback, target_commit="
                f"{previous_commit}, expected_current={commit}, approved=true, idempotency_key=<fresh-key>)"
            ),
        }
        INSTALL_RECEIPT.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        RELEASE_RECEIPTS.mkdir(parents=True, exist_ok=True, mode=0o755)
        atomic_json(INSTALL_RECEIPT, receipt, mode=0o644)
        atomic_json(history_receipt_path, receipt, mode=0o644)
    except Exception as error:
        recovery_errors: list[str] = []
        if current_updated:
            try:
                if isinstance(previous_path, str):
                    previous_release = Path(previous_path).resolve(strict=True)
                    if not previous_release.is_relative_to(RELEASES_ROOT.resolve(strict=True)):
                        raise RequestError("previous release path is outside the verified release store")
                    _atomic_current_link(previous_release)
                else:
                    CURRENT_RELEASE.unlink(missing_ok=True)
            except Exception as recovery_error:
                recovery_errors.append(f"current-link:{type(recovery_error).__name__}")
        if installed_files:
            try:
                _restore_release_host_records(installed_files)
            except Exception as recovery_error:
                recovery_errors.append(f"host-files:{type(recovery_error).__name__}")
        try:
            _restore_optional_regular_file(INSTALL_RECEIPT, install_receipt_snapshot)
        except Exception as recovery_error:
            recovery_errors.append(f"install-receipt:{type(recovery_error).__name__}")
        try:
            history_receipt_path.unlink(missing_ok=True)
        except Exception as recovery_error:
            recovery_errors.append(f"history-receipt:{type(recovery_error).__name__}")
        try:
            await command(["/usr/bin/systemctl", "daemon-reload"], 60)
        except Exception as recovery_error:
            recovery_errors.append(f"daemon-reload:{type(recovery_error).__name__}")
        failed_at = now()
        failure_receipt = {
            "schema": "denbox.release-activation-failure.v1",
            "action": action,
            "failed_at": failed_at,
            "commit": commit,
            "expected_current": expected_current,
            "previous_release_path": previous_path,
            "prior_state_restored": not recovery_errors,
            "recovery_errors": recovery_errors,
            "error_type": type(error).__name__,
        }
        try:
            RELEASE_RECEIPTS.mkdir(parents=True, exist_ok=True, mode=0o755)
            atomic_json(
                RELEASE_RECEIPTS / f"{failed_at.replace(':', '').replace('+00:00', 'Z')}-{action}-failed.json",
                failure_receipt,
                mode=0o644,
            )
        except Exception:
            pass
        if recovery_errors:
            raise RequestError(
                "release activation failed and exact prior-state restoration was incomplete: "
                + ", ".join(recovery_errors)
            ) from error
        raise RequestError("release activation failed; exact prior state was restored") from error
    if receipt is None:
        raise RequestError("release activation completed without an install receipt")
    return {"ok": True, **receipt, "current_release": _current_release_state()}



def release_status() -> dict[str, Any]:
    installed = []
    if RELEASES_ROOT.is_dir():
        for path in sorted(RELEASES_ROOT.iterdir()):
            commit = _release_commit(path) if path.is_dir() else None
            if commit:
                installed.append({"commit": commit, "path": str(path)})
    return {
        "ok": True,
        "current": _current_release_state(),
        "install_receipt": read_json(INSTALL_RECEIPT),
        "installed_releases": installed,
    }


def _write_policy() -> broker_policy.BrokerPolicy:
    try:
        return broker_policy.load_policy()
    except broker_policy.PolicyError as error:
        raise RequestError(f"root broker policy is invalid: {error}") from error


def _validate_config_path_text(value: Any) -> Path:
    if not isinstance(value, str) or not value or "\0" in value:
        raise RequestError("path must be one absolute approved configuration path")
    if not value.startswith("/"):
        raise RequestError("path must be one absolute approved configuration path")
    raw_parts = value.split("/")
    if raw_parts[0] != "" or any(part in {"", ".", ".."} for part in raw_parts[1:]):
        raise RequestError("path must be a normalized absolute configuration path")
    return Path(value)


def _reject_symlink_components(path: Path, *, final_is_directory: bool = False) -> None:
    parts = path.parts[1:]
    current = Path("/")
    for index, part in enumerate(parts):
        current = current / part
        is_last = index == len(parts) - 1
        try:
            info = current.lstat()
        except FileNotFoundError:
            return
        except OSError as error:
            raise RequestError(f"path component could not be inspected: {current}") from error
        if stat.S_ISLNK(info.st_mode):
            raise RequestError("path may not contain symbolic links")
        if is_last and final_is_directory:
            if not stat.S_ISDIR(info.st_mode):
                raise RequestError("approved administration root is not a directory")
        elif not is_last:
            if not stat.S_ISDIR(info.st_mode):
                raise RequestError("path parent is not a directory")
        elif not stat.S_ISREG(info.st_mode):
            raise RequestError("existing path is not a regular file")


def config_path(
    value: Any,
    *,
    policy: broker_policy.BrokerPolicy | None = None,
) -> Path:
    path = _validate_config_path_text(value)
    if any(path == denied or path.is_relative_to(denied) for denied in DENIED_PATHS):
        raise RequestError("identity, credential, and home paths are not writable here")
    selected = _write_policy() if policy is None else policy
    containing_root: Path | None = None
    for root in selected.write_roots:
        if path != root and path.is_relative_to(root):
            containing_root = root
            break
    if containing_root is None:
        raise RequestError("path is outside approved administration roots")
    if path.is_symlink():
        raise RequestError("final path may not be a symbolic link")
    _reject_symlink_components(containing_root, final_is_directory=True)
    _reject_symlink_components(path)
    return path


def write_config(request: dict[str, Any]) -> dict[str, Any]:
    policy = _write_policy()
    path = config_path(request.get("path"), policy=policy)
    content = request.get("content")
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_CONFIG:
        raise RequestError("content must be UTF-8 text no larger than 2 MiB")
    expected = request.get("expected_sha256")
    if expected is not None and not isinstance(expected, str):
        raise RequestError("expected_sha256 must be a hex digest string or null")
    mode = request.get("mode", 0o644)
    if type(mode) is not int or mode not in policy.write_modes:
        allowed_modes = ", ".join(oct(item) for item in sorted(policy.write_modes))
        raise RequestError(f"mode must be one of the approved safe permission values: {allowed_modes}")
    backup = None
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise RequestError("existing path is not a regular file")
        current = digest(path)
        if expected != current:
            raise RequestError(f"expected_sha256 must equal current hash {current}")
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
        backup_path = BACKUPS / path.relative_to("/").parent / f"{path.name}.{stamp}.{current[:12]}.bak"
        backup_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        shutil.copy2(path, backup_path)
        backup = str(backup_path)
    elif expected not in (None, ""):
        raise RequestError("expected_sha256 must be omitted for a new config")
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink_components(path)
    if path.is_symlink():
        raise RequestError("final path may not be a symbolic link")
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        if path.is_symlink():
            raise RequestError("final path may not be a symbolic link")
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return {"path": str(path), "sha256": digest(path), "backup": backup, "mode": oct(mode)}


async def _dispatch_action(request: dict[str, Any]) -> dict[str, Any]:
    action = request.get("action")
    if action == "overview":
        commands = {
            "hostname": ["/usr/bin/hostnamectl", "--static"],
            "uptime": ["/usr/bin/uptime", "-p"],
            "disk": ["/usr/bin/df", "-B1", "/"],
            "memory": ["/usr/bin/free", "-b"],
            "memory_pressure": ["/usr/bin/cat", "/proc/pressure/memory"],
            "service_resources": [
                "/usr/bin/systemctl",
                "show",
                "denbox-v3-owner.service",
                "denbox-v3-tmux.service",
                "--property=Id,MemoryCurrent,MemoryPeak,MemoryHigh,MemoryMax,MemorySwapCurrent,MemorySwapPeak,NRestarts,Result",
            ],
            "owner_memory_events": [
                "/usr/bin/cat",
                "/sys/fs/cgroup/system.slice/denbox-v3-owner.service/memory.events",
            ],
            "tmux_memory_events": [
                "/usr/bin/cat",
                "/sys/fs/cgroup/system.slice/denbox-v3-tmux.service/memory.events",
            ],
            "oom_events": [
                "/usr/bin/journalctl",
                "--quiet",
                "-k",
                "--since",
                "12 hours ago",
                "--no-pager",
                "--grep",
                "Out of memory|Killed process|oom-kill|Memory cgroup out of memory",
                "--output=short-iso",
            ],
            "failed_services": ["/usr/bin/systemctl", "--failed", "--no-pager", "--plain"],
        }
        names = list(commands)
        values = await asyncio.gather(*(command(commands[name], 30) for name in names))
        return {
            "ok": True,
            "results": dict(zip(names, values, strict=True)),
            "admin_model": "audited structured broker",
            "raw_root_shell": False,
        }
    if action == "backup_verify":
        return await verify_control_plane_backup(request)
    if action == "release_status":
        return release_status()
    if action == "release_install":
        return await activate_release(request, rollback=False)
    if action == "release_rollback":
        return await activate_release(request, rollback=True)
    if action == "firewall":
        commands = {
            "ufw": ["/usr/sbin/ufw", "status", "verbose"],
            "nftables": ["/usr/sbin/nft", "list", "ruleset"],
            "listeners": ["/usr/bin/ss", "-lntup"],
        }
        names = list(commands)
        values = await asyncio.gather(
            *(command(commands[name], 60) for name in names)
        )
        results = dict(zip(names, values, strict=True))
        return {
            "ok": True,
            "status": (
                "verified"
                if all(result.get("exit_code") == 0 for result in results.values())
                else "partial"
            ),
            "results": results,
            "read_only": True,
        }
    if action == "services":
        pattern = request.get("pattern", "*")
        if not isinstance(pattern, str) or len(pattern) > 180 or any(ch in pattern for ch in "\0\r\n"):
            raise RequestError("invalid service pattern")
        result = await command(["/usr/bin/systemctl", "list-units", "--all", "--no-pager", "--plain", pattern], 60)
        return {"ok": result["exit_code"] == 0, **result}
    if action == "service_status":
        service = request.get("service")
        if not isinstance(service, str) or not SERVICE.fullmatch(service):
            raise RequestError("invalid service name")
        result = await command(["/usr/bin/systemctl", "status", "--no-pager", "--full", service], 60)
        return {"ok": result["exit_code"] in (0, 3), **result}
    if action == "logs":
        service = request.get("service")
        if not isinstance(service, str) or not SERVICE.fullmatch(service):
            raise RequestError("invalid service name")
        lines = request.get("lines", 200)
        if not isinstance(lines, int) or not 1 <= lines <= 2000:
            raise RequestError("lines must be 1-2000")
        pattern = request.get("pattern")
        if pattern is not None and (
            not isinstance(pattern, str)
            or not pattern
            or len(pattern) > 180
            or any(character in pattern for character in "\0\r\n")
        ):
            raise RequestError("invalid log pattern")
        since = request.get("since")
        if since is not None and (
            not isinstance(since, str)
            or not since
            or len(since) > 80
            or any(character in since for character in "\0\r\n")
        ):
            raise RequestError("invalid log since value")
        case_sensitive = request.get("case_sensitive")
        if case_sensitive is not None and not isinstance(case_sensitive, bool):
            raise RequestError("case_sensitive must be true or false")
        cursor = request.get("cursor")
        if cursor is not None and (
            not isinstance(cursor, str)
            or not cursor
            or len(cursor) > 512
            or any(character in cursor for character in "\0\r\n")
        ):
            raise RequestError("invalid journal cursor")
        argv = [
            "/usr/bin/journalctl",
            "--quiet",
            "-u",
            service,
            "--no-pager",
            "--output=json",
            "--output-fields=__CURSOR,__REALTIME_TIMESTAMP,MESSAGE,SYSLOG_IDENTIFIER,_COMM,_PID",
        ]
        page_mode = "forward" if cursor is not None else "tail"
        if cursor is None:
            argv.extend(["-n", str(lines)])
        else:
            argv.extend(["--after-cursor", cursor])
        if since is not None:
            argv.extend(["--since", since])
        if pattern is not None:
            argv.extend(["--grep", pattern])
            if case_sensitive is not None:
                argv.extend([
                    "--case-sensitive",
                    "true" if case_sensitive else "false",
                ])
        result = await journal_json_page(argv, limit=lines, timeout=60)
        return {
            **result,
            "service": service,
            "pattern_applied": pattern,
            "case_sensitive_applied": case_sensitive,
            "since_applied": since,
            "cursor": cursor,
            "requested_lines": lines,
            "page_mode": page_mode,
            "output_mode": page_mode,
            "tail_preserved": page_mode == "tail",
            "lossless_forward": page_mode == "forward",
            "cursor_semantics": (
                "next_cursor is the last delivered record; pass it back to receive the earliest unseen records"
            ),
        }
    if action == "service_action":
        service = request.get("service")
        verb = request.get("verb")
        if not isinstance(service, str) or not SERVICE.fullmatch(service):
            raise RequestError("invalid service name")
        if verb not in {"start", "stop", "restart", "reload", "enable", "disable"}:
            raise RequestError("unsupported service action")
        result = await command(["/usr/bin/systemctl", verb, service], 180)
        return {"ok": result["exit_code"] == 0, **result}
    if action == "daemon_reload":
        result = await command(["/usr/bin/systemctl", "daemon-reload"], 60)
        return {"ok": result["exit_code"] == 0, **result}
    if action == "package_install":
        packages = request.get("packages")
        if not isinstance(packages, list) or not 1 <= len(packages) <= 50 or any(not isinstance(item, str) or not PACKAGE.fullmatch(item) for item in packages):
            raise RequestError("packages must contain 1-50 valid Debian package names")
        update = await command(["/usr/bin/apt-get", "update"], 900)
        if update["exit_code"] != 0:
            return {"ok": False, "update": update}
        install = await command(["/usr/bin/apt-get", "install", "-y", "--no-install-recommends", *packages], 1800)
        return {"ok": install["exit_code"] == 0, "update": update, "install": install}
    if action == "package_upgrade":
        update = await command(["/usr/bin/apt-get", "update"], 900)
        if update["exit_code"] != 0:
            return {"ok": False, "update": update}
        upgrade = await command(["/usr/bin/apt-get", "upgrade", "-y"], 3600)
        return {"ok": upgrade["exit_code"] == 0, "update": update, "upgrade": upgrade}
    if action == "write_config":
        result = write_config(request)
        return {"ok": True, **result}
    if action == "audit_tail":
        lines = request.get("lines", 100)
        if not isinstance(lines, int) or not 1 <= lines <= 1000:
            raise RequestError("lines must be 1-1000")
        if not AUDIT.exists():
            return {"ok": True, "records": []}
        records = audit_log.read_tail_lines(AUDIT, lines)
        return {"ok": True, "records": records}
    raise RequestError("unsupported action")


def _peer_payload(peer: Any) -> dict[str, Any] | None:
    if peer is None:
        return None
    if isinstance(peer, broker_peer.PeerIdentity):
        return peer.as_dict()
    if isinstance(peer, dict):
        return {"uid": peer.get("uid"), "gid": peer.get("gid"), "pid": peer.get("pid")}
    return None


def _authorization_payload(
    decision: broker_policy.AuthorizationDecision | None,
) -> dict[str, Any] | None:
    if decision is None:
        return None
    return {
        "decision": decision.decision,
        "mode": decision.mode,
        "policy_sha256": decision.policy_sha256,
        "grant_id": decision.grant_id,
        "reason": decision.reason,
    }


def _result_summary(action: Any, response: Any) -> str:
    if not isinstance(response, dict):
        return "ok"
    if response.get("ok") is False:
        error = response.get("error")
        if isinstance(error, str) and error:
            return "error: " + error[:300]
        for key in ("update", "install", "upgrade"):
            nested = response.get(key)
            if isinstance(nested, dict) and nested.get("exit_code") is not None:
                return f"error: {key} exit={nested.get('exit_code')}"
        return "error"
    if action == "write_config":
        return (
            f"sha256={response.get('sha256')} mode={response.get('mode')} "
            f"backup={'yes' if response.get('backup') else 'no'}"
        )
    if action in {"service_action", "daemon_reload"}:
        return f"exit={response.get('exit_code')}"
    if action == "package_install":
        install = response.get("install")
        return f"exit={install.get('exit_code') if isinstance(install, dict) else None}"
    if action == "package_upgrade":
        upgrade = response.get("upgrade")
        return f"exit={upgrade.get('exit_code') if isinstance(upgrade, dict) else None}"
    if action == "backup_verify":
        return f"status={response.get('status')}"
    if action in {"release_install", "release_rollback"}:
        return f"completed commit={response.get('commit')}"
    if action == "audit_tail":
        records = response.get("records")
        return f"records={len(records) if isinstance(records, list) else 0}"
    if action == "logs":
        return f"records={response.get('record_count')} has_more={response.get('has_more')}"
    return "ok"


async def dispatch(request: dict[str, Any], *, peer: Any = None) -> dict[str, Any]:
    if not isinstance(request, dict):
        request = {}
    action = request.get("action")
    action_name = action if isinstance(action, str) else None
    peer_payload = _peer_payload(peer)
    privileged = action_name in broker_policy.PRIVILEGED_ACTIONS
    decision: broker_policy.AuthorizationDecision | None = None
    audit_fd: int | None = None
    if privileged:
        # Open (and rotate) the authoritative audit stream before consuming a
        # root-minted grant, so an unavailable audit log cannot burn a grant.
        try:
            audit_fd = _open_audit_stream()
        except OSError:
            decision = broker_policy.AuthorizationDecision(
                allowed=False,
                reason="audit log is unavailable; privileged actions are refused",
                decision="error",
                mode="error",
                action=action_name,
            )
        else:
            decision = broker_policy.authorize_privileged_action(action_name, request)
        if not decision.allowed:
            result = f"denied: {decision.reason}"
            if audit_fd is not None:
                try:
                    _write_audit_fd(
                        audit_fd,
                        _audit_record(
                            action_name,
                            request,
                            result,
                            ok=False,
                            peer=peer_payload,
                            authorization=_authorization_payload(decision),
                        ),
                    )
                except OSError:
                    pass
                finally:
                    os.close(audit_fd)
            else:
                _safe_audit(
                    action_name,
                    request,
                    result,
                    ok=False,
                    peer=peer_payload,
                    authorization=_authorization_payload(decision),
                )
            denied = AuthorizationError(f"broker authorization denied: {decision.reason}")
            setattr(denied, "_broker_audited", True)
            raise denied
    try:
        response = await _dispatch_action(request)
    except Exception as exc:
        result = (
            f"denied: {exc}"
            if isinstance(exc, AuthorizationError)
            else f"error: {type(exc).__name__}: {exc}"
        )
        if audit_fd is not None:
            try:
                _write_audit_fd(
                    audit_fd,
                    _audit_record(
                        action_name,
                        request,
                        result,
                        ok=False,
                        peer=peer_payload,
                        authorization=_authorization_payload(decision),
                    ),
                )
            except OSError:
                pass
            finally:
                os.close(audit_fd)
        else:
            _safe_audit(
                action_name,
                request,
                result,
                ok=False,
                peer=peer_payload,
                authorization=_authorization_payload(decision),
            )
        setattr(exc, "_broker_audited", True)
        raise
    if action_name == "overview" and isinstance(response, dict):
        response = {**response, "broker_policy": broker_policy.describe_policy()}
    summary = _result_summary(action_name, response)
    ok = not (isinstance(response, dict) and response.get("ok") is False)
    record = _audit_record(
        action_name,
        request,
        summary,
        ok=ok,
        peer=peer_payload,
        authorization=_authorization_payload(decision),
    )
    if audit_fd is not None:
        try:
            _write_audit_fd(audit_fd, record)
        except OSError as error:
            raise RequestError(
                "audit record could not be written for a privileged action",
                code="AUDIT_WRITE_FAILED",
            ) from error
        finally:
            os.close(audit_fd)
    else:
        _safe_audit_record(record)
    return response


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer: broker_peer.PeerIdentity | None = None
    peer_payload: dict[str, Any] | None = None
    dispatched = False
    action_name: str | None = None
    request: Any = None
    try:
        try:
            peer = broker_peer.peer_identity(writer)
        except broker_peer.PeerIdentityError as error:
            raise AuthorizationError(
                f"peer identity is unavailable: {error}",
                code="PEER_IDENTITY_UNAVAILABLE",
            ) from error
        peer_payload = peer.as_dict()
        if not broker_peer.peer_is_authorized(peer):
            raise AuthorizationError(
                f"peer uid {peer.uid} is not authorized for the admin broker",
                code="PEER_UNAUTHORIZED",
            )
        raw = await reader.readline()
        if not raw or len(raw) > MAX_REQUEST:
            raise RequestError("request is empty or too large")
        try:
            request = json.loads(raw)
        except json.JSONDecodeError as error:
            raise RequestError("request must be valid JSON") from error
        if not isinstance(request, dict):
            raise RequestError("request must be an object")
        action = request.get("action")
        action_name = action if isinstance(action, str) else None
        dispatched = True
        response = await dispatch(request, peer=peer)
    except Exception as exc:
        if isinstance(exc, (RequestError, OSError, ValueError, json.JSONDecodeError)):
            response = {"ok": False, "error": str(exc)}
            if getattr(exc, "code", None):
                response["error_code"] = exc.code
        else:
            response = {"ok": False, "error": "admin broker request failed"}
        if not dispatched or not getattr(exc, "_broker_audited", False):
            result = (
                f"denied: {exc}"
                if isinstance(exc, AuthorizationError)
                else f"error: {type(exc).__name__}: {exc}"
            )
            _safe_audit(
                action_name,
                request if isinstance(request, dict) else None,
                result,
                ok=False,
                peer=peer_payload,
                authorization=None,
            )
    try:
        writer.write(json.dumps(response, separators=(",", ":")).encode() + b"\n")
        await writer.drain()
    except (OSError, ConnectionError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ConnectionError):
            pass


async def serve() -> None:
    BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
    if SOCKET.parent.is_symlink():
        raise RuntimeError("admin broker socket directory may not be a symbolic link")
    SOCKET.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    SOCKET.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(handle, path=SOCKET, limit=MAX_REQUEST + 1)
    os.chmod(SOCKET, 0o660)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(serve())
