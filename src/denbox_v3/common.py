from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import os
import re
import shlex
import signal
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any


API_VERSION = "3.0.0-alpha.24"
SCHEMA_GENERATION = "2026-12-21.1"
OWNER_USER = os.environ.get("DENBOX_OWNER_USER", "owner")
GATEWAY_USER = os.environ.get("DENBOX_GATEWAY_USER", "chatgpt")
HOME = Path(os.environ.get("DENBOX_OWNER_HOME", f"/home/{OWNER_USER}"))
PROJECTS_ROOT = HOME / "Projects"


def _resolve_runtime_root() -> Path:
    package_root = Path(__file__).resolve().parent
    checkout_root = package_root.parents[1]
    if (checkout_root / "pyproject.toml").is_file() and (checkout_root / "src" / "denbox_v3").is_dir():
        return checkout_root
    candidates = [Path(sys.prefix) / "share" / "denbox"]
    base_prefix = Path(sys.base_prefix)
    if base_prefix != Path(sys.prefix):
        candidates.append(base_prefix / "share" / "denbox")
    try:
        import site

        if site.USER_BASE:
            candidates.append(Path(site.USER_BASE) / "share" / "denbox")
    except Exception:
        pass
    for candidate in candidates:
        if (candidate / "src" / "denbox_v3" / "ui").is_dir():
            return candidate
    return checkout_root


RUNTIME_ROOT = _resolve_runtime_root()
REPO_ROOT = Path(os.environ.get("DENBOX_REPO_ROOT", str(PROJECTS_ROOT / "active" / "Denbox")))
REGISTRY_PATH = Path(os.environ.get("DENBOX_REGISTRY", str(REPO_ROOT / "config" / "projects.yaml")))
STATE_ROOT = Path(os.environ.get("DENBOX_V3_STATE_ROOT", str(HOME / ".local" / "state" / "denbox-v3")))
OWNER_SOCKET = Path("/run/denbox-v3-owner/owner.sock")
ADMIN_SOCKET = Path("/run/denbox-admin-broker/admin.sock")
PROXY = os.environ.get("DENBOX_PROXY", "http://127.77.77.1:8888")
MAX_OUTPUT = 512 * 1024
MAX_FILE_READ = 16 * 1024 * 1024
MAX_REQUEST = 8 * 1024 * 1024
SHELL_EXEC_MAX_SECONDS = 90

SECRET_COMPONENT = re.compile(
    r"^(?:"
    r"\.(?:secret|secrets|token|credentials?|auth)(?:[._-].*)?"
    r"|(?:secret|token|credentials?|auth|private[._-]?key|api[._-]?key|"
    r"client[._-]?secret|access[._-]?token|refresh[._-]?token|"
    r"service[._-]?account)(?:\.(?:json|ya?ml|toml|ini|conf|cfg))?"
    r"|id_(?:rsa|ed25519)"
    r")$",
    re.IGNORECASE,
)
SECRET_FILE = re.compile(r"(?:^\.env(?:\..*)?$|\.(?:pem|key|p12|pfx|keystore)$)", re.IGNORECASE)
DENIED_READ_PATHS = tuple(
    HOME / value
    for value in (
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker/config.json",
        ".config/gh/hosts.yml",
        ".config/denbox-secrets",
        ".config/cloudflared",
        ".wrangler",
        ".codex/auth.json",
        ".codex/.credentials.json",
        ".npmrc",
        ".pypirc",
        ".netrc",
    )
)


class DenboxError(ValueError):
    pass


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_bytes(path: Path, value: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        if mode is None:
            mode = (path.stat().st_mode & 0o777) if path.exists() else 0o640
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            dir_fd = None
        if dir_fd is not None:
            try:
                os.fsync(dir_fd)
            except OSError:
                pass
            finally:
                os.close(dir_fd)
    finally:
        Path(temporary).unlink(missing_ok=True)


def atomic_write_text(path: Path, value: str, mode: int | None = None) -> None:
    atomic_write_bytes(path, value.encode("utf-8"), mode)


def atomic_write_json(path: Path, value: Any, mode: int = 0o600) -> None:
    atomic_write_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n", mode)


def load_registry(path: Path = REGISTRY_PATH) -> dict[str, Any]:
    if not path.is_file():
        raise DenboxError(f"project registry is missing: {path}")
    try:
        import yaml
    except ModuleNotFoundError as error:
        raise DenboxError("PyYAML is required to load the project registry") from error
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise DenboxError("project registry must be a schema_version 1 mapping")
    projects = payload.get("projects")
    if not isinstance(projects, dict) or not projects:
        raise DenboxError("project registry must define at least one project")
    for slug, project in projects.items():
        if not isinstance(slug, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", slug):
            raise DenboxError(f"invalid project slug: {slug!r}")
        if not isinstance(project, dict):
            raise DenboxError(f"project {slug} must be a mapping")
        raw_path = project.get("path")
        if not isinstance(raw_path, str) or not raw_path.startswith(f"{HOME}/"):
            raise DenboxError(f"project {slug} path must be beneath {HOME}")
    return payload


def registry_sha256(path: Path = REGISTRY_PATH) -> str:
    return sha256_file(path)


def get_project(slug: str, registry: dict[str, Any] | None = None) -> dict[str, Any]:
    registry = registry or load_registry()
    project = registry["projects"].get(slug)
    if not isinstance(project, dict):
        repository_matches = [
            (project_slug, repository_name)
            for project_slug, project_data in registry["projects"].items()
            for repository_name in (project_data.get("repositories") or {})
            if repository_name == slug
        ]
        if len(repository_matches) == 1:
            project_slug, repository_name = repository_matches[0]
            raise DenboxError(
                f"unknown project: {slug}; use project={project_slug!r} and repository={repository_name!r}"
            )
        close = difflib.get_close_matches(slug, registry["projects"], n=1, cutoff=0.6)
        hint = f"; did you mean {close[0]!r}?" if close else ""
        raise DenboxError(f"unknown project: {slug}{hint}")
    return project


def get_repository(project_slug: str, repo_name: str | None = None, registry: dict[str, Any] | None = None) -> tuple[str, dict[str, Any]]:
    project = get_project(project_slug, registry)
    repositories = project.get("repositories") or {}
    if not isinstance(repositories, dict) or not repositories:
        raise DenboxError(f"project {project_slug} has no registered Git repository")
    if repo_name is None:
        if len(repositories) != 1:
            raise DenboxError(f"project {project_slug} has multiple repositories; specify repository")
        repo_name = next(iter(repositories))
    repository = repositories.get(repo_name)
    if not isinstance(repository, dict):
        choices = ", ".join(sorted(repositories))
        raise DenboxError(
            f"unknown repository {repo_name!r} for project {project_slug}; available repositories: {choices}"
        )
    return repo_name, repository


@lru_cache(maxsize=8)
def resolved_denied_read_paths(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    return tuple(path.resolve(strict=False) for path in paths)


@lru_cache(maxsize=8)
def resolved_denied_read_path_strings(paths: tuple[Path, ...]) -> tuple[str, ...]:
    return tuple(os.fspath(path) for path in resolved_denied_read_paths(paths))


def is_secret_like_lexical(path: Path | str) -> bool:
    absolute = os.path.abspath(os.fspath(path))
    for denied in resolved_denied_read_path_strings(DENIED_READ_PATHS):
        if absolute == denied or absolute.startswith(denied + os.sep):
            return True
    name = os.path.basename(absolute)
    return bool(SECRET_COMPONENT.search(name) or SECRET_FILE.search(name))


def is_secret_like(path: Path) -> bool:
    resolved = path.resolve(strict=False)
    return is_secret_like_lexical(resolved)


def closest_existing_owner_path(path: Path) -> Path | None:
    """Return one safe close sibling for the first missing path component."""
    if not path.is_absolute() or not path.is_relative_to(HOME) or is_secret_like_lexical(path):
        return None
    missing: list[str] = []
    probe = path
    while not probe.exists() and probe != HOME and probe.parent != probe:
        missing.insert(0, probe.name)
        probe = probe.parent
    if not missing or not probe.is_dir() or is_secret_like_lexical(probe):
        return None
    try:
        resolved_probe = probe.resolve(strict=True)
        resolved_home = HOME.resolve(strict=True)
        if not resolved_probe.is_relative_to(resolved_home):
            return None
        names = [
            child.name
            for child in resolved_probe.iterdir()
            if not child.name.startswith(".") and not is_secret_like_lexical(child)
        ]
    except OSError:
        return None
    matches = difflib.get_close_matches(missing[0], names, n=1, cutoff=0.6)
    return resolved_probe / matches[0] if matches else None


def resolve_owner_path(
    value: str,
    *,
    must_exist: bool = False,
    directory: bool | None = None,
    allow_secret: bool = False,
    for_write: bool = False,
) -> Path:
    if not isinstance(value, str) or not value or "\0" in value:
        raise DenboxError("path must be a non-empty string")
    lexical = Path(value) if Path(value).is_absolute() else HOME / value
    if ".." in lexical.parts:
        raise DenboxError("path may not contain ..")
    if for_write and lexical.is_symlink():
        raise DenboxError("structured mutation does not replace symlinks")
    try:
        path = lexical.resolve(strict=must_exist)
    except FileNotFoundError as error:
        close = closest_existing_owner_path(lexical)
        hint = f"; closest existing match: {close}" if close is not None else ""
        raise DenboxError(f"path does not exist{hint}") from error
    if not path.is_relative_to(HOME):
        raise DenboxError(f"path must remain beneath {HOME}")
    if not allow_secret and is_secret_like(path):
        raise DenboxError("secret-like paths are unavailable through structured file tools; use an approved credentialed operation")
    if directory is True and (not path.exists() or not path.is_dir()):
        raise DenboxError("path must be an existing directory")
    if directory is False and (not path.exists() or not path.is_file()):
        raise DenboxError("path must be an existing regular file")
    return path


def command_environment(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    user_runtime_dir = f"/run/user/{os.getuid()}"
    env.update(
        {
            "HOME": str(HOME),
            "USER": OWNER_USER,
            "LOGNAME": OWNER_USER,
            "PATH": f"{HOME}/bin:{HOME}/.local/bin:{HOME}/.npm-global/bin:/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HTTP_PROXY": PROXY,
            "HTTPS_PROXY": PROXY,
            "http_proxy": PROXY,
            "https_proxy": PROXY,
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
            "NODE_USE_ENV_PROXY": "1",
            "XDG_RUNTIME_DIR": user_runtime_dir,
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={user_runtime_dir}/bus",
        }
    )
    if extra:
        env.update(extra)
    return env


EXECUTION_SCOPE_ENV = "DENBOX_EXECUTION_SCOPE"


def _proc_pids() -> list[int]:
    try:
        return [int(item.name) for item in Path("/proc").iterdir() if item.name.isdigit()]
    except OSError:
        return []


def _processes_in_execution_scope(process_group_id: int, marker: str) -> set[int]:
    marker_bytes = f"{EXECUTION_SCOPE_ENV}={marker}".encode("utf-8")
    current = os.getpid()
    matches: set[int] = set()
    for pid in _proc_pids():
        if pid == current:
            continue
        try:
            if os.getpgid(pid) == process_group_id:
                matches.add(pid)
                continue
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            values = (Path("/proc") / str(pid) / "environ").read_bytes().split(b"\0")
        except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
            continue
        if marker_bytes in values:
            matches.add(pid)
    return matches


def _signal_pids(pids: set[int], value: signal.Signals) -> int:
    sent = 0
    for pid in sorted(pids):
        try:
            os.kill(pid, value)
            sent += 1
        except (ProcessLookupError, PermissionError):
            continue
    return sent


async def cleanup_execution_descendants(
    process_group_id: int,
    marker: str,
    *,
    grace_seconds: float = 1.0,
) -> dict[str, Any]:
    initial = _processes_in_execution_scope(process_group_id, marker)
    term_sent = _signal_pids(initial, signal.SIGTERM)
    deadline = asyncio.get_running_loop().time() + grace_seconds
    remaining = set(initial)
    while remaining and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.05)
        remaining = _processes_in_execution_scope(process_group_id, marker)
    kill_sent = _signal_pids(remaining, signal.SIGKILL)
    kill_deadline = asyncio.get_running_loop().time() + grace_seconds
    final = set(remaining)
    while final and asyncio.get_running_loop().time() < kill_deadline:
        await asyncio.sleep(0.05)
        final = _processes_in_execution_scope(process_group_id, marker)
    return {
        "enabled": True,
        "survivors_found": len(initial),
        "term_signals_sent": term_sent,
        "kill_signals_sent": kill_sent,
        "survivors_remaining": len(final),
        "complete": not final,
    }


async def _read_process_stream(
    stream: asyncio.StreamReader,
) -> tuple[bytes, int]:
    retained = bytearray()
    total = 0
    while True:
        chunk = await stream.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        remaining = MAX_OUTPUT - len(retained)
        if remaining > 0:
            retained.extend(chunk[:remaining])
    return bytes(retained), total


async def _feed_process_stdin(
    process: asyncio.subprocess.Process,
    input_text: str | None,
) -> None:
    if input_text is None or process.stdin is None:
        return
    try:
        process.stdin.write(input_text.encode("utf-8"))
        await process.stdin.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        process.stdin.close()
        try:
            await process.stdin.wait_closed()
        except (BrokenPipeError, ConnectionResetError):
            pass


def _merge_cleanup_receipts(
    first: dict[str, Any] | None,
    second: dict[str, Any],
) -> dict[str, Any]:
    if first is None:
        return second
    return {
        "enabled": True,
        "survivors_found": max(
            int(first.get("survivors_found", 0)),
            int(second.get("survivors_found", 0)),
        ),
        "term_signals_sent": int(first.get("term_signals_sent", 0))
        + int(second.get("term_signals_sent", 0)),
        "kill_signals_sent": int(first.get("kill_signals_sent", 0))
        + int(second.get("kill_signals_sent", 0)),
        "survivors_remaining": int(second.get("survivors_remaining", 0)),
        "complete": second.get("complete") is True,
    }


async def execute(
    argv: list[str],
    *,
    cwd: Path = HOME,
    timeout: int = 300,
    input_text: str | None = None,
    extra_env: dict[str, str] | None = None,
    cleanup_descendants: bool = False,
) -> dict[str, Any]:
    if not isinstance(argv, list) or not argv or any(not isinstance(item, str) or not item or "\0" in item for item in argv):
        raise DenboxError("argv must be a non-empty list of valid strings")
    # Every bounded execution gets a unique inherited marker. Normal internal
    # commands keep their descendants on success, but any timeout can still find
    # a process that escaped the original process group. shell_exec additionally
    # cleans the scope after a successful parent exit.
    marker = uuid.uuid4().hex
    effective_env = dict(extra_env or {})
    effective_env[EXECUTION_SCOPE_ENV] = marker
    process = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd),
        env=command_environment(effective_env),
        stdin=asyncio.subprocess.PIPE if input_text is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    if process.stdout is None or process.stderr is None:
        raise DenboxError("command output pipes are unavailable")
    stdout_task = asyncio.create_task(_read_process_stream(process.stdout))
    stderr_task = asyncio.create_task(_read_process_stream(process.stderr))
    stdin_task = asyncio.create_task(_feed_process_stdin(process, input_text))
    cleanup: dict[str, Any] | None = None
    timed_out = False
    try:
        try:
            await asyncio.wait_for(process.wait(), timeout=timeout)
        except TimeoutError:
            # asyncio's subprocess wait can remain pending until inherited pipe
            # descriptors close even after the direct child has a return code.
            timed_out = process.returncode is None
            cleanup = await cleanup_execution_descendants(process.pid, marker)
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError as error:
                raise DenboxError(
                    "command process remained alive after bounded process-scope cleanup"
                ) from error

        if cleanup_descendants and cleanup is None:
            cleanup = await cleanup_execution_descendants(process.pid, marker)

        output_tasks = {stdout_task, stderr_task}
        _done, pending = await asyncio.wait(output_tasks, timeout=5)
        if pending:
            # A direct child can exit while a detached descendant retains its
            # stdout/stderr descriptors. Clean the inherited scope before
            # declaring the command timed out or abandoning its output.
            late_cleanup = await cleanup_execution_descendants(process.pid, marker)
            cleanup = _merge_cleanup_receipts(cleanup, late_cleanup)
            _done, pending = await asyncio.wait(pending, timeout=5)
        if pending:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            raise DenboxError(
                "command output pipes remained open after bounded process-scope cleanup"
            )
        await stdin_task
        stdout, stdout_total = stdout_task.result()
        stderr, stderr_total = stderr_task.result()
    except Exception:
        for task in (stdin_task, stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdin_task, stdout_task, stderr_task, return_exceptions=True)
        if process.returncode is None:
            emergency = await cleanup_execution_descendants(process.pid, marker)
            cleanup = _merge_cleanup_receipts(cleanup, emergency)
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                pass
        raise
    return {
        "exit_code": process.returncode,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
        "stdout_truncated": stdout_total > MAX_OUTPUT,
        "stderr_truncated": stderr_total > MAX_OUTPUT,
        "timed_out": timed_out,
        "descendant_cleanup": cleanup,
        "argv": argv,
        "cwd": str(cwd),
    }


def shell_join(argv: list[str]) -> str:
    return shlex.join(argv)


def bounded_file_read(path: Path, *, start: int = 0, length: int = 1024 * 1024) -> bytes:
    if start < 0 or length < 1 or length > MAX_FILE_READ:
        raise DenboxError(f"read range must be positive and no larger than {MAX_FILE_READ} bytes")
    with path.open("rb") as stream:
        stream.seek(start)
        return stream.read(length)
