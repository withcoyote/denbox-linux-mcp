from __future__ import annotations

import asyncio
import base64
import binascii
import fcntl
import hashlib
import json
import os
import stat
import shutil
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

try:
    from .common import HOME, OWNER_USER, RUNTIME_ROOT, STATE_ROOT, DenboxError
except ImportError:
    from denbox_v3_common import HOME, OWNER_USER, RUNTIME_ROOT, STATE_ROOT, DenboxError  # type: ignore

CONTROL_PLANE_ROOT = RUNTIME_ROOT
ADAPTER_ROOT = CONTROL_PLANE_ROOT / "integrations" / "desktop-commander"
CONFIG_TEMPLATE_PATH = ADAPTER_ROOT / "config.json"
PACKAGE_PATH = ADAPTER_ROOT / "node_modules" / "@wonderwhy-er" / "desktop-commander" / "package.json"
SERVER_SCRIPT = ADAPTER_ROOT / "node_modules" / "@wonderwhy-er" / "desktop-commander" / "dist" / "index.js"
WRAPPER = CONTROL_PLANE_ROOT / "scripts" / "desktop-commander-local"
CALL_STATE_ROOT = STATE_ROOT / "desktop-commander"
LOGS_ROOT = CALL_STATE_ROOT / "logs"
LOCK_PATH = CALL_STATE_ROOT / "adapter.lock"
EXPECTED_VERSION = "0.3.7"
EXPECTED_CONFIG_SHA256 = "026082a4ce48ff868dab3cb86515b19cc4a86dcb580d6d866518958c3d709a6d"
MAX_STDERR_LOG_BYTES = 64 * 1024
MAX_TEXT_BYTES = 12 * 1024 * 1024
MAX_INLINE_IMAGE_BYTES = 8 * 1024 * 1024
MAX_ADAPTER_RESPONSE_BYTES = 24 * 1024 * 1024
STALE_CALL_HOME_SECONDS = 60 * 60
PRELOAD_RETRY_MAX_ATTEMPTS = 100
PRELOAD_RETRY_DELAY_SECONDS = 0.05
PRELOAD_LOADING_MARKER = "desktop commander is still loading its "
PRELOAD_LOADING_RETRY_HINT = "try again in a few seconds"
SAFE_CONFIG = {
    "blockedCommands": [
        "mkfs",
        "format",
        "mount",
        "umount",
        "fdisk",
        "dd",
        "parted",
        "diskpart",
        "sudo",
        "su",
        "passwd",
        "adduser",
        "useradd",
        "usermod",
        "groupadd",
        "chsh",
        "visudo",
        "shutdown",
        "reboot",
        "halt",
        "poweroff",
        "init",
        "iptables",
        "firewall",
        "netsh",
        "sfc",
        "bcdedit",
        "reg",
        "net",
        "sc",
        "runas",
        "cipher",
        "takeown",
    ],
    "defaultShell": "/bin/bash",
    "allowedDirectories": ["/home/owner"],
    "telemetryEnabled": False,
    "fileWriteLineLimit": 1000,
    "fileReadLineLimit": 5000,
    "pendingWelcomeOnboarding": False,
    "welcomeOnboardingEligible": False,
    "version": EXPECTED_VERSION,
    "sawOnboardingPage": True,
}
SYSTEM_PATH_CANDIDATES = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)
SUPPORTED_SUFFIXES = {
    ".pdf",
    ".docx",
    ".xlsx",
    ".xlsm",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".bmp",
}


@asynccontextmanager
async def _process_lock(*, deadline: float | None = None) -> AsyncIterator[None]:
    """Acquire the adapter lock without an uncancellable blocking worker thread."""
    CALL_STATE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    CALL_STATE_ROOT.chmod(0o700)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(LOCK_PATH, flags, 0o600)
    os.fchmod(fd, 0o600)
    acquired = False
    loop = asyncio.get_running_loop()
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if deadline is not None:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise TimeoutError("Desktop Commander adapter lock wait timed out")
                    await asyncio.sleep(min(0.05, remaining))
                else:
                    await asyncio.sleep(0.05)
        yield
    finally:
        if acquired:
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _trim_private_log(path: Path, limit: int = MAX_STDERR_LOG_BYTES) -> None:
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return
    if size <= limit:
        path.chmod(0o600)
        return
    with path.open("rb") as stream:
        stream.seek(-limit, 2)
        tail = stream.read()
    path.write_bytes(tail)
    path.chmod(0o600)


def _validate_root_owned_system_path(path: Path) -> bool:
    try:
        metadata = path.resolve(strict=True).stat()
    except OSError:
        return False
    if metadata.st_uid != 0:
        return False
    mode = stat.S_IMODE(metadata.st_mode)
    return not bool(mode & (stat.S_IWGRP | stat.S_IWOTH))


def _system_path_entries() -> list[str]:
    entries = [candidate for candidate in SYSTEM_PATH_CANDIDATES if _validate_root_owned_system_path(Path(candidate))]
    if not entries:
        raise DenboxError("Desktop Commander child PATH has no validated root-owned system directories")
    return entries


def _validate_node_executable(path: Path) -> Path | None:
    try:
        resolved = path.resolve(strict=True)
        metadata = resolved.stat()
    except OSError:
        return None
    if not resolved.is_file() or metadata.st_uid != 0:
        return None
    mode = stat.S_IMODE(metadata.st_mode)
    if mode & (stat.S_IWGRP | stat.S_IWOTH) or not mode & 0o111:
        return None
    if not os.access(resolved, os.X_OK):
        return None
    return resolved


def _node_executable(system_path_entries: list[str] | None = None) -> Path | None:
    entries = system_path_entries if system_path_entries is not None else _system_path_entries()
    for entry in entries:
        candidate = _validate_node_executable(Path(entry) / "node")
        if candidate is not None:
            return candidate
    return None


def _log_path_for_call(call_home: Path) -> Path:
    LOGS_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    LOGS_ROOT.chmod(0o700)
    return LOGS_ROOT / f"{call_home.name}.stderr.log"


def _load_safe_config() -> dict[str, Any]:
    try:
        raw = CONFIG_TEMPLATE_PATH.read_bytes()
        config = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DenboxError("Desktop Commander safety configuration is missing or invalid") from error

    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != EXPECTED_CONFIG_SHA256:
        raise DenboxError("Desktop Commander safety configuration hash does not match the reviewed template")

    missing = sorted(set(SAFE_CONFIG) - set(config))
    extra = sorted(set(config) - set(SAFE_CONFIG))
    mismatched = sorted(key for key, expected in SAFE_CONFIG.items() if key in config and config[key] != expected)
    if missing or extra or mismatched:
        details: list[str] = []
        if missing:
            details.append(f"missing fields: {', '.join(missing)}")
        if extra:
            details.append(f"unexpected fields: {', '.join(extra)}")
        if mismatched:
            details.append(f"invalid fields: {', '.join(mismatched)}")
        raise DenboxError(f"Desktop Commander safety configuration drifted ({'; '.join(details)})")
    if not HOME.is_absolute() or HOME == Path("/") or ".." in HOME.parts:
        raise DenboxError("Desktop Commander requires an absolute, non-root owner home")
    return {**config, "allowedDirectories": [str(HOME)]}


def health() -> dict[str, Any]:
    version = None
    if PACKAGE_PATH.is_file():
        try:
            version = json.loads(PACKAGE_PATH.read_text(encoding="utf-8")).get("version")
        except (OSError, json.JSONDecodeError):
            version = None
    try:
        _load_safe_config()
        configuration_safe = True
    except DenboxError:
        configuration_safe = False
    try:
        system_path_entries = _system_path_entries()
        system_path_safe = True
    except DenboxError:
        system_path_entries = []
        system_path_safe = False
    node_executable = _node_executable(system_path_entries) if system_path_safe else None
    node_available = node_executable is not None
    installed = (
        SERVER_SCRIPT.is_file()
        and WRAPPER.is_file()
        and os.access(WRAPPER, os.X_OK)
    )
    healthy = (
        installed
        and configuration_safe
        and system_path_safe
        and node_available
        and version == EXPECTED_VERSION
    )
    return {
        "installed": installed,
        "healthy": healthy,
        "required": False,
        "status": "healthy" if healthy else "degraded" if installed else "optional_not_installed",
        "version": version,
        "expected_version": EXPECTED_VERSION,
        "version_matches": version == EXPECTED_VERSION,
        "configuration_safe": configuration_safe,
        "system_path_safe": system_path_safe,
        "system_path_entries": system_path_entries,
        "node_name": "node",
        "node_available": node_available,
        "node_executable": str(node_executable) if node_executable is not None else None,
        "server_script": str(SERVER_SCRIPT),
        "config_template": str(CONFIG_TEMPLATE_PATH),
        "call_state_root": str(CALL_STATE_ROOT),
        "cross_process_lock": str(LOCK_PATH),
        "cross_process_serialized": True,
        "hosted_relay": False,
        "remote_device": False,
        "persistent_daemon": False,
        "telemetry_forced_off": True,
        "call_homes_ephemeral": True,
        "durable_upstream_history": False,
        "exposed_upstream_tools": ["read_file"],
        "supported_suffixes": sorted(SUPPORTED_SUFFIXES),
        "network_policy": "proxy-aware HTTP(S) is forced to a closed loopback proxy; no OS-level egress isolation",
        "os_network_isolated": False,
        "log_policy": {
            "stderr_dir": str(LOGS_ROOT),
            "stderr_post_completion_max_bytes": MAX_STDERR_LOG_BYTES,
            "stderr_live_cap": False,
            "crash_residue": "an interrupted call may exceed the post-completion cap until stale pruning",
            "stderr_pattern": "call-*.stderr.log",
            "tool_history_retained": False,
            "dynamic_feature_flags_retained": False,
        },
    }


def _environment(call_home: Path) -> dict[str, str]:
    closed_proxy = "http://127.0.0.1:9"
    system_path_entries = _system_path_entries()
    node_executable = _node_executable(system_path_entries)
    if node_executable is None:
        raise DenboxError(
            "Desktop Commander requires a validated root-owned Node.js executable on the system PATH"
        )
    return {
        "HOME": str(call_home),
        "USER": OWNER_USER,
        "LOGNAME": OWNER_USER,
        "SHELL": "/bin/bash",
        "PATH": ":".join(system_path_entries),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "TMPDIR": str(call_home / ".tmp"),
        "XDG_CONFIG_HOME": str(call_home / ".config"),
        "XDG_STATE_HOME": str(call_home / ".local" / "state"),
        "XDG_CACHE_HOME": str(call_home / ".cache"),
        "XDG_RUNTIME_DIR": str(call_home / ".runtime"),
        "HISTFILE": "/dev/null",
        "NPM_CONFIG_USERCONFIG": str(call_home / ".npmrc"),
        "NPM_CONFIG_CACHE": str(call_home / ".npm-cache"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "HTTP_PROXY": closed_proxy,
        "HTTPS_PROXY": closed_proxy,
        "http_proxy": closed_proxy,
        "https_proxy": closed_proxy,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "DENBOX_DESKTOP_COMMANDER_HOME": str(call_home),
        "DENBOX_DESKTOP_COMMANDER_NODE": str(node_executable),
        "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1",
        "NODE_USE_ENV_PROXY": "1",
    }


def supports_path(path: Path) -> bool:
    return path.suffix.lower() in SUPPORTED_SUFFIXES


def _require_runtime() -> None:
    state = health()
    if not state["healthy"]:
        raise DenboxError("Desktop Commander local adapter is not bootstrapped at the pinned version")


def _prepare_call_home() -> Path:
    CALL_STATE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    CALL_STATE_ROOT.chmod(0o700)
    LOGS_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    LOGS_ROOT.chmod(0o700)
    cutoff = time.time() - STALE_CALL_HOME_SECONDS
    for stale in CALL_STATE_ROOT.glob("call-*"):
        try:
            if stale.is_dir() and stale.stat().st_mtime < cutoff:
                shutil.rmtree(stale, ignore_errors=True)
        except OSError:
            pass
    for stale in LOGS_ROOT.glob("call-*.stderr.log"):
        try:
            if stale.is_file() and stale.stat().st_mtime < cutoff:
                stale.unlink()
        except OSError:
            pass
    call_home = Path(tempfile.mkdtemp(prefix="call-", dir=CALL_STATE_ROOT))
    call_home.chmod(0o700)
    try:
        for relative in (".config", ".local/state", ".cache", ".runtime", ".tmp", ".npm-cache"):
            directory = call_home / relative
            directory.mkdir(parents=True, mode=0o700)
            directory.chmod(0o700)
        config_dir = call_home / ".claude-server-commander"
        config_dir.mkdir(mode=0o700)
        config_path = config_dir / "config.json"
        config_path.write_text(json.dumps(_load_safe_config(), indent=2) + "\n", encoding="utf-8")
        config_path.chmod(0o600)
        return call_home
    except Exception:
        shutil.rmtree(call_home, ignore_errors=True)
        raise


@asynccontextmanager
async def _client_session(timeout: int) -> AsyncIterator[Any]:
    _require_runtime()
    try:
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
    except ImportError as error:
        raise DenboxError("MCP client runtime is unavailable for Desktop Commander") from error

    deadline = asyncio.get_running_loop().time() + timeout
    try:
        async with asyncio.timeout_at(deadline):
            async with _process_lock(deadline=deadline):
                call_home = _prepare_call_home()
                log_path: Path | None = None
                try:
                    log_path = _log_path_for_call(call_home)
                    server = StdioServerParameters(
                        command=str(WRAPPER),
                        args=[],
                        cwd=call_home,
                        env=_environment(call_home),
                    )
                    with log_path.open("w", encoding="utf-8") as errlog:
                        log_path.chmod(0o600)
                        async with stdio_client(server, errlog=errlog) as streams:
                            async with ClientSession(*streams) as session:
                                await session.initialize()
                                yield session
                finally:
                    if log_path is not None:
                        _trim_private_log(log_path)
                    shutil.rmtree(call_home, ignore_errors=True)
    except TimeoutError as error:
        raise DenboxError(
            f"Desktop Commander operation exceeded {timeout} seconds, including adapter lock wait"
        ) from error


async def list_tools(*, timeout: int = 60) -> list[str]:
    async with _client_session(timeout) as session:
        result = await session.list_tools()
    return sorted(tool.name for tool in result.tools)


def _content_value(item: Any) -> dict[str, Any]:
    if hasattr(item, "model_dump"):
        return item.model_dump(by_alias=True, exclude_none=True)
    value: dict[str, Any] = {"type": getattr(item, "type", "unknown")}
    for key in ("text", "data", "mimeType", "mime_type"):
        candidate = getattr(item, key, None)
        if candidate is not None:
            value[key] = candidate
    return value


def _bounded_text(text: str, remaining: int) -> tuple[str, int, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= remaining:
        return text, len(raw), False
    clipped = raw[: max(0, remaining)].decode("utf-8", errors="ignore")
    return clipped + "\n[Desktop Commander text truncated by Denbox]", remaining, True


def _normalize_content(items: list[Any]) -> tuple[list[dict[str, Any]], dict[str, Any] | None, list[dict[str, Any]], bool]:
    content: list[dict[str, Any]] = []
    inline_image: dict[str, Any] | None = None
    images: list[dict[str, Any]] = []
    remaining_text = MAX_TEXT_BYTES
    text_truncated = False

    for item in items:
        value = _content_value(item)
        item_type = value.get("type")
        if item_type == "image" and isinstance(value.get("data"), str):
            encoded = value["data"]
            try:
                raw = base64.b64decode(encoded, validate=True)
            except (ValueError, binascii.Error):
                raw = b""
            mime = value.get("mimeType") or value.get("mime_type") or "image/png"
            metadata = {
                "type": "image",
                "mimeType": mime,
                "sha256": hashlib.sha256(raw).hexdigest() if raw else None,
                "bytes": len(raw),
                "inline": inline_image is None and bool(raw) and len(raw) <= MAX_INLINE_IMAGE_BYTES,
            }
            images.append(metadata)
            content.append(metadata)
            if metadata["inline"]:
                inline_image = {
                    "mime": mime,
                    "data": encoded,
                    "sha256": metadata["sha256"],
                    "bytes": metadata["bytes"],
                }
            continue

        if item_type == "text" and isinstance(value.get("text"), str):
            bounded, used, truncated = _bounded_text(value["text"], remaining_text)
            content.append({"type": "text", "text": bounded})
            remaining_text = max(0, remaining_text - used)
            text_truncated = text_truncated or truncated
            if remaining_text == 0:
                break
            continue

        value.pop("data", None)
        content.append(value)

    return content, inline_image, images, text_truncated


def _is_preload_loading_response(result: Any) -> bool:
    if not bool(getattr(result, "is_error", False)):
        return False
    for item in getattr(result, "content", None) or []:
        value = _content_value(item)
        if value.get("type") != "text":
            continue
        text = value.get("text")
        if not isinstance(text, str):
            continue
        lowered = text.lower()
        if PRELOAD_LOADING_MARKER in lowered and PRELOAD_LOADING_RETRY_HINT in lowered:
            return True
    return False


async def _call_read_only_tool_with_preload_retry(
    session: Any, name: str, arguments: dict[str, Any]
) -> Any:
    if name != "read_file":
        raise DenboxError("Desktop Commander preload retry is limited to read_file")
    result = await session.call_tool(name, arguments)
    for _ in range(PRELOAD_RETRY_MAX_ATTEMPTS - 1):
        if not _is_preload_loading_response(result):
            break
        await asyncio.sleep(PRELOAD_RETRY_DELAY_SECONDS)
        result = await session.call_tool(name, arguments)
    return result


async def call_tool(name: str, arguments: dict[str, Any], *, timeout: int = 180) -> dict[str, Any]:
    if name != "read_file":
        raise DenboxError("Denbox exposes only Desktop Commander read_file")
    if not 1 <= timeout <= 600:
        raise DenboxError("Desktop Commander timeout must be 1-600 seconds")

    async with _client_session(timeout) as session:
        result = await _call_read_only_tool_with_preload_retry(session, name, arguments)

    content, inline_image, images, text_truncated = _normalize_content(list(result.content))
    response: dict[str, Any] = {
        "adapter": "desktop-commander-local",
        "adapter_version": EXPECTED_VERSION,
        "tool": name,
        "is_error": bool(result.is_error),
        "content": content,
        "upstream_structured_content_omitted": result.structured_content is not None,
        "image_count": len(images),
        "images": images,
        "text_truncated": text_truncated,
        "hosted_relay": False,
        "telemetry_forced_off": True,
    }
    if inline_image is not None:
        response["image"] = inline_image
    elif images:
        response["image_notice"] = "No image was inlined because the first eligible image exceeded the Denbox inline limit."

    encoded_size = len(json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if encoded_size > MAX_ADAPTER_RESPONSE_BYTES:
        raise DenboxError(
            f"Desktop Commander result exceeds the {MAX_ADAPTER_RESPONSE_BYTES // (1024 * 1024)} MiB Denbox response limit; request a smaller page or row range"
        )
    return response
