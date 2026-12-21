"""Stat-keyed project registry cache with an explicit-path fallback.

Avoids re-parsing YAML for every owner action and removes the definition-time
default path binding trap (callers pass the current path explicitly).
"""

from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import Any, Callable

try:
    from .common import load_registry as _default_load_registry
except ImportError:  # pragma: no cover - flat-module fallback
    from denbox_v3_common import load_registry as _default_load_registry  # type: ignore

_LOCK = threading.RLock()
_REGISTRY_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}
_SHA_CACHE: dict[tuple[Any, ...], str] = {}
_MAX_CACHE_ENTRIES = 16


def _stat_key(path: Path) -> tuple[Any, ...] | None:
    try:
        info = path.stat()
    except OSError:
        return None
    return (str(path), info.st_mtime_ns, info.st_size, getattr(info, "st_ino", 0))


def _trim(cache: dict[tuple[Any, ...], Any], path_text: str) -> None:
    if len(cache) <= _MAX_CACHE_ENTRIES:
        return
    for key in [item for item in cache if item[0] == path_text][:-1]:
        cache.pop(key, None)


def clear_registry_cache() -> None:
    with _LOCK:
        _REGISTRY_CACHE.clear()
        _SHA_CACHE.clear()


def load_registry(path: Path | str, *, loader: Callable[[Path], dict[str, Any]] | None = None) -> dict[str, Any]:
    """Load and validate the registry, caching by file stat identity."""
    registry_path = Path(path)
    load = loader or _default_load_registry
    key = _stat_key(registry_path)
    if key is not None:
        key = (*key, id(load))
        with _LOCK:
            cached = _REGISTRY_CACHE.get(key)
            if cached is not None:
                return cached
    payload = load(registry_path)
    if key is not None:
        with _LOCK:
            _REGISTRY_CACHE[key] = payload
            _trim(_REGISTRY_CACHE, str(registry_path))
    return payload


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def registry_sha256(path: Path | str) -> str:
    """Return the registry SHA-256, keyed by file stat identity."""
    registry_path = Path(path)
    key = _stat_key(registry_path)
    if key is not None:
        with _LOCK:
            cached = _SHA_CACHE.get(key)
            if cached is not None:
                return cached
    digest = _sha256_file(registry_path)
    if key is not None:
        with _LOCK:
            _SHA_CACHE[key] = digest
            _trim(_SHA_CACHE, str(registry_path))
    return digest
