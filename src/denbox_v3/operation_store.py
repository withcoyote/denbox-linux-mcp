"""Bounded, indexed storage helpers for owner operation receipts.

Metadata files remain authoritative; the summary index is a derived, crash-safe
cache (base JSON snapshot plus an append-only journal with compaction) that
keeps ``operation_status list`` and ``recent_operation_health`` fast as the
operation count grows. Retention pruning never removes in-flight operations or
operations marked ``recovery_required``.
"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterator

try:
    from .common import atomic_write_json
except ImportError:  # pragma: no cover - flat-module fallback
    from denbox_v3_common import atomic_write_json  # type: ignore

INDEX_BASE_NAME = ".summary-index.json"
INDEX_JOURNAL_NAME = ".summary-index.jsonl"
JOURNAL_COMPACT_LINES = 256
JOURNAL_COMPACT_BYTES = 256 * 1024

_LOCK = threading.RLock()
_CACHE: dict[str, dict[str, Any]] = {}


def event_fsync_enabled() -> bool:
    return os.environ.get("DENBOX_V3_EVENT_FSYNC", "").strip().lower() in {"1", "true", "yes", "on"}


def invalidate_cache(root: Path | str | None = None) -> None:
    with _LOCK:
        if root is None:
            _CACHE.clear()
        else:
            _CACHE.pop(str(root), None)


def _read_json_file(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return None


def _scan_operation_directories(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    try:
        iterator = os.scandir(root)
    except OSError:
        return found
    with iterator as entries:
        for entry in entries:
            if not entry.name or entry.name.startswith(".") or not entry.is_dir(follow_symlinks=False):
                continue
            found[entry.name] = Path(entry.path) / "metadata.json"
    return found


def _load_disk_summaries(root: Path) -> tuple[dict[str, dict[str, Any]], int]:
    summaries: dict[str, dict[str, Any]] = {}
    base = _read_json_file(root / INDEX_BASE_NAME)
    if isinstance(base, dict) and base.get("schema") == 1 and isinstance(base.get("summaries"), dict):
        for op_id, summary in base["summaries"].items():
            if isinstance(op_id, str) and isinstance(summary, dict):
                summaries[op_id] = summary
    journal_lines = 0
    try:
        with (root / INDEX_JOURNAL_NAME).open("r", encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                journal_lines += 1
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict) and isinstance(record.get("operation_id"), str):
                    summaries[record["operation_id"]] = record
    except OSError:
        pass
    return summaries, journal_lines


def _append_journal_entries(root: Path, summaries: list[dict[str, Any]]) -> int:
    if not summaries:
        return 0
    payload = "".join(
        json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n"
        for summary in summaries
    )
    try:
        path = root / INDEX_JOURNAL_NAME
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        return 0
    return len(summaries)


def _compact_index(root: Path, summaries: dict[str, dict[str, Any]]) -> None:
    # Truncate the journal before replacing the base snapshot. A crash between
    # the two leaves an older base plus an empty journal; hydration rebuilds any
    # missing operations from authoritative metadata. Reversing the order would
    # let stale journal lines overwrite newer base summaries after a crash.
    try:
        journal = root / INDEX_JOURNAL_NAME
        fd = os.open(journal, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
        atomic_write_json(
            root / INDEX_BASE_NAME,
            {"schema": 1, "summaries": summaries},
        )
    except OSError:
        pass


def _maybe_compact(root: Path, entry: dict[str, Any]) -> None:
    journal = root / INDEX_JOURNAL_NAME
    try:
        size = journal.stat().st_size
    except OSError:
        size = 0
    if entry.get("journal_lines", 0) > JOURNAL_COMPACT_LINES or size > JOURNAL_COMPACT_BYTES:
        _compact_index(root, entry["summaries"])
        entry["journal_lines"] = 0


def load_operation_summaries(
    root: Path | str,
    *,
    projector: Callable[[dict[str, Any]], dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return public summaries for every operation, reading only new metadata files."""
    root_path = Path(root)
    key = str(root_path)
    with _LOCK:
        entry = _CACHE.get(key)
        if entry is None or entry.get("hydrated") is not True:
            disk_summaries, journal_lines = _load_disk_summaries(root_path)
            existing = entry["summaries"] if entry is not None else {}
            entry = {
                "summaries": {**disk_summaries, **existing},
                "journal_lines": max(
                    int(entry.get("journal_lines", 0)) if entry is not None else 0,
                    journal_lines,
                ),
                "hydrated": True,
            }
            _CACHE[key] = entry
        summaries = entry["summaries"]
        directories = _scan_operation_directories(root_path)
        removed_ids = [op_id for op_id in list(summaries) if op_id not in directories]
        for op_id in removed_ids:
            summaries.pop(op_id, None)
        new_summaries: list[dict[str, Any]] = []
        for op_id, metadata_path in directories.items():
            if op_id in summaries:
                continue
            metadata = _read_json_file(metadata_path)
            if not isinstance(metadata, dict):
                continue
            summary = projector(metadata)
            if not isinstance(summary, dict):
                continue
            summary = {**summary, "operation_id": summary.get("operation_id") or op_id}
            summaries[op_id] = summary
            new_summaries.append(summary)
        if new_summaries:
            entry["journal_lines"] = entry.get("journal_lines", 0) + _append_journal_entries(
                root_path, new_summaries
            )
        if new_summaries or removed_ids:
            _maybe_compact(root_path, entry)
        return [dict(item) for item in summaries.values()]


def rebuild_index(
    root: Path | str,
    *,
    projector: Callable[[dict[str, Any]], dict[str, Any]],
) -> int:
    """Rebuild the derived summary index from authoritative metadata files.

    Called once at owner startup after reconciling interrupted receipts so a
    crash between an authoritative metadata write and its journal append can
    never leave operation list/health showing a stale cached state.
    """
    root_path = Path(root)
    summaries: dict[str, dict[str, Any]] = {}
    for op_id, metadata_path in _scan_operation_directories(root_path).items():
        metadata = _read_json_file(metadata_path)
        if not isinstance(metadata, dict):
            continue
        summary = projector(metadata)
        if not isinstance(summary, dict):
            continue
        summary = {**summary, "operation_id": summary.get("operation_id") or op_id}
        summaries[op_id] = summary
    with _LOCK:
        _CACHE[str(root_path)] = {
            "summaries": dict(summaries),
            "journal_lines": 0,
            "hydrated": True,
        }
        _compact_index(root_path, summaries)
    return len(summaries)


def cache_put(root: Path | str, summary: dict[str, Any]) -> None:
    """Record one operation summary after an authoritative metadata write."""
    operation_id = summary.get("operation_id")
    if not isinstance(operation_id, str) or not operation_id:
        return
    root_path = Path(root)
    key = str(root_path)
    with _LOCK:
        entry = _CACHE.get(key)
        if entry is None:
            entry = {"summaries": {}, "journal_lines": 0, "hydrated": False}
            _CACHE[key] = entry
        entry["summaries"][operation_id] = dict(summary)
        entry["journal_lines"] = entry.get("journal_lines", 0) + _append_journal_entries(
            root_path, [summary]
        )
        _maybe_compact(root_path, entry)


def prune_operations(
    root: Path | str,
    idempotency_dir: Path | str | None,
    *,
    projector: Callable[[dict[str, Any]], dict[str, Any]],
    now: datetime | None = None,
    retention_days: int = 30,
    max_entries: int = 2000,
) -> dict[str, int]:
    """Remove old terminal receipts while preserving active and recovery state."""
    root_path = Path(root)
    now = now or datetime.now(UTC)
    summaries = load_operation_summaries(root_path, projector=projector)
    accepted_cutoff = now - timedelta(days=max(0, retention_days))

    def timestamp(item: dict[str, Any]) -> datetime | None:
        for key in ("updated_at", "completed_at", "failed_at", "accepted_at"):
            value = item.get(key)
            if not isinstance(value, str) or not value:
                continue
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed
        return None

    removable = [
        item
        for item in summaries
        if item.get("state") in {"completed", "failed"}
        and item.get("recovery_required") is not True
        and isinstance(item.get("operation_id"), str)
    ]
    removable.sort(key=lambda item: timestamp(item) or datetime.min.replace(tzinfo=UTC))
    removed_ids: set[str] = set()
    kept: list[dict[str, Any]] = []
    for item in removable:
        observed = timestamp(item)
        if observed is not None and observed < accepted_cutoff:
            removed_ids.add(item["operation_id"])
        else:
            kept.append(item)
    remaining_total = len(summaries) - len(removed_ids)
    while remaining_total > max(0, max_entries) and kept:
        oldest = kept.pop(0)
        removed_ids.add(oldest["operation_id"])
        remaining_total -= 1
    for operation_id in removed_ids:
        directory = root_path / operation_id
        if directory.parent == root_path and directory.name == operation_id and directory.is_dir():
            shutil.rmtree(directory, ignore_errors=True)
    removed_idempotency = 0
    if removed_ids and idempotency_dir is not None:
        idempotency_path = Path(idempotency_dir)
        if idempotency_path.is_dir():
            for index_path in idempotency_path.glob("*.json"):
                index = _read_json_file(index_path)
                if isinstance(index, dict) and index.get("operation_id") in removed_ids:
                    try:
                        index_path.unlink()
                        removed_idempotency += 1
                    except OSError:
                        pass
    key = str(root_path)
    with _LOCK:
        entry = _CACHE.get(key)
        if entry is not None:
            for operation_id in removed_ids:
                entry["summaries"].pop(operation_id, None)
        if removed_ids:
            summaries_by_id = {
                item["operation_id"]: item
                for item in summaries
                if item.get("operation_id") not in removed_ids
            }
            if entry is None:
                entry = {
                    "summaries": summaries_by_id,
                    "journal_lines": 0,
                    "hydrated": True,
                }
                _CACHE[key] = entry
            _compact_index(root_path, entry["summaries"])
            entry["journal_lines"] = 0
    return {
        "removed_operations": len(removed_ids),
        "removed_idempotency_keys": removed_idempotency,
        "retained_operations": len(summaries) - len(removed_ids),
    }


def append_event(directory: Path | str, payload: dict[str, Any], *, fsync: bool | None = None) -> None:
    """Append one event line; durable fsync is opt-in (metadata stays fsynced)."""
    path = Path(directory) / "events.jsonl"
    line = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    durable = event_fsync_enabled() if fsync is None else fsync
    with path.open("a", encoding="utf-8") as stream:
        stream.write(line)
        stream.flush()
        if durable:
            os.fsync(stream.fileno())
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


@contextmanager
def keyed_lock(locks_dir: Path | str, lock_name: str) -> Iterator[None]:
    """Serialize one keyed operation without a global registry lock."""
    directory = Path(locks_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / f"{lock_name}.lock"
    with path.open("a+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
