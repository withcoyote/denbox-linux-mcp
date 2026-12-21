"""Bounded reverse readers for append-only JSONL logs.

Used by the owner-side broker contract for ``audit_tail``: instead of reading
an entire audit log into memory, callers seek backwards from the end and keep
only the requested number of trailing lines. All helpers are pure standard
library so both the root broker and the owner daemon can share them.
"""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_CHUNK_BYTES = 64 * 1024
DEFAULT_TAIL_MAX_BYTES = 16 * 1024 * 1024


def _validate_positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def read_tail_lines(
    path: Path | str,
    lines: int,
    *,
    max_bytes: int = DEFAULT_TAIL_MAX_BYTES,
    chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    encoding: str = "utf-8",
    errors: str = "replace",
) -> list[str]:
    """Return up to ``lines`` trailing lines without reading the whole file.

    Semantics match ``Path(path).read_text(errors=errors).splitlines()[-lines:]``
    for files whose requested tail fits inside ``max_bytes``. When ``max_bytes``
    is reached before a complete trailing window is found, scanning stops and a
    leading partial line is discarded so callers never receive a truncated
    record.
    """
    lines = _validate_positive_int(lines, "lines")
    max_bytes = _validate_positive_int(max_bytes, "max_bytes")
    chunk_bytes = _validate_positive_int(chunk_bytes, "chunk_bytes")
    target = Path(path)
    try:
        handle = target.open("rb")
    except FileNotFoundError:
        return []
    with handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        if size == 0:
            return []
        position = size
        scanned = 0
        data = b""
        newline_count = 0
        while True:
            at_boundary = position == 0
            if not at_boundary:
                handle.seek(position - 1)
                previous = handle.read(1)
                if previous == b"\n":
                    at_boundary = True
                elif previous == b"\r":
                    handle.seek(position)
                    at_boundary = handle.read(1) != b"\n"
            if at_boundary or scanned >= max_bytes or newline_count >= lines:
                parts = data.decode(encoding, errors=errors).splitlines()
                if at_boundary:
                    if len(parts) >= lines or position == 0 or scanned >= max_bytes:
                        return parts[-lines:]
                else:
                    complete = parts[1:]
                    if len(complete) >= lines or scanned >= max_bytes:
                        return complete[-lines:]
            if position == 0:
                parts = data.decode(encoding, errors=errors).splitlines()
                if not at_boundary:
                    parts = parts[1:]
                return parts[-lines:]
            step = min(chunk_bytes, position, max_bytes - scanned)
            if step <= 0:
                parts = data.decode(encoding, errors=errors).splitlines()
                if not at_boundary:
                    parts = parts[1:]
                return parts[-lines:]
            position -= step
            handle.seek(position)
            chunk = handle.read(step)
            data = chunk + data
            scanned += step
            newline_count += chunk.count(b"\n")


def read_tail_jsonl(
    path: Path | str,
    lines: int,
    *,
    max_bytes: int = DEFAULT_TAIL_MAX_BYTES,
    chunk_bytes: int = DEFAULT_CHUNK_BYTES,
) -> list[str]:
    """Return up to ``lines`` trailing non-empty JSONL record lines."""
    lines = _validate_positive_int(lines, "lines")
    window = lines
    while True:
        records = read_tail_lines(
            path,
            window,
            max_bytes=max_bytes,
            chunk_bytes=chunk_bytes,
        )
        filtered = [line for line in records if line.strip()]
        if len(filtered) >= lines or len(records) < window or window >= 1_000_000:
            return filtered[-lines:]
        window = min(window * 2, 1_000_000)


def rotate_if_oversized(
    path: Path | str,
    max_bytes: int,
    *,
    backup_suffix: str = ".1",
    mode: int = 0o640,
) -> bool:
    """Rotate ``path`` to ``path + backup_suffix`` when it exceeds ``max_bytes``.

    Returns True when a rotation happened. The replacement file is created by
    the next append with ``mode``; guarantees no unbounded single-file growth
    for callers that check before appending.
    """
    max_bytes = _validate_positive_int(max_bytes, "max_bytes")
    target = Path(path)
    try:
        info = target.stat()
    except FileNotFoundError:
        return False
    if info.st_size <= max_bytes:
        return False
    backup = target.with_name(target.name + backup_suffix)
    os.replace(target, backup)
    try:
        os.chmod(backup, mode)
    except OSError:
        pass
    return True
