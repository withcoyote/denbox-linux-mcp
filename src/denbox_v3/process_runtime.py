"""Small async process-probe helpers and TTL caching for owner runtime checks."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Awaitable, Callable


async def run_probe(
    argv: list[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run a short probe command without blocking the event loop.

    Returns a normalized dict instead of raising for missing binaries or
    timeouts so callers can report degraded capability state.
    """
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (OSError, ValueError) as error:
        return {
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "error": f"unavailable:{type(error).__name__}",
        }
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except (TimeoutError, asyncio.TimeoutError):
        try:
            process.kill()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(process.wait(), timeout=2)
        except (TimeoutError, asyncio.TimeoutError):
            pass
        return {
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": True,
            "error": "unavailable:TimeoutExpired",
        }
    return {
        "exit_code": process.returncode,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
        "timed_out": False,
        "error": None,
    }


class TtlCache:
    """Minimal monotonic-clock TTL cache for one JSON-like value."""

    def __init__(self, ttl_seconds: float) -> None:
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self._value: Any = None
        self._stored_at: float | None = None

    def get(self, *, now: float | None = None) -> tuple[Any, float] | None:
        if self._stored_at is None:
            return None
        current = time.monotonic() if now is None else now
        age = current - self._stored_at
        if age < 0 or age >= self.ttl_seconds:
            return None
        return self._value, age

    def set(self, value: Any, *, now: float | None = None) -> None:
        self._stored_at = time.monotonic() if now is None else now
        self._value = value

    def clear(self) -> None:
        self._value = None
        self._stored_at = None


async def gather_limited(
    factories: list[Callable[[], Awaitable[Any]]],
    *,
    concurrency: int = 8,
) -> list[Any]:
    """Gather awaitable factories with bounded concurrency, preserving order."""
    if not factories:
        return []
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def guarded(factory: Callable[[], Awaitable[Any]]) -> Any:
        async with semaphore:
            return await factory()

    return list(await asyncio.gather(*(guarded(factory) for factory in factories)))
