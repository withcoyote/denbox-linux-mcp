#!/usr/bin/env python3
"""Execute one slow Denbox action outside the MCP request lifecycle."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from denbox_v3 import owner  # noqa: E402


def safe_design_result(value: dict[str, Any]) -> dict[str, Any]:
    result = {key: item for key, item in value.items() if key not in {"command", "image"}}
    command = value.get("command")
    if isinstance(command, dict):
        result["command"] = {
            key: command.get(key)
            for key in ("exit_code", "timed_out")
            if key in command
        }
    image = value.get("image")
    if isinstance(image, dict):
        result["image"] = {
            "mime": image.get("mime"),
            "sha256": image.get("sha256"),
            "inline_content": False,
        }
    return result


def safe_action_error(kind: str, error: Exception) -> dict[str, Any]:
    message = str(error)
    if isinstance(error, owner.DurableActionFailure):
        return {
            "error": error.safe_message,
            "error_code": error.code,
            "failed_stage": error.stage,
            "state_changed": error.state_changed,
            "details": error.details,
            "error_type": type(error).__name__,
            "error_sha256": owner.sha256_bytes(message.encode("utf-8", errors="replace")),
        }
    if isinstance(error, owner.DenboxError):
        stage = "validation"
        state_changed: bool | None = False
        if message == "the owner process did not capture a valid immutable Denbox build at startup":
            code = "RUNTIME_BUILD_IDENTITY_MISSING"
            safe_message = (
                "The durable release job did not receive the immutable running-build identity."
            )
        else:
            code = f"{kind.upper()}_VALIDATION_FAILED"
            safe_message = (
                f"{kind.capitalize()} validation failed before a verified result was promoted."
            )
    else:
        code = f"{kind.upper()}_INTERNAL_FAILURE"
        stage = "unknown"
        state_changed = None
        safe_message = (
            f"{kind.capitalize()} failed before Denbox could verify whether state changed."
        )
    return {
        "error": safe_message,
        "error_code": code,
        "failed_stage": stage,
        "state_changed": state_changed,
        "error_type": type(error).__name__,
        "error_sha256": owner.sha256_bytes(message.encode("utf-8", errors="replace")),
    }


async def execute(kind: str, request: dict[str, Any]) -> dict[str, Any]:
    if kind == "design":
        return safe_design_result(await owner.execute_design_edit(request))
    if kind == "maintenance":
        return owner.redact_maintenance_output(await owner.execute_maintenance_apply(request))
    raise owner.DenboxError("unsupported durable action kind")


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in {"design", "maintenance"}:
        print("usage: durable-action-worker.py {design|maintenance} RESULT_PATH", file=sys.stderr)
        return 2
    kind = sys.argv[1]
    result_path = Path(sys.argv[2])
    try:
        request = json.load(sys.stdin)
        if not isinstance(request, dict):
            raise owner.DenboxError("durable action request must be an object")
        result = asyncio.run(execute(kind, request))
        payload = {"ok": True, "kind": kind, "result": result}
        owner.atomic_write_json(result_path, payload)
        print(json.dumps({"ok": True, "kind": kind, "result_sha256": owner.canonical_json_sha256(result)}))
        return 0
    except Exception as error:
        payload = {
            "ok": False,
            "kind": kind,
            **safe_action_error(kind, error),
        }
        owner.atomic_write_json(result_path, payload)
        print(
            f"{kind} job failed [{payload['error_code']}]; inspect the result receipt",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
