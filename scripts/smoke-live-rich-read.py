#!/usr/bin/env python3
"""Live local-only Desktop Commander rich-read proof through Denbox v3 MCP."""
from __future__ import annotations

import base64
import json
import sys
import urllib.request
import uuid
from pathlib import Path
from typing import Any


PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZgN0AAAAASUVORK5CYII="
)


class SmokeFailure(RuntimeError):
    pass


def rpc(url: str, request_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
    body = json.dumps(
        {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        payload = json.loads(response.read())
    if "error" in payload:
        raise SmokeFailure(str(payload["error"]))
    result = payload.get("result")
    if not isinstance(result, dict):
        raise SmokeFailure("invalid MCP response")
    return result


def call_tool(url: str, request_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    result = rpc(url, request_id, "tools/call", {"name": name, "arguments": arguments})
    if result.get("isError") is True:
        text = "\n".join(
            item.get("text", "")
            for item in result.get("content", [])
            if isinstance(item, dict) and item.get("type") == "text"
        )
        raise SmokeFailure(text or f"{name} failed")
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        raise SmokeFailure(f"{name} returned no structured content")
    return structured


def main() -> int:
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8775/mcp"
    token = uuid.uuid4().hex[:10]
    path = Path(f"/home/owner/Projects/active/Denbox/.scratch/live-rich-{token}.png")
    path.write_bytes(PNG_1X1)
    try:
        rich = call_tool(
            url,
            1,
            "files_inspect",
            {"operation": "rich_read", "path": str(path), "timeout": 60},
        )
        image = rich.get("image") or {}
        if rich.get("adapter") != "desktop-commander-local":
            raise SmokeFailure("unexpected rich-read adapter")
        if image.get("inline_content") is not True:
            raise SmokeFailure("rich-read image was not returned inline")
        if not isinstance(image.get("sha256"), str):
            raise SmokeFailure("rich-read image has no SHA-256")
        print(
            json.dumps(
                {
                    "status": "pass",
                    "adapter": rich["adapter"],
                    "image_count": rich.get("image_count"),
                    "inline": True,
                    "sha256": image["sha256"],
                    "url": url,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    finally:
        if path.exists():
            try:
                call_tool(url, 2, "files_mutate", {"operation": "trash", "path": str(path)})
            except Exception:
                path.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (SmokeFailure, OSError, ValueError, KeyError) as error:
        print(json.dumps({"status": "fail", "error": str(error)}, indent=2), file=sys.stderr)
        raise SystemExit(1)
