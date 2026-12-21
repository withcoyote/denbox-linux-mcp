#!/usr/bin/env python3
"""Live, non-destructive Denbox v3 MCP composition smoke.

The smoke exercises the installed loopback gateway without changing the active
ChatGPT transport. It creates one disposable file, moves it to reversible
trash, opens and closes one tmux-backed terminal, launches one short durable
job, and checks browser/Pencil health. Agent execution requires a separately
prepared approval ID.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any

EXPECTED_TOOLS = {
    "computer_overview",
    "project_open",
    "writer_lease",
    "files_inspect",
    "files_mutate",
    "artifact_present",
    "preview_open",
    "preview_card_open",
    "terminal_start",
    "terminal_control",
    "shell_exec",
    "job_status",
    "job_control",
    "git_inspect",
    "git_change",
    "browser_inspect",
    "browser_act",
    "design_inspect",
    "design_edit",
    "agent_catalog",
    "agent_prepare",
    "agent_start",
    "agent_inspect",
    "agent_cancel",
    "operation_status",
    "maintenance_inspect",
    "maintenance_apply",
}
EXPECTED_RESOURCES = {
    "denbox://index",
    "denbox://projects",
    "denbox://architecture",
    "denbox://autoreview",
    "denbox://skills",
    "ui://denbox/preview/v1.html",
    "ui://denbox/preview/v2.html",
    "ui://denbox/preview/v3.html",
}


class SmokeFailure(RuntimeError):
    pass


class RpcClient:
    def __init__(self, url: str) -> None:
        self.url = url
        self.request_id = 0

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.request_id += 1
        payload = {"jsonrpc": "2.0", "id": self.request_id, "method": method}
        if params is not None:
            payload["params"] = params
        request = urllib.request.Request(
            self.url,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=45) as response:
            value = json.loads(response.read())
        if "error" in value:
            raise SmokeFailure(f"RPC {method} failed: {value['error']}")
        result = value.get("result")
        if not isinstance(result, dict):
            raise SmokeFailure(f"RPC {method} returned an invalid result")
        return result

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        if result.get("isError") is True:
            text = "\n".join(
                item.get("text", "")
                for item in result.get("content", [])
                if isinstance(item, dict) and item.get("type") == "text"
            )
            raise SmokeFailure(f"tool {name} failed: {text}")
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return structured
        for item in result.get("content", []):
            if isinstance(item, dict) and item.get("type") == "text":
                try:
                    parsed = json.loads(item.get("text", ""))
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    return parsed
        raise SmokeFailure(f"tool {name} returned no structured result")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8775/mcp")
    parser.add_argument(
        "--agent-approval-id",
        help="launch one separately prepared and explicitly approved agent plan",
    )
    args = parser.parse_args()

    client = RpcClient(args.url)
    token = uuid.uuid4().hex[:10]
    terminal_id: str | None = None
    summary: dict[str, Any] = {"url": args.url, "token": token, "checks": {}}

    initialized = client.request(
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "denbox-v3-live-smoke", "version": "1"},
        },
    )
    require(initialized.get("serverInfo", {}).get("name") == "denbox-v3-gateway", "unexpected server")
    summary["server"] = initialized.get("serverInfo")

    tools = client.request("tools/list", {}).get("tools", [])
    names = {item.get("name") for item in tools if isinstance(item, dict)}
    require(names == EXPECTED_TOOLS, f"tool catalog mismatch: {sorted(names ^ EXPECTED_TOOLS)}")
    summary["checks"]["tools"] = len(names)

    resources = client.request("resources/list", {}).get("resources", [])
    resource_uris = {item.get("uri") for item in resources if isinstance(item, dict)}
    require(EXPECTED_RESOURCES.issubset(resource_uris), "required resources are missing")
    index = client.request("resources/read", {"uri": "denbox://index"})
    require(bool(index.get("contents")), "denbox index resource is empty")
    for uri in sorted(value for value in EXPECTED_RESOURCES if value.startswith("ui://")):
        resource = client.request("resources/read", {"uri": uri})
        require(bool(resource.get("contents")), f"preview resource is empty: {uri}")
    summary["checks"]["resources"] = sorted(resource_uris)

    overview = client.call_tool("computer_overview", {})
    require(overview.get("canonical_home") == "/home/owner", "canonical home is not /home/owner")
    require(overview.get("capabilities", {}).get("owner_daemon") == "active", "owner daemon is not active")
    summary["build_commit"] = overview.get("build_commit")
    summary["catalog_hash"] = overview.get("catalog_hash")

    project = client.call_tool("project_open", {"project": "denbox"})
    require(project.get("path") == "/home/owner/Projects/active/Denbox", "wrong canonical Denbox path")
    summary["checks"]["project"] = project.get("repositories", {}).get("control-plane", {}).get("git", {})

    disposable = f"/home/owner/Projects/active/Denbox/.scratch/live-smoke-{token}.txt"
    marker = f"DENBOX_V3_FILE_OK_{token}"
    written = client.call_tool(
        "files_mutate",
        {
            "operation": "write",
            "path": disposable,
            "content": marker + "\n",
            "create_parents": True,
        },
    )
    require(isinstance(written.get("sha256"), str), "file write produced no hash")
    read = client.call_tool(
        "files_inspect",
        {"operation": "read", "path": disposable, "start": 0, "length": 1024},
    )
    require(marker in json.dumps(read), "file read did not return the marker")
    artifact = client.call_tool(
        "artifact_present",
        {"path": disposable, "delivery": "metadata", "privacy": "normal"},
    )
    require(artifact.get("sha256") == written.get("sha256"), "artifact metadata hash mismatch")
    trashed = client.call_tool("files_mutate", {"operation": "trash", "path": disposable})
    require(trashed.get("reversible") is True, "disposable file was not reversibly trashed")
    summary["checks"]["file"] = {"sha256": written["sha256"], "trash_path": trashed.get("trash_path")}

    try:
        terminal = client.call_tool(
            "terminal_start",
            {"project": "denbox", "name": f"live-smoke-{token}", "argv": ["/bin/bash", "-l"]},
        )
        terminal_id = terminal.get("terminal_id")
        require(isinstance(terminal_id, str), "terminal did not return an id")
        shell_marker = f"DENBOX_V3_SHELL_OK_{token}"
        client.call_tool(
            "terminal_control",
            {
                "operation": "write",
                "terminal_id": terminal_id,
                "data": f"printf '{shell_marker} user=%s pwd=%s\\n' \"$(id -un)\" \"$PWD\"",
                "enter": True,
            },
        )
        deadline = time.monotonic() + 10
        output = ""
        while time.monotonic() < deadline and shell_marker not in output:
            time.sleep(0.25)
            terminal_read = client.call_tool(
                "terminal_control",
                {"operation": "read", "terminal_id": terminal_id, "cursor": 0, "max_bytes": 65536},
            )
            output = terminal_read.get("output", "")
        require(f"{shell_marker} user=owner" in output, "terminal is not operating as the owner")
        require("pwd=/home/owner/Projects/active/Denbox" in output, "terminal opened in the wrong directory")
        summary["checks"]["terminal"] = {"terminal_id": terminal_id, "log_path": terminal.get("log_path")}
    finally:
        if terminal_id:
            client.call_tool("terminal_control", {"operation": "close", "terminal_id": terminal_id})

    job_marker = f"DENBOX_V3_JOB_OK_{token}"
    job = client.call_tool(
        "job_control",
        {
            "operation": "start",
            "project": "denbox",
            "name": f"live-smoke-{token}",
            "argv": ["/bin/bash", "-lc", f"sleep 1; printf '{job_marker}\\n'"],
        },
    )
    job_id = job.get("job_id")
    require(isinstance(job_id, str), "job did not return an id")
    deadline = time.monotonic() + 20
    state: dict[str, Any] = {}
    while time.monotonic() < deadline:
        state = client.call_tool("job_status", {"operation": "get", "job_id": job_id})
        if state.get("running") is False:
            break
        time.sleep(0.25)
    require(state.get("running") is False and state.get("exit_code") == 0, "durable job did not complete successfully")
    job_log = client.call_tool(
        "job_status",
        {"operation": "log", "job_id": job_id, "stream": "stdout", "cursor": 0, "max_bytes": 65536},
    )
    require(job_marker in job_log.get("output", ""), "durable job output marker is missing")
    summary["checks"]["job"] = {"job_id": job_id, "exit_code": state.get("exit_code")}

    short = client.call_tool(
        "shell_exec",
        {"project": "denbox", "argv": ["/usr/bin/printf", "DENBOX_SHELL_EXEC_OK"], "timeout": 10},
    )
    require(short.get("exit_code") == 0 and short.get("stdout") == "DENBOX_SHELL_EXEC_OK", "shell_exec failed")
    summary["checks"]["shell_exec"] = "pass"

    catalog = client.call_tool("agent_catalog", {"limit": 1})
    require(isinstance(catalog.get("version"), str), "agent catalog has no OpenCodex version")
    summary["checks"]["agent_catalog"] = {
        "version": catalog.get("version"),
        "healthy": catalog.get("healthy"),
        "catalog_sha256": catalog.get("catalog_sha256"),
    }

    browser_html = "<!doctype html><meta charset=utf-8><title>Denbox v3 smoke</title><h1>Denbox v3 browser proof</h1>"
    browser = client.call_tool(
        "browser_inspect",
        {
            "operation": "screenshot",
            "profile": "denbox-v3-smoke",
            "page": "smoke",
            "url": "data:text/html," + urllib.parse.quote(browser_html),
            "viewport": {"width": 640, "height": 480},
            "timeout": 30,
        },
    )
    browser_image = browser.get("image") or {}
    require(browser_image.get("inline_content") is True, "browser screenshot was not returned inline")
    require(isinstance(browser_image.get("sha256"), str), "browser screenshot has no hash")
    if isinstance(browser_image.get("path"), str):
        client.call_tool("files_mutate", {"operation": "trash", "path": browser_image["path"]})
    summary["checks"]["browser"] = {"inline": True, "sha256": browser_image["sha256"]}

    design = client.call_tool("design_inspect", {"operation": "status"})
    require(design.get("healthy") is True, "Pencil health check failed")
    summary["checks"]["pencil"] = "healthy"

    if args.agent_approval_id:
        agent = client.call_tool(
            "agent_start",
            {
                "approval_id": args.agent_approval_id,
                "approved": True,
            },
        )
        agent_id = agent.get("job_id")
        require(isinstance(agent_id, str), "agent did not return a job id")
        deadline = time.monotonic() + 180
        agent_state: dict[str, Any] = {}
        while time.monotonic() < deadline:
            agent_state = client.call_tool("agent_inspect", {"operation": "get", "job_id": agent_id})
            if agent_state.get("running") is False:
                break
            time.sleep(1)
        require(agent_state.get("exit_code") == 0, "agent smoke failed")
        summary["checks"]["agent"] = {
            "job_id": agent_id,
            "requested_sandbox": agent_state.get("requested_sandbox"),
            "codex_sandbox": agent_state.get("codex_sandbox"),
        }

    summary["status"] = "pass"
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (SmokeFailure, OSError, ValueError, KeyError) as error:
        print(json.dumps({"status": "fail", "error": str(error)}, indent=2), file=sys.stderr)
        raise SystemExit(1)
