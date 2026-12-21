from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .common import (
    API_VERSION,
    OWNER_SOCKET,
    REPO_ROOT,
    RUNTIME_ROOT,
    SCHEMA_GENERATION,
    SHELL_EXEC_MAX_SECONDS,
    DenboxError,
    sha256_bytes,
)

DEFAULT_HOST = os.environ.get("DENBOX_V3_GATEWAY_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("DENBOX_V3_GATEWAY_PORT", "8775"))
DEFAULT_OWNER_SOCKET = Path(os.environ.get("DENBOX_V3_OWNER_SOCKET", str(OWNER_SOCKET)))
DEFAULT_MCP_PATH = os.environ.get("DENBOX_V3_GATEWAY_MCP_PATH", "/mcp")
MAX_REQUEST_BODY_SIZE = 8 * 1024 * 1024
OWNER_RESPONSE_LIMIT = 32 * 1024 * 1024
TRANSPORT = "openai-secure-tunnel"
COMPATIBILITY = "v2-retired"

APP_INSTRUCTIONS = """Denbox is the owner's project-neutral Linux workstation. Start with computer_overview, then project_open for the named project. /home/owner and /home/owner/Projects are canonical; treat /home/chatgpt as legacy preservation or service state. Read current repository instructions before editing. When more than one chat may write in the same project, acquire a writer_lease for each exact Git worktree and pass its writer_lease_id to mutating tools; separate worktrees may proceed in parallel. When the owner names a local CLI or Codex skill, locate its current SKILL.md in the owner skill directories and read it before use; do not rely on a remembered skill catalog. Use shell_exec for short bounded commands, persistent terminals for interactive work, and durable jobs for long work. Prefer explicit job dependencies over polling files or sleeping. Use structured file, Git, browser, Pencil, and artifact tools when they add safety or rich output. browser_act automatically binds the requested named page (default main) as page inside the script; callers do not need to declare page or call browser.getPage first. Use preview_open for one reliable inline checksum-labelled frozen screenshot or review artifact. Use preview_card_open only when the owner explicitly asks for the interactive card, fullscreen, or card controls; do not repeat an export merely to create another ChatGPT copy. ChatGPT can perform AutoReview directly: inspect the exact diff, run focused tests, inspect browser surfaces, present screenshots or files, verify findings, and fix only confirmed in-scope defects. AutoReview never implies delegation. Never call agent_prepare or agent_start unless the owner explicitly asks to use Codex, OpenCodex, or another model. Agent models are dynamic: call agent_catalog, prepare one exact runner/model/prompt plan, show its approval_id to the owner, and launch only after the owner explicitly approves that exact ID. Never select a default model silently. Oracle browser plans are read-only, require exact project files, support two coordinated tabs, and must record the requested model strategy and effort; they never fall back to API mode. Use agent_inspect for read-only agent status, logs, and results; agent_cancel is the separate destructive stop action for one named agent job. Use maintenance_inspect for host diagnosis and maintenance_apply only after explicit approval for the exact host mutation. For mutations, use a unique non-secret idempotency_key when advertised. If a result is missing, Skipped, or disconnected, do not repeat the mutation: recover it with operation_status and verify exact durable state. Never print or commit credentials. Keep remote pushes, GitHub repository creation, pull-request merges, public deployments, DNS/provider/database changes, external sends, credential changes, irreversible deletion, and production actions explicitly approval-gated."""
APP_INSTRUCTIONS += (
    " For screenshots, PNG/JPEG images, and other visual review, call preview_open exactly once for the "
    "default inline image. Call preview_card_open only when the owner explicitly asks for the interactive card, "
    "fullscreen, or card controls. Do not call artifact_present merely to show an image. Call artifact_present "
    "only when the owner explicitly asks to download, save, export, or attach a file in ChatGPT, and choose delivery "
    "explicitly. If ChatGPT fails while materializing an artifact after Denbox reports completion, do not retry "
    "the export automatically; report the client-side failure and retain the Denbox source path and SHA-256."
    " Workstation policy and privacy: structured file, preview, export, and design tools enforce the optional "
    "trusted /etc/denbox/policy.yaml. privacy is a hint that can only raise classification; policy floors and "
    "path classification always win, and local-only material is blocked from structured previews and exports. "
    "In guardrail mode approved and approved_export are recorded caller assertions, not owner verification. "
    "Privileged maintenance actions are authorized only by the root broker's own root-owned policy and "
    "root-minted grants: absent a root policy, privileged actions require a root-minted grant, while a trusted "
    "host owner may explicitly opt in to broader allow in /etc/denbox/broker-policy.yaml. Caller-supplied "
    "approved and other booleans are never authority. Forward grant_id unchanged with maintenance_apply or "
    "maintenance_inspect backup_verify when the broker requires one. Owner-executed gated actions support "
    "guardrail or deny; grant mode for those owner actions fails closed because the broker does not consume "
    "grants for them. shell_exec, terminals, jobs, and browser scripts run as the owner account and are not "
    "covered by structured privacy, secret-path, or local-only guardrails; same-UID owner shells inherit the "
    "owner service's supplementary groups and can reach the broker socket, but socket group membership is not "
    "authorization (privileged mutations still require root policy or grants while read-only broker diagnostics "
    "remain reachable). Structured Git diff/log output is also not filtered by privacy patterns."
)

RESOURCE_MAP = {
    "denbox://index": {
        "name": "index",
        "title": "Denbox Index",
        "description": "Operator-facing Denbox v3 repository overview.",
        "path": RUNTIME_ROOT / "README.md",
        "mime_type": "text/markdown",
    },
    "denbox://projects": {
        "name": "projects",
        "title": "Project Registry",
        "description": "Structured versioned Denbox project registry.",
        "path": REPO_ROOT / "config" / "projects.yaml",
        "mime_type": "application/yaml",
    },
    "denbox://architecture": {
        "name": "architecture",
        "title": "Architecture",
        "description": "Accepted Denbox v3 architecture and migration contract.",
        "path": RUNTIME_ROOT / "docs" / "ARCHITECTURE.md",
        "mime_type": "text/markdown",
    },
    "denbox://autoreview": {
        "name": "autoreview",
        "title": "Denbox AutoReview",
        "description": "ChatGPT-native review workflow and optional delegation boundary.",
        "path": RUNTIME_ROOT / "docs" / "AUTOREVIEW.md",
        "mime_type": "text/markdown",
    },
    "denbox://skills": {
        "name": "skills",
        "title": "Denbox Skill Discovery",
        "description": "Live local skill-discovery rules for ChatGPT and delegated agents.",
        "path": RUNTIME_ROOT / "docs" / "SKILL_DISCOVERY.md",
        "mime_type": "text/markdown",
    },
    "ui://denbox/preview/v1.html": {
        "name": "preview-v1",
        "title": "Denbox Artifact Preview",
        "description": "Read-only, checksum-labelled preview for one explicitly exported Denbox artifact.",
        "path": RUNTIME_ROOT / "src" / "denbox_v3" / "ui" / "preview-v1.html",
        "mime_type": "text/html;profile=mcp-app",
        "meta": {
            "ui": {
                "prefersBorder": True,
                "csp": {"connectDomains": [], "resourceDomains": []},
            }
        },
    },
    "ui://denbox/preview/v2.html": {
        "name": "preview-v2",
        "title": "Denbox Image Preview",
        "description": "Read-only preview for one saved Denbox image.",
        "path": RUNTIME_ROOT / "src" / "denbox_v3" / "ui" / "preview-v2.html",
        "mime_type": "text/html;profile=mcp-app",
        "meta": {
            "ui": {
                "prefersBorder": True,
                "csp": {"connectDomains": [], "resourceDomains": []},
            },
            "openai/widgetDescription": (
                "Shows one saved Denbox image. Review asks ChatGPT to inspect it. "
                "Expand requests full screen when the host supports it."
            ),
            "openai/widgetPrefersBorder": True,
            "openai/widgetCSP": {
                "connect_domains": [],
                "resource_domains": [],
            },
        },
    },
    "ui://denbox/preview/v3.html": {
        "name": "preview-v3",
        "title": "Denbox Image Preview",
        "description": "Read-only checksum-labelled image card with delivery diagnostics.",
        "path": RUNTIME_ROOT / "src" / "denbox_v3" / "ui" / "preview-v3.html",
        "mime_type": "text/html;profile=mcp-app",
        "meta": {
            "ui": {
                "prefersBorder": True,
                "csp": {"connectDomains": [], "resourceDomains": []},
            },
            "openai/widgetDescription": (
                "Shows one saved Denbox image with checksum and delivery diagnostics. "
                "Review asks ChatGPT to inspect the exact frozen image."
            ),
            "openai/widgetPrefersBorder": True,
            "openai/widgetCSP": {
                "connect_domains": [],
                "resource_domains": [],
            },
        },
    },
}


def object_schema(
    properties: dict[str, Any],
    *,
    required: list[str] | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
    }
    if required:
        schema["required"] = required
    if description:
        schema["description"] = description
    return schema


GRANT_ID_SCHEMA = {
    "type": "string",
    "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$",
    "description": (
        "Optional root-minted broker grant ID. Forwarded unchanged to the root broker for "
        "privileged maintenance actions (maintenance_apply and maintenance_inspect backup_verify); "
        "the root broker consumes and validates grants itself. Never minted by an MCP tool."
    ),
}


def preview_input_schema() -> dict[str, Any]:
    return object_schema(
        {
            "path": {"type": "string", "minLength": 1, "maxLength": 4096},
            "privacy": {
                "type": "string",
                "enum": ["normal", "private", "rights-controlled", "local-only"],
            },
            "approved_export": {"type": "boolean"},
            "title": {"type": "string", "minLength": 1, "maxLength": 200},
            "review_set": {"type": "string", "minLength": 1, "maxLength": 200},
            "variant": {"type": "string", "minLength": 1, "maxLength": 200},
            "viewport": {"type": "string", "minLength": 1, "maxLength": 100},
        },
        required=["path"],
    )


def preview_output_schema() -> dict[str, Any]:
    return object_schema(
        {
            "path": {"type": "string"},
            "name": {"type": "string"},
            "mime": {"type": "string"},
            "size": {"type": "integer"},
            "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "presented": {"type": "boolean"},
            "privacy": {"type": "string"},
            "delivery": {"type": "string"},
            "delivery_explicit": {"type": "boolean"},
            "review_set": {"type": ["string", "null"]},
            "variant": {"type": ["string", "null"]},
            "viewport": {"type": ["string", "null"]},
            "published_by_denbox": {"type": "boolean"},
            "chat_sharing_status": {"type": "string"},
            "public_access_status": {"type": "string"},
            "source_copy_retained": {"type": "boolean"},
            "copy_semantics": {"type": "string"},
            "chatgpt_library_status": {"type": "string"},
            "deduplication_guaranteed": {"type": "boolean"},
            "routing": {"type": "object"},
            "preview_delivery": {"type": "object"},
            "viewer": {"type": "object"},
            "artifact": {"type": "object"},
            "_denbox": {"type": "object"},
        },
        required=[
            "path",
            "name",
            "mime",
            "size",
            "sha256",
            "presented",
            "preview_delivery",
            "viewer",
        ],
    )


TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "computer_overview",
        "read_only": True,
        "owner_action": "overview",
        "description": "Summarize the workstation, projects, active terminals, active jobs, and v3 compatibility state.",
        "input_schema": object_schema({}, description="No arguments."),
    },
    {
        "name": "project_open",
        "read_only": True,
        "owner_action": "project_open",
        "description": (
            "Open a registered project and return its repositories, authority files, active work, "
            "and dirty canonical checkouts that lack a writer lease."
        ),
        "input_schema": object_schema(
            {"project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"}},
            required=["project"],
        ),
    },
    {
        "name": "writer_lease",
        "read_only": False,
        "destructive": False,
        "owner_action": "writer_lease",
        "description": (
            "Acquire, renew, release, or list a durable single-writer lease for one exact "
            "registered Git checkout or linked worktree. repository is the project registry key; "
            "cwd selects the exact checkout. Runtime validation explains operation-specific fields."
        ),
        "input_schema": object_schema(
            {
                "operation": {
                    "type": "string",
                    "enum": ["acquire", "renew", "release", "list"],
                    "description": "Acquire/list/renew/release. Acquire needs project and holder; renew/release need lease_id and the exact holder.",
                },
                "project": {
                    "type": "string",
                    "pattern": "^[a-z0-9][a-z0-9-]{0,63}$",
                    "description": "Registered project slug. Required for acquire; optional filter for list.",
                },
                "repository": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$",
                    "description": "Registered repository key, not a worktree name. Optional when the project has one unambiguous matching repository.",
                },
                "cwd": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 4096,
                    "description": "Exact canonical checkout or linked Git worktree to lease. Required to select a noncanonical worktree.",
                },
                "holder": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 160,
                    "pattern": r"^[^\s\u0000](?:[^\r\n\u0000]*[^\s\u0000])?$",
                    "description": "Required for acquire, renew, and release. Renew and release must use the exact holder recorded by acquire.",
                },
                "lease_id": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$",
                    "description": "Required for renew and release.",
                },
                "ttl_seconds": {"type": "integer", "minimum": 60, "maximum": 14400},
            },
            required=["operation"],
        ),
    },
    {
        "name": "files_inspect",
        "read_only": True,
        "owner_action": "files_inspect",
        "description": "List, stat, read, search, or perform a rich local Desktop Commander read without mutating files. Secret-like paths are refused; local-only paths are refused for reads and marked in listings.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["list", "stat", "read", "search", "rich_read"]},
                "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
                "cursor": {"type": "integer", "minimum": 0, "maximum": 100000000},
                "depth": {"type": "integer", "minimum": 0, "maximum": 8},
                "start": {"type": "integer", "minimum": 0, "maximum": 16777216},
                "length": {"type": "integer", "minimum": 1, "maximum": 16777216},
                "kind": {"type": "string", "enum": ["filename", "content"]},
                "query": {"type": "string", "minLength": 1, "maxLength": 1000},
                "regex": {"type": "boolean", "description": "False by default. Set true only when query is an intentional regular expression."},
                "glob": {"type": "string", "minLength": 1, "maxLength": 300},
                "sheet": {"type": "string", "minLength": 1, "maxLength": 300},
                "range": {"type": "string", "minLength": 1, "maxLength": 300},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 600},
            },
            required=["operation"],
        ),
    },
    {
        "name": "files_mutate",
        "read_only": False,
        "owner_action": "files_mutate",
        "description": "Write, copy, move, trash, or restore files using structured mutation safeguards.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["write", "copy", "move", "trash", "restore"]},
                "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "source": {"type": "string", "minLength": 1, "maxLength": 4096},
                "target": {"type": "string", "minLength": 1, "maxLength": 4096},
                "trash_path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "content": {"type": "string", "minLength": 0, "maxLength": 67108864},
                "encoding": {"type": "string", "enum": ["utf-8", "base64"]},
                "expected_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
                "create_parents": {"type": "boolean"},
                "mode": {"type": "integer", "minimum": 0, "maximum": 511},
            },
            required=["operation"],
        ),
    },
    {
        "name": "artifact_present",
        "read_only": True,
        "owner_action": "artifact_present",
        "description": (
            "Export one Denbox file into ChatGPT only when the owner explicitly asks to download, save, export, "
            "or attach it. Choose delivery explicitly; omission returns metadata only. For screenshots, images, "
            "or other visual review use preview_open instead. Do not retry automatically after a ChatGPT "
            "materialization failure. privacy can only raise classification; workstation policy floors and "
            "local-only blocks always win."
        ),
        "input_schema": object_schema(
            {
                "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "delivery": {
                    "type": "string",
                    "enum": ["metadata", "inline", "download", "both"],
                    "description": "Choose explicitly for an authorized export; omission safely returns metadata only.",
                },
                "privacy": {"type": "string", "enum": ["normal", "private", "rights-controlled", "local-only"]},
                "approved_export": {"type": "boolean"},
                "review_set": {"type": "string", "minLength": 1, "maxLength": 200},
                "variant": {"type": "string", "minLength": 1, "maxLength": 200},
                "viewport": {"type": "string", "minLength": 1, "maxLength": 100},
            },
            required=["path"],
        ),
    },
    {
        "name": "preview_open",
        "read_only": True,
        "owner_action": "preview_open",
        "description": (
            "Preferred reliable way to show one screenshot, image, or review artifact directly in chat. "
            "Returns one checksum-labelled frozen inline image without loading an MCP App resource. Use "
            "preview_card_open only when the owner explicitly asks for the interactive card, fullscreen, or card "
            "controls. Use artifact_present only for an explicit download or export request. Local-only material "
            "is blocked by workstation policy and caller privacy hints can only raise classification."
        ),
        "meta": {
            "openai/toolInvocation/invoking": "Preparing inline image…",
            "openai/toolInvocation/invoked": "Inline image prepared",
        },
        "output_schema": preview_output_schema(),
        "input_schema": preview_input_schema(),
    },
    {
        "name": "preview_card_open",
        "read_only": True,
        "owner_action": "preview_card_open",
        "description": (
            "Open the optional interactive Denbox image card. Use this only when the owner explicitly asks for an "
            "interactive preview, fullscreen, or card controls. Normal screenshot and design review should use "
            "preview_open so it remains independent of MCP App resource loading."
        ),
        "meta": {
            "ui": {"resourceUri": "ui://denbox/preview/v3.html"},
            "openai/outputTemplate": "ui://denbox/preview/v3.html",
            "openai/toolInvocation/invoking": "Preparing interactive preview…",
            "openai/toolInvocation/invoked": "Interactive preview prepared",
        },
        "output_schema": preview_output_schema(),
        "input_schema": preview_input_schema(),
    },
    {
        "name": "terminal_start",
        "read_only": False,
        "owner_action": "terminal_start",
        "description": "Start a persistent tmux-backed terminal. Terminals run as the owner account and are not covered by structured privacy, secret-path, or local-only guardrails.",
        "input_schema": object_schema(
            {
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
                "name": {"type": "string", "minLength": 1, "maxLength": 100},
                "kind": {"type": "string", "enum": ["shell", "service"]},
                "purpose": {"type": "string", "minLength": 1, "maxLength": 240},
                "temporary": {"type": "boolean", "description": "Mark a retained surface as temporary. Temporary terminals and remote-access commands require ttl_seconds."},
                "ttl_seconds": {"type": "integer", "minimum": 60, "maximum": 86400},
                "remote_access_policy": object_schema(
                    {
                        "mode": {"type": "string", "enum": ["tailnet-acl"]},
                        "approved": {"type": "boolean"},
                        "reason": {"type": "string", "minLength": 1, "maxLength": 240},
                    },
                    required=["mode", "approved"],
                    description="Required for passwordless x11vnc bound beyond loopback; approved must be true for the exact temporary launch.",
                ),
                "argv": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 256,
                    "items": {"type": "string", "minLength": 1, "maxLength": 16384},
                },
            }
        ),
    },
    {
        "name": "terminal_control",
        "read_only": False,
        "owner_action": "terminal_control",
        "description": "List, read, write, signal, close, or explicitly clean up persistent terminal records. Terminal output runs as the owner account and is not covered by structured privacy, secret-path, or local-only guardrails.",
        "input_schema": {
            **object_schema(
                {
                    "operation": {"type": "string", "enum": ["list", "read", "write", "signal", "close", "cleanup"]},
                    "terminal_id": {
                        "type": "string",
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$",
                        "description": "Required for read, write, signal, and close.",
                    },
                    "terminal_ids": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 100,
                        "items": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                        "description": "Required only for explicit cleanup of closed terminal records.",
                    },
                    "approved": {"type": "boolean"},
                    "cursor": {"type": "integer", "minimum": 0, "maximum": 100000000},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "max_bytes": {"type": "integer", "minimum": 1, "maximum": 524288},
                    "data": {"type": "string", "minLength": 0, "maxLength": 262144},
                    "enter": {"type": "boolean"},
                    "signal": {"type": "string", "enum": ["INT", "TERM", "HUP", "KILL"]},
                },
                required=["operation"],
            ),
            "allOf": [
                {
                    "if": {"properties": {"operation": {"enum": ["read", "write", "signal", "close"]}}},
                    "then": {"required": ["terminal_id"]},
                },
                {
                    "if": {"properties": {"operation": {"const": "signal"}}},
                    "then": {"required": ["signal"]},
                },
                {
                    "if": {"properties": {"operation": {"const": "cleanup"}}},
                    "then": {"required": ["terminal_ids", "approved"]},
                },
            ],
        },
    },
    {
        "name": "shell_exec",
        "read_only": False,
        "owner_action": "shell_exec",
        "description": (
            "Run one short argv-based command with bounded output and a tunnel-safe timeout. "
            "Use durable jobs for longer work. Runs as the owner account without structured "
            "privacy, secret-path, or local-only classification."
        ),
        "input_schema": object_schema(
            {
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
                "argv": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 256,
                    "items": {"type": "string", "minLength": 1, "maxLength": 16384},
                },
                "timeout": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": SHELL_EXEC_MAX_SECONDS,
                },
            },
            required=["argv"],
        ),
    },
    {
        "name": "operation_status",
        "read_only": True,
        "owner_action": "operation_status",
        "description": "Recover durable operation state by operation ID or caller-chosen idempotency key.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["list", "get", "log"]},
                "operation_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "idempotency_key": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,119}$"},
                "state": {"type": "string", "enum": ["accepted", "running", "completed", "failed"]},
                "action_filter": {"type": "string", "minLength": 1, "maxLength": 100},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                "cursor": {"type": "integer", "minimum": 0, "maximum": 100000000},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 524288},
            }
        ),
    },
    {
        "name": "maintenance_inspect",
        "read_only": True,
        "owner_action": "maintenance_inspect",
        "description": "Inspect host health, services, filtered logs, firewall/listener state, the audited maintenance trail, or recompute local control-plane backup verification through the root broker. Forward grant_id when the root broker requires a grant for backup_verify; the broker validates and consumes grants itself.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["overview", "services", "service_status", "logs", "audit_tail", "backup_verify", "firewall", "release_status"]},
                "service": {"type": "string", "minLength": 1, "maxLength": 180},
                "pattern": {"type": "string", "minLength": 1, "maxLength": 180, "description": "For logs, a journalctl grep expression. For services, the systemd unit pattern."},
                "case_sensitive": {"type": "boolean", "description": "Optional journal grep case policy; omitted preserves journalctl defaults."},
                "lines": {"type": "integer", "minimum": 1, "maximum": 2000},
                "since": {"type": "string", "minLength": 1, "maxLength": 80, "description": "Optional journalctl --since value for logs, such as '2 hours ago' or an ISO timestamp."},
                "cursor": {"type": "string", "minLength": 1, "maxLength": 512, "description": "Optional journal cursor returned by a prior logs response; new entries after it are requested."},
                "grant_id": GRANT_ID_SCHEMA,
            },
            required=["operation"],
        ),
    },
    {
        "name": "maintenance_apply",
        "read_only": False,
        "owner_action": "maintenance_apply",
        "description": "Apply an explicitly approved service, package, configuration, exact-release installation, or rollback through the audited root broker. Service and package operations return a durable job ID before mutation. approved is a caller guardrail assertion; the root broker authorizes privileged actions from its own root policy and root-minted grants, so forward grant_id when the broker requires one.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["service_action", "daemon_reload", "package_install", "package_upgrade", "write_config", "release_install", "release_rollback"]},
                "approved": {"type": "boolean", "description": "Must be true after explicit user approval for this exact host mutation."},
                "grant_id": GRANT_ID_SCHEMA,
                "service": {"type": "string", "minLength": 1, "maxLength": 180},
                "verb": {"type": "string", "enum": ["start", "stop", "restart", "reload", "enable", "disable"]},
                "packages": {"type": "array", "minItems": 1, "maxItems": 50, "items": {"type": "string", "minLength": 1, "maxLength": 128}},
                "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "content": {"type": "string", "minLength": 0, "maxLength": 2097152},
                "expected_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
                "mode": {"type": "integer", "minimum": 0, "maximum": 511},
                "commit": {"type": "string", "pattern": "^[0-9a-f]{40}$", "description": "Exact staged release to install."},
                "target_commit": {"type": "string", "pattern": "^[0-9a-f]{40}$", "description": "Previously installed exact release to reactivate."},
                "expected_current": {"type": "string", "pattern": "^[0-9a-f]{40}$", "description": "Fail closed unless this exact build is currently active."},
            },
            required=["operation", "approved"],
        ),
    },
    {
        "name": "job_status",
        "read_only": True,
        "owner_action": "job_status",
        "description": "List jobs, inspect a job, or read a bounded job output stream.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["list", "get", "log"]},
                "type": {"type": "string", "enum": ["command", "agent", "design", "maintenance"]},
                "job_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "stream": {"type": "string", "enum": ["stdout", "stderr", "result"]},
                "cursor": {"type": "integer", "minimum": 0, "maximum": 100000000},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 524288},
            },
            required=["operation"],
        ),
    },
    {
        "name": "job_control",
        "read_only": False,
        "owner_action": "job_control",
        "description": "Start or cancel a durable non-interactive job with bounded dependency and writer controls. Jobs run as the owner account and are not covered by structured privacy, secret-path, or local-only guardrails.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["start", "cancel"]},
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
                "name": {"type": "string", "minLength": 1, "maxLength": 120},
                "job_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "role": {"type": "string", "enum": ["command", "read", "review", "test", "writer", "service"]},
                "depends_on": {
                    "type": "array",
                    "maxItems": 20,
                    "items": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                },
                "artifacts": {
                    "type": "array",
                    "maxItems": 20,
                    "items": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096,
                        "description": (
                            "Artifact path relative to cwd, or an absolute path that remains inside "
                            "cwd. Prefer .denbox-artifacts/<name> for generated evidence."
                        ),
                    },
                },
                "argv": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 256,
                    "items": {"type": "string", "minLength": 1, "maxLength": 16384},
                },
            },
            required=["operation"],
        ),
    },
    {
        "name": "git_inspect",
        "read_only": True,
        "owner_action": "git_inspect",
        "description": "Inspect repository status, log, diff, branches, remotes, or worktrees. Use repository for the registry key and optional path for an exact validated linked worktree. diff/log run as the owner account without structured privacy or secret-path filtering.",
        "input_schema": object_schema(
            {
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                "repository": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$", "description": "Registered repository key, not a worktree name."},
                "path": {"type": "string", "minLength": 1, "maxLength": 4096, "description": "Optional exact linked worktree. Its Git common directory must match the registered repository."},
                "operation": {"type": "string", "enum": ["status", "log", "diff", "branches", "remotes", "worktrees"]},
            },
            required=["project"],
        ),
    },
    {
        "name": "git_change",
        "read_only": False,
        "owner_action": "git_change",
        "description": "Perform structured Git mutations with recovery-oriented safeguards. repository is the registry key; path selects an exact validated linked worktree only for worktree-safe operations. For push and github_create, approved is a caller guardrail assertion; workstation policy deny fails closed, and grant mode for these owner-executed actions fails closed because the root broker consumes grants only for privileged host actions.",
        "input_schema": object_schema(
            {
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                "repository": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$", "description": "Registered repository key, not a worktree name."},
                "operation": {"type": "string", "enum": ["fetch", "branch_create", "commit", "worktree_create", "worktree_remove", "github_create", "push"]},
                "branch": {"type": "string", "minLength": 1, "maxLength": 200},
                "message": {"type": "string", "minLength": 1, "maxLength": 500},
                "paths": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 512,
                    "items": {"type": "string", "minLength": 1, "maxLength": 4096},
                },
                "name": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "commit": {"type": "string", "pattern": "^[0-9a-fA-F]{7,40}$"},
                "path": {"type": "string", "minLength": 1, "maxLength": 4096, "description": "Exact linked worktree for commit, branch_create, push, or worktree_remove. The Git common directory must match repository."},
                "approved": {"type": "boolean"},
                "expected_head": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
                "github": {"type": "string", "pattern": "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},
                "visibility": {"type": "string", "enum": ["private", "internal", "public"]},
            },
            required=["project", "operation"],
        ),
    },
    {
        "name": "browser_inspect",
        "read_only": True,
        "owner_action": "browser_inspect",
        "description": "Inspect local browser state, snapshots, and screenshots through the owner daemon.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["status", "list_pages", "snapshot", "screenshot"]},
                "profile": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "page": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "url": {"type": "string", "minLength": 1, "maxLength": 4096},
                "viewport": object_schema(
                    {
                        "width": {"type": "integer", "minimum": 200, "maximum": 4096},
                        "height": {"type": "integer", "minimum": 200, "maximum": 4096},
                    }
                ),
                "full_page": {"type": "boolean"},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 600},
            }
        ),
    },
    {
        "name": "browser_act",
        "read_only": False,
        "owner_action": "browser_act",
        "description": (
            "Run a bounded browser automation script through the owner daemon. The requested "
            "named page is automatically available to the script as page. Browser scripts run "
            "as the owner account and are not covered by structured privacy, secret-path, or "
            "local-only guardrails."
        ),
        "input_schema": object_schema(
            {
                "profile": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "page": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$",
                    "description": (
                        "Named browser page bound as page inside the script. Defaults to main."
                    ),
                },
                "script": {"type": "string", "minLength": 1, "maxLength": 524288},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 600},
                "headless": {"type": "boolean"},
            },
            required=["script"],
        ),
    },
    {
        "name": "design_inspect",
        "read_only": True,
        "owner_action": "design_inspect",
        "description": "Inspect Pencil availability or list project-local design files.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["status", "list"]},
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
            }
        ),
    },
    {
        "name": "design_edit",
        "read_only": False,
        "owner_action": "design_edit",
        "description": "Start a durable project-local Pencil edit. Poll job_status and read stream=result for the verified output and preview hashes. Input, output, and preview must be non-secret paths inside the registered project; local-only material is never returned as an inline preview.",
        "input_schema": object_schema(
            {
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                "operation": {"type": "string", "enum": ["interactive", "prompt"]},
                "input": {"type": "string", "minLength": 1, "maxLength": 4096},
                "output": {"type": "string", "minLength": 1, "maxLength": 4096},
                "preview": {"type": "string", "minLength": 1, "maxLength": 4096},
                "expected_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 1800},
                "commands": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 2000,
                    "items": {"type": "string", "minLength": 1, "maxLength": 8192},
                },
                "prompt": {"type": "string", "minLength": 1, "maxLength": 262144},
                "model": {"type": "string", "minLength": 1, "maxLength": 200, "description": "Required for prompt mode; choose explicitly from the current Pencil runner capabilities."},
            },
            required=["project", "operation", "output"],
        ),
    },
    {
        "name": "agent_catalog",
        "read_only": True,
        "owner_action": "agent_catalog",
        "description": "Query current OpenCodex models or the installed Oracle browser-runner capability. OpenCodex models are discovered live; Oracle model selection is verified by Oracle against ChatGPT at launch.",
        "input_schema": object_schema(
            {
                "runner": {"type": "string", "enum": ["opencodex", "oracle-browser"]},
                "provider": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "query": {"type": "string", "minLength": 1, "maxLength": 200},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
            }
        ),
    },
    {
        "name": "agent_prepare",
        "read_only": False,
        "destructive": False,
        "owner_action": "agent_prepare",
        "description": "Store one short-lived local approval proposal for an exact native Codex, OpenCodex, or browser-only Oracle plan. This makes no model call, starts no process, and changes no project file. Oracle requires one or more exact project files and supports read or review roles only.",
        "input_schema": object_schema(
            {
                "project": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                "repository": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$", "description": "Optional registered repository key used to validate a linked-worktree cwd."},
                "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
                "prompt": {"type": "string", "minLength": 1, "maxLength": 1048576},
                "sandbox": {"type": "string", "enum": ["read-only", "workspace-write", "host"]},
                "runner": {"type": "string", "enum": ["native-codex", "opencodex", "oracle-browser"]},
                "model": {"type": "string", "minLength": 1, "maxLength": 200},
                "reasoning_effort": {"type": "string", "enum": ["low", "medium", "high", "xhigh", "max", "ultra"]},
                "model_strategy": {"type": "string", "enum": ["select", "current"]},
                "files": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 64,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "description": "Exact regular files to attach to an Oracle browser run. Relative paths resolve from cwd. Secret-like paths and paths outside the registered project checkout or validated linked worktree are rejected.",
                },
                "role": {"type": "string", "enum": ["read", "review", "test", "writer"]},
                "name": {"type": "string", "minLength": 1, "maxLength": 120},
            },
            required=["project", "prompt", "runner", "model"],
        ),
    },
    {
        "name": "agent_start",
        "read_only": False,
        "owner_action": "agent_start",
        "description": "Launch one prepared agent only after the owner explicitly approves the exact short-lived approval ID. approved is a caller guardrail assertion; workstation policy deny fails closed, and grant mode for this owner-executed action fails closed because the root broker consumes grants only for privileged host actions.",
        "input_schema": object_schema(
            {
                "approval_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "approved": {"type": "boolean"},
            },
            required=["approval_id", "approved"],
        ),
    },
    {
        "name": "agent_inspect",
        "read_only": True,
        "owner_action": "agent_inspect",
        "description": "List agent jobs, inspect one agent, or read bounded agent logs/results without changing job state.",
        "input_schema": object_schema(
            {
                "operation": {"type": "string", "enum": ["list", "get", "log", "result"]},
                "job_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "stream": {"type": "string", "enum": ["stdout", "stderr", "result"]},
                "cursor": {"type": "integer", "minimum": 0, "maximum": 100000000},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 524288},
            },
            required=["operation"],
        ),
    },
    {
        "name": "agent_cancel",
        "read_only": False,
        "owner_action": "agent_cancel",
        "description": "Cancel one named running agent job. This stops that process but does not directly modify project files.",
        "input_schema": object_schema(
            {
                "job_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"},
            },
            required=["job_id"],
        ),
    },
]


IDEMPOTENCY_KEY_SCHEMA = {
    "type": "string",
    "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,119}$",
    "description": (
        "Caller-chosen key used to recover or safely replay one exact mutation request after a lost "
        "tool response. The key remains bound to the first exact request even when that request "
        "fails; use a fresh key after changing any argument."
    ),
}
WRITER_LEASE_ID_SCHEMA = {
    "type": "string",
    "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$",
    "description": "Active writer lease for this exact Git worktree when another chat has claimed it.",
}

for _tool_spec in TOOL_SPECS:
    if not _tool_spec["read_only"]:
        _tool_spec["input_schema"]["properties"]["idempotency_key"] = IDEMPOTENCY_KEY_SCHEMA
    if _tool_spec["name"] in {
        "files_mutate",
        "terminal_start",
        "terminal_control",
        "shell_exec",
        "job_control",
        "git_change",
        "design_edit",
        "agent_prepare",
    }:
        _tool_spec["input_schema"]["properties"]["writer_lease_id"] = WRITER_LEASE_ID_SCHEMA


# Keep the former mixed tool callable for cached clients, but do not advertise it.
# Refreshed clients receive the honestly annotated agent_inspect and agent_cancel tools.
LEGACY_TOOL_ACTIONS = {"agent_control": "agent_control"}


def tool_catalog() -> list[dict[str, Any]]:
    names = [item["name"] for item in TOOL_SPECS]
    if len(names) != len(set(names)):
        raise DenboxError("tool catalog contains duplicate names")
    catalog = []
    for item in TOOL_SPECS:
        entry = {
            "name": item["name"],
            "description": item["description"],
            "inputSchema": item["input_schema"],
            "annotations": {
                "readOnlyHint": item["read_only"],
                "destructiveHint": item.get("destructive", not item["read_only"]),
                "idempotentHint": item.get("idempotent", item["read_only"]),
                "openWorldHint": False,
            },
        }
        if item.get("meta"):
            entry["_meta"] = item["meta"]
        if item.get("output_schema"):
            entry["outputSchema"] = item["output_schema"]
        catalog.append(entry)
    return catalog


_TOOL_SPEC_BY_NAME: dict[str, dict[str, Any]] = {item["name"]: item for item in TOOL_SPECS}
_CATALOG_HASH_CACHE: str | None = None


def catalog_hash() -> str:
    global _CATALOG_HASH_CACHE
    if _CATALOG_HASH_CACHE is None:
        canonical = json.dumps(tool_catalog(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        _CATALOG_HASH_CACHE = sha256_bytes(canonical)
    return _CATALOG_HASH_CACHE


class OwnerClient:
    def __init__(self, socket_path: Path = DEFAULT_OWNER_SOCKET):
        self.socket_path = socket_path

    async def request(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        request = {"action": action, **(payload or {})}
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path), limit=OWNER_RESPONSE_LIMIT)
        try:
            writer.write(json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n")
            await writer.drain()
            raw = await reader.readline()
        finally:
            writer.close()
            await writer.wait_closed()
        if not raw:
            raise DenboxError("owner daemon returned an empty response")
        response = json.loads(raw)
        if not isinstance(response, dict):
            raise DenboxError("owner daemon returned a malformed response")
        if response.get("ok") is not True:
            raise DenboxError(str(response.get("error") or "owner daemon request failed"))
        payload_obj = response.get("payload")
        if not isinstance(payload_obj, dict):
            raise DenboxError("owner daemon returned a malformed payload")
        return payload_obj

    async def read_resource_text(self, uri: str) -> dict[str, Any]:
        target = RESOURCE_MAP.get(uri)
        if target is None:
            raise DenboxError(f"unsupported resource: {uri}")
        resource_path = Path(target["path"]).resolve(strict=True)
        runtime_root = RUNTIME_ROOT.resolve(strict=True)
        if resource_path == runtime_root or resource_path.is_relative_to(runtime_root):
            raw = resource_path.read_bytes()
            if len(raw) > 1048576:
                raise DenboxError(f"resource exceeds the 1 MiB text limit: {uri}")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as error:
                raise DenboxError(f"resource is not UTF-8 text: {uri}") from error
            return {
                "uri": uri,
                "mime_type": target["mime_type"],
                "text": text,
                "sha256": sha256_bytes(raw),
                "meta": target.get("meta"),
                "source": "exact-runtime-release",
            }
        payload = await self.request(
            "files_inspect",
            {"operation": "read", "path": str(resource_path), "start": 0, "length": 1048576},
        )
        if payload.get("encoding") != "utf-8":
            raise DenboxError(f"resource is not UTF-8 text: {uri}")
        return {
            "uri": uri,
            "mime_type": target["mime_type"],
            "text": payload["text"],
            "sha256": payload["sha256"],
            "meta": target.get("meta"),
            "source": "owner-live-resource",
        }


def mcp_available() -> bool:
    try:
        __import__("mcp.server")
        __import__("mcp_types")
        return True
    except ModuleNotFoundError:
        return False


def load_mcp_runtime() -> dict[str, Any]:
    from mcp.server import Server, ServerRequestContext
    from mcp_types import (
        BlobResourceContents,
        CallToolRequestParams,
        CallToolResult,
        EmbeddedResource,
        ImageContent,
        ListResourcesResult,
        ListToolsResult,
        PaginatedRequestParams,
        ReadResourceRequestParams,
        ReadResourceResult,
        Resource,
        TextContent,
        TextResourceContents,
        Tool,
        ToolAnnotations,
    )

    return {
        "Server": Server,
        "ServerRequestContext": ServerRequestContext,
        "CallToolRequestParams": CallToolRequestParams,
        "CallToolResult": CallToolResult,
        "BlobResourceContents": BlobResourceContents,
        "EmbeddedResource": EmbeddedResource,
        "ImageContent": ImageContent,
        "ListResourcesResult": ListResourcesResult,
        "ListToolsResult": ListToolsResult,
        "PaginatedRequestParams": PaginatedRequestParams,
        "ReadResourceRequestParams": ReadResourceRequestParams,
        "ReadResourceResult": ReadResourceResult,
        "Resource": Resource,
        "TextContent": TextContent,
        "TextResourceContents": TextResourceContents,
        "Tool": Tool,
        "ToolAnnotations": ToolAnnotations,
    }


TEXT_PROJECTION_FIELD_LIMIT_BYTES = 64 * 1024
TEXT_PROJECTION_SEGMENT_CHARACTERS = 2048


def segmented_text_projection(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: segmented_text_projection(item) for key, item in value.items()}
    if isinstance(value, list):
        return [segmented_text_projection(item) for item in value]
    if not isinstance(value, str):
        return value
    encoded = value.encode("utf-8", errors="replace")
    if len(encoded) <= TEXT_PROJECTION_FIELD_LIMIT_BYTES:
        return value
    return {
        "_denbox_delivery": {
            "code": "CONTENT_SEGMENTED",
            "bytes": len(encoded),
            "sha256": sha256_bytes(encoded),
            "segment_characters": TEXT_PROJECTION_SEGMENT_CHARACTERS,
            "reconstruct": "Join segments in order.",
            "recommended_next_action": (
                "For files and logs, prefer a smaller ranged read with start/cursor and length/max_bytes."
            ),
        },
        "segments": [
            value[index : index + TEXT_PROJECTION_SEGMENT_CHARACTERS]
            for index in range(0, len(value), TEXT_PROJECTION_SEGMENT_CHARACTERS)
        ],
    }


def build_content_parts(payload: dict[str, Any]) -> list[dict[str, Any]]:
    body = dict(payload)
    image = body.pop("image", None)
    artifact = body.pop("artifact", None)
    parts = [
        {
            "type": "text",
            "text": json.dumps(segmented_text_projection(body), indent=2, sort_keys=True),
        }
    ]
    if isinstance(image, dict) and isinstance(image.get("data"), str) and isinstance(image.get("mime"), str):
        parts.append({"type": "image", "mimeType": image["mime"], "data": image["data"]})
    if isinstance(artifact, dict) and isinstance(artifact.get("data"), str):
        parts.append(
            {
                "type": "artifact",
                "name": artifact.get("name"),
                "mimeType": artifact.get("mime"),
                "data": artifact["data"],
                "inline": artifact.get("inline") is True,
                "download": artifact.get("download") is True,
            }
        )
    return parts


def build_tool_objects() -> list[Any]:
    runtime = load_mcp_runtime()
    Tool = runtime["Tool"]
    ToolAnnotations = runtime["ToolAnnotations"]
    return [
        Tool(
            name=item["name"],
            description=item["description"],
            inputSchema=item["input_schema"],
            outputSchema=item.get("output_schema"),
            annotations=ToolAnnotations(
                readOnlyHint=item["read_only"],
                destructiveHint=item.get("destructive", not item["read_only"]),
                idempotentHint=item.get("idempotent", item["read_only"]),
                openWorldHint=False,
            ),
            _meta=item.get("meta"),
        )
        for item in TOOL_SPECS
    ]


def build_resource_objects() -> list[Any]:
    runtime = load_mcp_runtime()
    Resource = runtime["Resource"]
    resources = []
    for uri, details in RESOURCE_MAP.items():
        size = details["path"].stat().st_size if details["path"].is_file() else None
        resources.append(
            Resource(
                name=details["name"],
                title=details["title"],
                uri=uri,
                description=details["description"],
                mimeType=details["mime_type"],
                size=size,
                _meta=details.get("meta"),
            )
        )
    return resources


async def run_tool(name: str, arguments: dict[str, Any], owner: OwnerClient | None = None) -> dict[str, Any]:
    owner = owner or OwnerClient()
    spec = _TOOL_SPEC_BY_NAME.get(name)
    if spec is None:
        owner_action = LEGACY_TOOL_ACTIONS.get(name)
        if owner_action is None:
            raise DenboxError(f"unsupported tool: {name}")
    else:
        owner_action = spec["owner_action"]
    payload = await owner.request(owner_action, arguments)
    payload = dict(payload)
    current_catalog_hash = catalog_hash()
    payload["_denbox"] = {
        "api_version": API_VERSION,
        "schema_generation": SCHEMA_GENERATION,
        "catalog_hash": current_catalog_hash,
        "refresh_required_when_hash_changes": True,
    }
    if name == "computer_overview":
        payload["api_version"] = API_VERSION
        payload["schema_generation"] = SCHEMA_GENERATION
        payload["transport"] = TRANSPORT
        payload["compatibility"] = COMPATIBILITY
        payload["catalog_hash"] = current_catalog_hash
        payload["tool_catalog"] = {
            "count": len(TOOL_SPECS),
            "names": [item["name"] for item in TOOL_SPECS],
            "refresh_required_when_hash_changes": True,
        }
    if name == "project_open":
        snapshot_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload["project_snapshot"] = {
            "id": sha256_bytes(snapshot_bytes),
            "scope": "read-only orientation snapshot",
            "mutation_guard": "acquire a writer lease and use expected_head or expected_sha256 where supported",
        }
    return payload


def format_tool_text(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body.pop("image", None)
    body.pop("artifact", None)
    return json.dumps(segmented_text_projection(body), indent=2, sort_keys=True)


def summarize_tool_arguments(arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return {"type": type(arguments).__name__}
    summary: dict[str, Any] = {}
    safe_keys = {
        "operation",
        "project",
        "repository",
        "path",
        "source",
        "target",
        "cwd",
        "name",
        "job_id",
        "terminal_id",
        "approval_id",
        "runner",
        "model",
        "role",
        "privacy",
        "delivery",
        "stream",
        "type",
    }
    for key in safe_keys:
        value = arguments.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            if key in arguments:
                summary[key] = value
    for key in ("content", "data", "prompt", "script", "commands"):
        if key not in arguments:
            continue
        encoded = json.dumps(arguments[key], sort_keys=True, separators=(",", ":")).encode("utf-8")
        summary[f"{key}_bytes"] = len(encoded)
        summary[f"{key}_sha256"] = sha256_bytes(encoded)
    argv = arguments.get("argv")
    if isinstance(argv, list):
        encoded = json.dumps(argv, separators=(",", ":")).encode("utf-8")
        summary["argv_count"] = len(argv)
        summary["argv_executable"] = argv[0] if argv and isinstance(argv[0], str) else None
        summary["argv_sha256"] = sha256_bytes(encoded)
    return summary


WRITER_LEASE_REQUIRED_PATTERN = re.compile(
    r"^writer lease (?P<lease_id>[A-Za-z0-9._-]+) held by (?P<holder>.+?) "
    r"covers this worktree; supply writer_lease_id or use a separate worktree$"
)
UNKNOWN_REPOSITORY_PATTERN = re.compile(
    r"^unknown repository '(?P<repository>[^']+)' for project (?P<project>[a-z0-9-]+); "
    r"available repositories: (?P<available>[a-z0-9, -]+)$"
)


def error_recovery_details(
    message: str, *, tool_name: str | None = None
) -> dict[str, Any]:
    details: dict[str, Any] = {
        "error_code": "DENBOX_REQUEST_FAILED",
        "state_changed": None,
        "safe_to_retry": False,
    }
    timeout_message = (
        f"timeout must be 1-{SHELL_EXEC_MAX_SECONDS} seconds; "
        "use a durable job for longer work"
    )
    if tool_name == "shell_exec" and message == timeout_message:
        details.update(
            {
                "error_code": "SHELL_EXEC_TIMEOUT_TOO_LONG",
                "state_changed": False,
                "recommended_tool": "job_control",
                "recovery": {
                    "next_action": "start_durable_job",
                    "shell_exec_timeout_max_seconds": SHELL_EXEC_MAX_SECONDS,
                    "use_fresh_idempotency_key": True,
                },
            }
        )
        return details

    lease_match = WRITER_LEASE_REQUIRED_PATTERN.fullmatch(message)
    if lease_match is not None:
        details.update(
            {
                "error_code": "WRITER_LEASE_REQUIRED",
                "state_changed": False,
                "recommended_tool": "writer_lease",
                "recovery": {
                    "next_action": "reconcile_writer_lease",
                    "lease_id": lease_match.group("lease_id"),
                    "holder": lease_match.group("holder"),
                    "required_argument": "writer_lease_id",
                    "verify_holder_before_retry": True,
                    "use_separate_worktree_if_not_owner": True,
                },
            }
        )
        return details

    repository_match = UNKNOWN_REPOSITORY_PATTERN.fullmatch(message)
    if repository_match is not None:
        available = [
            value.strip()
            for value in repository_match.group("available").split(",")
            if value.strip()
        ]
        details.update(
            {
                "error_code": "UNKNOWN_REPOSITORY",
                "state_changed": False,
                "recommended_tool": "project_open",
                "recovery": {
                    "next_action": "use_registered_repository",
                    "project": repository_match.group("project"),
                    "requested_repository": repository_match.group("repository"),
                    "available_repositories": available,
                    "worktree_path_usage": (
                        "Pass the exact worktree path as cwd or path, not repository."
                    ),
                    "use_fresh_idempotency_key": True,
                },
            }
        )
        return details

    if message == "parent does not exist; set create_parents=true":
        details.update(
            {
                "error_code": "PARENT_PATH_MISSING",
                "state_changed": False,
                "recommended_tool": "files_inspect",
                "recovery": {
                    "next_action": "verify_parent_path",
                    "set_create_parents_only_after_path_verification": True,
                    "use_fresh_idempotency_key": True,
                },
            }
        )
    return details


def error_payload(message: str, *, tool_name: str | None = None, arguments: Any = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "error": message,
        **error_recovery_details(message, tool_name=tool_name),
    }
    if tool_name is not None:
        payload["tool"] = tool_name
    if arguments is not None:
        payload["arguments"] = summarize_tool_arguments(arguments)
    payload["_denbox"] = {
        "api_version": API_VERSION,
        "schema_generation": SCHEMA_GENERATION,
        "catalog_hash": catalog_hash(),
        "refresh_required_when_hash_changes": True,
    }
    return payload


def exception_message(error: BaseException) -> str:
    """Expose useful nested transport errors instead of a bare ExceptionGroup wrapper."""
    nested = getattr(error, "exceptions", None)
    if isinstance(nested, tuple) and nested:
        messages: list[str] = []
        for child in nested:
            message = exception_message(child)
            if message and message not in messages:
                messages.append(message)
        if messages:
            return "; ".join(messages[:3])
    message = str(error).strip()
    if message:
        return message
    cause = getattr(error, "__cause__", None) or getattr(error, "__context__", None)
    return exception_message(cause) if isinstance(cause, BaseException) else type(error).__name__


def build_structured_payload(payload: dict[str, Any]) -> dict[str, Any]:
    body = dict(payload)
    image = body.get("image")
    if isinstance(image, dict) and isinstance(image.get("data"), str):
        body["image"] = {key: value for key, value in image.items() if key != "data"}
        body["image"]["inline_content"] = True
    artifact = body.get("artifact")
    if isinstance(artifact, dict) and isinstance(artifact.get("data"), str):
        body["artifact"] = {key: value for key, value in artifact.items() if key != "data"}
        body["artifact"]["embedded_content"] = True
    return body


def build_call_tool_result(payload: dict[str, Any], *, is_error: bool = False) -> Any:
    runtime = load_mcp_runtime()
    CallToolResult = runtime["CallToolResult"]
    TextContent = runtime["TextContent"]
    ImageContent = runtime["ImageContent"]
    EmbeddedResource = runtime["EmbeddedResource"]
    BlobResourceContents = runtime["BlobResourceContents"]

    content: list[Any] = [TextContent(text=format_tool_text(payload))]
    image = payload.get("image")
    if isinstance(image, dict) and isinstance(image.get("data"), str) and isinstance(image.get("mime"), str):
        content.append(ImageContent(data=image["data"], mimeType=image["mime"]))
    artifact = payload.get("artifact")
    if isinstance(artifact, dict) and isinstance(artifact.get("data"), str) and isinstance(artifact.get("mime"), str):
        mime = artifact["mime"]
        if artifact.get("inline") is True and mime.startswith("image/"):
            content.append(ImageContent(data=artifact["data"], mimeType=mime))
        if artifact.get("download") is True or not mime.startswith("image/"):
            digest = artifact.get("sha256") or sha256_bytes(artifact["data"].encode("ascii"))
            name = str(artifact.get("name") or "artifact")
            uri = f"denbox-artifact://{digest}/{quote(name)}"
            content.append(
                EmbeddedResource(
                    resource=BlobResourceContents(uri=uri, mimeType=mime, blob=artifact["data"])
                )
            )
    result_meta = None
    viewer = payload.get("viewer")
    preview_delivery = payload.get("preview_delivery")
    if (
        isinstance(viewer, dict)
        and isinstance(preview_delivery, dict)
        and preview_delivery.get("private_widget_payload") is True
    ):
        result_meta = {"denbox/viewer": dict(viewer)}
        result_meta["denbox/viewer"]["preview_delivery"] = dict(preview_delivery)
        if isinstance(artifact, dict) and isinstance(artifact.get("data"), str):
            result_meta["denbox/viewer"]["artifact"] = {
                "name": artifact.get("name"),
                "mime": artifact.get("mime"),
                "sha256": artifact.get("sha256"),
                "data": artifact["data"],
            }
    return CallToolResult(
        content=content,
        structuredContent=build_structured_payload(payload),
        isError=is_error,
        _meta=result_meta,
    )


async def handle_list_tools(_context: Any, _params: Any, *, owner: OwnerClient | None = None) -> Any:
    del owner
    runtime = load_mcp_runtime()
    ListToolsResult = runtime["ListToolsResult"]
    return ListToolsResult(tools=build_tool_objects())


async def handle_call_tool(_context: Any, params: Any, *, owner: OwnerClient | None = None) -> Any:
    name = getattr(params, "name", None)
    arguments = getattr(params, "arguments", None)
    if not isinstance(name, str) or not name:
        return build_call_tool_result(error_payload("tool name must be a non-empty string"), is_error=True)
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return build_call_tool_result(
            error_payload("tool arguments must be a JSON object", tool_name=name, arguments=arguments),
            is_error=True,
        )
    try:
        payload = await run_tool(name, arguments, owner)
    except Exception as error:
        return build_call_tool_result(
            error_payload(exception_message(error) or "tool call failed", tool_name=name, arguments=arguments),
            is_error=True,
        )
    return build_call_tool_result(payload)


async def handle_list_resources(_context: Any, _params: Any, *, owner: OwnerClient | None = None) -> Any:
    del owner
    runtime = load_mcp_runtime()
    ListResourcesResult = runtime["ListResourcesResult"]
    return ListResourcesResult(resources=build_resource_objects())


def emit_resource_read_event(
    uri: str,
    status: str,
    *,
    payload: dict[str, Any] | None = None,
    error: BaseException | None = None,
) -> None:
    record: dict[str, Any] = {
        "schema": "denbox.resource-read.v1",
        "event": "resources/read",
        "status": status,
        "requested_uri": uri,
        "resource_name": (RESOURCE_MAP.get(uri) or {}).get("name"),
        "api_version": API_VERSION,
        "schema_generation": SCHEMA_GENERATION,
        "runtime_commit": os.environ.get("DENBOX_V3_BUILD_COMMIT"),
        "runtime_root": str(RUNTIME_ROOT),
        "default_inline_tool": "preview_open",
        "inline_preview_requires_resource": False,
        "render_tool": (
            "preview_card_open"
            if uri == "ui://denbox/preview/v3.html"
            else "historical-preview-card"
            if uri in {
                "ui://denbox/preview/v1.html",
                "ui://denbox/preview/v2.html",
            }
            else None
        ),
    }
    if isinstance(payload, dict):
        text = payload.get("text")
        record.update(
            {
                "mime_type": payload.get("mime_type"),
                "source": payload.get("source"),
                "bytes": len(text.encode("utf-8")) if isinstance(text, str) else None,
                "sha256": payload.get("sha256"),
            }
        )
    if error is not None:
        message = exception_message(error)
        record.update(
            {
                "error_type": type(error).__name__,
                "error": message[:500],
                "error_code": (
                    "UNKNOWN_RESOURCE"
                    if "unsupported resource" in message.lower()
                    else "RESOURCE_READ_FAILED"
                ),
            }
        )
    print(
        "DENBOX_RESOURCE_READ "
        + json.dumps(record, sort_keys=True, separators=(",", ":")),
        file=sys.stderr,
        flush=True,
    )


async def handle_read_resource(_context: Any, params: Any, *, owner: OwnerClient | None = None) -> Any:
    runtime = load_mcp_runtime()
    ReadResourceResult = runtime["ReadResourceResult"]
    TextResourceContents = runtime["TextResourceContents"]

    resource_uri = getattr(params, "uri", None)
    if not isinstance(resource_uri, str) or not resource_uri:
        raise DenboxError("resource uri must be a non-empty string")
    try:
        payload = await (owner or OwnerClient()).read_resource_text(resource_uri)
    except Exception as error:
        emit_resource_read_event(resource_uri, "failed", error=error)
        raise
    emit_resource_read_event(resource_uri, "served", payload=payload)
    return ReadResourceResult(
        contents=[
            TextResourceContents(
                uri=payload["uri"],
                mimeType=payload["mime_type"],
                text=payload["text"],
                _meta=payload.get("meta"),
            )
        ]
    )


def build_mcp_server(*, owner_socket: Path = DEFAULT_OWNER_SOCKET) -> Any:
    runtime = load_mcp_runtime()
    Server = runtime["Server"]
    owner = OwnerClient(owner_socket)
    return Server(
        name="denbox-v3-gateway",
        version=API_VERSION,
        title="Denbox v3 Gateway",
        description="Denbox v3 workstation gateway for the owner's canonical project environment.",
        instructions=APP_INSTRUCTIONS,
        on_list_tools=lambda context, params: handle_list_tools(context, params, owner=owner),
        on_call_tool=lambda context, params: handle_call_tool(context, params, owner=owner),
        on_list_resources=lambda context, params: handle_list_resources(context, params, owner=owner),
        on_read_resource=lambda context, params: handle_read_resource(context, params, owner=owner),
    )


class GracefulStatelessSessionDelete:
    """Acknowledge client session cleanup for the stateless MCP endpoint."""

    def __init__(self, app: Any, path: str) -> None:
        self.app = app
        self.path = path.rstrip("/") or "/"

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") == "http"
            and scope.get("method") == "DELETE"
            and str(scope.get("path") or "").rstrip("/") == self.path
        ):
            await send(
                {
                    "type": "http.response.start",
                    "status": 204,
                    "headers": [(b"cache-control", b"no-store")],
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)


def build_asgi_app(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    owner_socket: Path = DEFAULT_OWNER_SOCKET,
    streamable_http_path: str = DEFAULT_MCP_PATH,
) -> Any:
    server = build_mcp_server(owner_socket=owner_socket)
    transport_app = server.streamable_http_app(
        streamable_http_path=streamable_http_path,
        json_response=True,
        stateless_http=True,
        max_request_body_size=MAX_REQUEST_BODY_SIZE,
        host=host,
    )
    app = GracefulStatelessSessionDelete(transport_app, streamable_http_path)
    setattr(app, "denbox_host", host)
    setattr(app, "denbox_port", port)
    setattr(app, "denbox_owner_socket", str(owner_socket))
    setattr(app, "denbox_streamable_http_path", streamable_http_path)
    return app


def run_asgi_app(app: Any, *, host: str, port: int) -> None:
    try:
        import uvicorn
    except ModuleNotFoundError as error:
        raise SystemExit("The Python 'uvicorn' package is required to run the Denbox v3 gateway.") from error
    uvicorn.run(app, host=host, port=port)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Denbox v3 loopback MCP gateway")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", default=DEFAULT_PORT, type=int)
    parser.add_argument("--owner-socket", default=str(DEFAULT_OWNER_SOCKET))
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    if not mcp_available():
        raise SystemExit("The Python 'mcp==2.4.0' and 'mcp-types' packages are required to run the Denbox v3 gateway.")
    args = parse_args(argv)
    app = build_asgi_app(host=args.host, port=args.port, owner_socket=Path(args.owner_socket))
    run_asgi_app(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
