from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import re
import unittest
from pathlib import Path

from denbox_v3 import gateway


class GatewayTests(unittest.TestCase):
    def test_gateway_imports(self) -> None:
        module = importlib.import_module("denbox_v3.gateway")
        self.assertEqual(module.API_VERSION, gateway.API_VERSION)

    def test_tool_catalog_names_are_unique(self) -> None:
        catalog = gateway.tool_catalog()
        names = [item["name"] for item in catalog]
        self.assertEqual(len(names), len(set(names)))

    def test_catalog_hash_is_stable(self) -> None:
        self.assertEqual(gateway.catalog_hash(), gateway.catalog_hash())
        self.assertEqual(len(gateway.catalog_hash()), 64)

    def test_agent_launch_requires_a_prepared_approval(self) -> None:
        prepare = next(item for item in gateway.tool_catalog() if item["name"] == "agent_prepare")
        self.assertEqual(
            prepare["inputSchema"]["properties"]["sandbox"]["enum"],
            ["read-only", "workspace-write", "host"],
        )
        self.assertEqual(
            prepare["inputSchema"]["properties"]["runner"]["enum"],
            ["native-codex", "opencodex", "oracle-browser"],
        )
        self.assertEqual(
            prepare["inputSchema"]["properties"]["reasoning_effort"]["enum"],
            ["low", "medium", "high", "xhigh", "max", "ultra"],
        )
        self.assertEqual(
            prepare["inputSchema"]["properties"]["model_strategy"]["enum"],
            ["select", "current"],
        )
        self.assertEqual(prepare["inputSchema"]["properties"]["files"]["minItems"], 1)
        self.assertEqual(prepare["inputSchema"]["properties"]["files"]["maxItems"], 64)
        self.assertFalse(prepare["annotations"]["readOnlyHint"])
        self.assertFalse(prepare["annotations"]["destructiveHint"])
        self.assertFalse(prepare["annotations"]["idempotentHint"])
        start = next(item for item in gateway.tool_catalog() if item["name"] == "agent_start")
        self.assertEqual(start["inputSchema"]["required"], ["approval_id", "approved"])
        self.assertNotIn("model", start["inputSchema"]["properties"])
        self.assertTrue(start["annotations"]["destructiveHint"])

    def test_files_inspect_exposes_rich_read_without_new_tool(self) -> None:
        spec = next(item for item in gateway.TOOL_SPECS if item["name"] == "files_inspect")
        operations = spec["input_schema"]["properties"]["operation"]["enum"]
        self.assertIn("rich_read", operations)
        self.assertNotIn("options", spec["input_schema"]["properties"])
        self.assertEqual(len(gateway.TOOL_SPECS), 27)

    def test_operation_status_and_mutation_idempotency_are_advertised(self) -> None:
        operation_status = next(item for item in gateway.TOOL_SPECS if item["name"] == "operation_status")
        self.assertTrue(operation_status["read_only"])
        self.assertEqual(operation_status["input_schema"]["properties"]["operation"]["enum"], ["list", "get", "log"])

        for spec in gateway.TOOL_SPECS:
            properties = spec["input_schema"]["properties"]
            if spec["read_only"]:
                if spec["name"] != "operation_status":
                    self.assertNotIn("idempotency_key", properties)
            else:
                self.assertIn("idempotency_key", properties)

    def test_history_tools_require_explicit_operations_and_bound_pages(self) -> None:
        for name in ("job_status", "agent_inspect"):
            spec = next(item for item in gateway.TOOL_SPECS if item["name"] == name)
            self.assertIn("operation", spec["input_schema"]["required"])
            self.assertEqual(spec["input_schema"]["properties"]["limit"]["maximum"], 100)
        terminal = next(item for item in gateway.TOOL_SPECS if item["name"] == "terminal_control")
        self.assertEqual(terminal["input_schema"]["properties"]["limit"]["maximum"], 100)
        terminal_conditions = terminal["input_schema"]["allOf"]
        self.assertEqual(
            terminal_conditions[0]["then"]["required"],
            ["terminal_id"],
        )
        self.assertEqual(terminal_conditions[1]["then"]["required"], ["signal"])
        self.assertEqual(
            terminal_conditions[2]["then"]["required"],
            ["terminal_ids", "approved"],
        )
        jobs = next(item for item in gateway.TOOL_SPECS if item["name"] == "job_status")
        self.assertEqual(
            jobs["input_schema"]["properties"]["type"]["enum"],
            ["command", "agent", "design", "maintenance"],
        )

    def test_agent_inspection_and_cancellation_have_honest_annotations(self) -> None:
        catalog = gateway.tool_catalog()
        names = [item["name"] for item in catalog]
        inspect = next(item for item in catalog if item["name"] == "agent_inspect")
        cancel = next(item for item in catalog if item["name"] == "agent_cancel")

        self.assertTrue(inspect["annotations"]["readOnlyHint"])
        self.assertFalse(inspect["annotations"]["destructiveHint"])
        self.assertEqual(
            inspect["inputSchema"]["properties"]["operation"]["enum"],
            ["list", "get", "log", "result"],
        )
        self.assertNotIn("idempotency_key", inspect["inputSchema"]["properties"])
        self.assertFalse(cancel["annotations"]["readOnlyHint"])
        self.assertTrue(cancel["annotations"]["destructiveHint"])
        self.assertEqual(cancel["inputSchema"]["required"], ["job_id"])
        self.assertIn("idempotency_key", cancel["inputSchema"]["properties"])
        self.assertNotIn("agent_control", names)

    def test_cached_agent_control_is_hidden_but_routes_to_legacy_owner_action(self) -> None:
        class FakeOwner:
            def __init__(self) -> None:
                self.calls: list[tuple[str, dict[str, object]]] = []

            async def request(self, action: str, payload: dict[str, object]) -> dict[str, object]:
                self.calls.append((action, payload))
                return {"legacy": True}

        fake = FakeOwner()
        result = gateway.asyncio.run(gateway.run_tool("agent_control", {"operation": "list"}, fake))
        self.assertTrue(result["legacy"])
        self.assertEqual(result["_denbox"]["schema_generation"], gateway.SCHEMA_GENERATION)
        self.assertEqual(fake.calls, [("agent_control", {"operation": "list"})])

    def test_project_open_returns_schema_identity_and_snapshot(self) -> None:
        class FakeOwner:
            async def request(self, action: str, payload: dict[str, object]) -> dict[str, object]:
                self.action = action
                self.payload = payload
                return {"slug": "demo", "repositories": {}}

        fake = FakeOwner()
        result = gateway.asyncio.run(gateway.run_tool("project_open", {"project": "demo"}, fake))
        self.assertEqual(fake.action, "project_open")
        self.assertEqual(result["_denbox"]["catalog_hash"], gateway.catalog_hash())
        self.assertEqual(len(result["project_snapshot"]["id"]), 64)
        self.assertEqual(result["project_snapshot"]["scope"], "read-only orientation snapshot")

    def test_design_edit_is_advertised_as_a_durable_job(self) -> None:
        design = next(item for item in gateway.TOOL_SPECS if item["name"] == "design_edit")
        self.assertIn("durable", design["description"])
        self.assertIn("job_status", design["description"])

    def test_writer_lease_and_preview_routes_are_advertised(self) -> None:
        lease = next(item for item in gateway.TOOL_SPECS if item["name"] == "writer_lease")
        preview = next(item for item in gateway.TOOL_SPECS if item["name"] == "preview_open")
        card = next(item for item in gateway.TOOL_SPECS if item["name"] == "preview_card_open")
        self.assertFalse(lease["read_only"])
        self.assertFalse(lease["destructive"])
        self.assertEqual(
            lease["input_schema"]["properties"]["operation"]["enum"],
            ["acquire", "renew", "release", "list"],
        )
        self.assertTrue(preview["read_only"])
        self.assertIn("Preferred reliable way to show", preview["description"])
        self.assertIn("artifact_present only for an explicit download", preview["description"])
        self.assertNotIn("ui", preview["meta"])
        self.assertNotIn("openai/outputTemplate", preview["meta"])
        self.assertIn("output_schema", preview)
        self.assertIn("preview_delivery", preview["output_schema"]["required"])
        self.assertTrue(card["read_only"])
        self.assertEqual(card["meta"]["ui"]["resourceUri"], "ui://denbox/preview/v3.html")
        self.assertEqual(card["meta"]["openai/outputTemplate"], "ui://denbox/preview/v3.html")
        self.assertEqual(card["input_schema"], preview["input_schema"])
        self.assertEqual(card["output_schema"], preview["output_schema"])
        self.assertIn("writer_lease_id", next(
            item for item in gateway.TOOL_SPECS if item["name"] == "shell_exec"
        )["input_schema"]["properties"])
        terminal = next(item for item in gateway.TOOL_SPECS if item["name"] == "terminal_start")
        self.assertIn("ttl_seconds", terminal["input_schema"]["properties"])
        self.assertIn("remote_access_policy", terminal["input_schema"]["properties"])
        self.assertIn(
            "remote-access commands require ttl_seconds",
            terminal["input_schema"]["properties"]["temporary"]["description"],
        )
        git_inspect = next(item for item in gateway.TOOL_SPECS if item["name"] == "git_inspect")
        self.assertIn("path", git_inspect["input_schema"]["properties"])

    def test_writer_lease_schema_matches_runtime_requirements(self) -> None:
        lease = next(item for item in gateway.TOOL_SPECS if item["name"] == "writer_lease")
        schema = lease["input_schema"]
        self.assertNotIn("allOf", schema)
        self.assertEqual(schema["required"], ["operation"])
        self.assertIn("repository key", schema["properties"]["repository"]["description"])
        self.assertIn("Exact canonical checkout", schema["properties"]["cwd"]["description"])
        self.assertIn("Acquire needs project", schema["properties"]["operation"]["description"])
        self.assertIn(
            "exact holder",
            schema["properties"]["holder"]["description"],
        )
        holder_pattern = re.compile(schema["properties"]["holder"]["pattern"])
        self.assertIsNotNone(holder_pattern.fullmatch("chatgpt writer"))
        for invalid_holder in ("", " ", " leading", "trailing ", "line\nbreak", "nul\0byte"):
            self.assertIsNone(holder_pattern.fullmatch(invalid_holder))
        self.assertIn(
            "first exact request",
            gateway.IDEMPOTENCY_KEY_SCHEMA["description"],
        )

    def test_shell_exec_leaves_margin_before_the_tunnel_response_deadline(self) -> None:
        shell = next(item for item in gateway.TOOL_SPECS if item["name"] == "shell_exec")

        self.assertEqual(shell["input_schema"]["properties"]["timeout"]["maximum"], 90)
        self.assertIn("durable jobs", shell["description"])

    def test_preview_card_result_private_metadata_carries_delivery_diagnostics(self) -> None:
        payload = {
            "path": "/home/owner/tmp/example.png",
            "name": "example.png",
            "mime": "image/png",
            "size": 3,
            "sha256": "a" * 64,
            "presented": True,
            "artifact": {
                "name": "example.png",
                "mime": "image/png",
                "sha256": "a" * 64,
                "data": "YWJj",
                "inline": True,
                "download": False,
            },
            "viewer": {"title": "Example", "revision": "aaaaaaaaaaaa"},
            "preview_delivery": {
                "status": "prepared",
                "delivery_mode": "interactive-card",
                "resource_uri": "ui://denbox/preview/v3.html",
                "private_widget_payload": True,
                "host_mount_status": "not_observable_from_denbox",
            },
        }
        result = gateway.build_call_tool_result(payload)
        serialized = result.model_dump(by_alias=True, exclude_none=True)
        viewer = serialized["_meta"]["denbox/viewer"]
        self.assertEqual(viewer["preview_delivery"], payload["preview_delivery"])
        self.assertEqual(viewer["artifact"]["data"], "YWJj")
        self.assertNotIn("data", serialized["structuredContent"]["artifact"])

    def test_inline_preview_has_standard_image_without_widget_private_metadata(self) -> None:
        payload = {
            "path": "/home/owner/tmp/example.png",
            "name": "example.png",
            "mime": "image/png",
            "size": 3,
            "sha256": "a" * 64,
            "presented": True,
            "artifact": {
                "name": "example.png",
                "mime": "image/png",
                "sha256": "a" * 64,
                "data": "YWJj",
                "inline": True,
                "download": False,
            },
            "viewer": {"title": "Example", "revision": "aaaaaaaaaaaa"},
            "preview_delivery": {
                "status": "prepared",
                "delivery_mode": "inline-image",
                "resource_read_required": False,
                "private_widget_payload": False,
            },
        }
        result = gateway.build_call_tool_result(payload)
        serialized = result.model_dump(by_alias=True, exclude_none=True)
        self.assertEqual(serialized["content"][1]["type"], "image")
        self.assertEqual(serialized["content"][1]["data"], "YWJj")
        self.assertNotIn("_meta", serialized)
        self.assertNotIn("data", serialized["structuredContent"]["artifact"])

    def test_preview_output_schema_covers_every_owner_result_field(self) -> None:
        expected = {
            "path",
            "name",
            "mime",
            "size",
            "sha256",
            "privacy",
            "delivery",
            "delivery_explicit",
            "review_set",
            "variant",
            "viewport",
            "published_by_denbox",
            "chat_sharing_status",
            "public_access_status",
            "source_copy_retained",
            "copy_semantics",
            "chatgpt_library_status",
            "deduplication_guaranteed",
            "routing",
            "presented",
            "artifact",
            "preview_delivery",
            "viewer",
            "_denbox",
        }
        schema = next(
            item for item in gateway.TOOL_SPECS if item["name"] == "preview_open"
        )["output_schema"]
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["properties"]), expected)

    def test_preview_resource_uses_mcp_app_mime_type(self) -> None:
        resource = gateway.RESOURCE_MAP["ui://denbox/preview/v3.html"]
        self.assertEqual(resource["mime_type"], "text/html;profile=mcp-app")
        self.assertEqual(resource["meta"]["ui"]["csp"]["connectDomains"], [])
        self.assertEqual(resource["meta"]["ui"]["csp"]["resourceDomains"], [])
        self.assertIn("saved Denbox image", resource["meta"]["openai/widgetDescription"])
        self.assertIn("ui://denbox/preview/v1.html", gateway.RESOURCE_MAP)

    def test_resource_read_diagnostics_include_uri_runtime_and_failure_code(self) -> None:
        success = io.StringIO()
        with contextlib.redirect_stderr(success):
            gateway.emit_resource_read_event(
                "ui://denbox/preview/v3.html",
                "served",
                payload={
                    "text": "<html></html>",
                    "mime_type": "text/html;profile=mcp-app",
                    "source": "exact-runtime-release",
                    "sha256": "a" * 64,
                },
            )
        prefix, raw = success.getvalue().strip().split(" ", 1)
        record = json.loads(raw)
        self.assertEqual(prefix, "DENBOX_RESOURCE_READ")
        self.assertEqual(record["requested_uri"], "ui://denbox/preview/v3.html")
        self.assertEqual(record["status"], "served")
        self.assertEqual(record["api_version"], gateway.API_VERSION)
        self.assertEqual(record["schema_generation"], gateway.SCHEMA_GENERATION)
        self.assertEqual(record["source"], "exact-runtime-release")
        self.assertEqual(record["render_tool"], "preview_card_open")
        self.assertEqual(record["default_inline_tool"], "preview_open")
        self.assertFalse(record["inline_preview_requires_resource"])

        historical = io.StringIO()
        with contextlib.redirect_stderr(historical):
            gateway.emit_resource_read_event(
                "ui://denbox/preview/v2.html",
                "served",
                payload={
                    "text": "<html></html>",
                    "mime_type": "text/html;profile=mcp-app",
                    "source": "exact-runtime-release",
                    "sha256": "b" * 64,
                },
            )
        historical_record = json.loads(historical.getvalue().strip().split(" ", 1)[1])
        self.assertEqual(historical_record["render_tool"], "historical-preview-card")

        failure = io.StringIO()
        with contextlib.redirect_stderr(failure):
            gateway.emit_resource_read_event(
                "ui://denbox/preview/missing.html",
                "failed",
                error=gateway.DenboxError("unsupported resource: ui://denbox/preview/missing.html"),
            )
        failure_record = json.loads(failure.getvalue().strip().split(" ", 1)[1])
        self.assertEqual(failure_record["error_code"], "UNKNOWN_RESOURCE")
        self.assertIsNone(failure_record["resource_name"])

    def test_preview_v3_widget_reports_delivery_and_host_fallbacks(self) -> None:
        widget_path = Path(__file__).resolve().parents[1] / "src/denbox_v3/ui/preview-v3.html"
        html = widget_path.read_text(
            encoding="utf-8"
        )
        self.assertIn(">Review image</button>", html)
        self.assertIn(">Expand</button>", html)
        self.assertIn("min-height:44px", html)
        self.assertIn("This frozen copy will not update after new edits.", html)
        self.assertIn("Image payload received by the preview card.", html)
        self.assertIn("this card has not received its private image payload", html)
        self.assertIn('version:"3.0.0"', html)
        self.assertNotIn("Ask ChatGPT to AutoReview", html)
        self.assertNotIn("Repeating the export can create duplicate", html)
        self.assertIn('appCapabilities:{availableDisplayModes:["inline","fullscreen"]}', html)
        self.assertIn("const artifact=privateData.artifact??{}", html)
        self.assertIn("data.sha256??publicArtifact.sha256??artifact.sha256", html)
        self.assertIn('request("ui/message"', html)
        self.assertIn('request("ui/request-display-mode"', html)
        self.assertIn("window.openai?.requestDisplayMode", html)

    def test_dynamic_agent_catalog_and_artifact_tools_are_advertised(self) -> None:
        catalog = next(item for item in gateway.TOOL_SPECS if item["name"] == "agent_catalog")
        artifact = next(item for item in gateway.TOOL_SPECS if item["name"] == "artifact_present")
        self.assertTrue(catalog["read_only"])
        self.assertTrue(artifact["read_only"])
        self.assertIn("rights-controlled", artifact["input_schema"]["properties"]["privacy"]["enum"])
        self.assertIn("only when the owner explicitly asks", artifact["description"])
        self.assertIn("omission returns metadata only", artifact["description"])
        self.assertIn("use preview_open instead", artifact["description"])

    def test_maintenance_read_and_mutation_are_separate(self) -> None:
        inspect = next(item for item in gateway.TOOL_SPECS if item["name"] == "maintenance_inspect")
        apply = next(item for item in gateway.TOOL_SPECS if item["name"] == "maintenance_apply")
        self.assertTrue(inspect["read_only"])
        self.assertFalse(apply["read_only"])
        self.assertIn("approved", apply["input_schema"]["required"])

    def test_owner_response_limit_supports_rich_binary_results(self) -> None:
        self.assertGreaterEqual(gateway.OWNER_RESPONSE_LIMIT, 32 * 1024 * 1024)


    def test_build_content_parts_preserves_image_payload(self) -> None:
        parts = gateway.build_content_parts(
            {"status": "ok", "image": {"mime": "image/png", "data": "ZmFrZQ==", "sha256": "abc"}}
        )
        self.assertEqual(parts[0]["type"], "text")
        self.assertNotIn("ZmFrZQ==", parts[0]["text"])
        self.assertEqual(parts[1], {"type": "image", "mimeType": "image/png", "data": "ZmFrZQ=="})

    def test_structured_payload_does_not_duplicate_image_bytes(self) -> None:
        payload = gateway.build_structured_payload(
            {"status": "ok", "image": {"mime": "image/png", "data": "ZmFrZQ==", "sha256": "abc"}}
        )
        self.assertEqual(payload["image"]["sha256"], "abc")
        self.assertTrue(payload["image"]["inline_content"])
        self.assertNotIn("data", payload["image"])

    def test_structured_payload_does_not_duplicate_artifact_bytes(self) -> None:
        payload = gateway.build_structured_payload(
            {
                "status": "ok",
                "artifact": {
                    "name": "proof.txt",
                    "mime": "text/plain",
                    "data": "ZmFrZQ==",
                    "sha256": "abc",
                    "download": True,
                },
            }
        )
        self.assertEqual(payload["artifact"]["sha256"], "abc")
        self.assertTrue(payload["artifact"]["embedded_content"])
        self.assertNotIn("data", payload["artifact"])

    def test_exception_message_unwraps_nested_task_group_error(self) -> None:
        error = ExceptionGroup("unhandled errors in a TaskGroup", [OSError("owner socket disconnected")])
        self.assertEqual(gateway.exception_message(error), "owner socket disconnected")

    def test_error_payload_redacts_large_or_sensitive_arguments(self) -> None:
        payload = gateway.error_payload(
            "failed",
            tool_name="files_mutate",
            arguments={
                "operation": "write",
                "path": "/home/owner/tmp/proof.txt",
                "content": "PRIVATE-BODY",
                "argv": ["tool", "PRIVATE-ARGUMENT"],
            },
        )
        serialized = str(payload)
        self.assertNotIn("PRIVATE-BODY", serialized)
        self.assertNotIn("PRIVATE-ARGUMENT", serialized)
        self.assertEqual(payload["arguments"]["argv_executable"], "tool")
        self.assertEqual(len(payload["arguments"]["content_sha256"]), 64)

    def test_error_payload_routes_long_shell_work_to_a_durable_job(self) -> None:
        payload = gateway.error_payload(
            "timeout must be 1-90 seconds; use a durable job for longer work",
            tool_name="shell_exec",
            arguments={"timeout": 120, "idempotency_key": "old-request"},
        )

        self.assertEqual(payload["error_code"], "SHELL_EXEC_TIMEOUT_TOO_LONG")
        self.assertIs(payload["state_changed"], False)
        self.assertIs(payload["safe_to_retry"], False)
        self.assertEqual(payload["recommended_tool"], "job_control")
        self.assertEqual(payload["recovery"]["shell_exec_timeout_max_seconds"], 90)
        self.assertTrue(payload["recovery"]["use_fresh_idempotency_key"])
        self.assertEqual(payload["_denbox"]["schema_generation"], gateway.SCHEMA_GENERATION)

    def test_error_payload_requires_writer_lease_reconciliation_before_retry(self) -> None:
        payload = gateway.error_payload(
            "writer lease abcdef012345 held by example-sample-writer covers this worktree; supply writer_lease_id or use a separate worktree",
            tool_name="shell_exec",
            arguments={"cwd": "/home/owner/Projects/worktrees/example"},
        )

        self.assertEqual(payload["error_code"], "WRITER_LEASE_REQUIRED")
        self.assertIs(payload["state_changed"], False)
        self.assertIs(payload["safe_to_retry"], False)
        self.assertEqual(payload["recommended_tool"], "writer_lease")
        self.assertEqual(payload["recovery"]["lease_id"], "abcdef012345")
        self.assertEqual(
            payload["recovery"]["holder"],
            "example-sample-writer",
        )
        self.assertEqual(payload["recovery"]["required_argument"], "writer_lease_id")
        self.assertTrue(payload["recovery"]["verify_holder_before_retry"])

    def test_error_payload_explains_registered_repository_and_worktree_roles(self) -> None:
        payload = gateway.error_payload(
            "unknown repository 'sample-example-worktree' for project sample; available repositories: sample-lab, sample-web, sample-lib",
            tool_name="git_inspect",
            arguments={"project": "sample", "repository": "sample-example-worktree"},
        )

        self.assertEqual(payload["error_code"], "UNKNOWN_REPOSITORY")
        self.assertIs(payload["state_changed"], False)
        self.assertIs(payload["safe_to_retry"], False)
        self.assertEqual(payload["recommended_tool"], "project_open")
        self.assertEqual(
            payload["recovery"]["available_repositories"],
            ["sample-lab", "sample-web", "sample-lib"],
        )
        self.assertIn("cwd", payload["recovery"]["worktree_path_usage"])

    def test_error_payload_requires_parent_verification_before_creation(self) -> None:
        payload = gateway.error_payload(
            "parent does not exist; set create_parents=true",
            tool_name="files_mutate",
            arguments={"path": "/home/owner/Projects/worktrees/example/new/file.py"},
        )

        self.assertEqual(payload["error_code"], "PARENT_PATH_MISSING")
        self.assertIs(payload["state_changed"], False)
        self.assertIs(payload["safe_to_retry"], False)
        self.assertEqual(payload["recommended_tool"], "files_inspect")
        self.assertTrue(
            payload["recovery"]["set_create_parents_only_after_path_verification"]
        )

    @unittest.skipUnless(gateway.mcp_available(), "MCP 2.0 runtime not installed in this interpreter")
    def test_call_tool_result_contains_image_data_only_in_image_content(self) -> None:
        result = gateway.build_call_tool_result(
            {"status": "ok", "image": {"mime": "image/png", "data": "ZmFrZQ==", "sha256": "abc"}}
        )
        self.assertNotIn("data", result.structured_content["image"])
        self.assertEqual(result.content[1].data, "ZmFrZQ==")
        self.assertNotIn("ZmFrZQ==", result.content[0].text)

    @unittest.skipUnless(gateway.mcp_available(), "MCP 2.0 runtime not installed in this interpreter")
    def test_call_tool_result_contains_downloadable_embedded_artifact(self) -> None:
        result = gateway.build_call_tool_result(
            {
                "status": "ok",
                "artifact": {
                    "name": "proof.txt",
                    "mime": "text/plain",
                    "data": "cHJvb2Y=",
                    "sha256": "abc",
                    "download": True,
                },
            }
        )
        self.assertEqual(result.content[1].resource.blob, "cHJvb2Y=")
        self.assertNotIn("data", result.structured_content["artifact"])

    @unittest.skipUnless(gateway.mcp_available(), "MCP 2.0 runtime not installed in this interpreter")
    def test_preview_card_keeps_image_bytes_in_widget_only_metadata(self) -> None:
        result = gateway.build_call_tool_result(
            {
                "name": "preview.png",
                "sha256": "abc",
                "viewer": {"title": "Preview"},
                "preview_delivery": {"private_widget_payload": True},
                "artifact": {
                    "name": "preview.png",
                    "mime": "image/png",
                    "data": "ZmFrZQ==",
                    "sha256": "abc",
                    "inline": True,
                    "download": False,
                },
            }
        )
        self.assertEqual(result.meta["denbox/viewer"]["artifact"]["data"], "ZmFrZQ==")
        self.assertNotIn("data", result.structured_content["artifact"])

    @unittest.skipUnless(gateway.mcp_available(), "MCP 2.0 runtime not installed in this interpreter")
    def test_build_tool_objects_returns_real_tools(self) -> None:
        tools = gateway.build_tool_objects()
        self.assertEqual(len(tools), len(gateway.TOOL_SPECS))
        self.assertEqual(tools[0].name, gateway.TOOL_SPECS[0]["name"])
        self.assertEqual(tools[0].input_schema, gateway.TOOL_SPECS[0]["input_schema"])
        prepare = next(item for item in tools if item.name == "agent_prepare")
        self.assertFalse(prepare.annotations.read_only_hint)
        self.assertFalse(prepare.annotations.destructive_hint)
        self.assertFalse(prepare.annotations.idempotent_hint)

    @unittest.skipUnless(gateway.mcp_available(), "MCP 2.0 runtime not installed in this interpreter")
    def test_build_mcp_server_and_asgi_app(self) -> None:
        server = gateway.build_mcp_server()
        app = gateway.build_asgi_app()
        self.assertEqual(server.name, "denbox-v3-gateway")
        self.assertEqual(server.instructions, gateway.APP_INSTRUCTIONS)
        self.assertIn("computer_overview", server.instructions)
        self.assertIn("operation_status", server.instructions)
        self.assertIn("agent_catalog", server.instructions)
        self.assertIn("AutoReview never implies delegation", server.instructions)
        self.assertIn("call preview_open exactly once", server.instructions)
        self.assertIn("Call preview_card_open only when the owner explicitly asks", server.instructions)
        self.assertIn("Do not call artifact_present merely to show an image", server.instructions)
        self.assertIn("do not retry the export automatically", server.instructions)
        self.assertIn("/home/owner", server.instructions)
        self.assertNotIn("Temporary side-by-side", server.instructions)
        self.assertEqual(getattr(app, "denbox_host"), gateway.DEFAULT_HOST)
        self.assertEqual(getattr(app, "denbox_port"), gateway.DEFAULT_PORT)

    @unittest.skipUnless(gateway.mcp_available(), "MCP 2.0 runtime not installed in this interpreter")
    def test_handle_call_tool_returns_structured_recovery_to_chatgpt(self) -> None:
        class FakeOwner:
            async def request(self, _action: str, _payload: dict[str, object]) -> dict[str, object]:
                raise gateway.DenboxError(
                    "timeout must be 1-90 seconds; use a durable job for longer work"
                )

        runtime = gateway.load_mcp_runtime()
        params = runtime["CallToolRequestParams"](
            name="shell_exec",
            arguments={"argv": ["npm", "test"], "timeout": 120},
        )
        result = gateway.asyncio.run(
            gateway.handle_call_tool(None, params, owner=FakeOwner())
        )

        self.assertTrue(result.is_error)
        self.assertEqual(
            result.structured_content["error_code"],
            "SHELL_EXEC_TIMEOUT_TOO_LONG",
        )
        self.assertEqual(result.structured_content["recommended_tool"], "job_control")
        self.assertIs(result.structured_content["state_changed"], False)
        self.assertIs(result.structured_content["safe_to_retry"], False)

    @unittest.skipUnless(gateway.mcp_available(), "MCP 2.0 runtime not installed in this interpreter")
    def test_handle_call_tool_returns_error_result_for_unknown_tool(self) -> None:
        runtime = gateway.load_mcp_runtime()
        params = runtime["CallToolRequestParams"](name="missing_tool", arguments={})
        result = gateway.asyncio.run(gateway.handle_call_tool(None, params))
        self.assertTrue(result.is_error)
        self.assertEqual(result.structured_content["tool"], "missing_tool")
