from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

from denbox_v3 import admin_broker, gateway, owner


WORKER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "durable-action-worker.py"
WORKER_SPEC = importlib.util.spec_from_file_location("audit_hardening_worker", WORKER_PATH)
assert WORKER_SPEC is not None and WORKER_SPEC.loader is not None
worker = importlib.util.module_from_spec(WORKER_SPEC)
WORKER_SPEC.loader.exec_module(worker)


class WriterLeaseHardeningTests(unittest.TestCase):
    def test_lease_does_not_block_an_ancestor_directory(self) -> None:
        lease = {
            "lease_id": "lease-a",
            "scope": "/home/owner/Projects/active/Sample/sample-web",
            "holder": "sample-chat",
            "active": True,
        }
        with patch.object(owner, "writer_lease_records", return_value=[lease]):
            result = owner.enforce_writer_lease(Path("/home/owner"), None)
        self.assertIsNone(result)

    def test_destructive_parent_mutation_is_blocked_by_nested_lease(self) -> None:
        lease = {
            "lease_id": "lease-a",
            "scope": "/home/owner/Projects/active/Sample/sample-web",
            "holder": "sample-chat",
            "active": True,
        }
        with patch.object(owner, "writer_lease_records", return_value=[lease]):
            with self.assertRaisesRegex(owner.DenboxError, "covers this worktree"):
                owner.enforce_writer_lease(
                    Path("/home/owner/Projects/active"),
                    None,
                    protect_lease_descendants=True,
                )

    def test_lease_still_blocks_its_worktree_and_children(self) -> None:
        lease = {
            "lease_id": "lease-a",
            "scope": "/home/owner/Projects/active/Sample/sample-web",
            "holder": "sample-chat",
            "active": True,
        }
        with patch.object(owner, "writer_lease_records", return_value=[lease]):
            with self.assertRaisesRegex(owner.DenboxError, "covers this worktree"):
                owner.enforce_writer_lease(
                    Path("/home/owner/Projects/active/Sample/sample-web/apps/web"),
                    None,
                )

    def test_preview_service_with_expired_lease_is_a_cleanup_candidate(self) -> None:
        metadata = {
            "terminal_id": "terminal-a",
            "name": "sample-lab-loopback-preview",
            "project": "sample",
            "cwd": "/home/owner/Projects/active/Sample/sample-lab",
            "created_at": datetime.now(UTC).isoformat(),
            "status": "running",
            "running": True,
            "kind": "service",
            "purpose": "local preview",
            "writer_lease_id": "lease-expired",
        }
        lease = {
            "lease_id": "lease-expired",
            "active": False,
            "status": "expired",
            "holder": "old-chat",
        }
        with patch.object(owner, "writer_lease_status", return_value=lease):
            summary = owner.terminal_public_summary(metadata)
        self.assertEqual(summary["ownership_state"], "expired_writer_lease")
        self.assertTrue(summary["cleanup_recommended"])
        self.assertEqual(
            summary["cleanup_reason"],
            "expired_writer_lease_preview_service",
        )


class DesignDiagnosticsTests(unittest.TestCase):
    def test_pencil_failure_is_actionable_without_raw_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            staged = Path(directory) / "missing.pen"
            failure = owner.design_command_failure(
                {
                    "exit_code": 1,
                    "timed_out": False,
                    "stderr": "private /home/owner/client/source failed",
                },
                staged,
            )
        assert failure is not None
        self.assertEqual(failure.code, "PENCIL_COMMAND_FAILED")
        self.assertEqual(failure.stage, "pencil_execute")
        self.assertIs(failure.state_changed, False)
        self.assertEqual(failure.details["exit_code"], 1)
        self.assertNotIn("private", failure.safe_message)

        payload = worker.safe_action_error("design", failure)
        self.assertEqual(payload["error_code"], "PENCIL_COMMAND_FAILED")
        self.assertIs(payload["state_changed"], False)
        self.assertNotIn("/home/owner/client", repr(payload))


class DesignStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_design_status_calls_status_and_version_once_each(self) -> None:
        execute = AsyncMock(
            side_effect=[
                {"exit_code": 0, "stdout": "Active", "stderr": ""},
                {"exit_code": 0, "stdout": "0.3.2", "stderr": ""},
            ]
        )
        with patch.object(owner, "execute", execute):
            result = await owner.action_design_inspect({"operation": "status"})
        self.assertTrue(result["healthy"])
        self.assertEqual(execute.await_count, 2)
        self.assertEqual(execute.await_args_list[0].args[0][-1], "status")
        self.assertEqual(execute.await_args_list[1].args[0][-1], "version")


class BrowserPreflightTests(unittest.IsolatedAsyncioTestCase):
    def test_extracts_loopback_target(self) -> None:
        self.assertEqual(
            owner.loopback_target('await page.goto("http://127.0.0.1:8911/")'),
            ("127.0.0.1", 8911),
        )
        self.assertIsNone(owner.loopback_target("https://example.com"))

    async def test_unavailable_loopback_target_fails_before_browser(self) -> None:
        with patch.object(
            owner.asyncio,
            "open_connection",
            AsyncMock(side_effect=ConnectionRefusedError()),
        ):
            with self.assertRaisesRegex(owner.DenboxError, "LOCAL_PREVIEW_NOT_RUNNING"):
                await owner.preflight_loopback_target("http://127.0.0.1:8911/")

    def test_node_module_error_has_a_typed_recovery_message(self) -> None:
        message = owner.browser_failure_message(
            "Cannot find module 'node:fs/promises'"
        )
        self.assertIn("BROWSER_SCRIPT_UNSUPPORTED_MODULE", message)
        self.assertIn("shell_exec", message)


class OperationHealthTests(unittest.TestCase):
    def test_recent_health_separates_guardrails_from_infrastructure(self) -> None:
        now = datetime(2026, 8, 16, 12, 0, tzinfo=UTC)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def write(name: str, payload: dict[str, object]) -> None:
                target = root / name
                target.mkdir()
                (target / "metadata.json").write_text(
                    json.dumps(payload),
                    encoding="utf-8",
                )

            write(
                "completed",
                {
                    "state": "completed",
                    "action": "files_inspect",
                    "accepted_at": now.isoformat(),
                    "updated_at": now.isoformat(),
                },
            )
            write(
                "guardrail",
                {
                    "state": "failed",
                    "action": "files_mutate",
                    "accepted_at": now.isoformat(),
                    "updated_at": now.isoformat(),
                    "error_type": "DenboxError",
                    "error_summary": "writer lease abc held by another chat",
                },
            )
            write(
                "infrastructure",
                {
                    "state": "failed",
                    "action": "computer_overview",
                    "accepted_at": now.isoformat(),
                    "updated_at": now.isoformat(),
                    "error_type": "ExceptionGroup",
                    "error_summary": "transport endpoint is not connected",
                },
            )
            write(
                "stuck",
                {
                    "state": "running",
                    "action": "job_control",
                    "accepted_at": (now - timedelta(minutes=30)).isoformat(),
                    "updated_at": (now - timedelta(minutes=20)).isoformat(),
                },
            )
            result = owner.recent_operation_health(
                now=now,
                operations_root=root,
            )

        self.assertEqual(result["terminal_operation_count"], 3)
        self.assertEqual(result["failed_count"], 2)
        self.assertEqual(result["expected_guardrail_count"], 1)
        self.assertEqual(result["actionable_failure_count"], 1)
        self.assertEqual(result["stuck_nonterminal_count"], 1)
        self.assertFalse(result["cached"])

    def test_default_operation_health_uses_short_lived_cache(self) -> None:
        now = datetime.now(UTC)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first"
            first.mkdir()
            (first / "metadata.json").write_text(
                json.dumps(
                    {
                        "state": "completed",
                        "action": "files_inspect",
                        "accepted_at": now.isoformat(),
                        "updated_at": now.isoformat(),
                    }
                ),
                encoding="utf-8",
            )
            with (
                patch.object(owner, "OPERATIONS", root),
                patch.object(owner, "_OPERATION_HEALTH_CACHE", None),
            ):
                uncached = owner.recent_operation_health()
                second = root / "second"
                second.mkdir()
                (second / "metadata.json").write_text(
                    json.dumps(
                        {
                            "state": "failed",
                            "action": "browser_act",
                            "accepted_at": now.isoformat(),
                            "updated_at": now.isoformat(),
                            "error_summary": "browser action failed",
                        }
                    ),
                    encoding="utf-8",
                )
                cached = owner.recent_operation_health()

        self.assertFalse(uncached["cached"])
        self.assertTrue(cached["cached"])
        self.assertEqual(cached["terminal_operation_count"], 1)
        self.assertEqual(cached["failed_count"], 0)
        self.assertLessEqual(cached["cache_age_seconds"], cached["cache_ttl_seconds"])


class HostHealthTests(unittest.TestCase):
    def test_host_health_reports_service_pressure_and_oom_visibility(self) -> None:
        payload = {
            "ok": True,
            "results": {
                "memory": {
                    "exit_code": 0,
                    "stdout": (
                        "               total        used        free      shared  buff/cache   available\n"
                        "Mem:      8000000000  3000000000  1000000000  0  4000000000  5000000000\n"
                        "Swap:     2000000000  1200000000   800000000\n"
                    ),
                },
                "service_resources": {
                    "exit_code": 0,
                    "stdout": (
                        "Id=denbox-v3-owner.service\n"
                        "MemoryCurrent=3500000000\n"
                        "MemoryPeak=3900000000\n"
                        "MemoryHigh=3750000000\n"
                        "MemoryMax=4000000000\n"
                        "MemorySwapCurrent=0\n"
                        "MemorySwapPeak=0\n"
                        "NRestarts=0\n"
                        "Result=success\n"
                    ),
                },
                "memory_pressure": {
                    "exit_code": 0,
                    "stdout": "some avg10=0.00 avg60=0.01 avg300=0.05 total=10\n",
                },
                "oom_events": {
                    "exit_code": 0,
                    "stdout": "",
                },
            },
        }
        result = owner.host_health_from_admin(payload)
        self.assertEqual(result["status"], "warning")
        self.assertEqual(result["oom_events"]["status"], "verified")
        self.assertEqual(result["oom_events"]["count"], 0)
        codes = {item["code"] for item in result["alerts"]}
        self.assertIn("HOST_SWAP_HIGH", codes)
        self.assertIn("SERVICE_MEMORY_HIGH", codes)

    def test_host_health_treats_quiet_journal_no_match_as_verified_zero(self) -> None:
        payload = {
            "ok": True,
            "results": {
                "memory": {
                    "exit_code": 0,
                    "stdout": (
                        "Mem: 8000000000 3000000000 1000000000 0 4000000000 5000000000\n"
                        "Swap: 2000000000 0 2000000000\n"
                    ),
                },
                "service_resources": {"exit_code": 0, "stdout": ""},
                "memory_pressure": {
                    "exit_code": 0,
                    "stdout": "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                },
                "oom_events": {
                    "exit_code": 1,
                    "stdout": "",
                    "stderr": "",
                },
            },
        }
        result = owner.host_health_from_admin(payload)
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(result["oom_events"]["status"], "verified")
        self.assertEqual(result["oom_events"]["count"], 0)


class GatewayDeliveryTests(unittest.TestCase):
    def test_large_text_is_segmented_without_content_loss(self) -> None:
        value = "x" * (gateway.TEXT_PROJECTION_FIELD_LIMIT_BYTES + 100)
        projected = gateway.segmented_text_projection({"text": value})
        field = projected["text"]
        self.assertEqual(field["_denbox_delivery"]["code"], "CONTENT_SEGMENTED")
        self.assertEqual("".join(field["segments"]), value)
        rendered = gateway.format_tool_text({"text": value})
        self.assertIn("CONTENT_SEGMENTED", rendered)
        self.assertLess(max(len(line) for line in rendered.splitlines()), 10000)


class AdminBrokerHealthTests(unittest.IsolatedAsyncioTestCase):
    async def test_overview_includes_resource_and_oom_commands(self) -> None:
        command = AsyncMock(
            return_value={
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "timed_out": False,
            }
        )
        with patch.object(admin_broker, "command", command):
            result = await admin_broker.dispatch({"action": "overview"})
        self.assertIn("memory_pressure", result["results"])
        self.assertIn("service_resources", result["results"])
        self.assertIn("oom_events", result["results"])
        oom_argv = next(
            call.args[0]
            for call in command.await_args_list
            if call.args[0][0] == "/usr/bin/journalctl"
        )
        self.assertIn("--quiet", oom_argv)


if __name__ == "__main__":
    unittest.main()
