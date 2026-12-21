from __future__ import annotations

import asyncio
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from denbox_v3 import gateway, owner


class GatewayReliabilityTests(unittest.TestCase):
    def test_browser_act_advertises_automatic_page_binding(self) -> None:
        spec = next(item for item in gateway.TOOL_SPECS if item["name"] == "browser_act")
        self.assertIn("page", spec["input_schema"]["properties"])
        self.assertIn("automatically available", spec["description"])

    def test_stateless_session_delete_returns_no_content(self) -> None:
        async def exercise() -> list[dict[str, object]]:
            async def fallback(_scope: object, _receive: object, _send: object) -> None:
                raise AssertionError("DELETE must not reach the MCP transport")

            messages: list[dict[str, object]] = []

            async def receive() -> dict[str, object]:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message: dict[str, object]) -> None:
                messages.append(message)

            app = gateway.GracefulStatelessSessionDelete(fallback, "/mcp")
            await app(
                {"type": "http", "method": "DELETE", "path": "/mcp/"},
                receive,
                send,
            )
            return messages

        messages = asyncio.run(exercise())
        self.assertEqual(messages[0]["status"], 204)
        self.assertEqual(messages[1]["body"], b"")


class OwnerReliabilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_browser_act_binds_named_page_without_caller_boilerplate(self) -> None:
        browser = AsyncMock(
            return_value={
                "exit_code": 0,
                "stdout": "ok\n",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "timed_out": False,
            }
        )
        script = "console.log(await page.title());"
        with patch.object(owner, "run_dev_browser", browser):
            result = await owner.action_browser_act(
                {"profile": "review", "page": "artifact", "script": script}
            )

        self.assertEqual(result["page"], "artifact")
        bound = browser.await_args.args[1]
        self.assertIn("async (page)", bound)
        self.assertIn('browser.getPage("artifact")', bound)
        self.assertIn(script, bound)

    def test_job_context_exposes_unbound_active_project_lease(self) -> None:
        active = {
            "lease_id": "lease123",
            "project": "sample",
            "repository": "sample-lab",
            "scope": "/home/owner/Projects/active/Sample/sample-lab",
            "holder": "chat-a",
            "created_at": "2026-08-15T00:00:00+00:00",
            "expires_at": "2099-08-15T01:00:00+00:00",
            "released_at": None,
            "active": True,
        }
        with patch.object(owner, "writer_lease_records", return_value=[active]):
            context = owner.job_writer_lease_context("sample", None)

        self.assertIsNotNone(context)
        self.assertEqual(context["status"], "unbound_with_active_project_lease")
        self.assertEqual(context["active_project_lease_count"], 1)
        self.assertEqual(context["active_project_leases"][0]["lease_id"], "lease123")

    def test_bound_job_context_counts_other_project_worktree_leases(self) -> None:
        bound = {
            "lease_id": "lease-a",
            "project": "sample",
            "repository": "sample-web",
            "scope": "/home/owner/Projects/active/Sample/sample-web",
            "holder": "chat-a",
            "active": True,
        }
        other = {
            "lease_id": "lease-b",
            "project": "sample",
            "repository": "sample-lab",
            "scope": "/home/owner/Projects/active/Sample/sample-lab",
            "holder": "chat-b",
            "active": True,
        }
        with patch.object(owner, "writer_lease_records", return_value=[bound, other]):
            context = owner.job_writer_lease_context("sample", bound)

        self.assertIsNotNone(context)
        self.assertEqual(context["status"], "bound")
        self.assertEqual(context["bound_lease"]["lease_id"], "lease-a")
        self.assertEqual(context["active_project_lease_count"], 2)
        self.assertEqual(
            {item["lease_id"] for item in context["active_project_leases"]},
            {"lease-a", "lease-b"},
        )

    def test_backup_status_does_not_call_a_missing_timer_available(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            status_path = Path(directory) / "latest.json"
            verification_path = Path(directory) / "verification.json"
            with (
                patch.object(owner, "CONTROL_PLANE_BACKUP_STATUS", status_path),
                patch.object(owner, "CONTROL_PLANE_BACKUP_VERIFICATION", verification_path),
            ):
                missing = owner.control_plane_backup_status(
                    {"exit_code": 0, "stdout": "LoadState=not-found\nActiveState=inactive\n"}
                )
                status_path.write_text(
                    json.dumps(
                        {
                            "status": "completed",
                            "created_at": "20260815T010000Z",
                            "backup_path": "/var/backups/example",
                            "git_head": "a" * 40,
                            "working_tree_clean": True,
                            "bundle_sha256": "b" * 64,
                            "checksum_ledger_sha256": "c" * 64,
                        }
                    ),
                    encoding="utf-8",
                )
                healthy = owner.control_plane_backup_status(
                    {"exit_code": 0, "stdout": "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n"}
                )

        self.assertEqual(missing["status"], "not_installed")
        self.assertEqual(healthy["status"], "produced_unverified")
        self.assertEqual(healthy["latest_success"]["working_tree_clean"], True)
        self.assertIsNone(healthy["latest_verification"])

    def test_backup_status_surfaces_verification_mismatch_for_latest_backup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            status_path = root / "latest.json"
            verification_path = root / "verification.json"
            backup_path = "/var/backups/denbox-v3-control-plane/daily/example"
            status_path.write_text(
                json.dumps(
                    {
                        "status": "completed",
                        "backup_path": backup_path,
                        "git_head": "a" * 40,
                        "bundle_sha256": "b" * 64,
                        "checksum_ledger_sha256": "c" * 64,
                    }
                ),
                encoding="utf-8",
            )
            verification_path.write_text(
                json.dumps(
                    {
                        "status": "mismatch",
                        "verified": False,
                        "verified_at": "2026-08-19T05:00:00+00:00",
                        "backup_path": backup_path,
                        "bundle_hash_matches": False,
                    }
                ),
                encoding="utf-8",
            )
            with (
                patch.object(owner, "CONTROL_PLANE_BACKUP_STATUS", status_path),
                patch.object(owner, "CONTROL_PLANE_BACKUP_VERIFICATION", verification_path),
            ):
                result = owner.control_plane_backup_status(
                    {
                        "exit_code": 0,
                        "stdout": "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n",
                    }
                )

        self.assertEqual(result["status"], "verification_mismatch")
        self.assertTrue(result["verification_matches_latest"])
        self.assertFalse(result["latest_verification"]["bundle_hash_matches"])


class ControlPlaneBackupScriptTests(unittest.TestCase):
    def test_backup_is_content_addressed_and_excludes_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = root / "repo"
            repository.mkdir()
            subprocess.run(
                ["git", "init", "--initial-branch=main", str(repository)],
                check=True,
                capture_output=True,
            )
            (repository / "README.md").write_text("# Backup fixture\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(repository), "add", "README.md"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repository),
                    "-c",
                    "user.name=Denbox Test",
                    "-c",
                    "user.email=denbox-test@example.invalid",
                    "commit",
                    "-m",
                    "fixture",
                ],
                check=True,
                capture_output=True,
            )
            units = root / "units"
            units.mkdir()
            (units / "denbox-v3-owner.service").write_text("[Service]\nType=simple\n", encoding="utf-8")
            backup_root = root / "backups"
            status_path = root / "state" / "latest.json"
            environment = {
                **os.environ,
                "DENBOX_BACKUP_REPO": str(repository),
                "DENBOX_BACKUP_ROOT": str(backup_root),
                "DENBOX_BACKUP_STATUS_PATH": str(status_path),
                "DENBOX_BACKUP_SYSTEMD_ROOT": str(units),
                "DENBOX_BACKUP_STAMP": "20260815T010000Z",
            }
            script = Path(__file__).parents[1] / "scripts" / "denbox-v3-control-plane-backup"
            completed = subprocess.run(
                [str(script)],
                env=environment,
                text=True,
                capture_output=True,
                check=True,
            )

            destination = Path(completed.stdout.strip())
            status = json.loads(status_path.read_text(encoding="utf-8"))
            manifest = json.loads((destination / "manifest.json").read_text(encoding="utf-8"))
            verify = subprocess.run(
                ["git", "-C", str(repository), "bundle", "verify", str(destination / "denbox-all-refs.bundle")],
                text=True,
                capture_output=True,
            )
            checksums = subprocess.run(
                ["sha256sum", "-c", "SHA256SUMS"],
                cwd=destination,
                text=True,
                capture_output=True,
            )
            unit_present = (
                destination / "systemd" / "denbox-v3-owner.service"
            ).is_file()
            archived_paths = "\n".join(
                str(path) for path in destination.rglob("*")
            )

        self.assertEqual(status["status"], "completed")
        self.assertTrue(status["working_tree_clean"])
        self.assertEqual(status["git_head"], manifest["git_head"])
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(checksums.returncode, 0, checksums.stderr)
        self.assertTrue(unit_present)
        self.assertNotIn("tunnel-client", archived_paths)
