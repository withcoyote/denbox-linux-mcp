from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from denbox_v3 import owner


class OwnerTests(unittest.TestCase):
    def test_oracle_runner_keeps_prompt_out_of_process_arguments(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        root.mkdir(parents=True, exist_ok=True)
        fake_oracle = root / "fake-oracle"
        captured_args = root / "args.txt"
        captured_stdin = root / "stdin.txt"
        fake_oracle.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$@\" >\"$TEST_CAPTURE_ARGS\"\n"
            "cat >\"$TEST_CAPTURE_STDIN\"\n",
            encoding="utf-8",
        )
        fake_oracle.chmod(0o755)
        source = Path.cwd() / "README.md"
        prompt = "private oracle review prompt"
        env = os.environ.copy()
        env.update(
            {
                "DENBOX_ORACLE_BINARY": str(fake_oracle),
                "DENBOX_ORACLE_PROJECTS_ROOT": str(Path.cwd()),
                "DENBOX_ORACLE_STATE_ROOT": str(root / "state"),
                "TEST_CAPTURE_ARGS": str(captured_args),
                "TEST_CAPTURE_STDIN": str(captured_stdin),
            }
        )
        subprocess.run(
            [
                str(Path.cwd() / "scripts" / "denbox-oracle-browser-agent"),
                "--model",
                "gpt-5.6-sol",
                "--thinking-time",
                "heavy",
                "--model-strategy",
                "select",
                "--max-concurrent-tabs",
                "2",
                "--slug",
                "oracle-runner-test",
                "--result",
                str(root / "state" / "jobs" / "test" / "oracle-result.md"),
                "--file",
                str(source),
            ],
            input=prompt,
            text=True,
            env=env,
            check=True,
        )
        argv = captured_args.read_text(encoding="utf-8").splitlines()
        self.assertNotIn(prompt, argv)
        self.assertIn("--prompt", argv)
        self.assertIn("-", argv)
        self.assertEqual(captured_stdin.read_text(encoding="utf-8"), prompt)

    def test_backup_existing_rejects_hash_conflict(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        home = root / "home" / "owner"
        backups = root / "state" / "backups"
        target = home / "Projects" / "active" / "demo.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("before", encoding="utf-8")
        original_home = owner.HOME
        original_backups = owner.BACKUPS
        owner.HOME = home
        owner.BACKUPS = backups
        try:
            with self.assertRaisesRegex(owner.DenboxError, "expected_sha256 must equal current hash"):
                owner.backup_existing(target, "0" * 64)
        finally:
            owner.HOME = original_home
            owner.BACKUPS = original_backups

    def test_backup_existing_writes_private_backup(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        home = root / "home" / "owner"
        backups = root / "state" / "backups"
        target = home / "Projects" / "active" / "demo.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("before", encoding="utf-8")
        original_home = owner.HOME
        original_backups = owner.BACKUPS
        owner.HOME = home
        owner.BACKUPS = backups
        try:
            current = owner.sha256_file(target)
            backup_path = owner.backup_existing(target, current)
        finally:
            owner.HOME = original_home
            owner.BACKUPS = original_backups
        self.assertIsNotNone(backup_path)
        written = Path(backup_path)
        self.assertEqual(written.read_text(encoding="utf-8"), "before")


class OwnerJobTests(unittest.IsolatedAsyncioTestCase):
    async def test_jobs_list_uses_one_tmux_snapshot_for_all_history(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as directory:
            jobs = Path(directory) / "jobs"
            for index in range(120):
                path = jobs / f"job{index:03d}" / "metadata.json"
                path.parent.mkdir(parents=True)
                owner.atomic_write_json(
                    path,
                    {
                        "job_id": f"job{index:03d}",
                        "session": f"th-job-job{index:03d}",
                        "type": "command",
                        "status": "running",
                        "running": True,
                    },
                )
            active = {"th-job-job119"}
            original_jobs = owner.JOBS
            owner.JOBS = jobs
            try:
                with (
                    patch.object(owner, "tmux_sessions", AsyncMock(return_value=active)) as snapshot,
                    patch.object(owner, "tmux_has", side_effect=AssertionError("per-record probe")),
                ):
                    records = await owner.jobs_list(None)
            finally:
                owner.JOBS = original_jobs

        snapshot.assert_awaited_once_with()
        self.assertEqual(len(records), 120)
        self.assertEqual([item["job_id"] for item in records if item["running"]], ["job119"])

    async def test_agent_result_token_is_replaced_before_single_launch(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        jobs = root / "jobs"
        jobs.mkdir(parents=True, exist_ok=True)
        original_jobs = owner.JOBS
        owner.JOBS = jobs
        fake_execute = AsyncMock(return_value={"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False})
        try:
            with (
                patch.object(owner, "execute", fake_execute),
                patch.object(owner, "jobs_list", AsyncMock(return_value=[])),
            ):
                metadata = await owner.start_job(
                    argv=["codex", "exec", "-o", "__RESULT__", "prompt"],
                    cwd=root,
                    project="denbox",
                    name="agent-smoke",
                    job_type="agent",
                    result_token="__RESULT__",
                )
        finally:
            owner.JOBS = original_jobs

        self.assertNotIn("__RESULT__", metadata["argv"])
        self.assertEqual(metadata["result_path"], str(jobs / metadata["job_id"] / "result.md"))
        self.assertFalse((jobs / metadata["job_id"] / "exit.json").exists())
        runner = (jobs / metadata["job_id"] / "run.sh").read_text(encoding="utf-8")
        self.assertIn(str(jobs / metadata["job_id"] / "result.md"), runner)
        self.assertEqual(fake_execute.await_count, 1)

    def test_job_metadata_persists_terminal_exit_receipt(self) -> None:
        from unittest.mock import patch
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            jobs = Path(directory) / "jobs"
            job = jobs / "job123"
            job.mkdir(parents=True)
            owner.atomic_write_json(
                job / "metadata.json",
                {
                    "job_id": "job123",
                    "session": "th-job-job123",
                    "status": "running",
                    "running": True,
                },
            )
            owner.atomic_write_json(
                job / "exit.json",
                {"status": "completed", "exit_code": 0, "completed_at": "2026-08-13T22:46:30+00:00"},
            )
            original_jobs = owner.JOBS
            owner.JOBS = jobs
            try:
                with patch.object(owner, "tmux_has", return_value=True):
                    _, metadata = owner.job_metadata("job123")
            finally:
                owner.JOBS = original_jobs

            persisted = owner.read_json(job / "metadata.json")

        self.assertFalse(metadata["running"])
        self.assertEqual(metadata["status"], "completed")
        self.assertEqual(metadata["exit_code"], 0)
        self.assertEqual(persisted, metadata)

    async def test_agent_prepare_and_start_require_one_exact_approval(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        project_root.mkdir(parents=True, exist_ok=True)
        registry = {"projects": {"denbox": {"path": str(project_root)}}}
        approvals = root / "approvals"
        original_approvals = owner.AGENT_APPROVALS
        owner.AGENT_APPROVALS = approvals
        try:
            with patch.object(owner, "load_registry", return_value=registry):
                prepared = await owner.action_agent_prepare(
                    {
                        "project": "denbox",
                        "prompt": "Run pwd",
                        "sandbox": "host",
                        "runner": "native-codex",
                        "model": "current-native-model",
                        "role": "review",
                    }
                )
            self.assertFalse(prepared["agent_launched"])
            self.assertEqual(prepared["codex_sandbox"], "danger-full-access")
            approval_id = prepared["approval_id"]
            fake_start_job = AsyncMock(
                return_value={
                    "job_id": "job-123",
                    "type": "agent",
                    "status": "running",
                    "running": True,
                    "runner": "native-codex",
                    "model": "current-native-model",
                }
            )
            with (
                patch.object(owner.shutil, "which", return_value="/usr/local/bin/codex"),
                patch.object(owner, "start_job", fake_start_job),
            ):
                result = await owner.action_agent_start(
                    {"approval_id": approval_id, "approved": True}
                )
        finally:
            owner.AGENT_APPROVALS = original_approvals

        self.assertEqual(result["job_id"], "job-123")
        kwargs = fake_start_job.await_args.kwargs
        self.assertIn("danger-full-access", kwargs["argv"])
        self.assertIn("current-native-model", kwargs["argv"])
        self.assertNotIn("Run pwd", kwargs["argv"])
        self.assertIn("Run pwd", kwargs["input_text"])
        self.assertEqual(kwargs["role"], "review")
        self.assertEqual(kwargs["extra"]["approval_id"], approval_id)
        self.assertFalse((approvals / approval_id / "prompt.txt").exists())

    async def test_opencodex_agent_uses_live_proxy_and_validated_reasoning_effort(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        project_root.mkdir(parents=True, exist_ok=True)
        registry = {"projects": {"denbox": {"path": str(project_root)}}}
        approvals = root / "approvals"
        catalog = {
            "healthy": True,
            "catalog_sha256": "catalog123",
            "proxy": {"running": True, "port": 10100},
            "models": [
                {
                    "id": "opencode-go/deepseek-v4-flash",
                    "reasoning_efforts": ["high", "xhigh", "max"],
                }
            ],
        }
        original_approvals = owner.AGENT_APPROVALS
        owner.AGENT_APPROVALS = approvals
        try:
            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(owner, "opencodex_catalog", AsyncMock(return_value=catalog)),
            ):
                prepared = await owner.action_agent_prepare(
                    {
                        "project": "denbox",
                        "prompt": "Review the exact target",
                        "sandbox": "read-only",
                        "runner": "opencodex",
                        "model": "opencode-go/deepseek-v4-flash",
                        "reasoning_effort": "max",
                        "role": "review",
                    }
                )
            approval_id = prepared["approval_id"]
            fake_start_job = AsyncMock(
                return_value={
                    "job_id": "job-opencodex",
                    "type": "agent",
                    "status": "running",
                    "running": True,
                    "runner": "opencodex",
                    "model": "opencode-go/deepseek-v4-flash",
                    "reasoning_effort": "max",
                }
            )
            with (
                patch.object(
                    owner.shutil,
                    "which",
                    side_effect=lambda name, path=None: f"/usr/local/bin/{name}",
                ),
                patch.object(
                    owner,
                    "execute",
                    AsyncMock(
                        return_value={
                            "exit_code": 0,
                            "stdout": "",
                            "stderr": "",
                            "timed_out": False,
                        }
                    ),
                ),
                patch.object(owner, "opencodex_catalog", AsyncMock(return_value=catalog)),
                patch.object(owner, "start_job", fake_start_job),
            ):
                result = await owner.action_agent_start(
                    {"approval_id": approval_id, "approved": True}
                )
        finally:
            owner.AGENT_APPROVALS = original_approvals

        self.assertEqual(prepared["reasoning_effort"], "max")
        self.assertEqual(result["reasoning_effort"], "max")
        kwargs = fake_start_job.await_args.kwargs
        argv = kwargs["argv"]
        self.assertNotIn("-p", argv)
        self.assertIn('model_provider="opencodex"', argv)
        self.assertIn(
            'model_providers.opencodex.base_url="http://127.0.0.1:10100/v1"',
            argv,
        )
        self.assertIn('model_reasoning_effort="max"', argv)
        self.assertEqual(kwargs["extra"]["reasoning_effort"], "max")

    async def test_oracle_browser_agent_is_file_bound_read_only_and_approval_gated(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        project_root.mkdir(parents=True, exist_ok=True)
        source = project_root / "README.md"
        source.write_text("# Exact Oracle source\n", encoding="utf-8")
        registry = {"projects": {"denbox": {"path": str(project_root)}}}
        approvals = root / "approvals"
        oracle_catalog = {
            "healthy": True,
            "profile_initialized": True,
            "catalog_sha256": "oracle-catalog",
        }
        original_approvals = owner.AGENT_APPROVALS
        owner.AGENT_APPROVALS = approvals
        try:
            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(
                    owner,
                    "oracle_browser_catalog",
                    AsyncMock(return_value=oracle_catalog),
                ),
            ):
                prepared = await owner.action_agent_prepare(
                    {
                        "project": "denbox",
                        "cwd": str(project_root),
                        "prompt": "Review the exact supplied source.",
                        "sandbox": "read-only",
                        "runner": "oracle-browser",
                        "model": "gpt-5.6-sol",
                        "reasoning_effort": "max",
                        "model_strategy": "select",
                        "files": ["README.md"],
                        "role": "review",
                    }
                )
            self.assertTrue(prepared["prepared_only"])
            self.assertFalse(prepared["agent_launched"])
            self.assertEqual(prepared["oracle_thinking_time"], "heavy")
            self.assertEqual(prepared["file_count"], 1)
            self.assertEqual(prepared["files"][0]["path"], str(source))
            self.assertEqual(prepared["files"][0]["sha256"], owner.sha256_file(source))

            fake_start_job = AsyncMock(
                return_value={
                    "job_id": "job-oracle",
                    "type": "agent",
                    "status": "running",
                    "running": True,
                    "runner": "oracle-browser",
                    "model": "gpt-5.6-sol",
                    "reasoning_effort": "max",
                    "model_strategy": "select",
                    "oracle_thinking_time": "heavy",
                    "oracle_browser_only": True,
                    "file_count": 1,
                }
            )
            with (
                patch.object(
                    owner,
                    "oracle_browser_catalog",
                    AsyncMock(return_value=oracle_catalog),
                ),
                patch.object(owner, "start_job", fake_start_job),
            ):
                result = await owner.action_agent_start(
                    {"approval_id": prepared["approval_id"], "approved": True}
                )
        finally:
            owner.AGENT_APPROVALS = original_approvals

        self.assertEqual(result["job_id"], "job-oracle")
        kwargs = fake_start_job.await_args.kwargs
        self.assertEqual(kwargs["argv"][0], str(owner.ORACLE_AGENT_RUNNER))
        self.assertIn("--thinking-time", kwargs["argv"])
        self.assertIn("heavy", kwargs["argv"])
        self.assertIn("--max-concurrent-tabs", kwargs["argv"])
        self.assertIn("2", kwargs["argv"])
        self.assertIn(str(source), kwargs["argv"])
        self.assertNotIn("Review the exact supplied source.", kwargs["argv"])
        self.assertIn("Review the exact supplied source.", kwargs["input_text"])
        self.assertEqual(kwargs["result_filename"], "oracle-result.md")
        self.assertFalse((approvals / prepared["approval_id"] / "prompt.txt").exists())

    async def test_oracle_browser_agent_rejects_changed_approved_file(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        project_root.mkdir(parents=True, exist_ok=True)
        source = project_root / "README.md"
        source.write_text("before\n", encoding="utf-8")
        registry = {"projects": {"denbox": {"path": str(project_root)}}}
        approvals = root / "approvals"
        oracle_catalog = {
            "healthy": True,
            "profile_initialized": True,
            "catalog_sha256": "oracle-catalog",
        }
        original_approvals = owner.AGENT_APPROVALS
        owner.AGENT_APPROVALS = approvals
        try:
            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(
                    owner,
                    "oracle_browser_catalog",
                    AsyncMock(return_value=oracle_catalog),
                ),
            ):
                prepared = await owner.action_agent_prepare(
                    {
                        "project": "denbox",
                        "cwd": str(project_root),
                        "prompt": "Review it.",
                        "sandbox": "read-only",
                        "runner": "oracle-browser",
                        "model": "gpt-5.6-sol",
                        "reasoning_effort": "xhigh",
                        "files": [str(source)],
                        "role": "read",
                    }
                )
            source.write_text("after\n", encoding="utf-8")
            with self.assertRaisesRegex(
                owner.DenboxError, "approved Oracle file changed"
            ):
                await owner.action_agent_start(
                    {"approval_id": prepared["approval_id"], "approved": True}
                )
        finally:
            owner.AGENT_APPROVALS = original_approvals

    async def test_oracle_catalog_route_does_not_call_opencodex(self) -> None:
        from unittest.mock import AsyncMock, patch

        expected = {"runner": "oracle-browser", "healthy": True}
        oracle_catalog = AsyncMock(return_value=expected)
        with (
            patch.object(owner, "oracle_browser_catalog", oracle_catalog),
            patch.object(owner, "opencodex_catalog", AsyncMock()) as opencodex,
        ):
            result = await owner.action_agent_catalog({"runner": "oracle-browser"})
        self.assertEqual(result, expected)
        oracle_catalog.assert_awaited_once()
        opencodex.assert_not_awaited()

    async def test_agent_start_rejects_missing_explicit_approval(self) -> None:
        with self.assertRaisesRegex(owner.DenboxError, "requires approved=true"):
            await owner.action_agent_start({"approval_id": "approval123", "approved": False})

    async def test_agent_prepare_rejects_unknown_sandbox(self) -> None:
        from unittest.mock import patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        project_root.mkdir(parents=True, exist_ok=True)
        registry = {"projects": {"denbox": {"path": str(project_root)}}}

        with patch.object(owner, "load_registry", return_value=registry):
            with self.assertRaisesRegex(owner.DenboxError, "sandbox must be read-only, workspace-write, or host"):
                await owner.action_agent_prepare(
                    {
                        "project": "denbox",
                        "prompt": "Run pwd",
                        "sandbox": "invalid",
                        "runner": "native-codex",
                        "model": "current-native-model",
                    }
                )

    async def test_agent_inspection_and_cancellation_are_separate(self) -> None:
        from unittest.mock import AsyncMock, patch

        list_status = AsyncMock(
            return_value={
                "jobs": [{"job_id": "agent123", "type": "agent"}],
                "cursor": 0,
                "next_cursor": None,
                "total_count": 1,
            }
        )
        with patch.object(owner, "action_job_status", list_status):
            listed = await owner.action_agent_inspect({"operation": "list", "limit": 10})
        self.assertEqual(listed["agents"], [{"job_id": "agent123", "type": "agent"}])
        list_status.assert_awaited_once_with(
            {"operation": "list", "type": "agent", "cursor": 0, "limit": 10}
        )

        with self.assertRaisesRegex(owner.DenboxError, "action must be one of"):
            await owner.action_agent_inspect({"operation": "cancel", "job_id": "agent123"})

        with patch.object(
            owner,
            "job_metadata",
            return_value=(Path("/tmp/command123/metadata.json"), {"type": "command"}),
        ):
            with self.assertRaisesRegex(owner.DenboxError, "only agent job IDs"):
                await owner.action_agent_inspect(
                    {"operation": "get", "job_id": "command123"}
                )
            with self.assertRaisesRegex(owner.DenboxError, "only agent job IDs"):
                await owner.action_agent_cancel({"job_id": "command123"})

        cancel_job = AsyncMock(
            return_value={"job_id": "agent123", "status": "cancelled", "running": False}
        )
        with (
            patch.object(
                owner,
                "job_metadata",
                return_value=(Path("/tmp/agent123/metadata.json"), {"type": "agent"}),
            ),
            patch.object(owner, "action_job_control", cancel_job),
        ):
            cancelled = await owner.action_agent_cancel({"job_id": "agent123"})
        self.assertFalse(cancelled["running"])
        cancel_job.assert_awaited_once_with({"operation": "cancel", "job_id": "agent123"})

    async def test_legacy_agent_control_routes_without_rejoining_public_semantics(self) -> None:
        from unittest.mock import AsyncMock, patch

        inspect = AsyncMock(return_value={"agents": []})
        cancel = AsyncMock(return_value={"job_id": "agent123", "status": "cancelled"})
        with (
            patch.object(owner, "action_agent_inspect", inspect),
            patch.object(owner, "action_agent_cancel", cancel),
        ):
            listed = await owner.action_agent_control({"operation": "list"})
            stopped = await owner.action_agent_control(
                {"operation": "cancel", "job_id": "agent123"}
            )
        self.assertEqual(listed, {"agents": []})
        self.assertEqual(stopped["status"], "cancelled")
        inspect.assert_awaited_once_with({"operation": "list"})
        cancel.assert_awaited_once_with({"operation": "cancel", "job_id": "agent123"})

    async def test_start_job_uses_explicit_tmux_socket(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        jobs = root / "jobs"
        jobs.mkdir(parents=True, exist_ok=True)
        original_jobs = owner.JOBS
        owner.JOBS = jobs
        fake_execute = AsyncMock(return_value={"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False})
        try:
            with (
                patch.object(owner, "execute", fake_execute),
                patch.object(owner, "jobs_list", AsyncMock(return_value=[])),
            ):
                await owner.start_job(
                    argv=["/usr/bin/env", "true"],
                    cwd=root,
                    project=None,
                    name="socket-check",
                )
        finally:
            owner.JOBS = original_jobs

        tmux_argv = fake_execute.await_args_list[0].args[0]
        self.assertEqual(tmux_argv[:3], ["/usr/bin/tmux", "-S", str(owner.TMUX_SOCKET)])
        self.assertIn("new-session", tmux_argv)

    async def test_start_job_keeps_private_input_out_of_argv_and_cleans_it(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        jobs = root / "jobs"
        jobs.mkdir(parents=True, exist_ok=True)
        original_jobs = owner.JOBS
        owner.JOBS = jobs
        fake_execute = AsyncMock(
            return_value={"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}
        )
        private_input = "private design direction"
        try:
            with (
                patch.object(owner, "execute", fake_execute),
                patch.object(owner, "jobs_list", AsyncMock(return_value=[])),
            ):
                metadata = await owner.start_job(
                    argv=["/usr/bin/env", "true"],
                    cwd=root,
                    project=None,
                    name="stdin-check",
                    input_text=private_input,
                )
        finally:
            owner.JOBS = original_jobs

        self.assertNotIn(private_input, json.dumps(metadata["argv"]))
        self.assertEqual(metadata["stdin_sha256"], owner.sha256_bytes(private_input.encode()))
        runner = jobs / metadata["job_id"] / "run.sh"
        self.assertIn("trap cleanup_input EXIT", runner.read_text(encoding="utf-8"))
        self.assertNotIn(private_input, runner.read_text(encoding="utf-8"))

    async def test_job_runner_caps_logs_and_preserves_original_hash_receipt(self) -> None:
        from unittest.mock import patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        root.mkdir(parents=True, exist_ok=True)
        with patch.object(owner, "MAX_JOB_LOG_BYTES", 1024):
            runner_text = owner.render_job_runner(
                root,
                [
                    "/usr/bin/python3",
                    "-c",
                    "import sys; print('x'*5000); print('y'*5000, file=sys.stderr)",
                ],
                root,
            )
        runner = root / "run.sh"
        owner.atomic_write_text(runner, runner_text, 0o700)
        result = await owner.execute(["/bin/bash", str(runner)], cwd=root, timeout=30)
        self.assertEqual(result["exit_code"], 0)
        receipt = owner.read_json(root / "log-truncation.json")
        self.assertTrue(receipt["stdout"]["truncated"])
        self.assertTrue(receipt["stderr"]["truncated"])
        self.assertEqual(len(receipt["stdout"]["original_sha256"]), 64)
        self.assertLess((root / "stdout.log").stat().st_size, 1400)

    def test_job_summary_classifies_exact_undici_warning_without_hiding_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            stderr = Path(directory) / "stderr.log"
            stderr.write_text(
                "(node:143710) [UNDICI-EHPA] Warning: EnvHttpProxyAgent is experimental, "
                "expect them to change at any time.\n"
                "(Use `node --trace-warnings ...` to show where the warning was created)\n",
                encoding="utf-8",
            )
            summary = owner.job_public_summary(
                {"job_id": "job123", "stderr_path": str(stderr)}
            )
            original = stderr.read_text(encoding="utf-8")
            stderr.write_text(original + "actual test failure\n", encoding="utf-8")
            mixed = owner.job_public_summary(
                {"job_id": "job123", "stderr_path": str(stderr)}
            )

        classification = summary["stderr_classification"]
        self.assertEqual(classification["status"], "known_warnings_only")
        self.assertEqual(
            classification["known_warnings"],
            [{"code": "UNDICI_EHPA_EXPERIMENTAL", "severity": "info", "count": 1}],
        )
        self.assertEqual(classification["unclassified_line_count"], 0)
        self.assertIn("UNDICI-EHPA", original)
        self.assertEqual(mixed["stderr_classification"]["status"], "mixed")
        self.assertEqual(
            mixed["stderr_classification"]["unclassified_line_count"],
            1,
        )

    def test_job_artifact_preflight_returns_safe_in_root_example(self) -> None:
        from unittest.mock import patch

        cwd = Path("/home/owner/Projects/worktrees/demo")
        with patch.object(
            owner,
            "resolve_owner_path",
            side_effect=lambda value, **_kwargs: Path(value),
        ):
            self.assertEqual(
                owner.resolve_job_artifact_paths(cwd, [".denbox-artifacts/result.json"]),
                [str(cwd / ".denbox-artifacts" / "result.json")],
            )
            with self.assertRaisesRegex(
                owner.DenboxError,
                r"\.denbox-artifacts/result\.json",
            ):
                owner.resolve_job_artifact_paths(
                    cwd,
                    ["/home/owner/tmp/result.json"],
                )


class OwnerResultEnvelopeTests(unittest.IsolatedAsyncioTestCase):
    async def test_terminal_list_uses_one_tmux_snapshot_for_all_history(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as directory:
            terminals = Path(directory) / "terminals"
            for index in range(120):
                path = terminals / f"term{index:03d}" / "metadata.json"
                path.parent.mkdir(parents=True)
                owner.atomic_write_json(
                    path,
                    {
                        "terminal_id": f"term{index:03d}",
                        "session": f"th-term-term{index:03d}",
                        "status": "running",
                        "running": True,
                    },
                )
            active = {"th-term-term119"}
            original_terminals = owner.TERMINALS
            owner.TERMINALS = terminals
            try:
                with (
                    patch.object(owner, "tmux_sessions", AsyncMock(return_value=active)) as snapshot,
                    patch.object(owner, "tmux_has", side_effect=AssertionError("per-record probe")),
                ):
                    records = await owner.terminal_list()
            finally:
                owner.TERMINALS = original_terminals

        snapshot.assert_awaited_once_with()
        self.assertEqual(len(records), 120)
        self.assertEqual([item["terminal_id"] for item in records if item["running"]], ["term119"])

    async def test_terminal_write_uses_stdin_instead_of_large_argv(self) -> None:
        from unittest.mock import AsyncMock, patch

        data = "x" * (200 * 1024)
        metadata = {
            "terminal_id": "term123",
            "session": "th-term-term123",
            "status": "running",
            "running": True,
        }
        execute = AsyncMock(
            return_value={"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}
        )
        paste = AsyncMock(
            return_value={"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}
        )
        with (
            patch.object(owner, "terminal_metadata", return_value=(Path("metadata.json"), metadata)),
            patch.object(owner, "execute", execute),
            patch.object(owner, "tmux_result", paste),
        ):
            result = await owner.action_terminal_control(
                {"operation": "write", "terminal_id": "term123", "data": data}
            )

        argv = execute.await_args.args[0]
        self.assertIn("load-buffer", argv)
        self.assertNotIn(data, argv)
        self.assertEqual(execute.await_args.kwargs["input_text"], data)
        self.assertEqual(result["bytes_written"], len(data.encode("utf-8")))

    def test_public_job_summary_redacts_full_command_and_prompt(self) -> None:
        metadata = {
            "job_id": "job123",
            "name": "agent",
            "type": "agent",
            "status": "running",
            "running": True,
            "argv": ["codex", "exec", "private prompt body"],
        }

        summary = owner.job_public_summary(metadata)

        self.assertNotIn("argv", summary)
        self.assertNotIn("private prompt body", json.dumps(summary))
        self.assertEqual(summary["command"]["executable"], "codex")
        self.assertEqual(summary["command"]["argument_count"], 2)
        self.assertEqual(len(summary["command"]["sha256"]), 64)

    async def test_job_status_infers_get_for_stale_clients_without_listing(self) -> None:
        from unittest.mock import AsyncMock, patch

        metadata = {
            "job_id": "job123",
            "name": "agent",
            "type": "agent",
            "status": "completed",
            "running": False,
            "argv": ["codex", "exec", "private prompt body"],
        }
        with (
            patch.object(owner, "job_metadata", return_value=(Path("metadata.json"), metadata)),
            patch.object(owner, "jobs_list", AsyncMock(side_effect=AssertionError("must not list"))),
        ):
            result = await owner.action_job_status({"job_id": "job123"})

        self.assertEqual(result["job_id"], "job123")
        self.assertNotIn("argv", result)

    async def test_job_status_without_operation_or_job_id_fails_closed(self) -> None:
        with self.assertRaisesRegex(owner.DenboxError, "operation is required"):
            await owner.action_job_status({})

    async def test_job_list_is_paginated_and_redacted(self) -> None:
        from unittest.mock import AsyncMock, patch

        records = [
            {
                "job_id": f"job{index}",
                "name": f"job {index}",
                "type": "agent",
                "status": "completed",
                "running": False,
                "created_at": f"2026-08-15T00:00:{index:02d}Z",
                "argv": ["codex", "exec", "x" * 100_000],
            }
            for index in range(25)
        ]
        with patch.object(owner, "jobs_list", AsyncMock(return_value=records)):
            result = await owner.action_job_status({"operation": "list", "cursor": 1, "limit": 2})

        self.assertEqual(result["total_count"], 25)
        self.assertEqual(result["cursor"], 1)
        self.assertEqual(result["next_cursor"], 3)
        self.assertEqual(len(result["jobs"]), 2)
        self.assertNotIn("argv", json.dumps(result))
        self.assertNotIn("x" * 100, json.dumps(result))
        self.assertLess(len(json.dumps(result)), 4096)

    async def test_terminal_list_is_paginated_and_redacted(self) -> None:
        from unittest.mock import AsyncMock, patch

        records = [
            {
                "terminal_id": f"term{index}",
                "name": f"terminal {index}",
                "status": "closed",
                "running": False,
                "created_at": f"2026-08-15T00:00:{index:02d}Z",
                "argv": ["bash", "-lc", "y" * 100_000],
            }
            for index in range(25)
        ]
        with patch.object(owner, "terminal_list", AsyncMock(return_value=records)):
            result = await owner.action_terminal_control({"operation": "list", "limit": 3})

        self.assertEqual(result["total_count"], 25)
        self.assertEqual(result["next_cursor"], 3)
        self.assertEqual(len(result["terminals"]), 3)
        self.assertNotIn("argv", json.dumps(result))
        self.assertLess(len(json.dumps(result)), 4096)

    def test_overview_activity_returns_only_running_summaries(self) -> None:
        records = [
            {"job_id": "old", "running": False, "status": "completed", "argv": ["bash", "old"]},
            {"job_id": "live", "running": True, "status": "running", "argv": ["codex", "secret prompt"]},
        ]

        active, summary = owner.active_activity(records, owner.job_public_summary, tool="job_status")

        self.assertEqual([item["job_id"] for item in active], ["live"])
        self.assertEqual(summary["total_count"], 2)
        self.assertEqual(summary["running_count"], 1)
        self.assertEqual(summary["historical_count"], 1)
        self.assertNotIn("secret prompt", json.dumps(active))


class OwnerOperationJournalTests(unittest.IsolatedAsyncioTestCase):
    async def test_dispatch_persists_operation_and_replays_idempotently(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operations = root / "operations"
            idempotency = operations / "idempotency"
            locks = root / "locks"
            for path in (operations, idempotency, locks):
                path.mkdir(parents=True, exist_ok=True)
            handler = AsyncMock(return_value={"status": "ok", "path": "/home/owner/tmp/proof.txt", "sha256": "a" * 64})
            with (
                patch.object(owner, "OPERATIONS", operations),
                patch.object(owner, "OPERATION_IDEMPOTENCY", idempotency),
                patch.object(owner, "LOCKS", locks),
                patch.dict(owner.ACTIONS, {"test_mutation": handler}),
            ):
                request = {
                    "action": "test_mutation",
                    "idempotency_key": "migration-proof-1",
                    "content": "private body",
                    "argv": ["/usr/bin/env", "secret-argument"],
                }
                first = await owner.dispatch(request)
                second = await owner.dispatch(request)
                recovered = await owner.action_operation_status(
                    {"operation": "get", "idempotency_key": "migration-proof-1"}
                )
                log = await owner.action_operation_status(
                    {"operation": "log", "operation_id": recovered["operation_id"]}
                )

        self.assertEqual(handler.await_count, 1)
        self.assertFalse(first["payload"].get("idempotent_replay", False))
        self.assertTrue(second["payload"]["idempotent_replay"])
        self.assertEqual(recovered["state"], "completed")
        self.assertEqual(recovered["result_summary"]["sha256"], "a" * 64)
        self.assertNotIn("private body", str(recovered))
        self.assertNotIn("secret-argument", str(recovered))
        self.assertIn('"event":"accepted"', log["output"])
        self.assertIn('"event":"completed"', log["output"])
        self.assertIn('"event":"idempotent_replay"', log["output"])

    async def test_idempotency_key_rejects_different_request(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operations = root / "operations"
            idempotency = operations / "idempotency"
            locks = root / "locks"
            for path in (operations, idempotency, locks):
                path.mkdir(parents=True, exist_ok=True)
            handler = AsyncMock(return_value={"status": "ok"})
            with (
                patch.object(owner, "OPERATIONS", operations),
                patch.object(owner, "OPERATION_IDEMPOTENCY", idempotency),
                patch.object(owner, "LOCKS", locks),
                patch.dict(owner.ACTIONS, {"test_mutation": handler}),
            ):
                await owner.dispatch({"action": "test_mutation", "idempotency_key": "same-key", "value": 1})
                with self.assertRaisesRegex(owner.DenboxError, "different request"):
                    await owner.dispatch({"action": "test_mutation", "idempotency_key": "same-key", "value": 2})

        self.assertEqual(handler.await_count, 1)

    async def test_failed_operation_is_recoverable_without_error_body(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operations = root / "operations"
            idempotency = operations / "idempotency"
            locks = root / "locks"
            for path in (operations, idempotency, locks):
                path.mkdir(parents=True, exist_ok=True)
            handler = AsyncMock(side_effect=owner.DenboxError("credential token=do-not-store"))
            with (
                patch.object(owner, "OPERATIONS", operations),
                patch.object(owner, "OPERATION_IDEMPOTENCY", idempotency),
                patch.object(owner, "LOCKS", locks),
                patch.dict(owner.ACTIONS, {"test_mutation": handler}),
            ):
                with self.assertRaises(owner.DenboxError):
                    await owner.dispatch(
                        {"action": "test_mutation", "idempotency_key": "failed-key", "prompt": "sensitive prompt"}
                    )
                recovered = await owner.action_operation_status(
                    {"operation": "get", "idempotency_key": "failed-key"}
                )

        self.assertEqual(recovered["state"], "failed")
        self.assertEqual(recovered["error_type"], "DenboxError")
        self.assertEqual(recovered["error_summary"], "credential token=[REDACTED]")
        self.assertEqual(len(recovered["error_sha256"]), 64)
        self.assertNotIn("do-not-store", str(recovered))
        self.assertNotIn("sensitive prompt", str(recovered))

    async def test_failed_idempotency_key_remains_bound_to_exact_request(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operations = root / "operations"
            idempotency = operations / "idempotency"
            locks = root / "locks"
            for path in (operations, idempotency, locks):
                path.mkdir(parents=True, exist_ok=True)
            handler = AsyncMock(side_effect=owner.DenboxError("holder is required"))
            with (
                patch.object(owner, "OPERATIONS", operations),
                patch.object(owner, "OPERATION_IDEMPOTENCY", idempotency),
                patch.object(owner, "LOCKS", locks),
                patch.dict(owner.ACTIONS, {"test_mutation": handler}),
            ):
                with self.assertRaisesRegex(owner.DenboxError, "holder is required"):
                    await owner.dispatch(
                        {
                            "action": "test_mutation",
                            "idempotency_key": "failed-exact-request",
                            "lease_id": "lease-1",
                        }
                    )
                with self.assertRaisesRegex(owner.DenboxError, "first exact request"):
                    await owner.dispatch(
                        {
                            "action": "test_mutation",
                            "idempotency_key": "failed-exact-request",
                            "lease_id": "lease-1",
                            "holder": "corrected-holder",
                        }
                    )
                recovered = await owner.action_operation_status(
                    {"operation": "get", "idempotency_key": "failed-exact-request"}
                )

        self.assertEqual(handler.await_count, 1)
        self.assertEqual(recovered["state"], "failed")
        self.assertEqual(recovered["request_summary"]["action"], "test_mutation")

    async def test_operation_list_honors_cursor(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            operations = Path(directory)
            for index in range(3):
                path = operations / f"op-{index}" / "metadata.json"
                path.parent.mkdir(parents=True)
                path.write_text(
                    json.dumps({"operation_id": f"op-{index}", "action": "probe", "state": "completed", "updated_at": f"2026-08-14T00:00:0{index}Z"}),
                    encoding="utf-8",
                )
            with patch.object(owner, "OPERATIONS", operations):
                result = await owner.action_operation_status({"operation": "list", "limit": 1, "cursor": 1})

        self.assertEqual(result["operations"][0]["operation_id"], "op-1")
        self.assertEqual(result["cursor"], 1)
        self.assertEqual(result["next_cursor"], 2)


class OwnerSocketBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_serve_configures_reader_for_the_advertised_request_limit(self) -> None:
        from unittest.mock import AsyncMock, patch

        class StopServer(Exception):
            pass

        class FakeServer:
            async def __aenter__(self):
                return self

            async def __aexit__(self, _error_type, _error, _traceback):
                return False

            async def serve_forever(self):
                raise StopServer

        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "owner.sock"
            start_server = AsyncMock(return_value=FakeServer())
            with (
                patch.object(owner, "OWNER_SOCKET", socket_path),
                patch.object(owner, "ensure_state"),
                patch.object(owner, "reconcile_interrupted_operations"),
                patch.object(owner.asyncio, "start_unix_server", start_server),
                patch.object(owner.os, "chmod"),
                self.assertRaises(StopServer),
            ):
                await owner.serve()

        self.assertEqual(start_server.await_args.kwargs["limit"], owner.MAX_REQUEST + 1)

    async def test_unexpected_owner_error_returns_sanitized_response(self) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch

        reader = AsyncMock()
        reader.readline.return_value = b'{"action":"overview"}\n'
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        with (
            patch.object(owner, "peer_uid", return_value=next(iter(owner.ALLOWED_UIDS))),
            patch.object(
                owner,
                "dispatch",
                AsyncMock(side_effect=RuntimeError("private unexpected detail")),
            ),
        ):
            await owner.handle(reader, writer)

        response = json.loads(writer.write.call_args.args[0])
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "owner daemon internal error")
        self.assertEqual(response["error_type"], "RuntimeError")
        self.assertNotIn("private unexpected detail", json.dumps(response))

    async def test_client_disconnect_during_response_is_quiet(self) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch

        reader = AsyncMock()
        reader.readline.return_value = b'{"action":"overview"}\n'
        writer = MagicMock()
        writer.drain = AsyncMock(side_effect=ConnectionResetError("Connection lost"))
        writer.wait_closed = AsyncMock()
        with (
            patch.object(owner, "peer_uid", return_value=next(iter(owner.ALLOWED_UIDS))),
            patch.object(owner, "dispatch", AsyncMock(return_value={"ok": True})),
        ):
            await owner.handle(reader, writer)

        writer.close.assert_called_once_with()
        writer.wait_closed.assert_awaited_once_with()


class OwnerMaintenanceTests(unittest.IsolatedAsyncioTestCase):
    async def test_maintenance_apply_requires_explicit_approval(self) -> None:
        with self.assertRaisesRegex(owner.DenboxError, "approved=true"):
            await owner.action_maintenance_apply({"operation": "service_action", "service": "example.service", "verb": "restart"})

    async def test_maintenance_inspect_redacts_broker_output(self) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch

        response = {"ok": True, "stdout": "ExecStart=/bin/tool --token durable-secret"}
        reader = AsyncMock()
        reader.readline.return_value = (json.dumps(response) + "\n").encode()
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        with patch.object(owner.asyncio, "open_unix_connection", AsyncMock(return_value=(reader, writer))):
            result = await owner.action_maintenance_inspect({"operation": "service_status", "service": "example.service"})
        self.assertIn("[REDACTED]", result["stdout"])
        self.assertNotIn("durable-secret", result["stdout"])

    async def test_admin_request_accepts_a_bounded_response_above_the_default_reader_limit(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "admin.sock"

            async def respond(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                await reader.readline()
                writer.write(
                    (json.dumps({"ok": True, "stdout": "x" * 70000}) + "\n").encode()
                )
                await writer.drain()
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_unix_server(respond, path=str(socket_path))
            async with server:
                with patch.object(owner, "ADMIN_SOCKET", socket_path):
                    result = await owner.admin_request({"action": "logs"})

        self.assertEqual(len(result["stdout"]), 70000)

    def test_maintenance_output_is_bounded_before_mcp_serialization(self) -> None:
        result = owner.bounded_public_text_fields({"ok": True, "stdout": "x" * 60000})
        self.assertTrue(result["stdout_truncated"])
        self.assertEqual(result["stdout_original_bytes"], 60000)
        self.assertIn("DENBOX OUTPUT TRUNCATED", result["stdout"])

    async def test_service_restart_returns_a_durable_job_before_restart(self) -> None:
        from unittest.mock import AsyncMock, patch

        queued = AsyncMock(return_value={"job_id": "restart123", "status": "running"})
        with patch.object(owner, "start_durable_action_job", queued):
            result = await owner.action_maintenance_apply(
                {
                    "operation": "service_action",
                    "service": "denbox-v3-owner.service",
                    "verb": "restart",
                    "approved": True,
                }
            )

        self.assertEqual(result["job_id"], "restart123")
        self.assertEqual(queued.await_args.kwargs["action_kind"], "maintenance")
        self.assertIn("restart", queued.await_args.kwargs["name"])

    async def test_release_durable_job_inherits_immutable_runtime_build_identity(self) -> None:
        from unittest.mock import AsyncMock, patch

        commit = "a" * 40
        queued = AsyncMock(
            return_value={
                "job_id": "release-runtime",
                "status": "running",
                "running": True,
                "role": "command",
            }
        )
        with (
            patch.object(owner, "start_job", queued),
            patch.object(owner, "require_runtime_build_commit", return_value=commit),
        ):
            result = await owner.start_durable_action_job(
                action_kind="maintenance",
                request={
                    "operation": "release_install",
                    "commit": "b" * 40,
                    "expected_current": commit,
                    "approved": True,
                },
                cwd=owner.HOME,
                project=None,
                name="release identity smoke",
            )

        argv = queued.await_args.kwargs["argv"]
        self.assertEqual(argv[0], "/usr/bin/env")
        self.assertEqual(argv[1], f"DENBOX_V3_BUILD_COMMIT={commit}")
        self.assertEqual(argv[2], owner.sys.executable)
        self.assertEqual(
            queued.await_args.kwargs["extra"],
            {
                "durable_action": "maintenance",
                "durable_runtime_build": commit,
            },
        )
        self.assertEqual(result["job_id"], "release-runtime")

    async def test_release_install_returns_a_durable_job_before_copying(self) -> None:
        from unittest.mock import AsyncMock, patch

        queued = AsyncMock(return_value={"job_id": "release123", "status": "running"})
        commit = "a" * 40
        current = "b" * 40
        with patch.object(owner, "start_durable_action_job", queued):
            result = await owner.action_maintenance_apply(
                {
                    "operation": "release_install",
                    "commit": commit,
                    "expected_current": current,
                    "approved": True,
                }
            )

        self.assertEqual(result["job_id"], "release123")
        self.assertEqual(queued.await_args.kwargs["action_kind"], "maintenance")
        self.assertEqual(queued.await_args.kwargs["request"]["commit"], commit)
        self.assertIn(commit[:12], queued.await_args.kwargs["name"])
        self.assertEqual(queued.await_args.kwargs["cwd"], owner.HOME)

    async def test_package_install_returns_a_durable_job(self) -> None:
        from unittest.mock import AsyncMock, patch

        queued = AsyncMock(return_value={"job_id": "job123", "status": "running"})
        with patch.object(owner, "start_durable_action_job", queued):
            result = await owner.action_maintenance_apply(
                {"operation": "package_install", "packages": ["jq"], "approved": True}
            )

        self.assertEqual(result["job_id"], "job123")
        self.assertEqual(queued.await_args.kwargs["action_kind"], "maintenance")
        self.assertEqual(queued.await_args.kwargs["request"]["packages"], ["jq"])


class OwnerDesignEditTests(unittest.IsolatedAsyncioTestCase):
    async def test_design_edit_tool_error_does_not_overwrite_existing_design(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        output_path = project_root / "designs" / "card.pen"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text("original design", encoding="utf-8")
        preview_path = project_root / "designs" / "card.preview.png"
        preview_path.write_bytes(b"preview-before")
        backups = root / "state" / "backups"
        locks = root / "state" / "locks"
        registry = {"projects": {"demo": {"path": str(project_root)}}}

        async def fake_execute(argv: list[str], **_: object) -> dict[str, object]:
            staged_output = Path(argv[argv.index("--out") + 1])
            staged_output.write_text("", encoding="utf-8")
            return {"exit_code": 0, "stdout": "", "stderr": "[ERROR] tool command failed", "timed_out": False, "argv": argv, "cwd": str(project_root)}

        original_backups = owner.BACKUPS
        original_locks = owner.LOCKS
        owner.BACKUPS = backups
        owner.LOCKS = locks
        try:
            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(owner, "execute", AsyncMock(side_effect=fake_execute)),
            ):
                with self.assertRaisesRegex(owner.DenboxError, "Pencil reported an error"):
                    await owner.execute_design_edit(
                        {
                            "project": "demo",
                            "operation": "interactive",
                            "output": str(output_path),
                            "preview": str(preview_path),
                            "commands": ["rect()"],
                            "expected_sha256": owner.sha256_file(output_path),
                        }
                    )
        finally:
            owner.BACKUPS = original_backups
            owner.LOCKS = original_locks

        self.assertEqual(output_path.read_text(encoding="utf-8"), "original design")
        self.assertEqual(preview_path.read_bytes(), b"preview-before")

    async def test_design_edit_promotes_non_empty_staged_design(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        output_path = project_root / "designs" / "card.pen"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text("before", encoding="utf-8")
        preview_path = project_root / "designs" / "card.preview.png"
        preview_path.write_bytes(b"preview-before")
        backups = root / "state" / "backups"
        locks = root / "state" / "locks"
        registry = {"projects": {"demo": {"path": str(project_root)}}}

        async def fake_execute(argv: list[str], **_: object) -> dict[str, object]:
            staged_output = Path(argv[argv.index("--out") + 1])
            staged_preview = Path(argv[argv.index("--preview-output") + 1])
            staged_output.write_text("after", encoding="utf-8")
            staged_preview.write_bytes(b"preview-after")
            return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False, "argv": argv, "cwd": str(project_root)}

        original_backups = owner.BACKUPS
        original_locks = owner.LOCKS
        owner.BACKUPS = backups
        owner.LOCKS = locks
        try:
            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(owner, "execute", AsyncMock(side_effect=fake_execute)),
            ):
                response = await owner.execute_design_edit(
                    {
                        "project": "demo",
                        "operation": "interactive",
                        "output": str(output_path),
                        "preview": str(preview_path),
                        "commands": ["rect()"],
                        "expected_sha256": owner.sha256_file(output_path),
                    }
                )
        finally:
            owner.BACKUPS = original_backups
            owner.LOCKS = original_locks

        self.assertEqual(output_path.read_text(encoding="utf-8"), "after")
        self.assertEqual(preview_path.read_bytes(), b"preview-after")
        self.assertEqual(response["output_sha256"], owner.sha256_file(output_path))
        self.assertEqual(response["preview_sha256"], owner.sha256_file(preview_path))

    async def test_design_edit_rejects_zero_byte_staged_output(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        output_path = project_root / "designs" / "card.pen"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text("before", encoding="utf-8")
        backups = root / "state" / "backups"
        locks = root / "state" / "locks"
        registry = {"projects": {"demo": {"path": str(project_root)}}}

        async def fake_execute(argv: list[str], **_: object) -> dict[str, object]:
            staged_output = Path(argv[argv.index("--out") + 1])
            staged_output.write_bytes(b"")
            return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False, "argv": argv, "cwd": str(project_root)}

        original_backups = owner.BACKUPS
        original_locks = owner.LOCKS
        owner.BACKUPS = backups
        owner.LOCKS = locks
        try:
            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(owner, "execute", AsyncMock(side_effect=fake_execute)),
            ):
                with self.assertRaisesRegex(owner.DenboxError, "Pencil created an empty design output"):
                    await owner.execute_design_edit(
                        {
                            "project": "demo",
                            "operation": "interactive",
                            "output": str(output_path),
                            "commands": ["rect()"],
                            "expected_sha256": owner.sha256_file(output_path),
                        }
                    )
        finally:
            owner.BACKUPS = original_backups
            owner.LOCKS = original_locks

        self.assertEqual(output_path.read_text(encoding="utf-8"), "before")

    async def test_design_edit_returns_a_durable_job_without_running_pencil_inline(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        project_root = root / "project"
        project_root.mkdir(parents=True, exist_ok=True)
        registry = {"projects": {"demo": {"path": str(project_root)}}}
        queued = AsyncMock(return_value={"job_id": "design123", "status": "running"})
        with (
            patch.object(owner, "load_registry", return_value=registry),
            patch.object(owner, "start_durable_action_job", queued),
            patch.object(owner, "execute_design_edit", AsyncMock()) as inline_edit,
        ):
            result = await owner.action_design_edit(
                {
                    "project": "demo",
                    "operation": "prompt",
                    "output": "design/card.pen",
                    "prompt": "Create a bounded card",
                    "model": "current-design-model",
                }
            )

        self.assertEqual(result["job_id"], "design123")
        inline_edit.assert_not_awaited()
        self.assertEqual(queued.await_args.kwargs["action_kind"], "design")
        self.assertEqual(queued.await_args.kwargs["project"], "demo")


class OwnerGitStateTests(unittest.TestCase):
    def test_git_state_reports_unborn_repository_without_fake_head(self) -> None:
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            subprocess.run(["git", "init", "--initial-branch=main", str(path)], check=True, capture_output=True)
            state = owner.git_state(path)

        self.assertTrue(state["available"])
        self.assertTrue(state["unborn"])
        self.assertIsNone(state["head"])
        self.assertIsNone(state["short_head"])
        self.assertEqual(state["branch"], "main")


class OwnerCapabilityHealthTests(unittest.TestCase):
    def test_capability_health_reports_workspace_write_and_explicit_host_mode(self) -> None:
        from unittest.mock import patch

        class Completed:
            def __init__(self, stdout: str = "active\n", returncode: int = 0) -> None:
                self.stdout = stdout
                self.returncode = returncode

        with (
            patch.object(owner, "command_environment", return_value={"PATH": "/usr/bin"}),
            patch.object(owner, "ORACLE_BINARY", Path("/missing/oracle")),
            patch.object(owner, "ORACLE_AGENT_RUNNER", Path("/missing/oracle-runner")),
            patch("denbox_v3.owner.shutil.which", side_effect=lambda name, path=None: f"/usr/bin/{name}"),
            patch(
                "subprocess.run",
                side_effect=[
                    Completed(stdout="Active\n"),  # Pencil status
                    Completed(stdout="opencodex 99.1.0\n"),  # OpenCodex version
                    Completed(stdout='{"ok": true}\n'),  # OpenCodex health
                    Completed(),  # target active
                    Completed(stdout="enabled\n"),  # target enabled
                    Completed(),  # owner
                    Completed(),  # gateway
                    Completed(),  # v2
                    Completed(),  # maintenance
                    Completed(),  # secure tunnel
                ],
            ),
        ):
            health = owner.capability_health()
            codex = health["codex"]

        self.assertEqual(health["boot_target"]["active"], "active")
        self.assertEqual(health["boot_target"]["enabled"], "enabled")
        self.assertEqual(codex["agent_modes"]["default"], "read-only")
        self.assertEqual(codex["agent_modes"]["recommended"], "workspace-write")
        self.assertEqual(codex["agent_modes"]["host"]["codex_sandbox"], "danger-full-access")
        self.assertEqual(codex["agent_modes"]["workspace-write"]["status"], "healthy")
        self.assertEqual(codex["agent_modes"]["host"]["status"], "available_explicitly")
        self.assertEqual(health["secure_mcp_tunnel"]["status"], "active")

    def test_capability_health_degrades_when_pencil_status_times_out(self) -> None:
        import subprocess
        from unittest.mock import patch

        class Completed:
            def __init__(self, stdout: str = "active\n", returncode: int = 0) -> None:
                self.stdout = stdout
                self.returncode = returncode

        with (
            patch.object(owner, "command_environment", return_value={"PATH": "/usr/bin"}),
            patch.object(owner, "ORACLE_BINARY", Path("/missing/oracle")),
            patch.object(owner, "ORACLE_AGENT_RUNNER", Path("/missing/oracle-runner")),
            patch("denbox_v3.owner.shutil.which", side_effect=lambda name, path=None: f"/usr/bin/{name}"),
            patch(
                "subprocess.run",
                side_effect=[
                    subprocess.TimeoutExpired("pen-safe", 30),
                    Completed(),
                    Completed(stdout='{"ok": true}\n'),
                    *[Completed() for _ in range(7)],
                ],
            ),
        ):
            health = owner.capability_health()

        self.assertFalse(health["pencil"]["healthy"])
        self.assertEqual(health["pencil"]["status"], "unavailable:TimeoutExpired")
        self.assertEqual(health["owner_daemon"], "active")


class OwnerTerminalMetadataTests(unittest.IsolatedAsyncioTestCase):
    async def test_terminal_list_marks_missing_tmux_session_as_exited(self) -> None:
        from unittest.mock import AsyncMock, patch
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            terminals = Path(directory)
            metadata_path = terminals / "abc123" / "metadata.json"
            metadata_path.parent.mkdir(parents=True)
            owner.atomic_write_json(
                metadata_path,
                {
                    "terminal_id": "abc123",
                    "session": "th-term-abc123",
                    "status": "running",
                    "running": True,
                },
            )
            original_terminals = owner.TERMINALS
            owner.TERMINALS = terminals
            try:
                with patch.object(owner, "tmux_sessions", AsyncMock(return_value=set())):
                    values = await owner.terminal_list()
            finally:
                owner.TERMINALS = original_terminals

            persisted = owner.read_json(metadata_path)

        self.assertEqual(values[0]["status"], "exited_without_close")
        self.assertFalse(values[0]["running"])
        self.assertEqual(persisted["status"], "exited_without_close")
        self.assertIn("ended_at", persisted)

    async def test_terminal_list_restores_a_live_session_after_stale_exit_classification(self) -> None:
        from unittest.mock import AsyncMock, patch
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            terminals = Path(directory)
            metadata_path = terminals / "abc123" / "metadata.json"
            metadata_path.parent.mkdir(parents=True)
            owner.atomic_write_json(
                metadata_path,
                {
                    "terminal_id": "abc123",
                    "session": "th-term-abc123",
                    "status": "exited_without_close",
                    "running": False,
                    "ended_at": "2026-08-15T00:00:00Z",
                },
            )
            original_terminals = owner.TERMINALS
            owner.TERMINALS = terminals
            try:
                with patch.object(
                    owner,
                    "tmux_sessions",
                    AsyncMock(return_value={"th-term-abc123"}),
                ):
                    values = await owner.terminal_list()
            finally:
                owner.TERMINALS = original_terminals

            persisted = owner.read_json(metadata_path)

        self.assertEqual(values[0]["status"], "running")
        self.assertTrue(values[0]["running"])
        self.assertNotIn("ended_at", values[0])
        self.assertEqual(persisted, values[0])


class OwnerTerminalControlTests(unittest.IsolatedAsyncioTestCase):
    async def test_terminal_start_uses_explicit_tmux_socket(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        terminals = root / "terminals"
        terminals.mkdir(parents=True, exist_ok=True)
        original_terminals = owner.TERMINALS
        owner.TERMINALS = terminals
        execute_calls: list[list[str]] = []

        async def fake_execute(argv: list[str], **_: object) -> dict[str, object]:
            execute_calls.append(argv)
            return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}

        try:
            with (
                patch.object(owner, "execute", AsyncMock(side_effect=fake_execute)),
                patch.object(owner, "terminal_list", AsyncMock(return_value=[])),
                patch.object(owner, "enforce_writer_lease", return_value=None),
            ):
                await owner.action_terminal_start({"cwd": str(root), "argv": ["/bin/bash", "-l"]})
        finally:
            owner.TERMINALS = original_terminals

        self.assertGreaterEqual(len(execute_calls), 2)
        self.assertEqual(execute_calls[0][:3], ["/usr/bin/tmux", "-S", str(owner.TMUX_SOCKET)])
        self.assertIn("new-session", execute_calls[0])
        separator = execute_calls[0].index("--")
        launched = execute_calls[0][separator + 1 :]
        self.assertEqual(launched[0:2], ["/bin/sh", "-c"])
        self.assertIn("start.ready", " ".join(launched))
        self.assertEqual(launched[-2:], ["/bin/bash", "-l"])
        self.assertEqual(execute_calls[1][:3], ["/usr/bin/tmux", "-S", str(owner.TMUX_SOCKET)])
        self.assertIn("pipe-pane", execute_calls[1])

    async def test_terminal_close_is_idempotent_after_stale_exit(self) -> None:
        from unittest.mock import patch
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            terminals = Path(directory)
            metadata_path = terminals / "abc123" / "metadata.json"
            metadata_path.parent.mkdir(parents=True)
            owner.atomic_write_json(
                metadata_path,
                {
                    "terminal_id": "abc123",
                    "session": "th-term-abc123",
                    "status": "running",
                    "running": True,
                },
            )
            original_terminals = owner.TERMINALS
            owner.TERMINALS = terminals
            try:
                with patch.object(owner, "tmux_has", return_value=False):
                    response = await owner.action_terminal_control({"operation": "close", "terminal_id": "abc123"})
            finally:
                owner.TERMINALS = original_terminals

            persisted = owner.read_json(metadata_path)

        self.assertEqual(response["close_exit_code"], 0)
        self.assertEqual(response["status"], "closed")
        self.assertFalse(response["running"])
        self.assertEqual(persisted["status"], "closed")
        self.assertFalse(persisted["running"])


class OwnerTmuxSocketTests(unittest.IsolatedAsyncioTestCase):
    async def test_tmux_result_uses_dedicated_socket(self) -> None:
        from unittest.mock import AsyncMock, patch

        fake = AsyncMock(return_value={"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False})
        socket_path = Path("/run/test-denbox-v3/tmux.sock")
        with (
            patch.object(owner, "execute", fake),
            patch.object(owner, "TMUX_SOCKET", socket_path),
        ):
            await owner.tmux_result(["list-sessions"])

        argv = fake.await_args.args[0]
        self.assertEqual(argv[:3], ["/usr/bin/tmux", "-S", str(socket_path)])
        self.assertEqual(argv[3:], ["list-sessions"])


class OwnerDesktopCommanderTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        (Path.cwd() / ".scratch").mkdir(exist_ok=True)
        self._tempdir = tempfile.TemporaryDirectory(dir=Path.cwd() / ".scratch")
        self.fixture_root = Path(self._tempdir.name)

    def tearDown(self) -> None:
        self._tempdir.cleanup()

    async def test_rich_read_delegates_to_local_adapter(self) -> None:
        from unittest.mock import AsyncMock, patch

        target = self.fixture_root / "sample.docx"
        target.write_bytes(b"docx-fixture")
        fake = AsyncMock(
            return_value={
                "adapter": "desktop-commander-local",
                "adapter_version": "0.3.7",
                "tool": "read_file",
                "is_error": False,
                "content": [{"type": "text", "text": "rich result"}],
                "image_count": 0,
                "images": [],
                "text_truncated": False,
            }
        )
        with patch.object(owner.desktop_commander, "call_tool", fake):
            result = await owner.action_files_inspect(
                {
                    "operation": "rich_read",
                    "path": str(target),
                    "start": 3,
                    "length": 25,
                    "sheet": "Sheet1",
                    "range": "A1:B2",
                    "timeout": 90,
                }
            )

        fake.assert_awaited_once_with(
            "read_file",
            {
                "path": str(target),
                "offset": 3,
                "length": 25,
                "origin": "llm",
                "sheet": "Sheet1",
                "range": "A1:B2",
            },
            timeout=90,
        )
        self.assertEqual(result["adapter"], "desktop-commander-local")
        self.assertEqual(result["path"], str(target))
        self.assertEqual(result["file_size"], len(b"docx-fixture"))
        self.assertEqual(len(result["sha256"]), 64)

    async def test_rich_read_rejects_unsupported_suffix(self) -> None:
        target = self.fixture_root / "plain.txt"
        target.write_text("text", encoding="utf-8")
        with self.assertRaisesRegex(owner.DenboxError, "supports PDF"):
            await owner.action_files_inspect({"operation": "rich_read", "path": str(target)})

    async def test_rich_read_validates_ranges_before_adapter_call(self) -> None:
        from unittest.mock import AsyncMock, patch

        target = self.fixture_root / "sample.pdf"
        target.write_bytes(b"pdf")
        fake = AsyncMock()
        with patch.object(owner.desktop_commander, "call_tool", fake):
            with self.assertRaisesRegex(owner.DenboxError, "length must be 1-5000"):
                await owner.action_files_inspect(
                    {"operation": "rich_read", "path": str(target), "length": 5001}
                )
        fake.assert_not_awaited()


class OwnerFilenameSearchTests(unittest.IsolatedAsyncioTestCase):
    async def test_filename_search_yields_control_during_large_scan(self) -> None:
        from unittest.mock import patch

        fake_walk = [
            ("/home/owner/Projects", [f"dir-{index}" for index in range(1024)], [])
        ]
        with (
            patch.object(owner.os, "walk", return_value=iter(fake_walk)),
            patch.object(owner, "is_secret_like_lexical", return_value=False),
        ):
            task = asyncio.create_task(
                owner.filename_search(Path("/home/owner/Projects"), "absent", 10)
            )
            await asyncio.sleep(0)
            self.assertFalse(task.done(), "filename search monopolized the owner event loop")
            result = await task

        self.assertFalse(result["truncated"])
        self.assertEqual(result["scanned_entries"], 1024)

    async def test_filename_search_stops_at_scan_limit(self) -> None:
        from unittest.mock import patch

        fake_walk = [
            ("/home/owner/Projects", [f"dir-{index}" for index in range(10)], [])
        ]
        with (
            patch.object(owner.os, "walk", return_value=iter(fake_walk)),
            patch.object(owner, "is_secret_like_lexical", return_value=False),
            patch.object(owner, "FILENAME_SEARCH_SCAN_LIMIT", 3),
        ):
            result = await owner.filename_search(
                Path("/home/owner/Projects"), "absent", 10
            )

        self.assertTrue(result["truncated"])
        self.assertEqual(result["truncation_reason"], "scan_limit")
        self.assertEqual(result["scanned_entries"], 3)


class OwnerReliabilityFeatureTests(unittest.IsolatedAsyncioTestCase):
    async def test_opencodex_catalog_is_live_and_redacts_account_identity(self) -> None:
        from unittest.mock import AsyncMock, patch

        async def fake_execute(argv, **_kwargs):
            if argv[1:] == ["--version"]:
                stdout = "opencodex 99.1.0\n"
            elif argv[1:] == ["health", "--json"]:
                stdout = json.dumps({"ok": True})
            elif argv[1:] == ["status", "--json"]:
                stdout = json.dumps(
                    {
                        "proxy": {"running": True},
                        "listen": {"port": 10100},
                        "startup": {"rebootSafe": True, "status": "healthy"},
                        "defaultProvider": "dynamic-provider",
                    }
                )
            elif argv[1:] == ["provider", "list", "--json"]:
                stdout = json.dumps(
                    {
                        "configured": [
                            {
                                "name": "dynamic-provider",
                                "adapter": "test",
                                "authMode": "oauth",
                                "isDefault": True,
                                "defaultModel": "future-model",
                                "models": ["future-model"],
                            }
                        ]
                    }
                )
            elif argv[1:] == ["account", "list", "--json"]:
                stdout = json.dumps(
                    {
                        "accounts": [
                            {
                                "provider": "dynamic-provider",
                                "active": True,
                                "label": "PRIVATE ACCOUNT LABEL",
                                "email": "redacted@example.invalid",
                            }
                        ]
                    }
                )
            else:
                stdout = json.dumps(
                    {
                        "models": [
                            {
                                "provider": "dynamic-provider",
                                "model": "future-model",
                                "isDefault": True,
                                "contextWindow": 321000,
                                "inputModalities": ["text", "image"],
                                "reasoningEfforts": ["high"],
                            }
                        ]
                    }
                )
            return {
                "exit_code": 0,
                "stdout": stdout,
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "timed_out": False,
            }

        with (
            patch.object(owner.shutil, "which", return_value="/home/owner/bin/opencodex"),
            patch.object(owner, "execute", AsyncMock(side_effect=fake_execute)),
        ):
            result = await owner.opencodex_catalog()

        self.assertEqual(result["models"][0]["id"], "dynamic-provider/future-model")
        self.assertEqual(result["models"][0]["context_window"], 321000)
        self.assertEqual(result["providers"][0]["account_state"]["active_accounts"], 1)
        self.assertNotIn("PRIVATE ACCOUNT LABEL", json.dumps(result))
        self.assertNotIn("redacted@example.invalid", json.dumps(result))

    async def test_shell_exec_returns_bounded_result_without_raw_argv(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd()
        executed = AsyncMock(
            return_value={
                "exit_code": 0,
                "stdout": "ok",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "timed_out": False,
                "argv": ["/usr/bin/printf", "private"],
                "cwd": str(root),
            }
        )
        with patch.object(owner, "execute", executed):
            result = await owner.action_shell_exec(
                {"cwd": str(root), "argv": ["/usr/bin/printf", "private"], "timeout": 10}
            )
        self.assertEqual(result["stdout"], "ok")
        self.assertEqual(result["status"], "completed")
        self.assertNotIn("argv", result)
        self.assertNotIn("private", json.dumps(result))

    async def test_shell_exec_rejects_a_timeout_that_can_race_the_tunnel_deadline(self) -> None:
        from unittest.mock import AsyncMock, patch

        with (
            patch.object(owner, "execute", AsyncMock()) as execute,
            patch.object(owner, "enforce_writer_lease", return_value=None),
        ):
            with self.assertRaisesRegex(owner.DenboxError, "1-90 seconds"):
                await owner.action_shell_exec(
                    {"cwd": str(Path.cwd()), "argv": ["/bin/true"], "timeout": 91}
                )

        execute.assert_not_awaited()

    def test_operation_result_summary_preserves_command_timeout_status(self) -> None:
        summary = owner.operation_result_summary(
            {
                "project": "sample",
                "status": "timed_out",
                "exit_code": -15,
                "timed_out": True,
            }
        )

        self.assertEqual(summary["status"], "timed_out")
        self.assertTrue(summary["timed_out"])
        self.assertEqual(summary["exit_code"], -15)

    async def test_artifact_present_requires_approval_for_private_file(self) -> None:
        target = Path.cwd() / ".scratch" / self.id().replace(".", "_") / "proof.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("proof", encoding="utf-8")
        with self.assertRaisesRegex(owner.DenboxError, "approved_export=true"):
            await owner.action_artifact_present(
                {"path": str(target), "privacy": "private", "delivery": "download"}
            )
        result = await owner.action_artifact_present(
            {
                "path": str(target),
                "privacy": "private",
                "delivery": "download",
                "approved_export": True,
            }
        )
        self.assertTrue(result["presented"])
        self.assertEqual(result["artifact"]["data"], "cHJvb2Y=")
        self.assertFalse(result["published_by_denbox"])
        self.assertEqual(result["chat_sharing_status"], "not_observable_from_denbox")
        self.assertEqual(result["public_access_status"], "not_published_by_denbox")
        self.assertEqual(result["chatgpt_library_status"], "not_observable_from_denbox")

    async def test_artifact_present_without_delivery_routes_to_preview_without_binary(self) -> None:
        target = Path.cwd() / ".scratch" / self.id().replace(".", "_") / "proof.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"not-a-real-png")

        result = await owner.action_artifact_present({"path": str(target)})

        self.assertFalse(result["presented"])
        self.assertEqual(result["delivery"], "metadata")
        self.assertFalse(result["delivery_explicit"])
        self.assertNotIn("artifact", result)
        self.assertEqual(result["routing"]["visual_review_tool"], "preview_open")
        self.assertEqual(result["routing"]["interactive_preview_tool"], "preview_card_open")
        self.assertEqual(result["routing"]["download_export_tool"], "artifact_present")
        self.assertEqual(
            result["routing"]["client_materialization_status"],
            "not_observable_from_denbox",
        )
        self.assertFalse(result["routing"]["automatic_retry_recommended"])

    async def test_job_dependency_and_writer_conflicts_fail_closed(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd()
        with (
            patch.object(
                owner,
                "jobs_list",
                AsyncMock(
                    return_value=[
                        {
                            "job_id": "writer123",
                            "running": True,
                            "project": "denbox",
                            "cwd": str(root),
                            "role": "writer",
                        }
                    ]
                ),
            ),
        ):
            with self.assertRaisesRegex(owner.DenboxError, "writer conflict"):
                await owner.start_job(
                    argv=["/usr/bin/true"],
                    cwd=root,
                    project="denbox",
                    name="second writer",
                    role="writer",
                )

    async def test_terminal_cleanup_never_removes_running_or_service_terminal(self) -> None:
        from unittest.mock import patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        terminals = root / "terminals"
        for terminal_id, running, kind in (
            ("closed123", False, "shell"),
            ("running123", True, "shell"),
            ("service123", False, "service"),
        ):
            directory = terminals / terminal_id
            directory.mkdir(parents=True, exist_ok=True)
            owner.atomic_write_json(
                directory / "metadata.json",
                {
                    "terminal_id": terminal_id,
                    "session": f"th-term-{terminal_id}",
                    "running": running,
                    "status": "running" if running else "closed",
                    "kind": kind,
                },
            )
        original = owner.TERMINALS
        owner.TERMINALS = terminals
        try:
            with patch.object(owner, "tmux_has", side_effect=lambda value: value.endswith("running123")):
                result = await owner.action_terminal_control(
                    {
                        "operation": "cleanup",
                        "terminal_ids": ["closed123", "running123", "service123"],
                        "approved": True,
                    }
                )
        finally:
            owner.TERMINALS = original
        self.assertEqual(result["removed"], ["closed123"])
        self.assertTrue((terminals / "running123").exists())
        self.assertTrue((terminals / "service123").exists())

class OwnerReliabilityHardeningTests(unittest.IsolatedAsyncioTestCase):
    def test_terminal_summary_recommends_stale_shell_without_auto_cleanup(self) -> None:
        summary = owner.terminal_public_summary(
            {
                "terminal_id": "shell123",
                "name": "old shell",
                "running": True,
                "kind": "shell",
                "created_at": "2020-01-01T00:00:00+00:00",
            }
        )

        self.assertTrue(summary["stale_candidate"])
        self.assertTrue(summary["cleanup_recommended"])
        self.assertFalse(summary["cleanup_candidate"])
        self.assertEqual(summary["cleanup_reason"], "idle_shell")
        self.assertEqual(summary["recommended_action"], "inspect_then_close")

    def test_terminal_summary_flags_only_likely_stale_preview_services(self) -> None:
        common = {
            "running": True,
            "kind": "service",
            "created_at": "2020-01-01T00:00:00+00:00",
        }
        preview = owner.terminal_public_summary(
            {
                **common,
                "terminal_id": "preview123",
                "name": "demo-loopback-review",
                "purpose": "Temporary preview server",
                "temporary": True,
                "expires_at": "2099-01-01T00:00:00+00:00",
            }
        )
        durable = owner.terminal_public_summary(
            {
                **common,
                "terminal_id": "durable123",
                "name": "application-daemon",
                "purpose": "Long-lived local service",
            }
        )

        self.assertTrue(preview["cleanup_recommended"])
        self.assertEqual(preview["cleanup_reason"], "stale_preview_service")
        self.assertFalse(durable["stale_candidate"])
        self.assertFalse(durable["cleanup_recommended"])

    def test_dirty_canonical_warning_requires_an_exact_active_lease(self) -> None:
        project = {
            "repositories": {
                "repo": {
                    "path": "/home/owner/Projects/active/Demo",
                    "git": {
                        "available": True,
                        "clean": False,
                        "branch": "feature/demo",
                        "head": "a" * 40,
                        "changed_count": 2,
                        "untracked_count": 1,
                    },
                }
            }
        }
        warnings = owner.dirty_unleased_repository_warnings(project, [])
        covered = owner.dirty_unleased_repository_warnings(
            project,
            [
                {
                    "active": True,
                    "scope": "/home/owner/Projects/active/Demo",
                }
            ],
        )

        self.assertEqual(len(warnings), 1)
        self.assertEqual(
            warnings[0]["code"],
            "DIRTY_CANONICAL_WITHOUT_WRITER_LEASE",
        )
        self.assertEqual(warnings[0]["changed_count"], 2)
        self.assertEqual(warnings[0]["untracked_count"], 1)
        self.assertEqual(covered, [])

    async def test_content_search_accepts_one_regular_file(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        root.mkdir(parents=True, exist_ok=True)
        target = root / "one-file.txt"
        target.write_text("DENBOX_SINGLE_FILE_SEARCH_OK call(\n", encoding="utf-8")

        result = await owner.action_files_inspect(
            {
                "operation": "search",
                "kind": "content",
                "path": str(target),
                "query": "call(",
            }
        )

        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(Path(result["matches"][0]["path"]), target)

    async def test_preview_open_returns_frozen_inline_image_without_card_dependency(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        root.mkdir(parents=True, exist_ok=True)
        target = root / "preview.png"
        target.write_bytes(b"not-a-real-png")

        result = await owner.action_preview_open(
            {"path": str(target), "title": "Review snapshot"}
        )

        self.assertTrue(result["presented"])
        self.assertTrue(result["viewer"]["frozen_copy"])
        self.assertFalse(result["viewer"]["live_reference"])
        self.assertEqual(result["viewer"]["revision"], result["sha256"][:12])
        self.assertEqual(result["viewer"]["display_mode"], "inline-image")
        self.assertFalse(result["artifact"]["download"])
        delivery = result["preview_delivery"]
        self.assertEqual(delivery["schema"], "denbox.preview-delivery.v2")
        self.assertEqual(delivery["status"], "prepared")
        self.assertEqual(delivery["delivery_mode"], "inline-image")
        self.assertFalse(delivery["resource_read_required"])
        self.assertTrue(delivery["inline_image_content"])
        self.assertFalse(delivery["fallback_image_content"])
        self.assertFalse(delivery["private_widget_payload"])
        self.assertEqual(delivery["host_mount_status"], "not_applicable")
        self.assertNotIn("resource_uri", delivery)
        self.assertNotIn("card_version", delivery)

    async def test_preview_card_open_keeps_interactive_widget_payload(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        root.mkdir(parents=True, exist_ok=True)
        target = root / "preview-card.png"
        target.write_bytes(b"not-a-real-png")

        result = await owner.action_preview_card_open(
            {"path": str(target), "title": "Interactive review"}
        )

        delivery = result["preview_delivery"]
        self.assertTrue(result["presented"])
        self.assertEqual(result["viewer"]["display_mode"], "interactive-card")
        self.assertEqual(result["viewer"]["card_version"], "3.0.0")
        self.assertEqual(delivery["schema"], "denbox.preview-delivery.v2")
        self.assertEqual(delivery["delivery_mode"], "interactive-card")
        self.assertTrue(delivery["resource_read_required"])
        self.assertTrue(delivery["fallback_image_content"])
        self.assertTrue(delivery["private_widget_payload"])
        self.assertEqual(delivery["resource_uri"], "ui://denbox/preview/v3.html")
        self.assertEqual(delivery["host_mount_status"], "not_observable_from_denbox")

    async def test_start_job_creates_config_free_private_codex_home(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "home" / "owner"
            jobs = root / "state" / "jobs"
            auth = home / ".codex" / "auth.json"
            skills = home / ".codex" / "skills"
            auth.parent.mkdir(parents=True)
            skills.mkdir()
            auth.write_text("auth-placeholder", encoding="utf-8")
            cwd = home / "Projects" / "demo"
            cwd.mkdir(parents=True)
            with (
                patch.object(owner, "HOME", home),
                patch.object(owner, "JOBS", jobs),
                patch.object(owner, "jobs_list", AsyncMock(return_value=[])),
                patch.object(
                    owner,
                    "execute",
                    AsyncMock(
                        return_value={
                            "exit_code": 0,
                            "stdout": "",
                            "stderr": "",
                            "stdout_truncated": False,
                            "stderr_truncated": False,
                            "timed_out": False,
                        }
                    ),
                ),
            ):
                result = await owner.start_job(
                    argv=["/bin/true"],
                    cwd=cwd,
                    project="demo",
                    name="isolated",
                    job_type="agent",
                    isolated_codex_home=True,
                )

            isolated = Path(result["isolated_codex_home_path"])
            self.assertTrue(isolated.is_dir())
            self.assertTrue((isolated / "auth.json").is_symlink())
            self.assertTrue((isolated / "skills").is_symlink())
            self.assertFalse((isolated / "config.toml").exists())
            runner = (jobs / result["job_id"] / "run.sh").read_text(encoding="utf-8")
            self.assertIn("export CODEX_HOME=", runner)

    def test_writer_lease_blocks_a_second_writer_on_same_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leases = root / "leases"
            scope = root / "worktree"
            scope.mkdir()
            lease_dir = leases / "lease123"
            lease_dir.mkdir(parents=True)
            owner.atomic_write_json(
                lease_dir / "metadata.json",
                {
                    "lease_id": "lease123",
                    "project": "demo",
                    "repository": "repo",
                    "scope": str(scope),
                    "holder": "chat one",
                    "created_at": owner.utc_now(),
                    "expires_at": (
                        owner.datetime.now(owner.UTC) + owner.timedelta(minutes=30)
                    ).isoformat(),
                    "released_at": None,
                },
            )
            original = owner.WRITER_LEASES
            owner.WRITER_LEASES = leases
            try:
                with self.assertRaisesRegex(owner.DenboxError, "supply writer_lease_id"):
                    owner.enforce_writer_lease(scope / "file.txt", None)
                accepted = owner.enforce_writer_lease(scope / "file.txt", "lease123")
            finally:
                owner.WRITER_LEASES = original

        self.assertEqual(accepted["lease_id"], "lease123")

    def test_valid_writer_activity_extends_the_bound_lease(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leases = root / "leases"
            locks = root / "locks"
            scope = root / "worktree"
            scope.mkdir()
            lease_dir = leases / "lease123"
            lease_dir.mkdir(parents=True)
            before = owner.datetime.now(owner.UTC) + owner.timedelta(seconds=90)
            owner.atomic_write_json(
                lease_dir / "metadata.json",
                {
                    "lease_id": "lease123",
                    "project": "demo",
                    "repository": "repo",
                    "scope": str(scope),
                    "holder": "chat one",
                    "created_at": owner.utc_now(),
                    "expires_at": before.isoformat(),
                    "ttl_seconds": 600,
                    "released_at": None,
                },
            )
            original_leases = owner.WRITER_LEASES
            original_locks = owner.LOCKS
            owner.WRITER_LEASES = leases
            owner.LOCKS = locks
            try:
                accepted = owner.enforce_writer_lease(scope / "file.txt", "lease123")
                persisted = owner.read_json(lease_dir / "metadata.json")
            finally:
                owner.WRITER_LEASES = original_leases
                owner.LOCKS = original_locks

        self.assertGreater(owner.parse_utc(accepted["expires_at"]), before)
        self.assertEqual(accepted["ttl_seconds"], 600)
        self.assertIn("heartbeat_at", accepted)
        self.assertEqual(persisted["expires_at"], accepted["expires_at"])

    def test_expired_writer_lease_error_tells_the_caller_to_reacquire(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leases = root / "leases"
            scope = root / "worktree"
            scope.mkdir()
            lease_dir = leases / "lease123"
            lease_dir.mkdir(parents=True)
            expired_at = owner.datetime.now(owner.UTC) - owner.timedelta(seconds=1)
            owner.atomic_write_json(
                lease_dir / "metadata.json",
                {
                    "lease_id": "lease123",
                    "project": "demo",
                    "repository": "repo",
                    "scope": str(scope),
                    "holder": "chat one",
                    "created_at": owner.utc_now(),
                    "expires_at": expired_at.isoformat(),
                    "released_at": None,
                },
            )
            original = owner.WRITER_LEASES
            owner.WRITER_LEASES = leases
            try:
                with self.assertRaisesRegex(
                    owner.DenboxError,
                    r"writer lease lease123 expired at .*acquire a new writer lease",
                ):
                    owner.enforce_writer_lease(scope / "file.txt", "lease123")
            finally:
                owner.WRITER_LEASES = original

    async def test_writer_lease_acquire_binds_exact_registered_worktree(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / f"{self.id().replace('.', '_')}-{owner.uuid.uuid4().hex}"
        canonical = root / "canonical"
        worktree = root / "worktree"
        common = root / "canonical" / ".git"
        leases = root / "state" / "leases"
        locks = root / "state" / "locks"
        canonical.mkdir(parents=True)
        worktree.mkdir()
        common.mkdir()

        async def fake_scope(path: Path) -> tuple[Path, Path]:
            return (
                (worktree, common)
                if path.resolve() == worktree.resolve()
                else (canonical, common)
            )

        registry = {
            "projects": {
                "demo": {
                    "path": str(canonical),
                    "repositories": {
                        "repo": {"path": str(canonical), "writable": True}
                    },
                }
            }
        }
        original_leases = owner.WRITER_LEASES
        original_locks = owner.LOCKS
        owner.WRITER_LEASES = leases
        owner.LOCKS = locks
        try:
            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(owner, "git_scope", AsyncMock(side_effect=fake_scope)),
            ):
                result = await owner.action_writer_lease(
                    {
                        "operation": "acquire",
                        "project": "demo",
                        "repository": "repo",
                        "cwd": str(worktree),
                        "holder": "chat one",
                        "ttl_seconds": 600,
                    }
                )
        finally:
            owner.WRITER_LEASES = original_leases
            owner.LOCKS = original_locks

        self.assertEqual(result["lease"]["scope"], str(worktree))
        self.assertEqual(result["lease"]["repository"], "repo")
        self.assertTrue(result["lease"]["active"])

    async def test_worktree_remove_uses_target_worktree_lease(self) -> None:
        from contextlib import nullcontext
        from unittest.mock import AsyncMock, call, patch

        scratch = Path.cwd() / ".scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            root = Path(directory)
            canonical = root / "canonical"
            worktrees_root = root / "worktrees"
            target = worktrees_root / "target"
            canonical.mkdir()
            target.mkdir(parents=True)
            registry = {
                "machine": {"worktrees_root": str(worktrees_root)},
                "projects": {
                    "demo": {
                        "path": str(canonical),
                        "repositories": {
                            "repo": {"path": str(canonical), "writable": True}
                        },
                    }
                },
            }
            command_results = [
                {
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                    "timed_out": False,
                },
                {
                    "exit_code": 0,
                    "stdout": "0123456789abcdef0123456789abcdef01234567\n",
                    "stderr": "",
                },
                {"exit_code": 0, "stdout": "", "stderr": ""},
                {"exit_code": 0, "stdout": "", "stderr": ""},
            ]
            lease = {"lease_id": "lease-target", "scope": str(target)}

            async def fake_context(
                _project: str,
                cwd: Path,
                **_kwargs: object,
            ) -> dict[str, object]:
                effective = target if cwd.resolve() == target.resolve() else canonical
                return {
                    "project": "demo",
                    "repository": "repo",
                    "registered_path": canonical,
                    "effective_path": effective,
                    "git_common_dir": canonical / ".git",
                }

            with (
                patch.object(owner, "load_registry", return_value=registry),
                patch.object(owner, "registered_git_context", AsyncMock(side_effect=fake_context)),
                patch.object(owner, "enforce_writer_lease", return_value=lease) as lease_guard,
                patch.object(owner, "mutation_lock", return_value=nullcontext({"scope": "test"})),
                patch.object(owner, "git_state", return_value={"head": "0123456789abcdef0123456789abcdef01234567"}),
                patch.object(owner, "execute", AsyncMock(side_effect=command_results)),
                patch.object(owner, "backup_ref_name", return_value="refs/denbox/backups/test"),
            ):
                result = await owner.action_git_change(
                    {
                        "operation": "worktree_remove",
                        "project": "demo",
                        "repository": "repo",
                        "path": str(target),
                        "writer_lease_id": "lease-target",
                    }
                )

        self.assertEqual(lease_guard.call_args_list, [call(target, "lease-target")])
        self.assertEqual(result["writer_lease"], lease)
        self.assertEqual(result["recovery"]["backup_ref"], "refs/denbox/backups/test")
        self.assertEqual(result["recovery"]["pinned_head"], "0123456789abcdef0123456789abcdef01234567")
        self.assertEqual(result["recovery"]["removed_path"], str(target))
        self.assertEqual(
            result["recovery"]["restore_argv"],
            [
                "/usr/bin/git", "-C", str(canonical), "worktree", "add",
                "--detach", str(target), "refs/denbox/backups/test",
            ],
        )
        self.assertIn("refs/denbox/backups/test", result["recovery"]["restore_command"])

    async def test_project_open_returns_handoff_activity_and_registry_helpers(self) -> None:
        from unittest.mock import AsyncMock, patch

        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        root.mkdir(parents=True, exist_ok=True)
        handoff = root / "HANDOFF.md"
        handoff.write_text("# Current handoff\nContinue here.\n", encoding="utf-8")
        project = {
            "slug": "demo",
            "path": str(root),
            "repositories": {},
            "authority_state": [{"path": str(handoff), "exists": True}],
            "handoff": "HANDOFF.md",
            "commands": {"test": "./verify"},
            "ports": {"web": {"port": 4321}},
        }
        with (
            patch.object(owner, "load_registry", return_value={"projects": {"demo": {}}}),
            patch.object(owner, "project_overview", AsyncMock(return_value=project)),
            patch.object(owner, "tmux_sessions", AsyncMock(return_value=set())),
            patch.object(
                owner,
                "terminal_list",
                AsyncMock(return_value=[{"terminal_id": "term1", "project": "demo", "cwd": str(root), "running": True}]),
            ),
            patch.object(
                owner,
                "jobs_list",
                AsyncMock(return_value=[{"job_id": "job1", "project": "demo", "cwd": str(root), "running": True}]),
            ),
            patch.object(owner, "writer_lease_records", return_value=[]),
        ):
            result = await owner.action_project_open({"project": "demo"})

        self.assertIn("Continue here.", result["current_handoff"]["excerpt"])
        self.assertEqual(result["commands"]["test"], "./verify")
        self.assertEqual(result["ports"]["web"]["port"], 4321)
        self.assertEqual(len(result["activity"]["running_terminals"]), 1)
        self.assertEqual(len(result["activity"]["running_jobs"]), 1)

    def test_restart_reconciles_orphaned_operation_receipts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operations = root / "operations"
            locks = root / "locks"
            operation = operations / "op123"
            operation.mkdir(parents=True)
            owner.atomic_write_json(
                operation / "metadata.json",
                {
                    "operation_id": "op123",
                    "action": "design_edit",
                    "state": "running",
                    "accepted_at": owner.utc_now(),
                    "started_at": owner.utc_now(),
                    "updated_at": owner.utc_now(),
                },
            )
            original_operations = owner.OPERATIONS
            original_locks = owner.LOCKS
            owner.OPERATIONS = operations
            owner.LOCKS = locks
            try:
                count = owner.reconcile_interrupted_operations()
                metadata = owner.read_json(operation / "metadata.json")
            finally:
                owner.OPERATIONS = original_operations
                owner.LOCKS = original_locks

        self.assertEqual(count, 1)
        self.assertEqual(metadata["state"], "failed")
        self.assertEqual(metadata["error_type"], "InterruptedOperation")
        self.assertTrue(metadata["recovery_required"])
