from __future__ import annotations

import asyncio
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

from denbox_v3 import common, owner


class ShellExecutionContainmentTests(unittest.IsolatedAsyncioTestCase):
    async def test_execute_cleans_detached_descendants_after_success(self) -> None:
        scratch = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        scratch.mkdir(parents=True, exist_ok=True)
        pid_file = scratch / "child.pid"
        script = scratch / "detach.py"
        script.write_text(
            textwrap.dedent(
                """
                import os
                import sys
                import time

                child = os.fork()
                if child:
                    with open(sys.argv[1], "w", encoding="utf-8") as stream:
                        stream.write(str(child))
                    raise SystemExit(0)

                os.setsid()
                devnull = os.open(os.devnull, os.O_RDWR)
                for descriptor in (0, 1, 2):
                    os.dup2(devnull, descriptor)
                if devnull > 2:
                    os.close(devnull)
                time.sleep(300)
                """
            ).strip()
            + "\n",
            encoding="utf-8",
        )

        result = await common.execute(
            ["/usr/bin/python3", str(script), str(pid_file)],
            cwd=scratch,
            timeout=10,
            cleanup_descendants=True,
        )

        self.assertEqual(result["exit_code"], 0)
        cleanup = result["descendant_cleanup"]
        self.assertIsInstance(cleanup, dict)
        self.assertGreaterEqual(cleanup["survivors_found"], 1)
        self.assertEqual(cleanup["survivors_remaining"], 0)
        self.assertTrue(cleanup["complete"])
        child_pid = int(pid_file.read_text(encoding="utf-8"))
        for _ in range(20):
            if not Path(f"/proc/{child_pid}").exists():
                break
            await asyncio.sleep(0.05)
        self.assertFalse(Path(f"/proc/{child_pid}").exists())

    async def test_execute_cleans_detached_child_that_keeps_output_pipe_open(self) -> None:
        scratch = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        scratch.mkdir(parents=True, exist_ok=True)
        pid_file = scratch / "child.pid"
        script = scratch / "detach-with-pipe.py"
        script.write_text(
            textwrap.dedent(
                """
                import os
                import sys
                import time

                child = os.fork()
                if child:
                    with open(sys.argv[1], "w", encoding="utf-8") as stream:
                        stream.write(str(child))
                    print("parent-complete", flush=True)
                    raise SystemExit(0)

                os.setsid()
                # Deliberately retain inherited stdout/stderr. communicate() would
                # wait for this process even though the direct parent is complete.
                time.sleep(300)
                """
            ).strip()
            + "\n",
            encoding="utf-8",
        )

        result = await common.execute(
            ["/usr/bin/python3", str(script), str(pid_file)],
            cwd=scratch,
            timeout=1,
            cleanup_descendants=True,
        )

        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["timed_out"])
        self.assertIn("parent-complete", result["stdout"])
        self.assertGreaterEqual(result["descendant_cleanup"]["survivors_found"], 1)
        self.assertTrue(result["descendant_cleanup"]["complete"])
        child_pid = int(pid_file.read_text(encoding="utf-8"))
        self.assertFalse(Path(f"/proc/{child_pid}").exists())

    async def test_shell_exec_enables_descendant_cleanup_and_returns_receipt(self) -> None:
        executed: list[dict[str, object]] = []

        async def fake_execute(argv: list[str], **kwargs: object) -> dict[str, object]:
            executed.append(kwargs)
            return {
                "exit_code": 0,
                "stdout": "ok",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "timed_out": False,
                "descendant_cleanup": {
                    "enabled": True,
                    "survivors_found": 0,
                    "term_signals_sent": 0,
                    "kill_signals_sent": 0,
                    "survivors_remaining": 0,
                    "complete": True,
                },
            }

        with (
            patch.object(owner, "execute", side_effect=fake_execute),
            patch.object(owner, "enforce_writer_lease", return_value=None),
        ):
            result = await owner.action_shell_exec(
                {"cwd": str(Path.cwd()), "argv": ["/bin/true"], "timeout": 10}
            )

        self.assertTrue(executed[0]["cleanup_descendants"])
        self.assertTrue(result["descendant_cleanup"]["complete"])


class RegisteredWorktreeTests(unittest.IsolatedAsyncioTestCase):
    def run_git(self, path: Path, *args: str) -> str:
        completed = subprocess.run(
            ["/usr/bin/git", "-C", str(path), *args],
            text=True,
            capture_output=True,
            check=True,
            env=common.command_environment(),
        )
        return completed.stdout.strip()

    async def test_commit_uses_exact_leased_registered_worktree(self) -> None:
        scratch_root = Path.cwd() / ".scratch"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as directory:
            root = Path(directory)
            canonical = root / "canonical"
            worktree = root / "worktree"
            leases = root / "state" / "leases"
            locks = root / "state" / "locks"
            canonical.mkdir()
            self.run_git(canonical, "init")
            self.run_git(canonical, "config", "user.name", "Denbox Test")
            self.run_git(canonical, "config", "user.email", "denbox@example.invalid")
            tracked = canonical / "tracked.txt"
            tracked.write_text("base\n", encoding="utf-8")
            self.run_git(canonical, "add", "tracked.txt")
            self.run_git(canonical, "commit", "-m", "base")
            base_head = self.run_git(canonical, "rev-parse", "HEAD")
            self.run_git(canonical, "worktree", "add", "-b", "feature/test", str(worktree), "HEAD")

            registry = {
                "machine": {"worktrees_root": str(root)},
                "projects": {
                    "demo": {
                        "path": str(canonical),
                        "repositories": {
                            "repo": {"path": str(canonical), "writable": True, "default_branch": "main"}
                        },
                    }
                },
            }
            original_leases = owner.WRITER_LEASES
            original_locks = owner.LOCKS
            owner.WRITER_LEASES = leases
            owner.LOCKS = locks
            try:
                with patch.object(owner, "load_registry", return_value=registry):
                    acquired = await owner.action_writer_lease(
                        {
                            "operation": "acquire",
                            "project": "demo",
                            "repository": "repo",
                            "cwd": str(worktree),
                            "holder": "worktree test",
                            "ttl_seconds": 600,
                        }
                    )
                    lease_id = acquired["lease"]["lease_id"]
                    (worktree / "tracked.txt").write_text("worktree change\n", encoding="utf-8")
                    result = await owner.action_git_change(
                        {
                            "operation": "commit",
                            "project": "demo",
                            "repository": "repo",
                            "path": str(worktree),
                            "message": "worktree commit",
                            "paths": ["tracked.txt"],
                            "writer_lease_id": lease_id,
                        }
                    )

                    self.assertEqual(Path(result["effective_path"]), worktree.resolve())
                    self.assertEqual(result["writer_lease"]["lease_id"], lease_id)
                    self.assertNotEqual(self.run_git(worktree, "rev-parse", "HEAD"), base_head)
                    self.assertEqual(self.run_git(canonical, "rev-parse", "HEAD"), base_head)

                    with self.assertRaisesRegex(owner.DenboxError, "does not cover this worktree"):
                        await owner.action_git_change(
                            {
                                "operation": "commit",
                                "project": "demo",
                                "repository": "repo",
                                "path": str(canonical),
                                "message": "must not run",
                                "paths": ["tracked.txt"],
                                "writer_lease_id": lease_id,
                            }
                        )
            finally:
                owner.WRITER_LEASES = original_leases
                owner.LOCKS = original_locks

    async def test_oracle_accepts_files_from_a_registered_linked_worktree(self) -> None:
        from unittest.mock import AsyncMock

        scratch_root = Path.cwd() / ".scratch"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as directory:
            root = Path(directory)
            canonical = root / "canonical"
            worktree = root / "worktree"
            approvals = root / "approvals"
            canonical.mkdir()
            self.run_git(canonical, "init")
            self.run_git(canonical, "config", "user.name", "Denbox Test")
            self.run_git(canonical, "config", "user.email", "denbox@example.invalid")
            (canonical / "tracked.txt").write_text("base\n", encoding="utf-8")
            self.run_git(canonical, "add", "tracked.txt")
            self.run_git(canonical, "commit", "-m", "base")
            self.run_git(canonical, "worktree", "add", "-b", "feature/oracle", str(worktree), "HEAD")
            source = worktree / "tracked.txt"
            registry = {
                "projects": {
                    "demo": {
                        "path": str(canonical),
                        "repositories": {"repo": {"path": str(canonical)}},
                    }
                }
            }
            catalog = {
                "healthy": True,
                "profile_initialized": True,
                "catalog_sha256": "oracle-test-catalog",
            }
            original_approvals = owner.AGENT_APPROVALS
            owner.AGENT_APPROVALS = approvals
            try:
                with (
                    patch.object(owner, "load_registry", return_value=registry),
                    patch.object(
                        owner,
                        "oracle_browser_catalog",
                        AsyncMock(return_value=catalog),
                    ),
                ):
                    prepared = await owner.action_agent_prepare(
                        {
                            "project": "demo",
                            "repository": "repo",
                            "cwd": str(worktree),
                            "prompt": "Review the exact worktree file.",
                            "sandbox": "read-only",
                            "runner": "oracle-browser",
                            "model": "gpt-5.6-pro",
                            "reasoning_effort": "max",
                            "files": ["tracked.txt"],
                            "role": "review",
                        }
                    )
                    self.assertEqual(prepared["files"][0]["path"], str(source))
                    self.assertEqual(Path(prepared["oracle_allowed_root"]), worktree.resolve())

                    with self.assertRaisesRegex(owner.DenboxError, "validated linked worktree"):
                        await owner.action_agent_prepare(
                            {
                                "project": "demo",
                                "repository": "repo",
                                "cwd": str(worktree),
                                "prompt": "Reject a canonical file outside this worktree scope.",
                                "sandbox": "read-only",
                                "runner": "oracle-browser",
                                "model": "gpt-5.6-pro",
                                "reasoning_effort": "max",
                                "files": [str(canonical / "tracked.txt")],
                                "role": "review",
                            }
                        )
            finally:
                owner.AGENT_APPROVALS = original_approvals

    async def test_rejects_worktree_from_another_repository(self) -> None:
        scratch_root = Path.cwd() / ".scratch"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as directory:
            root = Path(directory)
            registered = root / "registered"
            other = root / "other"
            for path in (registered, other):
                path.mkdir()
                self.run_git(path, "init")
                self.run_git(path, "config", "user.name", "Denbox Test")
                self.run_git(path, "config", "user.email", "denbox@example.invalid")
                (path / "tracked.txt").write_text("base\n", encoding="utf-8")
                self.run_git(path, "add", "tracked.txt")
                self.run_git(path, "commit", "-m", "base")
            registry = {
                "projects": {
                    "demo": {
                        "path": str(registered),
                        "repositories": {"repo": {"path": str(registered)}},
                    }
                }
            }
            with patch.object(owner, "load_registry", return_value=registry):
                with self.assertRaisesRegex(
                    owner.DenboxError,
                    "does not resolve to exactly one registered project repository",
                ):
                    await owner.action_git_inspect(
                        {
                            "operation": "status",
                            "project": "demo",
                            "repository": "repo",
                            "path": str(other),
                        }
                    )


class RuntimeBuildIdentityTests(unittest.IsolatedAsyncioTestCase):
    def test_capture_runtime_build_identity_snapshots_one_head(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "repo"
            repository.mkdir()
            environment = {
                **os.environ,
                "HOME": directory,
                "GIT_AUTHOR_NAME": "Denbox Test",
                "GIT_AUTHOR_EMAIL": "denbox@example.invalid",
                "GIT_COMMITTER_NAME": "Denbox Test",
                "GIT_COMMITTER_EMAIL": "denbox@example.invalid",
            }
            subprocess.run(
                ["git", "-C", str(repository), "init"],
                check=True,
                capture_output=True,
                env=environment,
            )
            (repository / "value.txt").write_text("one\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(repository), "add", "value.txt"],
                check=True,
                capture_output=True,
                env=environment,
            )
            subprocess.run(
                ["git", "-C", str(repository), "commit", "-m", "one"],
                check=True,
                capture_output=True,
                env=environment,
            )
            first = subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=environment,
            ).stdout.strip()
            captured, source, captured_at = owner.capture_runtime_build_identity(
                repository, environment
            )
            (repository / "value.txt").write_text("two\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(repository), "commit", "-am", "two"],
                check=True,
                capture_output=True,
                env=environment,
            )
            second = subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=environment,
            ).stdout.strip()

        self.assertEqual(captured, first)
        self.assertNotEqual(first, second)
        self.assertEqual(source, "service-start-git-head")
        self.assertIn("T", captured_at)

    def test_capture_runtime_build_identity_validates_environment_override(self) -> None:
        build = "a" * 40
        captured, source, _captured_at = owner.capture_runtime_build_identity(
            Path.cwd(),
            {owner.RUNTIME_BUILD_ENVIRONMENT: build},
        )
        self.assertEqual(captured, build)
        self.assertEqual(source, "service-environment")
        with self.assertRaisesRegex(owner.DenboxError, "exact lowercase Git SHA"):
            owner.capture_runtime_build_identity(
                Path.cwd(),
                {owner.RUNTIME_BUILD_ENVIRONMENT: "A" * 40},
            )

    async def test_overview_uses_process_start_identity_without_querying_git(self) -> None:
        from unittest.mock import AsyncMock

        build = "b" * 40
        execute_mock = AsyncMock(
            return_value={
                "exit_code": 0,
                "stdout": "LoadState=loaded\nActiveState=active\n",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "timed_out": False,
                "descendant_cleanup": None,
            }
        )
        with (
            patch.object(owner, "RUNTIME_BUILD_COMMIT", build),
            patch.object(owner, "RUNTIME_BUILD_SOURCE", "service-start-git-head"),
            patch.object(owner, "RUNTIME_BUILD_CAPTURED_AT", "2026-08-19T06:00:00+00:00"),
            patch.object(owner, "load_registry", return_value={"projects": {}}),
            patch.object(owner, "writer_lease_records", return_value=[]),
            patch.object(
                owner,
                "runtime_process_inventory",
                AsyncMock(return_value={"status": "verified", "warnings": []}),
            ),
            patch.object(owner, "tmux_sessions", AsyncMock(return_value=set())),
            patch.object(owner, "terminal_list", AsyncMock(return_value=[])),
            patch.object(owner, "jobs_list", AsyncMock(return_value=[])),
            patch.object(owner, "execute", execute_mock),
            patch.object(owner, "admin_request", AsyncMock(return_value={"ok": False})),
            patch.object(owner, "recent_operation_health", return_value={}),
            patch.object(owner, "registry_sha256", return_value="c" * 64),
            patch.object(owner, "capability_health", return_value={}),
            patch.object(owner, "control_plane_backup_status", return_value={}),
        ):
            result = await owner.action_overview({})

        self.assertEqual(result["build_commit"], build)
        self.assertEqual(result["build_identity"]["source"], "service-start-git-head")
        self.assertTrue(result["build_identity"]["immutable_for_process"])
        self.assertEqual(execute_mock.await_count, 1)
        self.assertIn("denbox-v3-control-plane-backup.timer", execute_mock.await_args.args[0])


class TerminalLifecyclePolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_temporary_remote_service_requires_expiry(self) -> None:
        with (
            patch.object(owner, "terminal_list", return_value=[]),
            patch.object(owner, "enforce_writer_lease", return_value=None),
            patch.object(owner, "execute") as execute,
        ):
            with self.assertRaisesRegex(owner.DenboxError, "require ttl_seconds"):
                await owner.action_terminal_start(
                    {
                        "cwd": str(Path.cwd()),
                        "kind": "service",
                        "name": "one-time-vnc-login",
                        "purpose": "Temporary VNC login",
                        "argv": ["x11vnc", "-localhost", "-nopw"],
                    }
                )
        execute.assert_not_awaited()

    async def test_direct_passwordless_vnc_requires_approved_tailnet_policy(self) -> None:
        common_request = {
            "cwd": str(Path.cwd()),
            "kind": "service",
            "name": "temporary-vnc-jump",
            "purpose": "Temporary tailnet VNC access",
            "ttl_seconds": 3600,
            "argv": ["x11vnc", "-listen", "192.0.2.10", "-nopw"],
        }
        with (
            patch.object(owner, "terminal_list", return_value=[]),
            patch.object(owner, "enforce_writer_lease", return_value=None),
            patch.object(owner, "execute") as execute,
        ):
            with self.assertRaisesRegex(owner.DenboxError, "approved tailnet-acl"):
                await owner.action_terminal_start(common_request)
        execute.assert_not_awaited()

    async def test_default_shell_nonloopback_passwordless_vnc_requires_expiry(self) -> None:
        request = {
            "cwd": str(Path.cwd()),
            "name": "vnc-shell-bypass-probe",
            "argv": ["x11vnc", "-listen", "192.0.2.10", "-nopw"],
            "remote_access_policy": {
                "mode": "tailnet-acl",
                "approved": True,
                "reason": "Exact test policy",
            },
        }
        with (
            patch.object(owner, "terminal_list", return_value=[]),
            patch.object(owner, "enforce_writer_lease", return_value=None),
            patch.object(owner, "execute") as execute,
        ):
            with self.assertRaisesRegex(owner.DenboxError, "requires ttl_seconds between 60 and 14400"):
                await owner.action_terminal_start(request)
        execute.assert_not_awaited()

    async def test_default_shell_nonloopback_passwordless_vnc_rejects_long_ttl(self) -> None:
        request = {
            "cwd": str(Path.cwd()),
            "name": "vnc-shell-long-ttl-probe",
            "ttl_seconds": 14401,
            "argv": ["x11vnc", "-listen", "192.0.2.10", "-nopw"],
            "remote_access_policy": {
                "mode": "tailnet-acl",
                "approved": True,
                "reason": "Exact test policy",
            },
        }
        with (
            patch.object(owner, "terminal_list", return_value=[]),
            patch.object(owner, "enforce_writer_lease", return_value=None),
            patch.object(owner, "execute") as execute,
        ):
            with self.assertRaisesRegex(owner.DenboxError, "requires ttl_seconds between 60 and 14400"):
                await owner.action_terminal_start(request)
        execute.assert_not_awaited()

    async def test_default_shell_loopback_x11vnc_still_requires_expiry(self) -> None:
        with (
            patch.object(owner, "terminal_list", return_value=[]),
            patch.object(owner, "enforce_writer_lease", return_value=None),
            patch.object(owner, "execute") as execute,
        ):
            with self.assertRaisesRegex(owner.DenboxError, "require ttl_seconds"):
                await owner.action_terminal_start(
                    {
                        "cwd": str(Path.cwd()),
                        "name": "loopback-vnc-shell",
                        "argv": ["x11vnc", "-localhost", "-nopw"],
                    }
                )
        execute.assert_not_awaited()

    async def test_default_shell_approved_expiring_tailnet_vnc_records_policy(self) -> None:
        from unittest.mock import AsyncMock

        scratch = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        terminals = scratch / "terminals"
        terminals.mkdir(parents=True, exist_ok=True)
        completed = {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
            "timed_out": False,
            "descendant_cleanup": None,
        }
        original_terminals = owner.TERMINALS
        owner.TERMINALS = terminals
        execute_mock = AsyncMock(return_value=completed)
        try:
            with (
                patch.object(owner, "terminal_list", AsyncMock(return_value=[])),
                patch.object(owner, "enforce_writer_lease", return_value=None),
                patch.object(owner, "execute", execute_mock),
            ):
                result = await owner.action_terminal_start(
                    {
                        "cwd": str(scratch),
                        "name": "temporary-vnc-jump",
                        "purpose": "Temporary tailnet VNC access",
                        "ttl_seconds": 3600,
                        "argv": ["x11vnc", "-listen", "192.0.2.10", "-nopw"],
                        "remote_access_policy": {
                            "mode": "tailnet-acl",
                            "approved": True,
                            "reason": "Exact short login window",
                        },
                    }
                )
        finally:
            owner.TERMINALS = original_terminals

        self.assertEqual(result["kind"], "shell")
        self.assertTrue(result["temporary"])
        self.assertTrue(result["remote_access"])
        self.assertEqual(result["ttl_seconds"], 3600)
        self.assertEqual(result["remote_access_policy"]["mode"], "tailnet-acl")
        self.assertIsNotNone(result["expires_at"])
        self.assertEqual(result["expiry_enforcement"], "gnu-timeout-process-group")
        create_argv = execute_mock.await_args_list[0].args[0]
        launched = create_argv[create_argv.index("--") + 1 :]
        self.assertIn("/usr/bin/timeout", " ".join(launched))
        self.assertIn("3600s", launched)
        self.assertEqual(launched[-4:], ["x11vnc", "-listen", "192.0.2.10", "-nopw"])

    def test_legacy_remote_service_without_expiry_is_flagged(self) -> None:
        summary = owner.terminal_public_summary(
            {
                "terminal_id": "legacyvnc",
                "name": "oracle-vnc-tailscale-jump",
                "purpose": "Temporary VNC login",
                "argv": ["x11vnc", "-listen", "192.0.2.10", "-nopw"],
                "kind": "service",
                "running": True,
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        )
        self.assertTrue(summary["cleanup_recommended"])
        self.assertEqual(summary["cleanup_reason"], "temporary_service_missing_expiry")



class MemoryPressureReceiptTests(unittest.TestCase):
    def payload(self, owner_max_events: int) -> dict[str, object]:
        return {
            "ok": True,
            "results": {
                "memory": {
                    "exit_code": 0,
                    "stdout": "              total used free shared buff/cache available\nMem: 8589934592 2147483648 0 0 0 6442450944\nSwap: 2147483648 1073741824 1073741824\n",
                    "stderr": "",
                },
                "service_resources": {
                    "exit_code": 0,
                    "stdout": (
                        "Result=success\nNRestarts=0\nMemoryCurrent=3221225472\n"
                        "MemoryPeak=4294967296\nMemorySwapCurrent=0\nMemorySwapPeak=0\n"
                        "MemoryHigh=5368709120\nMemoryMax=6442450944\n"
                        "Id=denbox-v3-owner.service\n\n"
                        "Result=success\nNRestarts=0\nMemoryCurrent=536870912\n"
                        "MemoryPeak=1073741824\nMemorySwapCurrent=0\nMemorySwapPeak=0\n"
                        "MemoryHigh=infinity\nMemoryMax=4294967296\n"
                        "Id=denbox-v3-tmux.service\n"
                    ),
                    "stderr": "",
                },
                "owner_memory_events": {
                    "exit_code": 0,
                    "stdout": f"low 0\nhigh 2\nmax {owner_max_events}\noom 0\noom_kill 0\n",
                    "stderr": "",
                },
                "tmux_memory_events": {
                    "exit_code": 0,
                    "stdout": "low 0\nhigh 0\nmax 1\noom 0\noom_kill 0\n",
                    "stderr": "",
                },
                "memory_pressure": {
                    "exit_code": 0,
                    "stdout": "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                    "stderr": "",
                },
                "oom_events": {"exit_code": 1, "stdout": "", "stderr": ""},
            },
        }

    def test_memory_events_report_delta_not_only_peak(self) -> None:
        owner.MEMORY_EVENT_BASELINES.clear()
        first = owner.host_health_from_admin(self.payload(10))
        second = owner.host_health_from_admin(self.payload(13))
        owner_item = next(
            item for item in second["service_resources"]
            if item["service"] == "denbox-v3-owner.service"
        )
        self.assertIsNone(next(
            item for item in first["service_resources"]
            if item["service"] == "denbox-v3-owner.service"
        )["memory_events_delta"])
        self.assertEqual(owner_item["memory_events"]["max"], 13)
        self.assertEqual(owner_item["memory_events_delta"]["max"], 3)
        self.assertIn(
            "SERVICE_MEMORY_MAX_EVENTS_INCREASED",
            {item["code"] for item in second["alerts"]},
        )
        self.assertEqual(second["service_memory_aggregate"]["current_bytes"], 3758096384)
        self.assertIn(
            "DENBOX_CONFIGURED_MEMORY_LIMITS_EXCEED_HOST",
            {item["code"] for item in second["alerts"]},
        )

    def test_owner_unit_uses_soft_and_hard_memory_limits(self) -> None:
        unit = (
            Path(__file__).resolve().parents[1]
            / "systemd"
            / "denbox-v3-owner.service"
        ).read_text(encoding="utf-8")
        self.assertIn("MemoryHigh=5G", unit)
        self.assertIn("MemoryMax=6G", unit)



class JobArtifactCompletionTests(unittest.IsolatedAsyncioTestCase):
    async def test_completion_hash_survives_later_artifact_removal(self) -> None:
        scratch = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        scratch.mkdir(parents=True, exist_ok=True)
        artifact = scratch / "result.json"
        declarations = scratch / "artifact-declarations.json"
        completion_path = scratch / "artifact-completion.json"
        owner.atomic_write_json(
            declarations,
            {
                "schema": "denbox.job-artifact-declarations.v1",
                "artifact_root": str(scratch),
                "paths": [str(artifact)],
            },
        )
        payload = '{"accepted":true}\n'
        runner_text = owner.render_job_runner(
            scratch,
            [
                "/usr/bin/python3",
                "-c",
                (
                    "from pathlib import Path; "
                    f"Path({str(artifact)!r}).write_text({payload!r}, encoding='utf-8')"
                ),
            ],
            scratch,
            artifact_declarations_path=declarations,
        )
        runner = scratch / "run.sh"
        owner.atomic_write_text(runner, runner_text, 0o700)
        result = await owner.execute(["/bin/bash", str(runner)], cwd=scratch, timeout=30)
        self.assertEqual(result["exit_code"], 0)

        completion = owner.read_json(completion_path)
        self.assertIsInstance(completion, dict)
        completion_item = completion["artifacts"][0]
        expected_sha256 = owner.sha256_file(artifact)
        self.assertTrue(completion_item["existed_at_completion"])
        self.assertEqual(completion_item["sha256"], expected_sha256)
        self.assertEqual(completion_item["bytes"], len(payload.encode("utf-8")))

        metadata = {
            "job_id": "jobartifact",
            "artifact_paths": [str(artifact)],
            "artifact_root": str(scratch),
            "artifact_completion_path": str(completion_path),
        }
        before = owner.job_public_summary(metadata)
        self.assertTrue(before["artifacts"][0]["exists"])
        artifact.unlink()
        after = owner.job_public_summary(metadata)
        self.assertFalse(after["artifacts"][0]["exists"])
        self.assertEqual(
            after["artifact_completion"]["artifacts"][0]["sha256"],
            expected_sha256,
        )
        self.assertTrue(
            after["artifact_completion"]["artifacts"][0]["existed_at_completion"]
        )



class TerminalLogBoundTests(unittest.TestCase):
    def test_log_sink_bounds_transcript_and_preserves_compaction_identity(self) -> None:
        scratch = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        scratch.mkdir(parents=True, exist_ok=True)
        log = scratch / "terminal.log"
        receipt = scratch / "terminal-log-compaction.json"
        sink = Path(__file__).resolve().parents[1] / "scripts" / "denbox-terminal-log-sink"
        payload = (b"begin\n" + b"x" * (2 * 1024 * 1024) + b"\nlatest-tail\n")
        completed = subprocess.run(
            [str(sink), str(log), str(1024 * 1024), str(receipt)],
            input=payload,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
        self.assertLessEqual(log.stat().st_size, 1024 * 1024)
        retained = log.read_bytes()
        self.assertTrue(retained.startswith(b"begin\n"))
        self.assertTrue(retained.endswith(b"latest-tail\n"))
        compaction = owner.read_json(receipt)
        self.assertGreaterEqual(compaction["compaction_count"], 1)
        self.assertEqual(len(compaction["precompact_sha256"]), 64)
        self.assertEqual(compaction["cap_bytes"], 1024 * 1024)

    def test_terminal_summary_exposes_bounded_log_receipt(self) -> None:
        scratch = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        scratch.mkdir(parents=True, exist_ok=True)
        log = scratch / "terminal.log"
        receipt = scratch / "terminal-log-compaction.json"
        log.write_text("bounded\n", encoding="utf-8")
        owner.atomic_write_json(
            receipt,
            {
                "schema": "denbox.terminal-log-compaction.v1",
                "compaction_count": 2,
                "cap_bytes": 16777216,
                "precompact_bytes": 17000000,
                "precompact_sha256": "a" * 64,
                "retained_bytes": 12582912,
            },
        )
        summary = owner.terminal_public_summary(
            {
                "terminal_id": "logbound",
                "running": False,
                "kind": "service",
                "created_at": "2026-01-01T00:00:00+00:00",
                "log_path": str(log),
                "log_compaction_path": str(receipt),
            }
        )
        self.assertEqual(summary["log_compaction"]["compaction_count"], 2)
        self.assertEqual(summary["log_compaction"]["precompact_sha256"], "a" * 64)



class BrowserFailureReceiptTests(unittest.IsolatedAsyncioTestCase):
    def test_typed_browser_failure_includes_safe_routing_context(self) -> None:
        message = owner.browser_failure_message(
            "page.goto timeout while waiting for screenshot fonts",
            profile="denbox-v3",
            page="main",
            stage="screenshot",
        )
        self.assertTrue(message.startswith("BROWSER_CAPTURE_TIMEOUT:"))
        self.assertIn("profile=denbox-v3", message)
        self.assertIn("page=main", message)
        self.assertIn("stage=screenshot", message)
        self.assertRegex(message, r"error_sha256=[0-9a-f]{64}")

    def test_closed_session_and_target_errors_are_distinct(self) -> None:
        closed = owner.browser_failure_message(
            "Target page, context or browser has been closed",
            profile="design",
            page="review",
            stage="snapshot",
        )
        target = owner.browser_failure_message(
            "locator resolved to 0 elements",
            profile="design",
            page="review",
            stage="act",
        )
        self.assertTrue(closed.startswith("BROWSER_SESSION_CLOSED:"))
        self.assertTrue(target.startswith("BROWSER_TARGET_NOT_FOUND:"))

    async def test_browser_inspect_error_receipt_records_profile_page_and_stage(self) -> None:
        from unittest.mock import AsyncMock

        failed = {
            "exit_code": 1,
            "stdout": "",
            "stderr": "browser has disconnected",
            "stdout_truncated": False,
            "stderr_truncated": False,
            "timed_out": False,
        }
        with patch.object(owner, "run_dev_browser", AsyncMock(return_value=failed)):
            with self.assertRaisesRegex(
                owner.DenboxError,
                r"BROWSER_SESSION_CLOSED:.*profile=probe.*page=alpha.*stage=list_pages",
            ):
                await owner.action_browser_inspect(
                    {
                        "operation": "list_pages",
                        "profile": "probe",
                        "page": "alpha",
                    }
                )



class MaintenanceLogRoutingTests(unittest.IsolatedAsyncioTestCase):
    async def test_owner_forwards_log_filters_without_dropping_them(self) -> None:
        from unittest.mock import AsyncMock

        requests: list[dict[str, object]] = []

        async def fake_admin(request: dict[str, object]) -> dict[str, object]:
            requests.append(request)
            return {"ok": True, "stdout": "", "next_cursor": "s=next"}

        with patch.object(owner, "admin_request", AsyncMock(side_effect=fake_admin)):
            result = await owner.action_maintenance_inspect(
                {
                    "operation": "logs",
                    "service": "denbox-v3-owner.service",
                    "pattern": "memory|max",
                    "case_sensitive": False,
                    "since": "1 hour ago",
                    "cursor": "s=prior",
                    "lines": 25,
                }
            )

        self.assertEqual(
            requests[0],
            {
                "action": "logs",
                "service": "denbox-v3-owner.service",
                "pattern": "memory|max",
                "case_sensitive": False,
                "since": "1 hour ago",
                "cursor": "s=prior",
                "lines": 25,
            },
        )
        self.assertEqual(result["next_cursor"], "s=next")

    async def test_owner_supplies_immutable_start_build_for_backup_verification(self) -> None:
        from unittest.mock import AsyncMock

        requests: list[dict[str, object]] = []
        build = "a" * 40

        async def fake_admin(request: dict[str, object]) -> dict[str, object]:
            requests.append(request)
            return {
                "ok": True,
                "status": "verified_current",
                "verified": True,
                "backup_head": build,
                "running_build": build,
            }

        execute_mock = AsyncMock(
            side_effect=AssertionError("backup verification must not query mutable checkout HEAD")
        )
        with (
            patch.object(owner, "RUNTIME_BUILD_COMMIT", build),
            patch.object(owner, "admin_request", AsyncMock(side_effect=fake_admin)),
            patch.object(owner, "execute", execute_mock),
        ):
            result = await owner.action_maintenance_inspect(
                {"operation": "backup_verify"}
            )

        self.assertEqual(
            requests[0],
            {"action": "backup_verify", "running_build": build},
        )
        self.assertEqual(result["status"], "verified_current")
        execute_mock.assert_not_awaited()



class OperationFailureClassificationTests(unittest.TestCase):
    def classify(self, message: str, error_type: str = "DenboxError") -> str:
        return owner.classify_operation_failure(
            {
                "state": "failed",
                "error_summary": message,
                "error_type": error_type,
            }
        )

    def test_argument_and_discovery_errors_are_preflight_not_execution(self) -> None:
        self.assertEqual(
            self.classify("unknown repository 'worktree-name' for project sample"),
            "preflight",
        )
        self.assertEqual(
            self.classify("rich_read supports PDF, DOCX, XLSX/XLSM, and common image files"),
            "preflight",
        )
        self.assertEqual(
            self.classify("[Errno 2] No such file or directory", "FileNotFoundError"),
            "preflight",
        )

    def test_safety_refusals_remain_guardrails(self) -> None:
        self.assertEqual(
            self.classify("writer lease does not cover this worktree"),
            "guardrail",
        )
        self.assertEqual(
            self.classify("permission denied", "PermissionError"),
            "guardrail",
        )
        self.assertEqual(
            self.classify("path must remain beneath /home/owner"),
            "guardrail",
        )

    def test_public_failed_receipt_exposes_classification(self) -> None:
        receipt = owner.operation_public(
            {
                "operation_id": "failure123",
                "state": "failed",
                "action": "git_inspect",
                "error_type": "DenboxError",
                "error_summary": "unknown repository 'worktree-name'",
            }
        )
        self.assertEqual(receipt["failure_classification"], "preflight")



if __name__ == "__main__":
    unittest.main()
