from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import time
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

from denbox_v3 import common, owner, policy, registry_cache
from denbox_v3 import operation_store


RELATIVE_DENIED_PATHS = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker/config.json",
    ".config/gh/hosts.yml",
    ".config/denbox-secrets",
    ".config/cloudflared",
    ".wrangler",
    ".codex/auth.json",
    ".codex/.credentials.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
)


class OwnerWave2Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name).resolve()
        self.home = self.root / "home"
        self.projects = self.home / "Projects"
        self.project_dir = self.projects / "demo"
        self.project_dir.mkdir(parents=True)
        self.state = self.root / "state"
        self.operations = self.state / "operations"
        self.idempotency = self.operations / "idempotency"
        self.locks = self.state / "locks"
        self.backups = self.state / "backups"
        self.trash = self.state / "trash"
        self.terminals = self.state / "terminals"
        self.jobs = self.state / "jobs"
        self.approvals = self.state / "agent-approvals"
        self.leases = self.state / "writer-leases"
        for directory in (
            self.home,
            self.projects,
            self.operations,
            self.idempotency,
            self.locks,
            self.backups,
            self.trash,
            self.terminals,
            self.jobs,
            self.approvals,
            self.leases,
            self.state / "tmux",
        ):
            directory.mkdir(parents=True, exist_ok=True)
        self.registry_path = self.home / "projects.yaml"
        self.policy_path = self.root / "policy.yaml"
        self.missing_policy_path = self.root / "missing-policy.yaml"
        self.registry = {
            "schema_version": 1,
            "projects": {
                "demo": {
                    "path": str(self.project_dir),
                    "repositories": {},
                }
            },
        }
        self.write_registry(self.registry)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(common, "HOME", self.home))
        self.stack.enter_context(patch.object(common, "PROJECTS_ROOT", self.projects))
        self.stack.enter_context(
            patch.object(
                common,
                "DENIED_READ_PATHS",
                tuple(self.home / value for value in RELATIVE_DENIED_PATHS),
            )
        )
        self.stack.enter_context(patch.object(common, "REGISTRY_PATH", self.registry_path))
        self.stack.enter_context(patch.object(owner, "HOME", self.home))
        self.stack.enter_context(patch.object(owner, "PROJECTS_ROOT", self.projects))
        self.stack.enter_context(patch.object(owner, "REGISTRY_PATH", self.registry_path))
        self.stack.enter_context(patch.object(owner, "STATE_ROOT", self.state))
        self.stack.enter_context(patch.object(owner, "OPERATIONS", self.operations))
        self.stack.enter_context(patch.object(owner, "OPERATION_IDEMPOTENCY", self.idempotency))
        self.stack.enter_context(patch.object(owner, "LOCKS", self.locks))
        self.stack.enter_context(patch.object(owner, "BACKUPS", self.backups))
        self.stack.enter_context(patch.object(owner, "TRASH", self.trash))
        self.stack.enter_context(patch.object(owner, "TERMINALS", self.terminals))
        self.stack.enter_context(patch.object(owner, "JOBS", self.jobs))
        self.stack.enter_context(patch.object(owner, "AGENT_APPROVALS", self.approvals))
        self.stack.enter_context(patch.object(owner, "WRITER_LEASES", self.leases))
        self.stack.enter_context(patch.object(owner, "TMUX_SOCKET_DIR", self.state / "tmux"))
        self.stack.enter_context(patch.object(owner, "TMUX_SOCKET", self.state / "tmux" / "tmux.sock"))
        self.stack.enter_context(
            patch.object(owner, "CONTROL_PLANE_BACKUP_STATUS", self.root / "missing-backup.json")
        )
        self.stack.enter_context(
            patch.object(owner, "CONTROL_PLANE_BACKUP_VERIFICATION", self.root / "missing-verification.json")
        )
        self.stack.enter_context(patch.object(owner, "_CAPABILITY_HEALTH_CACHE", None))
        self.stack.enter_context(patch.object(owner, "_LAST_OPERATION_PRUNE", 0.0))
        self.stack.enter_context(patch.object(owner, "_OPERATION_HEALTH_CACHE", None))
        self.stack.enter_context(patch.object(policy, "HOME", self.home))
        self.stack.enter_context(patch.object(policy, "_POLICY_CACHE", None))
        self.stack.enter_context(
            patch.dict(
                os.environ,
                {
                    "DENBOX_POLICY_PATH": str(self.missing_policy_path),
                    "DENBOX_V3_EVENT_FSYNC": "",
                },
                clear=False,
            )
        )
        registry_cache.clear_registry_cache()
        operation_store.invalidate_cache()
        self.addCleanup(registry_cache.clear_registry_cache)
        self.addCleanup(operation_store.invalidate_cache)
        self._writes = 0

    def write_registry(self, payload: dict) -> None:
        self.registry_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        registry_cache.clear_registry_cache()

    def set_policy(self, text: str) -> Path:
        self._writes += 1
        self.policy_path.write_text(text, encoding="utf-8")
        stat = self.policy_path.stat()
        os.utime(
            self.policy_path,
            ns=(stat.st_atime_ns, stat.st_mtime_ns + self._writes * 5_000_000),
        )
        os.environ["DENBOX_POLICY_PATH"] = str(self.policy_path)
        return self.policy_path


class ArtifactPrivacyTests(OwnerWave2Base):
    async def test_local_only_project_blocks_export_and_preview_but_not_metadata(self) -> None:
        self.set_policy(
            """
schema_version: 1
privacy:
  projects:
    demo:
      local_only_paths:
        - "private/**"
"""
        )
        private_dir = self.project_dir / "private"
        private_dir.mkdir()
        local_file = private_dir / "design.png"
        local_file.write_bytes(b"PNGDATA")
        metadata = await owner.action_artifact_present(
            {"path": str(local_file), "delivery": "metadata"}
        )
        self.assertFalse(metadata["presented"])
        self.assertEqual(metadata["privacy"], "local-only")
        self.assertEqual(metadata["routing"]["privacy_source"], "policy")
        self.assertNotIn("blocked", metadata)
        blocked = await owner.action_artifact_present(
            {
                "path": str(local_file),
                "delivery": "download",
                "privacy": "normal",
                "approved_export": True,
            }
        )
        self.assertFalse(blocked["presented"])
        self.assertTrue(blocked["blocked"])
        self.assertEqual(blocked["reason"], "local-only artifacts cannot leave Denbox")
        self.assertTrue(blocked["routing"]["blocked_by_policy"])
        self.assertNotIn("artifact", blocked)
        preview = await owner.action_preview_open({"path": str(local_file)})
        self.assertFalse(preview["presented"])
        self.assertEqual(preview["preview_delivery"]["status"], "blocked")
        self.assertTrue(preview["routing"]["blocked_by_policy"])
        self.assertNotIn("artifact", preview)

    async def test_caller_privacy_hint_cannot_lower_floor_and_approval_is_assertion(self) -> None:
        self.set_policy(
            """
schema_version: 1
privacy:
  projects:
    demo:
      privacy_floor: private
"""
        )
        artifact = self.project_dir / "report.txt"
        artifact.write_text("hello", encoding="utf-8")
        with self.assertRaisesRegex(
            owner.DenboxError, "private artifact presentation requires approved_export=true"
        ):
            await owner.action_artifact_present(
                {"path": str(artifact), "delivery": "download", "privacy": "normal"}
            )
        result = await owner.action_artifact_present(
            {
                "path": str(artifact),
                "delivery": "both",
                "privacy": "normal",
                "approved_export": True,
            }
        )
        self.assertTrue(result["presented"])
        self.assertEqual(result["privacy"], "private")
        self.assertEqual(result["routing"]["privacy_source"], "policy")
        approval = result["routing"]["approval"]
        self.assertEqual(approval["mode"], "guardrail")
        self.assertEqual(approval["action"], "export_private")
        self.assertEqual(approval["basis"], "caller_assertion")
        self.assertFalse(approval["owner_verified"])
        self.assertFalse(approval["enforced"])
        self.assertTrue(approval["caller_asserted"])
        decoded = base64.b64decode(result["artifact"]["data"])
        self.assertEqual(decoded, b"hello")

    async def test_caller_hint_can_raise_public_file_to_local_only(self) -> None:
        artifact = self.project_dir / "public.txt"
        artifact.write_text("public", encoding="utf-8")
        blocked = await owner.action_artifact_present(
            {"path": str(artifact), "delivery": "inline", "privacy": "local-only"}
        )
        self.assertTrue(blocked["blocked"])
        self.assertEqual(blocked["privacy"], "local-only")
        self.assertEqual(blocked["routing"]["privacy_source"], "caller")

    async def test_export_private_policy_deny_and_grant_fail_closed(self) -> None:
        artifact = self.project_dir / "report.txt"
        artifact.write_text("hello", encoding="utf-8")
        self.set_policy(
            """
schema_version: 1
privacy:
  projects:
    demo:
      privacy_floor: private
approval_modes:
  export_private: deny
"""
        )
        with patch.object(owner, "admin_request", AsyncMock(side_effect=AssertionError("broker called"))):
            with self.assertRaisesRegex(owner.DenboxError, "export_private is denied by workstation policy"):
                await owner.action_artifact_present({"path": str(artifact), "delivery": "inline"})
        self.set_policy(
            """
schema_version: 1
privacy:
  projects:
    demo:
      privacy_floor: private
approval_modes:
  export_private: grant
"""
        )
        with patch.object(owner, "admin_request", AsyncMock(side_effect=AssertionError("broker called"))):
            with self.assertRaisesRegex(owner.DenboxError, "is not enforceable by the owner daemon"):
                await owner.action_artifact_present(
                    {
                        "path": str(artifact),
                        "delivery": "inline",
                        "approved_export": True,
                        "grant_id": "grant-abc",
                    }
                )


class StructuredFilePrivacyTests(OwnerWave2Base):
    async def test_local_only_and_secret_paths_are_enforced_on_reads_writes_and_search(self) -> None:
        self.set_policy(
            """
schema_version: 1
privacy:
  local_only_paths:
    - "private/**"
  secret_paths_extra:
    - "*.vault"
  projects:
    demo:
      local_only_paths:
        - "private/**"
"""
        )
        private_dir = self.project_dir / "private"
        private_dir.mkdir()
        private_file = private_dir / "notes.txt"
        private_file.write_text("local only needle", encoding="utf-8")
        public_file = self.project_dir / "public.txt"
        public_file.write_text("public needle", encoding="utf-8")
        vault_file = self.project_dir / "prod.vault"
        vault_file.write_text("vault needle", encoding="utf-8")
        env_file = self.project_dir / ".env"
        env_file.write_text("TOKEN=1\n", encoding="utf-8")

        with self.assertRaisesRegex(owner.DenboxError, "local-only paths are unavailable"):
            await owner.action_files_inspect({"operation": "read", "path": str(private_file)})
        with self.assertRaisesRegex(owner.DenboxError, "local-only paths are unavailable"):
            await owner.action_files_inspect(
                {"operation": "rich_read", "path": str(private_file)}
            )
        stat = await owner.action_files_inspect({"operation": "stat", "path": str(private_file)})
        self.assertEqual(stat["privacy"], "local-only")
        self.assertEqual(stat["privacy_source"], "policy")
        directory_stat = await owner.action_files_inspect(
            {"operation": "stat", "path": str(private_dir)}
        )
        self.assertEqual(directory_stat["privacy"], "local-only")

        read = await owner.action_files_inspect({"operation": "read", "path": str(public_file)})
        self.assertEqual(read["privacy"], "normal")
        self.assertEqual(read["privacy_source"], "default")
        self.assertIn("public needle", read["text"])
        for secret_path in (vault_file, env_file):
            with self.assertRaisesRegex(owner.DenboxError, "secret-like paths are unavailable"):
                await owner.action_files_inspect({"operation": "read", "path": str(secret_path)})

        listing = await owner.action_files_inspect({"operation": "list", "path": str(self.project_dir)})
        names = {Path(entry["path"]).name for entry in listing["entries"]}
        self.assertIn("public.txt", names)
        self.assertNotIn(".env", names)
        self.assertNotIn("prod.vault", names)
        self.assertNotIn("notes.txt", names)
        self.assertNotIn("private", names)

        filename_matches = await owner.action_files_inspect(
            {
                "operation": "search",
                "kind": "filename",
                "path": str(self.project_dir),
                "query": "txt",
            }
        )
        self.assertEqual(
            [match["path"] for match in filename_matches["matches"]],
            [str(public_file)],
        )
        base_matches = await owner.action_files_inspect(
            {
                "operation": "search",
                "kind": "filename",
                "path": str(private_file),
                "query": "notes",
            }
        )
        self.assertEqual(base_matches["matches"], [])
        for secret_path in (vault_file, env_file):
            with self.assertRaisesRegex(owner.DenboxError, "secret-like paths are unavailable"):
                await owner.action_files_inspect(
                    {
                        "operation": "search",
                        "kind": "filename",
                        "path": str(secret_path),
                        "query": secret_path.name,
                    }
                )
        public_base_matches = await owner.action_files_inspect(
            {
                "operation": "search",
                "kind": "filename",
                "path": str(public_file),
                "query": "public",
            }
        )
        self.assertEqual(
            [match["path"] for match in public_base_matches["matches"]],
            [str(public_file)],
        )

        rg_lines = []
        for candidate, lineno in (
            (public_file, 1),
            (private_file, 1),
            (vault_file, 1),
            (env_file, 1),
        ):
            rg_lines.append(
                json.dumps(
                    {
                        "type": "match",
                        "data": {
                            "path": {"text": str(candidate)},
                            "line_number": lineno,
                            "lines": {"text": candidate.read_text(encoding="utf-8")},
                            "submatches": [],
                        },
                    }
                )
            )
        with patch.object(
            owner,
            "execute",
            AsyncMock(
                return_value={
                    "exit_code": 0,
                    "stdout": "\n".join(rg_lines) + "\n",
                    "stderr": "",
                }
            ),
        ):
            content = await owner.action_files_inspect(
                {
                    "operation": "search",
                    "kind": "content",
                    "path": str(self.project_dir),
                    "query": "needle",
                }
            )
        self.assertEqual([match["path"] for match in content["matches"]], [str(public_file)])

        for target in (env_file, vault_file):
            with self.assertRaisesRegex(owner.DenboxError, "secret-like paths are unavailable"):
                await owner.action_files_mutate(
                    {"operation": "write", "path": str(target), "content": "x"}
                )
        allowed = await owner.action_files_mutate(
            {
                "operation": "write",
                "path": str(private_file),
                "content": "edited local only",
                "expected_sha256": hashlib.sha256(
                    private_file.read_bytes()
                ).hexdigest(),
            }
        )
        self.assertEqual(allowed["operation"], "write")
        self.assertEqual(private_file.read_text(encoding="utf-8"), "edited local only")

    async def test_design_inspect_filters_policy_secret_design_files(self) -> None:
        self.set_policy(
            """
schema_version: 1
privacy:
  secret_paths_extra:
    - "*.secret.pen"
"""
        )
        (self.project_dir / "visible.pen").write_text("visible", encoding="utf-8")
        (self.project_dir / "hidden.secret.pen").write_text("hidden", encoding="utf-8")
        result = await owner.action_design_inspect({"operation": "list", "project": "demo"})
        self.assertEqual(
            [item["relative"] for item in result["files"]],
            ["visible.pen"],
        )
        self.assertEqual(result["files"][0]["privacy"], "normal")
        self.assertEqual(result["files"][0]["privacy_source"], "default")


class BrowserPrivacyTests(OwnerWave2Base):
    async def test_screenshot_local_only_and_secret_paths_are_refused(self) -> None:
        self.set_policy(
            """
schema_version: 1
privacy:
  projects:
    demo:
      local_only_paths:
        - "private/**"
"""
        )
        private_dir = self.project_dir / "private"
        private_dir.mkdir()
        private_shot = private_dir / "shot.png"
        private_shot.write_bytes(b"PNG")
        env_shot = self.project_dir / ".env"
        env_shot.write_bytes(b"PNG")
        normal_shot = self.project_dir / "shot.png"
        normal_shot.write_bytes(b"PNG")
        with patch.object(
            owner,
            "run_dev_browser",
            AsyncMock(return_value={"exit_code": 0, "stdout": json.dumps({"path": str(private_shot)}) + "\n", "stderr": ""}),
        ):
            with self.assertRaisesRegex(owner.DenboxError, "local-only screenshot paths"):
                await owner.action_browser_inspect({"operation": "screenshot"})
        with patch.object(
            owner,
            "run_dev_browser",
            AsyncMock(return_value={"exit_code": 0, "stdout": json.dumps({"path": str(env_shot)}) + "\n", "stderr": ""}),
        ):
            with self.assertRaisesRegex(owner.DenboxError, "secret-like paths are unavailable"):
                await owner.action_browser_inspect({"operation": "screenshot"})
        with patch.object(
            owner,
            "run_dev_browser",
            AsyncMock(return_value={"exit_code": 0, "stdout": json.dumps({"path": str(normal_shot)}) + "\n", "stderr": ""}),
        ):
            normal = await owner.action_browser_inspect({"operation": "screenshot"})
        self.assertEqual(normal["privacy"], "normal")
        self.assertEqual(normal["privacy_source"], "default")
        self.assertEqual(normal["image"]["mime"], "image/png")


class DesignEditPrivacyTests(OwnerWave2Base):
    async def test_action_design_edit_rejects_secret_and_outside_project_paths(self) -> None:
        self.set_policy(
            """
schema_version: 1
privacy:
  secret_paths_extra:
    - "*.vault"
"""
        )
        (self.project_dir / "input.pen").write_text("design", encoding="utf-8")
        (self.project_dir / "secret.vault").write_text("secret", encoding="utf-8")
        outside = self.home / "outside.pen"
        outside.write_text("outside", encoding="utf-8")
        queued = AsyncMock(side_effect=AssertionError("queued invalid design edit"))
        with patch.object(owner, "start_durable_action_job", queued):
            with self.assertRaisesRegex(owner.DenboxError, "secret-like paths are unavailable"):
                await owner.action_design_edit(
                    {
                        "project": "demo",
                        "operation": "interactive",
                        "input": "secret.vault",
                        "output": "out.pen",
                        "commands": ["x"],
                    }
                )
            with self.assertRaisesRegex(owner.DenboxError, "design input must remain inside the project"):
                await owner.action_design_edit(
                    {
                        "project": "demo",
                        "operation": "interactive",
                        "input": str(outside),
                        "output": "out.pen",
                        "commands": ["x"],
                    }
                )
            with self.assertRaisesRegex(owner.DenboxError, "secret-like paths are unavailable"):
                await owner.action_design_edit(
                    {
                        "project": "demo",
                        "operation": "interactive",
                        "output": "secret.vault",
                        "commands": ["x"],
                    }
                )
            with self.assertRaisesRegex(owner.DenboxError, "secret-like paths are unavailable"):
                await owner.action_design_edit(
                    {
                        "project": "demo",
                        "operation": "interactive",
                        "output": "out.pen",
                        "preview": ".env.preview.png",
                        "commands": ["x"],
                    }
                )
        queued.assert_not_awaited()

    async def test_execute_design_edit_blocks_local_only_preview_and_returns_normal_preview(self) -> None:
        self.set_policy(
            """
schema_version: 1
privacy:
  projects:
    demo:
      local_only_paths:
        - "designs/local/**"
"""
        )

        async def fake_execute(argv: list[str], **_: object) -> dict[str, object]:
            staged_output = Path(argv[argv.index("--out") + 1])
            staged_preview = Path(argv[argv.index("--preview-output") + 1])
            staged_output.write_text("design-output", encoding="utf-8")
            staged_preview.write_bytes(b"preview-bytes")
            return {
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "timed_out": False,
                "argv": argv,
            }

        private_output = self.project_dir / "designs" / "local" / "card.pen"
        with patch.object(owner, "execute", AsyncMock(side_effect=fake_execute)):
            blocked = await owner.execute_design_edit(
                {
                    "project": "demo",
                    "operation": "interactive",
                    "output": str(private_output),
                    "commands": ["save()"],
                }
            )
        self.assertTrue(blocked["preview_blocked"])
        self.assertEqual(
            blocked["preview_blocked_reason"],
            "local-only material cannot be returned through structured design previews",
        )
        self.assertEqual(blocked["preview_privacy"], "local-only")
        self.assertEqual(blocked["preview_privacy_source"], "policy")
        self.assertNotIn("image", blocked)
        self.assertTrue(private_output.is_file())
        self.assertTrue((private_output.parent / "card.preview.png").is_file())

        normal_output = self.project_dir / "card.pen"
        with patch.object(owner, "execute", AsyncMock(side_effect=fake_execute)):
            normal = await owner.execute_design_edit(
                {
                    "project": "demo",
                    "operation": "interactive",
                    "output": str(normal_output),
                    "commands": ["save()"],
                }
            )
        self.assertNotIn("preview_blocked", normal)
        self.assertEqual(normal["preview_privacy"], "normal")
        self.assertEqual(normal["preview_privacy_source"], "default")
        self.assertEqual(base64.b64decode(normal["image"]["data"]), b"preview-bytes")


class ApprovalGateTests(OwnerWave2Base):
    async def test_terminal_cleanup_guardrail_deny_and_grant_fail_closed(self) -> None:
        with self.assertRaisesRegex(owner.DenboxError, "terminal cleanup requires approved=true"):
            await owner.action_terminal_control(
                {"operation": "cleanup", "terminal_ids": ["oldterm"]}
            )
        self.set_policy(
            """
schema_version: 1
approval_modes:
  terminal_cleanup: deny
"""
        )
        with self.assertRaisesRegex(owner.DenboxError, "terminal_cleanup is denied by workstation policy"):
            await owner.action_terminal_control(
                {"operation": "cleanup", "terminal_ids": ["oldterm"], "approved": True}
            )
        self.set_policy(
            """
schema_version: 1
approval_modes:
  terminal_cleanup: grant
"""
        )
        with self.assertRaisesRegex(owner.DenboxError, "is not enforceable by the owner daemon"):
            await owner.action_terminal_control(
                {
                    "operation": "cleanup",
                    "terminal_ids": ["oldterm"],
                    "approved": True,
                    "grant_id": "grant-abc",
                }
            )

    async def test_terminal_cleanup_records_caller_assertion(self) -> None:
        directory = self.terminals / "oldterm"
        directory.mkdir(parents=True)
        owner.atomic_write_json(
            directory / "metadata.json",
            {
                "terminal_id": "oldterm",
                "session": "th-oldterm",
                "running": False,
                "status": "closed",
                "kind": "shell",
            },
        )
        with patch.object(owner, "tmux_has", return_value=False):
            result = await owner.action_terminal_control(
                {"operation": "cleanup", "terminal_ids": ["oldterm"], "approved": True}
            )
        self.assertEqual(result["removed"], ["oldterm"])
        approval = result["approval"]
        self.assertEqual(approval["action"], "terminal_cleanup")
        self.assertEqual(approval["basis"], "caller_assertion")
        self.assertFalse(approval["owner_verified"])

    async def test_git_push_guardrail_deny_and_grant_fail_closed(self) -> None:
        sha = "a" * 40
        repository = self.project_dir
        self.write_registry(
            {
                "schema_version": 1,
                "projects": {
                    "demo": {
                        "path": str(self.project_dir),
                        "repositories": {
                            "repo": {
                                "path": str(repository),
                                "writable": True,
                                "default_branch": "main",
                            }
                        },
                    }
                },
            }
        )
        context = {
            "effective_path": repository,
            "registered_path": repository,
            "git_common_dir": repository / ".git",
        }
        command_result = {"exit_code": 0, "stdout": "", "stderr": "", "stdout_truncated": False, "stderr_truncated": False, "timed_out": False}

        async def invoke(request: dict):
            with (
                patch.object(owner, "registered_git_context", AsyncMock(return_value=context)),
                patch.object(owner, "mutation_lock", return_value=nullcontext({"scope": "test"})),
                patch.object(owner, "enforce_writer_lease", return_value=None),
                patch.object(owner, "git_state", return_value={"head": sha, "branch": "feature"}),
                patch.object(owner, "execute", AsyncMock(return_value=command_result)) as execute_mock,
            ):
                return await owner.action_git_change(request), execute_mock

        base_request = {
            "operation": "push",
            "project": "demo",
            "repository": "repo",
            "expected_head": sha,
        }
        with self.assertRaisesRegex(owner.DenboxError, "push requires approved=true"):
            await invoke(base_request)
        result, execute_mock = await invoke({**base_request, "approved": True})
        self.assertEqual(result["approval"]["action"], "git_push")
        self.assertEqual(result["approval"]["basis"], "caller_assertion")
        self.assertFalse(result["approval"]["owner_verified"])
        execute_mock.assert_awaited_once()
        self.assertIn("push", execute_mock.await_args.args[0])
        self.set_policy(
            """
schema_version: 1
approval_modes:
  git_push: deny
"""
        )
        with self.assertRaisesRegex(owner.DenboxError, "git_push is denied by workstation policy"):
            await invoke({**base_request, "approved": True})
        self.set_policy(
            """
schema_version: 1
approval_modes:
  git_push: grant
"""
        )
        with self.assertRaisesRegex(owner.DenboxError, "is not enforceable by the owner daemon"):
            await invoke({**base_request, "approved": True, "grant_id": "grant-abc"})

    async def test_maintenance_apply_forwards_grant_id_and_policy_modes_fail_closed(self) -> None:
        admin = AsyncMock(return_value={"ok": True, "applied": True})
        with patch.object(owner, "admin_request", admin):
            await owner.action_maintenance_apply(
                {
                    "operation": "write_config",
                    "path": str(self.home / "service.conf"),
                    "content": "a=1",
                    "mode": 0o640,
                    "approved": True,
                }
            )
            self.assertEqual(
                admin.await_args.args[0],
                {
                    "action": "write_config",
                    "path": str(self.home / "service.conf"),
                    "content": "a=1",
                    "mode": 0o640,
                },
            )
            admin.reset_mock()
            await owner.action_maintenance_apply(
                {
                    "operation": "write_config",
                    "path": str(self.home / "service.conf"),
                    "content": "a=2",
                    "mode": 0o640,
                    "approved": True,
                    "grant_id": "grant-abc",
                }
            )
            payload = admin.await_args.args[0]
            self.assertEqual(payload["grant_id"], "grant-abc")
            admin.reset_mock()
            with self.assertRaisesRegex(owner.DenboxError, "grant_id must contain only letters"):
                await owner.action_maintenance_apply(
                    {
                        "operation": "write_config",
                        "path": str(self.home / "service.conf"),
                        "content": "a=3",
                        "mode": 0o640,
                        "approved": True,
                        "grant_id": "../bad",
                    }
                )
            admin.assert_not_awaited()

        self.set_policy(
            """
schema_version: 1
approval_modes:
  maintenance_apply: deny
"""
        )
        with patch.object(owner, "admin_request", AsyncMock(side_effect=AssertionError("broker called"))):
            with self.assertRaisesRegex(owner.DenboxError, "maintenance_apply is denied by workstation policy"):
                await owner.action_maintenance_apply(
                    {
                        "operation": "write_config",
                        "path": str(self.home / "service.conf"),
                        "content": "a=1",
                        "mode": 0o640,
                        "approved": True,
                    }
                )
        self.set_policy(
            """
schema_version: 1
approval_modes:
  maintenance_apply: grant
"""
        )
        with patch.object(owner, "admin_request", AsyncMock(side_effect=AssertionError("broker called"))):
            with self.assertRaisesRegex(owner.DenboxError, "root-minted grant_id is required"):
                await owner.action_maintenance_apply(
                    {
                        "operation": "write_config",
                        "path": str(self.home / "service.conf"),
                        "content": "a=1",
                        "mode": 0o640,
                        "approved": True,
                    }
                )
        admin = AsyncMock(return_value={"ok": True, "applied": True})
        with patch.object(owner, "admin_request", admin):
            await owner.action_maintenance_apply(
                {
                    "operation": "write_config",
                    "path": str(self.home / "service.conf"),
                    "content": "a=1",
                    "mode": 0o640,
                    "approved": True,
                    "grant_id": "grant-xyz",
                }
            )
        self.assertEqual(admin.await_args.args[0]["grant_id"], "grant-xyz")

    async def test_maintenance_apply_durable_job_keeps_grant_id_and_approval_record(self) -> None:
        self.set_policy(
            """
schema_version: 1
approval_modes:
  maintenance_apply: grant
"""
        )
        queued = AsyncMock(return_value={"job_id": "job-grant", "status": "running"})
        with patch.object(owner, "start_durable_action_job", queued):
            await owner.action_maintenance_apply(
                {
                    "operation": "service_action",
                    "service": "example.service",
                    "verb": "restart",
                    "approved": True,
                    "grant_id": "grant-durable",
                }
            )
        request = queued.await_args.kwargs["request"]
        self.assertEqual(request["grant_id"], "grant-durable")
        record = request["_approval_record"]
        self.assertEqual(record["mode"], "grant")
        self.assertTrue(record["grant_forwarded"])
        self.assertFalse(record["owner_verified"])
        self.assertEqual(record["enforcement"], "root-broker")

        admin = AsyncMock(return_value={"ok": True, "applied": True})
        with patch.object(owner, "admin_request", admin):
            await owner.execute_maintenance_apply(
                {
                    "operation": "write_config",
                    "path": str(self.home / "worker.conf"),
                    "content": "b=2",
                    "mode": 0o640,
                    "approved": True,
                    "grant_id": "grant-durable",
                    "_approval_record": record,
                }
            )
        self.assertEqual(admin.await_args.args[0]["grant_id"], "grant-durable")

    async def test_maintenance_inspect_forwards_grant_id_for_backup_verify(self) -> None:
        admin = AsyncMock(return_value={"ok": True, "verified": True})
        with (
            patch.object(owner, "admin_request", admin),
            patch.object(owner, "RUNTIME_BUILD_COMMIT", "a" * 40),
        ):
            await owner.action_maintenance_inspect(
                {"operation": "backup_verify", "grant_id": "grant-inspect"}
            )
        self.assertEqual(
            admin.await_args.args[0],
            {
                "action": "backup_verify",
                "grant_id": "grant-inspect",
                "running_build": "a" * 40,
            },
        )
        admin.reset_mock()
        with patch.object(owner, "admin_request", admin):
            await owner.action_maintenance_inspect(
                {"operation": "overview", "grant_id": "stray-grant"}
            )
        self.assertEqual(admin.await_args.args[0], {"action": "overview"})


class OverviewAndShellTests(OwnerWave2Base):
    async def test_action_overview_exposes_policy_and_grants_truthfully(self) -> None:
        self.set_policy(
            """
schema_version: 1
mode: workstation
approval_modes:
  export_private: deny
"""
        )
        project_state = {
            "slug": "demo",
            "name": "Demo",
            "status": "active",
            "priority": 1,
            "path": str(self.project_dir),
            "summary": "demo project",
            "repositories": {},
        }
        with (
            patch.object(owner, "project_overview", AsyncMock(return_value=project_state)),
            patch.object(owner, "writer_lease_records", return_value=[]),
            patch.object(owner, "runtime_build_identity", return_value={"commit": "a" * 40}),
            patch.object(
                owner,
                "runtime_process_inventory",
                AsyncMock(return_value={"warnings": [], "processes": []}),
            ),
            patch.object(owner, "tmux_sessions", AsyncMock(return_value=set())),
            patch.object(owner, "terminal_list", AsyncMock(return_value=[])),
            patch.object(owner, "jobs_list", AsyncMock(return_value=[])),
            patch.object(
                owner,
                "execute",
                AsyncMock(return_value={"exit_code": 0, "stdout": "LoadState=loaded\n", "stderr": ""}),
            ),
            patch.object(owner, "admin_request", AsyncMock(return_value={"ok": True})),
            patch.object(owner, "host_health_from_admin", return_value={"status": "ok"}),
            patch.object(owner, "recent_operation_health", return_value={"status": "ok"}),
            patch.object(owner, "_overview_capabilities", AsyncMock(return_value={"owner_daemon": "active"})),
        ):
            result = await owner.action_overview({})
        self.assertEqual(result["policy"]["mode"], "workstation")
        self.assertEqual(result["policy"]["approval_modes"]["export_private"], "deny")
        self.assertEqual(result["policy"]["approval_modes"]["maintenance_apply"], "guardrail")
        self.assertEqual(result["grants"], result["policy"]["grants"])
        self.assertFalse(result["grants"]["owner_verified"])
        self.assertIsNone(result["grants"]["mcp_mint_tool"])
        self.assertEqual(result["grants"]["broker_interface"]["grant_consumed_by"], "root-broker")
        self.assertTrue(result["policy"]["shell_boundary"]["inherits_owner_service_groups"])
        self.assertFalse(result["policy"]["shell_boundary"]["can_drop_supplementary_groups_without_cap_setgid"])
        self.assertEqual(result["registry_path"], str(self.registry_path))

    async def test_shell_exec_reports_honest_privacy_boundary(self) -> None:
        result_payload = {
            "exit_code": 0,
            "stdout": "ok\n",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
            "timed_out": False,
            "descendant_cleanup": {"complete": True},
        }
        with (
            patch.object(owner, "enforce_writer_lease", return_value=None),
            patch.object(owner, "execute", AsyncMock(return_value=result_payload)),
        ):
            result = await owner.action_shell_exec({"argv": ["/bin/echo", "ok"]})
        boundary = result["privacy_boundary"]
        self.assertEqual(boundary["enforcement"], "structured_tools_only")
        self.assertTrue(boundary["shell_runs_as_owner"])
        self.assertFalse(boundary["local_only_enforced_for_shell"])
        self.assertFalse(boundary["secret_paths_enforced_for_shell"])
        self.assertTrue(boundary["inherits_owner_service_groups"])
        self.assertFalse(boundary["can_drop_supplementary_groups_without_cap_setgid"])
        self.assertIn("CAP_SETGID", boundary["note"])
        self.assertIn("same-UID", boundary["note"])
        self.assertIn("not authorization", boundary["note"])
        self.assertTrue(boundary["same_uid_shells_can_reach_broker_socket"])
        self.assertFalse(boundary["broker_socket_group_is_authorization"])
        self.assertEqual(boundary["broker_privileged_default"], "root-minted-grant")
        self.assertNotIn("private", json.dumps(boundary))

    async def test_project_overview_and_git_inspect_do_not_block_event_loop(self) -> None:
        repository_dir = self.project_dir / "repo"
        repository_dir.mkdir()
        overview_registry = {
            "schema_version": 1,
            "projects": {
                "demo": {
                    "path": str(self.project_dir),
                    "repositories": {
                        "repo": {"path": str(repository_dir), "writable": True},
                    },
                }
            },
        }
        self.write_registry(overview_registry)
        self.registry = overview_registry
        calls: list[str] = []

        def slow_git_state(path: Path) -> dict:
            calls.append(str(path))
            time.sleep(0.2)
            return {"available": True, "clean": True}

        def slow_discovery(project: dict) -> list:
            time.sleep(0.2)
            return []

        with (
            patch.object(owner, "git_state", slow_git_state),
            patch.object(owner, "discover_git_repositories", slow_discovery),
        ):
            started = time.perf_counter()
            overview = await owner.project_overview("demo", self.registry)
            elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 0.55)
        self.assertEqual(calls, [str(repository_dir)])
        self.assertTrue(overview["repositories"]["repo"]["git"]["available"])
        self.assertEqual(overview["unregistered_repositories"], [])

        context = {
            "effective_path": repository_dir,
            "registered_path": repository_dir,
            "git_common_dir": repository_dir / ".git",
        }
        ticks = 0

        with (
            patch.object(owner, "registered_git_context", AsyncMock(return_value=context)),
            patch.object(owner, "git_state", slow_git_state),
        ):
            ticker_done = False

            async def ticker() -> None:
                nonlocal ticks
                while not ticker_done:
                    ticks += 1
                    await asyncio.sleep(0.02)

            task = asyncio.create_task(ticker())
            started = time.perf_counter()
            result = await owner.action_git_inspect(
                {"project": "demo", "repository": "repo", "operation": "status"}
            )
            elapsed = time.perf_counter() - started
            ticker_done = True
            await task
        self.assertTrue(result["git"]["available"])
        self.assertGreater(ticks, 2)
        self.assertLess(elapsed, 0.9)


class CapabilityHealthTests(OwnerWave2Base):
    async def test_capability_health_async_runs_probes_concurrently_and_caches(self) -> None:
        calls: list[list[str]] = []

        async def fake_probe(argv: list[str], **_: object) -> dict:
            calls.append(list(argv))
            name = argv[0]
            if name.endswith("systemctl"):
                stdout = "enabled\n" if argv[1] == "is-enabled" else "active\n"
                return {"exit_code": 0, "stdout": stdout, "stderr": "", "timed_out": False, "error": None}
            if "pen-safe" in name:
                return {"exit_code": 0, "stdout": "Active\n", "stderr": "", "timed_out": False, "error": None}
            if name.endswith("opencodex"):
                stdout = "1.2.3\n" if "--version" in argv else '{"ok": true}'
                return {"exit_code": 0, "stdout": stdout, "stderr": "", "timed_out": False, "error": None}
            return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False, "error": None}

        with (
            patch.object(owner.process_runtime, "run_probe", AsyncMock(side_effect=fake_probe)),
            patch.object(owner.desktop_commander, "health", return_value={"healthy": True}),
            patch.object(owner.shutil, "which", side_effect=lambda name, path=None: f"/usr/bin/{name}"),
            patch.object(owner, "ORACLE_BINARY", self.home / "bin" / "oracle"),
            patch.object(owner, "ORACLE_AGENT_RUNNER", self.home / "bin" / "oracle-runner"),
        ):
            first = await owner.capability_health_async()
            count_after_first = len(calls)
            second = await owner.capability_health_async()
            self.assertEqual(len(calls), count_after_first)
            third = await owner.capability_health_async(use_cache=False)
            self.assertGreater(len(calls), count_after_first)
        self.assertEqual(first, second)
        self.assertEqual(third["boot_target"]["active"], "active")
        self.assertEqual(first["pencil"]["status"], "healthy")
        self.assertTrue(first["opencodex"]["healthy"])
        self.assertEqual(first["opencodex"]["version"], "1.2.3")
        self.assertEqual(first["codex"]["agent_modes"]["recommended"], "workspace-write")
        self.assertEqual(first["owner_daemon"], "active")


class RegistryAndOperationStoreIntegrationTests(OwnerWave2Base):
    def test_registry_wrappers_use_current_path_and_stat_cache(self) -> None:
        other_registry = self.home / "other.yaml"
        other_registry.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "projects": {
                        "other": {"path": str(self.projects / "other")}
                    },
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(set(owner.load_registry()["projects"]), {"demo"})
        with patch.object(owner, "REGISTRY_PATH", other_registry):
            self.assertEqual(set(owner.load_registry()["projects"]), {"other"})
        expected = hashlib.sha256(self.registry_path.read_bytes()).hexdigest()
        self.assertEqual(owner.registry_sha256(), expected)
        self.registry_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "projects": {
                        "demo": {"path": str(self.project_dir)},
                        "other": {"path": str(self.projects / "other")},
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        stat = self.registry_path.stat()
        os.utime(self.registry_path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000))
        self.assertEqual(owner.registry_sha256(), hashlib.sha256(self.registry_path.read_bytes()).hexdigest())
        self.assertEqual(set(owner.load_registry()["projects"]), {"demo", "other"})

    async def test_operation_list_uses_index_and_prune_preserves_recovery_and_running(self) -> None:
        now = datetime(2026, 6, 1, tzinfo=UTC)

        def add_op(op_id: str, state: str, age_days: int, **extra) -> None:
            directory = self.operations / op_id
            directory.mkdir(parents=True, exist_ok=True)
            stamp = (now - timedelta(days=age_days)).isoformat()
            owner.atomic_write_json(
                directory / "metadata.json",
                {
                    "operation_id": op_id,
                    "action": "shell_exec",
                    "state": state,
                    "accepted_at": stamp,
                    "updated_at": stamp,
                    "started_at": stamp,
                    **extra,
                },
            )

        add_op("olddone", "completed", 90)
        add_op("oldrecovery", "failed", 90, recovery_required=True)
        add_op("oldrunning", "running", 90)
        add_op("recentdone", "completed", 2)
        (self.idempotency / "olddone.json").write_text(
            json.dumps({"idempotency_key": "k", "operation_id": "olddone", "request_sha256": "x"}),
            encoding="utf-8",
        )
        listed = await owner.action_operation_status({"operation": "list", "limit": 10})
        self.assertEqual(
            {item["operation_id"] for item in listed["operations"]},
            {"olddone", "oldrecovery", "oldrunning", "recentdone"},
        )
        pruned = owner.prune_operations(now=now, retention_days=30, max_entries=2000)
        self.assertEqual(pruned["removed_operations"], 1)
        self.assertEqual(pruned["removed_idempotency_keys"], 1)
        self.assertFalse((self.operations / "olddone").exists())
        self.assertFalse((self.idempotency / "olddone.json").exists())
        self.assertTrue((self.operations / "oldrecovery").exists())
        self.assertTrue((self.operations / "oldrunning").exists())
        self.assertTrue((self.operations / "recentdone").exists())
        relisted = await owner.action_operation_status({"operation": "list", "limit": 10})
        self.assertEqual(
            {item["operation_id"] for item in relisted["operations"]},
            {"oldrecovery", "oldrunning", "recentdone"},
        )
        self.assertTrue((self.operations / operation_store.INDEX_BASE_NAME).is_file())

    async def test_begin_operation_idempotency_lock_and_cache_visible_in_list(self) -> None:
        directory, metadata, replayed = owner.begin_operation(
            {"action": "shell_exec", "argv": ["/bin/true"], "idempotency_key": "wave2-key"}
        )
        self.assertFalse(replayed)
        listed = await owner.action_operation_status({"operation": "list", "limit": 10})
        self.assertEqual([item["operation_id"] for item in listed["operations"]], [metadata["operation_id"]])
        updated = owner.update_operation(directory, metadata, "completed", result_summary={"grant_id": "grant-1"})
        listed_after = await owner.action_operation_status({"operation": "list", "limit": 10})
        self.assertEqual(listed_after["operations"][0]["state"], "completed")
        self.assertEqual(listed_after["operations"][0]["result_summary"], {"grant_id": "grant-1"})
        replay_dir, replay_metadata, replayed = owner.begin_operation(
            {"action": "shell_exec", "argv": ["/bin/true"], "idempotency_key": "wave2-key"}
        )
        self.assertTrue(replayed)
        self.assertEqual(replay_metadata["operation_id"], updated["operation_id"])
        with self.assertRaisesRegex(owner.DenboxError, "idempotency_key was already used for a different request"):
            owner.begin_operation(
                {"action": "shell_exec", "argv": ["/bin/false"], "idempotency_key": "wave2-key"}
            )
        self.assertTrue((self.locks / f"operation-{hashlib.sha256(b'wave2-key').hexdigest()[:32]}.lock").exists())

    def test_maybe_prune_operations_is_throttled(self) -> None:
        with patch.object(owner, "prune_operations", return_value={"removed_operations": 0}) as prune:
            first = owner.maybe_prune_operations()
            second = owner.maybe_prune_operations()
        self.assertEqual(first, {"removed_operations": 0})
        self.assertIsNone(second)
        prune.assert_called_once()


if __name__ == "__main__":
    unittest.main()
