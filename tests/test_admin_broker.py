from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / "src" / "denbox_v3" / "admin_broker.py"
SPEC = importlib.util.spec_from_file_location("denbox_v3_admin_broker", MODULE_PATH)
assert SPEC and SPEC.loader
admin_broker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(admin_broker)


@contextmanager
def explicit_allow_policy(root: Path):
    policy_path = root / "broker-policy.json"
    policy_path.write_text(
        json.dumps({"schema_version": 1, "actions": {"backup_verify": "allow"}}),
        encoding="utf-8",
    )
    os.chmod(policy_path, 0o644)
    with (
        patch.object(admin_broker.broker_policy, "POLICY_PATH", policy_path),
        patch.object(admin_broker.broker_policy, "TRUSTED_UID", os.getuid()),
    ):
        yield


class AdminBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def test_audit_tail_returns_recent_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            original = admin_broker.AUDIT
            audit = Path(directory) / "audit.jsonl"
            audit.write_text("first\nsecond\nthird\n", encoding="utf-8")
            admin_broker.AUDIT = audit
            try:
                result = await admin_broker.dispatch({"action": "audit_tail", "lines": 2})
            finally:
                admin_broker.AUDIT = original

        self.assertTrue(result["ok"])
        self.assertEqual(result["records"], ["second", "third"])

    async def test_audit_tail_rejects_invalid_bounds(self) -> None:
        with self.assertRaises(admin_broker.RequestError):
            await admin_broker.dispatch({"action": "audit_tail", "lines": 0})

    async def test_backup_verify_rehashes_bundle_ledger_and_running_head(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = root / "repo"
            backup_root = root / "backups"
            backup = backup_root / "daily" / "20260819T000000Z"
            status_path = root / "state" / "latest.json"
            verification_path = root / "state" / "verification.json"
            audit_path = root / "audit.jsonl"
            repository.mkdir()
            backup.mkdir(parents=True)
            env = {
                **os.environ,
                "HOME": str(root),
                "GIT_AUTHOR_NAME": "Denbox Test",
                "GIT_AUTHOR_EMAIL": "denbox@example.invalid",
                "GIT_COMMITTER_NAME": "Denbox Test",
                "GIT_COMMITTER_EMAIL": "denbox@example.invalid",
            }
            subprocess.run(["git", "-C", str(repository), "init"], check=True, capture_output=True, env=env)
            (repository / "README.md").write_text("backup test\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repository), "add", "README.md"], check=True, env=env)
            subprocess.run(["git", "-C", str(repository), "commit", "-m", "base"], check=True, capture_output=True, env=env)
            head = subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.strip()
            bundle = backup / "denbox-all-refs.bundle"
            subprocess.run(
                ["git", "-C", str(repository), "bundle", "create", str(bundle), "--all"],
                check=True,
                capture_output=True,
                env=env,
            )
            note = backup / "git-status.txt"
            note.write_text("## main\n", encoding="utf-8")
            ledger = backup / "SHA256SUMS"
            ledger.write_text(
                f"{admin_broker.digest(note)}  ./git-status.txt\n"
                f"{admin_broker.digest(bundle)}  ./denbox-all-refs.bundle\n",
                encoding="utf-8",
            )
            status_path.parent.mkdir(parents=True)
            status_path.write_text(
                json.dumps(
                    {
                        "status": "completed",
                        "created_at": "20260819T000000Z",
                        "backup_path": str(backup),
                        "git_head": head,
                        "bundle_sha256": admin_broker.digest(bundle),
                        "checksum_ledger_sha256": admin_broker.digest(ledger),
                    }
                ),
                encoding="utf-8",
            )
            originals = (
                admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                admin_broker.CONTROL_PLANE_REPOSITORY,
                admin_broker.AUDIT,
            )
            (
                admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                admin_broker.CONTROL_PLANE_REPOSITORY,
                admin_broker.AUDIT,
            ) = (backup_root, status_path, verification_path, repository, audit_path)
            try:
                with explicit_allow_policy(root):
                    result = await admin_broker.dispatch({"action": "backup_verify", "running_build": head})
            finally:
                (
                    admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                    admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                    admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                    admin_broker.CONTROL_PLANE_REPOSITORY,
                    admin_broker.AUDIT,
                ) = originals
            verification_exists = verification_path.is_file()

        self.assertTrue(result["ok"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["status"], "verified_current")
        self.assertTrue(result["bundle_hash_matches"])
        self.assertTrue(result["checksum_ledger_hash_matches"])
        self.assertTrue(result["checksum_entries_match"])
        self.assertTrue(result["bundle_valid"])
        self.assertTrue(result["head_matches_running"])
        self.assertEqual(result["backup_head"], head)
        self.assertTrue(verification_exists)

    async def test_backup_verify_distinguishes_integrity_only_and_stale_heads(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = root / "repo"
            backup_root = root / "backups"
            backup = backup_root / "daily" / "stamp"
            status_path = root / "latest.json"
            verification_path = root / "verification.json"
            audit_path = root / "audit.jsonl"
            repository.mkdir()
            backup.mkdir(parents=True)
            env = {
                **os.environ,
                "HOME": str(root),
                "GIT_AUTHOR_NAME": "Denbox Test",
                "GIT_AUTHOR_EMAIL": "denbox@example.invalid",
                "GIT_COMMITTER_NAME": "Denbox Test",
                "GIT_COMMITTER_EMAIL": "denbox@example.invalid",
            }
            subprocess.run(["git", "-C", str(repository), "init"], check=True, capture_output=True, env=env)
            (repository / "file.txt").write_text("value\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repository), "add", "file.txt"], check=True, env=env)
            subprocess.run(["git", "-C", str(repository), "commit", "-m", "base"], check=True, capture_output=True, env=env)
            head = subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.strip()
            bundle = backup / "denbox-all-refs.bundle"
            subprocess.run(
                ["git", "-C", str(repository), "bundle", "create", str(bundle), "--all"],
                check=True,
                capture_output=True,
                env=env,
            )
            ledger = backup / "SHA256SUMS"
            ledger.write_text(
                f"{admin_broker.digest(bundle)}  ./denbox-all-refs.bundle\n",
                encoding="utf-8",
            )
            status_path.write_text(
                json.dumps(
                    {
                        "status": "completed",
                        "backup_path": str(backup),
                        "git_head": head,
                        "bundle_sha256": admin_broker.digest(bundle),
                        "checksum_ledger_sha256": admin_broker.digest(ledger),
                    }
                ),
                encoding="utf-8",
            )
            originals = (
                admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                admin_broker.CONTROL_PLANE_REPOSITORY,
                admin_broker.AUDIT,
            )
            (
                admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                admin_broker.CONTROL_PLANE_REPOSITORY,
                admin_broker.AUDIT,
            ) = (backup_root, status_path, verification_path, repository, audit_path)
            try:
                with explicit_allow_policy(root):
                    integrity_only = await admin_broker.dispatch({"action": "backup_verify"})
                    stale = await admin_broker.dispatch(
                        {"action": "backup_verify", "running_build": "f" * 40}
                    )
            finally:
                (
                    admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                    admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                    admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                    admin_broker.CONTROL_PLANE_REPOSITORY,
                    admin_broker.AUDIT,
                ) = originals

        self.assertTrue(integrity_only["verified"])
        self.assertEqual(integrity_only["status"], "verified_integrity")
        self.assertFalse(integrity_only["head_comparison_available"])
        self.assertTrue(stale["verified"])
        self.assertEqual(stale["status"], "verified_stale")
        self.assertTrue(stale["head_comparison_available"])
        self.assertFalse(stale["head_matches_running"])

    async def test_backup_verify_reports_hash_mismatch_without_hiding_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            backup_root = root / "backups"
            backup = backup_root / "daily" / "stamp"
            backup.mkdir(parents=True)
            repository = root / "repo"
            repository.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Denbox Test",
                "GIT_AUTHOR_EMAIL": "denbox@example.invalid",
                "GIT_COMMITTER_NAME": "Denbox Test",
                "GIT_COMMITTER_EMAIL": "denbox@example.invalid",
            }
            subprocess.run(["git", "-C", str(repository), "init"], check=True, capture_output=True, env=env)
            (repository / "file.txt").write_text("value\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repository), "add", "file.txt"], check=True, env=env)
            subprocess.run(["git", "-C", str(repository), "commit", "-m", "base"], check=True, capture_output=True, env=env)
            head = subprocess.run(["git", "-C", str(repository), "rev-parse", "HEAD"], check=True, capture_output=True, text=True, env=env).stdout.strip()
            bundle = backup / "denbox-all-refs.bundle"
            subprocess.run(["git", "-C", str(repository), "bundle", "create", str(bundle), "--all"], check=True, capture_output=True, env=env)
            ledger = backup / "SHA256SUMS"
            ledger.write_text(f"{admin_broker.digest(bundle)}  ./denbox-all-refs.bundle\n", encoding="utf-8")
            status_path = root / "latest.json"
            status_path.write_text(
                json.dumps(
                    {
                        "status": "completed",
                        "backup_path": str(backup),
                        "git_head": head,
                        "bundle_sha256": "0" * 64,
                        "checksum_ledger_sha256": admin_broker.digest(ledger),
                    }
                ),
                encoding="utf-8",
            )
            verification_path = root / "verification.json"
            originals = (
                admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                admin_broker.CONTROL_PLANE_REPOSITORY,
                admin_broker.AUDIT,
            )
            (
                admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                admin_broker.CONTROL_PLANE_REPOSITORY,
                admin_broker.AUDIT,
            ) = (backup_root, status_path, verification_path, repository, root / "audit.jsonl")
            try:
                with explicit_allow_policy(root):
                    result = await admin_broker.dispatch({"action": "backup_verify", "running_build": head})
            finally:
                (
                    admin_broker.CONTROL_PLANE_BACKUP_ROOT,
                    admin_broker.CONTROL_PLANE_BACKUP_STATUS,
                    admin_broker.CONTROL_PLANE_BACKUP_VERIFICATION,
                    admin_broker.CONTROL_PLANE_REPOSITORY,
                    admin_broker.AUDIT,
                ) = originals
            verification_exists = verification_path.is_file()

        self.assertTrue(result["ok"])
        self.assertFalse(result["verified"])
        self.assertEqual(result["status"], "mismatch")
        self.assertFalse(result["bundle_hash_matches"])
        self.assertTrue(verification_exists)

    async def test_logs_apply_pattern_since_and_cursor_without_tail_skips(self) -> None:
        from unittest.mock import AsyncMock, patch

        calls: list[tuple[list[str], int, int]] = []

        async def fake_page(
            argv: list[str],
            *,
            limit: int,
            timeout: int = 60,
        ) -> dict[str, object]:
            calls.append((argv, limit, timeout))
            return {
                "ok": True,
                "exit_code": 0,
                "stdout": "2026-08-19T04:00:00+00:00 owner: matched\n",
                "stderr": "",
                "timed_out": False,
                "record_count": 1,
                "has_more": True,
                "first_cursor": "s=first-cursor",
                "next_cursor": "s=next-cursor",
            }

        with patch.object(admin_broker, "journal_json_page", AsyncMock(side_effect=fake_page)):
            result = await admin_broker.dispatch(
                {
                    "action": "logs",
                    "service": "denbox-v3-owner.service",
                    "lines": 50,
                    "pattern": "memory|max",
                    "case_sensitive": False,
                    "since": "2 hours ago",
                    "cursor": "s=prior-cursor",
                }
            )

        argv, limit, timeout = calls[0]
        self.assertEqual(timeout, 60)
        self.assertEqual(limit, 50)
        self.assertIn("--output=json", argv)
        self.assertIn("--grep", argv)
        self.assertEqual(argv[argv.index("--grep") + 1], "memory|max")
        self.assertEqual(argv[argv.index("--case-sensitive") + 1], "false")
        self.assertEqual(argv[argv.index("--since") + 1], "2 hours ago")
        self.assertEqual(argv[argv.index("--after-cursor") + 1], "s=prior-cursor")
        self.assertNotIn("-n", argv)
        self.assertEqual(result["next_cursor"], "s=next-cursor")
        self.assertEqual(result["page_mode"], "forward")
        self.assertTrue(result["lossless_forward"])
        self.assertFalse(result["tail_preserved"])
        self.assertEqual(result["pattern_applied"], "memory|max")
        self.assertFalse(result["case_sensitive_applied"])
        self.assertEqual(result["since_applied"], "2 hours ago")

    async def test_logs_initial_tail_requests_exact_latest_count(self) -> None:
        from unittest.mock import AsyncMock, patch

        calls: list[tuple[list[str], int]] = []

        async def fake_page(
            argv: list[str],
            *,
            limit: int,
            timeout: int = 60,
        ) -> dict[str, object]:
            calls.append((argv, limit))
            return {
                "ok": True,
                "exit_code": 0,
                "stdout": "latest\n",
                "stderr": "",
                "timed_out": False,
                "record_count": 1,
                "has_more": False,
                "first_cursor": "s=latest",
                "next_cursor": "s=latest",
            }

        with patch.object(
            admin_broker,
            "journal_json_page",
            AsyncMock(side_effect=fake_page),
        ):
            result = await admin_broker.dispatch(
                {
                    "action": "logs",
                    "service": "denbox-v3-owner.service",
                    "lines": 25,
                }
            )

        argv, limit = calls[0]
        self.assertEqual(limit, 25)
        self.assertEqual(argv[argv.index("-n") + 1], "25")
        self.assertNotIn("--after-cursor", argv)
        self.assertEqual(result["page_mode"], "tail")
        self.assertEqual(result["output_mode"], "tail")
        self.assertTrue(result["tail_preserved"])
        self.assertFalse(result["lossless_forward"])
        self.assertEqual(result["next_cursor"], "s=latest")

    async def test_logs_reject_control_characters_in_filters(self) -> None:
        with self.assertRaisesRegex(admin_broker.RequestError, "invalid log pattern"):
            await admin_broker.dispatch(
                {
                    "action": "logs",
                    "service": "denbox-v3-owner.service",
                    "pattern": "unsafe\npattern",
                }
            )

    async def test_firewall_inspection_is_read_only_and_reports_all_surfaces(self) -> None:
        from unittest.mock import AsyncMock, patch

        calls: list[list[str]] = []

        async def fake_command(
            argv: list[str],
            _timeout: int,
            **_kwargs: object,
        ) -> dict[str, object]:
            calls.append(argv)
            return {
                "exit_code": 0,
                "stdout": "verified\n",
                "stderr": "",
                "timed_out": False,
            }

        with patch.object(admin_broker, "command", AsyncMock(side_effect=fake_command)):
            result = await admin_broker.dispatch({"action": "firewall"})

        self.assertTrue(result["ok"])
        self.assertTrue(result["read_only"])
        self.assertEqual(result["status"], "verified")
        self.assertEqual(len(calls), 3)
        self.assertIn(["/usr/sbin/ufw", "status", "verbose"], calls)
        self.assertIn(["/usr/sbin/nft", "list", "ruleset"], calls)
        self.assertIn(["/usr/bin/ss", "-lntup"], calls)

    async def test_command_tail_mode_preserves_latest_output_and_size_receipt(self) -> None:
        payload_bytes = admin_broker.MAX_OUTPUT + 4096
        result = await admin_broker.command(
            [
                "/usr/bin/python3",
                "-c",
                (
                    "import sys; "
                    f"sys.stdout.buffer.write(b'A'*({payload_bytes}-6)+b'LATEST')"
                ),
            ],
            30,
            output_mode="tail",
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["stdout_truncated"])
        self.assertEqual(result["stdout_original_bytes"], payload_bytes)
        self.assertEqual(result["output_mode"], "tail")
        self.assertTrue(result["stdout"].endswith("LATEST"))
        self.assertEqual(len(result["stdout"].encode("utf-8")), admin_broker.MAX_OUTPUT)


if __name__ == "__main__":
    unittest.main()
