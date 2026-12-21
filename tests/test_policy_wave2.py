from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from denbox_v3 import policy


def write_policy(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class PolicyLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.original_home = policy.HOME
        policy.HOME = self.home
        self.addCleanup(setattr, policy, "HOME", self.original_home)

    def test_absent_policy_uses_workstation_defaults(self) -> None:
        missing = self.root / "missing.yaml"
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(missing)}):
            snapshot = policy.load_policy()
        self.assertEqual(snapshot["mode"], "workstation")
        self.assertEqual(snapshot["source"], "builtin-defaults")
        self.assertEqual(snapshot["privacy"]["default"], "normal")
        self.assertIsNone(snapshot["trusted_root_owned"])
        self.assertEqual(len(snapshot["sha256"]), 64)
        self.assertEqual(policy.approval_mode("export_private"), "guardrail")
        self.assertEqual(policy.approval_mode("maintenance_apply"), "guardrail")

    def test_valid_policy_loads_hashes_and_reloads_on_change(self) -> None:
        path = self.root / "policy.yaml"
        write_policy(
            path,
            """
schema_version: 1
mode: managed
approval_modes:
  export_private: deny
  maintenance_apply: grant
privacy:
  default: normal
  local_only_paths:
    - "private/**"
  secret_paths_extra:
    - "*.vault"
  projects:
    demo:
      privacy_floor: private
      local_only_paths:
        - "designs/local/**"
""",
        )
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(path)}):
            first = policy.load_policy()
            self.assertEqual(first["mode"], "managed")
            self.assertEqual(first["approval_modes"]["export_private"], "deny")
            self.assertEqual(first["privacy"]["projects"]["demo"]["privacy_floor"], "private")
            self.assertTrue(first["trusted_root_owned"])
            self.assertEqual(
                first["sha256"],
                __import__("hashlib").sha256(path.read_bytes()).hexdigest(),
            )
            write_policy(path, "schema_version: 1\nmode: workstation\n")
            os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 10_000_000))
            second = policy.load_policy()
        self.assertEqual(second["mode"], "workstation")
        self.assertNotEqual(first["sha256"], second["sha256"])

    def test_invalid_policies_fail_closed(self) -> None:
        cases = {
            "unknown top-level key": "schema_version: 1\nsurprise: true\n",
            "wrong schema": "schema_version: 2\n",
            "bad mode": "schema_version: 1\nmode: open\n",
            "unknown approval action": "schema_version: 1\napproval_modes:\n  make_coffee: deny\n",
            "bad approval mode": "schema_version: 1\napproval_modes:\n  export_private: maybe\n",
            "bad privacy default": "schema_version: 1\nprivacy:\n  default: secret\n",
            "bad project floor": "schema_version: 1\nprivacy:\n  projects:\n    demo:\n      privacy_floor: top-secret\n",
            "unknown project key": "schema_version: 1\nprivacy:\n  projects:\n    demo:\n      extra: true\n",
            "bad pattern": "schema_version: 1\nprivacy:\n  local_only_paths:\n    - 7\n",
        }
        for label, text in cases.items():
            path = self.root / f"{label.replace(' ', '-')}.yaml"
            write_policy(path, text)
            with self.subTest(label=label), patch.dict(
                os.environ, {policy.POLICY_PATH_ENV: str(path)}
            ):
                with self.assertRaises(policy.DenboxError):
                    policy.load_policy()

    def test_policy_symlink_is_rejected(self) -> None:
        target = self.root / "real.yaml"
        write_policy(target, "schema_version: 1\n")
        link = self.root / "link.yaml"
        link.symlink_to(target)
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(link)}):
            with self.assertRaisesRegex(policy.DenboxError, "symlink"):
                policy.load_policy()

    def test_default_path_requires_root_ownership(self) -> None:
        path = self.root / "etc-policy.yaml"
        write_policy(path, "schema_version: 1\n")
        with (
            patch.dict(os.environ, {}, clear=False),
            patch.object(policy, "DEFAULT_POLICY_PATH", path),
            patch.dict(os.environ, {policy.POLICY_PATH_ENV: ""}),
        ):
            with self.assertRaisesRegex(policy.DenboxError, "root-owned"):
                policy.load_policy()


class PrivacyClassificationTests(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.home = self.root / "home"
        self.project = self.home / "Projects" / "demo"
        self.project.mkdir(parents=True)
        self.original_home = policy.HOME
        policy.HOME = self.home
        self.addCleanup(setattr, policy, "HOME", self.original_home)
        self.registry = {
            "projects": {
                "demo": {"path": str(self.project)},
            }
        }
        self.policy_path = self.root / "policy.yaml"
        write_policy(
            self.policy_path,
            """
schema_version: 1
privacy:
  default: normal
  local_only_paths:
    - "vault/**"
  secret_paths_extra:
    - "*.vault"
  projects:
    demo:
      privacy_floor: private
      local_only_paths:
        - "designs/local/**"
""",
        )
        self.addCleanup(
            lambda: os.environ.pop(policy.POLICY_PATH_ENV, None)
        )

    def snapshot(self) -> dict:
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(self.policy_path)}):
            return policy.load_policy()

    def test_caller_hint_cannot_lower_policy_floor(self) -> None:
        snapshot = self.snapshot()
        target = self.project / "src" / "app.py"
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(self.policy_path)}):
            level, source = policy.effective_privacy(
                target, "normal", registry=self.registry, policy=snapshot
            )
            default_level, default_source = policy.effective_privacy(
                target, None, registry=self.registry, policy=snapshot
            )
            raised_level, raised_source = policy.effective_privacy(
                target, "rights-controlled", registry=self.registry, policy=snapshot
            )
        self.assertEqual((level, source), ("private", "policy"))
        self.assertEqual((default_level, default_source), ("private", "policy"))
        self.assertEqual((raised_level, raised_source), ("rights-controlled", "caller"))

    def test_local_only_patterns_and_floor_override_hints(self) -> None:
        snapshot = self.snapshot()
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(self.policy_path)}):
            local_design = self.project / "designs" / "local" / "card.pen"
            vault_file = self.home / "vault" / "notes.txt"
            level, source = policy.effective_privacy(
                local_design, "normal", registry=self.registry, policy=snapshot
            )
            self.assertEqual((level, source), ("local-only", "policy"))
            self.assertTrue(
                policy.is_local_only_path(
                    vault_file, registry=self.registry, policy=snapshot
                )
            )
            matcher = policy.restricted_matcher(policy=snapshot, registry=self.registry)
            self.assertTrue(matcher(local_design))
            self.assertTrue(matcher(vault_file))
            self.assertFalse(matcher(self.project / "src" / "app.py"))

    def test_secret_extra_patterns_are_detected(self) -> None:
        snapshot = self.snapshot()
        secret = self.project / "prod.vault"
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(self.policy_path)}):
            self.assertTrue(policy.is_secret_path(secret, policy=snapshot))
            self.assertTrue(policy.is_secret_path(self.project / ".env", policy=snapshot))
            self.assertFalse(policy.is_secret_path(self.project / "app.py", policy=snapshot))

    def test_invalid_privacy_hint_is_rejected(self) -> None:
        with self.assertRaisesRegex(policy.DenboxError, "privacy must be one of"):
            policy.effective_privacy(self.project / "app.py", "secret")

    def test_default_local_only_marks_every_path(self) -> None:
        path = self.root / "default-local-policy.yaml"
        write_policy(path, "schema_version: 1\nprivacy:\n  default: local-only\n")
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(path)}):
            snapshot = policy.load_policy()
            level, source = policy.effective_privacy(
                self.home / "anything.txt", "normal", registry=self.registry, policy=snapshot
            )
            matcher = policy.restricted_matcher(policy=snapshot, registry=self.registry)
        self.assertEqual((level, source), ("local-only", "policy"))
        self.assertTrue(matcher(self.home / "anything.txt"))
        self.assertTrue(policy.is_local_only_path(self.home / "anything.txt", policy=snapshot))

    def test_project_floor_local_only_marks_whole_project(self) -> None:
        path = self.root / "floor-policy.yaml"
        write_policy(
            path,
            """
schema_version: 1
privacy:
  projects:
    demo:
      privacy_floor: local-only
""",
        )
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(path)}):
            snapshot = policy.load_policy()
            level, source = policy.effective_privacy(
                self.project / "anything.txt",
                None,
                registry=self.registry,
                policy=snapshot,
            )
            matcher = policy.restricted_matcher(policy=snapshot, registry=self.registry)
        self.assertEqual((level, source), ("local-only", "policy"))
        self.assertTrue(matcher(self.project / "nested" / "file.txt"))
        self.assertFalse(matcher(self.home / "outside.txt"))


class ApprovalModeTests(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)

    def managed_policy(self, text: str) -> dict:
        path = self.root / "approval-policy.yaml"
        write_policy(path, text)
        with patch.dict(os.environ, {policy.POLICY_PATH_ENV: str(path)}):
            return policy.load_policy()

    def test_workstation_defaults_and_explicit_override(self) -> None:
        snapshot = self.managed_policy(
            "schema_version: 1\napproval_modes:\n  export_private: deny\n  git_push: grant\n"
        )
        self.assertEqual(policy.approval_mode("maintenance_apply", policy=snapshot), "guardrail")
        self.assertEqual(policy.approval_mode("export_private", policy=snapshot), "deny")
        self.assertEqual(policy.approval_mode("git_push", policy=snapshot), "grant")
        with self.assertRaisesRegex(policy.DenboxError, "unknown policy approval action"):
            policy.approval_mode("make_coffee", policy=snapshot)

    def test_managed_mode_reads_validated_registry_rules(self) -> None:
        snapshot = self.managed_policy("schema_version: 1\nmode: managed\n")
        registry = {
            "approval_defaults": {
                "remote_push": "explicit",
                "public_deploy": "explicit",
                "unknown_rule": "surprise",
            },
            "projects": {
                "demo": {
                    "approvals": {
                        "service_install": "routine",
                    }
                }
            },
        }
        self.assertEqual(
            policy.approval_mode("maintenance_apply", project="demo", registry=registry, policy=snapshot),
            "guardrail",
        )
        self.assertEqual(
            policy.approval_mode("maintenance_apply", project="other", registry=registry, policy=snapshot),
            "grant",
        )
        self.assertEqual(
            policy.approval_mode("git_push", registry=registry, policy=snapshot),
            "grant",
        )
        self.assertEqual(
            policy.approval_mode("export_private", registry=registry, policy=snapshot),
            "deny",
        )
        conflicting = {
            "projects": {
                "demo": {
                    "approvals": {
                        "service_install": "routine",
                        "transport_switch": "explicit",
                    }
                },
                "broken": {
                    "approvals": {"deploy": "not-a-mode"}
                },
            }
        }
        self.assertEqual(
            policy.approval_mode("maintenance_apply", project="demo", registry=conflicting, policy=snapshot),
            "grant",
        )
        self.assertEqual(
            policy.approval_mode("maintenance_apply", project="broken", registry=conflicting, policy=snapshot),
            "deny",
        )
        rules = policy.registry_approval_rules(registry)
        self.assertTrue(any("unknown_rule" in error for error in rules["errors"]))
        self.assertEqual(rules["defaults"]["remote_push"]["mapped_action"], "git_push")
        self.assertEqual(rules["defaults"]["remote_push"]["mapped_mode"], "grant")

    def test_invalid_registry_rule_fails_closed_in_managed_mode(self) -> None:
        snapshot = self.managed_policy("schema_version: 1\nmode: managed\n")
        registry = {"approval_defaults": {"remote_push": "super-approved"}}
        self.assertEqual(
            policy.approval_mode("git_push", registry=registry, policy=snapshot),
            "deny",
        )

    def test_public_snapshot_describes_broker_grants_truthfully(self) -> None:
        snapshot = self.managed_policy("schema_version: 1\n")
        public = policy.public_snapshot({"projects": {}}, policy=snapshot)
        self.assertEqual(public["mode"], "workstation")
        self.assertFalse(public["grants"]["owner_verified"])
        self.assertIsNone(public["grants"]["mcp_mint_tool"])
        self.assertIn("root-broker", public["grants"]["broker_interface"]["grant_consumed_by"])
        self.assertNotIn("grant_check", public["grants"])
        self.assertNotIn("grant_consume", public["grants"])
        self.assertFalse(public["shell_boundary"]["local_only_enforced_for_shell"])
        self.assertTrue(public["shell_boundary"]["inherits_owner_service_groups"])
        self.assertFalse(public["shell_boundary"]["can_drop_supplementary_groups_without_cap_setgid"])

    def test_grant_id_validation_and_no_mint_helpers(self) -> None:
        self.assertEqual(policy.validate_grant_id("grant-abc.1"), "grant-abc.1")
        for invalid in (None, "", "../etc", "-leading", "has space", "x" * 90):
            with self.assertRaises(policy.DenboxError):
                policy.validate_grant_id(invalid)
        self.assertFalse(hasattr(policy, "grant_broker_request"))
        self.assertFalse(hasattr(policy, "interpret_grant_response"))


if __name__ == "__main__":
    unittest.main()
