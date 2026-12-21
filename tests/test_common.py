from __future__ import annotations

import unittest
import importlib.util
from pathlib import Path
import socket

from denbox_v3 import common


WAIT_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "wait-for-gateway.py"
WAIT_SPEC = importlib.util.spec_from_file_location("denbox_wait_for_gateway", WAIT_SCRIPT)
assert WAIT_SPEC is not None and WAIT_SPEC.loader is not None
wait_for_gateway = importlib.util.module_from_spec(WAIT_SPEC)
WAIT_SPEC.loader.exec_module(wait_for_gateway)


class CommonTests(unittest.TestCase):
    def test_command_environment_exposes_the_user_service_runtime(self) -> None:
        from unittest.mock import patch

        with patch("denbox_v3.common.os.getuid", return_value=4242):
            env = common.command_environment()

        self.assertEqual(env["XDG_RUNTIME_DIR"], "/run/user/4242")
        self.assertEqual(
            env["DBUS_SESSION_BUS_ADDRESS"],
            "unix:path=/run/user/4242/bus",
        )

    def test_gateway_wait_helper_accepts_ready_loopback_listener(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        try:
            port = listener.getsockname()[1]
            self.assertTrue(wait_for_gateway.wait_for_gateway("127.0.0.1", port, 0.5))
        finally:
            listener.close()

    def test_load_registry_accepts_schema_version_one(self) -> None:
        tmp_path = Path(self.id().replace(".", "_"))
        registry = Path.cwd() / ".scratch" / tmp_path / "projects.yaml"
        registry.parent.mkdir(parents=True, exist_ok=True)
        registry.write_text(
            """
schema_version: 1
projects:
  demo:
    path: /home/owner/Projects/active/demo
""".strip()
            + "\n",
            encoding="utf-8",
        )
        payload = common.load_registry(registry)
        self.assertEqual(payload["projects"]["demo"]["path"], "/home/owner/Projects/active/demo")

    def test_sample_registry_routes_through_product_architecture_and_workspace_controls(self) -> None:
        registry = Path.cwd() / "config" / "projects.yaml"
        sample = common.load_registry(registry)["projects"]["sample"]

        self.assertEqual(
            sample["authority"][:4],
            [
                "sample-web/PRODUCT.md",
                "sample-web/ARCHITECTURE.md",
                "sample-web/CONTEXT.md",
                "sample-web/AGENTS.md",
            ],
        )
        self.assertEqual(
            sample["commands"]["workspace_check"],
            "cd sample-web && npm run workspace:check",
        )
        self.assertEqual(
            sample["commands"]["branch_audit"],
            "cd sample-web && npm run workspace:branches",
        )

    def test_get_project_explains_repository_name_confusion(self) -> None:
        registry = {
            "projects": {
                "sample": {
                    "path": "/home/owner/Projects/active/Sample",
                    "repositories": {
                        "sample-web": {"path": "/home/owner/Projects/active/Sample/sample-web"}
                    },
                }
            }
        }

        with self.assertRaisesRegex(
            common.DenboxError,
            "use project='sample' and repository='sample-web'",
        ):
            common.get_project("sample-web", registry)

    def test_get_project_suggests_close_registered_slug(self) -> None:
        registry = {
            "projects": {
                "denbox": {"path": "/home/owner/Projects/active/Denbox"},
            }
        }

        with self.assertRaisesRegex(common.DenboxError, "did you mean 'denbox'"):
            common.get_project("zenbx", registry)

    def test_resolve_owner_path_rejects_parent_traversal(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        home = root / "home" / "owner"
        home.mkdir(parents=True, exist_ok=True)
        original_home = common.HOME
        original_denied = common.DENIED_READ_PATHS
        common.HOME = home
        common.DENIED_READ_PATHS = ()
        try:
            with self.assertRaisesRegex(common.DenboxError, r"may not contain \.\."):
                common.resolve_owner_path("../escape", must_exist=False)
        finally:
            common.HOME = original_home
            common.DENIED_READ_PATHS = original_denied

    def test_resolve_owner_path_suggests_a_close_existing_worktree(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        home = root / "home" / "owner"
        worktrees = home / "Projects" / "worktrees"
        actual = worktrees / "sample-sample-m1-feature-20260816"
        actual.mkdir(parents=True, exist_ok=True)
        requested = worktrees / "sample-m1-feature-20260816"
        original_home = common.HOME
        original_denied = common.DENIED_READ_PATHS
        common.HOME = home
        common.DENIED_READ_PATHS = ()
        try:
            with self.assertRaisesRegex(
                common.DenboxError,
                rf"closest existing match: {actual}",
            ):
                common.resolve_owner_path(str(requested), must_exist=True, directory=True)
        finally:
            common.HOME = original_home
            common.DENIED_READ_PATHS = original_denied

    def test_resolve_owner_path_does_not_suggest_through_an_out_of_home_symlink(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        home = root / "home" / "owner"
        outside = root / "outside"
        outside.mkdir(parents=True, exist_ok=True)
        (outside / "private-project").mkdir(exist_ok=True)
        home.mkdir(parents=True, exist_ok=True)
        link = home / "external"
        if not link.exists():
            link.symlink_to(outside, target_is_directory=True)
        original_home = common.HOME
        original_denied = common.DENIED_READ_PATHS
        common.HOME = home
        common.DENIED_READ_PATHS = ()
        try:
            with self.assertRaisesRegex(common.DenboxError, r"^path does not exist$"):
                common.resolve_owner_path(
                    str(link / "private-projec"), must_exist=True, directory=True
                )
        finally:
            common.HOME = original_home
            common.DENIED_READ_PATHS = original_denied

    def test_resolve_owner_path_rejects_secret_like_paths(self) -> None:
        root = Path.cwd() / ".scratch" / self.id().replace(".", "_")
        home = root / "home" / "owner"
        secrets = home / ".ssh"
        secrets.mkdir(parents=True, exist_ok=True)
        key = secrets / "id_ed25519"
        key.write_text("secret", encoding="utf-8")
        original_home = common.HOME
        original_denied = common.DENIED_READ_PATHS
        common.HOME = home
        common.DENIED_READ_PATHS = (secrets,)
        try:
            with self.assertRaisesRegex(common.DenboxError, "secret-like paths are unavailable"):
                common.resolve_owner_path(str(key), must_exist=True, directory=False)
        finally:
            common.HOME = original_home
            common.DENIED_READ_PATHS = original_denied

    def test_secret_path_heuristic_allows_harmless_token_artifacts(self) -> None:
        self.assertFalse(common.is_secret_like_lexical("/home/owner/tmp/token.txt"))
        self.assertFalse(common.is_secret_like_lexical("/home/owner/tmp/design-token-report.md"))
        self.assertFalse(common.is_secret_like_lexical("/home/owner/tmp/auth-test-output.txt"))

    def test_secret_path_heuristic_rejects_high_confidence_credential_names(self) -> None:
        secret_names = (
            ".env.local",
            ".token",
            "token.json",
            "credentials.yaml",
            "client_secret.json",
            "access-token.toml",
            "refresh_token.json",
            "service-account.json",
            "private_key",
            "id_ed25519",
            "identity.pem",
        )
        for name in secret_names:
            with self.subTest(name=name):
                self.assertTrue(common.is_secret_like_lexical(f"/home/owner/tmp/{name}"))
