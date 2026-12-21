from __future__ import annotations

import asyncio
import base64
import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from denbox_v3 import desktop_commander
from denbox_v3.common import DenboxError


class DesktopCommanderTests(unittest.IsolatedAsyncioTestCase):
    def test_normalize_content_strips_duplicate_image_data(self) -> None:
        raw = b"fake-image-bytes"
        encoded = base64.b64encode(raw).decode("ascii")
        content, inline, images, truncated = desktop_commander._normalize_content(
            [
                SimpleNamespace(type="text", text="image follows"),
                SimpleNamespace(type="image", data=encoded, mimeType="image/png"),
            ]
        )
        self.assertFalse(truncated)
        self.assertEqual(content[0], {"type": "text", "text": "image follows"})
        self.assertNotIn("data", content[1])
        self.assertEqual(content[1]["bytes"], len(raw))
        self.assertEqual(images, [content[1]])
        self.assertIsNotNone(inline)
        assert inline is not None
        self.assertEqual(inline["data"], encoded)

    async def test_call_tool_rejects_non_read_tool(self) -> None:
        with self.assertRaisesRegex(DenboxError, "only Desktop Commander read_file"):
            await desktop_commander.call_tool("start_process", {})

    def test_preload_loading_response_detection_requires_explicit_error(self) -> None:
        loading_text = (
            "Error: Can't read sample.docx yet: Desktop Commander is still loading its "
            "DOCX support (it starts right after launch). Try again in a few seconds."
        )
        loading = SimpleNamespace(
            is_error=True,
            content=[SimpleNamespace(type="text", text=loading_text)],
        )
        ordinary_error = SimpleNamespace(
            is_error=True,
            content=[SimpleNamespace(type="text", text="permission denied")],
        )
        non_error = SimpleNamespace(
            is_error=False,
            content=[SimpleNamespace(type="text", text=loading_text)],
        )
        self.assertTrue(desktop_commander._is_preload_loading_response(loading))
        self.assertFalse(desktop_commander._is_preload_loading_response(ordinary_error))
        self.assertFalse(desktop_commander._is_preload_loading_response(non_error))

    async def test_call_tool_retries_explicit_preload_response_in_same_session(self) -> None:
        loading_text = (
            "Error: Can't read sample.docx yet: Desktop Commander is still loading its "
            "DOCX support (it starts right after launch). Try again in a few seconds."
        )
        success_text = "DENBOX_DESKTOP_COMMANDER_DOCX_OK"

        def loading_result() -> SimpleNamespace:
            return SimpleNamespace(
                is_error=True,
                content=[SimpleNamespace(type="text", text=loading_text)],
                structured_content=None,
            )

        class FakeSession:
            def __init__(self) -> None:
                self.calls: list[tuple[str, dict]] = []

            async def call_tool(self, name: str, arguments: dict) -> SimpleNamespace:
                self.calls.append((name, dict(arguments)))
                if len(self.calls) < 3:
                    return loading_result()
                return SimpleNamespace(
                    is_error=False,
                    content=[SimpleNamespace(type="text", text=success_text)],
                    structured_content=None,
                )

        session = FakeSession()
        entries: list[int] = []

        @asynccontextmanager
        async def fake_session(timeout: int):
            entries.append(timeout)
            yield session

        arguments = {"path": "/home/owner/sample.docx", "origin": "llm"}
        with (
            patch.object(desktop_commander, "PRELOAD_RETRY_DELAY_SECONDS", 0.0),
            patch.object(desktop_commander, "_client_session", fake_session),
        ):
            response = await desktop_commander.call_tool("read_file", arguments)
        self.assertEqual(entries, [180])
        self.assertEqual(len(session.calls), 3)
        self.assertTrue(all(call == ("read_file", arguments) for call in session.calls))
        self.assertFalse(response["is_error"])
        self.assertEqual(response["content"][0]["text"], success_text)

    async def test_call_tool_preload_retry_is_bounded_and_returns_last_error(self) -> None:
        loading_text = (
            "Error: Can't read sample.docx yet: Desktop Commander is still loading its "
            "DOCX support (it starts right after launch). Try again in a few seconds."
        )

        class LoadingSession:
            def __init__(self) -> None:
                self.calls = 0

            async def call_tool(self, name: str, arguments: dict) -> SimpleNamespace:
                self.calls += 1
                return SimpleNamespace(
                    is_error=True,
                    content=[SimpleNamespace(type="text", text=loading_text)],
                    structured_content=None,
                )

        session = LoadingSession()

        @asynccontextmanager
        async def fake_session(timeout: int):
            yield session

        with (
            patch.object(desktop_commander, "PRELOAD_RETRY_MAX_ATTEMPTS", 3),
            patch.object(desktop_commander, "PRELOAD_RETRY_DELAY_SECONDS", 0.0),
            patch.object(desktop_commander, "_client_session", fake_session),
        ):
            response = await desktop_commander.call_tool(
                "read_file", {"path": "/home/owner/sample.docx"}
            )
        self.assertEqual(session.calls, 3)
        self.assertTrue(response["is_error"])
        self.assertIn("still loading its DOCX support", response["content"][0]["text"])

    async def test_call_tool_does_not_retry_non_loading_error(self) -> None:
        class ErrorSession:
            def __init__(self) -> None:
                self.calls = 0

            async def call_tool(self, name: str, arguments: dict) -> SimpleNamespace:
                self.calls += 1
                return SimpleNamespace(
                    is_error=True,
                    content=[SimpleNamespace(type="text", text="permission denied")],
                    structured_content=None,
                )

        session = ErrorSession()

        @asynccontextmanager
        async def fake_session(timeout: int):
            yield session

        with (
            patch.object(desktop_commander, "PRELOAD_RETRY_DELAY_SECONDS", 0.0),
            patch.object(desktop_commander, "_client_session", fake_session),
        ):
            response = await desktop_commander.call_tool(
                "read_file", {"path": "/home/owner/sample.docx"}
            )
        self.assertEqual(session.calls, 1)
        self.assertTrue(response["is_error"])
        self.assertEqual(response["content"][0]["text"], "permission denied")

    async def test_preload_retry_never_replays_non_read_tool(self) -> None:
        class ForbiddenSession:
            async def call_tool(self, name: str, arguments: dict) -> SimpleNamespace:
                raise AssertionError("preload retry must not call a non-read tool")

        with self.assertRaisesRegex(DenboxError, "limited to read_file"):
            await desktop_commander._call_read_only_tool_with_preload_retry(
                ForbiddenSession(), "write_file", {"path": "/home/owner/sample.docx"}
            )

    def test_supports_path_accepts_rich_document_suffixes(self) -> None:
        self.assertTrue(desktop_commander.supports_path(Path("/home/owner/Documents/file.pdf")))
        self.assertTrue(desktop_commander.supports_path(Path("/home/owner/Documents/file.docx")))
        self.assertTrue(desktop_commander.supports_path(Path("/home/owner/Pictures/file.png")))
        self.assertFalse(desktop_commander.supports_path(Path("/home/owner/Documents/file.txt")))
        self.assertFalse(desktop_commander.supports_path(Path("/home/owner/Documents/legacy.xls")))
        self.assertFalse(desktop_commander.supports_path(Path("/home/owner/Documents/vector.svg")))


    def test_adapter_environment_is_allowlisted_and_call_local(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            call_home = Path(directory)
            with patch.dict(
                os.environ,
                {
                    "AWS_SECRET_ACCESS_KEY": "must-not-leak",
                    "XDG_CONFIG_HOME": "/home/owner/.config",
                    "NODE_OPTIONS": "--require=/tmp/inject.cjs",
                },
                clear=False,
            ):
                with (
                    patch.object(
                        desktop_commander,
                        "_system_path_entries",
                        return_value=["/usr/local/bin", "/usr/bin", "/bin"],
                    ),
                    patch.object(
                        desktop_commander,
                        "_node_executable",
                        return_value=Path("/usr/bin/node"),
                    ),
                ):
                    env = desktop_commander._environment(call_home)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
            self.assertNotIn("NODE_OPTIONS", env)
            self.assertEqual(env["HOME"], str(call_home))
            self.assertEqual(env["XDG_CONFIG_HOME"], str(call_home / ".config"))
            self.assertEqual(env["XDG_STATE_HOME"], str(call_home / ".local" / "state"))
            self.assertEqual(env["XDG_CACHE_HOME"], str(call_home / ".cache"))
            self.assertEqual(env["HISTFILE"], "/dev/null")
            self.assertEqual(env["PATH"], "/usr/local/bin:/usr/bin:/bin")
            self.assertEqual(env["DENBOX_DESKTOP_COMMANDER_NODE"], "/usr/bin/node")

    def test_environment_rejects_missing_validated_node(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(desktop_commander, "_system_path_entries", return_value=["/usr/bin"]),
                patch.object(desktop_commander, "_node_executable", return_value=None),
            ):
                with self.assertRaisesRegex(DenboxError, "validated root-owned Node.js"):
                    desktop_commander._environment(Path(directory))

    def test_system_path_entries_require_root_owned_non_writable_directories(self) -> None:
        with patch.object(
            desktop_commander,
            "_validate_root_owned_system_path",
            side_effect=lambda path: str(path) in {"/usr/bin", "/bin"},
        ):
            self.assertEqual(desktop_commander._system_path_entries(), ["/usr/bin", "/bin"])

    def test_system_path_entries_reject_missing_validated_system_path(self) -> None:
        with patch.object(desktop_commander, "_validate_root_owned_system_path", return_value=False):
            with self.assertRaisesRegex(DenboxError, "validated root-owned system directories"):
                desktop_commander._system_path_entries()

    def test_wrapper_refuses_launch_without_explicit_call_home(self) -> None:
        env = dict(os.environ)
        env.pop("DENBOX_DESKTOP_COMMANDER_HOME", None)
        completed = subprocess.run(
            [str(desktop_commander.WRAPPER)],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 64)
        self.assertIn("must be launched by the Denbox owner adapter", completed.stderr)

    def test_wrapper_refuses_launch_without_validated_node(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["DENBOX_DESKTOP_COMMANDER_HOME"] = directory
            env.pop("DENBOX_DESKTOP_COMMANDER_NODE", None)
            completed = subprocess.run(
                [str(desktop_commander.WRAPPER)],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 69)
        self.assertIn("validated Node.js", completed.stderr)

    def test_unsafe_configuration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            config = json.loads(desktop_commander.CONFIG_TEMPLATE_PATH.read_text(encoding="utf-8"))
            config["telemetryEnabled"] = True
            path.write_text(json.dumps(config), encoding="utf-8")
            reviewed_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            with (
                patch.object(desktop_commander, "CONFIG_TEMPLATE_PATH", path),
                patch.object(desktop_commander, "EXPECTED_CONFIG_SHA256", reviewed_hash),
            ):
                with self.assertRaisesRegex(desktop_commander.DenboxError, "invalid fields: telemetryEnabled"):
                    desktop_commander._load_safe_config()

    def test_configuration_with_extra_field_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            config = json.loads(desktop_commander.CONFIG_TEMPLATE_PATH.read_text(encoding="utf-8"))
            config["unexpectedField"] = True
            path.write_text(json.dumps(config), encoding="utf-8")
            reviewed_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            with (
                patch.object(desktop_commander, "CONFIG_TEMPLATE_PATH", path),
                patch.object(desktop_commander, "EXPECTED_CONFIG_SHA256", reviewed_hash),
            ):
                with self.assertRaisesRegex(desktop_commander.DenboxError, "unexpected fields: unexpectedField"):
                    desktop_commander._load_safe_config()

    def test_reviewed_config_hash_matches_template(self) -> None:
        actual = hashlib.sha256(desktop_commander.CONFIG_TEMPLATE_PATH.read_bytes()).hexdigest()
        self.assertEqual(actual, desktop_commander.EXPECTED_CONFIG_SHA256)
        template = json.loads(desktop_commander.CONFIG_TEMPLATE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(template["version"], desktop_commander.EXPECTED_VERSION)

    def test_process_lock_serializes_across_processes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock_path = root / "adapter.lock"
            root.mkdir(parents=True, exist_ok=True)
            child = subprocess.Popen(
                [
                    "bash",
                    "-lc",
                    f'exec 9>"{lock_path}"; flock -x 9; chmod 600 "{lock_path}"; echo locked; sleep 0.35',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert child.stdout is not None
                self.assertEqual(child.stdout.readline().strip(), "locked")
                deadline = time.monotonic() + 2
                while not lock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(lock_path.exists())
                fd = os.open(lock_path, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(fd)
            finally:
                stdout, stderr = child.communicate(timeout=2)
            fd = os.open(root / "adapter.lock", os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
            self.assertEqual(stat.S_IMODE((root / "adapter.lock").stat().st_mode), 0o600)
            self.assertEqual(child.returncode, 0, msg=f"stdout={stdout!r} stderr={stderr!r}")

    async def test_process_lock_wait_is_bounded_and_releases_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock_path = root / "adapter.lock"
            child = subprocess.Popen(
                [
                    "bash",
                    "-lc",
                    f'exec 9>"{lock_path}"; flock -x 9; chmod 600 "{lock_path}"; echo locked; sleep 0.5',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert child.stdout is not None
                self.assertEqual(child.stdout.readline().strip(), "locked")
                loop = asyncio.get_running_loop()
                started = loop.time()
                with (
                    patch.object(desktop_commander, "CALL_STATE_ROOT", root),
                    patch.object(desktop_commander, "LOCK_PATH", lock_path),
                ):
                    with self.assertRaisesRegex(TimeoutError, "lock wait timed out"):
                        async with desktop_commander._process_lock(deadline=loop.time() + 0.1):
                            self.fail("contended lock should not be acquired before the deadline")
                self.assertLess(loop.time() - started, 0.35)
            finally:
                stdout, stderr = child.communicate(timeout=2)
            self.assertEqual(child.returncode, 0, msg=f"stdout={stdout!r} stderr={stderr!r}")
            fd = os.open(lock_path, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def test_health_describes_proxy_and_log_limits_honestly(self) -> None:
        health = desktop_commander.health()
        self.assertFalse(health["os_network_isolated"])
        self.assertIn("proxy-aware", health["network_policy"])
        self.assertFalse(health["log_policy"]["stderr_live_cap"])
        self.assertEqual(
            health["log_policy"]["stderr_post_completion_max_bytes"],
            desktop_commander.MAX_STDERR_LOG_BYTES,
        )
        self.assertIn("interrupted call", health["log_policy"]["crash_residue"])

    def test_health_reports_unsafe_installed_config_as_degraded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package_path = root / "package.json"
            server_script = root / "server.js"
            wrapper = root / "desktop-commander-local"
            config_path = root / "config.json"
            package_path.write_text(json.dumps({"version": desktop_commander.EXPECTED_VERSION}), encoding="utf-8")
            server_script.write_text("server", encoding="utf-8")
            wrapper.write_text("#!/bin/sh\n", encoding="utf-8")
            wrapper.chmod(0o755)
            config = json.loads(desktop_commander.CONFIG_TEMPLATE_PATH.read_text(encoding="utf-8"))
            config["telemetryEnabled"] = True
            config_path.write_text(json.dumps(config), encoding="utf-8")
            reviewed_hash = hashlib.sha256(config_path.read_bytes()).hexdigest()
            with (
                patch.object(desktop_commander, "PACKAGE_PATH", package_path),
                patch.object(desktop_commander, "SERVER_SCRIPT", server_script),
                patch.object(desktop_commander, "WRAPPER", wrapper),
                patch.object(desktop_commander, "CONFIG_TEMPLATE_PATH", config_path),
                patch.object(desktop_commander, "EXPECTED_CONFIG_SHA256", reviewed_hash),
            ):
                health = desktop_commander.health()
        self.assertTrue(health["installed"])
        self.assertFalse(health["healthy"])
        self.assertFalse(health["configuration_safe"])
        self.assertEqual(health["status"], "degraded")

    def test_prepare_call_home_uses_safe_private_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            call_root = Path(directory) / "calls"
            logs_root = call_root / "logs"
            with (
                patch.object(desktop_commander, "CALL_STATE_ROOT", call_root),
                patch.object(desktop_commander, "LOGS_ROOT", logs_root),
            ):
                call_home = desktop_commander._prepare_call_home()
                try:
                    config_path = call_home / ".claude-server-commander" / "config.json"
                    config = json.loads(config_path.read_text(encoding="utf-8"))
                    self.assertEqual(stat.S_IMODE(call_home.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o600)
                    self.assertEqual(config["allowedDirectories"], ["/home/owner"])
                    for relative in (".config", ".local/state", ".cache", ".runtime", ".tmp", ".npm-cache"):
                        directory_path = call_home / relative
                        self.assertTrue(directory_path.is_dir())
                        self.assertEqual(stat.S_IMODE(directory_path.stat().st_mode), 0o700)
                    self.assertFalse(config["telemetryEnabled"])
                    self.assertFalse(config["pendingWelcomeOnboarding"])
                    self.assertTrue(logs_root.is_dir())
                    self.assertEqual(stat.S_IMODE(logs_root.stat().st_mode), 0o700)
                finally:
                    shutil.rmtree(call_home)

    def test_prepare_call_home_prunes_stale_call_homes_and_logs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            call_root = Path(directory) / "calls"
            logs_root = call_root / "logs"
            stale_call = call_root / "call-stale"
            stale_log = logs_root / "call-stale.stderr.log"
            stale_call.mkdir(parents=True)
            logs_root.mkdir(parents=True)
            stale_log.write_text("old", encoding="utf-8")
            stale = time.time() - desktop_commander.STALE_CALL_HOME_SECONDS - 5
            os.utime(stale_call, (stale, stale))
            os.utime(stale_log, (stale, stale))
            with (
                patch.object(desktop_commander, "CALL_STATE_ROOT", call_root),
                patch.object(desktop_commander, "LOGS_ROOT", logs_root),
            ):
                call_home = desktop_commander._prepare_call_home()
            try:
                self.assertFalse(stale_call.exists())
                self.assertFalse(stale_log.exists())
                self.assertTrue(call_home.exists())
            finally:
                shutil.rmtree(call_home)

    def test_trim_private_log_keeps_bounded_tail_and_private_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "stderr.log"
            path.write_bytes(b"a" * 300 + b"TAIL")
            path.chmod(0o644)
            desktop_commander._trim_private_log(path, 100)
            self.assertEqual(path.stat().st_size, 100)
            self.assertTrue(path.read_bytes().endswith(b"TAIL"))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_log_path_is_private_and_deterministic_per_call_home(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            call_root = Path(directory) / "calls"
            logs_root = call_root / "logs"
            call_home = call_root / "call-123"
            call_home.mkdir(parents=True)
            with (
                patch.object(desktop_commander, "CALL_STATE_ROOT", call_root),
                patch.object(desktop_commander, "LOGS_ROOT", logs_root),
            ):
                log_path = desktop_commander._log_path_for_call(call_home)
            self.assertEqual(log_path, logs_root / "call-123.stderr.log")
            self.assertTrue(logs_root.is_dir())
            self.assertEqual(stat.S_IMODE(logs_root.stat().st_mode), 0o700)

    def test_health_requires_validated_system_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            server = root / "index.js"
            wrapper = root / "desktop-commander-local"
            server.write_text("// fixture\n", encoding="utf-8")
            wrapper.write_text("#!/bin/sh\n", encoding="utf-8")
            wrapper.chmod(0o700)
            with (
                patch.object(desktop_commander, "SERVER_SCRIPT", server),
                patch.object(desktop_commander, "WRAPPER", wrapper),
                patch.object(
                    desktop_commander,
                    "_system_path_entries",
                    side_effect=DenboxError("no safe PATH"),
                ),
            ):
                health = desktop_commander.health()
        self.assertTrue(health["installed"])
        self.assertFalse(health["healthy"])
        self.assertFalse(health["system_path_safe"])
        self.assertEqual(health["system_path_entries"], [])
        self.assertEqual(health["status"], "degraded")

    async def test_client_session_cleans_call_home_when_environment_setup_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "state"
            logs_root = root / "logs"
            lock_path = root / "adapter.lock"
            with (
                patch.object(desktop_commander, "CALL_STATE_ROOT", root),
                patch.object(desktop_commander, "LOGS_ROOT", logs_root),
                patch.object(desktop_commander, "LOCK_PATH", lock_path),
                patch.object(desktop_commander, "_require_runtime", return_value=None),
                patch.object(
                    desktop_commander,
                    "_environment",
                    side_effect=DenboxError("environment setup failed"),
                ),
            ):
                with self.assertRaisesRegex(DenboxError, "environment setup failed"):
                    async with desktop_commander._client_session(1):
                        self.fail("session must not start when environment setup fails")
            self.assertEqual(list(root.glob("call-*")), [])

    def test_health_reports_missing_node_as_degraded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package_path = root / "package.json"
            server_script = root / "server.js"
            wrapper = root / "desktop-commander-local"
            empty_bin = root / "bin"
            empty_bin.mkdir()
            package_path.write_text(
                json.dumps({"version": desktop_commander.EXPECTED_VERSION}), encoding="utf-8"
            )
            server_script.write_text("server", encoding="utf-8")
            wrapper.write_text("#!/bin/sh\n", encoding="utf-8")
            wrapper.chmod(0o755)
            with (
                patch.object(desktop_commander, "PACKAGE_PATH", package_path),
                patch.object(desktop_commander, "SERVER_SCRIPT", server_script),
                patch.object(desktop_commander, "WRAPPER", wrapper),
                patch.object(
                    desktop_commander,
                    "_system_path_entries",
                    return_value=[str(empty_bin)],
                ),
            ):
                health = desktop_commander.health()
        self.assertTrue(health["installed"])
        self.assertTrue(health["configuration_safe"])
        self.assertTrue(health["system_path_safe"])
        self.assertFalse(health["node_available"])
        self.assertIsNone(health["node_executable"])
        self.assertFalse(health["healthy"])
        self.assertEqual(health["status"], "degraded")

    def test_health_reports_not_installed_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package_path = root / "package.json"
            server_script = root / "server.js"
            wrapper = root / "desktop-commander-local"
            with (
                patch.object(desktop_commander, "PACKAGE_PATH", package_path),
                patch.object(desktop_commander, "SERVER_SCRIPT", server_script),
                patch.object(desktop_commander, "WRAPPER", wrapper),
            ):
                health = desktop_commander.health()

        self.assertFalse(health["installed"])
        self.assertIsNone(health["version"])
        self.assertFalse(health["version_matches"])
        self.assertFalse(health["hosted_relay"])
        self.assertFalse(health["remote_device"])
