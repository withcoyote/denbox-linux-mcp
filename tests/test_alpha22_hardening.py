from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, patch

from denbox_v3 import admin_broker, gateway, owner


class JournalPaginationTests(unittest.IsolatedAsyncioTestCase):
    async def test_forward_page_keeps_earliest_records_and_last_delivered_cursor(self) -> None:
        records = [
            {
                "__CURSOR": f"s=cursor-{index}",
                "__REALTIME_TIMESTAMP": str(1_700_000_000_000_000 + index),
                "SYSLOG_IDENTIFIER": "denbox-test",
                "_PID": "42",
                "MESSAGE": f"message-{index}",
            }
            for index in range(4)
        ]
        script = (
            "import json,time; "
            f"records={records!r}; "
            "[(print(json.dumps(item),flush=True),time.sleep(.03)) for item in records]"
        )

        result = await admin_broker.journal_json_page(
            [sys.executable, "-c", script],
            limit=2,
            timeout=5,
        )

        self.assertTrue(result["ok"])
        self.assertEqual(result["record_count"], 2)
        self.assertTrue(result["has_more"])
        self.assertEqual(result["first_cursor"], "s=cursor-0")
        self.assertEqual(result["next_cursor"], "s=cursor-1")
        self.assertIn("message-0", result["stdout"])
        self.assertIn("message-1", result["stdout"])
        self.assertNotIn("message-2", result["stdout"])

    async def test_empty_no_match_exit_is_not_a_broker_failure(self) -> None:
        result = await admin_broker.journal_json_page(
            [sys.executable, "-c", "raise SystemExit(1)"],
            limit=10,
            timeout=5,
        )

        self.assertTrue(result["ok"])
        self.assertEqual(result["record_count"], 0)
        self.assertEqual(result["exit_code"], 0)
        self.assertIsNone(result["error_code"])

    async def test_real_journal_failure_is_typed(self) -> None:
        result = await admin_broker.journal_json_page(
            [
                sys.executable,
                "-c",
                "import sys; print('journal denied',file=sys.stderr); raise SystemExit(2)",
            ],
            limit=10,
            timeout=5,
        )

        self.assertFalse(result["ok"])
        self.assertEqual(result["error_code"], "JOURNAL_QUERY_FAILED")
        self.assertIn("journal denied", result["error"])


class PreviewDeliveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_release_owned_preview_resource_does_not_depend_on_owner_file_read(self) -> None:
        client = gateway.OwnerClient(Path("/tmp/does-not-exist.sock"))
        with patch.object(
            client,
            "request",
            AsyncMock(side_effect=AssertionError("release resource must not call owner")),
        ):
            result = await client.read_resource_text("ui://denbox/preview/v3.html")

        self.assertEqual(result["source"], "exact-runtime-release")
        self.assertEqual(result["mime_type"], "text/html;profile=mcp-app")
        self.assertIn("Image payload received by the preview card.", result["text"])
        self.assertEqual(len(result["sha256"]), 64)

    def test_inline_and_card_preview_tools_have_separate_render_contracts(self) -> None:
        catalog = gateway.tool_catalog()
        preview = next(item for item in catalog if item["name"] == "preview_open")
        card = next(item for item in catalog if item["name"] == "preview_card_open")

        self.assertNotIn("ui", preview["_meta"])
        self.assertNotIn("openai/outputTemplate", preview["_meta"])
        self.assertEqual(
            card["_meta"]["ui"]["resourceUri"],
            "ui://denbox/preview/v3.html",
        )
        self.assertEqual(
            card["_meta"]["openai/outputTemplate"],
            "ui://denbox/preview/v3.html",
        )
        self.assertIn("preview_delivery", preview["outputSchema"]["required"])
        self.assertEqual(card["outputSchema"], preview["outputSchema"])
        tools = {item.name: item for item in gateway.build_tool_objects()}
        inline_serialized = tools["preview_open"].model_dump(by_alias=True, exclude_none=True)
        card_serialized = tools["preview_card_open"].model_dump(by_alias=True, exclude_none=True)
        self.assertEqual(inline_serialized["outputSchema"], preview["outputSchema"])
        self.assertNotIn("ui", inline_serialized.get("_meta", {}))
        self.assertEqual(
            card_serialized["_meta"]["ui"]["resourceUri"],
            "ui://denbox/preview/v3.html",
        )


class ProcessInventoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_tmux_inventory_flags_only_process_outside_pane_and_keeper_trees(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cgroup = Path(directory) / "cgroup.procs"
            cgroup.write_text("1\n2\n3\n4\n5\n", encoding="ascii")
            table = {
                1: {
                    "pid": 1,
                    "ppid": 0,
                    "uid": 1000,
                    "age_seconds": 100,
                    "rss_bytes": 1024,
                    "executable": "bash",
                    "argv": ["bash", "/usr/local/bin/denbox-v3-tmux-host"],
                    "command": {"executable": "bash"},
                    "cgroup": "/system.slice/denbox-v3-tmux.service",
                },
                2: {
                    "pid": 2,
                    "ppid": 1,
                    "uid": 1000,
                    "age_seconds": 99,
                    "rss_bytes": 2048,
                    "executable": "tmux",
                    "argv": ["/usr/bin/tmux", "-S", "/run/tmux.sock"],
                    "command": {"executable": "tmux"},
                    "cgroup": "/system.slice/denbox-v3-tmux.service",
                },
                3: {
                    "pid": 3,
                    "ppid": 2,
                    "uid": 1000,
                    "age_seconds": 50,
                    "rss_bytes": 4096,
                    "executable": "bash",
                    "argv": ["bash", "-l"],
                    "command": {"executable": "bash"},
                    "cgroup": "/system.slice/denbox-v3-tmux.service",
                },
                4: {
                    "pid": 4,
                    "ppid": 3,
                    "uid": 1000,
                    "age_seconds": 20,
                    "rss_bytes": 8192,
                    "executable": "python3",
                    "argv": ["python3", "worker.py"],
                    "command": {"executable": "python3"},
                    "cgroup": "/system.slice/denbox-v3-tmux.service",
                },
                5: {
                    "pid": 5,
                    "ppid": 1,
                    "uid": 1000,
                    "age_seconds": 500,
                    "rss_bytes": 16384,
                    "executable": "python3",
                    "argv": ["python3", "-m", "http.server", "9999"],
                    "command": {"executable": "python3", "argument_count": 4},
                    "cgroup": "/system.slice/denbox-v3-tmux.service",
                },
            }
            tmux_result = {
                "exit_code": 0,
                "stdout": "3\n",
                "stderr": "",
            }
            with (
                patch.object(owner, "TMUX_CGROUP_PROCS", cgroup),
                patch.object(owner, "_process_table", return_value=table),
                patch.object(owner, "tmux_result", AsyncMock(return_value=tmux_result)),
            ):
                result = await owner.tmux_process_inventory()

        self.assertEqual(result["untracked_count"], 1)
        warning = result["warnings"][0]
        self.assertEqual(warning["code"], "UNTRACKED_TMUX_PROCESS")
        self.assertEqual(warning["pid"], 5)
        warning_pids = {item["pid"] for item in result["warnings"]}
        self.assertNotIn(3, warning_pids)
        self.assertNotIn(4, warning_pids)

    async def test_browser_inventory_recognizes_managed_tree_and_flags_other_cdp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "home"
            profile = home / ".chatgpt-pro-codex" / "chrome-profile"
            profile.mkdir(parents=True)
            (profile / "DevToolsActivePort").write_text("43123\n/devtools/browser/id\n")
            state = Path(directory) / "state"
            state.mkdir()
            owner.atomic_write_json(
                state / "last-use.json",
                {"phase": "finished", "used_at_epoch": 1, "used_at": "test"},
            )
            uid = owner.pwd.getpwnam("owner").pw_uid
            table = {
                100: {
                    "pid": 100,
                    "ppid": 1,
                    "uid": uid,
                    "age_seconds": 100,
                    "rss_bytes": 1000,
                    "executable": "chrome",
                    "argv": ["chrome", "--remote-debugging-port=0"],
                    "command": {"executable": "chrome"},
                    "cgroup": "/managed.service",
                },
                101: {
                    "pid": 101,
                    "ppid": 100,
                    "uid": uid,
                    "age_seconds": 90,
                    "rss_bytes": 2000,
                    "executable": "chrome",
                    "argv": ["chrome", "--type=renderer"],
                    "command": {"executable": "chrome"},
                    "cgroup": "/managed.service",
                },
                200: {
                    "pid": 200,
                    "ppid": 1,
                    "uid": uid,
                    "age_seconds": 1000,
                    "rss_bytes": 3000,
                    "executable": "chrome",
                    "argv": ["chrome", "--remote-debugging-port=9223"],
                    "command": {"executable": "chrome"},
                    "cgroup": "/other.service",
                },
            }
            show = {
                "exit_code": 0,
                "stdout": (
                    "LoadState=loaded\nUnitFileState=disabled\nActiveState=active\n"
                    "SubState=running\nMainPID=100\nMemoryCurrent=1000\n"
                    "MemoryPeak=2000\nMemoryHigh=1572864000\nMemoryMax=2621440000\n"
                    "NRestarts=0\nResult=success\nExecMainStartTimestamp=test\n"
                ),
                "stderr": "",
            }
            with (
                patch.object(owner, "HOME", home),
                patch.object(owner, "MANAGED_BROWSER_STATE", state),
                patch.object(owner, "execute", AsyncMock(return_value=show)),
                patch.object(owner, "_process_table", return_value=table),
            ):
                result = await owner.managed_browser_inventory()

        self.assertEqual(result["service"]["debugging_port"], 43123)
        self.assertEqual(
            result["service"]["debugging_port_policy"],
            "ephemeral_loopback_while_service_active",
        )
        self.assertEqual(result["untracked_count"], 1)
        self.assertEqual(result["warnings"][0]["code"], "UNTRACKED_BROWSER_PROCESS")
        self.assertEqual(result["warnings"][0]["pid"], 200)


class ManagedBrowserRuntimeTests(unittest.TestCase):
    def test_user_service_uses_ephemeral_cdp_and_is_not_enabled(self) -> None:
        root = Path(__file__).resolve().parents[1]
        unit = (root / "systemd/user/chatgpt-pro-chrome.service").read_text()
        timer = (root / "systemd/user/chatgpt-pro-chrome-idle.timer").read_text()
        wrapper = (root / "scripts/chatgpt-pro-managed").read_text()
        installer = (root / "scripts/install-user-runtime.sh").read_text()
        rollback = (root / "scripts/rollback-user-runtime.py").read_text()

        self.assertIn("--remote-debugging-port=0", unit)
        self.assertNotIn("--remote-debugging-port=9222", unit)
        self.assertIn("RuntimeMaxSec=6h", unit)
        self.assertIn("MemoryHigh=1500M", unit)
        self.assertIn("MemoryMax=2500M", unit)
        self.assertNotIn("WantedBy=", unit)
        self.assertIn("OnUnitActiveSec=1min", timer)
        self.assertIn("DevToolsActivePort", wrapper)
        self.assertIn("CHROME_REMOTE_DEBUGGING_PORT", wrapper)
        self.assertIn("flock -x", wrapper)
        self.assertIn("rollback_on_error", installer)
        self.assertIn("rollback_argv", installer)
        self.assertIn("denbox.user-runtime-install.v2", installer)
        self.assertIn("restore_unit_state", rollback)
        self.assertIn("managed-browser recovery target is outside the allowlist", rollback)

    def test_user_runtime_rollback_restores_regular_file_and_symlink(self) -> None:
        root = Path(__file__).resolve().parents[1]
        script = root / "scripts/rollback-user-runtime.py"
        spec = importlib.util.spec_from_file_location("denbox_user_runtime_rollback", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            receipt_dir = temp / "receipt"
            receipt_dir.mkdir()
            target_file = temp / "target-file"
            target_link = temp / "target-link"
            target_file.write_text("new\n")
            target_link.write_text("replacement\n")
            backup = receipt_dir / "previous/target-file"
            backup.parent.mkdir(parents=True)
            backup.write_text("old\n")
            file_item = {
                "path": str(target_file),
                "existed": True,
                "type": "file",
                "backup_path": backup.relative_to(receipt_dir).as_posix(),
                "sha256": module.sha256(backup),
                "mode": 0o640,
            }
            link_item = {
                "path": str(target_link),
                "existed": True,
                "type": "symlink",
                "link_target": "restored-target",
                "mode": 0o777,
            }
            with patch.object(module, "ALLOWED_TARGETS", {target_file, target_link}):
                file_result = module.restore_file(file_item, receipt_dir)
                link_result = module.restore_file(link_item, receipt_dir)

            self.assertEqual(target_file.read_text(), "old\n")
            self.assertEqual(target_file.stat().st_mode & 0o777, 0o640)
            self.assertTrue(target_link.is_symlink())
            self.assertEqual(os.readlink(target_link), "restored-target")
            self.assertTrue(file_result["restored"])
            self.assertEqual(link_result["type"], "symlink")

    def test_wrapper_starts_dynamic_browser_for_browser_command(self) -> None:
        root = Path(__file__).resolve().parents[1]
        wrapper = root / "scripts/chatgpt-pro-managed"
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            profile = temp / "profile"
            profile.mkdir()
            fake_bin = temp / "bin"
            fake_bin.mkdir()
            systemctl_log = temp / "systemctl.log"
            fake_systemctl = fake_bin / "systemctl"
            fake_systemctl.write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\nexit 0\n"
            )
            fake_systemctl.chmod(0o755)
            plugin_output = temp / "plugin.out"
            plugin = temp / "chatgpt-pro-plugin"
            plugin.write_text(
                "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$CHROME_REMOTE_DEBUGGING_PORT\" "
                "\"$CHROME_ALLOW_EXISTING_CDP\" \"$*\" > \"$PLUGIN_OUTPUT\"\n"
            )
            plugin.chmod(0o755)

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    payload = json.dumps(
                        {"webSocketDebuggerUrl": "ws://127.0.0.1/devtools/browser/test"}
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, _format: str, *_args: object) -> None:
                    return

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                (profile / "DevToolsActivePort").write_text(
                    f"{server.server_port}\n/devtools/browser/test\n"
                )
                env = {
                    **os.environ,
                    "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "CHATGPT_PRO_PLUGIN_BIN": str(plugin),
                    "CHROME_USER_DATA_DIR": str(profile),
                    "DENBOX_V3_STATE_ROOT": str(temp / "state"),
                    "SYSTEMCTL_LOG": str(systemctl_log),
                    "PLUGIN_OUTPUT": str(plugin_output),
                }
                result = subprocess.run(
                    [str(wrapper), "run", "test prompt"],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=20,
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                plugin_output.read_text().strip(),
                f"{server.server_port}|1|run test prompt",
            )
            calls = systemctl_log.read_text()
            self.assertIn("--user start chatgpt-pro-chrome.service", calls)
            receipt = json.loads(
                (temp / "state/managed-browsers/chatgpt-pro/last-use.json").read_text()
            )
            self.assertEqual(receipt["phase"], "finished")
            self.assertEqual(receipt["exit_code"], 0)


class ReleaseBytecodeBoundaryTests(unittest.TestCase):
    def test_exact_release_services_and_launchers_disable_bytecode_writes(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for relative in (
            "systemd/denbox-v3-owner.service",
            "systemd/denbox-v3-gateway.service",
            "systemd/denbox-admin-broker.service",
            "systemd/denbox-v3-tmux.service",
        ):
            self.assertIn(
                "Environment=PYTHONDONTWRITEBYTECODE=1",
                (root / relative).read_text(),
                relative,
            )
        for relative in (
            "scripts/denbox-v3-owner-launcher",
            "scripts/denbox-v3-gateway-launcher",
        ):
            self.assertIn(
                "export PYTHONDONTWRITEBYTECODE=1",
                (root / relative).read_text(),
                relative,
            )


class ReleaseStagingBoundaryTests(unittest.TestCase):
    def test_release_staging_uses_shared_systemd_state_directory(self) -> None:
        root = Path(__file__).resolve().parents[1]
        unit = (root / "systemd/denbox-v3-tmux.service").read_text()
        builder = (root / "scripts/build-release.py").read_text()

        self.assertEqual(
            admin_broker.RELEASE_STAGING_ROOT,
            Path("/var/lib/denbox-v3-release-staging"),
        )
        self.assertIn("StateDirectory=denbox-v3-release-staging", unit)
        self.assertIn(
            "ReadWritePaths=/home/owner /run/denbox-v3-tmux /var/lib/denbox-v3-release-staging",
            unit,
        )
        self.assertIn("/var/lib/denbox-v3-release-staging", builder)
        self.assertNotIn("/var/tmp/denbox-v3-release-staging", builder)
        self.assertIn("RELEASE_ROOT_MODE = 0o750", builder)
        self.assertIn("ensure_release_root_access(temporary)", builder)

    def test_release_root_requires_shared_group_and_0750_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "release"
            root.mkdir(mode=0o700)
            with self.assertRaisesRegex(
                admin_broker.RequestError,
                "release root must be group-readable",
            ):
                admin_broker.require_release_root_access(root)

            access = admin_broker.ensure_release_root_access(root)
            self.assertTrue(access["valid"])
            self.assertEqual(access["mode"], 0o750)
            self.assertEqual(access["group"], "chatgpt-mcp-access")


class ExactReleaseTests(unittest.IsolatedAsyncioTestCase):
    def release_fixture(
        self,
        root: Path,
        commit: str,
        *,
        payload: bytes = b"new-host\n",
        unsafe_symlink: bool = False,
        source_path: str = "/home/owner/test-release-source",
    ) -> None:
        root.mkdir(parents=True)
        admin_broker.ensure_release_root_access(root)
        (root / "payload.txt").write_bytes(payload)
        (root / "bin").mkdir()
        (root / "bin/python3").symlink_to(
            "/etc/shadow" if unsafe_symlink else "/usr/bin/python3"
        )
        evidence_dir = root / "release-evidence"
        evidence_dir.mkdir()
        job_receipts: dict[str, dict[str, object]] = {}
        for kind in ("verification", "acceptance"):
            proof = {
                "schema": "denbox.release-proof.v1",
                "kind": kind,
                "commit": commit,
                "source_path": source_path,
                "status": "passed",
                "source_clean_before": True,
                "source_clean_after": True,
                "head_stable": True,
            }
            receipt: dict[str, object] = {
                "job_id": f"{kind}-job",
                "kind": kind,
                "status": "completed",
                "exit_code": 0,
                "cwd": source_path,
                "proof_path": f"{source_path}/.scratch/{kind}.json",
                "proof_sha256": __import__("hashlib").sha256(
                    (json.dumps(proof, indent=2, sort_keys=True) + "\n").encode("utf-8")
                ).hexdigest(),
                "proof_bytes": len(
                    (json.dumps(proof, indent=2, sort_keys=True) + "\n").encode("utf-8")
                ),
                "proof": proof,
            }
            evidence_path = evidence_dir / f"{kind}.json"
            evidence_path.write_text(
                json.dumps(receipt, indent=2, sort_keys=True) + "\n"
            )
            receipt["release_evidence_path"] = evidence_path.relative_to(root).as_posix()
            receipt["release_evidence_sha256"] = admin_broker.digest(evidence_path)
            job_receipts[kind] = receipt

        entries: list[dict[str, object]] = []
        for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
            relative = path.relative_to(root).as_posix()
            mode = stat.S_IMODE(path.lstat().st_mode)
            if path.is_symlink():
                entries.append(
                    {
                        "path": relative,
                        "type": "symlink",
                        "mode": mode,
                        "target": os.readlink(path),
                    }
                )
            elif path.is_dir():
                entries.append({"path": relative, "type": "directory", "mode": mode})
            else:
                entries.append(
                    {
                        "path": relative,
                        "type": "file",
                        "mode": mode,
                        "bytes": path.stat().st_size,
                        "sha256": admin_broker.digest(path),
                    }
                )
        manifest = {
            "schema": "denbox.release-manifest.v1",
            "commit": commit,
            "entries": entries,
        }
        manifest_path = root / "release-manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
        )
        metadata = {
            "schema": "denbox.release-metadata.v1",
            "commit": commit,
            "source_path": source_path,
            "manifest_sha256": admin_broker.digest(manifest_path),
            "verification_job": job_receipts["verification"],
            "acceptance_job": job_receipts["acceptance"],
        }
        (root / "release-metadata.json").write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n"
        )

    def test_release_verifier_accepts_system_python_symlink_and_rejects_unsafe_one(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            safe = root / "safe"
            unsafe = root / "unsafe"
            commit = "a" * 40
            self.release_fixture(safe, commit)
            self.release_fixture(unsafe, commit, unsafe_symlink=True)

            verified = admin_broker.verify_release_tree(safe, commit)
            with self.assertRaisesRegex(
                admin_broker.RequestError,
                "resolves outside approved runtimes",
            ):
                admin_broker.verify_release_tree(unsafe, commit)
            linked = root / "linked"
            linked.symlink_to(safe, target_is_directory=True)
            with self.assertRaisesRegex(
                admin_broker.RequestError,
                "must not be a symbolic link",
            ):
                admin_broker.verify_release_tree(linked, commit)

        self.assertEqual(verified["metadata"]["commit"], commit)

    async def test_bootstrap_install_and_rollback_restore_exact_host_and_git_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canonical = root / "canonical"
            canonical.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Denbox Test",
                "GIT_AUTHOR_EMAIL": "denbox@example.invalid",
                "GIT_COMMITTER_NAME": "Denbox Test",
                "GIT_COMMITTER_EMAIL": "denbox@example.invalid",
            }
            subprocess.run(
                ["git", "-C", str(canonical), "init"],
                check=True,
                capture_output=True,
                env=env,
            )
            tracked = canonical / "value.txt"
            tracked.write_text("old\n")
            subprocess.run(
                ["git", "-C", str(canonical), "add", "value.txt"],
                check=True,
                env=env,
            )
            subprocess.run(
                ["git", "-C", str(canonical), "commit", "-m", "old"],
                check=True,
                capture_output=True,
                env=env,
            )
            old_commit = subprocess.run(
                ["git", "-C", str(canonical), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.strip()
            tracked.write_text("new\n")
            subprocess.run(
                ["git", "-C", str(canonical), "commit", "-am", "new"],
                check=True,
                capture_output=True,
                env=env,
            )
            new_commit = subprocess.run(
                ["git", "-C", str(canonical), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(canonical), "reset", "--hard", old_commit],
                check=True,
                capture_output=True,
                env=env,
            )

            staging = root / "staging"
            releases = root / "releases"
            current = root / "current"
            receipts = root / "receipts"
            install_receipt = root / "state/install-receipt.json"
            audit = root / "audit.jsonl"
            host_target = root / "host/payload.txt"
            host_target.parent.mkdir()
            host_target.write_text("old-host\n")
            self.release_fixture(staging / new_commit, new_commit)
            original_command = admin_broker.command

            async def fake_command(
                argv: list[str],
                timeout: int = 900,
                *,
                output_mode: str = "head",
            ) -> dict[str, object]:
                if argv[:2] == ["/usr/bin/systemctl", "daemon-reload"]:
                    return {
                        "exit_code": 0,
                        "stdout": "",
                        "stderr": "",
                        "timed_out": False,
                    }
                return await original_command(argv, timeout, output_mode=output_mode)

            with (
                patch.object(admin_broker, "RELEASE_STAGING_ROOT", staging),
                patch.object(admin_broker, "RELEASES_ROOT", releases),
                patch.object(admin_broker, "CURRENT_RELEASE", current),
                patch.object(admin_broker, "RELEASE_RECEIPTS", receipts),
                patch.object(admin_broker, "INSTALL_RECEIPT", install_receipt),
                patch.object(admin_broker, "CONTROL_PLANE_REPOSITORY", canonical),
                patch.object(admin_broker, "RELEASE_FILE_MAP", {"payload.txt": host_target}),
                patch.object(admin_broker, "AUDIT", audit),
                patch.object(admin_broker, "command", AsyncMock(side_effect=fake_command)),
            ):
                installed = await admin_broker.activate_release(
                    {
                        "commit": new_commit,
                        "expected_current": old_commit,
                        "running_build": old_commit,
                    },
                    rollback=False,
                )
                subprocess.run(
                    ["git", "-C", str(canonical), "reset", "--hard", new_commit],
                    check=True,
                    capture_output=True,
                    env=env,
                )
                rolled_back = await admin_broker.activate_release(
                    {
                        "target_commit": old_commit,
                        "expected_current": new_commit,
                        "running_build": new_commit,
                    },
                    rollback=True,
                )

            final_head = subprocess.run(
                ["git", "-C", str(canonical), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.strip()

            self.assertTrue(installed["bootstrap_from_checkout"])
            self.assertEqual(installed["rollback_request"]["target_commit"], old_commit)
            self.assertEqual(installed["current_release"]["commit"], new_commit)
            self.assertEqual(rolled_back["action"], "release_rollback_bootstrap")
            self.assertEqual(final_head, old_commit)
            self.assertEqual(host_target.read_text(), "old-host\n")
            self.assertFalse(current.exists())

    async def test_bootstrap_rollback_failure_restores_active_release_and_canonical_head(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canonical = root / "canonical"
            canonical.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Denbox Test",
                "GIT_AUTHOR_EMAIL": "denbox@example.invalid",
                "GIT_COMMITTER_NAME": "Denbox Test",
                "GIT_COMMITTER_EMAIL": "denbox@example.invalid",
            }
            subprocess.run(
                ["git", "-C", str(canonical), "init"],
                check=True, capture_output=True, env=env,
            )
            tracked = canonical / "value.txt"
            tracked.write_text("old\n")
            subprocess.run(
                ["git", "-C", str(canonical), "add", "value.txt"],
                check=True, env=env,
            )
            subprocess.run(
                ["git", "-C", str(canonical), "commit", "-m", "old"],
                check=True, capture_output=True, env=env,
            )
            old_commit = subprocess.run(
                ["git", "-C", str(canonical), "rev-parse", "HEAD"],
                check=True, capture_output=True, text=True, env=env,
            ).stdout.strip()
            tracked.write_text("new\n")
            subprocess.run(
                ["git", "-C", str(canonical), "commit", "-am", "new"],
                check=True, capture_output=True, env=env,
            )
            new_commit = subprocess.run(
                ["git", "-C", str(canonical), "rev-parse", "HEAD"],
                check=True, capture_output=True, text=True, env=env,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(canonical), "reset", "--hard", old_commit],
                check=True, capture_output=True, env=env,
            )

            staging = root / "staging"
            releases = root / "releases"
            current = root / "current"
            receipts = root / "receipts"
            install_receipt = root / "state/install-receipt.json"
            audit = root / "audit.jsonl"
            host_target = root / "host/payload.txt"
            host_target.parent.mkdir()
            host_target.write_text("old-host\n")
            self.release_fixture(staging / new_commit, new_commit)
            original_command = admin_broker.command
            phase = "install"
            rollback_reload_calls = 0

            async def fake_command(
                argv: list[str],
                timeout: int = 900,
                *,
                output_mode: str = "head",
            ) -> dict[str, object]:
                nonlocal rollback_reload_calls
                if argv[:2] == ["/usr/bin/systemctl", "daemon-reload"]:
                    if phase == "rollback":
                        rollback_reload_calls += 1
                        if rollback_reload_calls == 1:
                            return {
                                "exit_code": 1,
                                "stdout": "",
                                "stderr": "simulated rollback reload failure",
                                "timed_out": False,
                            }
                    return {
                        "exit_code": 0,
                        "stdout": "",
                        "stderr": "",
                        "timed_out": False,
                    }
                return await original_command(argv, timeout, output_mode=output_mode)

            with (
                patch.object(admin_broker, "RELEASE_STAGING_ROOT", staging),
                patch.object(admin_broker, "RELEASES_ROOT", releases),
                patch.object(admin_broker, "CURRENT_RELEASE", current),
                patch.object(admin_broker, "RELEASE_RECEIPTS", receipts),
                patch.object(admin_broker, "INSTALL_RECEIPT", install_receipt),
                patch.object(admin_broker, "CONTROL_PLANE_REPOSITORY", canonical),
                patch.object(admin_broker, "RELEASE_FILE_MAP", {"payload.txt": host_target}),
                patch.object(admin_broker, "AUDIT", audit),
                patch.object(admin_broker, "command", AsyncMock(side_effect=fake_command)),
            ):
                await admin_broker.activate_release(
                    {
                        "commit": new_commit,
                        "expected_current": old_commit,
                        "running_build": old_commit,
                    },
                    rollback=False,
                )
                subprocess.run(
                    ["git", "-C", str(canonical), "reset", "--hard", new_commit],
                    check=True, capture_output=True, env=env,
                )
                active_receipt = install_receipt.read_bytes()
                phase = "rollback"
                with self.assertRaisesRegex(
                    admin_broker.RequestError,
                    "bootstrap rollback failed; exact prior state was restored",
                ):
                    await admin_broker.activate_release(
                        {
                            "target_commit": old_commit,
                            "expected_current": new_commit,
                            "running_build": new_commit,
                        },
                        rollback=True,
                    )

            final_head = subprocess.run(
                ["git", "-C", str(canonical), "rev-parse", "HEAD"],
                check=True, capture_output=True, text=True, env=env,
            ).stdout.strip()
            self.assertEqual(final_head, new_commit)
            self.assertEqual(host_target.read_text(), "new-host\n")
            self.assertTrue(current.is_symlink())
            self.assertEqual(current.resolve(), releases / new_commit)
            self.assertEqual(install_receipt.read_bytes(), active_receipt)
            failures = list(receipts.glob("*release_rollback_bootstrap-failed.json"))
            self.assertEqual(len(failures), 1)
            failure = json.loads(failures[0].read_text())
            self.assertTrue(failure["prior_state_restored"])
            self.assertEqual(failure["recovery_errors"], [])
            self.assertEqual(rollback_reload_calls, 2)

    async def test_release_activation_failure_restores_host_files_and_current_pointer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_commit = "1" * 40
            new_commit = "2" * 40
            staging = root / "staging"
            releases = root / "releases"
            current = root / "current"
            receipts = root / "receipts"
            install_receipt = root / "state/install-receipt.json"
            audit = root / "audit.jsonl"
            host_target = root / "host/payload.txt"
            host_target.parent.mkdir()
            host_target.write_text("old-host\n")
            self.release_fixture(staging / new_commit, new_commit)
            reload_calls = 0

            async def fake_command(
                argv: list[str],
                timeout: int = 900,
                *,
                output_mode: str = "head",
            ) -> dict[str, object]:
                nonlocal reload_calls
                if argv[:2] == ["/usr/bin/systemctl", "daemon-reload"]:
                    reload_calls += 1
                    return {
                        "exit_code": 1 if reload_calls == 1 else 0,
                        "stdout": "",
                        "stderr": "simulated reload failure" if reload_calls == 1 else "",
                        "timed_out": False,
                    }
                raise AssertionError(argv)

            with (
                patch.object(admin_broker, "RELEASE_STAGING_ROOT", staging),
                patch.object(admin_broker, "RELEASES_ROOT", releases),
                patch.object(admin_broker, "CURRENT_RELEASE", current),
                patch.object(admin_broker, "RELEASE_RECEIPTS", receipts),
                patch.object(admin_broker, "INSTALL_RECEIPT", install_receipt),
                patch.object(admin_broker, "RELEASE_FILE_MAP", {"payload.txt": host_target}),
                patch.object(admin_broker, "AUDIT", audit),
                patch.object(admin_broker, "command", AsyncMock(side_effect=fake_command)),
            ):
                with self.assertRaisesRegex(
                    admin_broker.RequestError,
                    "exact prior state was restored",
                ):
                    await admin_broker.activate_release(
                        {
                            "commit": new_commit,
                            "expected_current": old_commit,
                            "running_build": old_commit,
                        },
                        rollback=False,
                    )

            self.assertEqual(host_target.read_text(), "old-host\n")
            self.assertFalse(current.exists())
            self.assertFalse(install_receipt.exists())
            failures = list(receipts.glob("*release_install-failed.json"))
            self.assertEqual(len(failures), 1)
            failure = json.loads(failures[0].read_text())
            self.assertTrue(failure["prior_state_restored"])
            self.assertEqual(failure["recovery_errors"], [])
            self.assertEqual(reload_calls, 2)

    async def test_release_history_write_failure_restores_previous_install_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_commit = "3" * 40
            new_commit = "4" * 40
            staging = root / "staging"
            releases = root / "releases"
            current = root / "current"
            receipts = root / "receipts"
            install_receipt = root / "state/install-receipt.json"
            install_receipt.parent.mkdir(parents=True)
            previous_receipt = {
                "schema": "denbox.install-receipt.v2",
                "action": "legacy-test",
                "commit": old_commit,
            }
            install_receipt.write_text(
                json.dumps(previous_receipt, indent=2, sort_keys=True) + "\n"
            )
            audit = root / "audit.jsonl"
            host_target = root / "host/payload.txt"
            host_target.parent.mkdir()
            host_target.write_text("old-host\n")
            self.release_fixture(staging / new_commit, new_commit)
            original_atomic_json = admin_broker.atomic_json
            successful_history_attempts = 0

            async def fake_command(
                argv: list[str],
                timeout: int = 900,
                *,
                output_mode: str = "head",
            ) -> dict[str, object]:
                if argv[:2] == ["/usr/bin/systemctl", "daemon-reload"]:
                    return {
                        "exit_code": 0,
                        "stdout": "",
                        "stderr": "",
                        "timed_out": False,
                    }
                raise AssertionError(argv)

            def fake_atomic_json(
                path: Path,
                value: dict[str, object],
                mode: int = 0o644,
            ) -> None:
                nonlocal successful_history_attempts
                if path != install_receipt and path.name.endswith("-release_install.json"):
                    successful_history_attempts += 1
                    raise OSError("simulated history receipt write failure")
                original_atomic_json(path, value, mode=mode)

            with (
                patch.object(admin_broker, "RELEASE_STAGING_ROOT", staging),
                patch.object(admin_broker, "RELEASES_ROOT", releases),
                patch.object(admin_broker, "CURRENT_RELEASE", current),
                patch.object(admin_broker, "RELEASE_RECEIPTS", receipts),
                patch.object(admin_broker, "INSTALL_RECEIPT", install_receipt),
                patch.object(admin_broker, "RELEASE_FILE_MAP", {"payload.txt": host_target}),
                patch.object(admin_broker, "AUDIT", audit),
                patch.object(admin_broker, "command", AsyncMock(side_effect=fake_command)),
                patch.object(admin_broker, "atomic_json", side_effect=fake_atomic_json),
            ):
                with self.assertRaisesRegex(
                    admin_broker.RequestError,
                    "exact prior state was restored",
                ):
                    await admin_broker.activate_release(
                        {
                            "commit": new_commit,
                            "expected_current": old_commit,
                            "running_build": old_commit,
                        },
                        rollback=False,
                    )

            self.assertEqual(successful_history_attempts, 1)
            self.assertEqual(
                json.loads(install_receipt.read_text()),
                previous_receipt,
            )
            self.assertEqual(host_target.read_text(), "old-host\n")
            self.assertFalse(current.exists())
            self.assertFalse(list(receipts.glob("*release_install.json")))
            failures = list(receipts.glob("*release_install-failed.json"))
            self.assertEqual(len(failures), 1)
            self.assertTrue(
                json.loads(failures[0].read_text())["prior_state_restored"]
            )

    def test_release_builder_records_commit_bound_jobs_and_manifest(self) -> None:
        scratch_root = Path.cwd() / ".scratch"
        scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_root) as directory:
            root = Path(directory)
            repository = root / "repo"
            repository.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Denbox Test",
                "GIT_AUTHOR_EMAIL": "denbox@example.invalid",
                "GIT_COMMITTER_NAME": "Denbox Test",
                "GIT_COMMITTER_EMAIL": "denbox@example.invalid",
            }
            subprocess.run(
                ["git", "-C", str(repository), "init"],
                check=True,
                capture_output=True,
                env=env,
            )
            (repository / "README.md").write_text("release fixture\n")
            (repository / ".gitignore").write_text(".scratch/\n")
            subprocess.run(
                ["git", "-C", str(repository), "add", "README.md", ".gitignore"],
                check=True,
                env=env,
            )
            subprocess.run(
                ["git", "-C", str(repository), "commit", "-m", "release"],
                check=True,
                capture_output=True,
                env=env,
            )
            commit = subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.strip()
            venv = root / "venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "bin/python3").symlink_to("/usr/bin/python3")
            (venv / "bin/python").symlink_to("python3")
            node_modules = root / "node_modules"
            node_modules.mkdir()
            (node_modules / "fixture.txt").write_text("node dependency\n")
            state = root / "state"
            proof_root = repository / ".scratch/proofs"
            proof_root.mkdir(parents=True)
            for kind, job_id in (("verification", "verifyjob"), ("acceptance", "acceptjob")):
                proof = {
                    "schema": "denbox.release-proof.v1",
                    "kind": kind,
                    "commit": commit,
                    "source_path": str(repository.resolve()),
                    "status": "passed",
                    "source_clean_before": True,
                    "source_clean_after": True,
                    "head_stable": True,
                }
                proof_path = proof_root / f"{kind}-{commit}.json"
                proof_path.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
                proof_sha = admin_broker.digest(proof_path)
                job = state / "jobs" / job_id
                job.mkdir(parents=True)
                (job / "metadata.json").write_text(
                    json.dumps(
                        {
                            "job_id": job_id,
                            "cwd": str(repository.resolve()),
                            "status": "completed",
                            "exit_code": 0,
                            "created_at": "2026-08-19T00:00:00+00:00",
                            "completed_at": "2026-08-19T00:01:00+00:00",
                            "launch_fingerprint": f"{kind}-fingerprint",
                        }
                    )
                )
                (job / "artifact-completion.json").write_text(
                    json.dumps(
                        {
                            "schema": "denbox.job-artifact-completion.v1",
                            "completed_at": "2026-08-19T00:01:00+00:00",
                            "artifact_root": str(repository.resolve()),
                            "artifacts": [
                                {
                                    "path": str(proof_path.resolve()),
                                    "existed_at_completion": True,
                                    "safe_regular_file": True,
                                    "is_symlink": False,
                                    "hash_status": "computed",
                                    "bytes": proof_path.stat().st_size,
                                    "sha256": proof_sha,
                                }
                            ],
                        }
                    )
                )
                (job / "stdout.log").write_text("OK\n")
                (job / "stderr.log").write_text("")
            staging = root / "staging"
            script = Path(__file__).resolve().parents[1] / "scripts/build-release.py"
            build_env = {
                **env,
                "DENBOX_RELEASE_STAGING_ROOT": str(staging),
                "DENBOX_V3_STATE_ROOT": str(state),
            }
            result = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--source",
                    str(repository),
                    "--commit",
                    commit,
                    "--python-venv",
                    str(venv),
                    "--desktop-commander-node-modules",
                    str(node_modules),
                    "--verification-job-id",
                    "verifyjob",
                    "--acceptance-job-id",
                    "acceptjob",
                ],
                check=False,
                capture_output=True,
                text=True,
                env=build_env,
                timeout=30,
            )
            release = staging / commit
            verified = admin_broker.verify_release_tree(release, commit)
            metadata = json.loads((release / "release-metadata.json").read_text())

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(metadata["verification_job"]["job_id"], "verifyjob")
            self.assertEqual(metadata["acceptance_job"]["job_id"], "acceptjob")
            self.assertEqual(
                metadata["verification_job"]["proof"]["commit"], commit
            )
            self.assertEqual(verified["metadata"]["commit"], commit)
            self.assertTrue((release / ".venv/bin/python3").is_symlink())
            self.assertTrue((release / "release-evidence/verification.json").is_file())
            self.assertTrue((release / "release-evidence/acceptance.json").is_file())


if __name__ == "__main__":
    unittest.main()
