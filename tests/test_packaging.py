from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from denbox_v3 import common, desktop_commander, gateway

ROOT = Path(__file__).resolve().parents[1]


def load_broker_module():
    module_path = ROOT / "src" / "denbox_v3" / "admin_broker.py"
    spec = importlib.util.spec_from_file_location("denbox_v3_admin_broker_packaging", module_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_rollback_module():
    script = ROOT / "scripts" / "rollback-user-runtime.py"
    spec = importlib.util.spec_from_file_location("denbox_user_runtime_rollback_packaging", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InstallerPackagingTests(unittest.TestCase):
    def run_install(self, *arguments: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(ROOT / "scripts/install.sh"), *arguments],
            cwd=cwd,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_install_rejects_unsafe_destdir(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            for destination in ("/", "//", "/."):
                completed = self.run_install(destination)
                self.assertEqual(completed.returncode, 2, destination)
                self.assertIn("refusing DESTDIR that resolves to /", completed.stderr)
            rootlink = temp / "rootlink"
            rootlink.symlink_to("/")
            completed = self.run_install(str(rootlink))
            self.assertEqual(completed.returncode, 2)
            self.assertIn("refusing DESTDIR that resolves to /", completed.stderr)
            not_directory = temp / "not-a-directory"
            not_directory.write_text("file\n", encoding="utf-8")
            completed = self.run_install(str(not_directory))
            self.assertEqual(completed.returncode, 2)
            self.assertIn("refusing non-directory DESTDIR", completed.stderr)
            completed = self.run_install("relative-stage", cwd=temp)
            self.assertEqual(completed.returncode, 2)
            self.assertIn("refusing relative DESTDIR", completed.stderr)
            self.assertFalse((temp / "relative-stage").exists())
            completed = self.run_install()
            self.assertEqual(completed.returncode, 2)
            self.assertIn("usage:", completed.stderr)

    def test_install_stages_complete_layout_and_broker_contract(self) -> None:
        broker = load_broker_module()
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            completed = self.run_install(str(stage))
            self.assertEqual(completed.returncode, 0, completed.stderr)
            runtime = stage / "opt/denbox-v3/runtime"
            required = (
                "README.md",
                "LICENSE",
                "THIRD_PARTY_NOTICES.md",
                "CONTRIBUTING.md",
                "SECURITY.md",
                "AGENTS.md",
                "pyproject.toml",
                "requirements.txt",
                "requirements.in",
                "MANIFEST.in",
                "docs/ARCHITECTURE.md",
                "docs/AUTOREVIEW.md",
                "docs/DESKTOP_COMMANDER_LOCAL.md",
                "docs/OPERATIONS.md",
                "docs/SKILL_DISCOVERY.md",
                "config/projects.yaml",
                "examples/denbox.env.example",
                "src/denbox_v3/common.py",
                "src/denbox_v3/desktop_commander.py",
                "src/denbox_v3/owner.py",
                "src/denbox_v3/gateway.py",
                "src/denbox_v3/demo.py",
                "src/denbox_v3/admin_broker.py",
                "src/denbox_v3/audit_log.py",
                "src/denbox_v3/broker_peer.py",
                "src/denbox_v3/broker_policy.py",
                "src/denbox_v3/git_runtime.py",
                "src/denbox_v3/operation_store.py",
                "src/denbox_v3/policy.py",
                "src/denbox_v3/process_runtime.py",
                "src/denbox_v3/registry_cache.py",
                "src/denbox_v3/ui/preview-v1.html",
                "src/denbox_v3/ui/preview-v2.html",
                "src/denbox_v3/ui/preview-v3.html",
                "integrations/desktop-commander/config.json",
                "integrations/desktop-commander/package.json",
                "integrations/desktop-commander/package-lock.json",
                "integrations/oracle/package.json",
                "integrations/oracle/package-lock.json",
                "scripts/bootstrap.sh",
                "scripts/bootstrap-desktop-commander.sh",
                "scripts/bootstrap-oracle.sh",
                "scripts/desktop-commander-local",
                "scripts/install.sh",
                "scripts/install-user-runtime.sh",
                "scripts/rollback-user-runtime.py",
                "scripts/verify.sh",
                "scripts/verify-acceptance.sh",
                "scripts/generate_index.py",
                "systemd/denbox-v3-tmux.service",
                "systemd/denbox-v3-owner.service",
                "systemd/denbox-v3-gateway.service",
                "systemd/denbox-v3-openai-tunnel.service",
                "systemd/denbox-admin-broker.service",
                "systemd/denbox-v3-alpha.target",
                "systemd/denbox-v3-control-plane-backup.service",
                "systemd/denbox-v3-control-plane-backup.timer",
                "systemd/user/chatgpt-pro-chrome.service",
                "systemd/user/chatgpt-pro-chrome-idle.service",
                "systemd/user/chatgpt-pro-chrome-idle.timer",
                "tests/test_gateway.py",
            )
            for relative in required:
                self.assertTrue((runtime / relative).is_file(), relative)
            self.assertFalse((stage / "opt/denbox-v3/admin_broker.py").exists())
            self.assertFalse((runtime / "scripts/os-network-interfaces-shim.cjs").exists())
            self.assertFalse((runtime / "systemd/denbox-approved-journal-clean.service").exists())
            self.assertFalse((stage / "etc/systemd/system/denbox-approved-journal-clean.service").exists())
            self.assertEqual(stat.S_IMODE((runtime / "src/denbox_v3/admin_broker.py").stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE((runtime / "src/denbox_v3/owner.py").stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE((runtime / "src/denbox_v3/ui/preview-v3.html").stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE((runtime / "scripts/verify.sh").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((stage / "usr/local/bin/denbox-v3-owner").stat().st_mode), 0o755)
            self.assertEqual((runtime / "LICENSE").read_bytes(), (ROOT / "LICENSE").read_bytes())
            self.assertEqual(
                (runtime / "THIRD_PARTY_NOTICES.md").read_bytes(),
                (ROOT / "THIRD_PARTY_NOTICES.md").read_bytes(),
            )
            for source_relative, target in broker.RELEASE_FILE_MAP.items():
                staged_host = stage / target.relative_to("/")
                self.assertTrue(staged_host.is_file(), str(target))
                self.assertEqual(staged_host.read_bytes(), (runtime / source_relative).read_bytes(), str(target))
            for source_module in sorted((ROOT / "src/denbox_v3").glob("*.py")):
                staged_module = runtime / "src/denbox_v3" / source_module.name
                self.assertTrue(staged_module.is_file(), source_module.name)
                self.assertEqual(staged_module.read_bytes(), source_module.read_bytes())
                expected_mode = 0o750 if source_module.name == "admin_broker.py" else 0o640
                self.assertEqual(stat.S_IMODE(staged_module.stat().st_mode), expected_mode)
            unit_dir = stage / "etc/systemd/system"
            broker_unit = (unit_dir / "denbox-admin-broker.service").read_text(encoding="utf-8")
            self.assertIn("Group=denbox-broker", broker_unit)
            self.assertNotIn("Group=chatgpt-mcp-access", broker_unit)
            exec_line = next(line for line in broker_unit.splitlines() if line.startswith("ExecStart="))
            broker_path = Path(exec_line.split()[-1])
            release_prefix = Path("/opt/denbox-v3/current")
            self.assertTrue(broker_path.is_relative_to(release_prefix))
            staged_broker = runtime / broker_path.relative_to(release_prefix)
            self.assertEqual(staged_broker, runtime / "src/denbox_v3/admin_broker.py")
            owner_unit = (unit_dir / "denbox-v3-owner.service").read_text(encoding="utf-8")
            self.assertIn("SupplementaryGroups=denbox-broker", owner_unit)
            for isolated in (
                "denbox-v3-gateway.service",
                "denbox-v3-tmux.service",
                "denbox-v3-openai-tunnel.service",
            ):
                self.assertNotIn("denbox-broker", (unit_dir / isolated).read_text(encoding="utf-8"), isolated)
            with_wheel_files = (
                "src/denbox_v3/ui/preview-v1.html",
                "src/denbox_v3/ui/preview-v2.html",
                "src/denbox_v3/ui/preview-v3.html",
            )
            for relative in with_wheel_files:
                self.assertEqual((runtime / relative).read_bytes(), (ROOT / relative).read_bytes())


class WheelResourceLayoutTests(unittest.TestCase):
    def test_pyproject_declares_metadata_and_wheel_resources(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertEqual(project["version"], "3.0.0a24")
        self.assertEqual(common.API_VERSION, "3.0.0-alpha.24")
        self.assertEqual(gateway.API_VERSION, common.API_VERSION)
        docs = {
            name: (ROOT / name).read_text(encoding="utf-8")
            for name in ("README.md", "docs/ARCHITECTURE.md", "docs/OPERATIONS.md")
        }
        for name, text in docs.items():
            self.assertIn("3.0.0-alpha.24", text, name)
            self.assertNotIn("Revisit after access-control integration", text, name)
            self.assertNotIn("3.0.0-alpha.23", text, name)
            self.assertNotIn("have not been verified", text, name)
            self.assertNotIn("have not yet been run", text, name)
            self.assertNotIn("not verified in this edition", text, name)
        self.assertEqual(project["license"], "MIT")
        self.assertEqual(project["readme"], "README.md")
        self.assertEqual(project["authors"][0]["name"], "Miles Dahmann")
        self.assertEqual(project["urls"]["Homepage"], "https://github.com/withcoyote/denbox-linux-mcp")
        self.assertIn("LICENSE", project["license-files"])
        self.assertIn("THIRD_PARTY_NOTICES.md", project["license-files"])
        data_files = pyproject["tool"]["setuptools"]["data-files"]
        for html in ("preview-v1.html", "preview-v2.html", "preview-v3.html"):
            self.assertIn(f"src/denbox_v3/ui/{html}", data_files["share/denbox/src/denbox_v3/ui"])
        for relative in (
            "docs/ARCHITECTURE.md",
            "docs/OPERATIONS.md",
            "docs/DESKTOP_COMMANDER_LOCAL.md",
        ):
            self.assertIn(relative, data_files["share/denbox/docs"])
        self.assertIn(
            "integrations/desktop-commander/config.json",
            data_files["share/denbox/integrations/desktop-commander"],
        )
        self.assertIn("scripts/desktop-commander-local", data_files["share/denbox/scripts"])

    def test_host_prerequisite_docs_cover_linux_runtime_requirements(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        operations = (ROOT / "docs/OPERATIONS.md").read_text(encoding="utf-8")
        for name, text in (("README.md", readme), ("docs/OPERATIONS.md", operations)):
            for token in ("ripgrep", "/usr/bin/rg", "denbox-broker", "Node.js", "PyYAML", "python3-yaml", "Ubuntu 24.04", "365"):
                self.assertIn(token, text, f"{name} missing {token}")
        self.assertNotIn("command allow/deny configuration", readme)
        desktop_commander_doc = (ROOT / "docs/DESKTOP_COMMANDER_LOCAL.md").read_text(encoding="utf-8")
        self.assertIn("v22.23.4", desktop_commander_doc)
        self.assertIn("100 attempts", desktop_commander_doc)
        self.assertIn("never replays a mutating tool call", desktop_commander_doc)

    def test_source_checkout_serves_ui_resources_locally(self) -> None:
        self.assertEqual(common.RUNTIME_ROOT, ROOT)
        for html_name in ("preview-v1.html", "preview-v2.html", "preview-v3.html"):
            uri = f"ui://denbox/preview/v{html_name[-6]}.html"
            payload = asyncio.run(gateway.OwnerClient().read_resource_text(uri))
            expected = (ROOT / "src/denbox_v3/ui" / html_name).read_text(encoding="utf-8")
            self.assertEqual(payload["text"], expected, uri)
            self.assertEqual(payload["source"], "exact-runtime-release")
            self.assertEqual(payload["mime_type"], "text/html;profile=mcp-app")

    def test_installed_share_layout_resolves_ui_and_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            installed_site = temp / "site"
            shutil.copytree(
                ROOT / "src/denbox_v3",
                installed_site / "denbox_v3",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            venv = temp / "venv"
            share = venv / "share/denbox"
            (share / "src/denbox_v3/ui").mkdir(parents=True)
            (share / "docs").mkdir(parents=True)
            (share / "integrations/desktop-commander").mkdir(parents=True)
            (share / "scripts").mkdir(parents=True)
            for html_name in ("preview-v1.html", "preview-v2.html", "preview-v3.html"):
                shutil.copy2(
                    ROOT / "src/denbox_v3/ui" / html_name,
                    share / "src/denbox_v3/ui" / html_name,
                )
            for relative in (
                "README.md",
                "docs/ARCHITECTURE.md",
                "config/projects.yaml",
                "integrations/desktop-commander/config.json",
                "scripts/desktop-commander-local",
            ):
                destination = share / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / relative, destination)
            html_text = (ROOT / "src/denbox_v3/ui/preview-v3.html").read_text(encoding="utf-8")
            script = """
import asyncio
import hashlib
import sys
from pathlib import Path

installed_site = Path(sys.argv[1])
venv = Path(sys.argv[2])
expected_html = Path(sys.argv[3]).read_text(encoding="utf-8")
sys.prefix = str(venv)
sys.base_prefix = str(venv)
sys.path.insert(0, str(installed_site))
from denbox_v3 import common, desktop_commander, gateway

assert common.RUNTIME_ROOT == venv / "share" / "denbox", common.RUNTIME_ROOT
assert desktop_commander.CONTROL_PLANE_ROOT == common.RUNTIME_ROOT
health = desktop_commander.health()
assert health["configuration_safe"] is True, health
payload = asyncio.run(gateway.OwnerClient().read_resource_text("ui://denbox/preview/v3.html"))
assert payload["source"] == "exact-runtime-release", payload
assert payload["text"] == expected_html
assert payload["sha256"] == hashlib.sha256(expected_html.encode("utf-8")).hexdigest()
print("installed-layout-resource-ok")
"""
            env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
            completed = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    script,
                    str(installed_site),
                    str(venv),
                    str(ROOT / "src/denbox_v3/ui/preview-v3.html"),
                ],
                cwd=temp,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("installed-layout-resource-ok", completed.stdout)
            self.assertTrue(html_text)


class DependencyAndNoticeTests(unittest.TestCase):
    def test_python_manifests_lock_and_notices_are_consistent(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        dependencies = pyproject["project"]["dependencies"]
        direct_inputs = [
            line.strip()
            for line in (ROOT / "requirements.in").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        normalized_pyproject = {item.replace(" ", "").replace('"', "'") for item in dependencies}
        normalized_inputs = {item.replace(" ", "").replace('"', "'") for item in direct_inputs}
        self.assertEqual(normalized_pyproject, normalized_inputs)
        pinned: dict[str, set[str]] = {}
        for item in direct_inputs:
            name, version = item.split("==", 1)
            pinned.setdefault(name, set()).add(version.split(";", 1)[0].strip())
        self.assertEqual(pinned["mcp"], {"2.4.0"})
        self.assertEqual(pinned["mcp-types"], {"2.4.0"})
        self.assertEqual(pinned["httpx2"], {"2.18.1"})
        self.assertEqual(pinned["PyYAML"], {"6.0.3"})
        self.assertEqual(pinned["uvicorn"], {"0.52.3"})
        self.assertEqual(pinned["cryptography"], {"51.0.1", "48.0.1"})
        locked = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        locked_lower = locked.lower()
        for name, versions in pinned.items():
            for version in versions:
                self.assertIn(f"{name.lower()}=={version}", locked_lower)
        self.assertIn("cryptography==48.0.1", locked)
        self.assertGreaterEqual(locked.count("--hash=sha256:"), 35)
        self.assertNotIn("mcp==2.0.0", locked)
        notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        for token in (
            "mcp-types",
            "2.4.0",
            "httpx2",
            "2.18.1",
            "cryptography",
            "51.0.1",
            "48.0.1",
            "GHSA-g6cj-pr64-35w5",
            "GHSA-m2h6-j472-rp4c",
            "GHSA-jwv3-5hgf-82ww",
            "@wonderwhy-er/desktop-commander",
            "0.3.7",
            "0.12.5",
            "11.1.1",
            "15.0.9",
            "3.25.76",
            "GHSA-mrhx-c7xc-m3w5",
            "@steipete/oracle",
            "0.18.0",
        ):
            self.assertIn(token, notices)
        package = json.loads((ROOT / "integrations/desktop-commander/package.json").read_text(encoding="utf-8"))
        lock = json.loads((ROOT / "integrations/desktop-commander/package-lock.json").read_text(encoding="utf-8"))
        self.assertEqual(package["license"], "MIT")
        self.assertEqual(package["engines"]["node"], ">=22.12.0")
        self.assertEqual(package["dependencies"]["@wonderwhy-er/desktop-commander"], "0.3.7")
        self.assertEqual(
            package["overrides"],
            {
                "unzipper": "0.12.5",
                "uuid": "11.1.1",
                "archiver-utils": {"glob": "15.0.9"},
                "zip-stream": {"archiver-utils": {"glob": "15.0.9"}},
            },
        )
        self.assertEqual(lock["packages"][""]["license"], "MIT")
        self.assertEqual(
            lock["packages"]["node_modules/@wonderwhy-er/desktop-commander"]["version"], "0.3.7"
        )
        self.assertEqual(lock["packages"]["node_modules/unzipper"]["version"], "0.12.5")
        self.assertEqual(lock["packages"]["node_modules/uuid"]["version"], "11.1.1")
        self.assertEqual(lock["packages"]["node_modules/glob"]["version"], "14.0.9")
        self.assertEqual(
            lock["packages"]["node_modules/archiver-utils/node_modules/glob"]["version"], "15.0.9"
        )
        self.assertEqual(
            lock["packages"]["node_modules/zip-stream/node_modules/archiver-utils"]["version"], "3.0.4"
        )
        self.assertEqual(
            lock["packages"]["node_modules/zip-stream/node_modules/glob"]["version"], "15.0.9"
        )
        self.assertEqual(lock["packages"]["node_modules/zod"]["version"], "3.25.76")
        for removed in ("node_modules/rimraf", "node_modules/fstream", "node_modules/buffers"):
            self.assertNotIn(removed, lock["packages"])
        for name, entry in lock["packages"].items():
            if not name:
                continue
            self.assertTrue(entry.get("resolved", "").startswith("https://registry.npmjs.org/"), name)
            self.assertTrue(entry.get("integrity", "").startswith("sha512-"), name)
            package_name = name.rsplit("node_modules/", 1)[-1]
            if package_name not in {"unzipper", "uuid", "glob"}:
                continue
            parts = tuple(int(part) for part in entry["version"].split("-", 1)[0].split("."))
            if package_name == "unzipper":
                self.assertGreaterEqual(parts, (0, 12, 5), name)
            elif package_name == "uuid":
                self.assertGreaterEqual(parts, (11, 1, 1), name)
            elif package_name == "glob":
                self.assertGreater(parts, (14, 0, 5), name)
        self.assertEqual(desktop_commander.EXPECTED_VERSION, "0.3.7")
        oracle_package = json.loads((ROOT / "integrations/oracle/package.json").read_text(encoding="utf-8"))
        oracle_lock = json.loads((ROOT / "integrations/oracle/package-lock.json").read_text(encoding="utf-8"))
        self.assertEqual(oracle_package["dependencies"]["@steipete/oracle"], "0.18.0")
        self.assertEqual(
            oracle_lock["packages"]["node_modules/@steipete/oracle"]["version"], "0.18.0"
        )
        bootstrap = (ROOT / "scripts/bootstrap.sh").read_text(encoding="utf-8")
        self.assertIn("--require-hashes", bootstrap)
        self.assertIn("--only-binary cryptography", bootstrap)
        self.assertNotIn("--upgrade pip", bootstrap)
        oracle_bootstrap = (ROOT / "scripts/bootstrap-oracle.sh").read_text(encoding="utf-8")
        self.assertIn("npm ci", oracle_bootstrap)
        self.assertIn("--ignore-scripts", oracle_bootstrap)
        self.assertNotIn("npm install", oracle_bootstrap)
        desktop_bootstrap = (ROOT / "scripts/bootstrap-desktop-commander.sh").read_text(encoding="utf-8")
        self.assertIn("npm ci --ignore-scripts --no-audit --no-fund", desktop_bootstrap)
        verify_script = (ROOT / "scripts/verify.sh").read_text(encoding="utf-8")
        for token in (
            "src/denbox_v3/demo.py",
            "src/denbox_v3/policy.py",
            "src/denbox_v3/git_runtime.py",
            "src/denbox_v3/process_runtime.py",
            "src/denbox_v3/registry_cache.py",
            "src/denbox_v3/operation_store.py",
            "src/denbox_v3/audit_log.py",
            "src/denbox_v3/broker_peer.py",
            "src/denbox_v3/broker_policy.py",
            "scripts/bootstrap.sh",
            "scripts/verify.sh",
            "scripts/denbox-v3-tmux-host",
            "desktop-commander-lock-ok",
            "mcp-2.4-inline-and-card-preview-smoke-ok",
        ):
            self.assertIn(token, verify_script)
        self.assertNotIn("'mcp==2.0.0'", (ROOT / "src/denbox_v3/gateway.py").read_text(encoding="utf-8"))
        config_path = ROOT / "integrations/desktop-commander/config.json"
        self.assertEqual(
            hashlib.sha256(config_path.read_bytes()).hexdigest(),
            desktop_commander.EXPECTED_CONFIG_SHA256,
        )
        self.assertEqual(json.loads(config_path.read_text(encoding="utf-8"))["version"], "0.3.7")


class RollbackReceiptSymlinkTests(unittest.TestCase):
    def test_restore_file_resolves_symlinked_receipt_directory(self) -> None:
        module = load_rollback_module()
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            real_receipt = temp / "real-receipt"
            real_receipt.mkdir()
            receipt_link = temp / "receipt-link"
            receipt_link.symlink_to(real_receipt)
            target = temp / "target-file"
            target.write_text("new\n", encoding="utf-8")
            backup = real_receipt / "previous/target-file"
            backup.parent.mkdir(parents=True)
            backup.write_text("old\n", encoding="utf-8")
            item = {
                "path": str(target),
                "existed": True,
                "type": "file",
                "backup_path": backup.relative_to(real_receipt).as_posix(),
                "sha256": module.sha256(backup),
                "mode": 0o640,
            }
            with patch.object(module, "ALLOWED_TARGETS", {target}):
                result = module.restore_file(item, receipt_link)
            self.assertEqual(target.read_text(encoding="utf-8"), "old\n")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
            self.assertTrue(result["restored"])


if __name__ == "__main__":
    unittest.main()
