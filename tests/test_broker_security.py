from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import struct
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from denbox_v3 import admin_broker, broker_peer, broker_policy

YAML_AVAILABLE = importlib.util.find_spec("yaml") is not None


class FakePeerSocket:
    def __init__(self, *, peercred=None, peereid=None, raise_error=False):
        self.peercred = peercred
        self.peereid = peereid
        self.raise_error = raise_error

    def getsockopt(self, level, option, size):
        if self.raise_error or self.peercred is None:
            raise OSError("no peer credentials")
        return struct.pack("3i", *self.peercred)

    def getpeereid(self):
        if self.raise_error or self.peereid is None:
            raise OSError("no peer credentials")
        return self.peereid


class FakeWriter:
    def __init__(self, transport_socket):
        self.transport_socket = transport_socket
        self.written = b""
        self.closed = False
        self.closed_waited = False

    def get_extra_info(self, name):
        if name == "socket":
            return self.transport_socket
        return None

    def write(self, data):
        self.written += data

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        self.closed_waited = True


class BrokerEnv:
    def __init__(self, test_case: unittest.TestCase):
        self.root = Path(tempfile.mkdtemp(prefix="dbroker-")).resolve()
        test_case.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.policy_path = self.root / "policy.json"
        self.grants_dir = self.root / "grants"
        self.audit_path = self.root / "audit.jsonl"
        self.backups = self.root / "backups"
        for target, name, value in (
            (broker_policy, "POLICY_PATH", self.policy_path),
            (broker_policy, "GRANTS_DIR", self.grants_dir),
            (broker_policy, "TRUSTED_UID", os.getuid()),
            (admin_broker, "AUDIT", self.audit_path),
            (admin_broker, "BACKUPS", self.backups),
        ):
            patcher = patch.object(target, name, value)
            patcher.start()
            test_case.addCleanup(patcher.stop)

    def write_policy(self, document: dict, *, path: Path | None = None, mode: int = 0o644) -> Path:
        target = self.policy_path if path is None else path
        target.write_text(json.dumps(document), encoding="utf-8")
        os.chmod(target, mode)
        return target

    def write_raw_policy(self, text: str, *, suffix: str = ".json", mode: int = 0o644) -> Path:
        target = self.root / f"policy-raw{suffix}"
        target.write_text(text, encoding="utf-8")
        os.chmod(target, mode)
        return target

    def make_grants_dir(self, mode: int = 0o700) -> Path:
        self.grants_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.grants_dir, mode)
        return self.grants_dir

    def make_write_root(self, name: str = "configs") -> Path:
        root = self.root / name
        root.mkdir(parents=True, exist_ok=True)
        os.chmod(root, 0o755)
        return root

    def audit_records(self) -> list[dict]:
        if not self.audit_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]


def future_timestamp(seconds: int = 3600) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()


def past_timestamp(seconds: int = 3600) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()


def grant_document(grant_id: str = "g1", action: str = "write_config", **overrides) -> dict:
    document = {
        "schema": broker_policy.GRANT_SCHEMA,
        "grant_id": grant_id,
        "action": action,
        "max_uses": 1,
    }
    document.update(overrides)
    return document


class PeerIdentityTests(unittest.TestCase):
    def test_linux_peercred_credentials_are_parsed(self) -> None:
        writer = FakeWriter(FakePeerSocket(peercred=(4242, 501, 20)))
        with patch.object(broker_peer.socket, "SO_PEERCRED", 17, create=True):
            identity = broker_peer.peer_identity(writer)
        self.assertEqual(identity, broker_peer.PeerIdentity(uid=501, gid=20, pid=4242))
        self.assertEqual(identity.as_dict(), {"uid": 501, "gid": 20, "pid": 4242})

    def test_getpeereid_fallback_is_used_without_peercred(self) -> None:
        writer = FakeWriter(FakePeerSocket(peereid=(700, 20)))
        with patch.object(broker_peer.socket, "SO_PEERCRED", None, create=True):
            identity = broker_peer.peer_identity(writer)
        self.assertEqual(identity, broker_peer.PeerIdentity(uid=700, gid=20, pid=None))

    def test_peer_identity_fails_closed_when_credentials_are_unavailable(self) -> None:
        with patch.object(broker_peer.socket, "SO_PEERCRED", None, create=True):
            with self.assertRaises(broker_peer.PeerIdentityError):
                broker_peer.peer_identity(FakeWriter(None))
            with self.assertRaises(broker_peer.PeerIdentityError):
                broker_peer.peer_identity(FakeWriter(object()))
            with self.assertRaises(broker_peer.PeerIdentityError):
                broker_peer.peer_identity(FakeWriter(FakePeerSocket(raise_error=True)))
            with self.assertRaises(broker_peer.PeerIdentityError):
                broker_peer.peer_identity(FakeWriter(FakePeerSocket(peercred=(1, -1, 20))))

    def test_allowed_peer_uids_are_root_and_configured_owner(self) -> None:
        with patch.dict(os.environ, {"DENBOX_OWNER_UID": "4321"}):
            self.assertEqual(broker_peer.allowed_peer_uids(), frozenset({0, 4321}))
        with patch.dict(os.environ, {"DENBOX_OWNER_UID": "not-a-uid"}):
            self.assertEqual(broker_peer.allowed_peer_uids(), frozenset({0}))
        clean = {
            key: value
            for key, value in os.environ.items()
            if key not in {"DENBOX_OWNER_UID", "DENBOX_OWNER_USER"}
        }
        with patch.dict(os.environ, clean, clear=True):
            with patch.object(broker_peer.pwd, "getpwnam") as getpwnam:
                getpwnam.return_value = type("Entry", (), {"pw_uid": 2222})()
                self.assertEqual(broker_peer.allowed_peer_uids(), frozenset({0, 2222}))
                getpwnam.assert_called_with("owner")
                getpwnam.side_effect = KeyError("owner")
                self.assertEqual(broker_peer.allowed_peer_uids(), frozenset({0}))
        with patch.dict(os.environ, {"DENBOX_OWNER_USER": "alice"}):
            with patch.object(broker_peer.pwd, "getpwnam") as getpwnam:
                getpwnam.return_value = type("Entry", (), {"pw_uid": 2222})()
                self.assertEqual(broker_peer.allowed_peer_uids(), frozenset({0, 2222}))
                getpwnam.assert_called_with("alice")

    def test_peer_is_authorized_checks_uid_membership(self) -> None:
        owner = broker_peer.PeerIdentity(uid=501, gid=20, pid=1)
        rogue = broker_peer.PeerIdentity(uid=1001, gid=20, pid=2)
        self.assertTrue(broker_peer.peer_is_authorized(owner, frozenset({0, 501})))
        self.assertFalse(broker_peer.peer_is_authorized(rogue, frozenset({0, 501})))
        self.assertFalse(broker_peer.peer_is_authorized(owner, frozenset()))


class PeerHandleTests(unittest.IsolatedAsyncioTestCase):
    def make_reader(self, payload: bytes) -> asyncio.StreamReader:
        reader = asyncio.StreamReader()
        reader.feed_data(payload)
        reader.feed_eof()
        return reader

    async def test_handle_rejects_unauthorized_peer_before_dispatch(self) -> None:
        env = BrokerEnv(self)
        writer = FakeWriter(FakePeerSocket(peercred=(1234, 1001, 20)))
        dispatch_mock = AsyncMock(side_effect=AssertionError("dispatch must not run"))
        with (
            patch.object(broker_peer.socket, "SO_PEERCRED", 17, create=True),
            patch.object(broker_peer, "allowed_peer_uids", return_value=frozenset({0, 501})),
            patch.object(admin_broker, "dispatch", dispatch_mock),
        ):
            await admin_broker.handle(
                self.make_reader(b'{"action":"audit_tail","lines":1}\n'),
                writer,
            )
        response = json.loads(writer.written.decode("utf-8"))
        self.assertFalse(response["ok"])
        self.assertEqual(response["error_code"], "PEER_UNAUTHORIZED")
        self.assertIn("1001", response["error"])
        dispatch_mock.assert_not_called()
        self.assertTrue(writer.closed)
        self.assertTrue(writer.closed_waited)
        records = env.audit_records()
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["action"])
        self.assertEqual(records[0]["peer"], {"uid": 1001, "gid": 20, "pid": 1234})
        self.assertFalse(records[0]["ok"])
        self.assertTrue(records[0]["result"].startswith("denied:"))

    async def test_handle_rejects_when_peer_identity_is_unavailable(self) -> None:
        env = BrokerEnv(self)
        writer = FakeWriter(None)
        dispatch_mock = AsyncMock(side_effect=AssertionError("dispatch must not run"))
        with patch.object(admin_broker, "dispatch", dispatch_mock):
            await admin_broker.handle(self.make_reader(b"{}\n"), writer)
        response = json.loads(writer.written.decode("utf-8"))
        self.assertFalse(response["ok"])
        self.assertEqual(response["error_code"], "PEER_IDENTITY_UNAVAILABLE")
        dispatch_mock.assert_not_called()
        records = env.audit_records()
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["peer"])
        self.assertTrue(records[0]["result"].startswith("denied:"))

    async def test_handle_forwards_authorized_peer_to_dispatch_and_audits(self) -> None:
        env = BrokerEnv(self)
        env.audit_path.write_text('{"seeded":true}\n', encoding="utf-8")
        writer = FakeWriter(FakePeerSocket(peercred=(555, 501, 20)))
        with (
            patch.object(broker_peer.socket, "SO_PEERCRED", 17, create=True),
            patch.object(broker_peer, "allowed_peer_uids", return_value=frozenset({0, 501})),
        ):
            await admin_broker.handle(
                self.make_reader(b'{"action":"audit_tail","lines":1}\n'),
                writer,
            )
        response = json.loads(writer.written.decode("utf-8"))
        self.assertTrue(response["ok"])
        self.assertEqual(response["records"], ['{"seeded":true}'])
        records = env.audit_records()
        self.assertEqual(records[0], {"seeded": True})
        latest = records[-1]
        self.assertEqual(latest["action"], "audit_tail")
        self.assertEqual(latest["peer"], {"uid": 501, "gid": 20, "pid": 555})
        self.assertTrue(latest["ok"])

    async def test_handle_audits_malformed_and_oversized_requests(self) -> None:
        env = BrokerEnv(self)
        writer = FakeWriter(FakePeerSocket(peercred=(600, 501, 20)))
        with (
            patch.object(broker_peer.socket, "SO_PEERCRED", 17, create=True),
            patch.object(broker_peer, "allowed_peer_uids", return_value=frozenset({0, 501})),
        ):
            await admin_broker.handle(self.make_reader(b"not-json\n"), writer)
            malformed = json.loads(writer.written.decode("utf-8"))
            writer2 = FakeWriter(FakePeerSocket(peercred=(600, 501, 20)))
            await admin_broker.handle(self.make_reader(b"[1,2,3]\n"), writer2)
            not_object = json.loads(writer2.written.decode("utf-8"))
            writer3 = FakeWriter(FakePeerSocket(peercred=(600, 501, 20)))
            with patch.object(admin_broker, "MAX_REQUEST", 16):
                await admin_broker.handle(
                    self.make_reader(b'{"action":"audit_tail","lines":1}\n'),
                    writer3,
                )
            oversized = json.loads(writer3.written.decode("utf-8"))
        self.assertEqual(malformed, {"ok": False, "error": "request must be valid JSON"})
        self.assertEqual(not_object, {"ok": False, "error": "request must be an object"})
        self.assertEqual(oversized, {"ok": False, "error": "request is empty or too large"})
        records = env.audit_records()
        self.assertEqual(len(records), 3)
        for record in records:
            self.assertFalse(record["ok"])
            self.assertEqual(record["peer"]["uid"], 501)
            self.assertTrue(record["result"].startswith("error:"))

    async def test_handle_dispatch_errors_and_denials_are_audited_once(self) -> None:
        env = BrokerEnv(self)
        writer = FakeWriter(FakePeerSocket(peercred=(700, 501, 20)))
        with (
            patch.object(broker_peer.socket, "SO_PEERCRED", 17, create=True),
            patch.object(broker_peer, "allowed_peer_uids", return_value=frozenset({0, 501})),
        ):
            await admin_broker.handle(
                self.make_reader(b'{"action":"unsupported-action"}\n'),
                writer,
            )
            error_response = json.loads(writer.written.decode("utf-8"))
            records = env.audit_records()
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["action"], "unsupported-action")
            self.assertEqual(records[0]["peer"]["uid"], 501)
            self.assertFalse(records[0]["ok"])

            env.write_policy({"schema_version": 1, "actions": {"package_upgrade": "deny"}})
            denied_writer = FakeWriter(FakePeerSocket(peercred=(701, 501, 20)))
            await admin_broker.handle(
                self.make_reader(b'{"action":"package_upgrade"}\n'),
                denied_writer,
            )
            denied_response = json.loads(denied_writer.written.decode("utf-8"))
            records = env.audit_records()
        self.assertFalse(error_response["ok"])
        self.assertIn("unsupported action", error_response["error"])
        self.assertFalse(denied_response["ok"])
        self.assertEqual(denied_response["error_code"], "BROKER_AUTHORIZATION_DENIED")
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1]["action"], "package_upgrade")
        self.assertEqual(records[1]["peer"], {"uid": 501, "gid": 20, "pid": 701})
        self.assertEqual(records[1]["authorization"]["decision"], "deny")
        self.assertEqual(records[1]["authorization"]["mode"], "deny")
        self.assertFalse(records[1]["ok"])

    async def test_real_unix_socket_round_trip_checks_peer_identity(self) -> None:
        env = BrokerEnv(self)
        env.audit_path.write_text('{"seeded":2}\n', encoding="utf-8")
        socket_path = env.root / "admin.sock"
        server = await asyncio.start_unix_server(
            admin_broker.handle,
            path=str(socket_path),
            limit=admin_broker.MAX_REQUEST + 1,
        )
        try:
            with patch.object(
                broker_peer,
                "allowed_peer_uids",
                return_value=frozenset({0, os.getuid()}),
            ):
                reader, writer = await asyncio.open_unix_connection(str(socket_path))
                writer.write(b'{"action":"audit_tail","lines":1}\n')
                await writer.drain()
                raw = await reader.readline()
                writer.close()
                await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()
        response = json.loads(raw.decode("utf-8"))
        self.assertTrue(response["ok"])
        self.assertEqual(response["records"], ['{"seeded":2}'])
        records = env.audit_records()
        self.assertEqual(records[-1]["peer"]["uid"], os.getuid())
        self.assertEqual(records[-1]["action"], "audit_tail")


class BrokerPolicyTests(unittest.TestCase):
    def test_absent_policy_requires_root_minted_grant_by_default(self) -> None:
        env = BrokerEnv(self)
        self.assertFalse(env.policy_path.exists())
        policy = broker_policy.load_policy()
        self.assertEqual(policy.source, "default")
        self.assertEqual(policy.default_mode, "grant")
        self.assertEqual(
            set(policy.action_modes),
            set(broker_policy.PRIVILEGED_ACTIONS),
        )
        self.assertTrue(all(mode == "grant" for mode in policy.action_modes.values()))
        self.assertEqual(
            tuple(str(root) for root in policy.write_roots),
            ("/etc/systemd/system", "/etc/tinyproxy"),
        )
        self.assertEqual(
            policy.write_modes,
            frozenset({0o644, 0o640, 0o600, 0o755}),
        )
        decision = broker_policy.authorize_privileged_action(
            "write_config",
            {"approved": True, "approved_export": True},
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.decision, "deny")
        self.assertEqual(decision.mode, "grant")
        self.assertIn("valid grant_id", decision.reason)
        self.assertIn("not authority", decision.reason)
        summary = broker_policy.describe_policy()
        self.assertEqual(summary["status"], "default")
        self.assertEqual(summary["error"], None)
        self.assertEqual(summary["sha256"], policy.sha256)
        self.assertEqual(summary["default_mode"], "grant")
        self.assertNotIn("/etc/cron.d", summary["write_roots"])
        self.assertNotIn("/opt/denbox-v3", summary["write_roots"])
        self.assertNotIn("/usr/local/bin", summary["write_roots"])

    def test_policy_without_default_mode_stays_grant_only(self) -> None:
        env = BrokerEnv(self)
        env.write_policy({"schema_version": 1})
        policy = broker_policy.load_policy()
        self.assertEqual(policy.default_mode, "grant")
        decision = broker_policy.authorize_privileged_action(
            "package_upgrade",
            {"approved": True},
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.mode, "grant")

    def test_policy_modes_allow_grant_deny_and_write_config_overrides(self) -> None:
        env = BrokerEnv(self)
        root = env.make_write_root()
        env.write_policy(
            {
                "schema_version": 1,
                "default_mode": "allow",
                "actions": {
                    "write_config": "grant",
                    "package_upgrade": "deny",
                },
                "write_config": {
                    "roots": [str(root)],
                    "modes": [0o644, 0o600],
                },
            }
        )
        policy = broker_policy.load_policy()
        self.assertEqual(policy.mode_for("write_config"), "grant")
        self.assertEqual(policy.mode_for("package_upgrade"), "deny")
        self.assertEqual(policy.mode_for("service_action"), "allow")
        self.assertEqual(policy.write_roots, (root,))
        self.assertEqual(policy.write_modes, frozenset({0o644, 0o600}))
        self.assertEqual(policy.source, str(env.policy_path))

    def test_policy_rejects_non_authority_fields_and_malformed_documents(self) -> None:
        env = BrokerEnv(self)
        invalid_documents = [
            [],
            {"schema_version": 2},
            {"schema_version": "1"},
            {"schema_version": True},
            {"schema_version": 1, "approved": True},
            {"schema_version": 1, "actions": {"not_an_action": "allow"}},
            {"schema_version": 1, "actions": {"write_config": "maybe"}},
            {"schema_version": 1, "default_mode": "workspace"},
            {"schema_version": 1, "actions": []},
            {"schema_version": 1, "write_config": {"roots": ["relative/path"]}},
            {"schema_version": 1, "write_config": {"roots": ["/"]}},
            {"schema_version": 1, "write_config": {"roots": ["/etc/systemd/system/../cron.d"]}},
            {"schema_version": 1, "write_config": {"roots": []}},
            {"schema_version": 1, "write_config": {"modes": [0o777]}},
            {"schema_version": 1, "write_config": {"modes": [0o666]}},
            {"schema_version": 1, "write_config": {"modes": [0o1644]}},
            {"schema_version": 1, "write_config": {"modes": [True]}},
            {"schema_version": 1, "write_config": {"modes": []}},
            {"schema_version": 1, "write_config": {"extra": True}},
        ]
        for index, document in enumerate(invalid_documents):
            with self.subTest(index=index, document=document):
                env.write_policy(document)
                with self.assertRaises(broker_policy.PolicyError):
                    broker_policy.load_policy()
                decision = broker_policy.authorize_privileged_action("write_config", {})
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.decision, "error")
                self.assertIn("root policy is invalid", decision.reason)
                self.assertEqual(broker_policy.describe_policy()["status"], "invalid")
        raw = env.write_raw_policy("{not valid json")
        with patch.object(broker_policy, "POLICY_PATH", raw):
            with self.assertRaises(broker_policy.PolicyError):
                broker_policy.load_policy()

    def test_policy_file_trust_checks_fail_closed(self) -> None:
        env = BrokerEnv(self)
        env.write_policy({"schema_version": 1})
        with patch.object(broker_policy, "TRUSTED_UID", os.getuid() + 1000):
            with self.assertRaisesRegex(broker_policy.PolicyError, "must be owned by uid"):
                broker_policy.load_policy()
        os.chmod(env.policy_path, 0o664)
        with self.assertRaisesRegex(broker_policy.PolicyError, "group- or world-writable"):
            broker_policy.load_policy()
        os.chmod(env.policy_path, 0o644)
        link = env.root / "policy-link.json"
        link.symlink_to(env.policy_path)
        with patch.object(broker_policy, "POLICY_PATH", link):
            with self.assertRaisesRegex(broker_policy.PolicyError, "symbolic link"):
                broker_policy.load_policy()
        directory = env.root / "policy-dir"
        directory.mkdir()
        with patch.object(broker_policy, "POLICY_PATH", directory):
            with self.assertRaisesRegex(broker_policy.PolicyError, "could not be opened safely|regular file"):
                broker_policy.load_policy()

    @unittest.skipUnless(YAML_AVAILABLE, "PyYAML is not installed")
    def test_yaml_policy_document_is_supported(self) -> None:
        env = BrokerEnv(self)
        text = (
            "schema_version: 1\n"
            "default_mode: allow\n"
            "actions:\n"
            "  package_upgrade: deny\n"
            "  write_config: grant\n"
            "write_config:\n"
            "  roots:\n"
            "    - /etc/systemd/system\n"
            "  modes: [0644, 0600]\n"
        )
        path = env.write_raw_policy(text, suffix=".yaml")
        with patch.object(broker_policy, "POLICY_PATH", path):
            policy = broker_policy.load_policy()
            summary = broker_policy.describe_policy()
        self.assertEqual(policy.mode_for("package_upgrade"), "deny")
        self.assertEqual(policy.mode_for("write_config"), "grant")
        self.assertEqual(policy.write_modes, frozenset({0o644, 0o600}))
        self.assertEqual(policy.write_roots, (Path("/etc/systemd/system"),))
        self.assertEqual(summary["status"], "loaded")
        self.assertTrue(summary["source"].endswith(".yaml"))

class BrokerPolicyTrustedUidTests(unittest.TestCase):
    def test_root_broker_always_trusts_uid_zero(self) -> None:
        with patch.dict(os.environ, {"DENBOX_BROKER_TRUSTED_UID": "501"}):
            with patch.object(broker_policy.os, "geteuid", return_value=0):
                self.assertEqual(broker_policy._trusted_uid(), 0)
            with patch.object(broker_policy.os, "geteuid", return_value=501):
                self.assertEqual(broker_policy._trusted_uid(), 501)
        with patch.dict(os.environ, {"DENBOX_BROKER_TRUSTED_UID": "bad"}):
            with patch.object(broker_policy.os, "geteuid", return_value=501):
                self.assertEqual(broker_policy._trusted_uid(), 0)


class GrantAuthorizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.env = BrokerEnv(self)
        self.env.make_grants_dir()
        self.env.write_policy(
            {
                "schema_version": 1,
                "actions": {"write_config": "grant"},
            }
        )
        self.request = {
            "action": "write_config",
            "path": "/etc/systemd/system/example.service",
            "content": "unit",
            "approved": True,
        }

    def mint(self, document: dict | None = None) -> dict:
        return broker_policy.mint_grant(document or grant_document())

    def test_grant_mode_denies_caller_booleans_without_grant(self) -> None:
        decision = broker_policy.authorize_privileged_action("write_config", self.request)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.mode, "grant")
        self.assertEqual(decision.decision, "deny")
        self.assertIn("grant_id", decision.reason)
        self.assertIn("not authority", decision.reason)
        self.assertEqual(
            broker_policy.authorize_privileged_action(
                "write_config",
                {**self.request, "grant_id": "missing"},
            ).allowed,
            False,
        )

    def test_minted_grant_is_consumed_once_with_constraints(self) -> None:
        minted = self.mint(
            grant_document(
                "g1",
                constraints={"path": self.request["path"]},
                expires_at=future_timestamp(),
            )
        )
        self.assertEqual(minted["used"], 0)
        self.assertIn("issued_at", minted)
        grant_file = self.env.grants_dir / "g1.json"
        self.assertEqual(stat.S_IMODE(grant_file.stat().st_mode), 0o600)
        decision = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "g1"},
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.decision, "grant")
        self.assertEqual(decision.grant_id, "g1")
        self.assertEqual(decision.policy_sha256, broker_policy.load_policy().sha256)
        stored = json.loads(grant_file.read_text(encoding="utf-8"))
        self.assertEqual(stored["used"], 1)
        self.assertIn("used_at", stored)
        replay = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "g1"},
        )
        self.assertFalse(replay.allowed)
        self.assertIn("already been consumed", replay.reason)

    def test_multi_use_grant_enforces_constraints_expiry_and_deny_mode(self) -> None:
        self.mint(
            grant_document(
                "multi",
                constraints={"path": self.request["path"]},
                max_uses=2,
            )
        )
        for _ in range(2):
            decision = broker_policy.authorize_privileged_action(
                "write_config",
                {**self.request, "grant_id": "multi"},
            )
            self.assertTrue(decision.allowed)
        third = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "multi"},
        )
        self.assertFalse(third.allowed)
        self.assertIn("already been consumed", third.reason)

        self.mint(
            grant_document(
                "wrong-action",
                action="service_action",
            )
        )
        wrong = broker_policy.authorize_privileged_action(
            "service_action",
            {"action": "service_action", "service": "example.service", "grant_id": "wrong-action"},
        )
        # Constraint-free grant authorizes its own action only.
        self.assertTrue(wrong.allowed)
        cross = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "wrong-action"},
        )
        self.assertFalse(cross.allowed)
        self.assertIn("does not match the requested action", cross.reason)

        self.mint(grant_document("mismatch", constraints={"path": "/elsewhere"}))
        mismatch = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "mismatch"},
        )
        self.assertFalse(mismatch.allowed)
        self.assertIn("path constraint does not match", mismatch.reason)

        self.mint(grant_document("missing-field", constraints={"service": "example.service"}))
        missing = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "missing-field"},
        )
        self.assertFalse(missing.allowed)
        self.assertIn("requires service constraint", missing.reason)

        self.mint(grant_document("expired", expires_at=past_timestamp()))
        expired = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "expired"},
        )
        self.assertFalse(expired.allowed)
        self.assertIn("expired", expired.reason)

        self.mint(grant_document("future", expires_at=future_timestamp(600)))
        too_late = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "future"},
            now=datetime.now(UTC) + timedelta(seconds=900),
        )
        self.assertFalse(too_late.allowed)
        self.assertIn("expired", too_late.reason)

        self.env.write_policy(
            {
                "schema_version": 1,
                "actions": {"write_config": "deny"},
            }
        )
        self.mint(grant_document("unused", constraints={"path": self.request["path"]}))
        denied = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "unused"},
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.mode, "deny")
        self.assertIn("denied by root-controlled broker policy", denied.reason)
        self.assertEqual(
            json.loads((self.env.grants_dir / "unused.json").read_text(encoding="utf-8"))["used"],
            0,
        )

    def test_explicit_allow_opt_in_ignores_caller_booleans_and_grant_ids(self) -> None:
        self.env.write_policy({"schema_version": 1, "default_mode": "allow"})
        decision = broker_policy.authorize_privileged_action(
            "package_upgrade",
            {"approved": False, "grant_id": "not-checked"},
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.mode, "allow")
        self.assertEqual(decision.decision, "allow")

    def test_grant_consumption_fails_closed_if_durability_sync_fails(self) -> None:
        self.mint(grant_document("sync-fail", constraints={"path": self.request["path"]}))
        with patch.object(broker_policy, "_fsync_directory", return_value=False):
            decision = broker_policy.authorize_privileged_action(
                "write_config",
                {**self.request, "grant_id": "sync-fail"},
            )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.decision, "deny")
        self.assertIn("durably recorded", decision.reason)
        stored = json.loads(
            (self.env.grants_dir / "sync-fail.json").read_text(encoding="utf-8")
        )
        self.assertEqual(stored["used"], 1)
        replay = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "sync-fail"},
        )
        self.assertFalse(replay.allowed)
        self.assertIn("already been consumed", replay.reason)

    def test_mint_grant_validation_and_store_trust_failures(self) -> None:
        with self.assertRaisesRegex(broker_policy.GrantError, "schema"):
            broker_policy.mint_grant({**grant_document(), "schema": "wrong"})
        with self.assertRaisesRegex(broker_policy.GrantError, "grant_id"):
            broker_policy.mint_grant(grant_document("../escape"))
        with self.assertRaisesRegex(broker_policy.GrantError, "unknown action|not a privileged"):
            broker_policy.mint_grant(grant_document(action="overview"))
        with self.assertRaisesRegex(broker_policy.GrantError, "unknown keys"):
            broker_policy.mint_grant({**grant_document(), "approved": True})
        with self.assertRaisesRegex(broker_policy.GrantError, "unknown fields"):
            broker_policy.mint_grant(grant_document(constraints={"approved": True}))
        with self.assertRaisesRegex(broker_policy.GrantError, "max_uses"):
            broker_policy.mint_grant(grant_document("bool-uses", max_uses=True))
        with self.assertRaisesRegex(broker_policy.GrantError, "between 0 and max_uses"):
            broker_policy.mint_grant(grant_document("overused", used=2))
        with self.assertRaisesRegex(broker_policy.GrantError, "timezone"):
            broker_policy.mint_grant(grant_document("naive", expires_at="2099-01-01T00:00:00"))
        self.mint(grant_document("duplicate"))
        with self.assertRaisesRegex(broker_policy.GrantError, "refusing to overwrite"):
            broker_policy.mint_grant(grant_document("duplicate"))

        os.chmod(self.env.grants_dir, 0o755)
        with self.assertRaisesRegex(broker_policy.GrantError, "private"):
            broker_policy.mint_grant(grant_document("insecure-dir"))
        os.chmod(self.env.grants_dir, 0o700)

        os.chmod(self.env.grants_dir / "duplicate.json", 0o644)
        decision = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "duplicate"},
        )
        self.assertFalse(decision.allowed)
        self.assertIn("private", decision.reason)
        os.chmod(self.env.grants_dir / "duplicate.json", 0o600)

        link = self.env.grants_dir / "linked.json"
        link.symlink_to(self.env.grants_dir / "duplicate.json")
        decision = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "linked"},
        )
        self.assertFalse(decision.allowed)
        self.assertIn("symbolic link", decision.reason)

        spoof = self.env.grants_dir / "spoof.json"
        spoof.write_text(json.dumps(grant_document("other-id")), encoding="utf-8")
        os.chmod(spoof, 0o600)
        decision = broker_policy.authorize_privileged_action(
            "write_config",
            {**self.request, "grant_id": "spoof"},
        )
        self.assertFalse(decision.allowed)
        self.assertIn("does not match its record path", decision.reason)

        with patch.object(broker_policy, "TRUSTED_UID", os.getuid() + 1000):
            decision = broker_policy.authorize_privileged_action(
                "write_config",
                {**self.request, "grant_id": "duplicate"},
            )
            self.assertFalse(decision.allowed)
            self.assertIn("owned by uid", decision.reason)

        missing_root = self.env.root / "absent-grants"
        with patch.object(broker_policy, "GRANTS_DIR", missing_root):
            decision = broker_policy.authorize_privileged_action(
                "write_config",
                {**self.request, "grant_id": "duplicate"},
            )
            self.assertFalse(decision.allowed)
            self.assertIn("not provisioned", decision.reason)


class WriteConfigBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.env = BrokerEnv(self)
        self.write_root = self.env.make_write_root()
        self.env.write_policy(
            {
                "schema_version": 1,
                "write_config": {"roots": [str(self.write_root)]},
            }
        )

    def test_default_roots_and_denied_paths_are_rejected(self) -> None:
        with patch.object(broker_policy, "POLICY_PATH", self.env.root / "absent-policy.json"):
            self.assertEqual(
                tuple(str(root) for root in broker_policy.load_policy().write_roots),
                ("/etc/systemd/system", "/etc/tinyproxy"),
            )
            if not Path("/etc").is_symlink():
                self.assertEqual(
                    admin_broker.config_path("/etc/systemd/system/agent.service"),
                    Path("/etc/systemd/system/agent.service"),
                )
                self.assertEqual(
                    admin_broker.config_path("/etc/tinyproxy/tinyproxy.conf"),
                    Path("/etc/tinyproxy/tinyproxy.conf"),
                )
            for value in (
                "/etc/cron.d/backdoor",
                "/opt/denbox-v3/current/src/denbox_v3/owner.py",
                "/usr/local/bin/payload",
                "/etc/shadow",
                "/etc/shadow/child",
                "/etc/sudoers.d/agent",
                "/etc/ssh/sshd_config",
                "/home/owner/.bashrc",
                "/root/.ssh/authorized_keys",
                "/var/lib/cloudflared/config.yml",
                "/etc/systemd/system",
            ):
                with self.subTest(path=value):
                    with self.assertRaises(admin_broker.RequestError):
                        admin_broker.config_path(value)
            for value in (
                None,
                42,
                "",
                "relative/config",
                "/etc/systemd/system/../cron.d/x",
                "/etc/systemd/system/./x",
                "/etc/systemd/system//x",
                "/etc/systemd/system/x\x00y",
                "/etc/systemd/system/",
            ):
                with self.subTest(path=value):
                    with self.assertRaises(admin_broker.RequestError):
                        admin_broker.config_path(value)

    def test_policy_cannot_re_enable_denied_paths(self) -> None:
        self.env.write_policy(
            {
                "schema_version": 1,
                "write_config": {"roots": ["/etc/shadow"]},
            }
        )
        with self.assertRaisesRegex(admin_broker.RequestError, "identity, credential, and home"):
            admin_broker.config_path("/etc/shadow/child")
        self.env.write_policy(
            {
                "schema_version": 1,
                "write_config": {"roots": ["/home"]},
            }
        )
        with self.assertRaisesRegex(admin_broker.RequestError, "identity, credential, and home"):
            admin_broker.config_path("/home/owner/file")

    def test_write_config_writes_and_backs_up_with_hash_boundary(self) -> None:
        target = self.write_root / "agent.service"
        result = admin_broker.write_config(
            {
                "path": str(target),
                "content": "first\n",
                "mode": 0o644,
            }
        )
        self.assertEqual(result["path"], str(target))
        self.assertIsNone(result["backup"])
        self.assertEqual(result["mode"], "0o644")
        self.assertEqual(result["sha256"], hashlib.sha256(b"first\n").hexdigest())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        self.assertEqual(target.read_text(encoding="utf-8"), "first\n")

        first_hash = result["sha256"]
        with self.assertRaisesRegex(admin_broker.RequestError, "current hash"):
            admin_broker.write_config(
                {
                    "path": str(target),
                    "content": "second\n",
                    "expected_sha256": "0" * 64,
                    "mode": 0o644,
                }
            )
        with self.assertRaisesRegex(admin_broker.RequestError, "current hash"):
            admin_broker.write_config(
                {
                    "path": str(target),
                    "content": "second\n",
                    "mode": 0o644,
                }
            )
        updated = admin_broker.write_config(
            {
                "path": str(target),
                "content": "second\n",
                "expected_sha256": first_hash,
                "mode": 0o600,
            }
        )
        self.assertIsNotNone(updated["backup"])
        backup = Path(updated["backup"])
        self.assertTrue(backup.is_file())
        self.assertEqual(backup.read_text(encoding="utf-8"), "first\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(target.read_text(encoding="utf-8"), "second\n")
        with self.assertRaisesRegex(admin_broker.RequestError, "omitted for a new config"):
            admin_broker.write_config(
                {
                    "path": str(self.write_root / "new.service"),
                    "content": "new\n",
                    "expected_sha256": "a" * 64,
                }
            )

    def test_write_config_rejects_unsafe_modes(self) -> None:
        target = self.write_root / "mode.service"
        for mode in (0o777, 0o666, 0o664, 0o4755, 0o2755, 0o1755, True, "0644", -1):
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(admin_broker.RequestError, "mode"):
                    admin_broker.write_config(
                        {"path": str(target), "content": "x", "mode": mode}
                    )
        self.assertFalse(target.exists())
        self.env.write_policy(
            {
                "schema_version": 1,
                "write_config": {
                    "roots": [str(self.write_root)],
                    "modes": [0o644],
                },
            }
        )
        with self.assertRaisesRegex(admin_broker.RequestError, "mode"):
            admin_broker.write_config(
                {"path": str(target), "content": "x", "mode": 0o600}
            )

    def test_write_config_rejects_symlink_components_and_targets(self) -> None:
        outside_dir = self.env.root / "outside-dir"
        outside_dir.mkdir()
        outside_file = self.env.root / "outside.txt"
        outside_file.write_text("untouched\n", encoding="utf-8")

        final_link = self.write_root / "final.conf"
        final_link.symlink_to(outside_file)
        with self.assertRaisesRegex(admin_broker.RequestError, "symbolic link"):
            admin_broker.write_config(
                {"path": str(final_link), "content": "pwned\n"}
            )
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "untouched\n")

        parent_link = self.write_root / "linked-dir"
        parent_link.symlink_to(outside_dir)
        with self.assertRaisesRegex(admin_broker.RequestError, "symbolic link"):
            admin_broker.write_config(
                {"path": str(parent_link / "deep.conf"), "content": "pwned\n"}
            )
        self.assertFalse((outside_dir / "deep.conf").exists())

        root_link = self.env.root / "root-link"
        root_link.symlink_to(self.write_root)
        self.env.write_policy(
            {
                "schema_version": 1,
                "write_config": {"roots": [str(root_link)]},
            }
        )
        with self.assertRaisesRegex(admin_broker.RequestError, "symbolic link"):
            admin_broker.write_config(
                {"path": str(root_link / "nested.conf"), "content": "pwned\n"}
            )
        self.assertFalse((self.write_root / "nested.conf").exists())


class BrokerAuditTests(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_policy_blocks_privileged_but_not_read_only_dispatch(self) -> None:
        env = BrokerEnv(self)
        env.write_policy({"schema_version": 1, "actions": {"write_config": "maybe"}})
        with self.assertRaisesRegex(admin_broker.AuthorizationError, "root policy is invalid"):
            await admin_broker.dispatch(
                {
                    "action": "write_config",
                    "path": str(env.root / "x.conf"),
                    "content": "x",
                }
            )
        self.assertTrue(all(not record["ok"] for record in env.audit_records()))
        env.audit_path.write_text('{"seeded":3}\n', encoding="utf-8")
        result = await admin_broker.dispatch({"action": "audit_tail", "lines": 1})
        self.assertTrue(result["ok"])
        self.assertEqual(result["records"], ['{"seeded":3}'])

    async def test_dispatch_audits_read_only_and_rejected_requests(self) -> None:
        env = BrokerEnv(self)
        env.audit_path.write_text('{"seed":true}\n', encoding="utf-8")
        result = await admin_broker.dispatch({"action": "audit_tail", "lines": 1})
        self.assertTrue(result["ok"])
        self.assertEqual(result["records"], ['{"seed":true}'])
        with self.assertRaisesRegex(admin_broker.RequestError, "invalid log pattern"):
            await admin_broker.dispatch(
                {
                    "action": "logs",
                    "service": "denbox-v3-owner.service",
                    "pattern": "bad\npattern",
                }
            )
        with self.assertRaisesRegex(admin_broker.RequestError, "unsupported action"):
            await admin_broker.dispatch({"action": "not-a-real-action"})
        records = env.audit_records()
        self.assertEqual(records[0], {"seed": True})
        read_record = records[1]
        self.assertEqual(read_record["action"], "audit_tail")
        self.assertTrue(read_record["ok"])
        self.assertIsNone(read_record["peer"])
        self.assertIsNone(read_record["authorization"])
        self.assertEqual(read_record["result"], "records=1")
        self.assertEqual(read_record["request"], {"action": "audit_tail", "lines": 1})
        log_reject = records[2]
        self.assertEqual(log_reject["action"], "logs")
        self.assertFalse(log_reject["ok"])
        self.assertTrue(log_reject["result"].startswith("error: RequestError:"))
        unsupported = records[3]
        self.assertEqual(unsupported["action"], "not-a-real-action")
        self.assertFalse(unsupported["ok"])
        self.assertIn("unsupported action", unsupported["result"])

    async def test_privileged_dispatch_audits_peer_and_redacts_content(self) -> None:
        env = BrokerEnv(self)
        write_root = env.make_write_root()
        env.write_policy(
            {
                "schema_version": 1,
                "default_mode": "allow",
                "write_config": {"roots": [str(write_root)]},
            }
        )
        peer = broker_peer.PeerIdentity(uid=501, gid=20, pid=99)
        target = write_root / "agent.service"
        result = await admin_broker.dispatch(
            {
                "action": "write_config",
                "path": str(target),
                "content": "secret-value-123",
                "mode": 0o644,
            },
            peer=peer,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(target.read_text(encoding="utf-8"), "secret-value-123")
        records = env.audit_records()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["action"], "write_config")
        self.assertTrue(record["ok"])
        self.assertEqual(record["peer"], {"uid": 501, "gid": 20, "pid": 99})
        self.assertEqual(record["authorization"]["decision"], "allow")
        self.assertEqual(record["authorization"]["mode"], "allow")
        self.assertEqual(
            record["authorization"]["policy_sha256"],
            broker_policy.load_policy().sha256,
        )
        self.assertNotIn("content", record["request"])
        self.assertEqual(record["request"]["content_bytes"], len("secret-value-123"))
        self.assertEqual(
            record["request"]["content_sha256"],
            hashlib.sha256(b"secret-value-123").hexdigest(),
        )
        self.assertIn("sha256=", record["result"])
        self.assertNotIn("secret-value-123", env.audit_path.read_text(encoding="utf-8"))

    async def test_privileged_action_fails_closed_when_audit_is_unavailable(self) -> None:
        env = BrokerEnv(self)
        env.audit_path.mkdir()
        write_mock = MagicMock()
        with patch.object(admin_broker, "write_config", write_mock):
            with self.assertRaisesRegex(
                admin_broker.AuthorizationError,
                "audit log is unavailable",
            ) as raised:
                await admin_broker.dispatch(
                    {
                        "action": "write_config",
                        "path": "/etc/systemd/system/agent.service",
                        "content": "x",
                    }
                )
        write_mock.assert_not_called()
        self.assertEqual(raised.exception.code, "BROKER_AUTHORIZATION_DENIED")

    async def test_symlinked_audit_log_fails_closed_for_privileged_actions(self) -> None:
        env = BrokerEnv(self)
        target = env.root / "audit-target.txt"
        target.write_text("untouched\n", encoding="utf-8")
        env.audit_path.symlink_to(target)
        write_mock = MagicMock()
        with patch.object(admin_broker, "write_config", write_mock):
            with self.assertRaisesRegex(
                admin_broker.AuthorizationError,
                "audit log is unavailable",
            ):
                await admin_broker.dispatch(
                    {
                        "action": "write_config",
                        "path": "/etc/systemd/system/agent.service",
                        "content": "x",
                    }
                )
        write_mock.assert_not_called()
        self.assertEqual(target.read_text(encoding="utf-8"), "untouched\n")

    async def test_grant_mode_denial_and_success_are_audited(self) -> None:
        env = BrokerEnv(self)
        env.make_grants_dir()
        write_root = env.make_write_root()
        env.write_policy(
            {
                "schema_version": 1,
                "actions": {"write_config": "grant"},
                "write_config": {"roots": [str(write_root)]},
            }
        )
        target = write_root / "agent.service"
        request = {
            "action": "write_config",
            "path": str(target),
            "content": "granted\n",
            "mode": 0o644,
            "approved": True,
        }
        with self.assertRaisesRegex(
            admin_broker.AuthorizationError,
            "caller-supplied approval flags are not authority",
        ):
            await admin_broker.dispatch(request)
        denied = env.audit_records()[-1]
        self.assertFalse(denied["ok"])
        self.assertTrue(denied["result"].startswith("denied:"))
        self.assertEqual(denied["authorization"]["decision"], "deny")
        self.assertEqual(denied["authorization"]["mode"], "grant")
        self.assertFalse(target.exists())

        broker_policy.mint_grant(
            {
                "schema": broker_policy.GRANT_SCHEMA,
                "grant_id": "dispatch-grant",
                "action": "write_config",
                "constraints": {"path": str(target)},
                "max_uses": 1,
            }
        )
        granted = await admin_broker.dispatch({**request, "grant_id": "dispatch-grant"})
        self.assertTrue(granted["ok"])
        self.assertEqual(target.read_text(encoding="utf-8"), "granted\n")
        success = env.audit_records()[-1]
        self.assertTrue(success["ok"])
        self.assertEqual(success["authorization"]["decision"], "grant")
        self.assertEqual(success["authorization"]["grant_id"], "dispatch-grant")
        self.assertEqual(success["authorization"]["mode"], "grant")

        replay_target = write_root / "replay.service"
        with self.assertRaises(admin_broker.AuthorizationError):
            await admin_broker.dispatch(
                {
                    **request,
                    "path": str(replay_target),
                    "grant_id": "dispatch-grant",
                }
            )
        self.assertFalse(replay_target.exists())

    async def test_audit_unavailable_does_not_consume_root_grant(self) -> None:
        env = BrokerEnv(self)
        env.make_grants_dir()
        env.audit_path.mkdir()
        write_root = env.make_write_root()
        env.write_policy(
            {
                "schema_version": 1,
                "write_config": {"roots": [str(write_root)]},
            }
        )
        broker_policy.mint_grant(
            grant_document(
                "audit-blocked",
                constraints={"path": str(write_root / "blocked.service")},
            )
        )
        write_mock = MagicMock()
        with patch.object(admin_broker, "write_config", write_mock):
            with self.assertRaisesRegex(
                admin_broker.AuthorizationError,
                "audit log is unavailable",
            ):
                await admin_broker.dispatch(
                    {
                        "action": "write_config",
                        "path": str(write_root / "blocked.service"),
                        "content": "x",
                        "grant_id": "audit-blocked",
                    }
                )
        write_mock.assert_not_called()
        stored = json.loads(
            (env.grants_dir / "audit-blocked.json").read_text(encoding="utf-8")
        )
        self.assertEqual(stored["used"], 0)
        env.audit_path.rmdir()
        result = await admin_broker.dispatch(
            {
                "action": "write_config",
                "path": str(write_root / "blocked.service"),
                "content": "x",
                "grant_id": "audit-blocked",
            }
        )
        self.assertTrue(result["ok"])
        stored = json.loads(
            (env.grants_dir / "audit-blocked.json").read_text(encoding="utf-8")
        )
        self.assertEqual(stored["used"], 1)
        self.assertEqual(env.audit_records()[-1]["authorization"]["decision"], "grant")

    async def test_failed_privileged_action_does_not_restore_grant_uses(self) -> None:
        env = BrokerEnv(self)
        env.make_grants_dir()
        write_root = env.make_write_root()
        env.write_policy(
            {
                "schema_version": 1,
                "write_config": {"roots": [str(write_root)]},
            }
        )
        target = write_root / "retry.service"
        broker_policy.mint_grant(
            grant_document("retry-once", constraints={"path": str(target)})
        )
        request = {
            "action": "write_config",
            "path": str(target),
            "content": "first\n",
            "grant_id": "retry-once",
        }
        with patch.object(
            admin_broker,
            "write_config",
            side_effect=RuntimeError("disk full"),
        ):
            with self.assertRaisesRegex(RuntimeError, "disk full"):
                await admin_broker.dispatch(request)
        stored = json.loads(
            (env.grants_dir / "retry-once.json").read_text(encoding="utf-8")
        )
        self.assertEqual(stored["used"], 1)
        with self.assertRaisesRegex(
            admin_broker.AuthorizationError,
            "already been consumed",
        ):
            await admin_broker.dispatch(request)
        self.assertFalse(target.exists())
        self.assertEqual(env.audit_records()[-1]["authorization"]["decision"], "deny")

    async def test_audit_log_rotates_when_size_limit_is_reached(self) -> None:
        env = BrokerEnv(self)
        old_line = json.dumps({"seed": "x" * 200})
        env.audit_path.write_text(old_line + "\n", encoding="utf-8")
        with patch.object(admin_broker, "MAX_AUDIT_BYTES", 100):
            result = await admin_broker.dispatch({"action": "audit_tail", "lines": 1})
        self.assertEqual(result["records"], [old_line])
        rotated = env.audit_path.with_name(f"{env.audit_path.name}.1")
        self.assertTrue(rotated.exists())
        self.assertEqual(rotated.read_text(encoding="utf-8").strip(), old_line)
        records = env.audit_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["action"], "audit_tail")


class BrokerOverviewPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_overview_includes_broker_policy_summary(self) -> None:
        env = BrokerEnv(self)
        env.write_policy(
            {
                "schema_version": 1,
                "default_mode": "allow",
                "actions": {"package_upgrade": "deny"},
            }
        )
        command = AsyncMock(
            return_value={
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "timed_out": False,
            }
        )
        with patch.object(admin_broker, "command", command):
            result = await admin_broker.dispatch({"action": "overview"})
        summary = result["broker_policy"]
        self.assertEqual(summary["status"], "loaded")
        self.assertEqual(summary["source"], str(env.policy_path))
        self.assertEqual(summary["default_mode"], "allow")
        self.assertEqual(summary["action_modes"]["package_upgrade"], "deny")
        self.assertEqual(summary["action_modes"]["write_config"], "allow")
        self.assertEqual(summary["sha256"], broker_policy.load_policy().sha256)
        self.assertEqual(
            summary["write_roots"],
            ["/etc/systemd/system", "/etc/tinyproxy"],
        )
        self.assertEqual(
            set(summary["write_modes"]),
            {"0o600", "0o640", "0o644", "0o755"},
        )
        records = env.audit_records()
        self.assertEqual(records[-1]["action"], "overview")
        self.assertTrue(records[-1]["ok"])


if __name__ == "__main__":
    unittest.main()
