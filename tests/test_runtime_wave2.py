from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from denbox_v3 import audit_log, git_runtime, operation_store, policy, process_runtime, registry_cache


class AuditLogTests(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)

    def write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_tail_matches_full_read_splitlines(self) -> None:
        samples = [
            b"",
            b"one\n",
            b"a\nb\nc\n",
            b"a\nb\nc",
            b"a\n\nb\n\n",
            b"no-trailing-newline",
            "unicode-\u00e9\nlast\n".encode("utf-8"),
        ]
        expected_counts = [1, 2, 3, 10]
        for index, data in enumerate(samples):
            path = self.write(f"sample-{index}.log", data)
            full = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for lines in expected_counts:
                for chunk in (1, 2, 7, 64 * 1024):
                    with self.subTest(sample=index, lines=lines, chunk=chunk):
                        result = audit_log.read_tail_lines(path, lines, chunk_bytes=chunk, max_bytes=1024 * 1024)
                        self.assertEqual(result, full[-lines:] if full else [])
        self.assertEqual(audit_log.read_tail_lines(self.root / "missing.log", 5), [])

    def test_tail_discards_partial_leading_line_and_respects_max_bytes(self) -> None:
        path = self.write("cap.log", ("".join(f"line-{i:04d}\n" for i in range(400))).encode("utf-8"))
        full = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            audit_log.read_tail_lines(path, 5, chunk_bytes=8, max_bytes=64 * 1024),
            full[-5:],
        )
        capped = audit_log.read_tail_lines(path, 50, chunk_bytes=64, max_bytes=128)
        self.assertTrue(capped)
        for line in capped:
            self.assertTrue(line.startswith("line-"))
            self.assertIn(line, full)
        self.assertEqual(capped, full[-len(capped):])
        self.assertLess(len(capped), 50)

    def test_large_sparse_file_tail_is_bounded(self) -> None:
        path = self.root / "large.jsonl"
        tail_lines = [json.dumps({"n": index}) for index in range(120)]
        with path.open("wb") as handle:
            handle.seek(64 * 1024 * 1024)
            handle.write(("\n".join(tail_lines) + "\n").encode("utf-8"))
        self.assertGreater(path.stat().st_size, 64 * 1024 * 1024)
        started = time.perf_counter()
        result = audit_log.read_tail_jsonl(path, 50)
        elapsed = time.perf_counter() - started
        self.assertEqual(result, tail_lines[-50:])
        self.assertLess(elapsed, 1.0)

    def test_jsonl_filters_blank_lines_preserving_order(self) -> None:
        path = self.write("events.jsonl", b'{"a":1}\n\n{"a":2}\n   \n{"a":3}\n')
        self.assertEqual(audit_log.read_tail_jsonl(path, 10), ['{"a":1}', '{"a":2}', '{"a":3}'])
        self.assertEqual(audit_log.read_tail_jsonl(path, 2), ['{"a":2}', '{"a":3}'])

    def test_rotate_if_oversized(self) -> None:
        path = self.write("audit.log", b"x" * 100)
        self.assertFalse(audit_log.rotate_if_oversized(path, 200))
        self.assertTrue(path.exists())
        self.assertTrue(audit_log.rotate_if_oversized(path, 50))
        backup = self.root / "audit.log.1"
        self.assertTrue(backup.exists())
        self.assertFalse(path.exists())
        self.assertEqual(backup.read_bytes(), b"x" * 100)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o640)
        self.assertFalse(audit_log.rotate_if_oversized(self.root / "absent.log", 10))
        with self.assertRaises(ValueError):
            audit_log.read_tail_lines(path, 0)
        with self.assertRaises(ValueError):
            audit_log.rotate_if_oversized(path, 0)


class GitRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)

    def git(self, *args: str) -> None:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        subprocess.run(
            ["/usr/bin/git", "-C", str(self.root), *args],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )

    def test_parse_status_v2_normal_upstream_unborn_and_detached(self) -> None:
        sha = "a" * 40
        parsed = git_runtime.parse_status_v2(
            "\n".join(
                [
                    "# branch.oid " + sha,
                    "# branch.head main",
                    "# branch.upstream origin/main",
                    "# branch.ab +2 -1",
                    "1 M. N... 100644 100644 100644 a b file.txt",
                    "2 R. N... 100644 100644 100644 a b R100 new name",
                    "u UU N... 100644 100644 100644 100644 a b c conflict.txt",
                    "? untracked.txt",
                ]
            )
            + "\n"
        )
        self.assertEqual(parsed["branch"], "main")
        self.assertEqual(parsed["head"], sha)
        self.assertEqual(parsed["short_head"], "a" * 10)
        self.assertFalse(parsed["unborn"])
        self.assertEqual(parsed["upstream"], "origin/main")
        self.assertEqual(parsed["changed_count"], 3)
        self.assertEqual(parsed["untracked_count"], 1)
        self.assertFalse(parsed["clean"])
        self.assertEqual(parsed["status_header"], "## main...origin/main [ahead 2, behind 1]")

        unborn = git_runtime.parse_status_v2(
            "# branch.oid (initial)\n# branch.head main\n? new.txt\n"
        )
        self.assertTrue(unborn["unborn"])
        self.assertIsNone(unborn["head"])
        self.assertEqual(unborn["status_header"], "## No commits yet on main")
        self.assertEqual(unborn["untracked_count"], 1)

        detached = git_runtime.parse_status_v2("# branch.oid " + sha + "\n# branch.head (detached)\n")
        self.assertEqual(detached["branch"], "(detached)")
        self.assertEqual(detached["status_header"], "## HEAD (no branch)")
        self.assertTrue(detached["clean"])

    def test_collect_git_state_uses_two_batched_git_calls(self) -> None:
        calls: list[list[str]] = []

        class Completed:
            def __init__(self, code: int, stdout: str) -> None:
                self.returncode = code
                self.stdout = stdout
                self.stderr = ""

        def fake_run(argv, **kwargs):
            calls.append(argv)
            self.assertEqual(kwargs["timeout"], git_runtime.GIT_TIMEOUT_SECONDS)
            self.assertIs(kwargs["check"], False)
            if "status" in argv:
                return Completed(0, "# branch.oid " + "b" * 40 + "\n# branch.head main\n? one.txt\n")
            return Completed(0, "ignored/\nnode_modules/\n")

        with patch.object(git_runtime.subprocess, "run", side_effect=fake_run):
            state = git_runtime.collect_git_state_sync(self.root)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(call[0] == "/usr/bin/git" for call in calls))
        self.assertTrue(state["available"])
        self.assertEqual(state["branch"], "main")
        self.assertEqual(state["untracked_count"], 1)
        self.assertEqual(state["ignored_count"], 2)
        self.assertEqual(state["ignored_count_mode"], "collapsed_directories")
        self.assertFalse(state["clean"])

    def test_collect_git_state_non_repository(self) -> None:
        state = git_runtime.collect_git_state_sync(self.root)
        self.assertEqual(state, {"available": False, "path": str(self.root)})

    def test_collect_git_state_real_repository(self) -> None:
        self.git("init", "-q", "-b", "main")
        state = git_runtime.collect_git_state_sync(self.root)
        self.assertTrue(state["available"])
        self.assertTrue(state["unborn"])
        self.assertEqual(state["status_header"], "## No commits yet on main")
        (self.root / ".gitignore").write_text("ignored-dir/\n*.log\n", encoding="utf-8")
        (self.root / "tracked.txt").write_text("one\n", encoding="utf-8")
        self.git("add", ".gitignore", "tracked.txt")
        self.git("commit", "-q", "-m", "initial")
        (self.root / "ignored-dir").mkdir()
        (self.root / "ignored-dir" / "a.txt").write_text("x", encoding="utf-8")
        (self.root / "ignored-dir" / "b.txt").write_text("y", encoding="utf-8")
        (self.root / "other.log").write_text("z", encoding="utf-8")
        (self.root / "tracked.txt").write_text("two\n", encoding="utf-8")
        (self.root / "new.txt").write_text("n", encoding="utf-8")
        state = git_runtime.collect_git_state_sync(self.root)
        self.assertFalse(state["unborn"])
        self.assertEqual(state["branch"], "main")
        self.assertEqual(state["changed_count"], 1)
        self.assertEqual(state["untracked_count"], 1)
        self.assertEqual(state["ignored_count"], 2)
        self.assertEqual(state["short_head"], state["head"][:10])
        self.assertEqual(state["status_header"], "## main")
        self.assertFalse(state["clean"])


class RegistryCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        registry_cache.clear_registry_cache()
        self.addCleanup(registry_cache.clear_registry_cache)
        self.path = self.root / "registry.yaml"
        self.path.write_text("version: 1\nprojects: {}\n", encoding="utf-8")

    def test_load_registry_caches_by_stat_and_reloads_on_change(self) -> None:
        calls: list[Path] = []

        def loader(path: Path) -> dict:
            calls.append(path)
            return {"version": len(calls), "text": path.read_text(encoding="utf-8")}

        first = registry_cache.load_registry(self.path, loader=loader)
        second = registry_cache.load_registry(self.path, loader=loader)
        self.assertEqual(len(calls), 1)
        self.assertEqual(first, second)
        self.path.write_text("version: 2\nprojects: {}\n", encoding="utf-8")
        os.utime(self.path, ns=(self.path.stat().st_atime_ns, self.path.stat().st_mtime_ns + 5_000_000))
        third = registry_cache.load_registry(self.path, loader=loader)
        self.assertEqual(len(calls), 2)
        self.assertEqual(third["version"], 2)

    def test_registry_sha256_matches_file_and_updates_after_change(self) -> None:
        import hashlib

        expected = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.assertEqual(registry_cache.registry_sha256(self.path), expected)
        self.assertEqual(registry_cache.registry_sha256(self.path), expected)
        self.path.write_text("changed: true\n", encoding="utf-8")
        os.utime(self.path, ns=(self.path.stat().st_atime_ns, self.path.stat().st_mtime_ns + 5_000_000))
        changed = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.assertEqual(registry_cache.registry_sha256(self.path), changed)

    def test_clear_registry_cache_clears_both_caches(self) -> None:
        calls: list[int] = []

        def loader(path: Path) -> dict:
            calls.append(1)
            return {"ok": True}

        registry_cache.load_registry(self.path, loader=loader)
        registry_cache.load_registry(self.path, loader=loader)
        self.assertEqual(len(calls), 1)
        registry_cache.clear_registry_cache()
        registry_cache.load_registry(self.path, loader=loader)
        self.assertEqual(len(calls), 2)


class ProcessRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def test_run_probe_success_missing_and_timeout(self) -> None:
        result = await process_runtime.run_probe(["/bin/echo", "hello"])
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["stdout"].strip(), "hello")
        self.assertFalse(result["timed_out"])
        self.assertIsNone(result["error"])

        missing = await process_runtime.run_probe(["/definitely/missing/binary"])
        self.assertIsNone(missing["exit_code"])
        self.assertIn("unavailable:FileNotFoundError", missing["error"])

        timed = await process_runtime.run_probe(["/bin/sleep", "5"], timeout=0.2)
        self.assertTrue(timed["timed_out"])
        self.assertEqual(timed["error"], "unavailable:TimeoutExpired")
        self.assertIsNone(timed["exit_code"])

    async def test_gather_limited_preserves_order_and_bounds_concurrency(self) -> None:
        import asyncio

        active = 0
        peak = 0

        async def work(value: int) -> int:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return value

        results = await process_runtime.gather_limited(
            [lambda value=value: work(value) for value in range(7)],
            concurrency=2,
        )
        self.assertEqual(results, list(range(7)))
        self.assertLessEqual(peak, 2)
        self.assertEqual(await process_runtime.gather_limited([]), [])

    async def test_ttl_cache_expiry(self) -> None:
        cache = process_runtime.TtlCache(5)
        self.assertIsNone(cache.get(now=100))
        cache.set({"a": 1}, now=100)
        self.assertEqual(cache.get(now=102), ({"a": 1}, 2))
        self.assertIsNone(cache.get(now=105))
        cache.clear()
        self.assertIsNone(cache.get(now=100))


class OperationStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        operation_store.invalidate_cache()
        self.addCleanup(operation_store.invalidate_cache)
        self.projector_calls: list[str] = []

    def projector(self, metadata: dict) -> dict:
        self.projector_calls.append(metadata["operation_id"])
        return {
            "operation_id": metadata["operation_id"],
            "action": metadata.get("action", "shell_exec"),
            "state": metadata.get("state", "completed"),
            "accepted_at": metadata.get("accepted_at"),
            "updated_at": metadata.get("updated_at"),
            "recovery_required": metadata.get("recovery_required", False),
        }

    def add_operation(self, op_id: str, **fields) -> Path:
        directory = self.root / op_id
        directory.mkdir(parents=True)
        metadata = {
            "operation_id": op_id,
            "action": "shell_exec",
            "state": "completed",
            "accepted_at": "2026-01-01T00:00:00+00:00",
            "updated_at": "2026-01-01T00:00:00+00:00",
            **fields,
        }
        (directory / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
        return directory

    def test_summary_index_reads_only_new_files_and_tracks_removals(self) -> None:
        first_dir = self.add_operation("op-1")
        self.add_operation("op-2")
        summaries = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual({item["operation_id"] for item in summaries}, {"op-1", "op-2"})
        self.assertEqual(sorted(self.projector_calls), ["op-1", "op-2"])
        self.projector_calls.clear()
        again = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual({item["operation_id"] for item in again}, {"op-1", "op-2"})
        self.assertEqual(self.projector_calls, [])
        self.add_operation("op-3")
        updated = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual({item["operation_id"] for item in updated}, {"op-1", "op-2", "op-3"})
        self.assertEqual(self.projector_calls, ["op-3"])
        self.assertTrue((self.root / operation_store.INDEX_JOURNAL_NAME).is_file())
        import shutil

        shutil.rmtree(first_dir)
        removed = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual({item["operation_id"] for item in removed}, {"op-2", "op-3"})

    def test_summary_index_rescans_when_directory_timestamps_are_identical(self) -> None:
        self.add_operation("op-1")
        self.add_operation("op-2")
        original_stat = Path.stat
        frozen_root_stat = original_stat(self.root)

        def frozen_root(path_self, *args, **kwargs):
            if path_self == self.root and not args and not kwargs:
                return frozen_root_stat
            return original_stat(path_self, *args, **kwargs)

        with patch.object(Path, "stat", frozen_root):
            initial = operation_store.load_operation_summaries(self.root, projector=self.projector)
            self.assertEqual({item["operation_id"] for item in initial}, {"op-1", "op-2"})
            self.projector_calls.clear()
            self.add_operation("op-3")
            updated = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual({item["operation_id"] for item in updated}, {"op-1", "op-2", "op-3"})
        self.assertEqual(self.projector_calls, ["op-3"])

    def test_cached_put_before_hydration_is_retained_and_returned(self) -> None:
        self.add_operation("op-old")
        self.add_operation("op-new", state="running")
        operation_store.cache_put(
            self.root,
            {"operation_id": "op-new", "action": "shell_exec", "state": "running"},
        )
        summaries = operation_store.load_operation_summaries(self.root, projector=self.projector)
        by_id = {item["operation_id"]: item for item in summaries}
        self.assertEqual(set(by_id), {"op-old", "op-new"})
        self.assertEqual(by_id["op-new"]["state"], "running")
        self.assertEqual(self.projector_calls, ["op-old"])
        operation_store.cache_put(
            self.root,
            {"operation_id": "op-new", "action": "shell_exec", "state": "completed"},
        )
        summaries = operation_store.load_operation_summaries(self.root, projector=self.projector)
        by_id = {item["operation_id"]: item for item in summaries}
        self.assertEqual(by_id["op-new"]["state"], "completed")

    def test_prune_removes_old_terminal_receipts_and_idempotency_but_keeps_active(self) -> None:
        now = datetime(2026, 6, 1, tzinfo=UTC)
        old = (now - timedelta(days=90)).isoformat()
        recent = (now - timedelta(days=2)).isoformat()
        self.add_operation("old-done", state="completed", updated_at=old)
        self.add_operation("old-recovery", state="failed", updated_at=old, recovery_required=True)
        self.add_operation("old-running", state="running", updated_at=old)
        self.add_operation("recent-done", state="completed", updated_at=recent)
        self.add_operation("older-done", state="completed", updated_at=(now - timedelta(days=40)).isoformat())
        idempotency = self.root / "idempotency"
        idempotency.mkdir()
        (idempotency / "old.json").write_text(
            json.dumps({"operation_id": "old-done", "key": "x"}), encoding="utf-8"
        )
        (idempotency / "recovery.json").write_text(
            json.dumps({"operation_id": "old-recovery", "key": "y"}), encoding="utf-8"
        )
        result = operation_store.prune_operations(
            self.root,
            idempotency,
            projector=self.projector,
            now=now,
            retention_days=30,
            max_entries=2000,
        )
        self.assertEqual(result["removed_operations"], 2)
        self.assertEqual(result["removed_idempotency_keys"], 1)
        self.assertEqual(result["retained_operations"], 3)
        self.assertFalse((self.root / "old-done").exists())
        self.assertFalse((self.root / "older-done").exists())
        self.assertTrue((self.root / "old-recovery").exists())
        self.assertTrue((self.root / "old-running").exists())
        self.assertTrue((self.root / "recent-done").exists())
        self.assertFalse((idempotency / "old.json").exists())
        self.assertTrue((idempotency / "recovery.json").exists())
        remaining = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual(
            {item["operation_id"] for item in remaining},
            {"old-recovery", "old-running", "recent-done"},
        )
        base_index = json.loads((self.root / operation_store.INDEX_BASE_NAME).read_text(encoding="utf-8"))
        self.assertEqual(
            set(base_index["summaries"]),
            {"old-recovery", "old-running", "recent-done"},
        )

    def test_prune_enforces_max_entries_over_oldest_removable_only(self) -> None:
        now = datetime(2026, 6, 1, tzinfo=UTC)
        for index in range(4):
            self.add_operation(
                f"op-{index}",
                state="completed",
                updated_at=(now - timedelta(days=5 - index)).isoformat(),
            )
        self.add_operation("op-running", state="running", updated_at=(now - timedelta(days=100)).isoformat())
        result = operation_store.prune_operations(
            self.root,
            None,
            projector=self.projector,
            now=now,
            retention_days=30,
            max_entries=3,
        )
        self.assertEqual(result["removed_operations"], 2)
        remaining = {
            item["operation_id"]
            for item in operation_store.load_operation_summaries(self.root, projector=self.projector)
        }
        self.assertEqual(remaining, {"op-2", "op-3", "op-running"})

    def test_journal_compacts_when_line_threshold_exceeded(self) -> None:
        with patch.object(operation_store, "JOURNAL_COMPACT_LINES", 3):
            for index in range(6):
                self.add_operation(f"op-{index}")
                operation_store.cache_put(
                    self.root,
                    {"operation_id": f"op-{index}", "state": "completed"},
                )
            journal_path = self.root / operation_store.INDEX_JOURNAL_NAME
            journal_lines = [
                line for line in journal_path.read_text(encoding="utf-8").splitlines() if line.strip()
            ]
            self.assertLessEqual(len(journal_lines), 3)
            base = json.loads((self.root / operation_store.INDEX_BASE_NAME).read_text(encoding="utf-8"))
            combined = set(base["summaries"])
            combined.update(json.loads(line)["operation_id"] for line in journal_lines)
            self.assertEqual(combined, {f"op-{index}" for index in range(6)})
            loaded = operation_store.load_operation_summaries(self.root, projector=self.projector)
            self.assertEqual({item["operation_id"] for item in loaded}, combined)

    def test_rebuild_index_replaces_stale_summary_after_metadata_crash(self) -> None:
        directory = self.add_operation("op-stale", state="running")
        operation_store.load_operation_summaries(self.root, projector=self.projector)
        operation_store.cache_put(
            self.root,
            {"operation_id": "op-stale", "action": "shell_exec", "state": "running"},
        )
        # Simulate an authoritative metadata update followed by a crash before
        # the derived journal append.
        operation_store.invalidate_cache()
        operation_store.cache_put(
            self.root,
            {"operation_id": "op-stale", "action": "shell_exec", "state": "running"},
        )
        (directory / "metadata.json").write_text(
            json.dumps(
                {
                    "operation_id": "op-stale",
                    "action": "shell_exec",
                    "state": "completed",
                    "accepted_at": "2026-01-01T00:00:00+00:00",
                    "updated_at": "2026-01-01T00:00:01+00:00",
                }
            ),
            encoding="utf-8",
        )
        operation_store.invalidate_cache()
        stale = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual(stale[0]["state"], "running")
        rebuilt = operation_store.rebuild_index(self.root, projector=self.projector)
        self.assertEqual(rebuilt, 1)
        fresh = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual(fresh[0]["state"], "completed")
        base = json.loads((self.root / operation_store.INDEX_BASE_NAME).read_text(encoding="utf-8"))
        self.assertEqual(base["summaries"]["op-stale"]["state"], "completed")
        self.assertEqual((self.root / operation_store.INDEX_JOURNAL_NAME).read_text(encoding="utf-8"), "")

    def test_compaction_crash_after_journal_truncate_rebuilds_from_metadata(self) -> None:
        for index in range(4):
            self.add_operation(f"op-{index}")
            operation_store.cache_put(
                self.root,
                {"operation_id": f"op-{index}", "state": "completed"},
            )
        operation_store.invalidate_cache()
        loaded = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual({item["operation_id"] for item in loaded}, {f"op-{index}" for index in range(4)})

        real_atomic = operation_store.atomic_write_json

        def fail_base_write(path, value, *args, **kwargs):
            if Path(path).name == operation_store.INDEX_BASE_NAME:
                raise OSError("simulated crash before base snapshot replace")
            return real_atomic(path, value, *args, **kwargs)

        with patch.object(operation_store, "atomic_write_json", side_effect=fail_base_write):
            operation_store._compact_index(
                self.root,
                {f"op-{index}": {"operation_id": f"op-{index}", "state": "completed"} for index in range(4)},
            )
        journal = self.root / operation_store.INDEX_JOURNAL_NAME
        self.assertEqual(journal.read_text(encoding="utf-8"), "")
        operation_store.invalidate_cache()
        recovered = operation_store.load_operation_summaries(self.root, projector=self.projector)
        self.assertEqual({item["operation_id"] for item in recovered}, {f"op-{index}" for index in range(4)})
        self.assertTrue(all(item.get("state") == "completed" for item in recovered))

    def test_append_event_flat_file_and_keyed_lock(self) -> None:
        directory = self.root / "op-event"
        directory.mkdir()
        operation_store.append_event(directory, {"type": "started", "n": 1})
        operation_store.append_event(directory, {"type": "finished", "n": 2})
        events_path = directory / "events.jsonl"
        lines = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(lines, [{"type": "started", "n": 1}, {"type": "finished", "n": 2}])
        self.assertEqual(events_path.stat().st_mode & 0o777, 0o600)
        self.assertFalse(operation_store.event_fsync_enabled())
        with patch.dict(os.environ, {"DENBOX_V3_EVENT_FSYNC": "true"}):
            self.assertTrue(operation_store.event_fsync_enabled())
        locks = self.root / "locks"
        with operation_store.keyed_lock(locks, "operation-abc"):
            lock_file = locks / "operation-abc.lock"
            self.assertTrue(lock_file.exists())
        self.assertTrue(lock_file.exists())


if __name__ == "__main__":
    unittest.main()
