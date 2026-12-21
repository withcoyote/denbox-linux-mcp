from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


WORKER = Path(__file__).resolve().parents[1] / "scripts" / "durable-action-worker.py"
SPEC = importlib.util.spec_from_file_location("denbox_durable_action_worker", WORKER)
assert SPEC is not None and SPEC.loader is not None
worker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(worker)


class DurableActionWorkerTests(unittest.TestCase):
    def test_missing_runtime_build_identity_has_typed_safe_failure(self) -> None:
        error = worker.owner.DenboxError(
            "the owner process did not capture a valid immutable Denbox build at startup"
        )
        result = worker.safe_action_error("maintenance", error)
        self.assertEqual(result["error_code"], "RUNTIME_BUILD_IDENTITY_MISSING")
        self.assertEqual(result["failed_stage"], "validation")
        self.assertIs(result["state_changed"], False)
        self.assertNotIn("owner process", result["error"])

    def test_design_result_removes_inline_image_and_raw_command_details(self) -> None:
        result = worker.safe_design_result(
            {
                "output": "/home/owner/Projects/active/demo/design.pen",
                "output_sha256": "a" * 64,
                "command": {
                    "argv": ["pen-safe", "--prompt", "private prompt"],
                    "stdout": "private output",
                    "stderr": "private error",
                    "exit_code": 0,
                    "timed_out": False,
                },
                "image": {
                    "mime": "image/png",
                    "data": "large-base64-data",
                    "sha256": "b" * 64,
                },
            }
        )

        self.assertEqual(result["command"], {"exit_code": 0, "timed_out": False})
        self.assertEqual(
            result["image"],
            {"mime": "image/png", "sha256": "b" * 64, "inline_content": False},
        )
        rendered = repr(result)
        self.assertNotIn("private prompt", rendered)
        self.assertNotIn("private output", rendered)
        self.assertNotIn("large-base64-data", rendered)


if __name__ == "__main__":
    unittest.main()
