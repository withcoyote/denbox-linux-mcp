from __future__ import annotations

import hashlib
import json
import unittest
from unittest.mock import patch

from denbox_v3 import gateway


class GatewayWave2Tests(unittest.TestCase):
    def spec(self, name: str) -> dict:
        return next(item for item in gateway.TOOL_SPECS if item["name"] == name)

    def test_catalog_preserves_27_tools_and_legacy_route(self) -> None:
        names = [item["name"] for item in gateway.TOOL_SPECS]
        self.assertEqual(len(names), 27)
        self.assertEqual(len(set(names)), 27)
        self.assertNotIn("agent_control", names)
        self.assertEqual(gateway.LEGACY_TOOL_ACTIONS, {"agent_control": "agent_control"})

    def test_grant_id_is_optional_only_for_broker_tools_and_required_lists_unchanged(self) -> None:
        for name in ("maintenance_apply", "maintenance_inspect"):
            properties = self.spec(name)["input_schema"]["properties"]
            self.assertIn("grant_id", properties, name)
            self.assertEqual(
                properties["grant_id"]["pattern"],
                "^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$",
            )
        for name in (
            "git_change",
            "agent_start",
            "terminal_start",
            "terminal_control",
            "artifact_present",
            "preview_open",
            "preview_card_open",
        ):
            properties = self.spec(name)["input_schema"]["properties"]
            self.assertNotIn("grant_id", properties, name)
        self.assertNotIn("grant_id", self.spec("maintenance_apply")["input_schema"]["required"])
        self.assertEqual(self.spec("maintenance_apply")["input_schema"]["required"], ["operation", "approved"])
        self.assertEqual(self.spec("agent_start")["input_schema"]["required"], ["approval_id", "approved"])
        self.assertEqual(self.spec("preview_open")["input_schema"]["required"], ["path"])
        self.assertEqual(
            self.spec("preview_open")["input_schema"],
            self.spec("preview_card_open")["input_schema"],
        )

    def test_privacy_schema_stays_optional_with_compatibility_enum(self) -> None:
        for name in ("artifact_present", "preview_open"):
            schema = self.spec(name)["input_schema"]
            self.assertNotIn("privacy", schema["required"])
            self.assertEqual(
                schema["properties"]["privacy"]["enum"],
                ["normal", "private", "rights-controlled", "local-only"],
            )
            self.assertIn("approved_export", schema["properties"])

    def test_catalog_hash_is_cached_and_matches_recomputed_catalog(self) -> None:
        first = gateway.catalog_hash()
        canonical = json.dumps(
            gateway.tool_catalog(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self.assertEqual(first, hashlib.sha256(canonical).hexdigest())
        with patch.object(gateway, "tool_catalog", side_effect=AssertionError("recomputed")):
            self.assertEqual(gateway.catalog_hash(), first)
            payload = gateway.error_payload("failed", tool_name="shell_exec")
        self.assertEqual(payload["_denbox"]["catalog_hash"], first)

    def test_run_tool_attaches_cached_catalog_hash_without_recomputing(self) -> None:
        class FakeOwner:
            async def request(self, action: str, payload: dict) -> dict:
                self.action = action
                self.payload = payload
                return {"ok": True}

        fake = FakeOwner()
        expected = gateway.catalog_hash()
        with patch.object(gateway, "tool_catalog", side_effect=AssertionError("recomputed")):
            result = gateway.asyncio.run(
                gateway.run_tool(
                    "shell_exec",
                    {"argv": ["/bin/true"], "idempotency_key": "wave2"},
                    fake,
                )
            )
        self.assertEqual(result["_denbox"]["catalog_hash"], expected)
        self.assertEqual(fake.action, "shell_exec")
        self.assertEqual(fake.payload["argv"], ["/bin/true"])

    def test_instructions_and_descriptions_state_policy_and_shell_limits_honestly(self) -> None:
        instructions = gateway.APP_INSTRUCTIONS
        self.assertIn("/etc/denbox/policy.yaml", instructions)
        self.assertIn("can only raise classification", instructions)
        self.assertIn("recorded caller assertions, not owner verification", instructions)
        self.assertIn("root-minted grants", instructions)
        self.assertIn("fails closed because the broker does not consume grants for them", instructions)
        self.assertIn("not covered by structured privacy, secret-path, or local-only guardrails", instructions)
        self.assertIn("AutoReview never implies delegation", instructions)
        self.assertIn("/home/owner", instructions)
        self.assertNotIn("Temporary side-by-side", instructions)
        for name in ("shell_exec", "terminal_start", "terminal_control", "job_control", "browser_act"):
            description = self.spec(name)["description"]
            self.assertIn("owner account", description, name)
            self.assertTrue(
                "not covered by structured" in description or "without structured" in description,
                name,
            )
        self.assertIn("privacy can only raise classification", self.spec("artifact_present")["description"])
        self.assertIn("non-secret paths inside the registered project", self.spec("design_edit")["description"])
        self.assertIn("root broker", self.spec("maintenance_apply")["description"])
        self.assertIn("grant mode for these owner-executed actions fails closed", self.spec("git_change")["description"])
        self.assertIn("grant mode for this owner-executed action fails closed", self.spec("agent_start")["description"])
        self.assertIn("Forward grant_id", self.spec("maintenance_inspect")["description"])

    def test_preview_output_schema_contract_is_unchanged(self) -> None:
        expected = {
            "path",
            "name",
            "mime",
            "size",
            "sha256",
            "privacy",
            "delivery",
            "delivery_explicit",
            "review_set",
            "variant",
            "viewport",
            "published_by_denbox",
            "chat_sharing_status",
            "public_access_status",
            "source_copy_retained",
            "copy_semantics",
            "chatgpt_library_status",
            "deduplication_guaranteed",
            "routing",
            "presented",
            "artifact",
            "preview_delivery",
            "viewer",
            "_denbox",
        }
        schema = self.spec("preview_open")["output_schema"]
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["properties"]), expected)


if __name__ == "__main__":
    unittest.main()
