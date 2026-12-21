import unittest
from pathlib import Path
from unittest.mock import patch

from denbox_v3 import desktop_commander as adapter


class AdapterHomeTests(unittest.TestCase):
    def test_template_is_checked_before_substitution(self):
        with patch.object(adapter, "HOME", Path("/srv/example")):
            self.assertEqual(adapter._load_safe_config()["allowedDirectories"], ["/srv/example"])
            with patch.object(adapter, "EXPECTED_CONFIG_SHA256", "0" * 64):
                with self.assertRaisesRegex(adapter.DenboxError, "hash"):
                    adapter._load_safe_config()

    def test_unsafe_homes_are_rejected(self):
        for home in ("/", "relative", "/home/.."):
            with self.subTest(home=home), patch.object(adapter, "HOME", Path(home)):
                with self.assertRaises(adapter.DenboxError):
                    adapter._load_safe_config()
