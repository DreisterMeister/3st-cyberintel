"""Run dependency-free utility DOM/privacy and actual Node Web Crypto fixtures."""
import shutil
import subprocess
import unittest
from pathlib import Path


class TestUtilityPresentation(unittest.TestCase):
    def test_offline_utility_core_and_presentation(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        for name in ("frontend_utilities.test.js", "frontend_utilities_ui.test.js"):
            with self.subTest(script=name):
                result = subprocess.run(
                    [node, str(Path("tests") / name)],
                    cwd=Path(__file__).resolve().parents[1],
                    capture_output=True, text=True, encoding="utf-8", timeout=30,
                )
                self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-12000:])
                self.assertIn("cases passed", result.stdout)
