"""Run offline scanner rendering regressions in the existing Python CI suite."""
from pathlib import Path
import shutil
import subprocess
import unittest


class TestScannerPresentation(unittest.TestCase):
    def test_offline_product_research(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "tests/frontend_product_research.test.js"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("frontend product research cases passed", result.stdout)

    def test_offline_scanner(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "tests/frontend_scanner.test.js"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("frontend scanner cases passed", result.stdout)
