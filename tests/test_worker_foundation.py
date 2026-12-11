"""Run dependency-free Worker fixtures using existing Node and native SQLite."""
import shutil
import subprocess
import unittest
from pathlib import Path


class TestWorkerFoundation(unittest.TestCase):
    def test_offline_nvd_schema(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "--test", "--test-reporter=tap", "tests/backend_nvd_schema.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-16000:])
        self.assertIn("# fail 0", result.stdout)

    def test_offline_private_research(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "--experimental-sqlite", "--test", "--test-reporter=tap", "tests/backend_private_research.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-16000:])
        self.assertIn("# fail 0", result.stdout)

    def test_offline_historical_nvd_cve_transport(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "--experimental-sqlite", "--test", "--test-reporter=tap", "tests/backend_nvd_cve_transport.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-16000:])
        self.assertIn("# fail 0", result.stdout)

    def test_offline_selection_evidence(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "--experimental-sqlite", "--test", "--test-reporter=tap", "tests/backend_selection_evidence.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-16000:])
        self.assertIn("# fail 0", result.stdout)

    def test_offline_cpe_identity(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "--test", "--test-reporter=tap", "tests/backend_cpe_identity.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-16000:])
        self.assertIn("# fail 0", result.stdout)

    def test_offline_private_admission_rpc(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "--experimental-sqlite", "--test", "--test-reporter=tap", "tests/backend_admission_rpc.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-16000:])
        self.assertIn("# fail 0", result.stdout)

    def test_offline_nvd_cpe_transport(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node is required; do not install automatically")
        result = subprocess.run(
            [node, "--test", "--test-reporter=tap", "tests/backend_nvd_cpe_transport.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-16000:])
        self.assertIn("# fail 0", result.stdout)

    def test_offline_worker_and_sqlite_contract(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Existing Node with node:sqlite is required; do not install automatically")
        result = subprocess.run(
            [node, "--experimental-sqlite", "--test", "--test-reporter=tap", "tests/backend_worker.test.mjs"],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-12000:])
        self.assertIn("# fail 0", result.stdout)
