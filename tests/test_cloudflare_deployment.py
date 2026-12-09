"""Offline multipart, graph, migration and safe API-envelope contract tests."""
import json
import shutil
import subprocess
import tempfile
import unittest
from email.parser import BytesParser
from email.policy import default
from pathlib import Path
from unittest.mock import patch

from tools.cloudflare_deployment import (
    FIXTURE, RELEASE, WORKER, PlanError, canonical, execute_live, metadata,
    modules, multipart, prepare, sha256, validate_response, validate_state,
)

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "backend/cloudflare"


def state(mode="initial"):
    return {"exists": mode != "initial", "migration_tag": None if mode == "initial" else "v1",
            "namespace_id": None if mode == "initial" else "a" * 32,
            "workers_dev": False, "previews_enabled": False, "routes": []}


class TestDeploymentPackage(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "cloudflare"
        shutil.copytree(SOURCE, self.root)

    def change(self, text, filename="worker.mjs"):
        path = self.root / filename
        path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")

    def test_release_graph_is_closed_and_fixture_free(self):
        files, edges, main = modules(self.root)
        self.assertEqual(set(files), set(RELEASE))
        self.assertEqual(main, "worker.mjs")
        self.assertEqual(edges[main], ["admission.mjs", "plans.mjs", "validation.mjs"])
        self.assertNotIn(b"FIXTURE_AUTH", b"".join(files.values()))

    def test_fixture_graph_has_all_required_relative_modules(self):
        files, edges, main = modules(self.root, True)
        self.assertEqual(set(files), set(FIXTURE))
        self.assertEqual(main, "fixtures/harness.mjs")
        self.assertIn("admission.mjs", edges[main])
        self.assertIn("worker.mjs", edges["fixtures/scenarios.mjs"])

    def test_extra_files_never_enter_package(self):
        (self.root / ".dev.vars").write_text("PRIVATE_SENTINEL")
        (self.root / "other.mjs").write_text("PRIVATE_SENTINEL")
        package = prepare(self.root, "initial", state())
        self.assertNotIn(b"PRIVATE_SENTINEL", package["multipart"])

    def test_missing_module_is_rejected(self):
        (self.root / "plans.mjs").unlink()
        with self.assertRaises(OSError):
            modules(self.root)

    def test_unknown_relative_module_is_rejected(self):
        (self.root / "extra.mjs").write_text("export const x=1;")
        self.change('\nimport {x} from "./extra.mjs";')
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_parent_escape_rejected(self):
        (self.root.parent / "outside.mjs").write_text("export const x=1;")
        self.change('\nimport {x} from "../outside.mjs";')
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_remote_module_rejected(self):
        self.change('\nimport {x} from "https://example.invalid/x.mjs";')
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_dynamic_dependency_rejected(self):
        self.change('\nconst x=import("./plans.mjs");')
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_comment_like_url_cannot_hide_dynamic_dependency(self):
        self.change('\nconst u="https://example.invalid"; import(u);')
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_commonjs_dependency_rejected(self):
        self.change('\nconst x=require("x");')
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_star_reexport_rejected(self):
        self.change('\nexport * from "./plans.mjs";')
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_oversize_module_rejected(self):
        self.change(" " * 131073)
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_invalid_utf8_rejected(self):
        (self.root / "worker.mjs").write_bytes(b"\xff")
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_unreachable_allowlist_entry_rejected(self):
        (self.root / "worker.mjs").write_text("export default {};")
        with self.assertRaises(PlanError):
            modules(self.root)

    def test_symlink_rejected_without_creating_link(self):
        with patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaises(PlanError):
                modules(self.root)

    def test_initial_migration_is_sqlite_v1_only(self):
        m = metadata("initial")
        self.assertEqual(m["migrations"], {"old_tag": "", "new_tag": "v1", "new_sqlite_classes": ["GlobalAdmission"]})
        self.assertEqual(m["bindings"][0], {"name": "ADMISSION", "type": "durable_object_namespace", "class_name": "GlobalAdmission"})

    def test_update_has_no_repeated_migration(self):
        self.assertNotIn("migrations", metadata("update-v1"))

    def test_fixture_cannot_create_namespace(self):
        with self.assertRaises(PlanError):
            metadata("initial", True)

    def test_native_config_embeds_exact_fixture_graph_and_limits_capabilities(self):
        text = (SOURCE / "fixtures/workerd.capnp").read_text()
        import re
        self.assertEqual(set(re.findall(r'\(name = "([^"\n]+)", esModule = embed', text)), set(FIXTURE))
        self.assertIn('address = "127.0.0.1:8787"', text)
        self.assertIn('deny = ["0.0.0.0/0", "::/0"]', text)
        self.assertIn('enableSql = true', text)
        self.assertIn('fromEnvironment = "CYBERINTEL_FIXTURE_AUTH"', text)

    def test_flags_are_typed_json_and_disabled(self):
        m = metadata("initial")
        bindings = {b["name"]: b for b in m["bindings"]}
        self.assertIs(bindings["EMERGENCY_STOP"]["json"], True)
        for name in ["API_ENABLED", "NVD_ENABLED", "FIRST_ENABLED", "GITHUB_ENABLED", "OSV_ENABLED"]:
            self.assertIs(bindings[name]["json"], False)
            self.assertEqual(bindings[name]["type"], "json")
        self.assertFalse(m["observability"]["enabled"])
        self.assertFalse(m["logpush"])
        self.assertNotIn("FIXTURE_AUTH", canonical(m).decode())

    def test_initial_existing_worker_conflict(self):
        with self.assertRaises(PlanError):
            validate_state(state("update-v1"), "initial")

    def test_update_missing_worker_conflict(self):
        with self.assertRaises(PlanError):
            validate_state(state(), "update-v1")

    def test_update_wrong_migration_conflict(self):
        s = state("update-v1"); s["migration_tag"] = "v2"
        with self.assertRaises(PlanError):
            validate_state(s, "update-v1")

    def test_update_namespace_must_be_observed(self):
        s = state("update-v1"); s["namespace_id"] = None
        with self.assertRaises(PlanError):
            validate_state(s, "update-v1")

    def test_exposure_route_and_preview_reject(self):
        for key, value in [("workers_dev", True), ("previews_enabled", True), ("routes", [{}])]:
            s = state(); s[key] = value
            with self.subTest(key=key), self.assertRaises(PlanError):
                validate_state(s, "initial")

    def test_unknown_state_and_mode_rejected(self):
        for s, mode in [({**state(), "token": "PRIVATE"}, "initial"), (state(), "reset")]:
            with self.assertRaises(PlanError):
                validate_state(s, mode)

    def test_manifest_and_body_are_deterministic(self):
        a = prepare(self.root, "initial", state())
        b = prepare(self.root, "initial", state())
        self.assertEqual(a, b)
        self.assertEqual(a["manifest"]["multipart_sha256"], sha256(a["multipart"]))
        self.assertEqual(a["plan"]["manifest_sha256"], sha256(canonical(a["manifest"])))

    def test_module_modification_changes_manifest(self):
        a = prepare(self.root, "initial", state())
        self.change("\n// reviewed-change\n")
        b = prepare(self.root, "initial", state())
        self.assertNotEqual(a["plan"]["manifest_sha256"], b["plan"]["manifest_sha256"])

    def test_multipart_roundtrip_mime_filenames_and_bytes(self):
        p = prepare(self.root, "initial", state())
        content_type = p["plan"]["operations"][0]["content_type"]
        message = BytesParser(policy=default).parsebytes(("Content-Type: " + content_type + "\r\nMIME-Version: 1.0\r\n\r\n").encode() + p["multipart"])
        parts = list(message.iter_parts())
        self.assertEqual(len(parts), 5)
        self.assertEqual(json.loads(parts[0].get_payload(decode=True)), p["metadata"])
        for part in parts[1:]:
            self.assertEqual(part.get_content_type(), "application/javascript+module")
            name = part.get_filename()
            self.assertIn(name, RELEASE)
            self.assertEqual(part.get_payload(decode=True), (self.root / name).read_bytes())

    def test_multipart_cannot_inject_part_names(self):
        with self.assertRaises(PlanError):
            multipart(metadata("initial"), {'evil"\r\nAuthorization: PRIVATE': b"x"})

    def test_plan_marks_deployment_and_exposure_nonatomicity(self):
        p = prepare(self.root, "initial", state())["plan"]
        self.assertTrue(p["offline_only"])
        self.assertTrue(p["requires_owner_deployment_approval"])
        self.assertIn("deployment", p["operations"][0]["effect"])
        self.assertEqual(p["operations"][1]["json"], {"enabled": False, "previews_enabled": False})

    def test_upload_mock_response(self):
        raw = canonical({"success": True, "errors": [], "result": {"id": WORKER, "migration_tag": "v1", "extra": "not-reflected"}})
        self.assertEqual(validate_response(raw, "upload"), {"id": WORKER, "migration_tag": "v1"})

    def test_exposure_mock_response(self):
        raw = canonical({"success": True, "errors": [], "result": {"enabled": False, "previews_enabled": False}})
        self.assertFalse(validate_response(raw, "disabled-exposure")["enabled"])

    def test_failed_or_wrong_api_results_are_safe(self):
        good = {"success": True, "errors": [], "result": {"id": WORKER, "migration_tag": "v1"}}
        cases = [{**good, "success": 1}, {**good, "errors": [{"message": "PRIVATE_SENTINEL"}]},
                 {**good, "result": {"id": "wrong", "migration_tag": "v1"}},
                 {**good, "result": {"id": WORKER, "migration_tag": "v2"}}, []]
        for value in cases:
            with self.subTest(value=value), self.assertRaisesRegex(PlanError, "^api_response_rejected$"):
                validate_response(canonical(value), "upload")

    def test_malformed_duplicate_oversize_and_http_errors_reject(self):
        for raw, status in [(b"{", 200), (b'{"success":true,"success":true}', 200), (b" " * 65537, 200), (b"{}", 429), (b"{}", 302), (b"\xff", 200)]:
            with self.subTest(status=status), self.assertRaises(PlanError):
                validate_response(raw, "upload", status)

    def test_truthy_exposure_is_not_disabled(self):
        for value in [0, None, "false", True]:
            raw = canonical({"success": True, "errors": [], "result": {"enabled": value, "previews_enabled": False}})
            with self.assertRaises(PlanError):
                validate_response(raw, "disabled-exposure")

    def test_no_live_executor(self):
        with self.assertRaisesRegex(PlanError, "legacy_cloudflare_mutations_disabled"):
            execute_live("PRIVATE_SENTINEL")

    def test_cli_needs_no_credentials_or_network(self):
        from tools.cloudflare_deployment import main
        with patch("builtins.print") as output:
            self.assertEqual(main(["--dry-run", "--mode", "initial"]), 0)
        self.assertIn("synthetic-offline-placeholder", output.call_args.args[0])

    def test_fixture_authentication_and_sqlite_regression(self):
        node = shutil.which("node")
        self.assertIsNotNone(node)
        result = subprocess.run([node, "--experimental-sqlite", "--test", "--test-reporter=tap", "tests/backend_fixture.test.mjs"], cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-14000:])
        self.assertIn("# fail 0", result.stdout)
