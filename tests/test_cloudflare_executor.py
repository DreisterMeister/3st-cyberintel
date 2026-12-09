"""Mocked REST execution, reconciliation and cleanup; no Cloudflare traffic."""
import copy
import io
import json
import tempfile
import time
import unittest
from email.parser import BytesParser
from email.policy import default
from pathlib import Path
from unittest.mock import patch

import requests

from tools.cloudflare_deployment import FLAGS, WORKER, PlanError, canonical, modules, multipart
from tools.cloudflare_executor import (
    API, CAPS, IDS, AmbiguousMutation, Client, EvidenceMonitor, Executor,
    approval_template, envelope, main, prompt_token, strict, verify_approval, verify_content,
    emit_status,
)

ROOT = Path(__file__).resolve().parents[1] / "backend/cloudflare"
ACCOUNT = "a" * 32
TOKEN = "PUBLIC_NONSECRET_DEPLOYMENT_CANARY_123456"
NAMESPACE = "b" * 32


def approved():
    p = approval_template(ROOT, ACCOUNT)
    p.update(expires_at=time.time()+3600, allow_inert_first_upload=True)
    p["owner_evidence"] = {k: (time.time() if k == "observed_at" else True) for k in p["owner_evidence"]}
    return p


class Reply:
    def __init__(self, result=None, status=200, raw=None, mime="application/json"):
        self.status_code = status
        self.raw = canonical({"success": True, "errors": [], "result": result}) if raw is None else raw
        self.headers = {"Content-Type": mime, "Content-Length": str(len(self.raw))}
        self.closed = False

    def iter_content(self, size):
        for at in range(0, len(self.raw), size):
            yield self.raw[at:at+size]

    def close(self):
        self.closed = True


class Service:
    """Independent in-memory REST service with deployment/version side effects."""
    def __init__(self):
        self.exists = False
        self.namespace = NAMESPACE
        self.exposure = {"enabled": False, "previews_enabled": False}
        self.meta, self.files, self.secret = {}, {}, None
        self.versions, self.uploads, self.calls = [], [], []
        self.fail = None
        self.domains = []
        self.tails = []
        self.bad_content = False
        self.closed = False

    def version(self):
        self.versions.append({"id": "00000000-0000-4000-8000-" + str(len(self.versions)+1).zfill(12)})

    def request(self, method, url, **kwargs):
        assert kwargs["verify"] is True and kwargs["allow_redirects"] is False and kwargs["stream"] is True
        assert kwargs["timeout"] == (5, 5)
        if ".workers.dev/_fixtures" in url:
            assert kwargs["headers"].get("Authorization") != "Bearer " + TOKEN
            if kwargs["headers"].get("Authorization") != "Bearer " + str(self.secret):
                return Reply(status=401, raw=canonical({"schema_version": 1, "status": "unavailable", "error": "fixture_unauthorized"}))
            fixture_id = json.loads(kwargs["data"])["fixture_id"]
            return Reply(raw=canonical({"schema_version": 1, "fixture_id": fixture_id, "passed": True}))
        assert url.startswith(API + ACCOUNT + "/")
        assert kwargs["headers"]["Authorization"] == "Bearer " + TOKEN
        path = url.split(API + ACCOUNT + "/", 1)[1]
        self.calls.append((method, path))
        script = "workers/scripts/" + WORKER
        if path == "workers/subdomain":
            reply = Reply({"subdomain": "fixture-owner"})
        elif path == "subscriptions":
            reply = Reply([])
        elif path == "workers/domains":
            reply = Reply(self.domains)
        elif path == "workers/scripts?per_page=100":
            reply = Reply([{"id": WORKER, "migration_tag": "v1"}] if self.exists else [])
        elif path == "workers/durable_objects/namespaces?per_page=100":
            reply = Reply([{"id": self.namespace, "class": "GlobalAdmission", "script": WORKER, "use_sqlite": True}] if self.exists else [])
        elif path == script and method == "PUT":
            message = BytesParser(policy=default).parsebytes(("Content-Type: " + kwargs["headers"]["Content-Type"] + "\r\n\r\n").encode()+kwargs["data"])
            parts = list(message.iter_parts())
            meta = json.loads(parts[0].get_payload(decode=True))
            if self.exists:
                assert "migrations" not in meta
            else:
                assert meta["migrations"] == {"old_tag": "", "new_tag": "v1", "new_sqlite_classes": ["GlobalAdmission"]}
            self.meta, self.exists = meta, True
            self.files = {p.get_filename(): p.get_payload(decode=True) for p in parts[1:]}
            self.uploads.append(meta)
            self.version()
            reply = Reply({"id": WORKER, "migration_tag": "v1"})
        elif path == script + "/subdomain":
            if method == "POST":
                self.exposure = json.loads(kwargs["data"])
            reply = Reply(self.exposure)
        elif path == script + "/settings":
            bindings = copy.deepcopy(self.meta["bindings"])
            bindings[0]["namespace_id"] = self.namespace
            if self.secret:
                bindings.append({"type": "secret_text", "name": "FIXTURE_AUTH"})
            reply = Reply({**self.meta, "bindings": bindings})
        elif path == script + "/content/v2":
            data, mime = multipart(self.meta, self.files)
            if self.bad_content:
                data = data.replace(b"foundation_disabled", b"foundation_modified")
            reply = Reply(raw=data, mime=mime)
        elif path == script + "/tails":
            reply = Reply(self.tails)
        elif path == script + "/versions":
            reply = Reply({"items": self.versions})
        elif path == script + "/deployments":
            reply = Reply({"deployments": [{"id": "deployment-fixed", "versions": [{"version_id": self.versions[-1]["id"], "percentage": 100}]}]})
        elif path == script + "/secrets":
            if method == "PUT":
                value = json.loads(kwargs["data"])
                assert value["name"] == "FIXTURE_AUTH" and value["type"] == "secret_text"
                assert len(value["text"]) == 64
                self.secret = value["text"]
                self.version()
                reply = Reply({"name": "FIXTURE_AUTH", "type": "secret_text"})
            else:
                reply = Reply([{"name": "FIXTURE_AUTH", "type": "secret_text"}] if self.secret else [])
        elif path == script + "/secrets/FIXTURE_AUTH" and method == "DELETE":
            self.secret = None
            self.version()
            reply = Reply({})
        else:
            raise AssertionError("Unexpected mock destination")
        if self.fail and self.fail(method, path):
            raise requests.Timeout("PRIVATE_REQUEST_SENTINEL")
        return reply

    def close(self):
        self.closed = True


class Monitor:
    def __init__(self, fail_at=None):
        self.fail_at = fail_at

    def observe(self, attempts):
        if self.fail_at is not None and attempts >= self.fail_at:
            raise PlanError("resource_evidence_unavailable")
        return {"test_mock_only": True, "cpu_max_ms": None}


# Historical algorithm coverage only; all I/O uses the in-memory Service.
# Production entry points and the unpatched guard are tested separately.
@patch.object(Client, "reject_mutation", lambda self: None)
class TestExecutor(unittest.TestCase):
    def setUp(self):
        self.service = Service()
        self.client = Client(ACCOUNT, TOKEN, self.service)
        self.approval = approved()
        self.executor = Executor(self.client, ROOT, self.approval, Monitor())

    def test_complete_mock_run_preserves_disabled_final_state(self):
        result = self.executor.run()
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(result["external_attempts"], 15)
        self.assertFalse(self.service.exposure["enabled"])
        self.assertFalse(self.service.exposure["previews_enabled"])
        self.assertIsNone(self.service.secret)
        self.assertEqual(set(self.service.files), {"worker.mjs", "validation.mjs", "plans.mjs", "admission.mjs"})
        self.assertEqual(self.executor.namespace, NAMESPACE)
        self.assertEqual(sum("migrations" in m for m in self.service.uploads), 1)
        self.assertNotIn(TOKEN, json.dumps(result))
        self.assertTrue(all(b["json"] is FLAGS[b["name"]] for b in self.service.meta["bindings"] if b["name"] in FLAGS))

    def test_existing_update_never_repeats_initial_migration(self):
        self.executor.upload(initial=True)
        self.executor = Executor(self.client, ROOT, approved(), Monitor())
        self.executor.run()
        self.assertEqual(sum("migrations" in m for m in self.service.uploads), 1)

    def test_initial_exposure_approval_required(self):
        self.approval["allow_inert_first_upload"] = False
        with self.assertRaises(PlanError):
            self.executor.run()
        self.assertFalse(self.service.exists)

    def test_credentials_are_never_in_repr(self):
        self.assertNotIn(TOKEN, repr(self.client))
        self.client.close()
        self.assertIsNone(self.client._token)
        self.assertTrue(self.service.closed)

    def test_account_and_token_grammar_rejects_injection(self):
        for account, token in [("../evil", TOKEN), (ACCOUNT, "Bearer PRIVATE"), (ACCOUNT, "x\r\nX: value")]:
            with self.assertRaises(PlanError):
                Client(account, token, self.service)

    def test_fixed_destination_allowlist_and_methods(self):
        for name, method in [("https://evil.invalid", "GET"), ("secrets/other", "DELETE"), ("namespaces", "DELETE"), ("subscriptions", "POST")]:
            with self.assertRaises(PlanError):
                self.client.api(name, method)
        self.assertEqual(self.service.calls, [])

    def test_fixture_destination_rejects_user_url_and_ids(self):
        for subdomain, fixture in [("evil.invalid/path", "admission"), ("fixture-owner", "sql=DROP")]:
            with self.assertRaises(PlanError):
                self.client.fixture(subdomain, "a"*64, fixture)

    def test_source_change_rejected_before_mutation(self):
        self.approval["source_hashes"]["fixture"] = "0"*64
        with self.assertRaises(PlanError):
            self.executor.run()
        self.assertEqual(self.service.calls, [])

    def test_expired_approval_rejected(self):
        self.approval["expires_at"] = time.time()-1
        with self.assertRaises(PlanError):
            self.executor.run()

    def test_unknown_account_privacy_terms_paid_evidence_blocks(self):
        for key in ["privacy_reviewed", "terms_reviewed", "paid_products_absent", "no_custom_routes"]:
            value = approved(); value["owner_evidence"][key] = False
            with self.assertRaises(PlanError):
                verify_approval(ROOT, ACCOUNT, value)

    def test_unavailable_resource_evidence_blocks_before_upload(self):
        self.executor.monitor = Monitor(0)
        with self.assertRaises(PlanError):
            self.executor.run()
        self.assertFalse(self.service.exists)

    def test_mid_batch_resource_failure_cleans_up(self):
        self.executor.monitor = Monitor(1)
        with self.assertRaises(PlanError):
            self.executor.run()
        self.assertEqual(self.executor.attempts, 1)
        self.assertTrue(self.executor.cleanup_verified)
        self.assertIsNone(self.service.secret)
        self.assertFalse(self.service.exposure["enabled"])

    def test_ambiguous_initial_upload_reconciles_without_repeating_migration(self):
        self.service.fail = lambda method, path: method == "PUT" and path.endswith(WORKER) and len(self.service.uploads) == 1
        with self.assertRaises(PlanError):
            self.executor.run()
        self.assertEqual(sum("migrations" in m for m in self.service.uploads), 1)
        self.assertTrue(self.executor.cleanup_verified)

    def test_ambiguous_exposure_change_is_read_back(self):
        self.executor.upload(initial=True)
        self.service.fail = lambda method, path: method == "POST" and path.endswith("/subdomain")
        self.executor.exposure(True)
        self.assertTrue(self.service.exposure["enabled"])
        self.assertIn("exposure_mutation_reconciled_by_readback", self.executor.events)

    def test_ambiguous_secret_creation_stops_and_removes_secret(self):
        self.service.fail = lambda method, path: method == "PUT" and path.endswith("/secrets")
        with self.assertRaises(PlanError):
            self.executor.run()
        self.assertTrue(self.executor.cleanup_verified)
        self.assertIsNone(self.service.secret)
        self.assertEqual(sum(m == "PUT" and p.endswith("/secrets") for m,p in self.service.calls), 1)

    def test_namespace_change_is_never_recreated(self):
        self.executor.upload(initial=True)
        self.service.namespace = "c"*32
        with self.assertRaises(PlanError):
            self.executor.snapshot()
        self.assertEqual(len(self.service.uploads), 1)

    def test_public_custom_domain_blocks(self):
        self.service.domains = [{"service": WORKER}]
        with self.assertRaises(PlanError):
            self.executor.run()
        self.assertFalse(self.service.exists)

    def test_remote_content_mismatch_fails_inspection(self):
        self.executor.upload(initial=True)
        self.service.bad_content = True
        with self.assertRaises(PlanError):
            self.executor.inspect()

    def test_active_tail_blocks(self):
        self.executor.upload(initial=True)
        self.service.tails = [{"id": "unknown"}]
        with self.assertRaises(PlanError):
            self.executor.inspect()

    def test_provider_activation_blocks(self):
        self.executor.upload(initial=True)
        self.service.meta["bindings"][1]["json"] = True
        with self.assertRaises(PlanError):
            self.executor.inspect()

    def test_cleanup_continues_after_failed_secret_delete(self):
        self.executor.upload(initial=True)
        self.service.secret = "a"*64
        self.service.fail = lambda method,path: method == "DELETE"
        self.executor.cleanup()
        self.assertTrue(self.executor.cleanup_verified)
        self.assertIsNone(self.service.secret)

    def test_unverified_final_state_requires_dashboard_emergency(self):
        self.executor.upload(initial=True)
        self.service.bad_content = True
        with self.assertRaisesRegex(PlanError, "EMERGENCY_OWNER"):
            self.executor.cleanup()
        self.assertFalse(self.executor.cleanup_verified)

    def test_cleanup_survives_expired_test_approval(self):
        self.executor.upload(initial=True)
        self.approval["expires_at"] = 0
        self.executor.cleanup()
        self.assertTrue(self.executor.cleanup_verified)

    def test_billing_permissions_are_not_broadened(self):
        self.service.fail = lambda method,path: path == "subscriptions"
        self.executor.run()
        self.assertIn({"billing_api": "unavailable_no_permission_expansion"}, self.executor.events)

    def test_prompt_refuses_non_tty_and_never_reads_environment(self):
        with patch("sys.stdin.isatty", return_value=False), patch("getpass.getpass") as prompt:
            with self.assertRaises(PlanError):
                prompt_token()
            prompt.assert_not_called()

    def test_managed_network_settings_preserved_without_netrc_lookup(self):
        session = requests.Session()
        client = Client(ACCOUNT, TOKEN, session)
        try:
            with patch('requests.sessions.get_netrc_auth') as netrc:
                request = session.prepare_request(requests.Request('GET', API+ACCOUNT+'/workers/subdomain', headers={'Authorization':'Bearer '+TOKEN}))
                netrc.assert_not_called()
                self.assertEqual(request.headers['Authorization'], 'Bearer '+TOKEN)
                self.assertTrue(session.trust_env)
        finally:
            client.close()

    def test_offline_default_does_not_prompt_or_connect(self):
        with patch("builtins.print"), patch("getpass.getpass") as prompt, patch("requests.Session") as session:
            self.assertEqual(main(["--account-id", ACCOUNT]), 0)
            prompt.assert_not_called(); session.assert_not_called()

    def test_terminal_status_never_serializes_unexpected_secret_fields(self):
        self.executor.events = [{"workers_dev": True, "fixture_secret_present": True,
                                 "unexpected": TOKEN, "secret": TOKEN},
                                {"workers_dev": False,"fixture_secret_present":False,"error":TOKEN}]
        with patch('sys.stdout',new_callable=io.StringIO) as out:
            emit_status(self.executor)
        self.assertNotIn(TOKEN,out.getvalue())
        self.assertIn('Workers.dev and previews disabled',out.getvalue())
        self.assertIn('binding absent',out.getvalue())

    def test_terminal_status_absent_executor_is_fixed_text(self):
        with patch('sys.stdout',new_callable=io.StringIO) as out:
            emit_status(None)
        self.assertEqual(out.getvalue(),'No mutation attempted; secure handoff/preflight incomplete.\n')

    def test_live_requires_explicit_plan_and_observations(self):
        with patch("sys.stderr", new_callable=io.StringIO), patch("getpass.getpass") as prompt:
            self.assertEqual(main(["--account-id", ACCOUNT, "--live"]), 1)
            prompt.assert_not_called()

    def test_envelope_rejects_duplicates_nonfinite_errors_pagination(self):
        for raw in [b'{"success":true,"success":true}', b'{"x":NaN}', b'[]', canonical({"success": True, "errors": [{"message":"PRIVATE"}], "result":{}}), canonical({"success":True,"errors":[],"result":[],"result_info":{"total_pages":2}})]:
            with self.assertRaises(PlanError):
                envelope(raw)

    def test_transport_bounds_status_redirect_encoding_and_closure(self):
        cases = [Reply(status=302), Reply(raw=b"x"*(1048577)), Reply(raw=b"x")]
        cases[-1].headers["Content-Encoding"] = "gzip"
        for response in cases:
            with patch.object(self.service, "request", return_value=response):
                with self.assertRaises(PlanError):
                    self.client.api("scripts")
                self.assertTrue(response.closed)

    def test_timeout_in_mutation_is_ambiguous_and_never_retried(self):
        with patch.object(self.service, "request", side_effect=requests.Timeout("PRIVATE")) as send:
            with self.assertRaises(AmbiguousMutation):
                self.client.api("exposure", "POST", {"enabled":False,"previews_enabled":False})
            self.assertEqual(send.call_count, 1)

    def test_deadline_rejects_request_before_send(self):
        self.client.deadline = self.client.clock()-1
        with self.assertRaises(PlanError):
            self.client.api("scripts")
        self.assertEqual(self.service.calls, [])

    def test_content_rejects_header_injection_and_wrong_modules(self):
        with self.assertRaises(PlanError):
            verify_content(b"x", "multipart/form-data;\r\nEvil: x", {})

    def test_observed_paid_subscription_blocks_mutation(self):
        original = self.service.request
        def request(method, url, **kwargs):
            if url.endswith('/subscriptions'):
                return Reply([{"price": 5}])
            return original(method, url, **kwargs)
        with patch.object(self.service, "request", side_effect=request), self.assertRaises(PlanError):
            self.executor.run()
        self.assertFalse(self.service.exists)

    def test_unknown_listing_items_reject_before_mutation(self):
        with patch.object(self.service, "request", return_value=Reply(["unexpected"])), self.assertRaises(PlanError):
            self.executor.snapshot()

    def test_mime_and_incomplete_length_rejected(self):
        for reply in [Reply([], mime="text/html"), Reply([])]:
            if reply.headers['Content-Type'] == 'application/json':
                reply.headers['Content-Length'] = str(len(reply.raw)+1)
            with patch.object(self.service, 'request', return_value=reply), self.assertRaises(PlanError):
                self.client.api('scripts')

    def test_content_duplicate_or_changed_module_rejected(self):
        self.executor.upload(initial=True)
        self.service.bad_content = True
        raw, mime = self.client.api('content')
        with self.assertRaises(PlanError):
            verify_content(raw, mime, modules(ROOT)[0])

    def test_invalid_versions_or_split_deployment_rejected(self):
        self.executor.upload(initial=True)
        original = self.service.request
        for suffix, value in [('/versions', []), ('/deployments', {'deployments':[{'versions':[]} ]})]:
            def request(method, url, **kwargs):
                return Reply(value) if url.endswith(suffix) else original(method,url,**kwargs)
            with patch.object(self.service,'request',side_effect=request), self.assertRaises(PlanError):
                self.executor.inspect()

    def test_packaged_snapshot_checked_after_prior_source_validation(self):
        from tools.cloudflare_deployment import prepare as real_prepare
        def altered(*args,**kwargs):
            result = real_prepare(*args,**kwargs)
            result['manifest']['modules'][0]['sha256'] = '0'*64
            return result
        with patch('tools.cloudflare_executor.prepare',side_effect=altered), self.assertRaises(PlanError):
            self.executor.upload(initial=True)
        self.assertFalse(self.executor.mutated)


class TestResourceEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/"metrics.json"
        self.receipt = {"account_id":ACCOUNT,"worker":WORKER,"observed_at":time.time(),
                        "source":"owner-obtained-cloudflare-platform-measurements", "complete_through_attempt":0,
                        "batch":dict.fromkeys(CAPS,0),"account_headroom":CAPS.copy(),"cpu_max_ms":None}
        self.monitor = EvidenceMonitor(self.path, ACCOUNT)

    def write(self):
        self.path.write_bytes(canonical(self.receipt))

    def test_unknown_cpu_is_pending_not_zero(self):
        self.write();self.assertEqual(self.monitor.observe(0)["cpu_acceptance"],"pending")

    def test_missing_evidence_is_not_assumed(self):
        with self.assertRaises(PlanError):self.monitor.observe(0)

    def test_stale_metrics_reject(self):
        self.receipt["observed_at"]-=121;self.write()
        with self.assertRaises(PlanError):self.monitor.observe(0)

    def test_budget_and_headroom_enforced(self):
        for key,cap in CAPS.items():
            for field,value in [("batch",cap+1),("account_headroom",cap-1)]:
                r=copy.deepcopy(self.receipt);r[field][key]=value;self.path.write_bytes(canonical(r))
                with self.assertRaises(PlanError):self.monitor.observe(0)

    def test_unmeasured_attempt_rejects(self):
        self.write()
        with self.assertRaises(PlanError):self.monitor.observe(1)

    def test_cpu_above_margin_rejects_even_below_free_maximum(self):
        self.receipt["cpu_max_ms"]=8.1;self.write()
        with self.assertRaises(PlanError):self.monitor.observe(0)

    def test_counter_rollback_rejects(self):
        self.receipt["batch"]["rows_read"]=20;self.write();self.monitor.observe(0)
        self.receipt["batch"]["rows_read"]=19;self.write()
        with self.assertRaises(PlanError):self.monitor.observe(0)
