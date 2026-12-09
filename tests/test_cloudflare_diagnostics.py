"""Synthetic GET-only failures; no account requests or real credentials."""
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

from tools.cloudflare_deployment import PlanError, canonical
from tools.cloudflare_diagnostics import PreflightDiagnostics
from tools.cloudflare_executor import Client, main
from tools.cloudflare_bootstrap import PracticalExecutor
from test_cloudflare_executor import ACCOUNT, TOKEN, ROOT, Service, Reply, approved

PRIVATE = "PRIVATE_RESPONSE_HEADER_BODY_PERSON_CANARY"


# The one historical bootstrap setup uses only Service; CLI mutations stay blocked.
@patch.object(Client, "reject_mutation", lambda self: None)
class TestPreflightDiagnostics(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"synthetic-plan.json"
        self.plan = approved(); self.service = Service()

    def run_cli(self, replacement=None, token=TOKEN):
        self.path.write_bytes(canonical(self.plan))
        original = self.service.request
        def request(method, url, **kwargs):
            self.assertEqual(method, "GET")
            self.assertTrue(kwargs["verify"]); self.assertFalse(kwargs["allow_redirects"])
            if replacement:
                result = replacement(url)
                if result is not None: return result
            return original(method, url, **kwargs)
        with patch("requests.Session", return_value=self.service), patch.object(self.service, "request", side_effect=request), patch("tools.cloudflare_executor.prompt_token", return_value=token), patch("sys.stdout", new_callable=io.StringIO) as out, patch("sys.stderr", new_callable=io.StringIO) as err:
            code = main(["--account-id", ACCOUNT, "--live", "--mode", "preflight", "--approved-plan", str(self.path)])
        output = out.getvalue()+err.getvalue()
        for private in (TOKEN, PRIVATE, ACCOUNT, str(self.path), "Authorization"):
            self.assertNotIn(private, output)
        return code, output

    def test_original_abort_now_identifies_account_authentication(self):
        code, output = self.run_cli(lambda url: Reply(status=401, raw=PRIVATE.encode()))
        self.assertEqual(code, 1)
        self.assertIn("No mutation attempted.\nFinal disabled-state readbacks NOT verified.", output)
        self.assertIn("stage=preflight-account endpoint=account-subdomain http_status=401 category=http-authentication mutation_attempted=false", output)

    def test_http_failures_are_status_classified_without_response_echo(self):
        for status, category in ((302,"http-redirect"),(403,"http-authorization"),(404,"http-not-found"),(429,"http-rate-limit"),(500,"http-server"),(418,"http-rejected")):
            with self.subTest(status=status):
                code, output = self.run_cli(lambda url: Reply(status=status, raw=PRIVATE.encode()))
                self.assertEqual(code, 1); self.assertIn(f"http_status={status} category={category}", output)

    def test_tls_proxy_timeout_and_network_are_separate(self):
        for error, category in ((requests.exceptions.SSLError(PRIVATE),"tls"),(requests.exceptions.ProxyError(PRIVATE),"proxy"),(requests.Timeout(PRIVATE),"timeout"),(requests.ConnectionError(PRIVATE),"network")):
            def fail(url): raise error
            with self.subTest(category=category):
                code, output = self.run_cli(fail)
                self.assertEqual(code, 1); self.assertIn(f"http_status=none category={category}", output)

    def test_success_status_with_invalid_json_is_not_authentication(self):
        code, output = self.run_cli(lambda url: Reply(raw=PRIVATE.encode()))
        self.assertEqual(code, 1); self.assertIn("http_status=200 category=response-json", output)

    def test_envelope_error_is_not_reflected(self):
        reply = Reply(raw=canonical({"success":False,"errors":[{"message":PRIVATE}],"result":None}))
        code, output = self.run_cli(lambda url: reply)
        self.assertEqual(code, 1); self.assertIn("category=api-envelope", output)

    def test_media_type_failure_keeps_status(self):
        code, output = self.run_cli(lambda url: Reply({}, mime="text/html"))
        self.assertEqual(code, 1); self.assertIn("http_status=200 category=response-media-type", output)

    def test_subdomain_schema_failure_identifies_exact_account_stage(self):
        code, output = self.run_cli(lambda url: Reply({"subdomain":None}))
        self.assertEqual(code, 1); self.assertIn("stage=preflight-account endpoint=account-subdomain http_status=200 category=account-subdomain-unverified", output)

    def test_required_resource_get_failure_after_optional_billing_rejection(self):
        def reply(url):
            if url.endswith("/subscriptions"): return Reply(status=403)
            if "/workers/scripts?" in url: return Reply(status=403, raw=PRIVATE.encode())
        code, output = self.run_cli(reply)
        self.assertEqual(code, 1)
        self.assertIn("stage=preflight-resources endpoint=scripts http_status=403 category=http-authorization", output)
        self.assertNotIn("endpoint=subscriptions", output)

    def test_billing_permission_absence_is_still_nonfatal(self):
        code, output = self.run_cli(lambda url: Reply(status=403) if url.endswith("/subscriptions") else None)
        self.assertEqual(code, 0); self.assertIn("owner prerequisites ready.", output)
        self.assertNotIn("Preflight diagnostic:", output)

    def test_paid_observation_stops_at_billing_stage(self):
        code, output = self.run_cli(lambda url: Reply([{"price":1}]) if url.endswith("/subscriptions") else None)
        self.assertEqual(code, 1)
        self.assertIn("stage=preflight-billing endpoint=subscriptions http_status=200 category=paid-product-observed", output)

    def test_aggregate_state_validation_does_not_blame_last_http_endpoint(self):
        code, output = self.run_cli(lambda url: Reply([PRIVATE]) if "/workers/scripts?" in url else None)
        self.assertEqual(code, 1)
        self.assertIn("stage=preflight-resources endpoint=none http_status=none category=remote-state", output)

    def test_expired_plan_alone_reports_not_ready_without_aborting(self):
        self.plan["expires_at"] = time.time()-1
        code, output = self.run_cli()
        self.assertEqual(code, 0); self.assertIn("owner prerequisites still required.", output)
        self.assertIn("stage=preflight-owner-evidence endpoint=none http_status=none category=plan-expired", output)
        self.assertNotIn("Execution stopped.", output)

    def test_stale_owner_timestamp_does_not_become_remote_auth_failure(self):
        self.plan["owner_evidence"]["observed_at"] = time.time()-90000
        code, output = self.run_cli()
        self.assertEqual(code, 0); self.assertIn("category=owner-evidence-stale", output)

    def test_source_integrity_rejected_before_credentials_and_requests(self):
        self.plan["source_hashes"]["release"] = "0"*64
        code, output = self.run_cli()
        self.assertEqual(code, 1); self.assertIn("stage=local-plan endpoint=none http_status=none category=source-integrity", output)
        self.assertEqual(self.service.calls, [])

    def test_bad_token_grammar_has_credential_stage_not_original_exact_status(self):
        code, output = self.run_cli(token="Bearer "+PRIVATE)
        self.assertEqual(code, 1); self.assertIn("stage=credential endpoint=none http_status=none category=credential-format", output)
        self.assertIn("No mutation attempted; secure handoff/preflight incomplete.", output)

    def test_remote_release_content_mismatch_stays_fail_closed(self):
        client = Client(ACCOUNT, TOKEN, self.service)
        PracticalExecutor(client, ROOT, self.plan).bootstrap()
        self.service.calls.clear(); self.service.bad_content = True
        code, output = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("stage=preflight-release endpoint=content http_status=200 category=remote-content", output)

    def test_diagnostic_enums_reject_injected_fields_and_status(self):
        diag = PreflightDiagnostics()
        diag.stage = PRIVATE; diag.endpoint = PRIVATE; diag.category = PRIVATE; diag.status = PRIVATE
        with patch("sys.stdout", new_callable=io.StringIO) as out: diag.emit()
        self.assertNotIn(PRIVATE, out.getvalue())
        self.assertIn("stage=unknown endpoint=none http_status=none category=unknown", out.getvalue())

    def test_unrestricted_exception_string_is_never_used(self):
        class PrivateError(Exception):
            def __str__(self): raise AssertionError("Exception string must not be evaluated")
        def fail(url): raise PrivateError(PRIVATE)
        code, output = self.run_cli(fail)
        self.assertEqual(code, 1); self.assertIn("category=unexpected-error", output)

    def test_response_bounds_and_encoding_keep_safe_categories(self):
        for header, value, category in (("Content-Length","1048577","response-bounds"),("Content-Encoding","gzip","response-encoding")):
            reply = Reply({}); reply.headers[header] = value
            with self.subTest(category=category):
                code, output = self.run_cli(lambda url: reply)
                self.assertEqual(code, 1); self.assertIn("category="+category, output)
                self.assertTrue(reply.closed)

    def test_failure_diagnostics_do_not_change_request_count_or_tls_controls(self):
        reply = Reply(status=429); calls=[]
        def reject(url): calls.append(url); return reply
        code, output = self.run_cli(reject)
        self.assertEqual(code, 1); self.assertEqual(len(calls), 1)
        self.assertTrue(reply.closed); self.assertIn("mutation_attempted=false", output)
