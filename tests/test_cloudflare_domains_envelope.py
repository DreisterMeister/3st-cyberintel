"""Synthetic owner-observed discovery and narrowly scoped domain compatibility."""
import copy
import unittest
from unittest.mock import patch

from tools.cloudflare_domains_envelope import domains_envelope, empty_zero_page
from tools.cloudflare_discovery_diagnostic import inspect_structure
from tools.cloudflare_executor import Client, envelope, strict
from tools.cloudflare_bootstrap import PracticalExecutor
from tools.cloudflare_deployment import PlanError, canonical, WORKER
from test_cloudflare_executor import ACCOUNT, TOKEN, ROOT, Service, Reply, approved
import test_cloudflare_discovery_diagnostic as discovery_tests


def observed_domains():
    return {"success": True, "errors": None, "messages": None, "result": [],
            "result_info": {"page": 1, "per_page": 0, "count": 0, "total_count": 0}}


class ObservedDiscovery(Service):
    """Four confirmed shapes; values are synthetic, never owner data."""
    def request(self, method, url, **kwargs):
        response = super().request(method, url, **kwargs)
        if url.endswith("workers/domains"):
            return Reply(raw=canonical(observed_domains()))
        value = strict(response.raw) if response.headers["Content-Type"] == "application/json" else None
        if url.endswith("workers/durable_objects/namespaces?per_page=100"):
            value.update(errors=None, messages=None,
                         result_info={"page": 1, "per_page": 100, "count": len(value["result"]), "total_count": len(value["result"])})
        elif url.endswith(("workers/subdomain", "workers/scripts?per_page=100")):
            value["messages"] = []
        else:
            return response
        return Reply(raw=canonical(value))


class TestDomainsEnvelope(unittest.TestCase):
    def reject(self, value):
        with self.assertRaises(PlanError):
            domains_envelope(value)

    def test_complete_observed_fixture_has_no_findings(self):
        value = observed_domains()
        self.assertEqual(domains_envelope(value), [])
        self.assertTrue(empty_zero_page(value))
        self.assertEqual(inspect_structure("domains", value)["rules"], ())

    def test_errors_require_explicit_null_or_empty_array(self):
        for errors in (None, []):
            self.assertEqual(domains_envelope({**observed_domains(), "errors": errors}), [])
        for errors in ([{}], [TOKEN], {}, "", False, 0):
            self.reject({**observed_domains(), "errors": errors})
        value = observed_domains(); del value["errors"]
        self.reject(value)

    def test_null_errors_never_override_exact_success(self):
        for success in (False, None, 0, 1, "true"):
            self.reject({**observed_domains(), "success": success})
        value = observed_domains(); del value["success"]
        self.reject(value)

    def test_messages_remain_informational_and_strict(self):
        for messages in (None, [], [{"message": TOKEN}]):
            self.assertEqual(domains_envelope({**observed_domains(), "messages": messages}), [])
        value = observed_domains(); del value["messages"]
        self.assertEqual(domains_envelope(value), [])
        for messages in (False, 0, {}, "", [TOKEN]):
            self.reject({**observed_domains(), "messages": messages})

    def test_missing_and_null_results_are_never_absence(self):
        value = observed_domains(); del value["result"]
        self.reject(value)
        for result in (None, {}, False, 0, ""):
            self.reject({**observed_domains(), "result": result})

    def test_zero_page_needs_both_explicit_integer_zero_counts(self):
        for field in ("count", "total_count"):
            for number in (False, 0.0, "0", None, -1, 1):
                value = observed_domains(); value["result_info"][field] = number
                self.reject(value); self.assertFalse(empty_zero_page(value))
            value = observed_domains(); del value["result_info"][field]
            self.reject(value)

    def test_first_page_and_empty_page_totals_are_exact_integers(self):
        for field, numbers in (("page", (False, True, 0, 2, 1.0, None)),
                               ("per_page", (False, 0.0, -1, 101, "0")),
                               ("total_pages", (False, 0.0, 2, None, -1))):
            for number in numbers:
                value = observed_domains(); value["result_info"][field] = number
                self.reject(value)
        value = observed_domains(); del value["result_info"]["page"]
        self.reject(value)
        for pages in (0, 1):
            value = observed_domains(); value["result_info"]["total_pages"] = pages
            self.assertEqual(domains_envelope(value), [])
            self.assertEqual(inspect_structure("domains", value)["rules"], ())

    def test_zero_page_cannot_hide_nonempty_or_incomplete_domains(self):
        for item in ({"service": WORKER}, {}, None):
            value = observed_domains(); value["result"] = [item]
            value["result_info"].update(count=1, total_count=1)
            self.reject(value)
            self.assertIn("page-size", inspect_structure("domains", value)["rules"])

    def test_normal_positive_and_unpaginated_lists_remain_supported(self):
        for info in ({}, {"page": 1, "per_page": 100, "count": 1, "total_count": 1, "total_pages": 1}):
            value = {"success": True, "errors": [], "result": [{"service": WORKER}], "result_info": info}
            self.assertEqual(domains_envelope(value), value["result"])
        self.assertEqual(domains_envelope({"success": True, "errors": [], "result": []}), [])

    def test_resource_identity_and_bounds_fail_closed(self):
        for result in ([{}], [None], [{"service": None}], [{"service": TOKEN + "/"}], [{"service": "x"}] * 100):
            self.reject({"success": True, "errors": [], "result": result})
        for info in (None, [], {"per_page": 100, "count": 0, "total_count": 1}, {"page": 2}):
            self.reject({"success": True, "errors": [], "result": [], "result_info": info})

    def test_global_and_namespace_validators_are_not_relaxed(self):
        from tools.cloudflare_namespace_envelope import namespace_envelope
        with self.assertRaises(PlanError): envelope(canonical(observed_domains()))
        with self.assertRaises(PlanError): namespace_envelope(observed_domains())
        client = Client(ACCOUNT, TOKEN, ObservedDiscovery())
        with patch.object(client.session, "request", return_value=Reply(raw=canonical(observed_domains()))):
            with self.assertRaises(PlanError): client.api("scripts")

    def test_duplicate_keys_bounds_and_transport_canary_stay_protected(self):
        client = Client(ACCOUNT, TOKEN, ObservedDiscovery())
        for reply in (Reply(raw=b'{"success":true,"errors":null,"result":[],"result":null}'), Reply(raw=b"x" * 1048577)):
            with patch.object(client.session, "request", return_value=reply), self.assertRaises(PlanError):
                client.api("domains")
            self.assertTrue(reply.closed)


# Preserve historical synthetic envelope/migration safeguards, never live I/O.
@patch.object(Client, "reject_mutation", lambda self: None)
class TestObservedSession(unittest.TestCase):
    def test_normal_preflight_accepts_complete_observed_four_endpoint_session(self):
        service = ObservedDiscovery()
        result = PracticalExecutor(Client(ACCOUNT, TOKEN, service), ROOT, approved()).preflight()
        self.assertFalse(result["state"]["exists"])
        self.assertTrue(result["owner_prerequisites_ready"])
        self.assertTrue(all(method == "GET" for method, _ in service.calls))
        self.assertEqual(service.uploads, [])

    def test_expired_evidence_allows_discovery_but_blocks_bootstrap(self):
        service = ObservedDiscovery(); plan = approved(); plan["expires_at"] = 0
        original = copy.deepcopy(plan)
        executor = PracticalExecutor(Client(ACCOUNT, TOKEN, service), ROOT, plan)
        self.assertFalse(executor.preflight()["owner_prerequisites_ready"])
        before = list(service.calls)
        with self.assertRaises(PlanError): executor.bootstrap()
        self.assertEqual(service.calls, before); self.assertEqual(plan, original)
        self.assertEqual(service.uploads, [])

    def test_bootstrap_readback_cleanup_and_migration_guards(self):
        service = ObservedDiscovery()
        executor = PracticalExecutor(Client(ACCOUNT, TOKEN, service), ROOT, approved())
        self.assertTrue(executor.bootstrap()["created_namespace"])
        self.assertFalse(executor.bootstrap()["created_namespace"])
        executor.cleanup(); self.assertTrue(executor.cleanup_verified)
        self.assertEqual(sum("migrations" in value for value in service.uploads), 1)
        service.namespace = "c" * 32
        with self.assertRaises(PlanError): executor.snapshot()

    def test_invalid_domains_block_initial_migration_before_mutation(self):
        for changes in ({"result": None}, {"errors": [{}]}, {"success": False}, {"result_info": None}):
            service = ObservedDiscovery(); original = service.request
            def request(method, url, **kwargs):
                if url.endswith("workers/domains"):
                    return Reply(raw=canonical({**observed_domains(), **changes}))
                return original(method, url, **kwargs)
            with patch.object(service, "request", side_effect=request), self.assertRaises(PlanError):
                PracticalExecutor(Client(ACCOUNT, TOKEN, service), ROOT, approved()).bootstrap()
            self.assertEqual(service.uploads, [])
            self.assertTrue(all(method == "GET" for method, _ in service.calls))

    def test_combined_diagnostic_has_no_findings_and_no_authority(self):
        # Reuse the existing mode/canary/GET-only/no-Executor harness without
        # inheriting or double-counting its original tests.
        harness = discovery_tests.TestConsolidatedDiscovery(); harness.setUp()
        self.addCleanup(harness.doCleanups)
        harness.service = ObservedDiscovery()
        code, output = harness.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(output.count("findings=none"), 4)
        self.assertIn("normal_preflight_validated=false", output)
        self.assertIn("deployment_authorized=false", output)
