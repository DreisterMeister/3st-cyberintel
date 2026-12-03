"""Offline architecture contracts only; never call a provider or deploy a service."""
from datetime import datetime, timezone
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from prototypes import historical_lookup_contract as c

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc).timestamp()
# Synthetic identities; not assertions about the live NVD dictionary.
CPE = "cpe:2.3:a:synthetic:product:1.2.3:*:*:*:*:*:*:*"
OTHER = CPE.replace("product", "alternative")
CVE = "CVE-2026-12345"


def wire(value):
    return json.dumps(value).encode()


def page(provider="nvd", total=1):
    return {"provider": provider, "retrieved_at": "2026-12-03T00:00:00Z", "source_modified_at": None,
            "items": [{"id": CVE, "description": "<img src=x onerror=CANARY> untrusted plain text",
                       "scores": [{"source": "synthetic-CNA", "version": "3.1", "score": 8.0}]}],
            "total": total, "next_offset": 10 if total > 1 else None}


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.clock = lambda: self.now
        self.tokens = c.Tokens(b"synthetic-test-key-never-production" * 2, self.clock)
        self.gate = c.GlobalBudget(self.clock)
        self.action = c.OfflineAction(self.gate, self.tokens, self.clock)

    def request(self, **extra):
        return {"schema_version": 1, "action": "cve", "cve_id": CVE, "confirmed": True, **extra}

    def lookup(self, targets=None):
        token = c.selected_candidates([CPE, OTHER], self.tokens)
        return {"schema_version": 1, "action": "cpe", "confirmed": True,
                "targets": targets or [{"cpe": CPE, "selection_token": token}]}

    def rejects(self, fn, code=None):
        with self.assertRaises(c.ContractError) as error:
            fn()
        if code:
            self.assertEqual(error.exception.code, code)

    def test_discovery_is_bounded_and_not_automatic_selection(self):
        raw = {"schema_version": 1, "action": "discover", "vendor": "Example", "product": "Example Server", "version": "1.2.3"}
        request = c.validate_request(wire(raw))
        self.assertIn("/rest/json/cpes/2.0?", c.plan(request)[0][1])
        token = c.selected_candidates([CPE, OTHER], self.tokens)
        self.assertEqual(self.tokens.verify(token, "selection"), [CPE, OTHER])
        self.rejects(lambda: c.selected_candidates([CPE] * 6, self.tokens), "candidate_limit")

    def test_cpe_subset(self):
        self.assertEqual(c.cpe(CPE, concrete=True), CPE)
        self.assertEqual(c.cpe(CPE.replace(":1.2.3:", ":*:")), CPE.replace(":1.2.3:", ":*:"))
        for invalid in ["cpe:/a:synthetic:product", "https://evil.invalid", CPE + ":*", CPE.replace(":a:", ":x:"), CPE.replace("product", "bad\\:product")]:
            with self.subTest(invalid=invalid):
                self.rejects(lambda: c.cpe(invalid), "unsupported_cpe")

    def test_wildcard_not_concrete_target(self):
        self.rejects(lambda: c.cpe(CPE.replace(":1.2.3:", ":*:"), concrete=True), "ambiguous_identity")

    def test_unknown_fields_and_arbitrary_url_rejected(self):
        for extra in [{"url": "https://evil.invalid"}, {"headers": {"Authorization": "canary"}}, {"raw_sbom": "canary"}, {"user_id": "persistent"}]:
            with self.subTest(extra=extra):
                self.rejects(lambda: c.validate_request(wire(self.request(**extra))))

    def test_url_in_product_field_rejected(self):
        self.rejects(lambda: c.validate_request(wire({"schema_version": 1, "action": "discover", "vendor": "", "product": "https://evil.invalid", "version": ""})))

    def test_request_byte_depth_node_limits(self):
        self.rejects(lambda: c.strict_json(b"x" * 8193), "request_limit")
        self.rejects(lambda: c.strict_json(b"[" * 9 + b"0" + b"]" * 9), "complexity_limit")
        self.rejects(lambda: c.strict_json(wire({"a": list(range(257))})), "complexity_limit")

    def test_duplicate_decoded_and_prototype_keys(self):
        for raw in [b'{"action":"cve","action":"enrich"}', b'{"a":1,"\\u0061":2}', b'{"__proto__":{}}', b'{"constructor":{}}', b'{"prototype":{}}']:
            with self.subTest(raw=raw):
                self.rejects(lambda: c.strict_json(raw), "ambiguous_fields")

    def test_bad_encoding_and_nonfinite(self):
        for raw in [b"\xff", b'{"a":NaN}', b'{"a":Infinity}', b'{"a":1e999}']:
            with self.subTest(raw=raw):
                self.rejects(lambda: c.strict_json(raw), "invalid_json")

    def test_schema_boolean_and_confirmation(self):
        for extra in [{"schema_version": True}, {"confirmed": False}, {"confirmed": "true"}, {"cve_id": "CVE-no"}]:
            self.rejects(lambda: c.validate_request(wire(self.request(**extra))))

    def test_package_subsets_and_ranges(self):
        for eco, name, version in [("npm", "@scope/name", "1.2.3"), ("pip", "Some_Package", "2.0rc1"), ("maven", "org.example:library", "1.2.3.Final")]:
            request = {"schema_version": 1, "action": "package", "confirmed": True, "targets": [{"ecosystem": eco, "package": name, "version": version}]}
            self.assertEqual(c.validate_request(wire(request))["targets"][0]["ecosystem"], eco)
            for invalid in ["^1.0", "https://private.invalid", "latest", "*"]:
                request["targets"][0]["version"] = invalid
                self.rejects(lambda: c.validate_request(wire(request)))

    def test_two_target_limit(self):
        request = self.lookup()
        request["targets"] *= 3
        self.rejects(lambda: c.validate_request(wire(request)))

    def test_tokens_purpose_tampering_expiry(self):
        token = self.tokens.issue("selection", [CPE])
        self.rejects(lambda: self.tokens.verify(token, "cursor"), "invalid_token")
        self.rejects(lambda: self.tokens.verify(token[:-1] + ("a" if token[-1] != "a" else "b"), "selection"), "invalid_token")
        self.now += 301
        self.rejects(lambda: self.tokens.verify(token, "selection"), "invalid_token")

    def test_unselected_identity_never_calls_transport(self):
        request = self.lookup()
        request["targets"][0]["cpe"] = OTHER.replace("alternative", "unselected")
        self.rejects(lambda: self.action.run(wire(request), lambda *_: self.fail("transport called")), "unselected_identity")

    def test_valid_page_unknown_metrics_preserve_untrusted_text(self):
        result = self.action.run(wire(self.request()), lambda *_: wire(page()))
        self.assertIsNone(result["epss"])
        self.assertIsNone(result["kev"])
        self.assertIn("<img", result["records"][0]["description"])
        self.assertEqual(result["records"][0]["provenance"]["provider"], "nvd")
        self.assertEqual(result["coverage"], "bounded_unknown")

    def test_upstream_unknown_fields_provider_and_score_rejected(self):
        for change in [{"provider": "evil"}, {"arbitrary_url": "https://evil.invalid"}, {"retrieved_at": "not a timestamp"}, {"retrieved_at": "2099-01-01T00:00:00Z"}]:
            self.setUp()
            invalid = page() | change
            result = self.action.run(wire(self.request()), lambda *_: wire(invalid))
            self.assertIsNotNone(result["issue"])
            self.assertEqual(result["records"], [])
        invalid = page()
        invalid["items"][0]["scores"][0]["score"] = 11
        self.rejects(lambda: c.validate_page(invalid, "nvd"))

    def test_upstream_oversize_and_unknown_cve(self):
        result = self.action.run(wire(self.request()), lambda *_: b"x" * (c.PAGE_BYTES + 1))
        self.assertEqual(result["issue"], "upstream_limit")
        self.now += 7
        invalid = page()
        invalid["items"][0]["id"] = "CVE-2026-99999"
        self.assertEqual(self.action.run(wire(self.request()), lambda *_: wire(invalid))["issue"], "invalid_upstream")

    def test_partial_page_and_bounded_cursor(self):
        request = self.lookup()
        result = self.action.run(wire(request), lambda *_: wire(page(total=100)))
        self.assertEqual(result["issue"], "page_limit")
        self.assertIsNotNone(result["next_cursor"])
        self.now += 7
        request["cursor"] = result["next_cursor"]
        second = self.action.run(wire(request), lambda *_: wire(page(total=100)))
        self.assertIsNone(second["next_cursor"])
        self.assertEqual(second["issue"], "page_limit")
        self.rejects(lambda: c.plan(request, 20), "pagination_limit")

    def test_cursor_cannot_cross_queries(self):
        request = self.lookup()
        result = self.action.run(wire(request), lambda *_: wire(page(total=100)))
        request["targets"][0]["cpe"] = OTHER
        request["cursor"] = result["next_cursor"]
        self.rejects(lambda: self.action.run(wire(request), lambda *_: self.fail("transport called")), "invalid_cursor")

    def test_provider_failure_no_refund(self):
        def failed(*_):
            raise TimeoutError("sensitive provider details")
        result = self.action.run(wire(self.request()), failed)
        self.assertEqual(result["issue"], "provider_unavailable")
        self.assertEqual(self.gate.used, 1)
        self.assertNotIn("sensitive", json.dumps(result))

    def test_rate_limit_and_global_quota(self):
        self.gate.reserve("nvd")
        self.rejects(lambda: self.gate.reserve("nvd"), "rate_limited")
        self.now += 7
        self.gate.daily = 1
        self.rejects(lambda: self.gate.reserve("nvd"), "global_quota")

    def test_atomic_budget_under_concurrent_admission(self):
        gate = c.GlobalBudget(self.clock, daily=1)
        def attempt(provider):
            try:
                gate.reserve(provider)
                return True
            except c.ContractError:
                return False
        self.assertEqual(sum(ThreadPoolExecutor(max_workers=4).map(attempt, c.ORIGINS)), 1)

    def test_day_rollover_and_clock_rollback(self):
        self.gate.reserve("nvd")
        self.now -= 1
        self.rejects(lambda: self.gate.reserve("nvd"), "clock_rollback")
        self.now = NOW + 86400
        self.gate.reserve("nvd")
        self.assertEqual(self.gate.used, 1)

    def test_cancel_before_and_after_mock_fetch(self):
        self.assertEqual(self.action.run(wire(self.request()), lambda *_: self.fail("transport"), lambda: True)["issue"], "cancelled")
        cancelled = False
        def fetched(*_):
            nonlocal cancelled
            cancelled = True
            return wire(page())
        result = self.action.run(wire(self.request()), fetched, lambda: cancelled)
        self.assertEqual(result["issue"], "cancelled")
        self.assertEqual(result["records"], [])

    def test_action_deadline(self):
        def late(*_):
            self.now += 91
            return wire(page())
        self.assertEqual(self.action.run(wire(self.request()), late)["issue"], "action_limit")

    def test_five_request_guard(self):
        def fetched(*_):
            self.now += 7
            return wire(page())
        # Future composed plans must still use the shared action guard.
        with patch.object(c, "plan", return_value=[("nvd", "https://services.nvd.nist.gov/synthetic")] * 6):
            result = self.action.run(wire(self.request()), fetched)
        self.assertEqual(result["upstream_requests"], 5)
        self.assertEqual(result["issue"], "action_limit")

    def test_cache_provider_and_historical_isolation(self):
        cache = c.PublicCache(self.clock)
        cache.put("nvd", CVE, page())
        self.assertIsNone(cache.get("github", CVE))
        self.assertIsNone(cache.get("nvd", CVE, "2026-12-01"))
        changed = cache.get("nvd", CVE)
        changed["items"][0]["scores"][0]["score"] = 0
        self.assertEqual(cache.get("nvd", CVE)["items"][0]["scores"][0]["score"], 8)
        self.now += 3601
        self.assertIsNone(cache.get("nvd", CVE))

    def test_cache_private_or_invalid_evidence_rejected(self):
        cache = c.PublicCache(self.clock)
        self.rejects(lambda: cache.put("nvd", "private-package", page()), "private_cache_key")
        wrong = page()
        wrong["items"][0]["id"] = "CVE-2026-99999"
        self.rejects(lambda: cache.put("nvd", CVE, wrong), "cache_identity")
        empty = page()
        empty["items"] = []
        self.rejects(lambda: cache.put("nvd", CVE, empty), "cache_identity")
        self.rejects(lambda: cache.key("nvd", CVE, "2026-99-99"), "private_cache_key")

    def test_forwarding_headers_not_client_authority(self):
        self.assertEqual(c.trusted_client("192.0.2.1", {"X-Forwarded-For": "198.51.100.9"}), "192.0.2.1")
        self.assertEqual(c.trusted_client("2001:db8:1:2::1"), c.trusted_client("2001:db8:1:2::ffff"))

    def test_historical_enrichment_missing_remains_unknown(self):
        raw = {"schema_version": 1, "action": "enrich", "cve_ids": [CVE], "confirmed": True, "as_of": "2024-01-01"}
        request = c.validate_request(wire(raw))
        self.assertIn("date=2024-01-01", c.plan(request)[0][1])
        result = self.action.run(wire(raw), lambda *_: wire(page("epss")))
        self.assertIsNone(result["epss"])
        self.assertIsNone(result["kev"])

    def test_conflicting_metrics_and_withdrawal_preserved(self):
        fixture = page()
        fixture["items"][0]["status"] = "withdrawn"
        fixture["items"][0]["scores"].append({"source": "synthetic-NVD", "version": "3.1", "score": 5.0})
        result = self.action.run(wire(self.request()), lambda *_: wire(fixture))
        self.assertEqual([s["score"] for s in result["records"][0]["scores"]], [8.0, 5.0])
        self.assertEqual(result["records"][0]["status"], "withdrawn")

    def test_literal_applicability_and_unsupported_range(self):
        leaf = {"criteria": CPE, "vulnerable": True}
        self.assertEqual(c.applicability(leaf, CPE), "source_match")
        self.assertEqual(c.applicability(leaf, OTHER), "no_match")
        ranged = {"criteria": CPE.replace(":1.2.3:", ":*:"), "vulnerable": True, "bounds": {"start_including": "1.0", "end_excluding": "2.0"}}
        self.assertEqual(c.applicability(ranged, CPE), "unknown")
        self.assertEqual(c.applicability(ranged, CPE, "reviewed-numeric-dotted"), "source_match")
        self.assertEqual(c.applicability(ranged, CPE.replace(":1.2.3:", ":2.0:"), "reviewed-numeric-dotted"), "no_match")
        self.assertEqual(c.applicability(ranged, CPE.replace(":1.2.3:", ":8.9p1:"), "reviewed-numeric-dotted"), "unknown")

    def test_configuration_and_or_negated_platform_unknown(self):
        leaf = {"criteria": CPE, "vulnerable": True}
        missing_platform = {"criteria": OTHER, "vulnerable": False}
        self.assertEqual(c.applicability({"operator": "AND", "children": [leaf, missing_platform]}, CPE), "unknown")
        self.assertEqual(c.applicability({"operator": "AND", "children": [leaf, missing_platform]}, CPE, context=[OTHER]), "source_match")
        self.assertEqual(c.applicability({"operator": "OR", "children": [leaf, missing_platform]}, CPE), "source_match")
        self.assertEqual(c.applicability({"operator": "OR", "negate": True, "children": [leaf]}, CPE), "unknown")
        self.assertEqual(c.applicability(missing_platform, CPE, context=[OTHER]), "context_match")

    def test_prototype_not_imported_by_production(self):
        from pathlib import Path
        runtime = [Path("main.py")] + list(Path("collectors").glob("*.py")) + list(Path("intelligence").glob("*.py"))
        for path in runtime + list(Path("assets/js").glob("*.js")) + list(Path(".github/workflows").glob("*.yml")):
            self.assertNotIn("historical_lookup_contract", path.read_text(encoding="utf-8"))

    def test_mixed_or_malformed_applicability_remains_unknown(self):
        leaf = {"criteria": CPE, "vulnerable": True}
        self.assertEqual(c.applicability(leaf | {"children": []}, CPE), "unknown")
        self.assertEqual(c.applicability(leaf | {"bounds": {"end_including": "2.0"}}, CPE, "reviewed-numeric-dotted"), "unknown")
        ranged = leaf | {"criteria": CPE.replace(":1.2.3:", ":*:"), "bounds": ["not-a-range"]}
        self.assertEqual(c.applicability(ranged, CPE, "reviewed-numeric-dotted"), "unknown")
        self.assertEqual(c.applicability({"operator": [], "children": [leaf]}, CPE), "unknown")

    def test_cache_clock_rollback_is_not_fresh(self):
        cache = c.PublicCache(self.clock)
        cache.put("nvd", CVE, page())
        self.now -= 1
        self.assertIsNone(cache.get("nvd", CVE))

    def test_provider_quota_stops_without_retry(self):
        calls = []
        def denied(*args):
            calls.append(args)
            raise c.ContractError("rate_limited")
        result = self.action.run(wire(self.request()), denied)
        self.assertEqual(result["issue"], "rate_limited")
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.gate.used, 1)

    def test_applicability_node_budget_cannot_be_positive(self):
        leaf = {"criteria": CPE, "vulnerable": True}
        tree = {"operator": "OR", "children": [{"operator": "OR", "children": [leaf] * 20}] * 20}
        self.assertEqual(c.applicability(tree, CPE), "unknown")

    def test_hostile_scalar_types_fail_with_contract_error(self):
        self.rejects(lambda: c.validate_request(wire(self.request(action=[]))))
        self.rejects(lambda: c.strict_json(b'{"n":' + b"9" * 5000 + b'}'), "invalid_json")
        for key in ("status", "scores"):
            value = page()
            if key == "status":
                value["items"][0][key] = []
            else:
                value["items"][0]["scores"][0]["version"] = []
            self.rejects(lambda: c.validate_page(value, "nvd"), "invalid_upstream")

    def test_duplicate_cpe_targets_dedupe_symbolic_requests(self):
        request = self.lookup()
        request["targets"] *= 2
        self.assertEqual(len(c.plan(c.validate_request(wire(request)))), 1)

    def test_malformed_npm_literal_not_an_exact_version(self):
        for version in ["01.2.3", "1.2.3+..", "1.2.3-01"]:
            request = {"schema_version": 1, "action": "package", "confirmed": True,
                       "targets": [{"ecosystem": "npm", "package": "a", "version": version}]}
            self.rejects(lambda: c.validate_request(wire(request)), "unresolved_version")

    def test_composed_plan_cannot_exceed_total_result_cap(self):
        def fetched(*_):
            self.now += 7
            value = page(total=10)
            value["items"] *= 10
            value["next_offset"] = None
            return wire(value)
        with patch.object(c, "plan", return_value=[("nvd", "https://services.nvd.nist.gov/synthetic")] * 3):
            result = self.action.run(wire(self.request()), fetched)
        self.assertEqual(len(result["records"]), 20)
        self.assertEqual(result["issue"], "result_limit")
