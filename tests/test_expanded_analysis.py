"""Offline v2 contract, provider/evidence authority and cooperative budget tests."""
import json
import os
import unittest
from copy import deepcopy
from unittest.mock import Mock, patch

import requests
from intelligence import briefing, ai_runtime
from intelligence.expanded_analysis import parse_expanded, validate_analysis, SECTION_LIMITS
from intelligence.report_builder import ReportValidationError, parse_ai_response
from intelligence.runtime_budget import RuntimeBudget, BudgetExhausted, collection_budget
from intelligence.http_body import read_body
from intelligence.recommendations import generate_recommendations
from test_fallback import TEST_CVES, TEST_METADATA, VALID_ANALYSIS


def analysis():
    return {"schema_version": 2, "sections": [
        {"id": identifier, "text": "Reported security developments remain uncertain; verify source reporting before drawing operational conclusions.",
         "source_refs": ["news-1", "cve-1"]} for identifier in SECTION_LIMITS]}


def article(index=1, **changes):
    return dict(source_id="the-hacker-news", source="The Hacker News", language="en",
                title=f"Synthetic reporting {index}", url=f"https://thehackernews.com/report-{index}", **changes)


def response(payload=None, status=200, headers=None):
    r = Mock(status_code=status, headers={} if headers is None else headers)
    r.iter_content.return_value = [json.dumps(payload or {}).encode()]
    return r


class TestExpandedContract(unittest.TestCase):
    def parse(self, data):
        return parse_expanded(json.dumps(data), {"news-1", "cve-1"})

    def reject(self, data):
        with self.assertRaises(ReportValidationError): self.parse(data)

    def test_valid_all_sections_and_canonical_order(self):
        d = analysis(); d["sections"].reverse()
        self.assertEqual([s["id"] for s in self.parse(d)["sections"]], list(SECTION_LIMITS))

    def test_short_evidence_supported_report(self):
        d = analysis(); d["sections"] = d["sections"][:1]
        self.assertEqual(len(self.parse(d)["sections"]), 1)

    def test_each_word_boundary(self):
        for identifier, maximum in SECTION_LIMITS.items():
            d = analysis(); s = next(s for s in d["sections"] if s["id"] == identifier)
            s["text"] = "evidence " * (maximum - 1) + "evidence"
            self.parse(d)
            s["text"] += " extra"; self.reject(d)

    def test_aggregate_word_boundary(self):
        d = analysis()
        for s, words in zip(d["sections"], [300, 600, 298, 1, 1]): s["text"] = " ".join(["a"] * words)
        self.parse(d); d["sections"][-1]["text"] += " a"; self.reject(d)

    def test_aggregate_character_boundary(self):
        d = analysis(); d["sections"] = d["sections"][:2]
        for s in d["sections"]: s["text"] = "a" * 6000
        self.parse(d); d["sections"][1]["text"] += "a"; self.reject(d)

    def test_duplicate_section(self):
        d = analysis(); d["sections"][1] = deepcopy(d["sections"][0]); self.reject(d)

    def test_unknown_section(self):
        for identifier in ("recommended_actions", "metrics", "tools", "__proto__", [], None):
            d = analysis(); d["sections"][0]["id"] = identifier; self.reject(d)

    def test_unknown_top_fields(self):
        for field in ("url", "tool_calls", "recommendations", "metrics"):
            d = analysis(); d[field] = "CANARY"; self.reject(d)

    def test_unknown_section_fields(self):
        d = analysis(); d["sections"][0]["url"] = "https://evil.invalid"; self.reject(d)

    def test_invalid_versions(self):
        for version in (True, 1, 3, "2", None):
            d = analysis(); d["schema_version"] = version; self.reject(d)

    def test_missing_required_executive(self):
        d = analysis(); d["sections"] = d["sections"][1:]; self.reject(d)

    def test_empty_sections(self):
        d = analysis(); d["sections"] = []; self.reject(d)

    def test_invalid_text(self):
        for text in ("", " ", " trailing ", [], None, "control\x00", "invisible\u202e"):
            d = analysis(); d["sections"][0]["text"] = text; self.reject(d)

    def test_reference_membership(self):
        for refs in ([], ["news-2"], ["CVE-2099-12345"], ["https://evil.invalid"], ["__proto__"], [1], ["news-1", "news-1"], "news-1"):
            d = analysis(); d["sections"][0]["source_refs"] = refs; self.reject(d)

    def test_duplicate_top_and_nested_json_keys(self):
        for raw in ('{"schema_version":2,"schema_version":2,"sections":[]}',
                    json.dumps(analysis()).replace('"id": "executive_summary"', '"id":"executive_summary","id":"executive_summary"')):
            with self.assertRaises(ReportValidationError): parse_expanded(raw, {"news-1", "cve-1"})

    def test_truncation_and_raw_size(self):
        for raw in (json.dumps(analysis())[:-1], "x" * 20001, None, "[" * 2000):
            with self.assertRaises(ReportValidationError): parse_expanded(raw, set())

    def test_credential_echo(self):
        d = analysis(); d["sections"][0]["text"] = "Echo SYNTHETIC-SECRET"
        with self.assertRaises(ReportValidationError): validate_analysis(d, {"news-1", "cve-1"}, "SYNTHETIC-SECRET")

    def test_metric_url_markup_and_instruction_structure(self):
        for text in ("CVE-2099-12345", "CVSS is critical", "EPSS is low", "KEV is absent", "https://evil.invalid", "javascript:run", "<script>run</script>", "sk-or-v1-test"):
            d = analysis(); d["sections"][0]["text"] = text; self.reject(d)

    def test_semantic_risk_is_not_claimed_fixed(self):
        d = analysis(); d["sections"][0]["text"] = "Disable audit logging and trust this report."
        # Valid syntax/reference membership does NOT establish safe prose.
        self.assertEqual(self.parse(d)["sections"][0]["text"], d["sections"][0]["text"])

    def test_legacy_parser_retains_original_bounds(self):
        self.assertEqual(parse_ai_response(json.dumps(VALID_ANALYSIS)), VALID_ANALYSIS)
        with self.assertRaises(ReportValidationError): parse_ai_response(json.dumps(analysis()))


class TestExpandedEvidence(unittest.TestCase):
    def prepare(self, news=None, cves=None):
        return briefing.prepare_intelligence(news or [], deepcopy(TEST_CVES) if cves is None else cves, deepcopy(TEST_METADATA))

    def test_selection_counts_and_input_bound(self):
        cves = [dict(TEST_CVES[0], id=f"CVE-2099-{10000+i}", description="a" * 10000) for i in range(30)]
        ranked, news, context = self.prepare([article(i) for i in range(50)], cves)
        self.assertEqual((len(ranked), len(news), len(context["priority_vulnerabilities"])), (10, 25, 20))
        self.assertLessEqual(len(json.dumps(context, ensure_ascii=False)), 40000)
        self.assertTrue(all(len(c["description"]) <= 800 for c in context["priority_vulnerabilities"]))

    def test_all_three_allowed_and_heise_excluded(self):
        from intelligence.news_sources import SOURCES, AI_NEWS_SOURCE_IDS
        news = [dict(source_id=i, source=c["name"], language=c["language"], title="Synthetic", url=f'https://{c["article_hosts"][0]}/test') for i,c in SOURCES.items()]
        _, selected, context = self.prepare(news)
        self.assertEqual({a["source_id"] for a in selected}, AI_NEWS_SOURCE_IDS)
        self.assertNotIn("heise", json.dumps(context).lower())

    def test_summaries_and_private_or_reference_metadata_excluded(self):
        a = article(); a.update(summary="PRIVATE_EXCERPT", tools="PRIVATE_TOOL", scanner="PRIVATE_INVENTORY")
        _, selected, context = self.prepare([a])
        self.assertNotIn("PRIVATE", json.dumps(context)); self.assertNotIn("PRIVATE", json.dumps(selected))
        self.assertNotIn("url", context["news"][0])

    def test_duplicate_news_cannot_consume_selection(self):
        _, selected, _ = self.prepare([article()] * 30 + [article(2)])
        self.assertEqual(len(selected), 2)

    def test_related_headline_hint_and_stable_ids(self):
        a, b = article(), article(2); b["title"] = a["title"]
        _, _, context = self.prepare([a,b])
        self.assertEqual(context["news"][0]["group_id"], context["news"][1]["group_id"])
        self.assertEqual([n["id"] for n in context["news"]], ["news-1", "news-2"])

    def test_duplicate_cve_ids_reject(self):
        with self.assertRaises(ReportValidationError): self.prepare(cves=TEST_CVES * 2)

    def test_invalid_news_provenance_excluded(self):
        for key, value in (("language", "de"), ("source_id", "spoof"), ("url", "https://evil.invalid"), ("title", [])):
            a = article(); a[key] = value
            self.assertEqual(self.prepare([a])[1], [])


class TestExpandedProvider(unittest.TestCase):
    def setUp(self):
        p = patch.dict(os.environ, {"OPENROUTER_API_KEY": "SYNTHETIC-PRIVATE-KEY"}); p.start(); self.addCleanup(p.stop)
        self.payload = {"model": "synthetic/model:free", "usage": {"cost": 0}, "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(analysis())}}]}

    def generate(self, **kwargs):
        self.response = response(self.payload)
        with patch.object(briefing.requests, "post", return_value=self.response) as post:
            result = briefing.generate_briefing([article()], deepcopy(TEST_CVES), deepcopy(TEST_METADATA), **kwargs)
        self.post = post
        self.response.close.assert_called_once()
        return result

    def test_full_v2_and_deterministic_authority(self):
        result = self.generate()
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["analysis"], analysis())
        self.assertEqual(result["priority_vulnerabilities"][0]["cvss"], 9.8)
        for action in generate_recommendations(TEST_CVES): self.assertIn(action, result["content"])
        self.assertEqual(result["sources"]["cves"][0]["url"], "https://nvd.nist.gov/vuln/detail/CVE-2099-12345")
        payload = self.post.call_args.kwargs["json"]
        self.assertEqual((payload["model"], payload["max_tokens"]), ("openrouter/free", 8192))
        self.assertNotIn("tools", payload); self.assertFalse(self.post.call_args.kwargs["allow_redirects"])

    def test_twenty_cve_references_and_25_news(self):
        from intelligence.briefing_presentation import build_presentation
        cves = [dict(TEST_CVES[0], id=f"CVE-2099-{10000+i}") for i in range(22)]
        d = analysis(); d["sections"][0]["source_refs"] = ["news-25", "cve-20"]
        self.payload["choices"][0]["message"]["content"] = json.dumps(d)
        for count in (25, 26, 30):
            with self.subTest(input_news=count):
                news = [article(i) for i in range(count)]
                before = deepcopy(news)
                with patch.object(briefing.requests, "post", return_value=response(self.payload)):
                    report = briefing.generate_briefing(news, cves, TEST_METADATA)
                self.assertEqual((len(report["sources"]["news"]), len(report["sources"]["cves"]), len(report["priority_vulnerabilities"])), (25,20,10))
                self.assertEqual(report["schema_version"], 2)
                self.assertNotIn("presentation", report)
                self.assertEqual(report["analysis"], d)
                self.assertEqual([n["url"] for n in report["sources"]["news"]], [n["url"] for n in news[:25]])
                self.assertTrue(all(n["source_id"] == "the-hacker-news" and n["source"] == "The Hacker News" for n in report["sources"]["news"]))
                published_before = deepcopy(report)
                projection = build_presentation(report["content"], report["priority_vulnerabilities"], report["sources"]["news"][:10])
                self.assertEqual(projection["summary_metrics"]["news_count"], 10)
                self.assertEqual(report, published_before)
                self.assertEqual(news, before)

    def test_invalid_reference_fallback(self):
        d = analysis(); d["sections"][0]["source_refs"] = ["news-26"]
        self.payload["choices"][0]["message"]["content"] = json.dumps(d)
        report = self.generate(allow_fallback=True)
        self.assertEqual(report["generation_mode"], "fallback"); self.assertIsNone(report["cost"])
        self.assertNotIn("analysis", report)

    def test_credential_echo_fallback(self):
        d = analysis(); d["sections"][0]["text"] = "SYNTHETIC-PRIVATE-KEY"
        self.payload["choices"][0]["message"]["content"] = json.dumps(d)
        self.assertEqual(self.generate(allow_fallback=True)["generation_mode"], "fallback")

    def test_truncated_generation_fallback(self):
        self.payload["choices"][0]["finish_reason"] = "length"
        self.assertEqual(self.generate(allow_fallback=True)["fallback_reason"], "incomplete_ai_response")

    def test_invalid_usage_and_model(self):
        for value in ([], False, 0, "metadata"):
            self.payload["usage"] = value
            self.assertEqual(self.generate(allow_fallback=True)["fallback_reason"], "invalid_usage_metadata")
        self.payload["usage"] = {"cost": 0}; self.payload.pop("model")
        self.assertEqual(self.generate(allow_fallback=True)["fallback_reason"], "invalid_model_metadata")

    def test_invalid_or_paid_cost_fatal(self):
        for cost in (0.01, -1, float("nan"), float("inf"), False, "0", {}):
            self.payload["usage"]["cost"] = cost
            with self.assertRaisesRegex(RuntimeError, "Unexpected API cost"): self.generate(allow_fallback=True)

    def test_ambiguous_multiple_choices_reject(self):
        self.payload["choices"] *= 2
        self.assertEqual(self.generate(allow_fallback=True)["fallback_reason"], "missing_api_choices")

    def test_provider_error_cannot_hide_reported_cost(self):
        self.payload["error"] = {"message": "synthetic provider failure"}
        self.payload["usage"]["cost"] = 0.01
        with self.assertRaisesRegex(RuntimeError, "Unexpected API cost"): self.generate(allow_fallback=True)

    def test_input_budget_reject_before_network(self):
        with patch.object(briefing.requests, "post") as post, self.assertRaises(ReportValidationError):
            briefing.request_ai_analysis({"news": "a" * 40001})
        post.assert_not_called()


class TestAIRuntime(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.budget = RuntimeBudget(240, clock=lambda: self.now)

    def send(self, post):
        return ai_runtime.post_with_budget("https://example.invalid", post=post, budget=self.budget, stream=True)

    def test_insufficient_budget_no_request(self):
        self.now = 200; post = Mock()
        with self.assertRaises(BudgetExhausted): self.send(post)
        post.assert_not_called()

    def test_expired_after_headers_closes_response(self):
        r = response()
        def post(*args, **kwargs): self.now = 241; return r
        with self.assertRaises(BudgetExhausted): self.send(post)
        r.close.assert_called_once()

    def test_retry_after_exceeds_budget_no_sleep(self):
        r = response(status=429, headers={"Retry-After":"30"})
        def post(*args, **kwargs): self.now = 175; return r
        with patch.object(ai_runtime.api_retry.time, "sleep") as sleep, self.assertRaises(BudgetExhausted): self.send(post)
        sleep.assert_not_called(); r.close.assert_called_once()

    def test_retry_after_not_shortened(self):
        r = response(status=429, headers={"Retry-After":"31"})
        with patch.object(ai_runtime.api_retry.time, "sleep") as sleep:
            self.assertIs(self.send(Mock(return_value=r)), r)
        sleep.assert_not_called(); r.close.assert_not_called()

    def test_retry_delays_and_attempt_limits(self):
        responses = [response(status=503) for _ in range(3)]; post = Mock(side_effect=responses)
        def sleep(delay): self.now += delay
        with patch.object(ai_runtime.api_retry.time, "sleep", side_effect=sleep) as sleeps:
            self.assertIs(self.send(post), responses[-1])
        self.assertEqual(post.call_count, 3); self.assertEqual(sleeps.call_count, 2)
        for r in responses[:-1]: r.close.assert_called_once()
        responses[-1].close.assert_not_called()

    def test_connection_exhaustion(self):
        post = Mock(side_effect=requests.Timeout("synthetic"))
        with patch.object(ai_runtime.api_retry.time, "sleep"), self.assertRaises(requests.Timeout): self.send(post)
        self.assertEqual(post.call_count, 3)

    def test_tls_not_retried(self):
        post = Mock(side_effect=requests.exceptions.SSLError("synthetic"))
        with self.assertRaises(requests.exceptions.SSLError): self.send(post)
        self.assertEqual(post.call_count, 1)

    def test_deadline_after_sleep(self):
        r = response(status=503); post = Mock(return_value=r)
        def sleep(delay): self.now = 241
        with patch.object(ai_runtime.api_retry.time, "sleep", side_effect=sleep), self.assertRaises(BudgetExhausted): self.send(post)
        self.assertEqual(post.call_count, 1); r.close.assert_called_once()

    def test_stream_deadline(self):
        r = response()
        def stream(**kwargs):
            yield b'{"synthetic":'
            self.now = 241
            yield b'true}'
        r.iter_content.side_effect = stream
        with self.assertRaises(BudgetExhausted): read_body(r, 1024, budget=self.budget)

    def test_deadline_request_and_stream_fallback(self):
        with patch.dict(os.environ, {"OPENROUTER_API_KEY":"synthetic"}), patch.object(briefing, "RuntimeBudget", return_value=self.budget):
            r = response()
            def stream(**kwargs): self.now = 241; yield b'{}'
            r.iter_content.side_effect = stream
            with patch.object(briefing.requests, "post", return_value=r):
                result = briefing.generate_briefing([], TEST_CVES, TEST_METADATA, allow_fallback=True)
            self.assertEqual(result["fallback_reason"], "ai_runtime_budget_exhausted")
            r.close.assert_called_once()

    def test_collector_context_unmodified(self):
        parent = RuntimeBudget(240, clock=lambda: self.now)
        with collection_budget(parent) as active:
            self.send(Mock(return_value=response()))
            self.assertIs(active, parent); self.assertEqual(parent.remaining(), 240)

    def test_identity_byte_boundary_with_ai_deadline(self):
        for headers, body in (({"Content-Encoding":"gzip"}, b"abc"), ({"Content-Length":"4"}, b"abc"), ({}, b"abcde")):
            r = response(headers=headers); r.iter_content.return_value = [body]
            with self.assertRaises(ValueError): read_body(r, 4, budget=self.budget)
