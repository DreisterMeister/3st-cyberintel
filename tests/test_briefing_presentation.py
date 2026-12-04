"""Offline presentation/legacy compatibility and unchanged AI authority tests."""
import json
import os
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch, Mock

from intelligence import briefing, briefing_presentation as view
from intelligence.report_builder import build_report, parse_ai_response, ReportValidationError
from intelligence.validation import BriefingValidationError
from intelligence.fallback import build_fallback_report
from intelligence.news_sources import SOURCES
from test_fallback import TEST_CVES, TEST_METADATA, VALID_ANALYSIS


def provider_response(body=None):
    payload = {"model": "synthetic/model:free", "usage": {"cost": 0}, "choices": [
        {"finish_reason": "stop", "message": {"content": json.dumps(VALID_ANALYSIS)}}]}
    result = Mock(status_code=200, headers={})
    result.iter_content.return_value = [json.dumps(payload).encode() if body is None else body]
    return result, payload


class TestBriefingPresentation(unittest.TestCase):
    def setUp(self):
        self.cves = deepcopy(TEST_CVES)
        self.content = build_report(VALID_ANALYSIS, self.cves)

    def test_current_report_projection(self):
        result = view.build_presentation(self.content, self.cves, [])
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["summary_metrics"]["priority_count"], 1)
        self.assertIn(VALID_ANALYSIS["executive_summary"], result["narrative_sections"]["executive_summary"])

    def test_existing_published_report_is_readable_without_changes(self):
        path = Path(__file__).resolve().parents[1] / "data" / "briefing.json"
        before = path.read_bytes()
        legacy = json.loads(before)
        # Match generation's bounded v1 digest; a valid v2 publication retains
        # up to 25 sources and is not itself subject to the legacy news cap.
        result = view.build_presentation(legacy["content"], legacy["priority_vulnerabilities"], legacy["sources"]["news"][:10])
        self.assertEqual(result["summary_metrics"]["priority_count"], len(legacy["priority_vulnerabilities"]))
        self.assertEqual(result["summary_metrics"]["news_count"], min(10, len(legacy["sources"]["news"])))
        self.assertEqual(path.read_bytes(), before)

    def test_legacy_news_boundary_requires_explicit_projection(self):
        news = [{"title": f"Synthetic reporting {i}", "source_id": "the-hacker-news",
                 "source": "The Hacker News", "language": "en",
                 "url": f"https://thehackernews.com/synthetic-{i}"} for i in range(25)]
        before = deepcopy(news)
        result = view.build_presentation(self.content, self.cves, news[:10])
        self.assertEqual(result["summary_metrics"]["news_count"], 10)
        for count in (11, 25):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "Invalid briefing selection size"):
                view.build_presentation(self.content, self.cves, news[:count])
        for count in (10, 11, 25):
            with self.subTest(legacy_generation=count), patch.object(briefing, "request_ai_analysis", return_value=(deepcopy(VALID_ANALYSIS), "synthetic/model:free", 0)):
                report = briefing.generate_briefing(news[:count], self.cves, TEST_METADATA)
                self.assertEqual(report["presentation"]["summary_metrics"]["news_count"], 10)
                self.assertEqual([n["url"] for n in report["sources"]["news"]], [n["url"] for n in news[:10]])
                self.assertNotIn("analysis", report)
        self.assertEqual(news, before)

    def test_fallback_projection(self):
        report = build_fallback_report(self.cves, [])
        result = view.build_presentation(report, self.cves, [])
        self.assertIn("Deterministic fallback", result["narrative_sections"]["executive_summary"])

    def test_missing_metrics_not_zero(self):
        cves = [{"id": "CVE-2099-12345", "cvss": None, "epss": None, "kev": None}]
        m = view.summary_metrics(cves, [])
        self.assertIsNone(m["highest_epss"])
        self.assertEqual((m["missing_cvss"], m["missing_epss"], m["missing_kev"], m["unknown_severity"]), (1,1,1,1))

    def test_known_zero_is_preserved(self):
        cves = [{"id": "CVE-2099-12345", "cvss": 0, "epss": 0, "kev": False, "severity": "NONE"}]
        m = view.summary_metrics(cves, [])
        self.assertEqual(m["highest_epss"], 0)
        self.assertEqual(m["missing_epss"], 0)
        self.assertEqual(m["missing_kev"], 0)

    def test_invalid_metric_types_are_unknown(self):
        cves = [{"id": "CVE-2099-12345", "cvss": True, "epss": float("nan"), "kev": "false"}]
        m = view.summary_metrics(cves, [])
        self.assertEqual((m["missing_cvss"],m["missing_epss"],m["missing_kev"]),(1,1,1))

    def test_counts_are_report_scoped(self):
        m = view.summary_metrics(self.cves, [{"title": "Synthetic"}])
        self.assertEqual((m["priority_count"],m["kev_count"],m["critical_count"],m["news_count"]),(1,1,1,1))

    def test_high_and_critical_separate(self):
        cves = self.cves + [{"id":"CVE-2099-23456","severity":"HIGH","cvss":8.0,"epss":None,"kev":None}]
        m = view.summary_metrics(cves, [])
        self.assertEqual((m["critical_count"],m["high_count"]),(1,1))

    def test_empty_scope(self):
        m = view.summary_metrics([], [])
        self.assertEqual(m["priority_count"], 0)
        self.assertIsNone(m["highest_epss"])

    def test_record_caps(self):
        for cves,news in ((self.cves*11,[]),([], [{}]*11), (None,[])):
            with self.subTest(cves=type(cves)),self.assertRaises(ValueError): view.summary_metrics(cves,news)

    def test_duplicate_priority_ids_rejected(self):
        with self.assertRaises(ValueError): view.summary_metrics(self.cves*2,[])

    def test_invalid_priority_id_rejected(self):
        with self.assertRaises(ValueError): view.summary_metrics([{"id":"javascript:synthetic"}],[])

    def test_existing_rule_engine_preserved(self):
        from intelligence.recommendations import generate_recommendations
        actions = view.prioritised_actions(self.cves)
        self.assertEqual([a["text"] for a in actions],generate_recommendations(self.cves))
        self.assertEqual(actions[0]["priority"],"immediate_review")
        self.assertIn("short_term_remediation", {a["priority"] for a in actions})

    def test_missing_metrics_monitoring_priority(self):
        actions = view.prioritised_actions([{"id":"CVE-2099-12345"}])
        self.assertEqual(actions[0]["priority"],"ongoing_monitoring")

    def test_no_actions_from_model_fields(self):
        analysis = dict(VALID_ANALYSIS, recommended_actions=["SYNTHETIC_CANARY"])
        result = view.build_presentation(build_report(analysis,self.cves),self.cves,[])
        self.assertNotIn("SYNTHETIC_CANARY",json.dumps(result))

    def test_no_unsupported_narrative_sections(self):
        result = view.build_presentation(self.content,self.cves,[])
        self.assertEqual(set(result["narrative_sections"]),{"executive_summary","major_developments"})

    def test_invalid_order_rejected(self):
        content=self.content.replace("EXECUTIVE SUMMARY","TEMP").replace("CYBERSECURITY NEWS","EXECUTIVE SUMMARY").replace("TEMP","CYBERSECURITY NEWS")
        with self.assertRaises(BriefingValidationError): view.build_presentation(content,self.cves,[])

    def test_missing_required_legacy_section_rejected(self):
        with self.assertRaises(BriefingValidationError): view.build_presentation(self.content.replace("CYBERSECURITY NEWS","OTHER"),self.cves,[])

    def test_duplicate_legacy_sections_rejected(self):
        with self.assertRaises(BriefingValidationError): view.build_presentation(self.content+"\nEXECUTIVE SUMMARY\n",self.cves,[])

    def test_existing_whole_report_bounds_preserved(self):
        with self.assertRaises(BriefingValidationError): view.build_presentation(self.content+"x"*12001,self.cves,[])

    def test_no_mutation(self):
        original=deepcopy(self.cves)
        view.build_presentation(self.content,self.cves,[])
        self.assertEqual(self.cves,original)

    def test_ai_acceptance_still_exactly_two_fields(self):
        for extra in ("sections","source_ids","recommendations","metrics","schema_version"):
            with self.subTest(extra=extra),self.assertRaises(ReportValidationError):
                parse_ai_response(json.dumps(dict(VALID_ANALYSIS,**{extra:"synthetic"})))

    def test_narrative_word_cap_unchanged(self):
        with self.assertRaises(ReportValidationError): parse_ai_response(json.dumps(dict(VALID_ANALYSIS,news_analysis="Synthetic "*151)))

    def test_narrative_character_cap_unchanged(self):
        with self.assertRaises(ReportValidationError): parse_ai_response(json.dumps(dict(VALID_ANALYSIS,news_analysis="A"*2501)))

    def test_ai_source_context_unchanged(self):
        config=SOURCES["the-hacker-news"]
        news=[{"source_id":"the-hacker-news","source":config["name"],"language":"en","title":"Synthetic","url":"https://thehackernews.com/test"},
              {"source_id":"heise-security","source":"heise security","language":"de","title":"Excluded","url":"https://www.heise.de/security/test"}]
        _,selected,context=briefing.prepare_intelligence(news,self.cves,deepcopy(TEST_METADATA))
        self.assertEqual(len(selected),1)
        self.assertEqual(selected[0]["source_id"],"the-hacker-news")
        self.assertEqual(set(context["news"][0]),{"title","source","id","group_id"})
        self.assertEqual(context["news"][0]["id"], "news-1")
        self.assertNotIn("source_id",json.dumps(context))
        self.assertNotIn("Excluded",json.dumps(context))

    def test_legacy_provenance_still_excluded_from_ai(self):
        _,selected,_=briefing.prepare_intelligence([{"title":"Synthetic","source":"The Hacker News","url":"https://thehackernews.com/test"}],[],{})
        self.assertEqual(selected,[])

    def test_standalone_entrypoint_import(self):
        result=subprocess.run([sys.executable,"-c","import briefing"],cwd=Path(__file__).resolve().parents[1]/"intelligence",capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)


class TestBriefingProviderBoundaries(unittest.TestCase):
    def setUp(self):
        p=patch.dict(os.environ,{"OPENROUTER_API_KEY":"synthetic-briefing-test-key"})
        p.start();self.addCleanup(p.stop)

    def request(self, response):
        with patch.object(briefing.requests,"post",return_value=response):
            return briefing.request_ai_analysis({"news":[]})

    def test_duplicate_provider_json_rejected_and_closed(self):
        resp,_=provider_response(b'{"model":"synthetic","model":"synthetic"}')
        with self.assertRaises(briefing.AIUnavailableError):self.request(resp)
        resp.close.assert_called_once()

    def test_duplicate_cost_fields_not_last_value_wins(self):
        resp,_=provider_response(b'{"usage":{"cost":1,"cost":0}}')
        with self.assertRaises(briefing.AIUnavailableError):self.request(resp)
        resp.close.assert_called_once()

    def test_truncated_provider_response(self):
        resp,payload=provider_response()
        payload["choices"][0]["finish_reason"]="length"
        resp.iter_content.return_value=[json.dumps(payload).encode()]
        with self.assertRaises(briefing.AIUnavailableError):self.request(resp)
        resp.close.assert_called_once()

    def test_unexpected_cost_remains_fatal(self):
        resp,payload=provider_response();payload["usage"]["cost"]=0.01
        resp.iter_content.return_value=[json.dumps(payload).encode()]
        with self.assertRaises(RuntimeError):self.request(resp)
        resp.close.assert_called_once()

    def test_invalid_model_metadata_rejected(self):
        for model in ({"invalid":True},"<script>","sk-or-v1-synthetic"):
            resp,payload=provider_response();payload["model"]=model;resp.iter_content.return_value=[json.dumps(payload).encode()]
            with self.subTest(model=model),self.assertRaises(briefing.AIUnavailableError):self.request(resp)
            resp.close.assert_called_once()

    def test_credential_echo_still_rejected(self):
        resp,payload=provider_response()
        payload["choices"][0]["message"]["content"]=json.dumps(dict(VALID_ANALYSIS,news_analysis="synthetic-briefing-test-key"))
        resp.iter_content.return_value=[json.dumps(payload).encode()]
        with self.assertRaises(ReportValidationError):self.request(resp)

    def test_response_byte_boundary_unchanged(self):
        resp,_=provider_response(b"12345")
        with patch.object(briefing,"MAX_API_BYTES",4),self.assertRaises(briefing.AIUnavailableError):self.request(resp)
        resp.close.assert_called_once()

    def test_generation_settings_unchanged(self):
        resp,_=provider_response()
        with patch.object(briefing.requests,"post",return_value=resp) as post:
            briefing.request_ai_analysis({"news":[]})
        params=post.call_args.kwargs
        self.assertEqual(params["json"]["model"],"openrouter/free")
        self.assertEqual(params["json"]["max_tokens"],8192)
        self.assertEqual(params["timeout"],(10,30))
        self.assertFalse(params["allow_redirects"])
        self.assertNotIn("response_format",params["json"])

    def test_fallback_presentation_and_unknown_cost(self):
        with patch.object(briefing,"request_ai_analysis",side_effect=briefing.AIUnavailableError("synthetic")):
            report=briefing.generate_briefing([],deepcopy(TEST_CVES),deepcopy(TEST_METADATA),allow_fallback=True)
        self.assertEqual(report["generation_mode"],"fallback")
        self.assertIsNone(report["cost"])
        self.assertEqual(report["presentation"]["schema_version"],1)
