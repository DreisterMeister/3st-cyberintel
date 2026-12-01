
import json
import unittest

from intelligence.report_builder import (
    normalize_cve,
    parse_ai_response,
    format_cve,
    build_report,
    ReportValidationError
)

from intelligence.validation import (
    validate_briefing
)


TEST_CVE = {
    "id": "CVE-2026-12345",
    "cvss": 9.8,
    "severity": "CRITICAL",
    "epss": 0.13979,
    "kev": True
}


VALID_ANALYSIS = {
    "executive_summary":
        "Recent vulnerabilities require attention.",

    "news_analysis":
        "Security reports highlight ongoing risks."
}


class TestReportBuilder(unittest.TestCase):

    def test_valid_ai_json(self):

        result = parse_ai_response(
            json.dumps(VALID_ANALYSIS)
        )

        self.assertEqual(
            result,
            VALID_ANALYSIS
        )

    def test_invalid_ai_json(self):

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                "This is not JSON"
            )

    def test_missing_ai_field(self):

        data = dict(VALID_ANALYSIS)

        del data["news_analysis"]

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_unexpected_ai_field(self):

        data = dict(VALID_ANALYSIS)

        data["cvss"] = 10

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_ai_metric_manipulation(self):

        data = dict(VALID_ANALYSIS)

        data["executive_summary"] = (
            "The CVSS score is ten."
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_ai_kev_manipulation(self):

        data = dict(VALID_ANALYSIS)

        data["executive_summary"] = (
            "All vulnerabilities are KEV listed."
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_ai_numeric_claim(self):

        data = dict(VALID_ANALYSIS)

        data["news_analysis"] = (
            "There were 900 incidents."
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_ai_external_link(self):

        data = dict(VALID_ANALYSIS)

        data["news_analysis"] = (
            "Visit https://example.invalid"
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_ai_html_injection(self):

        data = dict(VALID_ANALYSIS)

        data["recommendations"] = (
            "<script>alert('test')</script>"
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_ai_section_injection(self):

        data = dict(VALID_ANALYSIS)

        data["news_analysis"] = (
            "News analysis.\n"
            "RECOMMENDED ACTIONS"
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_cvss_preserved(self):

        report = format_cve(TEST_CVE)

        self.assertIn(
            "CVSS: 9.8",
            report
        )

    def test_epss_percentage(self):

        report = format_cve(TEST_CVE)

        self.assertIn(
            "EPSS: 13.98%",
            report
        )

    def test_kev_true(self):

        report = format_cve(TEST_CVE)

        self.assertIn(
            "KEV: Confirmed in CISA catalog",
            report
        )

    def test_kev_false(self):

        cve = dict(TEST_CVE)
        cve["kev"] = False

        report = format_cve(cve)

        self.assertIn(
            "KEV: Not listed",
            report
        )

    def test_missing_metrics(self):

        cve = {
            "id": "CVE-2026-12345"
        }

        report = format_cve(cve)

        self.assertIn("CVSS: Unknown", report)
        self.assertIn("EPSS: Unknown", report)
        self.assertIn("KEV: Unknown", report)

    def test_invalid_metric_ranges(self):

        cve = dict(TEST_CVE)

        cve["cvss"] = 15
        cve["epss"] = -0.5

        result = normalize_cve(cve)

        self.assertIsNone(result["cvss"])
        self.assertIsNone(result["epss"])

    def test_invalid_cve_id(self):

        cve = dict(TEST_CVE)

        cve["id"] = "INVALID-ID"

        with self.assertRaises(
            ReportValidationError
        ):
            normalize_cve(cve)

    def test_invalid_kev_type(self):

        cve = dict(TEST_CVE)
        cve["kev"] = "true"

        result = normalize_cve(cve)

        self.assertIsNone(result["kev"])

    def test_complete_report(self):

        analysis = parse_ai_response(
            json.dumps(VALID_ANALYSIS)
        )

        report = build_report(
            analysis,
            [TEST_CVE]
        )

        validated = validate_briefing(
            report,
            [TEST_CVE]
        )

        self.assertIn(
            "CVE-2026-12345",
            validated
        )

        self.assertIn(
            "CVSS: 9.8",
            validated
        )

        self.assertIn(
            "EPSS: 13.98%",
            validated
        )
    def test_ai_recommendation_field_rejected(self):

        data = dict(VALID_ANALYSIS)

        data["recommendations"] = (
            "Apply security updates."
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(
                json.dumps(data)
            )

    def test_duplicate_json_field(self):

        raw = (
            '{"executive_summary": "Valid summary",'
            '"executive_summary": "Duplicate summary",'
            '"news_analysis": "Valid analysis"}'
        )

        with self.assertRaises(
            ReportValidationError
        ):
            parse_ai_response(raw)

if __name__ == "__main__":
    unittest.main()
