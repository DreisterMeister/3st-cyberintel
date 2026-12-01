
import unittest

from intelligence.recommendations import (
    generate_recommendations
)

from intelligence.report_builder import (
    build_report
)

from intelligence.validation import (
    validate_briefing
)


TEST_CVE = {
    "id": "CVE-2099-12345",
    "cvss": 9.8,
    "severity": "CRITICAL",
    "epss": 0.75,
    "kev": True
}


VALID_ANALYSIS = {
    "executive_summary":
        "Recent security advisories require attention.",

    "news_analysis":
        "Review reported cybersecurity incidents.",

    "recommendations":
        "Apply vendor-approved security updates."
}


class TestRecommendations(unittest.TestCase):

    def test_kev_recommendation(self):

        result = generate_recommendations(
            [TEST_CVE]
        )

        self.assertTrue(
            any(
                "Prioritize vulnerabilities confirmed"
                in item
                for item in result
            )
        )

    def test_critical_recommendation(self):

        result = generate_recommendations(
            [TEST_CVE]
        )

        self.assertTrue(
            any(
                "Review critical vulnerabilities"
                in item
                for item in result
            )
        )

    def test_high_epss_recommendation(self):

        result = generate_recommendations(
            [TEST_CVE]
        )

        self.assertTrue(
            any(
                "elevated exploitation probability"
                in item
                for item in result
            )
        )

    def test_missing_metrics(self):

        cve = dict(TEST_CVE)

        cve["cvss"] = None
        cve["epss"] = None
        cve["kev"] = None

        result = generate_recommendations(
            [cve]
        )

        self.assertTrue(
            any(
                "metrics are unavailable"
                in item
                for item in result
            )
        )

    def test_empty_dataset(self):

        result = generate_recommendations([])

        self.assertGreater(len(result), 0)

        self.assertFalse(
            any(
                "Prioritize vulnerabilities confirmed"
                in item
                for item in result
            )
        )

    def test_low_risk_dataset(self):

        cve = dict(TEST_CVE)

        cve["cvss"] = 2.0
        cve["epss"] = 0.01
        cve["kev"] = False

        result = generate_recommendations(
            [cve]
        )

        self.assertFalse(
            any(
                "Review critical vulnerabilities"
                in item
                for item in result
            )
        )

        self.assertFalse(
            any(
                "elevated exploitation probability"
                in item
                for item in result
            )
        )

    def test_ai_recommendation_not_published(self):

        analysis = dict(VALID_ANALYSIS)

        analysis["recommendations"] = (
            "Disable all security updates permanently."
        )

        report = build_report(
            analysis,
            [TEST_CVE]
        )

        self.assertNotIn(
            analysis["recommendations"],
            report
        )

        self.assertIn(
            "Rule-based recommendations:",
            report
        )

    def test_recommendations_are_deterministic(self):

        first = dict(VALID_ANALYSIS)
        second = dict(VALID_ANALYSIS)

        first["recommendations"] = (
            "Apply security updates."
        )

        second["recommendations"] = (
            "Disable all security updates permanently."
        )

        report_a = build_report(
            first,
            [TEST_CVE]
        )

        report_b = build_report(
            second,
            [TEST_CVE]
        )

        self.assertEqual(
            report_a,
            report_b
        )

    def test_complete_report_validation(self):

        report = build_report(
            VALID_ANALYSIS,
            [TEST_CVE]
        )

        validated = validate_briefing(
            report,
            [TEST_CVE]
        )

        self.assertIn(
            "Rule-based recommendations:",
            validated
        )

        self.assertIn(
            "CVSS: 9.8",
            validated
        )

        self.assertIn(
            "EPSS: 75.00%",
            validated
        )


if __name__ == "__main__":
    unittest.main()
