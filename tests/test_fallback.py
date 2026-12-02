
import os
import json
import unittest
import requests

from unittest.mock import patch, Mock

from intelligence import briefing

from intelligence.briefing import (
    generate_briefing,
    AIUnavailableError
)

from intelligence.report_builder import (
    ReportValidationError
)

from intelligence.validation import (
    BriefingValidationError
)

from intelligence.fallback import (
    build_fallback_report
)


TEST_CVES = [

    {
        "id": "CVE-2099-12345",

        "description": (
            "Synthetic authentication vulnerability."
        ),

        "cvss": 9.8,
        "severity": "CRITICAL",
        "epss": 0.75,
        "kev": True
    }
]


TEST_NEWS = [

    {
        "title": "Synthetic security update",
        "source": "Security Lab",
        "published": "2099-01-01T08:00:00Z",
        "url": "https://example.invalid"
    }
]


TEST_METADATA = {

    "sources": {
        "nvd": True,
        "kev": True,
        "epss": True
    }
}


VALID_ANALYSIS = {

    "executive_summary":
        "Recent security advisories require attention.",

    "news_analysis":
        "Security reports describe software updates."
}


class TestFallback(unittest.TestCase):

    def setUp(self):

        sleep_patch = patch(
            "intelligence.api_retry.time.sleep"
        )

        sleep_patch.start()

        self.addCleanup(
            sleep_patch.stop
        )

        # Synthetic API key. Never use real credentials.

        environment = patch.dict(
            os.environ,
            {"OPENROUTER_API_KEY": "synthetic-test-key"}
        )

        environment.start()

        self.addCleanup(
            environment.stop
        )

        # Prevent all real API requests during tests.

        api_patch = patch.object(
            briefing.requests,
            "post"
        )

        self.api = api_patch.start()

        self.addCleanup(
            api_patch.stop
        )

        self.api.side_effect = (
            requests.ConnectionError(
                "Simulated connection failure"
            )
        )

    def generate(self, allow_fallback=True):

        return generate_briefing(
            TEST_NEWS,
            TEST_CVES,
            TEST_METADATA,
            allow_fallback=allow_fallback
        )

    def configure_response(
        self,
        status=200,
        content=None,
        cost=0,
        finish_reason="stop"
    ):

        response = Mock()

        response.status_code = status
        response.headers = {}
        response.iter_content.side_effect = lambda **kwargs: [json.dumps(response.json()).encode()]

        response.json.return_value = {

            "model": "synthetic-model:free",

            "usage": {
                "cost": cost
            },

            "choices": [

                {
                    "finish_reason": finish_reason,

                    "message": {

                        "content": (
                            json.dumps(VALID_ANALYSIS)
                            if content is None
                            else content
                        )
                    }
                }
            ]
        }

        self.api.side_effect = None
        self.api.return_value = response

    def test_api_connection_failure(self):

        result = self.generate()

        self.assertFalse(
            result["ai_generated"]
        )

        self.assertEqual(
            result["generation_mode"],
            "fallback"
        )

        self.assertEqual(
            result["fallback_reason"],
            "api_connection_failure"
        )

    def test_api_timeout(self):

        self.api.side_effect = (
            requests.Timeout("Simulated timeout")
        )

        result = self.generate()

        self.assertEqual(
            result["generation_mode"],
            "fallback"
        )

    def test_rate_limit(self):

        self.configure_response(
            status=429
        )

        result = self.generate()

        self.assertEqual(
            result["fallback_reason"],
            "api_http_429"
        )

    def test_api_server_error(self):

        self.configure_response(
            status=503
        )

        result = self.generate()

        self.assertEqual(
            result["generation_mode"],
            "fallback"
        )

    def test_missing_api_key(self):

        with patch.dict(
            os.environ,
            {"OPENROUTER_API_KEY": ""}
        ):

            result = self.generate()

        self.assertEqual(
            result["fallback_reason"],
            "missing_api_key"
        )

        self.api.assert_not_called()

    def test_invalid_ai_json(self):

        self.configure_response(
            content="Invalid JSON"
        )

        result = self.generate()

        self.assertEqual(
            result["fallback_reason"],
            "ai_output_validation_failed"
        )

    def test_unsafe_ai_output_discarded(self):

        analysis = dict(VALID_ANALYSIS)

        analysis["news_analysis"] = (
            "<script>SECURITY_TEST_CANARY</script>"
        )

        self.configure_response(
            content=json.dumps(analysis)
        )

        result = self.generate()

        self.assertEqual(
            result["generation_mode"],
            "fallback"
        )

        self.assertNotIn(
            "SECURITY_TEST_CANARY",
            result["content"]
        )

    def test_truncated_ai_response(self):

        self.configure_response(
            finish_reason="length"
        )

        result = self.generate()

        self.assertEqual(
            result["fallback_reason"],
            "incomplete_ai_response"
        )

    def test_fallback_preserves_metrics(self):

        result = self.generate()

        self.assertEqual(
            result["priority_vulnerabilities"][0]["cvss"],
            9.8
        )

        self.assertIn(
            "CVSS: 9.8",
            result["content"]
        )

        self.assertIn(
            "EPSS: 75.00%",
            result["content"]
        )

        self.assertIn(
            "KEV: Confirmed in CISA catalog",
            result["content"]
        )

    def test_fallback_preserves_recommendations(self):

        result = self.generate()

        self.assertIn(
            "Rule-based recommendations:",
            result["content"]
        )

        self.assertIn(
            "Prioritize vulnerabilities confirmed",
            result["content"]
        )

    def test_fallback_cost_is_unknown(self):

        result = self.generate()

        self.assertIsNone(
            result["cost"]
        )

    def test_strict_mode_api_failure(self):

        with self.assertRaises(AIUnavailableError):

            self.generate(
                allow_fallback=False
            )

    def test_strict_mode_invalid_ai_output(self):

        self.configure_response(
            content="Invalid JSON"
        )

        with self.assertRaises(ReportValidationError):

            self.generate(
                allow_fallback=False
            )

    def test_invalid_source_data_aborts(self):

        invalid_cves = [

            {
                "id": "INVALID-CVE",
                "cvss": 9.8
            }
        ]

        with self.assertRaises(ReportValidationError):

            generate_briefing(
                TEST_NEWS,
                invalid_cves,
                TEST_METADATA,
                allow_fallback=True
            )

        self.api.assert_not_called()

    def test_valid_ai_response(self):

        self.configure_response()

        result = self.generate()

        self.assertTrue(
            result["ai_generated"]
        )

        self.assertEqual(
            result["generation_mode"],
            "ai"
        )

        self.assertIsNone(
            result["fallback_reason"]
        )

        self.assertEqual(
            result["cost"],
            0
        )

    def test_fallback_validation_failure_aborts(self):

        with patch.object(
            briefing,
            "validate_briefing",
            side_effect=BriefingValidationError(
                "Simulated integrity failure"
            )
        ):

            with self.assertRaises(
                BriefingValidationError
            ):

                self.generate()

    def test_unexpected_api_cost_aborts(self):

        self.configure_response(
            cost=0.01
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "Unexpected API cost"
        ):

            self.generate()

    def test_empty_dataset_fallback(self):

        result = build_fallback_report(
            [],
            []
        )

        self.assertIn(
            "No priority vulnerabilities available.",
            result
        )

        self.assertIn(
            "No cybersecurity news is available",
            result
        )

    def test_ai_final_validation_failure_aborts(self):

        self.configure_response()

        with patch.object(
            briefing,
            "validate_briefing",
            side_effect=BriefingValidationError(
                "Simulated final validation failure"
            )
        ):

            with self.assertRaises(
                BriefingValidationError
            ):

                self.generate()


if __name__ == "__main__":
    unittest.main()
