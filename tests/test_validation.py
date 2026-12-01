
import unittest

from intelligence.validation import (
    validate_briefing,
    BriefingValidationError
)


ALLOWED_CVES = [
    {
        "id": "CVE-2026-12345"
    }
]


VALID_BRIEFING = """
EXECUTIVE SUMMARY
Current cybersecurity intelligence.

PRIORITY VULNERABILITIES
CVE-2026-12345 requires investigation.

CYBERSECURITY NEWS
Review current security advisories.

RECOMMENDED ACTIONS
Review affected software versions.

INTELLIGENCE LIMITATIONS
Verify information against original sources.
"""


class TestBriefingValidation(unittest.TestCase):

    def test_valid_briefing(self):
        result = validate_briefing(
            VALID_BRIEFING,
            ALLOWED_CVES
        )

        self.assertEqual(
            result,
            VALID_BRIEFING.strip()
        )

    def test_empty_briefing(self):
        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing("", ALLOWED_CVES)

    def test_invalid_data_type(self):
        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(None, ALLOWED_CVES)

    def test_unknown_cve(self):
        malicious = VALID_BRIEFING.replace(
            "CVE-2026-12345",
            "CVE-2026-999999"
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                malicious,
                ALLOWED_CVES
            )

    def test_script_injection(self):
        malicious = (
            VALID_BRIEFING
            + "\n<script>alert('test')</script>"
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                malicious,
                ALLOWED_CVES
            )

    def test_javascript_url(self):
        malicious = (
            VALID_BRIEFING
            + "\njavascript:alert('test')"
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                malicious,
                ALLOWED_CVES
            )

    def test_missing_section(self):
        malformed = VALID_BRIEFING.replace(
            "RECOMMENDED ACTIONS",
            "INVALID HEADING"
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                malformed,
                ALLOWED_CVES
            )

    def test_duplicate_section(self):
        malformed = (
            VALID_BRIEFING
            + "\nEXECUTIVE SUMMARY"
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                malformed,
                ALLOWED_CVES
            )

    def test_oversized_briefing(self):
        oversized = (
            VALID_BRIEFING
            + "A" * 13000
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                oversized,
                ALLOWED_CVES
            )

    def test_word_limit(self):
        oversized = (
            VALID_BRIEFING
            + " test" * 1000
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                oversized,
                ALLOWED_CVES
            )

    def test_fake_api_key(self):
        malicious = (
            VALID_BRIEFING
            + "\nsk-or-v1-fake-test-key"
        )

        with self.assertRaises(
            BriefingValidationError
        ):
            validate_briefing(
                malicious,
                ALLOWED_CVES
            )


if __name__ == "__main__":
    unittest.main()
