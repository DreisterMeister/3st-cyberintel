
import re
import logging


logger = logging.getLogger(__name__)

MAX_BRIEFING_LENGTH = 12000
MAX_BRIEFING_WORDS = 750

REQUIRED_SECTIONS = (
    "EXECUTIVE SUMMARY",
    "PRIORITY VULNERABILITIES",
    "CYBERSECURITY NEWS",
    "RECOMMENDED ACTIONS",
    "INTELLIGENCE LIMITATIONS"
)

CVE_PATTERN = re.compile(
    r"\bCVE-\d{4}-\d{4,}\b",
    re.IGNORECASE
)

UNSAFE_PATTERNS = (
    r"<\s*/?\s*script\b",
    r"<\s*iframe\b",
    r"<\s*object\b",
    r"<\s*embed\b",
    r"javascript\s*:",
    r"data\s*:\s*text/html",
    r"sk-or-v1-[a-zA-Z0-9_-]+"
)


class BriefingValidationError(Exception):
    """Raised when an AI briefing fails validation."""
    pass


def validate_briefing(content, allowed_cves):

    # Validate data type
    if not isinstance(content, str):
        raise BriefingValidationError(
            "Briefing must be a string"
        )

    content = content.strip()

    # Reject empty responses
    if not content:
        raise BriefingValidationError(
            "Briefing is empty"
        )

    # Enforce output size limits
    if len(content) > MAX_BRIEFING_LENGTH:
        raise BriefingValidationError(
            "Briefing exceeds character limit"
        )

    if len(content.split()) > MAX_BRIEFING_WORDS:
        raise BriefingValidationError(
            "Briefing exceeds word limit"
        )

    # Detect suspicious output patterns
    for pattern in UNSAFE_PATTERNS:

        if re.search(
            pattern,
            content,
            re.IGNORECASE
        ):
            raise BriefingValidationError(
                "Suspicious output pattern detected"
            )

    # Normalize headings for validation
    headings = [
        line.strip().strip("*# ").rstrip(":").upper()
        for line in content.splitlines()
    ]

    # Verify required report sections
    for section in REQUIRED_SECTIONS:

        if headings.count(section) != 1:
            raise BriefingValidationError(
                f"Missing or duplicate section: {section}"
            )

    # Verify section order
    positions = [
        headings.index(section)
        for section in REQUIRED_SECTIONS
    ]

    if positions != sorted(positions):
        raise BriefingValidationError(
            "Invalid briefing section order"
        )

    # Extract all referenced CVE identifiers
    referenced_cves = {
        cve.upper()
        for cve in CVE_PATTERN.findall(content)
    }

    # Create an allowlist from actual input data
    allowed_ids = {
        cve["id"].upper()
        for cve in allowed_cves
    }

    # Detect CVEs not present in the supplied data
    unknown_cves = referenced_cves - allowed_ids

    if unknown_cves:
        raise BriefingValidationError(
            "Unknown CVE identifiers: "
            + ", ".join(sorted(unknown_cves))
        )

    logger.info(
        "Validated %d referenced CVE identifiers",
        len(referenced_cves)
    )

    logger.info("AI output validation passed")

    return content
