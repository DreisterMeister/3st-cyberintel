
import json
import math
import re


class ReportValidationError(ValueError):
    """Raised when report data is invalid."""


AI_FIELDS = {
    "executive_summary",
    "news_analysis",
    "recommendations"
}

CVE_ID_PATTERN = re.compile(
    r"CVE-\d{4}-\d{4,}"
)

FORBIDDEN_AI_PATTERN = re.compile(
    r"\bCVE-\d{4}-\d{4,}\b"
    r"|\b(?:CVSS|EPSS|KEV)\b"
    r"|https?://"
    r"|javascript\s*:"
    r"|data\s*:"
    r"|sk-or-v1-"
    r"|[<>]"
    r"|\d",
    re.IGNORECASE
)


def valid_number(value, minimum, maximum):

    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and minimum <= value <= maximum
    )


def normalize_cve(cve):

    cve_id = cve.get("id", "")

    if not isinstance(cve_id, str):
        raise ReportValidationError(
            "Invalid CVE identifier"
        )

    if not CVE_ID_PATTERN.fullmatch(cve_id):
        raise ReportValidationError(
            "Invalid CVE identifier"
        )

    cvss = cve.get("cvss")
    epss = cve.get("epss")
    kev = cve.get("kev")

    severity = str(
        cve.get("severity", "UNKNOWN")
    ).upper()

    if severity not in {
        "CRITICAL", "HIGH", "MEDIUM",
        "LOW", "NONE", "UNKNOWN"
    }:
        severity = "UNKNOWN"

    return {
        "id": cve_id,

        "cvss": cvss if valid_number(
            cvss, 0, 10
        ) else None,

        "epss": epss if valid_number(
            epss, 0, 1
        ) else None,

        "kev": kev if type(kev) is bool else None,

        "severity": severity
    }


def parse_ai_response(raw):

    if not isinstance(raw, str):
        raise ReportValidationError(
            "AI response must be text"
        )

    if len(raw) > 12000:
        raise ReportValidationError(
            "AI response too large"
        )

    try:
        data = json.loads(raw)

    except json.JSONDecodeError as error:

        raise ReportValidationError(
            "Invalid AI JSON response"
        ) from error

    if not isinstance(data, dict):
        raise ReportValidationError(
            "Expected a JSON object"
        )

    if set(data.keys()) != AI_FIELDS:
        raise ReportValidationError(
            "Unexpected or missing AI fields"
        )

    cleaned = {}

    for field in AI_FIELDS:

        value = data[field]

        if not isinstance(value, str):
            raise ReportValidationError(
                "AI field must contain text"
            )

        value = value.strip()

        if not value or len(value.split()) > 100:
            raise ReportValidationError(
                "Invalid AI field length"
            )

        if FORBIDDEN_AI_PATTERN.search(value):
            raise ReportValidationError(
                "Forbidden content in AI response"
            )

        # Prevent injected report sections.
        if "\n" in value or "\r" in value:
            raise ReportValidationError(
                "Unexpected multiline AI field"
            )

        cleaned[field] = value

    return cleaned


def format_cve(cve):

    item = normalize_cve(cve)

    cvss = (
        f"{item['cvss']:.1f}"
        if item["cvss"] is not None
        else "Unknown"
    )

    epss = (
        f"{item['epss'] * 100:.2f}%"
        if item["epss"] is not None
        else "Unknown"
    )

    if item["kev"] is True:
        kev = "Confirmed in CISA catalog"

    elif item["kev"] is False:
        kev = "Not listed"

    else:
        kev = "Unknown"

    return (
        f"- {item['id']}\n"
        f"  Severity: {item['severity']}\n"
        f"  CVSS: {cvss}\n"
        f"  EPSS: {epss}\n"
        f"  KEV: {kev}"
    )


def build_report(analysis, cves):

    vulnerabilities = "\n\n".join(
        format_cve(cve)
        for cve in cves
    )

    if not vulnerabilities:
        vulnerabilities = (
            "No priority vulnerabilities available."
        )

    return (
        "EXECUTIVE SUMMARY\n\n"
        f"{analysis['executive_summary']}\n\n"

        "PRIORITY VULNERABILITIES\n\n"
        "Source-derived metrics:\n\n"
        f"{vulnerabilities}\n\n"

        "CYBERSECURITY NEWS\n\n"
        f"{analysis['news_analysis']}\n\n"

        "RECOMMENDED ACTIONS\n\n"
        f"{analysis['recommendations']}\n\n"

        "INTELLIGENCE LIMITATIONS\n\n"
        "Narrative analysis is AI-generated and "
        "may contain errors. Vulnerability metrics "
        "are copied from collected source data. "
        "Missing metrics remain unknown. "
        "Absence from the CISA catalog does not "
        "prove absence of exploitation. "
        "Verify affected versions and remediation "
        "against original vendor advisories."
    )
