
import json
import math
import re


if __package__:
    from .recommendations import generate_recommendations
else:
    from recommendations import generate_recommendations


class ReportValidationError(ValueError):
    """Raised when report data is invalid."""


AI_FIELDS = {
    "executive_summary",
    "news_analysis"
}


CVE_ID_PATTERN = re.compile(
    r"CVE-\d{4}-\d{4,}"
)


FORBIDDEN_AI_PATTERNS = {

    "CVE identifier": (
        r"\bCVE-\d{4}-\d{4,}\b"
    ),

    "Vulnerability metric": (
        r"\b(?:CVSS|EPSS|KEV)\b"
    ),

    "External URL": (
        r"https?://"
    ),

    "Unsafe URI": (
        r"(?:javascript|data)\s*:"
    ),

    "Potential API credential": (
        r"sk-or-v1-"
    ),

    "HTML markup": (
        r"[<>]"
    ),

    "Numeric incident claim": (
        r"\b\d[\d,.]*\s+"
        r"(?:incidents?|attacks?|victims?|"
        r"vulnerabilities|breaches|"
        r"exploits?|organisations?|"
        r"organizations?|users?)\b"
    ),

    "Percentage claim": (
        r"\d+(?:[.,]\d+)?\s*%"
    )
}


def reject_duplicate_keys(pairs):

    result = {}

    for key, value in pairs:

        if key in result:
            raise ReportValidationError(
                "Duplicate JSON field"
            )

        result[key] = value

    return result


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

        data = json.loads(
            raw,
            object_pairs_hook=reject_duplicate_keys
        )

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

    for field in sorted(AI_FIELDS):

        value = data[field]

        if not isinstance(value, str):
            raise ReportValidationError(
                f"{field}: expected text"
            )

        value = value.strip()

        if not value:
            raise ReportValidationError(
                f"{field}: empty field"
            )

        if len(value.split()) > 150:
            raise ReportValidationError(
                f"{field}: word limit exceeded"
            )

        if len(value) > 2500:
            raise ReportValidationError(
                f"{field}: character limit exceeded"
            )

        for rule, pattern in (
            FORBIDDEN_AI_PATTERNS.items()
        ):

            if re.search(
                pattern,
                value,
                re.IGNORECASE
            ):
                raise ReportValidationError(
                    f"{field}: blocked rule: {rule}"
                )

        if "\n" in value or "\r" in value:
            raise ReportValidationError(
                f"{field}: unexpected multiline content"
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

    normalized_cves = [
        normalize_cve(cve)
        for cve in cves
    ]

    vulnerabilities = "\n\n".join(
        format_cve(cve)
        for cve in normalized_cves
    )

    if not vulnerabilities:

        vulnerabilities = (
            "No priority vulnerabilities available."
        )

    recommendations = generate_recommendations(
        normalized_cves
    )

    recommendation_text = "\n\n".join(
        f"- {item}"
        for item in recommendations
    )

    return (
        "EXECUTIVE SUMMARY\n\n"
        "Unverified AI-generated analysis:\n\n"
        f"{analysis['executive_summary']}\n\n"

        "PRIORITY VULNERABILITIES\n\n"
        "Source-derived metrics:\n\n"
        f"{vulnerabilities}\n\n"

        "CYBERSECURITY NEWS\n\n"
        "Unverified AI-generated analysis:\n\n"
        f"{analysis['news_analysis']}\n\n"

        "RECOMMENDED ACTIONS\n\n"
        "Rule-based recommendations:\n\n"
        f"{recommendation_text}\n\n"

        "INTELLIGENCE LIMITATIONS\n\n"
        "Narrative analysis is AI-generated and "
        "may contain errors. Vulnerability metrics "
        "are copied from collected source data. "
        "Recommended actions are generated by "
        "deterministic application rules. "
        "Missing metrics remain unknown. "
        "Absence from the CISA catalog does not "
        "prove absence of exploitation. "
        "Verify affected versions and remediation "
        "against original vendor advisories."
    )
