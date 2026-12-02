"""Deterministic presentation projection; this is not a new AI output contract."""
if __package__:
    from .report_builder import normalize_cve
    from .recommendations import generate_recommendations
    from .validation import REQUIRED_SECTIONS, validate_briefing
else:
    from report_builder import normalize_cve
    from recommendations import generate_recommendations
    from validation import REQUIRED_SECTIONS, validate_briefing

SCHEMA_VERSION = 1


def split_report(content):
    sections = {}
    current = None
    for line in content.splitlines():
        heading = line.strip().strip("*# ").rstrip(":").upper()
        if heading in REQUIRED_SECTIONS:
            if heading in sections:
                raise ValueError("Duplicate presentation section")
            current = heading
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
        elif line.strip():
            raise ValueError("Unexpected report preamble")
    if tuple(sections) != REQUIRED_SECTIONS:
        raise ValueError("Invalid presentation section order")
    return {name: "\n".join(lines).strip() for name, lines in sections.items()}


def summary_metrics(cves, news):
    if not isinstance(cves, list) or len(cves) > 10 or not isinstance(news, list) or len(news) > 10:
        raise ValueError("Invalid briefing selection size")
    records = [normalize_cve(cve) for cve in cves]
    if len({c["id"] for c in records}) != len(records):
        raise ValueError("Duplicate priority CVE")
    known_epss = [c["epss"] for c in records if c["epss"] is not None]
    return {"priority_count": len(records), "kev_count": sum(c["kev"] is True for c in records),
        "critical_count": sum(c["severity"] == "CRITICAL" for c in records),
        "high_count": sum(c["severity"] == "HIGH" for c in records),
        "news_count": len(news), "highest_epss": max(known_epss, default=None),
        "missing_cvss": sum(c["cvss"] is None for c in records),
        "missing_epss": sum(c["epss"] is None for c in records),
        "missing_kev": sum(c["kev"] is None for c in records),
        "unknown_severity": sum(c["severity"] == "UNKNOWN" for c in records)}


def prioritised_actions(cves):
    actions = []
    for recommendation in generate_recommendations(cves):
        if recommendation.startswith("Prioritize vulnerabilities confirmed"):
            priority = "immediate_review"
        elif recommendation.startswith(("Review critical vulnerabilities", "Review vulnerabilities with elevated")):
            priority = "short_term_remediation"
        elif recommendation.startswith("Some vulnerability metrics"):
            priority = "ongoing_monitoring"
        else:
            priority = "general_security_hygiene"
        actions.append({"priority": priority, "text": recommendation})
    return actions


def build_presentation(content, cves, news):
    # Keep the existing final integrity/word limits authoritative. No model-
    # supplied fields, recommendations or metrics are accepted by this builder.
    validate_briefing(content, cves)
    sections = split_report(content)
    return {"schema_version": SCHEMA_VERSION,
        "summary_metrics": summary_metrics(cves, news),
        "narrative_sections": {
            "executive_summary": sections["EXECUTIVE SUMMARY"],
            "major_developments": sections["CYBERSECURITY NEWS"]},
        "recommended_actions": prioritised_actions(cves)}
