"""Version 2 untrusted narrative contract; source membership is not truth."""
import json
import re
import unicodedata

if __package__:
    from .report_builder import ReportValidationError, reject_duplicate_keys, FORBIDDEN_AI_PATTERNS
else:
    from report_builder import ReportValidationError, reject_duplicate_keys, FORBIDDEN_AI_PATTERNS

SECTION_LIMITS = {
    "executive_summary": 300,
    "major_developments": 600,
    "vulnerability_analysis": 400,
    "emerging_threats": 250,
    "enterprise_impact": 250,
}
MAX_INPUT_CHARACTERS = 40000
MAX_TOTAL_INPUT_CHARACTERS = 44000
MAX_NARRATIVE_CHARACTERS = 12000
MAX_NARRATIVE_WORDS = 1200
MAX_CONTRACT_CHARACTERS = 20000


def validate_analysis(data, allowed_refs, credential=None):
    def reject():
        raise ReportValidationError("Invalid expanded analysis contract")

    if (not isinstance(data, dict) or set(data) != {"schema_version", "sections"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 2):
        reject()
    sections = data["sections"]
    if not isinstance(sections, list) or not 1 <= len(sections) <= 5:
        reject()
    seen, words, characters = set(), 0, 0
    for section in sections:
        if not isinstance(section, dict) or set(section) != {"id", "text", "source_refs"}:
            reject()
        identifier, text, refs = section["id"], section["text"], section["source_refs"]
        if not isinstance(identifier, str) or identifier not in SECTION_LIMITS or identifier in seen:
            reject()
        seen.add(identifier)
        if (not isinstance(text, str) or not text.strip() or text != text.strip()
                or len(text) > MAX_NARRATIVE_CHARACTERS
                or len(text.split()) > SECTION_LIMITS[identifier]
                or any(unicodedata.category(c).startswith("C") and c != "\n" for c in text)
                or any(re.search(pattern, text, re.I) for pattern in FORBIDDEN_AI_PATTERNS.values())
                or re.search(r"\b[a-z][a-z0-9+.-]*://|\b(?:mailto|tel|file)\s*:|\bwww\.", text, re.I)
                or credential and credential in text):
            reject()
        if (not isinstance(refs, list) or not 1 <= len(refs) <= 45
                or any(not isinstance(r, str) or r not in allowed_refs for r in refs)
                or len(set(refs)) != len(refs)):
            reject()
        words += len(text.split())
        characters += len(text)
    if words > MAX_NARRATIVE_WORDS or characters > MAX_NARRATIVE_CHARACTERS:
        reject()
    if "executive_summary" not in seen:
        reject()
    # Canonical order belongs to the application, not the model.
    return {"schema_version": 2, "sections": sorted(sections, key=lambda s: list(SECTION_LIMITS).index(s["id"]))}


def parse_expanded(raw, allowed_refs, credential=None):
    if not isinstance(raw, str) or len(raw) > MAX_CONTRACT_CHARACTERS:
        raise ReportValidationError("Expanded response exceeds JSON boundary")
    try:
        data = json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, RecursionError) as error:
        raise ReportValidationError("Invalid expanded JSON") from error
    return validate_analysis(data, allowed_refs, credential)


def legacy_projection(analysis):
    """Bounded compatibility digest; full narrative remains in the typed contract."""
    texts = {s["id"]: s["text"] for s in analysis["sections"]}
    def excerpt(identifier):
        text = texts.get(identifier, "No additional evidence-supported analysis is available.")
        return " ".join(text.split()[:100])[:1800].strip()
    return {"executive_summary": excerpt("executive_summary"), "news_analysis": excerpt("major_developments")}
