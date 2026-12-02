
import json
import logging
import re

from datetime import date, datetime

from intelligence.api_retry import get_with_retry
from intelligence.runtime_budget import check_budget


KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

HTTP_TIMEOUT = (5, 20)
MAX_CATALOG_BYTES = 8 * 1024 * 1024
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
REQUIRED_TEXT_FIELDS = (
    "vendorProject", "product", "vulnerabilityName",
    "shortDescription", "requiredAction"
)


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate KEV JSON field")
        result[key] = value
    return result


def validate_date(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value
    ):
        raise ValueError("Invalid KEV date")
    date.fromisoformat(value)


def validate_catalog(data):
    """Validate the complete source before assigning negative membership."""
    if not isinstance(data, dict):
        raise ValueError("Invalid KEV catalog structure")
    version = data.get("catalogVersion")
    released = data.get("dateReleased")
    records = data.get("vulnerabilities")
    count = data.get("count")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Missing KEV catalog version")
    if not isinstance(released, str) or "T" not in released:
        raise ValueError("Invalid KEV release timestamp")
    if datetime.fromisoformat(released).tzinfo is None:
        raise ValueError("Missing KEV release timezone")
    if (
        not isinstance(records, list)
        or type(count) is not int
        or count <= 0
        or count != len(records)
    ):
        raise ValueError("Incomplete or empty KEV catalog")

    catalog = {}
    for record in records:
        check_budget()
        if not isinstance(record, dict):
            raise ValueError("Invalid KEV record")
        cve_id = record.get("cveID")
        if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
            raise ValueError("Invalid KEV CVE identifier")
        if cve_id in catalog:
            raise ValueError("Duplicate KEV CVE identifier")
        for field in REQUIRED_TEXT_FIELDS:
            value = record.get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError("Invalid KEV text field")
        for field in ("dateAdded", "dueDate"):
            validate_date(record.get(field))
        if (
            "knownRansomwareCampaignUse" in record
            and record["knownRansomwareCampaignUse"] not in ("Known", "Unknown")
        ):
            raise ValueError("Invalid KEV ransomware status")
        catalog[cve_id] = record
    return catalog


def collect_kev():

    logging.info("Fetching CISA KEV catalog")

    response = get_with_retry(
        KEV_URL,
        timeout=HTTP_TIMEOUT,
        allow_redirects=False,
        stream=True,
        headers={
            "User-Agent": "3ST-CyberIntel/0.1.0",
            "Accept-Encoding": "identity"
        }
    )
    try:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("Unexpected KEV HTTP status")
        check_budget()
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Unexpected KEV HTTP content encoding")
        content = bytearray()
        for chunk in response.iter_content(chunk_size=64 * 1024):
            check_budget()
            if len(content) + len(chunk) > MAX_CATALOG_BYTES:
                raise ValueError("KEV catalog exceeds download limit")
            content.extend(chunk)
        data = json.loads(content, object_pairs_hook=unique_json_object)
        catalog = validate_catalog(data)
        check_budget()
    finally:
        response.close()

    logging.info(
        "Collected %s known exploited vulnerabilities",
        len(catalog)
    )

    return catalog


def enrich_with_kev(cves, catalog):

    matches = 0

    for cve in cves:

        entry = catalog.get(cve["id"])

        cve["kev"] = entry is not None

        if entry:

            matches += 1

            cve["vendor"] = entry.get("vendorProject", "")
            cve["product"] = entry.get("product", "")
            cve["kev_date_added"] = entry.get("dateAdded")
            cve["required_action"] = entry.get("requiredAction")
            cve["kev_due_date"] = entry.get("dueDate")
            cve["ransomware_use"] = entry.get(
                "knownRansomwareCampaignUse"
            )

    logging.info(
        "Matched %s CVEs against CISA KEV",
        matches
    )

    return cves
