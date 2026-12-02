
import logging
import json
import math
import os
import re
import time

from datetime import datetime, timedelta, timezone

from intelligence.api_retry import get_with_retry
from intelligence.runtime_budget import check_budget, budget_sleep
from intelligence.http_body import read_body
from intelligence.vulnerability_references import nvd_references


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

DAYS_BACK = 7

PAGE_SIZE = 2000

MAX_PAGES = 8

HTTP_TIMEOUT = (5, 25)
MAX_PAGE_BYTES = 16 * 1024 * 1024

PAGE_DELAY = 6

CVE_PATTERN = re.compile(
    r"CVE-[0-9]{4}-[0-9]{4,}"
)

SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "NONE",
    "UNKNOWN"
}


def extract_cvss(cve):

    metrics = cve.get("metrics", {})

    if not isinstance(metrics, dict):

        raise ValueError("Invalid NVD metrics")

    for version in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ):

        entries = metrics.get(version, [])

        if not isinstance(entries, list):

            raise ValueError("Invalid NVD metric list")

        if not entries:

            continue

        if any(
            not isinstance(entry, dict)
            for entry in entries
        ):

            raise ValueError("Invalid NVD metric record")

        metric = next(

            (
                entry for entry in entries
                if entry.get("type") == "Primary"
            ),

            entries[0]
        )

        data = metric.get("cvssData")

        if not isinstance(data, dict):

            raise ValueError("Invalid NVD CVSS data")

        score = data.get("baseScore")

        if (

            type(score) not in (int, float)

            or not 0 <= score <= 10

            or not math.isfinite(score)
        ):

            raise ValueError("Invalid NVD CVSS score")

        severity = data.get(

            "baseSeverity",

            metric.get("baseSeverity", "UNKNOWN")
        )

        if (

            not isinstance(severity, str)

            or severity.upper() not in SEVERITIES
        ):

            raise ValueError("Invalid NVD severity")

        expected = {

            "cvssMetricV40": "4.0",

            "cvssMetricV31": "3.1",

            "cvssMetricV30": "3.0",

            "cvssMetricV2": "2.0"

        }[version]

        if data.get("version") != expected:

            raise ValueError("Invalid NVD CVSS version")

        return score, severity.upper(), expected

    return None, "UNKNOWN", None


def normalize_cve(cve):

    descriptions = cve.get("descriptions", [])

    if not isinstance(descriptions, list):

        raise ValueError("Invalid NVD descriptions")

    for entry in descriptions:

        if (

            not isinstance(entry, dict)

            or not isinstance(entry.get("lang"), str)

            or not isinstance(entry.get("value"), str)
        ):

            raise ValueError(
                "Invalid NVD description record"
            )

    description = next(

        (
            entry["value"]
            for entry in descriptions
            if entry["lang"] == "en"
        ),

        "No description available."
    )

    for field in ("published", "lastModified"):

        value = cve.get(field)

        if not isinstance(value, str):

            raise ValueError("Invalid NVD timestamp")

        datetime.fromisoformat(value)

    score, severity, version = extract_cvss(cve)

    return {

        "id": cve["id"],

        "description": description,

        "published": cve["published"],

        "last_modified": cve["lastModified"],

        "cvss": score,

        "cvss_version": version,

        "severity": severity,

        "vendor": "",

        "product": "",

        "kev": None,

        "epss": None,

        "record_status": "rejected" if cve.get("vulnStatus") == "Rejected" else "unknown",

        "references": [] if cve.get("vulnStatus") == "Rejected" else nvd_references(cve.get("references", []), cve["id"])
    }


def validate_page(data, offset, expected_total):

    if not isinstance(data, dict):

        raise ValueError("Invalid NVD response")

    index = data.get("startIndex")

    total = data.get("totalResults")

    size = data.get("resultsPerPage")

    entries = data.get("vulnerabilities")

    if (

        type(index) is not int

        or index != offset

        or type(total) is not int

        or total < offset

        or type(size) is not int

        or not 0 <= size <= PAGE_SIZE

        or not isinstance(entries, list)
    ):

        raise ValueError(
            "Invalid NVD pagination metadata"
        )

    if (

        expected_total is not None

        and total != expected_total
    ):

        raise ValueError(
            "NVD totalResults changed during collection"
        )

    if total > MAX_PAGES * PAGE_SIZE:

        raise ValueError(
            "NVD pagination limit exceeded"
        )

    remaining = total - offset

    if (

        (remaining > 0 and size == 0)

        or len(entries) != min(size, remaining)
    ):

        raise ValueError("Incomplete NVD page")

    return entries, total


def collect_cves():

    logging.info("Fetching CVEs from NVD")

    now = datetime.now(timezone.utc)

    params = {

        "pubStartDate": (
            now - timedelta(days=DAYS_BACK)
        ).isoformat(timespec="milliseconds"),

        "pubEndDate": now.isoformat(
            timespec="milliseconds"
        ),

        "resultsPerPage": PAGE_SIZE,

        "startIndex": 0
    }

    headers = {
        "User-Agent": "3ST-CyberIntel/0.1.0",
        "Accept-Encoding": "identity"
    }

    api_key = os.getenv("NVD_API_KEY")

    if api_key:

        headers["apiKey"] = api_key

    vulnerabilities = []

    seen = set()

    expected_total = None

    for page in range(1, MAX_PAGES + 1):

        offset = params["startIndex"]

        response = get_with_retry(

            NVD_API,

            params=dict(params),

            headers=headers,

            timeout=HTTP_TIMEOUT,
            stream=True,

            allow_redirects=False
        )

        try:

            check_budget()
            response.raise_for_status()

            if response.status_code != 200:

                raise ValueError(
                    "Unexpected NVD HTTP status"
                )

            data = json.loads(read_body(response, MAX_PAGE_BYTES))

        finally:

            response.close()

        entries, expected_total = validate_page(

            data,

            offset,

            expected_total
        )

        for item in entries:
            check_budget()

            if (

                not isinstance(item, dict)

                or not isinstance(item.get("cve"), dict)
            ):

                raise ValueError(
                    "Invalid NVD CVE record"
                )

            cve = item["cve"]

            cve_id = cve.get("id")

            if (

                not isinstance(cve_id, str)

                or not CVE_PATTERN.fullmatch(cve_id)
            ):

                raise ValueError(
                    "Invalid NVD CVE identifier"
                )

            if cve_id in seen:

                raise ValueError(
                    "Duplicate NVD CVE identifier"
                )

            seen.add(cve_id)

            status = cve.get("vulnStatus")

            if (

                status is not None

                and not isinstance(status, str)
            ):

                raise ValueError(
                    "Invalid NVD vulnerability status"
                )

            if status != "Rejected":

                vulnerabilities.append(
                    normalize_cve(cve)
                )

        params["startIndex"] += len(entries)

        logging.info(

            "NVD page %d: %d/%d records received",

            page,

            params["startIndex"],

            expected_total
        )

        if params["startIndex"] == expected_total:

            vulnerabilities.sort(

                key=lambda cve: cve["published"],

                reverse=True
            )

            logging.info(

                "Collected %s CVEs from NVD",

                len(vulnerabilities)
            )

            return vulnerabilities

        if page < MAX_PAGES:

            budget_sleep(PAGE_DELAY, sleep=time.sleep, reserve=sum(HTTP_TIMEOUT))

    raise ValueError("NVD pagination limit exceeded")
