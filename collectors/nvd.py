
import requests
import logging
import time
import os

from datetime import datetime, timedelta, timezone


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

DAYS_BACK = 7


def extract_cvss(cve):

    metrics = cve.get("metrics", {})

    for version in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ):

        entries = metrics.get(version, [])

        if not entries:
            continue

        metric = next(
            (entry for entry in entries
             if entry.get("type") == "Primary"),
            entries[0]
        )

        data = metric.get("cvssData", {})

        score = data.get("baseScore")

        severity = (
            data.get("baseSeverity")
            or metric.get("baseSeverity")
            or "UNKNOWN"
        )

        return score, severity.upper(), data.get("version")

    return None, "UNKNOWN", None


def collect_cves():

    logging.info("Fetching CVEs from NVD")

    now = datetime.now(timezone.utc)
    start = now - timedelta(days=DAYS_BACK)

    params = {
        "pubStartDate": start.isoformat(
            timespec="milliseconds"
        ),
        "pubEndDate": now.isoformat(
            timespec="milliseconds"
        ),
        "resultsPerPage": 2000,
        "startIndex": 0
    }

    headers = {
        "User-Agent": "3ST-CyberIntel/0.1.0"
    }

    api_key = os.getenv("NVD_API_KEY")

    if api_key:
        headers["apiKey"] = api_key

    vulnerabilities = []

    while True:

        response = requests.get(
            NVD_API,
            params=params,
            headers=headers,
            timeout=(10, 90)
        )

        response.raise_for_status()

        data = response.json()
        entries = data["vulnerabilities"]

        for item in entries:

            cve = item["cve"]

            if cve.get("vulnStatus") == "Rejected":
                continue

            descriptions = cve.get("descriptions", [])

            description = next(
                (
                    entry["value"]
                    for entry in descriptions
                    if entry.get("lang") == "en"
                ),
                "No description available."
            )

            score, severity, version = extract_cvss(cve)

            vulnerabilities.append({
                "id": cve["id"],
                "description": description,
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "cvss": score,
                "cvss_version": version,
                "severity": severity,
                "vendor": "",
                "product": "",
                "kev": None,
                "epss": None
            })

        params["startIndex"] += len(entries)

        if params["startIndex"] >= data["totalResults"]:
            break

        if not entries:
            raise RuntimeError(
                "Incomplete NVD pagination"
            )

        time.sleep(6)

    vulnerabilities.sort(
        key=lambda cve: cve["published"] or "",
        reverse=True
    )

    logging.info(
        "Collected %s CVEs from NVD",
        len(vulnerabilities)
    )

    return vulnerabilities
