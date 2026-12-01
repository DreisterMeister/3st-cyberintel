
import logging
import requests


KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def collect_kev():

    logging.info("Fetching CISA KEV catalog")

    response = requests.get(
        KEV_URL,
        timeout=(10, 60),
        headers={
            "User-Agent": "3ST-CyberIntel/0.1.0"
        }
    )

    response.raise_for_status()

    data = response.json()

    catalog = {
        item["cveID"]: item
        for item in data["vulnerabilities"]
    }

    if not catalog:
        raise RuntimeError("Empty CISA KEV catalog")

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
