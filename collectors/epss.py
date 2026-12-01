
import csv
import gzip
import io
import logging
import requests


EPSS_URL = (
    "https://epss.empiricalsecurity.com/"
    "epss_scores-current.csv.gz"
)


def collect_epss(cve_ids):

    logging.info("Fetching FIRST EPSS dataset")

    response = requests.get(
        EPSS_URL,
        timeout=(10, 90),
        headers={
            "User-Agent": "3ST-CyberIntel/0.1.0"
        }
    )

    response.raise_for_status()

    scores = {}
    requested_ids = set(cve_ids)

    with gzip.GzipFile(
        fileobj=io.BytesIO(response.content)
    ) as compressed:

        with io.TextIOWrapper(
            compressed,
            encoding="utf-8-sig"
        ) as text:

            lines = (
                line for line in text
                if not line.startswith("#")
            )

            reader = csv.DictReader(lines)

            if not {"cve", "epss", "percentile"}.issubset(
                reader.fieldnames or []
            ):
                raise ValueError("Invalid EPSS CSV format")

            for row in reader:

                cve_id = row["cve"]

                if cve_id not in requested_ids:
                    continue

                scores[cve_id] = {
                    "epss": float(row["epss"]),
                    "percentile": float(row["percentile"])
                }

    logging.info(
        "Collected EPSS scores for %s CVEs",
        len(scores)
    )

    return scores


def enrich_with_epss(cves, scores):

    for cve in cves:

        entry = scores.get(cve["id"])

        cve["epss"] = (
            entry["epss"] if entry else None
        )

        cve["epss_percentile"] = (
            entry["percentile"] if entry else None
        )

    return cves
