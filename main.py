
import json
import logging

from pathlib import Path
from datetime import datetime, timezone

from collectors.news import collect_news
from collectors.nvd import collect_cves, DAYS_BACK
from collectors.kev import collect_kev, enrich_with_kev
from collectors.epss import collect_epss, enrich_with_epss


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)


def save_json(filename, data):

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    path = DATA_DIR / filename
    temporary_path = path.with_suffix(".tmp")

    with temporary_path.open("w", encoding="utf-8") as file:

        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False
        )

    temporary_path.replace(path)

    logging.info("Saved %s", path)


def main():

    logging.info("Starting 3ST CyberIntel")

    news = collect_news()
    cves = collect_cves()

    kev_status = False
    epss_status = False

    # CISA KEV enrichment
    try:

        kev_catalog = collect_kev()
        cves = enrich_with_kev(cves, kev_catalog)

        kev_status = True

    except Exception as error:

        logging.error("KEV collection failed: %s", error)

    # FIRST EPSS enrichment
    try:

        cve_ids = [cve["id"] for cve in cves]

        epss_scores = collect_epss(cve_ids)

        cves = enrich_with_epss(cves, epss_scores)

        epss_status = True

    except Exception as error:

        logging.error("EPSS collection failed: %s", error)

    save_json("news.json", news)
    save_json("cves.json", cves)

    metadata = {
        "last_update": datetime.now(
            timezone.utc
        ).isoformat(),

        "test_mode": False,
        "version": "0.1.0",

        "news_count": len(news),
        "cve_count": len(cves),
        "cve_days_back": DAYS_BACK,

        "critical_count": sum(
            cve["severity"] == "CRITICAL"
            for cve in cves
        ),

        "kev_count": sum(
            cve["kev"] is True
            for cve in cves
        ) if kev_status else None,

        "epss_count": sum(
            cve["epss"] is not None
            for cve in cves
        ),

        "sources": {
            "news": True,
            "nvd": True,
            "kev": kev_status,
            "epss": epss_status
        }
    }

    save_json("metadata.json", metadata)

    logging.info("CyberIntel update completed")


if __name__ == "__main__":
    main()
