
import json
import logging
import math
import re
import csv
import requests

from copy import deepcopy
from pathlib import Path
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse
from intelligence.runtime_budget import collection_budget, check_budget, BudgetExhausted

from collectors.news import (
    FEEDS,
    NewsResult,
    collect_news,
    NewsCollectionError
)
from collectors.nvd import collect_cves, DAYS_BACK
from collectors.kev import collect_kev, enrich_with_kev
from collectors.epss import enrich_with_epss
from collectors.epss_cache import collect_epss, dataset_time
from collectors.advisories import collect_advisories
from intelligence.vulnerability_references import attach_references

from collectors.cache import (
    save_cache,
    load_cache
)


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

VERSION = "0.1.0"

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

COLLECTION_ERRORS = (
    requests.RequestException,
    OSError,
    ValueError,
    RuntimeError,
    KeyError,
    TypeError,
    EOFError,
    csv.Error,
    OverflowError
)


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)


def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat()


def publication_time():
    return datetime.now(timezone.utc)


def publication_window(cves, now=None):
    now = publication_time() if now is None else now
    if now.tzinfo is None:
        raise ValueError("Publication time requires timezone")
    start = now - timedelta(days=DAYS_BACK)
    result = []
    for cve in cves:
        value = cve.get("published")
        if not isinstance(value, str):
            raise ValueError("Missing cached CVE timestamp")
        published = datetime.fromisoformat(value)
        # NVD API timestamps without an offset are defined in UTC.
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        if start <= published <= now:
            result.append(deepcopy(cve))
    return result


def save_json(filename, data):

    DATA_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    path = DATA_DIR / filename

    temporary_path = path.with_suffix(".tmp")

    with temporary_path.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        )

    temporary_path.replace(path)

    logging.info(
        "Saved %s",
        filename
    )


def valid_number(value, minimum, maximum):

    return (

        isinstance(value, (int, float))

        and not isinstance(value, bool)

        and minimum <= value <= maximum

        and math.isfinite(value)
    )


def valid_url(value):

    if not isinstance(value, str):

        return False

    try:

        parsed = urlparse(value)

        return (

            parsed.scheme in {"http", "https"}

            and bool(parsed.hostname)

            and parsed.username is None

            and parsed.password is None
        )

    except ValueError:

        return False


def validate_news(news):

    if not isinstance(news, list):

        raise ValueError("Invalid news dataset")

    if not news:

        raise ValueError("Empty news dataset")

    for article in news:

        if not isinstance(article, dict):

            raise ValueError("Invalid news record")

        title = article.get("title")

        source = article.get("source")

        if (
            not isinstance(title, str)
            or not title.strip()
        ):

            raise ValueError("Invalid news title")

        if (
            not isinstance(source, str)
            or not source.strip()
        ):

            raise ValueError("Invalid news source")

        if not valid_url(article.get("url")):

            raise ValueError("Invalid news URL")

        published = article.get("published")

        if (
            published is not None
            and not isinstance(published, str)
        ):

            raise ValueError("Invalid news timestamp")

    return news


def validate_cves(cves):

    if not isinstance(cves, list):

        raise ValueError("Invalid CVE dataset")

    seen = set()

    for cve in cves:

        if not isinstance(cve, dict):

            raise ValueError("Invalid CVE record")

        cve_id = cve.get("id")

        if (

            not isinstance(cve_id, str)

            or not CVE_PATTERN.fullmatch(cve_id)
        ):

            raise ValueError("Invalid CVE identifier")

        if cve_id in seen:

            raise ValueError("Duplicate CVE identifier")

        seen.add(cve_id)

        score = cve.get("cvss")

        if (
            score is not None
            and not valid_number(score, 0, 10)
        ):

            raise ValueError("Invalid CVSS score")

        if cve.get("severity") not in SEVERITIES:

            raise ValueError("Invalid CVE severity")

        if not isinstance(
            cve.get("description"),
            str
        ):

            raise ValueError("Invalid CVE description")

        published = cve.get("published")

        if (
            published is not None
            and not isinstance(published, str)
        ):

            raise ValueError("Invalid CVE timestamp")

    return cves


def validate_enrichment(cves):

    validate_cves(cves)

    for cve in cves:

        kev = cve.get("kev")

        if kev is not None and type(kev) is not bool:

            raise ValueError("Invalid KEV status")

        for field in (
            "epss",
            "epss_percentile"
        ):

            value = cve.get(field)

            if (

                value is not None

                and not valid_number(
                    value,
                    0,
                    1
                )
            ):

                raise ValueError("Invalid EPSS metric")

    return cves


def source_info(
    status,
    last_success=None,
    age_seconds=None
):

    return {

        "status": status,

        "last_success": last_success,

        "age_seconds": age_seconds,
        "attempted_at": None,
        "available": status in ("fresh", "cached"),
        "cache_used": status == "cached"
    }



def collect_with_cache(
    source,
    collector,
    validator
):

    logging.info(
        "Starting collector: %s",
        source
    )

    feed_status = None
    attempted_at = utc_now()

    def build_details(
        status,
        last_success=None,
        age_seconds=None
    ):

        details = source_info(
            status,
            last_success,
            age_seconds
        )
        details["attempted_at"] = attempted_at
        details["cache_used"] = status == "cached"
        details["available"] = status in ("fresh", "cached")

        if feed_status is not None:

            details["feed_status"] = dict(
                feed_status
            )

        return details

    try:

        collected = collector()
        if source == "news" and isinstance(collected, NewsResult):
            if collected:
                validator(collected)
            details = collected.source_details
            return collected, details["fresh_coverage"], details
        data = validator(collected)
        check_budget()

    except COLLECTION_ERRORS as error:

        if isinstance(
            error,
            NewsCollectionError
        ):

            feed_status = dict(
                error.feed_status
            )

        logging.warning(
            "Collector failed: %s (%s)",
            source,
            type(error).__name__
        )

    else:

        if source == "news":

            feed_status = {
                name: "fresh"
                for name in FEEDS
            }

        try:

            save_cache(source, data)

        except (OSError, ValueError, BudgetExhausted):

            logging.warning(
                "Unable to persist cache: %s",
                source
            )

        logging.info(
            "Collector successful: %s",
            source
        )

        return (

            data,

            True,

            build_details(
                "fresh",
                utc_now(),
                0
            )
        )

    # The live collector failed.
    # Try the previous validated dataset.

    cached = load_cache(source)

    if cached is not None:

        try:

            data = validator(
                cached["data"]
            )
            if source == "nvd":
                data = publication_window(data)

        except COLLECTION_ERRORS:

            logging.warning(
                "Cached dataset rejected: %s",
                source
            )

        else:

            logging.warning(
                "Using last known good data: %s",
                source
            )

            return (

                data,

                False,

                build_details(
                    "cached",
                    cached["cached_at"],
                    cached["age_seconds"]
                )
            )

    logging.error(
        "Source unavailable without usable cache: %s",
        source
    )

    return (

        [],

        False,

        build_details("unavailable")
    )





def reset_kev(cves):

    for cve in cves:

        cve["kev"] = None

        cve["vendor"] = ""

        cve["product"] = ""

        for field in (
            "kev_date_added",
            "required_action",
            "kev_due_date",
            "ransomware_use"
        ):

            cve.pop(field, None)

    return cves


def reset_epss(cves):

    for cve in cves:

        cve["epss"] = None

        cve["epss_percentile"] = None

    return cves


def collect_intelligence():
    with collection_budget():
        return _collect_intelligence()


def _collect_intelligence():

    # RSS and NVD are independent collectors.

    news, news_status, news_details = (
        collect_with_cache(
            "news",
            collect_news,
            validate_news
        )
    )

    cves, nvd_status, nvd_details = (
        collect_with_cache(
            "nvd",
            collect_cves,
            validate_cves
        )
    )

    if (

        news_details["status"] == "unavailable"

        and nvd_details["status"] == "unavailable"
    ):

        raise RuntimeError(
            "No usable primary intelligence datasets"
        )

    # Never modify cached source objects directly.
    # Remove any previous enrichment values.

    cves = deepcopy(cves)

    cves = reset_kev(cves)

    cves = reset_epss(cves)

    kev_status = False

    epss_status = False

    kev_details = source_info("unavailable")

    epss_details = source_info("unavailable")

    # CISA KEV enrichment

    if nvd_details["status"] != "unavailable":

        try:

            kev_attempt = utc_now()
            kev_details["attempted_at"] = kev_attempt
            check_budget()
            kev_catalog = collect_kev()

            if (
                not isinstance(kev_catalog, dict)
                or not kev_catalog
            ):

                raise ValueError("Invalid KEV catalog")

            candidate = enrich_with_kev(
                deepcopy(cves),
                kev_catalog
            )

            cves = validate_enrichment(
                candidate
            )
            check_budget()

            kev_status = True

            kev_details = source_info(
                "fresh",
                utc_now(),
                0
            )
            kev_details["attempted_at"] = kev_attempt

        except COLLECTION_ERRORS as error:

            logging.warning(
                "KEV collection failed: %s",
                type(error).__name__
            )

            cves = reset_kev(cves)

        # FIRST EPSS enrichment

        try:

            epss_attempt = utc_now()
            epss_details["attempted_at"] = epss_attempt

            check_budget()
            cve_ids = [
                cve["id"]
                for cve in cves
            ]

            epss_scores = collect_epss(
                cve_ids
            )

            if not isinstance(epss_scores, dict):

                raise ValueError("Invalid EPSS dataset")

            candidate = enrich_with_epss(
                deepcopy(cves),
                epss_scores
            )

            cves = validate_enrichment(
                candidate
            )
            check_budget()

            epss_status = True

            epss_details = source_info(
                "fresh",
                utc_now(),
                0
            )
            epss_details["attempted_at"] = epss_attempt
            if hasattr(epss_scores, "source_details"):
                epss_details = dict(epss_scores.source_details)

        except COLLECTION_ERRORS as error:

            logging.warning(
                "EPSS collection failed: %s",
                type(error).__name__
            )

            cves = reset_epss(cves)

    else:

        logging.warning(
            "Skipping enrichment: CVE dataset unavailable"
        )

    # Final validation before publication.

    validate_enrichment(cves)

    # Optional metadata runs last and cannot change core availability/metrics.
    advisory_records, advisory_details = collect_advisories()
    cves = attach_references(cves, advisory_records, advisory_details)

    sources = {

        "news": news_status,

        "nvd": nvd_status,

        "kev": kev_status,

        "epss": epss_status
    }

    collection_mode = (

        "normal"

        if all(sources.values()) and not epss_details.get("refresh_failed", False)

        else "degraded"
    )

    metadata = {

        "last_update": utc_now(),

        "test_mode": False,

        "version": VERSION,

        "collection_mode": collection_mode,

        "news_count": len(news),

        "cve_count": len(cves),

        "cve_days_back": DAYS_BACK,

        "critical_count": sum(

            cve["severity"] == "CRITICAL"

            for cve in cves
        ),

        "kev_count": (

            sum(

                cve["kev"] is True

                for cve in cves
            )

            if kev_status

            else None
        ),

        "epss_count": sum(

            cve["epss"] is not None

            for cve in cves
        ),

        "sources": sources,

        "source_details": {

            "news": news_details,

            "nvd": nvd_details,

            "kev": kev_details,

            "epss": epss_details
        },
        "advisory_sources": {
            "github-advisory": advisory_details,
            "exploit-db": {"integration": "search_and_nvd_links", "status": "unknown", "coverage": "unknown"},
            "osv": {"integration": "search_and_nvd_links", "status": "unknown", "coverage": "unknown"},
            "cve-program": {"integration": "record_link_only", "status": "unknown", "coverage": "unknown"},
            "vendor-advisories": {"integration": "nvd_links_only", "status": "unknown", "coverage": "bounded_nvd_references"}
        }
    }

    metadata["published_at"] = metadata["last_update"]
    for details in metadata["source_details"].values():
        if details["last_success"] is not None:
            details["age_seconds"] = max(0, int((
                datetime.fromisoformat(metadata["last_update"])
                - (dataset_time(details["dataset_date"]) if "dataset_date" in details
                   else datetime.fromisoformat(details["last_success"]))
            ).total_seconds()))
    for feed in news_details.get("feeds", {}).values():
        if feed["last_success"] is not None:
            feed["age_seconds"] = max(0, int((
                datetime.fromisoformat(metadata["last_update"])
                - datetime.fromisoformat(feed["last_success"])
            ).total_seconds()))

    return news, cves, metadata


def main():

    logging.info(
        "Starting 3ST CyberIntel"
    )

    news, cves, metadata = (
        collect_intelligence()
    )

    save_json(
        "news.json",
        news
    )

    save_json(
        "cves.json",
        cves
    )

    save_json(
        "metadata.json",
        metadata
    )

    logging.info(
        "Collection mode: %s",
        metadata["collection_mode"].upper()
    )

    logging.info(
        "CyberIntel update completed"
    )


if __name__ == "__main__":

    main()
