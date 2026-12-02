"""Bounded full-source EPSS Last-Known-Good cache (no public download endpoint)."""
import csv
import hashlib
import json
import logging
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

from collectors import epss
from intelligence.runtime_budget import BudgetExhausted, check_budget

CACHE_PATH = Path(__file__).resolve().parent.parent / ".epss-cache" / "dataset.bin"
SCHEMA_VERSION = 1
MAX_HEADER_BYTES = 4096
REFRESH_INTERVAL = timedelta(hours=6)
MAX_DATA_AGE = timedelta(hours=48)
DATA_ERRORS = (OSError, ValueError, EOFError, csv.Error)
REFRESH_ERRORS = DATA_ERRORS + (requests.RequestException, BudgetExhausted)


def utc_now():
    return datetime.now(timezone.utc)


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Missing EPSS timestamp")
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("Missing EPSS timestamp timezone")
    try:
        return result.astimezone(timezone.utc)
    except OverflowError as error:
        raise ValueError("EPSS timestamp outside supported UTC range") from error


def dataset_time(value):
    # FIRST date-only metadata denotes the UTC calendar day, conservatively
    # measured from midnight. No extra 24-hour grace period is added.
    if isinstance(value, str) and len(value) == 10:
        return timestamp(value + "T00:00:00+00:00")
    return timestamp(value)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate EPSS cache metadata field")
        result[key] = value
    return result


def validate_content(content, requested_ids, now):
    check_budget()
    if not 0 < len(content) <= epss.MAX_COMPRESSED_BYTES:
        raise ValueError("EPSS compressed cache limit exceeded")
    metadata = {}
    scores = epss.parse_dataset(content, requested_ids, metadata)
    source_date = metadata.get("score_date")
    source_time = dataset_time(source_date)
    if not timedelta(0) <= now - source_time <= MAX_DATA_AGE:
        raise ValueError("EPSS dataset future-dated or expired")
    check_budget()
    return scores, source_date


def load_cache(path, requested_ids, now):
    check_budget()
    with path.open("rb") as handle:
        header = handle.readline(MAX_HEADER_BYTES + 1)
        if len(header) > MAX_HEADER_BYTES or not header.endswith(b"\n"):
            raise ValueError("Invalid EPSS cache header")
        info = json.loads(header, object_pairs_hook=unique_fields)
        if (not isinstance(info, dict) or type(info.get("schema_version")) is not int
                or info["schema_version"] != SCHEMA_VERSION
                or info.get("source") != epss.EPSS_URL):
            raise ValueError("Invalid EPSS cache schema/source")
        validated = timestamp(info.get("validated_at"))
        if validated > now:
            raise ValueError("Future EPSS validation timestamp")
        content = handle.read(epss.MAX_COMPRESSED_BYTES + 1)
    scores, source_date = validate_content(content, requested_ids, now)
    if (source_date != info.get("dataset_date") or dataset_time(source_date) > validated
            or hashlib.sha256(content).hexdigest() != info.get("sha256")):
        raise ValueError("EPSS cache integrity mismatch")
    return scores, info


def save_cache(path, content, info):
    """Only called with fully validated data; interruptions keep the old file."""
    check_budget()
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (json.dumps(info, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(header) > MAX_HEADER_BYTES:
        raise ValueError("EPSS cache header limit exceeded")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(header)
            for offset in range(0, len(content), 64 * 1024):
                check_budget()
                handle.write(content[offset:offset + 64 * 1024])
            handle.flush()
            os.fsync(handle.fileno())
        check_budget()
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


class EPSSResult(dict):
    """Retain the existing score-map API while passing source provenance."""

    def __init__(self, scores, info, now, *, cached, refresh_failed, attempted_at):
        super().__init__(scores)
        self.source_details = {
            "status": "cached" if cached else "fresh",
            "last_success": info["validated_at"],
            "last_validated_at": info["validated_at"],
            "dataset_date": info["dataset_date"],
            "age_seconds": int((now - dataset_time(info["dataset_date"])).total_seconds()),
            "attempted_at": attempted_at.isoformat(),
            "reused_at": now.isoformat() if cached else None,
            "available": True,
            "cache_used": cached,
            "refresh_failed": refresh_failed,
            "refresh_interval_seconds": int(REFRESH_INTERVAL.total_seconds()),
            "max_data_age_seconds": int(MAX_DATA_AGE.total_seconds()),
        }


def collect_epss(cve_ids):
    if isinstance(cve_ids, (str, bytes)):
        raise ValueError("Expected EPSS CVE identifiers")
    requested_ids = set(cve_ids)
    if any(not isinstance(value, str) or not epss.CVE_PATTERN.fullmatch(value)
           for value in requested_ids):
        raise ValueError("Invalid requested EPSS CVE identifier")
    attempted_at = utc_now()
    previous = None
    try:
        previous = load_cache(CACHE_PATH, requested_ids, attempted_at)
    except DATA_ERRORS as error:
        logging.info("EPSS cache unavailable: %s", type(error).__name__)
    now = utc_now()
    if previous and now - dataset_time(previous[1]["dataset_date"]) > MAX_DATA_AGE:
        previous = None
    if previous and now - timestamp(previous[1]["validated_at"]) < REFRESH_INTERVAL:
        return EPSSResult(*previous, now, cached=True,
                          refresh_failed=False, attempted_at=attempted_at)
    try:
        content = epss.download_dataset()
        now = utc_now()
        scores, source_date = validate_content(content, requested_ids, now)
        now = utc_now()
        if not timedelta(0) <= now - dataset_time(source_date) <= MAX_DATA_AGE:
            raise ValueError("EPSS dataset expired during validation")
        if previous and dataset_time(source_date) < dataset_time(previous[1]["dataset_date"]):
            raise ValueError("EPSS source would downgrade validated dataset")
        info = {"schema_version": SCHEMA_VERSION, "source": epss.EPSS_URL,
                "dataset_date": source_date, "validated_at": now.isoformat(),
                "sha256": hashlib.sha256(content).hexdigest()}
        # A persistence I/O failure need not discard a fully validated live
        # dataset. Budget exhaustion still rejects it before publication.
        try:
            save_cache(CACHE_PATH, content, info)
        except OSError as error:
            logging.warning("EPSS cache persistence failed: %s", type(error).__name__)
        check_budget()
        return EPSSResult(scores, info, now, cached=False,
                          refresh_failed=False, attempted_at=attempted_at)
    except REFRESH_ERRORS as error:
        logging.warning("EPSS refresh failed: %s", type(error).__name__)
        now = utc_now()
        if previous and timedelta(0) <= now - dataset_time(previous[1]["dataset_date"]) <= MAX_DATA_AGE:
            check_budget()
            return EPSSResult(*previous, now, cached=True,
                              refresh_failed=True, attempted_at=attempted_at)
        raise
