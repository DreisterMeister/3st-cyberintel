"""Optional bounded public GitHub advisory window, after all core collectors."""
import json
import logging
import re
from copy import deepcopy
from datetime import datetime, timedelta, timezone, date
from urllib.parse import urlsplit, parse_qsl

import requests
from collectors import cache
from intelligence.api_retry import get_with_retry
from intelligence.http_body import read_body
from intelligence.news_sources import timestamp
from intelligence.runtime_budget import check_budget, limited_budget, BudgetExhausted
from intelligence.vulnerability_references import GITHUB_API, GHSA, MAX_PACKAGES, text, valid_cve, validate_reference

SOURCE = "github-advisories"
REFRESH_SECONDS = 6 * 3600
MAX_SECONDS = 30
HTTP_TIMEOUT = (2, 5)
MAX_PAGE_BYTES = 4 * 1024 * 1024
MAX_CACHE_BYTES = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES = MAX_CACHE_BYTES - 4096
PAGE_SIZE = 100
MAX_PAGES = 3
ERRORS = (requests.RequestException, OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, BudgetExhausted)


def utc_now():
    return datetime.now(timezone.utc)


def normalize_advisory(record):
    now = utc_now()
    if not isinstance(record, dict) or record.get("type") != "reviewed" or "withdrawn_at" not in record:
        raise ValueError("Unreviewed advisory")
    identifier = record.get("ghsa_id")
    if not isinstance(identifier, str) or not GHSA.fullmatch(identifier):
        raise ValueError("Invalid GHSA ID")
    aliases = record.get("identifiers")
    if not isinstance(aliases, list) or len(aliases) > 16:
        raise ValueError("Invalid advisory identifiers")
    cves, ghsa_seen = set(), False
    for alias in aliases:
        if not isinstance(alias, dict):
            raise ValueError("Invalid alias")
        if alias.get("type") == "CVE":
            if not valid_cve(alias.get("value")):
                raise ValueError("Invalid CVE alias")
            cves.add(alias["value"])
        elif alias.get("type") == "GHSA":
            if alias.get("value") != identifier:
                raise ValueError("GHSA mismatch")
            ghsa_seen = True
    if not ghsa_seen or (record.get("cve_id") is not None and record["cve_id"] not in cves):
        raise ValueError("Unproven advisory association")
    reviewed = record.get("github_reviewed_at")
    if timestamp(reviewed) > now:
        raise ValueError("Invalid review date")
    packages = record.get("vulnerabilities")
    if not isinstance(packages, list) or len(packages) > MAX_PACKAGES:
        raise ValueError("Package limit exceeded")
    normalized = []
    for item in packages:
        if not isinstance(item, dict) or not isinstance(item.get("package"), dict):
            raise ValueError("Invalid package record")
        normalized.append({"ecosystem": item["package"].get("ecosystem"), "name": item["package"].get("name"),
            "affected_range": item.get("vulnerable_version_range"), "fixed_version": item.get("first_patched_version")})
    withdrawn = record.get("withdrawn_at")
    ref = {"provider": "github-advisory", "id": identifier, "reference_type": "security_advisory",
        "cve_ids": sorted(cves), "title": text(record.get("summary"), 300), "url": record.get("html_url"),
        "published": record.get("published_at"), "modified": record.get("updated_at"), "withdrawn_at": withdrawn,
        "status": "withdrawn" if withdrawn is not None else "active",
        "provenance": {"source": GITHUB_API, "license": "CC-BY-4.0", "normalized": True},
        "packages": normalized, "provider_severity": record.get("severity")}
    return validate_reference(ref, now)


def next_cursor(header, expected):
    if not header:
        return None
    if not isinstance(header, str) or len(header) > 4096:
        raise ValueError("Invalid pagination header")
    found = None
    for part in header.split(","):
        match = re.fullmatch(r'\s*<([^>]+)>;\s*rel="(next|prev|first|last)"\s*', part)
        if not match:
            raise ValueError("Malformed pagination")
        if match[2] != "next":
            continue
        p = urlsplit(match[1])
        pairs = parse_qsl(p.query, keep_blank_values=True, max_num_fields=10)
        params = dict(pairs)
        cursor = params.pop("after", None)
        if (found is not None or p.scheme != "https" or p.netloc != "api.github.com" or
                p.path != "/advisories" or p.fragment or len(pairs) != len(dict(pairs)) or
                params != {k: str(v) for k, v in expected.items()} or not isinstance(cursor, str) or
                not re.fullmatch(r"[A-Za-z0-9_+=/-]{1,256}", cursor)):
            raise ValueError("Untrusted pagination destination")
        found = cursor
    return found


def validate_snapshot(data):
    if not isinstance(data, list) or len(data) != 1:
        raise ValueError("Invalid advisory snapshot")
    snapshot = data[0]
    if not isinstance(snapshot, dict) or set(snapshot) != {"window_start", "window_end", "records"}:
        raise ValueError("Invalid advisory window")
    start, end = date.fromisoformat(snapshot["window_start"]), date.fromisoformat(snapshot["window_end"])
    if not utc_now().date() - timedelta(days=2) <= end <= utc_now().date() or end - start != timedelta(days=1):
        raise ValueError("Invalid advisory window dates")
    records = snapshot["records"]
    if not isinstance(records, list) or len(records) > MAX_PAGES * PAGE_SIZE:
        raise ValueError("Advisory record limit")
    seen = set()
    for ref in records:
        validate_reference(ref, utc_now())
        if (ref["provenance"]["source"] != GITHUB_API or ref["id"] in seen or
                not start <= timestamp(ref["modified"]).date() <= end):
            raise ValueError("Advisory scope or duplicate mismatch")
        seen.add(ref["id"])
    encoded_size = 0
    for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(snapshot):
        encoded_size += len(chunk.encode("utf-8"))
        if encoded_size > MAX_SNAPSHOT_BYTES:
            raise ValueError("Normalized advisory snapshot byte limit")
    return snapshot


def fetch_snapshot():
    end = utc_now().date()
    start = end - timedelta(days=1)
    base = {"type": "reviewed", "modified": f"{start.isoformat()}..{end.isoformat()}",
            "per_page": PAGE_SIZE, "sort": "updated", "direction": "desc"}
    records, cursor, cursors = [], None, set()
    for _ in range(MAX_PAGES):
        params = dict(base)
        if cursor is not None:
            params["after"] = cursor
        response = get_with_retry(GITHUB_API, params=params, timeout=HTTP_TIMEOUT, stream=True,
            allow_redirects=False, headers={"Accept": "application/vnd.github+json", "Accept-Encoding": "identity",
                "X-GitHub-Api-Version": "2026-03-10", "User-Agent": "3ST-CyberIntel/0.1.0"})
        try:
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError("Unexpected advisory response")
            raw = json.loads(read_body(response, MAX_PAGE_BYTES), object_pairs_hook=cache.unique_fields,
                parse_constant=cache.reject_constant, parse_float=cache.finite_float)
            if not isinstance(raw, list) or len(raw) > PAGE_SIZE:
                raise ValueError("Invalid advisory page")
            for record in raw:
                check_budget()
                records.append(normalize_advisory(record))
            cursor = next_cursor(response.headers.get("Link"), base)
        finally:
            response.close()
        check_budget()
        if cursor is None:
            return validate_snapshot([{"window_start": start.isoformat(), "window_end": end.isoformat(), "records": records}])
        if not raw or cursor in cursors:
            raise ValueError("Non-progressing advisory pagination")
        cursors.add(cursor)
    raise ValueError("Advisory window exceeds page cap")


def source_info(status="unavailable", **updates):
    details = {"provider": "github-advisory", "integration": "metadata", "status": status,
        "available": status in ("fresh", "cached"), "cache_used": status == "cached",
        "last_success": None, "age_seconds": None, "attempted_at": None,
        "attempt_status": "skipped_budget", "refresh_failed": False, "coverage": "unknown",
        "window_start": None, "window_end": None}
    details.update(updates)
    return details


def collect_advisories():
    stored = cache.load_cache(SOURCE, max_bytes=MAX_CACHE_BYTES)
    snapshot = None
    if stored is not None:
        try:
            snapshot = validate_snapshot(stored["data"])
        except ERRORS:
            stored = None
    if snapshot is not None and stored["age_seconds"] < REFRESH_SECONDS:
        return deepcopy(snapshot["records"]), source_info("cached", last_success=stored["cached_at"],
            age_seconds=stored["age_seconds"], attempt_status="not_due", coverage="modified_window",
            window_start=snapshot["window_start"], window_end=snapshot["window_end"])
    attempted = None
    try:
        with limited_budget(MAX_SECONDS):
            check_budget(sum(HTTP_TIMEOUT))
            attempted = utc_now().isoformat()
            snapshot = fetch_snapshot()
            success = utc_now().isoformat()
            try:
                cache.save_cache(SOURCE, [snapshot], max_bytes=MAX_CACHE_BYTES)
            except (OSError, ValueError, BudgetExhausted):
                logging.warning("Unable to persist advisory LKG")
            return deepcopy(snapshot["records"]), source_info("fresh", last_success=success, age_seconds=0,
                attempted_at=attempted, attempt_status="success", coverage="modified_window",
                window_start=snapshot["window_start"], window_end=snapshot["window_end"])
    except ERRORS as error:
        logging.warning("Optional advisory collection failed (%s)", type(error).__name__)
    details = source_info(attempted_at=attempted, attempt_status="failed" if attempted else "skipped_budget", refresh_failed=attempted is not None)
    if stored is not None:
        try:
            age = (utc_now() - timestamp(stored["cached_at"])).total_seconds()
            if not 0 <= age <= cache.MAX_CACHE_AGE_SECONDS:
                raise ValueError("Advisory LKG expired during refresh")
            snapshot = validate_snapshot(stored["data"])
        except ERRORS:
            return [], details
        details.update(status="cached", available=True, cache_used=True, last_success=stored["cached_at"],
            age_seconds=int(age), coverage="modified_window",
            window_start=snapshot["window_start"], window_end=snapshot["window_end"])
        return deepcopy(snapshot["records"]), details
    return [], details
