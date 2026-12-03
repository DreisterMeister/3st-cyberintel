"""Independent news LKG envelopes; aggregate v1 caches are deliberately not migrated."""
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from email.utils import parsedate_to_datetime

from collectors import cache
from intelligence.news_sources import SOURCES, MAX_ARTICLES_PER_SOURCE, MAX_TITLE, timestamp, valid_provenance, normalize_url
from intelligence.runtime_budget import check_budget
from intelligence.news_titles import normalize_article_title, TITLE_NORMALIZATION

MAX_BYTES = 1024 * 1024
MAX_AGE = 48 * 60 * 60


def utc_now():
    return datetime.now(timezone.utc)


def path_for(source_id):
    if source_id not in SOURCES:
        raise ValueError("Unknown news source")
    return cache.CACHE_DIR / f"news-v2-{source_id}.json"


def validate_articles(data, source_id):
    if not isinstance(data, list) or not 1 <= len(data) <= MAX_ARTICLES_PER_SOURCE:
        raise ValueError("Invalid source snapshot size")
    seen = set()
    for article in data:
        required = {"source_id", "source", "language", "title", "url", "published", "summary"}
        if (not isinstance(article, dict) or not required <= set(article) or
                set(article) - required - {"category", "title_normalization"} or
                "title_normalization" in article and article["title_normalization"] != TITLE_NORMALIZATION or
                article.get("source_id") != source_id or not valid_provenance(article) or
                not isinstance(article.get("title"), str) or not article["title"].strip() or
                len(article["title"]) > MAX_TITLE or article.get("summary") != ""):
            raise ValueError("Invalid source article")
        url = normalize_url(article["url"])
        if url != article["url"] or url in seen:
            raise ValueError("Noncanonical or duplicate source URL")
        seen.add(url)
        if article["published"] is not None and timestamp(article["published"]) > utc_now():
            raise ValueError("Future source article")
    return data


def load(source_id):
    path = path_for(source_id)
    try:
        with path.open("rb") as file:
            content = file.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise ValueError("News cache byte limit")
        payload = json.loads(content, object_pairs_hook=cache.unique_fields,
                             parse_constant=cache.reject_constant, parse_float=cache.finite_float)
        if (not isinstance(payload, dict) or set(payload) !=
                {"schema_version", "source_id", "endpoint", "cached_at", "data"} or
                type(payload["schema_version"]) is not int or payload["schema_version"] != 2 or
                payload["source_id"] != source_id or payload["endpoint"] != SOURCES[source_id]["url"]):
            raise ValueError("News cache identity mismatch")
        age = (utc_now() - timestamp(payload["cached_at"])).total_seconds()
        if not 0 <= age <= MAX_AGE:
            raise ValueError("News cache expired or future dated")
        original = validate_articles(payload["data"], source_id)
        normalized = [normalize_article_title(article) for article in original]
        return {"data": validate_articles(normalized, source_id),
                "cached_at": payload["cached_at"], "age_seconds": int(age)}
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return None


def save(source_id, data, collected_at):
    path = path_for(source_id)
    validate_articles(data, source_id)
    age = (utc_now() - timestamp(collected_at)).total_seconds()
    if not 0 <= age <= MAX_AGE:
        raise ValueError("Invalid news success time")
    payload = {"schema_version": 2, "source_id": source_id,
               "endpoint": SOURCES[source_id]["url"], "cached_at": collected_at, "data": data}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            size = 0
            for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(payload):
                check_budget()
                encoded = chunk.encode("utf-8")
                size += len(encoded)
                if size > MAX_BYTES:
                    raise ValueError("News cache byte limit")
                file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        check_budget()
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def validator(value, kind):
    """Only bounded printable HTTP validators may be sent back to a fixed host."""
    if value is None:
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= 256 or any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise ValueError("Invalid feed validator")
    if kind == "etag":
        import re
        if not re.fullmatch(r'(?:W/)?"[\x21\x23-\x7e]*"', value):
            raise ValueError("Invalid feed ETag")
    else:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            raise ValueError("Invalid Last-Modified")
    return value


def control_path(source_id):
    path_for(source_id)  # Same closed source identity boundary as LKG.
    return cache.CACHE_DIR / f"news-http-v1-{source_id}.json"


def validate_control(value, source_id):
    required = {"schema_version", "source_id", "endpoint", "last_attempt", "next_check", "etag", "last_modified", "blocked", "last_result", "poll_seconds"}
    if not isinstance(value, dict) or set(value) != required or type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["source_id"] != source_id or value["endpoint"] != SOURCES[source_id]["url"] or type(value["blocked"]) is not bool:
        raise ValueError("Invalid feed control identity")
    if value["last_result"] not in ("pending", "success", "not_modified", "failed"):
        raise ValueError("Invalid feed attempt outcome")
    if type(value["poll_seconds"]) is not int or not SOURCES[source_id]["refresh_seconds"] <= value["poll_seconds"] <= 604800:
        raise ValueError("Invalid persisted feed interval")
    last, next_check = timestamp(value["last_attempt"]), timestamp(value["next_check"])
    if (utc_now()-last).total_seconds() < 0 or not value["poll_seconds"] <= (next_check-last).total_seconds() <= 604800:
        raise ValueError("Invalid feed scheduling time")
    validator(value["etag"], "etag")
    validator(value["last_modified"], "last_modified")
    return value


def load_control(source_id):
    try:
        with control_path(source_id).open("rb") as file:
            raw = file.read(4097)
        if len(raw) > 4096:
            return None
        return validate_control(json.loads(raw, object_pairs_hook=cache.unique_fields,
            parse_constant=cache.reject_constant), source_id)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return None


def save_control(source_id, value):
    path = control_path(source_id)
    validate_control(value, source_id)
    raw = json.dumps(value, ensure_ascii=True, allow_nan=False).encode("utf-8")
    if len(raw) > 4096:
        raise ValueError("Feed control size")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
