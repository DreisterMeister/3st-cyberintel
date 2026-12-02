"""Independent news LKG envelopes; aggregate v1 caches are deliberately not migrated."""
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from collectors import cache
from intelligence.news_sources import SOURCES, MAX_ARTICLES_PER_SOURCE, MAX_TITLE, timestamp, valid_provenance, normalize_url
from intelligence.runtime_budget import check_budget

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
        if (not isinstance(article, dict) or
                set(article) != {"source_id", "source", "language", "title", "url", "published", "summary"} or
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
        return {"data": validate_articles(payload["data"], source_id),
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
