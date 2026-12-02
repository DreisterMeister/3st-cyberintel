
import logging

import feedparser
import requests

from datetime import datetime, timezone

from intelligence.api_retry import get_with_retry
from intelligence.runtime_budget import check_budget, limited_budget, BudgetExhausted
from intelligence.news_sources import (SOURCES, MAX_ARTICLES_PER_SOURCE, MAX_TOTAL_ARTICLES,
    MAX_TITLE, AI_NEWS_SOURCE_IDS, normalize_url, valid_provenance, article_order, validate_sources)
from collectors import news_cache
from intelligence.http_body import read_body


# Compatibility inventory for existing callers; collection uses reviewed IDs.
FEEDS = {config["name"]: config["url"] for config in SOURCES.values()}
HTTP_TIMEOUT = (2, 5)
NEWS_SECONDS = 60
SOURCE_SECONDS = 15
DOWNSTREAM_RESERVE = 180

MAX_FEED_BYTES = 8 * 1024 * 1024


class NewsCollectionError(RuntimeError):

    def __init__(self, feed_status):

        self.feed_status = dict(feed_status)

        successful = sum(
            status == "fresh"
            for status in feed_status.values()
        )

        super().__init__(
            f"Incomplete RSS collection: "
            f"{successful}/{len(feed_status)} sources"
        )


def valid_article_url(value):

    try:
        normalize_url(value)
        return True
    except ValueError:
        return False


def parse_article(entry, source):

    title = entry.get("title", "")

    link = entry.get("link", "")

    if not isinstance(title, str):

        return None

    if not isinstance(link, str):

        return None

    title = title.strip()[:MAX_TITLE]

    link = link.strip()

    if not title:

        return None

    if not valid_article_url(link):

        return None

    link = normalize_url(link)

    published = entry.get("published_parsed") or entry.get("updated_parsed")

    if published:

        try:

            published = datetime(
                *published[:6],
                tzinfo=timezone.utc
            )
            published = published.isoformat() if published <= news_cache.utc_now() else None

        except (
            ValueError,
            TypeError,
            OverflowError
        ):

            published = None

    else:

        published = None

    return {

        "title": title,

        "source": source,

        "url": link,

        "published": published,

        "summary": ""
    }


def collect_feed(source, url):

    logging.info(
        "Fetching RSS feed: %s",
        source
    )

    response = get_with_retry(

        url,

        timeout=HTTP_TIMEOUT,
        stream=True,
        allow_redirects=False,

        headers={
            "User-Agent": "3ST-CyberIntel/0.1.0",
            "Accept-Encoding": "identity"
        }
    )

    try:

        check_budget()
        response.raise_for_status()

        if response.status_code != 200:

            raise ValueError(
                "Unexpected RSS HTTP status"
            )

        feed = feedparser.parse(
            bytes(read_body(response, MAX_FEED_BYTES))
        )
        check_budget()

    finally:

        response.close()

    # Reject malformed or incomplete feed documents.

    if feed.get("bozo", False):

        raise ValueError(
            "Malformed RSS feed"
        )

    entries = feed.get("entries")

    if not isinstance(entries, list):

        raise ValueError(
            "Invalid RSS entries"
        )

    if not entries:

        raise ValueError(
            "Feed contains no entries"
        )

    articles = []

    seen_urls = set()

    for entry in entries[:MAX_ARTICLES_PER_SOURCE]:
        check_budget()

        if not isinstance(entry, dict):

            continue

        article = parse_article(
            entry,
            source
        )

        if article is None:

            continue

        if article["url"] in seen_urls:

            continue

        seen_urls.add(
            article["url"]
        )

        # Assign provenance from the reviewed request, never feed fields.
        for source_id, config in SOURCES.items():
            if source == config["name"] and url == config["url"]:
                article.update(source_id=source_id, language=config["language"])
                if not valid_provenance(article):
                    article = None
                break
        if article is not None:
            articles.append(article)

    if not articles:

        raise ValueError(
            "Feed contains no usable articles"
        )

    return articles


class NewsResult(list):
    def __init__(self, articles, details):
        super().__init__(articles)
        self.source_details = details


def collect_news():
    validate_sources()
    articles = []
    feeds = {}
    attempted_at = news_cache.utc_now().isoformat()
    # Each source receives the same allowance; a parent cap/reserve limits total
    # RSS cost. Cache reads remain bounded and usable after a deadline expires.
    try:
        with limited_budget(NEWS_SECONDS, reserve=DOWNSTREAM_RESERVE) as phase:
            _collect_sources(articles, feeds, phase)
    except BudgetExhausted:
        _collect_sources(articles, feeds, None)
    articles.sort(key=article_order)
    # A new publisher cannot replace an original AI candidate by linking the
    # same URL, even if a future reviewed registry allows overlapping hosts.
    by_url = {}
    for article in articles:
        previous = by_url.get(article["url"])
        if previous is None or (previous["source_id"] not in AI_NEWS_SOURCE_IDS
                                and article["source_id"] in AI_NEWS_SOURCE_IDS):
            by_url[article["url"]] = article
    deduplicated = sorted(by_url.values(), key=article_order)
    available = [d for d in feeds.values() if d["available"]]
    complete = len(available) == len(SOURCES)
    fresh = all(d["status"] == "fresh" for d in feeds.values())
    successes = [d["last_success"] for d in available]
    status = ("cached" if any(d["cache_used"] for d in available) else "fresh") if available else "unavailable"
    details = {"status": status, "available": bool(available), "cache_used": any(
        d["cache_used"] for d in available), "last_success": min(successes, key=news_cache.timestamp) if successes else None,
        "age_seconds": max((d["age_seconds"] for d in available), default=None),
        "attempted_at": attempted_at, "complete_coverage": complete,
        "fresh_coverage": fresh, "available_source_count": len(available),
        "configured_source_count": len(SOURCES), "feeds": feeds,
        "feed_status": {d["name"]: d["status"] for d in feeds.values()}}
    logging.info("News coverage: %d/%d available; all fresh: %s", len(available), len(SOURCES), fresh)
    return NewsResult(deduplicated[:MAX_TOTAL_ARTICLES], details)


def _collect_sources(articles, feeds, phase):
    for source_id, config in SOURCES.items():
        if source_id in feeds:
            continue
        details = {"source_id": source_id, "name": config["name"], "language": config["language"],
            "status": "unavailable", "available": False, "cache_used": False,
            "last_success": None, "age_seconds": None, "attempted_at": None,
            "attempt_status": "skipped_budget", "failure_category": "budget",
            "article_count": 0, "cache_persisted": False}
        data = None
        try:
            if phase is None:
                raise BudgetExhausted("RSS allowance exhausted")
            phase.check(sum(HTTP_TIMEOUT))
            details["attempted_at"] = news_cache.utc_now().isoformat()
            details["attempt_status"] = "attempted"
            with limited_budget(SOURCE_SECONDS):
                data = news_cache.validate_articles(collect_feed(config["name"], config["url"]), source_id)
                check_budget()
                success = news_cache.utc_now().isoformat()
                details.update(status="fresh", available=True, last_success=success, age_seconds=0,
                               attempt_status="success", failure_category=None)
                try:
                    news_cache.save(source_id, data, success)
                    details["cache_persisted"] = True
                except (OSError, ValueError, BudgetExhausted):
                    logging.warning("News cache persistence failed: %s", source_id)
        except (requests.RequestException, OSError, ValueError, TypeError, OverflowError, BudgetExhausted) as error:
            data = None
            details["failure_category"] = ("budget" if isinstance(error, BudgetExhausted) else
                "transport" if isinstance(error, requests.RequestException) else "validation")
            if details["attempted_at"] is not None:
                details["attempt_status"] = "failed"
            stored = news_cache.load(source_id)
            if stored is not None:
                data = stored["data"]
                details.update(status="cached", available=True, cache_used=True,
                    last_success=stored["cached_at"], age_seconds=stored["age_seconds"])
            logging.warning("News source %s: %s (%s)", source_id, details["status"], details["failure_category"])
        if data:
            details["article_count"] = len(data)
            articles.extend(data)
        feeds[source_id] = details
