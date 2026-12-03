"""Bounded source-local syndication; no article/attachment requests or AI calls."""
import logging
import math
import re
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree
import feedparser
import requests
from intelligence.runtime_budget import check_budget, limited_budget, BudgetExhausted
from intelligence.news_sources import (SOURCES, DEFERRED, MAX_ARTICLES_PER_SOURCE, MAX_TOTAL_ARTICLES,
    MAX_TITLE, AI_NEWS_SOURCE_IDS, normalize_url, valid_provenance, article_order, validate_sources, timestamp)
from collectors import news_cache
from intelligence.http_body import read_body
from intelligence.news_titles import normalize_article_title

# Legacy patch point, now ONE attempt. Polling retries occur only on later runs.
get_with_retry = requests.get
FEEDS = {c["name"]: c["url"] for c in SOURCES.values()}
HTTP_TIMEOUT = (1, 3)
NEWS_SECONDS = 60
SOURCE_SECONDS = 5
DOWNSTREAM_RESERVE = 180
MAX_FEED_BYTES = 2 * 1024 * 1024


class NewsCollectionError(RuntimeError):
    def __init__(self, feed_status):
        self.feed_status = dict(feed_status)
        super().__init__("Incomplete RSS collection")


class FeedFailure(ValueError):
    def __init__(self, retry_after=None):
        self.retry_after = retry_after
        super().__init__("Unusable feed response")


class FeedResult(list):
    def __init__(self, data=(), *, not_modified=False, headers=None, ttl=None):
        super().__init__(data)
        self.not_modified, self.ttl = not_modified, ttl
        self.validators = {}
        for key, header in (("etag", "ETag"), ("last_modified", "Last-Modified")):
            try:
                self.validators[key] = news_cache.validator((headers or {}).get(header), key)
            except (ValueError, TypeError, OverflowError):
                self.validators[key] = None


def valid_article_url(value):
    try:
        normalize_url(value)
        return True
    except ValueError:
        return False


def parse_article(entry, source):
    title, link = entry.get("title", ""), entry.get("link", "")
    if not isinstance(title, str) or not isinstance(link, str):
        return None
    title, link = title.strip(), link.strip()
    if not title or len(title) > MAX_TITLE or not valid_article_url(link):
        return None
    # Never truncate/translate a headline or mistake an update for publication.
    published = entry.get("published_parsed")
    if published:
        try:
            date = datetime(*published[:6], tzinfo=timezone.utc)
            published = date.isoformat() if date <= news_cache.utc_now() else None
        except (ValueError, TypeError, OverflowError):
            published = None
    else:
        published = None
    article = normalize_article_title({"title": title, "source": source, "url": normalize_url(link), "published": published, "summary": ""})
    return article if article["title"].strip() else None


def validate_xml(raw):
    if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)", raw.replace(b"\x00", b""), re.I):
        raise ValueError("Unsafe XML declaration")
    parser = ElementTree.XMLPullParser(events=("start", "end"))
    depth = count = 0
    try:
        for start in range(0, len(raw), 16384):
            check_budget()
            parser.feed(raw[start:start+16384])
            for event, element in parser.read_events():
                if event == "start":
                    depth += 1
                    count += 1
                    if depth > 24 or count > 20000:
                        raise ValueError("Feed XML complexity")
                else:
                    depth -= 1
                    element.clear()
        parser.close()
    except ElementTree.ParseError:
        raise ValueError("Malformed XML") from None


def collect_feed(source, url, *, conditional=None):
    headers = {"User-Agent": "3ST-CyberIntel/0.1.0", "Accept-Encoding": "identity"}
    if conditional:
        for key, header in (("etag", "If-None-Match"), ("last_modified", "If-Modified-Since")):
            value = news_cache.validator(conditional.get(key), key)
            if value:
                headers[header] = value
    response = get_with_retry(url, timeout=HTTP_TIMEOUT, stream=True, allow_redirects=False, headers=headers)
    try:
        check_budget()
        if response.status_code == 304:
            if not any(k in headers for k in ("If-None-Match", "If-Modified-Since")):
                raise ValueError("Unsolicited feed 304")
            return FeedResult(not_modified=True, headers=response.headers)
        if response.status_code in (429, 503):
            raise FeedFailure(response.headers.get("Retry-After"))
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("Unexpected feed HTTP status")
        raw = bytes(read_body(response, MAX_FEED_BYTES))
        validate_xml(raw)
        feed = feedparser.parse(raw)
        check_budget()
        if feed.get("bozo", False) or not isinstance(feed.get("entries"), list) or not feed["entries"]:
            raise ValueError("Malformed or empty feed")
        articles, seen = [], set()
        for entry in feed["entries"][:1000]:
            check_budget()
            if not isinstance(entry, dict):
                continue
            article = parse_article(entry, source)
            if article is None or article["url"] in seen:
                continue
            for source_id, config in SOURCES.items():
                if source == config["name"] and url == config["url"]:
                    article.update(source_id=source_id, language=config["language"], category=config["category"])
                    if not valid_provenance(article):
                        article = None
                    break
            if article is not None:
                seen.add(article["url"])
                articles.append(article)
            if len(articles) >= MAX_ARTICLES_PER_SOURCE:
                break
        if not articles:
            raise ValueError("Feed contains no usable articles")
        articles.sort(key=article_order)
        return FeedResult(articles, headers=response.headers, ttl=feed.get("feed", {}).get("ttl"))
    finally:
        response.close()


class NewsResult(list):
    def __init__(self, articles, details):
        super().__init__(articles)
        self.source_details = details


def next_control(source_id, previous, *, delay=None, blocked=False, validators=None, outcome="failed", poll_seconds=None):
    now = news_cache.utc_now()
    floor = poll_seconds if poll_seconds is not None else (previous or {}).get("poll_seconds", SOURCES[source_id]["refresh_seconds"])
    value = {"schema_version": 1, "source_id": source_id, "endpoint": SOURCES[source_id]["url"],
             "last_attempt": now.isoformat(), "next_check": (now+timedelta(seconds=max(delay or floor, floor))).isoformat(),
             "etag": (previous or {}).get("etag"), "last_modified": (previous or {}).get("last_modified"), "blocked": blocked,
             "last_result": outcome, "poll_seconds": floor}
    if validators:
        value.update(validators)
    return value


def retry_delay(value, minimum):
    if value is None:
        return max(minimum, 3600), False
    try:
        if not isinstance(value, str) or len(value) > 128:
            raise ValueError()
        if re.fullmatch(r"[0-9]+", value):
            delay = int(value)
        else:
            date = parsedate_to_datetime(value)
            if date.tzinfo is None:
                raise ValueError()
            delay = max(0, (date-news_cache.utc_now()).total_seconds())
        if not math.isfinite(delay) or delay > 604800:
            raise ValueError()
        return max(minimum, delay), False
    except (ValueError, TypeError, OverflowError):
        return minimum, True  # Never silently shorten an invalid/long backoff.


def _persist_control(source_id, value):
    try:
        news_cache.save_control(source_id, value)
        return True
    except (OSError, ValueError):
        logging.warning("News scheduling state persistence failed: %s", source_id)
        return False


def _collect_sources(articles, feeds, phase):
    controls = {i: news_cache.load_control(i) for i in SOURCES}
    ids = list(SOURCES)
    offset = int(news_cache.utc_now().timestamp() // 1800) % len(ids)
    rank = {i: n for n, i in enumerate(ids[offset:]+ids[:offset])}
    # Persisted oldest actual attempt first; rotate cold-cache ties by UTC slot.
    ids.sort(key=lambda i: (timestamp(controls[i]["last_attempt"]).timestamp() if controls[i] else float("-inf"), rank[i]))
    for source_id in ids:
        if source_id in feeds:
            continue
        config, control, stored = SOURCES[source_id], controls[source_id], news_cache.load(source_id)
        details = {"source_id": source_id, "name": config["name"], "language": config["language"], "category": config["category"],
            "status": "unavailable", "available": False, "cache_used": False, "last_success": None,
            "age_seconds": None, "attempted_at": None, "attempt_status": "skipped_budget", "failure_category": "budget",
            "last_attempt": control["last_attempt"] if control else None,
            "last_attempt_status": control["last_result"] if control else "unknown",
            "article_count": 0, "cache_persisted": False, "refresh_seconds": config["refresh_seconds"]}
        data = None
        try:
            if phase is None:
                raise BudgetExhausted("RSS allowance exhausted")
            if control and (control["blocked"] or timestamp(control["next_check"]) > news_cache.utc_now()):
                details.update(attempt_status="provider_backoff" if control["blocked"] else "not_due", failure_category=None)
            elif stored and not control and stored["age_seconds"] < config["refresh_seconds"]:
                details.update(attempt_status="not_due", failure_category=None)
            else:
                phase.check(sum(HTTP_TIMEOUT))
                details.update(attempted_at=news_cache.utc_now().isoformat(), attempt_status="attempted")
                details["last_attempt"] = details["attempted_at"]
                details["last_attempt_status"] = "pending"
                # Reserve a fail-closed scheduling marker before network I/O.
                # If persisting a longer provider wait later fails, this marker
                # must not silently permit an earlier retry on the next run.
                if not _persist_control(source_id, next_control(source_id, control, blocked=True, outcome="pending")):
                    raise ValueError("Scheduling state unavailable")
                with limited_budget(SOURCE_SECONDS):
                    kwargs = {"conditional": control} if stored and control and (control["etag"] or control["last_modified"]) else {}
                    result = collect_feed(config["name"], config["url"], **kwargs)
                    not_modified = isinstance(result, FeedResult) and result.not_modified
                    if not_modified and stored is None:
                        raise ValueError("304 without validated LKG")
                    data = news_cache.validate_articles(stored["data"] if not_modified else result, source_id)
                    check_budget()
                    success = news_cache.utc_now().isoformat()
                    details.update(status="fresh", available=True, cache_used=not_modified, last_success=success, age_seconds=0,
                        attempt_status="not_modified" if not_modified else "success", failure_category=None)
                    details["last_attempt_status"] = details["attempt_status"]
                    delay, blocked = (control["poll_seconds"] if not_modified and control else config["refresh_seconds"]), False
                    if isinstance(result, FeedResult) and result.ttl is not None:
                        ttl = str(result.ttl)
                        delay, blocked = retry_delay(str(int(ttl)*60) if len(ttl) <= 6 and ttl.isascii() and ttl.isdigit() else "invalid", delay)
                    try:
                        news_cache.save(source_id, data, success)
                        details["cache_persisted"] = True
                    except (OSError, ValueError, BudgetExhausted):
                        logging.warning("News cache persistence failed: %s", source_id)
                    validators = {"etag": None, "last_modified": None}
                    if details["cache_persisted"] and isinstance(result, FeedResult):
                        if not_modified:
                            validators = {k: (control or {}).get(k) for k in validators}
                        validators.update({k: v for k, v in result.validators.items() if v is not None})
                    # Persist validators only AFTER their corresponding snapshot.
                    # A failed final write leaves the provisional blocked marker.
                    details["scheduling_persisted"] = _persist_control(source_id, next_control(source_id, control,
                        delay=delay, blocked=blocked, validators=validators, outcome=details["attempt_status"], poll_seconds=delay))
            if data is None and stored:
                data = stored["data"]
                details.update(status="cached", available=True, cache_used=True, last_success=stored["cached_at"], age_seconds=stored["age_seconds"])
        except (requests.RequestException, OSError, ValueError, TypeError, OverflowError, BudgetExhausted) as error:
            data = stored["data"] if stored else None
            details["failure_category"] = "budget" if isinstance(error, BudgetExhausted) else "throttled" if isinstance(error, FeedFailure) else "transport" if isinstance(error, requests.RequestException) else "validation"
            if details["attempted_at"] is not None:
                details["attempt_status"] = "failed"
                details["last_attempt_status"] = "failed"
            if isinstance(error, FeedFailure):
                delay, blocked = retry_delay(error.retry_after, config["refresh_seconds"])
                _persist_control(source_id, next_control(source_id, control, delay=delay, blocked=blocked))
            elif details["attempted_at"] is not None:
                _persist_control(source_id, next_control(source_id, control))
            if stored:
                details.update(status="cached", available=True, cache_used=True, last_success=stored["cached_at"], age_seconds=stored["age_seconds"])
            logging.warning("News source %s: %s (%s)", source_id, details["status"], details["failure_category"])
        details["article_count"] = len(data) if data else 0
        if data:
            articles.extend(data)
        feeds[source_id] = details


def collect_news():
    validate_sources()
    articles, feeds = [], {}
    attempted_at = news_cache.utc_now().isoformat()
    try:
        with limited_budget(NEWS_SECONDS, reserve=DOWNSTREAM_RESERVE) as phase:
            _collect_sources(articles, feeds, phase)
    except BudgetExhausted:
        _collect_sources(articles, feeds, None)
    by_url = {}
    for article in sorted(articles, key=article_order):
        previous = by_url.get(article["url"])
        if previous is None or previous["source_id"] not in AI_NEWS_SOURCE_IDS and article["source_id"] in AI_NEWS_SOURCE_IDS:
            by_url[article["url"]] = article
    available = [d for d in feeds.values() if d["available"]]
    successes = [d["last_success"] for d in available]
    details = {"status": "cached" if available and any(d["cache_used"] for d in available) else "fresh" if available else "unavailable",
        "available": bool(available), "cache_used": any(d["cache_used"] for d in available),
        "last_success": min(successes, key=timestamp) if successes else None,
        "age_seconds": max((d["age_seconds"] for d in available), default=None), "attempted_at": attempted_at,
        "complete_coverage": len(available) == len(SOURCES), "fresh_coverage": all(d["status"] == "fresh" for d in feeds.values()),
        "available_source_count": len(available), "configured_source_count": len(SOURCES), "deferred_source_count": len(DEFERRED),
        "feeds": feeds, "feed_status": {d["name"]: d["status"] for d in feeds.values()},
        "deferred": {i: {"source_id": i, **c, "status": "disabled_policy", "available": False} for i, c in DEFERRED.items()}}
    return NewsResult(sorted(by_url.values(), key=article_order)[:MAX_TOTAL_ARTICLES], details)
