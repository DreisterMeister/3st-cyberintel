
import logging

import feedparser
import requests

from datetime import datetime, timezone
from urllib.parse import urlparse

from intelligence.api_retry import get_with_retry
from intelligence.runtime_budget import check_budget, BudgetExhausted
from intelligence.http_body import read_body


FEEDS = {
    "The Hacker News":
        "https://feeds.feedburner.com/TheHackersNews",

    "BleepingComputer":
        "https://www.bleepingcomputer.com/feed/",

    "SecurityWeek":
        "https://www.securityweek.com/feed/"
}

MAX_ARTICLES_PER_SOURCE = 20

MAX_TOTAL_ARTICLES = 60

HTTP_TIMEOUT = (5, 20)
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

    if not isinstance(value, str):

        return False

    try:

        parsed = urlparse(value)

        return (

            parsed.scheme in ("http", "https")

            and bool(parsed.hostname)

            and parsed.username is None

            and parsed.password is None
        )

    except ValueError:

        return False


def parse_article(entry, source):

    title = entry.get("title", "")

    link = entry.get("link", "")

    if not isinstance(title, str):

        return None

    if not isinstance(link, str):

        return None

    title = title.strip()

    link = link.strip()

    if not title:

        return None

    if not valid_article_url(link):

        return None

    published = entry.get("published_parsed")

    if published:

        try:

            published = datetime(
                *published[:6],
                tzinfo=timezone.utc
            ).isoformat()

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

        articles.append(article)

    if not articles:

        raise ValueError(
            "Feed contains no usable articles"
        )

    return articles


def collect_news():

    articles = []

    seen_urls = set()

    feed_status = {}

    for source, url in FEEDS.items():

        try:

            source_articles = collect_feed(
                source,
                url
            )

        except (

            requests.RequestException,

            OSError,

            ValueError,

            TypeError,

            OverflowError,
            BudgetExhausted

        ) as error:

            feed_status[source] = "unavailable"

            logging.warning(

                "RSS source unavailable: %s (%s)",

                source,

                type(error).__name__
            )

            continue

        feed_status[source] = "fresh"

        logging.info(

            "RSS source fresh: %s (%d articles)",

            source,

            len(source_articles)
        )

        for article in source_articles:

            if article["url"] in seen_urls:

                continue

            seen_urls.add(
                article["url"]
            )

            articles.append(article)

    successful_sources = sum(

        status == "fresh"

        for status in feed_status.values()
    )

    if (
        successful_sources != len(FEEDS)
        or not articles
    ):

        logging.warning(

            "RSS collection incomplete: %d/%d sources. "
            "Rejecting live snapshot.",

            successful_sources,

            len(FEEDS)
        )

        raise NewsCollectionError(
            feed_status
        )

    articles.sort(

        key=lambda article:
            article["published"] or "",

        reverse=True
    )

    logging.info(

        "Collected %d articles from %d/%d RSS sources",

        len(articles),

        successful_sources,

        len(FEEDS)
    )

    return articles[:MAX_TOTAL_ARTICLES]
