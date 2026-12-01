
import feedparser
import requests
import logging

from datetime import datetime, timezone
from urllib.parse import urlparse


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


def collect_news():

    articles = []
    seen_urls = set()
    successful_sources = 0

    for source, url in FEEDS.items():

        logging.info("Fetching RSS feed: %s", source)

        try:
            response = requests.get(
                url,
                timeout=(5, 20),
                headers={
                    "User-Agent": "3ST-CyberIntel/0.1.0"
                }
            )

            response.raise_for_status()

            feed = feedparser.parse(response.content)

            if not feed.entries:
                raise ValueError("Feed contains no entries")

            successful_sources += 1

            for entry in feed.entries[:MAX_ARTICLES_PER_SOURCE]:

                title = entry.get("title", "").strip()
                link = entry.get("link", "").strip()

                if not title or not link:
                    continue

                parsed_url = urlparse(link)

                if parsed_url.scheme not in ("http", "https"):
                    continue

                if not parsed_url.netloc:
                    continue

                if link in seen_urls:
                    continue

                seen_urls.add(link)

                published = entry.get("published_parsed")

                if published:
                    published = datetime(
                        *published[:6],
                        tzinfo=timezone.utc
                    ).isoformat()

                else:
                    published = None

                articles.append({
                    "title": title,
                    "source": source,
                    "url": link,
                    "published": published,
                    "summary": ""
                })

        except Exception as error:

            logging.error(
                "Failed to fetch %s: %s",
                source,
                error
            )

    if successful_sources == 0 or not articles:
        raise RuntimeError("No usable news data collected")

    articles.sort(
        key=lambda article: article["published"] or "",
        reverse=True
    )

    logging.info(
        "Collected %s articles from %s sources",
        len(articles),
        successful_sources
    )

    return articles[:MAX_TOTAL_ARTICLES]
