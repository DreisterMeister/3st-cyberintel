
import tempfile
import unittest
from datetime import datetime, timedelta

from pathlib import Path
from unittest.mock import Mock, patch

import requests

import main as cyberintel

from collectors import cache
from collectors import news


TEST_ARTICLE = {

    "title": "Synthetic security update",

    "source": "Security Lab",

    "url": "https://example.invalid/news",

    "published": None,

    "summary": ""
}


def make_entry(**overrides):

    entry = {

        "title": "Synthetic RSS article",

        "link": "https://example.invalid/article",

        "published_parsed": None
    }

    entry.update(overrides)

    return entry


def make_response(content=b"<rss version='2.0'><channel><title>Synthetic</title></channel></rss>"):

    response = Mock()

    response.status_code = 200

    response.content = content
    response.headers = {}
    response.iter_content.side_effect = lambda **kwargs: [response.content]

    return response


def make_feed(entries=None, bozo=False):

    if entries is None:

        entries = [make_entry()]

    return {

        "bozo": bozo,

        "entries": entries
    }


def source_articles(source):
    source_id, config = next((i, c) for i, c in news.SOURCES.items() if c["name"] == source)
    return [{"title": "Synthetic article", "source_id": source_id, "source": source,
             "language": config["language"], "url": "https://" + config["article_hosts"][0] + "/synthetic",
             "published": None, "summary": ""}]


class TestRSSFeedValidation(unittest.TestCase):

    def setUp(self):

        get_patch = patch.object(
            news,
            "get_with_retry"
        )

        self.get = get_patch.start()

        self.addCleanup(
            get_patch.stop
        )

        parse_patch = patch.object(
            news.feedparser,
            "parse"
        )

        self.parse = parse_patch.start()

        self.addCleanup(
            parse_patch.stop
        )

        self.response = make_response()

        self.get.return_value = self.response

        self.parse.return_value = make_feed()

    def collect(self):

        return news.collect_feed(

            "Security Lab",

            "https://example.invalid/feed"
        )

    def test_valid_feed(self):

        articles = self.collect()

        self.assertEqual(
            len(articles),
            1
        )

        self.assertEqual(

            articles[0]["source"],

            "Security Lab"
        )

        self.get.assert_called_once_with(

            "https://example.invalid/feed",

            timeout=news.HTTP_TIMEOUT,
            stream=True,
            allow_redirects=False,

            headers={
                "User-Agent": "3ST-CyberIntel/0.1.0",
                "Accept-Encoding": "identity"
            }
        )

        self.response.close.assert_called_once()

    def test_malformed_feed_rejected(self):

        self.parse.return_value = make_feed(
            bozo=True
        )

        with self.assertRaises(ValueError):

            self.collect()

        self.response.close.assert_called_once()

    def test_empty_feed_rejected(self):

        self.parse.return_value = make_feed(
            entries=[]
        )

        with self.assertRaises(ValueError):

            self.collect()

    def test_invalid_entries_rejected(self):

        self.parse.return_value = make_feed(

            entries=[

                make_entry(title=""),

                make_entry(title=123),

                make_entry(link=None),

                make_entry(
                    link="javascript:alert(1)"
                ),

                make_entry(
                    link="https://user:pass@example.invalid"
                )
            ]
        )

        with self.assertRaises(ValueError):

            self.collect()

    def test_invalid_articles_skipped(self):

        self.parse.return_value = make_feed(

            entries=[

                make_entry(title=""),

                make_entry()
            ]
        )

        self.assertEqual(
            len(self.collect()),
            1
        )

    def test_duplicate_urls_removed(self):

        self.parse.return_value = make_feed(

            entries=[

                make_entry(),

                make_entry(),

                make_entry()
            ]
        )

        self.assertEqual(
            len(self.collect()),
            1
        )

    def test_http_error_closes_response(self):

        self.response.raise_for_status.side_effect = (

            requests.HTTPError()
        )

        with self.assertRaises(
            requests.HTTPError
        ):

            self.collect()

        self.response.close.assert_called_once()

        self.parse.assert_not_called()

    def test_invalid_published_date(self):

        self.parse.return_value = make_feed(

            entries=[

                make_entry(

                    published_parsed=(
                        2026, 99, 99, 0, 0, 0
                    )
                )
            ]
        )

        articles = self.collect()

        self.assertIsNone(
            articles[0]["published"]
        )


class TestRSSCollection(unittest.TestCase):

    def setUp(self):

        temporary = tempfile.TemporaryDirectory()

        self.addCleanup(
            temporary.cleanup
        )

        cache_patch = patch.object(

            cache,

            "CACHE_DIR",

            Path(temporary.name)
        )

        cache_patch.start()

        self.addCleanup(
            cache_patch.stop
        )

        collector_patch = patch.object(

            news,

            "collect_feed"
        )

        self.collect_feed = collector_patch.start()

        self.addCleanup(
            collector_patch.stop
        )

    def successful_feed(self, source, url):

        return source_articles(source)

    def partially_failed_feed(self, source, url):

        if source == "BleepingComputer":

            raise requests.Timeout()

        return source_articles(source)

    def collect_with_cache(self):

        return cyberintel.collect_with_cache(

            "news",

            news.collect_news,

            cyberintel.validate_news
        )

    def test_all_sources_successful(self):
        self.collect_feed.side_effect = self.successful_feed
        data, fresh, details = self.collect_with_cache()
        self.assertTrue(fresh)
        self.assertEqual(len(data), len(news.SOURCES))
        self.assertEqual(details["status"], "fresh")
        self.assertTrue(details["complete_coverage"])
        self.assertEqual(details["feed_status"], {source: "fresh" for source in news.FEEDS})
        for source_id in news.SOURCES:
            stored = news.news_cache.load(source_id)
            self.assertIsNotNone(stored)
            self.assertEqual(stored["data"], source_articles(news.SOURCES[source_id]["name"]))

    def test_partial_failure_isolated(self):
        self.collect_feed.side_effect = self.partially_failed_feed
        result = news.collect_news()
        self.assertEqual(len(result), len(news.SOURCES) - 1)
        self.assertFalse(result.source_details["complete_coverage"])
        self.assertEqual(result.source_details["feed_status"]["BleepingComputer"], "unavailable")
        self.assertEqual(self.collect_feed.call_count, len(news.SOURCES))

    def test_partial_failure_preserves_cache(self):
        self.collect_feed.side_effect = self.successful_feed
        news.collect_news()
        path = news.news_cache.path_for("bleeping-computer")
        original_bytes = path.read_bytes()
        original_cache = news.news_cache.load("bleeping-computer")
        self.collect_feed.side_effect = self.partially_failed_feed
        # Advance beyond the refresh floor so this still exercises a real
        # failed refresh and LKG recovery, rather than intentional not-due reuse.
        due = datetime.fromisoformat(original_cache["cached_at"]) + timedelta(hours=2)
        with patch.object(news.news_cache, "utc_now", return_value=due):
            data, fresh, details = self.collect_with_cache()
        self.assertFalse(fresh)
        self.assertEqual(len(data), len(news.SOURCES))
        self.assertEqual(details["status"], "cached")
        self.assertTrue(details["complete_coverage"])
        feed = details["feeds"]["bleeping-computer"]
        self.assertEqual(feed["status"], "cached")
        self.assertEqual(feed["attempt_status"], "failed")
        self.assertEqual(feed["last_success"], original_cache["cached_at"])
        self.assertEqual(path.read_bytes(), original_bytes)

    def test_partial_failure_without_cache(self):
        # Ambiguous legacy aggregate data is never promoted to trusted provenance.
        cache.save_cache("news", [TEST_ARTICLE])
        path = cache.cache_path("news")
        original = path.read_bytes()
        self.collect_feed.side_effect = self.partially_failed_feed
        data, fresh, details = self.collect_with_cache()
        self.assertEqual(len(data), len(news.SOURCES) - 1)
        self.assertFalse(fresh)
        self.assertTrue(details["available"])
        self.assertFalse(details["complete_coverage"])
        self.assertIsNone(details["feeds"]["bleeping-computer"]["last_success"])
        self.assertEqual(path.read_bytes(), original)
        self.assertIsNone(news.news_cache.load("bleeping-computer"))

    def test_all_sources_unavailable(self):
        self.collect_feed.side_effect = requests.ConnectionError()
        data, fresh, details = self.collect_with_cache()
        self.assertEqual(data, [])
        self.assertFalse(fresh)
        self.assertEqual(details["status"], "unavailable")
        self.assertEqual(details["feed_status"], {source: "unavailable" for source in news.FEEDS})
        self.assertEqual(self.collect_feed.call_count, len(news.SOURCES))


if __name__ == "__main__":
    unittest.main()
