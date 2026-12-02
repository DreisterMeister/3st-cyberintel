
import tempfile
import unittest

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


def make_response(content=b"synthetic"):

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

    return [

        {

            "title": "Synthetic article",

            "source": source,

            "url": (

                "https://example.invalid/"

                + source.lower().replace(" ", "-")
            ),

            "published": None,

            "summary": ""
        }
    ]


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

        self.collect_feed.side_effect = (
            self.successful_feed
        )

        data, fresh, details = (
            self.collect_with_cache()
        )

        self.assertTrue(fresh)

        self.assertEqual(
            len(data),
            3
        )

        self.assertEqual(
            details["status"],
            "fresh"
        )

        self.assertEqual(

            details["feed_status"],

            {
                source: "fresh"
                for source in news.FEEDS
            }
        )

        stored = cache.load_cache("news")

        self.assertIsNotNone(stored)

        self.assertEqual(
            stored["data"],
            data
        )

    def test_partial_failure_rejected(self):

        self.collect_feed.side_effect = (
            self.partially_failed_feed
        )

        with self.assertRaises(
            news.NewsCollectionError
        ) as context:

            news.collect_news()

        self.assertEqual(

            context.exception.feed_status,

            {

                "The Hacker News": "fresh",

                "BleepingComputer": "unavailable",

                "SecurityWeek": "fresh"
            }
        )

        self.assertEqual(
            self.collect_feed.call_count,
            3
        )

    def test_partial_failure_preserves_cache(self):

        cache.save_cache(
            "news",
            [TEST_ARTICLE]
        )

        path = cache.cache_path("news")

        original_bytes = path.read_bytes()

        original_cache = cache.load_cache("news")

        self.collect_feed.side_effect = (
            self.partially_failed_feed
        )

        data, fresh, details = (
            self.collect_with_cache()
        )

        self.assertFalse(fresh)

        self.assertEqual(

            data,

            [TEST_ARTICLE]
        )

        self.assertEqual(
            details["status"],
            "cached"
        )

        self.assertEqual(

            details["last_success"],

            original_cache["cached_at"]
        )

        self.assertEqual(

            details["feed_status"]["BleepingComputer"],

            "unavailable"
        )

        self.assertEqual(

            path.read_bytes(),

            original_bytes
        )

    def test_partial_failure_without_cache(self):

        self.collect_feed.side_effect = (
            self.partially_failed_feed
        )

        data, fresh, details = (
            self.collect_with_cache()
        )

        self.assertEqual(
            data,
            []
        )

        self.assertFalse(fresh)

        self.assertEqual(
            details["status"],
            "unavailable"
        )

        self.assertIsNone(
            details["last_success"]
        )

        self.assertEqual(

            details["feed_status"]["BleepingComputer"],

            "unavailable"
        )

        self.assertFalse(

            cache.cache_path("news").exists()
        )

    def test_all_sources_unavailable(self):

        self.collect_feed.side_effect = (
            requests.ConnectionError()
        )

        data, fresh, details = (
            self.collect_with_cache()
        )

        self.assertEqual(
            data,
            []
        )

        self.assertFalse(fresh)

        self.assertEqual(
            details["status"],
            "unavailable"
        )

        self.assertEqual(

            details["feed_status"],

            {
                source: "unavailable"
                for source in news.FEEDS
            }
        )

        self.assertEqual(
            self.collect_feed.call_count,
            3
        )


if __name__ == "__main__":

    unittest.main()
