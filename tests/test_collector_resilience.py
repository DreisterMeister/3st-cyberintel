
import json
import tempfile
import unittest

from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import requests

import main as cyberintel

from collectors import cache


TEST_NEWS = [

    {
        "title": "Synthetic security update",
        "source": "Security Lab",
        "url": "https://example.invalid/news",
        "published": "2099-01-01T08:00:00Z"
    }
]


TEST_CVES = [

    {
        "id": "CVE-2099-12345",
        "description": "Synthetic vulnerability.",
        "published": "2099-01-01T08:00:00Z",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "vendor": "",
        "product": "",
        "kev": None,
        "epss": None
    }
]


TEST_KEV = {

    "CVE-2099-12345": {

        "vendorProject": "Synthetic Vendor",

        "product": "Synthetic Product"
    }
}


TEST_EPSS = {

    "CVE-2099-12345": {

        "epss": 0.75,

        "percentile": 0.95
    }
}


class TestCollectorResilience(unittest.TestCase):

    def setUp(self):

        publication_clock = patch.object(
            cyberintel, "publication_time",
            return_value=datetime(2099, 1, 1, 9, tzinfo=timezone.utc)
        )
        publication_clock.start()
        self.addCleanup(publication_clock.stop)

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

        collectors = {
            "collect_advisories": ([], {"available": False, "status": "unavailable"}),

            "collect_news": TEST_NEWS,

            "collect_cves": TEST_CVES,

            "collect_kev": TEST_KEV,

            "collect_epss": TEST_EPSS
        }

        for name, result in collectors.items():

            collector_patch = patch.object(

                cyberintel,

                name,

                return_value=result
            )

            mock = collector_patch.start()

            setattr(
                self,
                name,
                mock
            )

            self.addCleanup(
                collector_patch.stop
            )

    def collect(self):

        return cyberintel.collect_intelligence()

    def test_normal_collection(self):

        news, cves, metadata = self.collect()

        self.assertEqual(
            metadata["collection_mode"],
            "normal"
        )

        self.assertTrue(
            all(metadata["sources"].values())
        )

        self.assertTrue(
            cves[0]["kev"]
        )

        self.assertEqual(
            cves[0]["epss"],
            0.75
        )

    def test_news_failure_without_cache(self):

        self.collect_news.side_effect = (
            requests.ConnectionError()
        )

        news, cves, metadata = self.collect()

        self.assertEqual(news, [])

        self.assertEqual(
            metadata["collection_mode"],
            "degraded"
        )

        self.assertFalse(
            metadata["sources"]["news"]
        )

        self.assertEqual(len(cves), 1)

    def test_nvd_failure_without_cache(self):

        self.collect_cves.side_effect = (
            requests.ConnectionError()
        )

        news, cves, metadata = self.collect()

        self.assertEqual(cves, [])

        self.assertEqual(len(news), 1)

        self.assertFalse(
            metadata["sources"]["nvd"]
        )

        self.collect_kev.assert_not_called()

        self.collect_epss.assert_not_called()

    def test_news_failure_with_cache(self):

        cache.save_cache(
            "news",
            TEST_NEWS
        )

        self.collect_news.side_effect = (
            requests.ConnectionError()
        )

        news, cves, metadata = self.collect()

        self.assertEqual(
            news,
            TEST_NEWS
        )

        self.assertFalse(
            metadata["sources"]["news"]
        )

        self.assertEqual(

            metadata["source_details"]
            ["news"]["status"],

            "cached"
        )

    def test_nvd_failure_with_cache(self):

        cache.save_cache(
            "nvd",
            TEST_CVES
        )

        self.collect_cves.side_effect = (
            requests.ConnectionError()
        )

        news, cves, metadata = self.collect()

        self.assertEqual(len(cves), 1)

        self.assertEqual(

            metadata["source_details"]
            ["nvd"]["status"],

            "cached"
        )

        self.assertFalse(
            metadata["sources"]["nvd"]
        )

        self.assertTrue(
            cves[0]["kev"]
        )

        self.assertEqual(
            cves[0]["epss"],
            0.75
        )

    def test_kev_failure_is_unknown(self):

        self.collect_kev.side_effect = (
            requests.ConnectionError()
        )

        news, cves, metadata = self.collect()

        self.assertIsNone(
            cves[0]["kev"]
        )

        self.assertIsNone(
            metadata["kev_count"]
        )

        self.assertFalse(
            metadata["sources"]["kev"]
        )

    def test_epss_failure_is_unknown(self):

        self.collect_epss.side_effect = (
            requests.ConnectionError()
        )

        news, cves, metadata = self.collect()

        self.assertIsNone(
            cves[0]["epss"]
        )

        self.assertIsNone(
            cves[0]["epss_percentile"]
        )

        self.assertFalse(
            metadata["sources"]["epss"]
        )

    def test_total_failure_without_cache(self):

        self.collect_news.side_effect = (
            requests.ConnectionError()
        )

        self.collect_cves.side_effect = (
            requests.ConnectionError()
        )

        with self.assertRaises(RuntimeError):

            self.collect()

    def test_invalid_cve_rejected(self):

        self.collect_cves.return_value = [

            {
                "id": "INVALID-CVE",
                "cvss": 9.8
            }
        ]

        news, cves, metadata = self.collect()

        self.assertEqual(cves, [])

        self.assertFalse(
            metadata["sources"]["nvd"]
        )

    def test_invalid_news_url_rejected(self):

        invalid = dict(
            TEST_NEWS[0]
        )

        invalid["url"] = (
            "javascript:alert('test')"
        )

        self.collect_news.return_value = [
            invalid
        ]

        news, cves, metadata = self.collect()

        self.assertEqual(news, [])

        self.assertFalse(
            metadata["sources"]["news"]
        )

    def test_invalid_epss_rejected(self):

        self.collect_epss.return_value = {

            "CVE-2099-12345": {

                "epss": 1.5,

                "percentile": 0.95
            }
        }

        news, cves, metadata = self.collect()

        self.assertIsNone(
            cves[0]["epss"]
        )

        self.assertFalse(
            metadata["sources"]["epss"]
        )

    def test_cache_roundtrip(self):

        cache.save_cache(
            "news",
            TEST_NEWS
        )

        result = cache.load_cache(
            "news"
        )

        self.assertEqual(
            result["data"],
            TEST_NEWS
        )

    def test_expired_cache_rejected(self):

        cache.save_cache(
            "news",
            TEST_NEWS
        )

        future = (

            datetime.now(timezone.utc)

            + timedelta(hours=49)
        )

        with patch.object(

            cache,

            "utc_now",

            return_value=future
        ):

            self.assertIsNone(
                cache.load_cache("news")
            )

    def test_corrupted_cache_rejected(self):

        path = cache.cache_path(
            "news"
        )

        path.write_text(
            "Invalid JSON",
            encoding="utf-8"
        )

        self.assertIsNone(
            cache.load_cache("news")
        )

    def test_cache_path_traversal_rejected(self):

        with self.assertRaises(ValueError):

            cache.cache_path(
                "../../invalid"
            )

    def test_cache_source_mismatch(self):

        cache.save_cache(
            "news",
            TEST_NEWS
        )

        path = cache.cache_path(
            "news"
        )

        payload = json.loads(
            path.read_text(
                encoding="utf-8"
            )
        )

        payload["source"] = "nvd"

        path.write_text(

            json.dumps(payload),

            encoding="utf-8"
        )

        self.assertIsNone(
            cache.load_cache("news")
        )

    def test_failed_collection_preserves_cache(self):

        cache.save_cache(
            "news",
            TEST_NEWS
        )

        path = cache.cache_path(
            "news"
        )

        original = path.read_bytes()

        self.collect_news.side_effect = (
            requests.ConnectionError()
        )

        self.collect()

        self.assertEqual(
            path.read_bytes(),
            original
        )

    def test_duplicate_cve_rejected(self):

        with self.assertRaises(ValueError):

            cyberintel.validate_cves([

                TEST_CVES[0],

                TEST_CVES[0]
            ])

    def test_valid_empty_nvd_dataset(self):

        self.collect_cves.return_value = []

        news, cves, metadata = self.collect()

        self.assertEqual(cves, [])

        self.assertTrue(
            metadata["sources"]["nvd"]
        )

    def test_invalid_cached_data_rejected(self):

        cache.save_cache(

            "nvd",

            [{"id": "INVALID-CVE"}]
        )

        self.collect_cves.side_effect = (
            requests.ConnectionError()
        )

        news, cves, metadata = self.collect()

        self.assertEqual(cves, [])

        self.assertEqual(

            metadata["source_details"]
            ["nvd"]["status"],

            "unavailable"
        )


if __name__ == "__main__":

    unittest.main()
