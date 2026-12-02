import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch
import main


class TestPublicationWindow(unittest.TestCase):
    NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)

    def row(self, timestamp):
        return {"id": "CVE-2026-12345", "published": timestamp,
                "description": "Synthetic", "cvss": None, "severity": "UNKNOWN"}

    def test_inclusive_boundaries(self):
        for stamp in (self.NOW, self.NOW - timedelta(days=7)):
            with self.subTest(stamp=stamp):
                self.assertEqual(len(main.publication_window([self.row(stamp.isoformat())], self.NOW)), 1)

    def test_expired_and_future_excluded(self):
        for stamp in (self.NOW + timedelta(microseconds=1), self.NOW - timedelta(days=7, microseconds=1)):
            with self.subTest(stamp=stamp):
                self.assertEqual(main.publication_window([self.row(stamp.isoformat())], self.NOW), [])

    def test_offsets_compared_in_utc(self):
        self.assertEqual(len(main.publication_window([self.row("2026-12-02T13:00:00+01:00")], self.NOW)), 1)

    def test_nvd_naive_timestamp_is_utc(self):
        self.assertEqual(len(main.publication_window([self.row("2026-12-02T12:00:00")], self.NOW)), 1)

    def test_invalid_timestamps(self):
        for stamp in (None, 123, "invalid", "2026-02-30T00:00:00"):
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                main.publication_window([self.row(stamp)], self.NOW)

    def test_copy_preserves_cache(self):
        data = [self.row(self.NOW.isoformat())]
        original = deepcopy(data)
        filtered = main.publication_window(data, self.NOW)
        filtered[0]["description"] = "changed"
        self.assertEqual(data, original)

    def test_aged_out_cache_is_available_empty(self):
        cached = {"data": [self.row("2026-11-01T00:00:00Z")],
                  "cached_at": "2026-12-01T00:00:00Z", "age_seconds": 86400}
        original = deepcopy(cached)
        with patch.object(main, "publication_time", return_value=self.NOW), \
             patch.object(main, "load_cache", return_value=cached), patch.object(main, "save_cache") as save:
            data, fresh, details = main.collect_with_cache("nvd", Mock(side_effect=ValueError()), main.validate_cves)
        self.assertEqual(data, [])
        self.assertFalse(fresh)
        self.assertEqual(details["status"], "cached")
        self.assertEqual(details["last_success"], cached["cached_at"])
        self.assertEqual(cached, original)
        save.assert_not_called()

    def test_invalid_cache_timestamp_unavailable(self):
        cached = {"data": [self.row("bad")], "cached_at": "2026-12-01T00:00:00Z", "age_seconds": 1}
        with patch.object(main, "load_cache", return_value=cached):
            _, _, details = main.collect_with_cache("nvd", Mock(side_effect=ValueError()), main.validate_cves)
        self.assertEqual(details["status"], "unavailable")
