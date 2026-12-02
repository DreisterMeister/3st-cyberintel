"""Deterministic full-dataset persistence and source-age regressions."""
import gzip
import hashlib
import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import requests

from collectors import epss, epss_cache as cache
from intelligence.runtime_budget import BudgetExhausted, RuntimeBudget, collection_budget

NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
FIRST = "CVE-2026-12345"
SECOND = "CVE-2020-99999"


def dataset(day="2026-12-02", rows=None):
    rows = rows if rows is not None else f"{FIRST},0.2,0.8\n{SECOND},0.1,0.6\n"
    return gzip.compress((f"#model_version:v2025.03.14,score_date:{day}\n"
                          "cve,epss,percentile\n" + rows).encode(), mtime=0)


class TestEPSSCache(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "epss" / "dataset.bin"
        for mocked in (patch.object(cache, "CACHE_PATH", self.path),
                       patch.object(cache, "utc_now", return_value=NOW)):
            mocked.start()
            self.addCleanup(mocked.stop)

    def collect(self, now=NOW, content=None, failure=None, ids=(FIRST,)):
        with patch.object(cache, "utc_now", return_value=now), patch.object(
                epss, "download_dataset", return_value=dataset() if content is None else content,
                side_effect=failure) as download:
            result = cache.collect_epss(ids)
        return result, download

    def change_header(self, **changes):
        header, body = self.path.read_bytes().split(b"\n", 1)
        info = json.loads(header)
        info.update(changes)
        self.path.write_bytes(json.dumps(info).encode() + b"\n" + body)

    def test_create_reload_arbitrary_cve(self):
        self.collect()
        result, download = self.collect(ids=(SECOND,))
        download.assert_not_called()
        self.assertEqual(result[SECOND], {"epss": 0.1, "percentile": 0.6})
        self.assertNotIn(FIRST, result)

    def test_reuse_preserves_timestamps(self):
        first, _ = self.collect()
        original = self.path.read_bytes()
        result, _ = self.collect(NOW + timedelta(hours=1))
        self.assertEqual(result.source_details["last_success"], first.source_details["last_success"])
        self.assertEqual(result.source_details["dataset_date"], "2026-12-02")
        self.assertEqual(result.source_details["age_seconds"], 13 * 3600)
        self.assertEqual(result.source_details["reused_at"], (NOW + timedelta(hours=1)).isoformat())
        self.assertEqual(self.path.read_bytes(), original)

    def test_before_refresh_boundary_no_request(self):
        self.collect()
        _, download = self.collect(NOW + timedelta(hours=6) - timedelta(microseconds=1))
        download.assert_not_called()

    def test_at_refresh_boundary_downloads(self):
        self.collect()
        result, download = self.collect(NOW + timedelta(hours=6))
        download.assert_called_once()
        self.assertFalse(result.source_details["cache_used"])

    def test_unchanged_download_does_not_reset_data_age(self):
        self.collect()
        result, _ = self.collect(NOW + timedelta(hours=7))
        self.assertEqual(result.source_details["age_seconds"], 19 * 3600)
        self.assertEqual(result.source_details["last_validated_at"], (NOW + timedelta(hours=7)).isoformat())

    def test_maximum_age_inclusive(self):
        self.collect(content=dataset("2026-12-01"))
        result, _ = self.collect(datetime(2026, 12, 3, tzinfo=timezone.utc), failure=requests.Timeout())
        self.assertEqual(result.source_details["age_seconds"], 48 * 3600)
        self.assertTrue(result.source_details["refresh_failed"])

    def test_beyond_maximum_age_no_fallback(self):
        self.collect(content=dataset("2026-12-01"))
        with self.assertRaises(requests.Timeout):
            self.collect(datetime(2026, 12, 3, 0, 0, 1, tzinfo=timezone.utc), failure=requests.Timeout())

    def test_live_expired_dataset_rejected(self):
        with self.assertRaises(ValueError):
            self.collect(content=dataset("2026-11-29"))
        self.assertFalse(self.path.exists())

    def test_failed_refresh_preserves_lkg(self):
        self.collect()
        original = self.path.read_bytes()
        result, _ = self.collect(NOW + timedelta(hours=7), failure=requests.Timeout())
        self.assertEqual(result[FIRST]["epss"], 0.2)
        self.assertTrue(result.source_details["refresh_failed"])
        self.assertEqual(self.path.read_bytes(), original)

    def test_malformed_refresh_preserves_lkg(self):
        self.collect()
        original = self.path.read_bytes()
        result, _ = self.collect(NOW + timedelta(hours=7), content=b"broken")
        self.assertTrue(result.source_details["cache_used"])
        self.assertEqual(self.path.read_bytes(), original)

    def test_older_refresh_rejected(self):
        self.collect()
        result, _ = self.collect(NOW + timedelta(hours=7), content=dataset("2026-12-01"))
        self.assertTrue(result.source_details["refresh_failed"])
        self.assertEqual(result.source_details["dataset_date"], "2026-12-02")

    def test_missing_match_unknown(self):
        scores, _ = self.collect(ids=("CVE-2010-0001",))
        self.assertEqual(scores, {})
        enriched = epss.enrich_with_epss([{"id": "CVE-2010-0001"}], scores)
        self.assertIsNone(enriched[0]["epss"])
        self.assertIsNone(enriched[0]["epss_percentile"])
        self.assertTrue(scores.source_details["available"])

    def test_invalid_headers_rejected(self):
        self.collect()
        original = self.path.read_bytes()
        for field, value in (("schema_version", 99), ("schema_version", True),
                             ("source", "https://example.invalid"),
                             ("dataset_date", "2026-12-01"),
                             ("validated_at", "invalid"),
                             ("validated_at", "2026-12-02T12:00:00"),
                             ("validated_at", "0001-01-01T00:00:00+01:00"),
                             ("validated_at", (NOW + timedelta(seconds=1)).isoformat()),
                             ("validated_at", "2026-12-01T12:00:00Z"),
                             ("sha256", "wrong")):
            with self.subTest(field=field, value=value):
                self.path.write_bytes(original)
                self.change_header(**{field: value})
                with self.assertRaises(ValueError):
                    cache.load_cache(self.path, {FIRST}, NOW)

    def test_corrupted_content_rejected(self):
        self.collect()
        self.path.write_bytes(self.path.read_bytes()[:-3])
        with self.assertRaises((ValueError, EOFError)):
            cache.load_cache(self.path, {FIRST}, NOW)

    def test_invalid_cache_failed_live_unknown(self):
        self.collect()
        self.path.write_bytes(b"broken")
        with self.assertRaises(requests.Timeout):
            self.collect(failure=requests.Timeout())

    def test_missing_source_date_rejected(self):
        content = gzip.compress(f"cve,epss,percentile\n{FIRST},0.2,0.8\n".encode())
        with self.assertRaises(ValueError):
            self.collect(content=content)

    def test_future_dataset_dates_rejected(self):
        for day in ("2026-12-03", "2026-12-02T12:00:01Z", "invalid",
                    "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
            with self.subTest(day=day), self.assertRaises(ValueError):
                self.collect(content=dataset(day))

    def test_timestamp_dataset_supported(self):
        result, _ = self.collect(content=dataset("2026-12-02T06:00:00Z"))
        self.assertEqual(result.source_details["age_seconds"], 6 * 3600)

    def test_invalid_rows_reject_entire_cache(self):
        for rows in (f"{FIRST},0.2,0.8\n{FIRST},0.2,0.8\n",
                     f"{FIRST},NaN,0.8\n", f"{FIRST},0.2,inf\n",
                     f"{FIRST},1.1,0.8\n", f"{FIRST},0.2,-0.1\n"):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.collect(content=dataset(rows=rows))
            self.assertFalse(self.path.exists())

    def test_cache_content_revalidated_even_with_matching_digest(self):
        self.collect()
        bad = dataset(rows=f"{FIRST},NaN,0.8\n")
        header = json.loads(self.path.read_bytes().split(b"\n", 1)[0])
        header["sha256"] = hashlib.sha256(bad).hexdigest()
        self.path.write_bytes(json.dumps(header).encode() + b"\n" + bad)
        with self.assertRaises(ValueError):
            cache.load_cache(self.path, {FIRST}, NOW)

    def test_resource_limits(self):
        content = dataset()
        for name, limit in (("MAX_COMPRESSED_BYTES", len(content) - 1),
                            ("MAX_DECOMPRESSED_BYTES", 20),
                            ("MAX_LINE_BYTES", 10), ("MAX_RECORDS", 1)):
            with self.subTest(name=name), patch.object(epss, name, limit), self.assertRaises(ValueError):
                self.collect(content=content)

    def test_oversized_header(self):
        self.path.parent.mkdir()
        self.path.write_bytes(b"x" * (cache.MAX_HEADER_BYTES + 1))
        with self.assertRaises(ValueError):
            cache.load_cache(self.path, {FIRST}, NOW)

    def test_duplicate_header_fields(self):
        self.collect()
        header, body = self.path.read_bytes().split(b"\n", 1)
        self.path.write_bytes(header[:-1] + b',"schema_version":1}\n' + body)
        with self.assertRaises(ValueError):
            cache.load_cache(self.path, {FIRST}, NOW)

    def test_budget_exhaustion_during_validation(self):
        self.collect()
        ticks = iter([0, 0, 0, 0, 300])
        with collection_budget(RuntimeBudget(clock=lambda: next(ticks, 300))), self.assertRaises(BudgetExhausted):
            cache.load_cache(self.path, {FIRST}, NOW)

    def test_interrupted_atomic_replacement(self):
        self.collect()
        original = self.path.read_bytes()
        with patch.object(cache.os, "replace", side_effect=OSError("interrupted")):
            result, _ = self.collect(NOW + timedelta(hours=7))
        self.assertEqual(result.source_details["status"], "fresh")
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_deadline_during_write_preserves_previous(self):
        self.collect()
        original = self.path.read_bytes()
        with patch.object(cache, "check_budget", side_effect=[None, None, BudgetExhausted()]), self.assertRaises(BudgetExhausted):
            cache.save_cache(self.path, dataset(), {})
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_programming_error_not_masked(self):
        self.collect()
        with self.assertRaises(TypeError):
            self.collect(NOW + timedelta(hours=7), failure=TypeError("bug"))

    def test_invalid_requested_identifiers(self):
        for ids in (FIRST, [None], ["invalid"]):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                self.collect(ids=ids)

    def test_intentional_cache_metadata(self):
        self.collect()
        scores, _ = self.collect(NOW + timedelta(hours=1))
        self.assertEqual(scores.source_details["status"], "cached")
        self.assertFalse(scores.source_details["refresh_failed"])
        self.assertTrue(scores.source_details["available"])

    def test_main_metadata_and_mode(self):
        import main
        from test_collector_resilience import TEST_CVES, TEST_NEWS, TEST_KEV
        info = {"schema_version": 1, "source": epss.EPSS_URL,
                "dataset_date": "2026-12-02", "validated_at": NOW.isoformat()}
        for failed in (False, True):
            scores = cache.EPSSResult({}, info, NOW, cached=True,
                                      refresh_failed=failed, attempted_at=NOW)
            with self.subTest(failed=failed), patch.object(main, "collect_advisories", return_value=([], {"available": False})), patch.object(main, "collect_with_cache", side_effect=[
                    (deepcopy(TEST_NEWS), True, main.source_info("fresh", NOW.isoformat(), 0)),
                    (deepcopy(TEST_CVES), True, main.source_info("fresh", NOW.isoformat(), 0))]), patch.object(
                    main, "collect_kev", return_value=TEST_KEV), patch.object(
                    main, "collect_epss", return_value=scores), patch.object(main, "utc_now", return_value=NOW.isoformat()):
                _, cves, metadata = main.collect_intelligence()
            self.assertEqual(metadata["collection_mode"], "degraded" if failed else "normal")
            self.assertTrue(metadata["sources"]["epss"])
            self.assertEqual(metadata["source_details"]["epss"]["age_seconds"], 12 * 3600)
            self.assertIsNone(cves[0]["epss"])


if __name__ == "__main__":
    unittest.main()
