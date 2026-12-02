import gzip
import json
import unittest

from unittest.mock import Mock, patch

import main
from collectors import epss, kev


class TestEnrichmentSourceValidation(unittest.TestCase):
    def collect(self, source, payload):
        result = Mock(status_code=200, headers={})
        result.iter_content.return_value = [payload]
        cves = [{"id": "CVE-2026-12345", "cvss": 9.8, "severity": "CRITICAL",
                 "description": "Synthetic description", "published": None,
                 "kev": True, "epss": 0.8, "epss_percentile": 0.9}]
        news = [{"title": "Synthetic", "source": "Synthetic", "url": "https://example.invalid/"}]
        with patch.object(main, "collect_news", return_value=news), \
             patch.object(main, "collect_cves", return_value=cves), \
             patch.object(main, "save_cache"), \
             patch.object(main, "collect_advisories", return_value=([], {"available": False})), \
             patch.object(main, "collect_kev", side_effect=kev.collect_kev if source == "kev" else None,
                          return_value={"CVE-2026-12345": {"vendorProject": "Vendor", "product": "Product"}}), \
             patch.object(main, "collect_epss", side_effect=epss.collect_epss if source == "epss" else None,
                          return_value={"CVE-2026-12345": {"epss": 0.8, "percentile": 0.9}}), \
             patch.object(kev if source == "kev" else epss, "get_with_retry", return_value=result):
            _, actual, metadata = main.collect_intelligence()
        result.close.assert_called_once()
        self.assertEqual(metadata["collection_mode"], "degraded")
        self.assertFalse(metadata["sources"][source])
        self.assertEqual(metadata["source_details"][source]["status"], "unavailable")
        return actual, metadata

    def test_invalid_kev_count_does_not_publish_negative_membership(self):
        actual, metadata = self.collect("kev", json.dumps({
            "catalogVersion": "2026.12.02", "dateReleased": "2026-12-02T00:00:00Z",
            "count": 2, "vulnerabilities": []
        }).encode())
        self.assertIsNone(actual[0]["kev"])
        self.assertIsNone(metadata["kev_count"])
        self.assertEqual(actual[0]["vendor"], "")

    def test_invalid_kev_record_does_not_publish_negative_membership(self):
        actual, metadata = self.collect("kev", json.dumps({
            "catalogVersion": "2026.12.02", "dateReleased": "2026-12-02T00:00:00Z",
            "count": 1, "vulnerabilities": [{"cveID": "CVE-2026-99999"}]
        }).encode())
        self.assertIsNone(actual[0]["kev"])
        self.assertIsNone(metadata["kev_count"])

    def test_invalid_unrequested_epss_row_clears_all_scores(self):
        actual, metadata = self.collect("epss", gzip.compress(
            b"cve,epss,percentile\nCVE-2026-12345,0.8,0.9\nCVE-2026-99999,NaN,0.9\n"
        ))
        self.assertIsNone(actual[0]["epss"])
        self.assertIsNone(actual[0]["epss_percentile"])
        self.assertEqual(metadata["epss_count"], 0)

    def test_truncated_epss_clears_all_scores(self):
        actual, metadata = self.collect("epss", gzip.compress(
            b"cve,epss,percentile\nCVE-2026-12345,0.8,0.9\n"
        )[:-4])
        self.assertIsNone(actual[0]["epss"])
        self.assertEqual(metadata["epss_count"], 0)


if __name__ == "__main__":
    unittest.main()
