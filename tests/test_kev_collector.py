import json
import unittest

from copy import deepcopy
from unittest.mock import Mock, patch

import requests

from collectors import kev


def catalog():
    return {
        "catalogVersion": "2026.12.02",
        "dateReleased": "2026-12-02T12:00:00.000Z",
        "count": 1,
        "vulnerabilities": [{
            "cveID": "CVE-2026-12345",
            "vendorProject": "Synthetic Vendor",
            "product": "Synthetic Product",
            "vulnerabilityName": "Synthetic vulnerability",
            "dateAdded": "2026-12-01",
            "shortDescription": "Synthetic description",
            "requiredAction": "Apply vendor remediation.",
            "dueDate": "2026-12-20",
            "knownRansomwareCampaignUse": "Unknown"
        }]
    }


def response(data=None, status=200, raw=None):
    result = Mock(status_code=status, headers={})
    result.iter_content.return_value = [
        raw if raw is not None else json.dumps(data).encode()
    ]
    return result


class TestKEVCollector(unittest.TestCase):
    def fetch(self, data=None, raw=None, status=200):
        result = response(catalog() if data is None else data, status, raw)
        self.addCleanup(lambda: result.close.assert_called_once())
        with patch.object(kev, "get_with_retry", return_value=result):
            return kev.collect_kev()

    def test_valid_catalog_and_request_contract(self):
        result = response(catalog())
        with patch.object(kev, "get_with_retry", return_value=result) as get:
            actual = kev.collect_kev()
        self.assertEqual(actual["CVE-2026-12345"], catalog()["vulnerabilities"][0])
        get.assert_called_once_with(
            kev.KEV_URL, timeout=kev.HTTP_TIMEOUT, allow_redirects=False,
            stream=True, headers={"User-Agent": "3ST-CyberIntel/0.1.0",
                                  "Accept-Encoding": "identity"}
        )
        result.close.assert_called_once()

    def test_shared_retry_integration(self):
        unavailable = response(status=503)
        valid = response(catalog())
        with patch("intelligence.api_retry.requests.get", side_effect=[unavailable, valid]) as get, \
             patch("intelligence.api_retry.time.sleep"):
            self.assertIn("CVE-2026-12345", kev.collect_kev())
        self.assertEqual(get.call_count, 2)
        unavailable.close.assert_called_once()
        valid.close.assert_called_once()

    def test_http_failure_closes_response(self):
        result = response(status=403)
        result.raise_for_status.side_effect = requests.HTTPError()
        with patch.object(kev, "get_with_retry", return_value=result):
            with self.assertRaises(requests.HTTPError):
                kev.collect_kev()
        result.close.assert_called_once()

    def test_unexpected_status_rejected(self):
        for status in (204, 206, 301, 302, 304):
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.fetch(status=status)

    def test_invalid_json(self):
        with self.assertRaises(ValueError):
            self.fetch(raw=b'{"count":')

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            self.fetch(raw=b'{"count": 1, "count": 2}')

    def test_top_level_types(self):
        for data in ([], "catalog", 1, True):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.fetch(data)

    def test_required_metadata(self):
        for field in ("catalogVersion", "dateReleased", "count", "vulnerabilities"):
            data = catalog()
            del data[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.fetch(data)

    def test_invalid_metadata(self):
        for field, values in {
            "catalogVersion": (None, 1, "", " "),
            "dateReleased": (None, 1, "2026-12-02", "2026-12-02T12:00:00", "invalid"),
            "vulnerabilities": ({}, "records", None)
        }.items():
            for value in values:
                data = catalog()
                data[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.fetch(data)

    def test_declared_count(self):
        for count in (0, -1, 2, True, 1.0, "1", None):
            data = catalog()
            data["count"] = count
            with self.subTest(count=count), self.assertRaises(ValueError):
                self.fetch(data)

    def test_empty_catalog(self):
        data = catalog()
        data.update(count=0, vulnerabilities=[])
        with self.assertRaises(ValueError):
            self.fetch(data)

    def test_incomplete_catalog(self):
        data = catalog()
        data["count"] = 2
        with self.assertRaises(ValueError):
            self.fetch(data)

    def test_invalid_record(self):
        for record in (None, [], "record"):
            data = catalog()
            data["vulnerabilities"] = [record]
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.fetch(data)

    def test_invalid_cve_identifiers(self):
        for cve_id in (None, 123, "cve-2026-1234", "CVE-26-1234", "CVE-2026-123", "CVE-2026-1234\n"):
            data = catalog()
            data["vulnerabilities"][0]["cveID"] = cve_id
            with self.subTest(cve_id=cve_id), self.assertRaises(ValueError):
                self.fetch(data)

    def test_duplicate_records(self):
        data = catalog()
        data["vulnerabilities"].append(deepcopy(data["vulnerabilities"][0]))
        data["count"] = 2
        with self.assertRaises(ValueError):
            self.fetch(data)

    def test_required_record_fields(self):
        for field in (*kev.REQUIRED_TEXT_FIELDS, "dateAdded", "dueDate", "cveID"):
            data = catalog()
            del data["vulnerabilities"][0][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.fetch(data)

    def test_downstream_text_validation(self):
        for field in kev.REQUIRED_TEXT_FIELDS:
            for value in (None, [], 1, "", " "):
                data = catalog()
                data["vulnerabilities"][0][field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.fetch(data)

    def test_record_dates(self):
        for field in ("dateAdded", "dueDate"):
            for value in ("2026-02-30", "20261201", "2026-12-01T00:00:00Z", None):
                data = catalog()
                data["vulnerabilities"][0][field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.fetch(data)

    def test_optional_ransomware_status(self):
        data = catalog()
        data["vulnerabilities"][0]["knownRansomwareCampaignUse"] = False
        with self.assertRaises(ValueError):
            self.fetch(data)
        del data["vulnerabilities"][0]["knownRansomwareCampaignUse"]
        self.assertIn("CVE-2026-12345", self.fetch(data))

    def test_download_limit(self):
        with patch.object(kev, "MAX_CATALOG_BYTES", 8), self.assertRaises(ValueError):
            self.fetch()

    def test_stream_failure_closes_response(self):
        result = response(catalog())
        result.iter_content.side_effect = requests.ConnectionError()
        with patch.object(kev, "get_with_retry", return_value=result), \
             self.assertRaises(requests.ConnectionError):
            kev.collect_kev()
        result.close.assert_called_once()

    def test_enrichment_membership_and_fields(self):
        cves = [{"id": "CVE-2026-12345"}, {"id": "CVE-2026-99999"}]
        actual = kev.enrich_with_kev(cves, self.fetch())
        self.assertIs(actual, cves)
        self.assertIs(actual[0]["kev"], True)
        self.assertIs(actual[1]["kev"], False)
        self.assertEqual(actual[0]["vendor"], "Synthetic Vendor")
        self.assertEqual(actual[0]["required_action"], "Apply vendor remediation.")


if __name__ == "__main__":
    unittest.main()
