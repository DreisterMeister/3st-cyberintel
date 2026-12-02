
import unittest
import json

from unittest.mock import Mock, patch

import requests

from collectors import nvd


def record(number=1, **changes):

    cve = {

        "id": f"CVE-2026-{number:04d}",

        "published": "2026-12-01T12:00:00.000",

        "lastModified": "2026-12-01T13:00:00.000",

        "descriptions": [],

        "metrics": {}
    }

    cve.update(changes)

    return {"cve": cve}


def page(index, total, entries, size=None):

    response = Mock(status_code=200)
    response.headers = {}
    # Serialize the same controlled payload at read time, preserving mutations
    # and all existing pagination/schema/security assertions.
    response.iter_content.side_effect = lambda **kwargs: [json.dumps(response.json()).encode()]

    response.json.return_value = {

        "startIndex": index,

        "totalResults": total,

        "resultsPerPage": (
            len(entries) if size is None else size
        ),

        "vulnerabilities": entries
    }

    return response


class TestNVDCollector(unittest.TestCase):

    def setUp(self):

        get = patch.object(
            nvd,
            "get_with_retry"
        )

        self.get = get.start()

        self.addCleanup(get.stop)

        sleep = patch.object(
            nvd.time,
            "sleep"
        )

        self.sleep = sleep.start()

        self.addCleanup(sleep.stop)

    def test_multiple_pages(self):

        first = page(
            0,
            3,
            [record(1), record(2)]
        )

        second = page(
            2,
            3,
            [record(3)]
        )

        self.get.side_effect = [
            first,
            second
        ]

        self.assertEqual(
            len(nvd.collect_cves()),
            3
        )

        self.assertEqual(

            [
                c.kwargs["params"]["startIndex"]
                for c in self.get.call_args_list
            ],

            [0, 2]
        )

        self.sleep.assert_called_once_with(6)

        first.close.assert_called_once()

        second.close.assert_called_once()

    def test_empty_dataset(self):

        self.get.return_value = page(
            0,
            0,
            []
        )

        self.assertEqual(
            nvd.collect_cves(),
            []
        )

    def test_invalid_metadata(self):

        for field, value in [

            ("startIndex", 1),

            ("totalResults", True),

            ("resultsPerPage", -1),

            ("vulnerabilities", None)
        ]:

            with self.subTest(field=field):

                response = page(
                    0,
                    1,
                    [record()]
                )

                response.json.return_value[field] = value

                self.get.return_value = response

                with self.assertRaises(ValueError):

                    nvd.collect_cves()

    def test_total_changes(self):

        self.get.side_effect = [

            page(0, 2, [record(1)]),

            page(1, 3, [record(2)])
        ]

        with self.assertRaises(ValueError):

            nvd.collect_cves()

    def test_incomplete_page(self):

        self.get.return_value = page(

            0,

            2,

            [record()],

            size=2
        )

        with self.assertRaises(ValueError):

            nvd.collect_cves()

    def test_no_progress(self):

        self.get.return_value = page(
            0,
            2,
            []
        )

        with self.assertRaises(ValueError):

            nvd.collect_cves()

    def test_duplicate_across_pages(self):

        self.get.side_effect = [

            page(0, 2, [record()]),

            page(1, 2, [record()])
        ]

        with self.assertRaises(ValueError):

            nvd.collect_cves()

    def test_invalid_id(self):

        self.get.return_value = page(

            0,

            1,

            [record(id="invalid")]
        )

        with self.assertRaises(ValueError):

            nvd.collect_cves()

    def test_rejected_counted_not_published(self):

        self.get.return_value = page(

            0,

            2,

            [

                record(
                    1,
                    vulnStatus="Rejected"
                ),

                record(2)
            ]
        )

        self.assertEqual(

            [
                c["id"]
                for c in nvd.collect_cves()
            ],

            ["CVE-2026-0002"]
        )

    def test_missing_metrics(self):

        self.get.return_value = page(
            0,
            1,
            [record()]
        )

        result = nvd.collect_cves()[0]

        self.assertIsNone(
            result["cvss"]
        )

        self.assertEqual(
            result["severity"],
            "UNKNOWN"
        )

    def test_invalid_cvss(self):

        for score in (

            True,

            -1,

            11,

            float("nan"),

            float("inf"),

            "9.8"
        ):

            with self.subTest(score=score):

                metrics = {

                    "cvssMetricV31": [

                        {

                            "cvssData": {

                                "baseScore": score,

                                "version": "3.1",

                                "baseSeverity": "HIGH"
                            }
                        }
                    ]
                }

                self.get.return_value = page(

                    0,

                    1,

                    [record(metrics=metrics)]
                )

                with self.assertRaises(ValueError):

                    nvd.collect_cves()

    def test_valid_cvss(self):

        metrics = {

            "cvssMetricV31": [

                {

                    "cvssData": {

                        "baseScore": 9.8,

                        "version": "3.1",

                        "baseSeverity": "CRITICAL"
                    }
                }
            ]
        }

        self.get.return_value = page(

            0,

            1,

            [record(metrics=metrics)]
        )

        self.assertEqual(

            nvd.collect_cves()[0]["cvss"],

            9.8
        )

    def test_page_limit(self):

        with patch.object(
            nvd,
            "MAX_PAGES",
            1
        ):

            self.get.return_value = page(

                0,

                2,

                [record()]
            )

            with self.assertRaises(ValueError):

                nvd.collect_cves()

        self.get.assert_called_once()

        self.sleep.assert_not_called()

    def test_http_error_closes_response(self):

        response = page(
            0,
            0,
            []
        )

        response.raise_for_status.side_effect = (
            requests.HTTPError()
        )

        self.get.return_value = response

        with self.assertRaises(requests.HTTPError):

            nvd.collect_cves()

        response.close.assert_called_once()

        response.json.assert_not_called()

    def test_invalid_timestamp(self):

        self.get.return_value = page(

            0,

            1,

            [record(published="invalid")]
        )

        with self.assertRaises(ValueError):

            nvd.collect_cves()


if __name__ == "__main__":

    unittest.main()
