import gzip
import unittest

from unittest.mock import Mock, patch

import requests

from collectors import epss


METADATA = "#model_version:v2026.06.15,score_date:2026-12-02T00:00:00+0000\n"
CSV = "cve,epss,percentile\nCVE-2026-12345,0.75,0.95\n"


def response(text=METADATA + CSV, raw=None, status=200, headers=None):
    content = raw if raw is not None else gzip.compress(text.encode())
    result = Mock(status_code=status, headers=headers or {})
    result.iter_content.return_value = [content]
    return result


class TestEPSSCollector(unittest.TestCase):
    def fetch(self, text=METADATA + CSV, raw=None, requested=None):
        result = response(text=text, raw=raw)
        self.addCleanup(lambda: result.close.assert_called_once())
        with patch.object(epss, "get_with_retry", return_value=result):
            return epss.collect_epss(["CVE-2026-12345"] if requested is None else requested)

    def test_valid_dataset_and_request_contract(self):
        result = response()
        with patch.object(epss, "get_with_retry", return_value=result) as get:
            actual = epss.collect_epss(["CVE-2026-12345"])
        self.assertEqual(actual, {"CVE-2026-12345": {"epss": 0.75, "percentile": 0.95}})
        get.assert_called_once_with(
            epss.EPSS_URL, timeout=epss.HTTP_TIMEOUT, allow_redirects=False,
            stream=True, headers={"User-Agent": "3ST-CyberIntel/0.1.0",
                                  "Accept-Encoding": "identity"}
        )
        result.close.assert_called_once()

    def test_shared_retry_integration(self):
        unavailable = response(status=503)
        valid = response()
        with patch("intelligence.api_retry.requests.get", side_effect=[unavailable, valid]) as get, \
             patch("intelligence.api_retry.time.sleep"):
            self.assertIn("CVE-2026-12345", epss.collect_epss(["CVE-2026-12345"]))
        self.assertEqual(get.call_count, 2)
        unavailable.close.assert_called_once()
        valid.close.assert_called_once()

    def test_http_failure_closes_response(self):
        result = response(status=404)
        result.raise_for_status.side_effect = requests.HTTPError()
        with patch.object(epss, "get_with_retry", return_value=result), \
             self.assertRaises(requests.HTTPError):
            epss.collect_epss([])
        result.close.assert_called_once()

    def test_unexpected_http_status(self):
        for status in (204, 206, 304):
            result = response(status=status)
            with self.subTest(status=status), \
                 patch.object(epss, "get_with_retry", return_value=result), \
                 self.assertRaises(ValueError):
                epss.collect_epss([])
            result.close.assert_called_once()

    def test_safe_redirect(self):
        redirect = response(status=302, headers={"Location": "/epss_scores-2026-12-02.csv.gz"})
        valid = response()
        with patch.object(epss, "get_with_retry", side_effect=[redirect, valid]) as get:
            self.assertIn("CVE-2026-12345", epss.collect_epss(["CVE-2026-12345"]))
        self.assertEqual(get.call_args_list[1].args[0],
                         "https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz")
        redirect.close.assert_called_once()
        valid.close.assert_called_once()

    def test_unsafe_redirects(self):
        for location in (
            None, "http://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            "https://evil.invalid/epss_scores-current.csv.gz",
            "https://epss.empiricalsecurity.com.evil.invalid/epss_scores-current.csv.gz",
            "https://user:secret@epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            "https://epss.empiricalsecurity.com:444/epss_scores-current.csv.gz",
            "/other.gz", "/epss_scores-current.csv.gz?target=elsewhere",
            "/epss_scores-current.csv.gz#fragment"
        ):
            result = response(status=302, headers={"Location": location})
            with self.subTest(location=location), \
                 patch.object(epss, "get_with_retry", return_value=result) as get, \
                 self.assertRaises(ValueError):
                epss.collect_epss([])
            get.assert_called_once()
            result.close.assert_called_once()

    def test_redirect_loop(self):
        result = response(status=302, headers={"Location": epss.EPSS_URL})
        with patch.object(epss, "get_with_retry", return_value=result) as get, \
             self.assertRaises(ValueError):
            epss.collect_epss([])
        get.assert_called_once()
        result.close.assert_called_once()

    def test_redirect_limit(self):
        redirects = [response(status=302, headers={"Location": f"/epss_scores-2026-12-0{i}.csv.gz"})
                     for i in range(1, epss.MAX_REDIRECTS + 2)]
        with patch.object(epss, "get_with_retry", side_effect=redirects), \
             self.assertRaises(ValueError):
            epss.collect_epss([])
        for result in redirects:
            result.close.assert_called_once()

    def test_invalid_gzip(self):
        for raw in (b"not gzip", b"", b"\x1f\x8b\x08\x00broken"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, OSError, EOFError)):
                self.fetch(raw=raw)

    def test_truncated_gzip(self):
        with self.assertRaises((OSError, EOFError)):
            self.fetch(raw=gzip.compress((METADATA + CSV).encode())[:-4])

    def test_corrupt_gzip_crc(self):
        content = bytearray(gzip.compress((METADATA + CSV).encode()))
        content[-8] ^= 0xFF
        with self.assertRaises(OSError):
            self.fetch(raw=content)

    def test_gzip_deflate_error_normalized(self):
        with patch.object(epss.gzip.GzipFile, "readline", side_effect=epss.zlib.error("synthetic")), \
             self.assertRaises(ValueError):
            self.fetch()

    def test_csv_headers(self):
        for header in ("", "cve,epss\n", "cve,epss,epss\n", "cve,epss,percentile,extra\n"):
            with self.subTest(header=header), self.assertRaises(ValueError):
                self.fetch(text=METADATA + header)

    def test_reordered_columns(self):
        actual = self.fetch(text="percentile,cve,epss\n0.95,CVE-2026-12345,0.75\n")
        self.assertEqual(actual["CVE-2026-12345"]["epss"], 0.75)

    def test_invalid_csv_rows(self):
        for row in ("\n", "CVE-2026-12345,0.75\n", "CVE-2026-12345,0.75,0.95,extra\n",
                    '"CVE-2026-12345,0.75,0.95\n'):
            with self.subTest(row=row), self.assertRaises((ValueError, epss.csv.Error)):
                self.fetch(text="cve,epss,percentile\n" + row)

    def test_invalid_utf8(self):
        with self.assertRaises(ValueError):
            self.fetch(raw=gzip.compress(b"cve,epss,percentile\n\xff,0.1,0.2\n"))

    def test_invalid_cve_identifiers(self):
        for cve_id in ("CVE-2026-123", "cve-2026-12345", "CVE-26-12345", ""):
            with self.subTest(cve_id=cve_id), self.assertRaises(ValueError):
                self.fetch(text=f"cve,epss,percentile\n{cve_id},0.1,0.2\n")

    def test_duplicate_records(self):
        with self.assertRaises(ValueError):
            self.fetch(text=METADATA + CSV + "CVE-2026-12345,0.2,0.3\n")

    def test_invalid_probabilities(self):
        for number in ("-0.1", "1.1", "NaN", "nan", "inf", "-inf", "1e999", "", "word", "0_1", " 0.1"):
            for field in ("epss", "percentile"):
                values = {"epss": "0.1", "percentile": "0.2", field: number}
                with self.subTest(number=number, field=field), self.assertRaises(ValueError):
                    self.fetch(text=f"cve,epss,percentile\nCVE-2026-12345,{values['epss']},{values['percentile']}\n")

    def test_probability_boundaries(self):
        actual = self.fetch(text="cve,epss,percentile\nCVE-2026-12345,0,1\n")
        self.assertEqual(actual["CVE-2026-12345"], {"epss": 0.0, "percentile": 1.0})

    def test_missing_scores_are_unknown(self):
        scores = self.fetch(requested=["CVE-2026-99999"])
        self.assertEqual(scores, {})
        cves = [{"id": "CVE-2026-99999", "epss": 0.5, "epss_percentile": 0.5}]
        self.assertIs(epss.enrich_with_epss(cves, scores), cves)
        self.assertIsNone(cves[0]["epss"])
        self.assertIsNone(cves[0]["epss_percentile"])

    def test_invalid_unrequested_rows_reject_entire_dataset(self):
        with self.assertRaises(ValueError):
            self.fetch(text=METADATA + CSV + "CVE-2026-99999,NaN,0.5\n")

    def test_validates_trailer_after_match(self):
        with self.assertRaises(EOFError):
            self.fetch(raw=gzip.compress((METADATA + CSV).encode())[:-8])

    def test_no_metadata_legacy_format_and_bom(self):
        self.assertIn("CVE-2026-12345", self.fetch(text="\ufeff" + CSV))

    def test_metadata_validation(self):
        for line in (
            "#model_version:bad,score_date:2026-12-02\n",
            "#model_version:v2026.02.30,score_date:2026-12-02\n",
            "#model_version:v2026.06.15\n",
            "#model_version:v2026.06.15,score_date:2026-02-30\n",
            "#model_version:v2026.06.15,score_date:2026-12-02T00:00:00\n",
            "#model_version:v2026.06.15,score_date:bad\n",
            "#model_version:v2026.06.15,score_date:2026-12-02,score_date:2026-12-03\n"
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.fetch(text=line + CSV)
        self.assertIn("CVE-2026-12345", self.fetch(text="#model_version:v2026.06.15,score_date:2026-12-02\n" + CSV))

    def test_late_or_repeated_metadata(self):
        for text in (METADATA + METADATA + CSV, CSV + METADATA):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.fetch(text=text)

    def test_empty_dataset(self):
        with self.assertRaises(ValueError):
            self.fetch(text=METADATA + "cve,epss,percentile\n")

    def test_unterminated_row_rejected(self):
        with self.assertRaises(ValueError):
            self.fetch(text=(METADATA + CSV).rstrip("\n"))

    def test_compressed_download_limit(self):
        with patch.object(epss, "MAX_COMPRESSED_BYTES", 8), self.assertRaises(ValueError):
            self.fetch()

    def test_content_length_validation(self):
        for length in ("0", "-1", "invalid", str(epss.MAX_COMPRESSED_BYTES + 1), "1"):
            result = response(headers={"Content-Length": length})
            with self.subTest(length=length), patch.object(epss, "get_with_retry", return_value=result), \
                 self.assertRaises(ValueError):
                epss.collect_epss([])
            result.close.assert_called_once()

    def test_content_encoding_rejected(self):
        result = response(headers={"Content-Encoding": "gzip"})
        with patch.object(epss, "get_with_retry", return_value=result), self.assertRaises(ValueError):
            epss.collect_epss([])
        result.close.assert_called_once()

    def test_decompressed_byte_limit(self):
        with patch.object(epss, "MAX_DECOMPRESSED_BYTES", 16), self.assertRaises(ValueError):
            self.fetch()

    def test_line_limit(self):
        with patch.object(epss, "MAX_LINE_BYTES", 16), self.assertRaises(ValueError):
            self.fetch()

    def test_record_limit(self):
        with patch.object(epss, "MAX_RECORDS", 1), self.assertRaises(ValueError):
            self.fetch(text=METADATA + CSV + "CVE-2026-99999,0.1,0.2\n")

    def test_stream_failure_cleanup(self):
        result = response()
        result.iter_content.side_effect = requests.ConnectionError()
        with patch.object(epss, "get_with_retry", return_value=result), self.assertRaises(requests.ConnectionError):
            epss.collect_epss([])
        result.close.assert_called_once()

    def test_invalid_requested_ids(self):
        for requested in ("CVE-2026-12345", [None], ["bad"]):
            with self.subTest(requested=requested), patch.object(epss, "get_with_retry") as get, \
                 self.assertRaises(ValueError):
                epss.collect_epss(requested)
            get.assert_not_called()

    def test_enrichment_preserves_values(self):
        cves = [{"id": "CVE-2026-12345"}]
        actual = epss.enrich_with_epss(cves, self.fetch())
        self.assertIs(actual, cves)
        self.assertEqual(actual[0]["epss"], 0.75)
        self.assertEqual(actual[0]["epss_percentile"], 0.95)


if __name__ == "__main__":
    unittest.main()
