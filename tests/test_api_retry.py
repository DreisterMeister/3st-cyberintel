
import unittest

from unittest.mock import Mock, patch

import requests

from intelligence.api_retry import (
    post_with_retry,
    parse_retry_after,
    calculate_delay
)


TEST_URL = "https://example.invalid/api"


def make_response(status, headers=None):

    response = Mock()

    response.status_code = status
    response.headers = headers or {}

    return response


class TestAPIRetry(unittest.TestCase):

    def setUp(self):

        self.post = Mock()

        sleep_patch = patch(
            "intelligence.api_retry.time.sleep"
        )

        self.sleep = sleep_patch.start()

        self.addCleanup(
            sleep_patch.stop
        )

        jitter_patch = patch(
            "intelligence.api_retry.random.uniform",
            return_value=0
        )

        jitter_patch.start()

        self.addCleanup(
            jitter_patch.stop
        )

    def request(self):

        return post_with_retry(
            TEST_URL,
            post=self.post,
            timeout=(10, 180),
            allow_redirects=False
        )

    def test_success_without_retry(self):

        self.post.return_value = (
            make_response(200)
        )

        result = self.request()

        self.assertEqual(
            result.status_code,
            200
        )

        self.post.assert_called_once()
        self.sleep.assert_not_called()

    def test_retry_after_connection_error(self):

        self.post.side_effect = [

            requests.ConnectionError(
                "Synthetic connection failure"
            ),

            make_response(200)
        ]

        result = self.request()

        self.assertEqual(
            result.status_code,
            200
        )

        self.assertEqual(
            self.post.call_count,
            2
        )

        self.sleep.assert_called_once_with(
            2.0
        )

    def test_retry_after_timeout(self):

        self.post.side_effect = [

            requests.Timeout(
                "Synthetic timeout"
            ),

            make_response(200)
        ]

        result = self.request()

        self.assertEqual(
            result.status_code,
            200
        )

        self.assertEqual(
            self.post.call_count,
            2
        )

    def test_retry_after_http_503(self):

        self.post.side_effect = [

            make_response(503),

            make_response(200)
        ]

        result = self.request()

        self.assertEqual(
            result.status_code,
            200
        )

        self.assertEqual(
            self.post.call_count,
            2
        )

    def test_http_429_retry_after(self):

        self.post.side_effect = [

            make_response(
                429,
                {"Retry-After": "10"}
            ),

            make_response(200)
        ]

        result = self.request()

        self.assertEqual(
            result.status_code,
            200
        )

        self.sleep.assert_called_once_with(
            10.0
        )

    def test_retry_limit_http_error(self):

        self.post.return_value = (
            make_response(503)
        )

        result = self.request()

        self.assertEqual(
            result.status_code,
            503
        )

        self.assertEqual(
            self.post.call_count,
            3
        )

        self.assertEqual(
            self.sleep.call_count,
            2
        )

    def test_retry_limit_connection_error(self):

        self.post.side_effect = (
            requests.ConnectionError(
                "Synthetic failure"
            )
        )

        with self.assertRaises(
            requests.ConnectionError
        ):

            self.request()

        self.assertEqual(
            self.post.call_count,
            3
        )

        self.assertEqual(
            self.sleep.call_count,
            2
        )

    def test_no_retry_permanent_errors(self):

        for status in (400, 401, 402, 403, 404):

            with self.subTest(status=status):

                self.post.reset_mock()
                self.sleep.reset_mock()

                self.post.return_value = (
                    make_response(status)
                )

                result = self.request()

                self.assertEqual(
                    result.status_code,
                    status
                )

                self.post.assert_called_once()
                self.sleep.assert_not_called()

    def test_tls_error_not_retried(self):

        self.post.side_effect = (
            requests.exceptions.SSLError(
                "Synthetic TLS failure"
            )
        )

        with self.assertRaises(
            requests.exceptions.SSLError
        ):

            self.request()

        self.post.assert_called_once()
        self.sleep.assert_not_called()

    def test_exponential_backoff(self):

        self.post.side_effect = [

            make_response(503),

            make_response(503),

            make_response(200)
        ]

        self.request()

        delays = [

            call.args[0]

            for call in self.sleep.call_args_list
        ]

        self.assertEqual(
            delays,
            [2.0, 4.0]
        )

    def test_excessive_retry_after(self):

        self.post.return_value = (
            make_response(
                429,
                {"Retry-After": "3600"}
            )
        )

        result = self.request()

        self.assertEqual(
            result.status_code,
            429
        )

        self.post.assert_called_once()
        self.sleep.assert_not_called()

    def test_invalid_retry_after(self):

        for value in (
            None,
            "",
            "invalid",
            "-5",
            "nan",
            "inf"
        ):

            with self.subTest(value=value):

                self.assertIsNone(
                    parse_retry_after(value)
                )

    def test_retry_after_seconds(self):

        self.assertEqual(
            parse_retry_after("15"),
            15.0
        )

    def test_retry_after_http_date(self):

        result = parse_retry_after(
            "Wed, 01 Jan 2098 00:00:00 GMT"
        )

        self.assertIsNotNone(result)

        self.assertGreater(
            result,
            0
        )

    def test_maximum_delay(self):

        self.assertEqual(
            calculate_delay(20),
            30.0
        )

    def test_request_parameters_preserved(self):

        self.post.return_value = (
            make_response(200)
        )

        self.request()

        self.post.assert_called_once_with(

            TEST_URL,

            timeout=(10, 180),

            allow_redirects=False
        )

    def test_retry_after_not_shortened(self):

        self.assertEqual(
            calculate_delay(1, 25.0),
            25.0
        )


if __name__ == "__main__":

    unittest.main()
