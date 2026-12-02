
import unittest

from unittest.mock import Mock, patch, call

import requests

from intelligence.api_retry import get_with_retry


URL = "https://example.invalid/feed"


def response(status, retry_after=None):

    result = Mock(status_code=status)

    result.headers = (
        {}
        if retry_after is None
        else {"Retry-After": retry_after}
    )

    return result


class TestCollectorRetry(unittest.TestCase):

    def setUp(self):

        self.get = Mock()

        sleeper = patch(
            "intelligence.api_retry.time.sleep"
        )

        self.sleep = sleeper.start()

        self.addCleanup(sleeper.stop)

        jitter = patch(
            "intelligence.api_retry.random.uniform",
            return_value=0
        )

        jitter.start()

        self.addCleanup(jitter.stop)

    def request(self, **kwargs):

        return get_with_retry(
            URL,
            get=self.get,
            **kwargs
        )

    def test_default_timeout(self):

        self.get.return_value = response(200)

        self.request()

        self.get.assert_called_once_with(
            URL,
            timeout=(5, 20)
        )

        self.sleep.assert_not_called()

    def test_parameters_preserved(self):

        self.get.return_value = response(200)

        self.request(
            timeout=(3, 15),
            params={"startIndex": 0},
            allow_redirects=False
        )

        self.get.assert_called_once_with(
            URL,
            timeout=(3, 15),
            params={"startIndex": 0},
            allow_redirects=False
        )

    def test_transient_statuses(self):

        for status in (429, 500, 502, 503, 504):

            with self.subTest(status=status):

                self.get.reset_mock()

                first = response(status)

                final = response(200)

                self.get.side_effect = [
                    first,
                    final
                ]

                self.assertIs(
                    self.request(),
                    final
                )

                first.close.assert_called_once()

                final.close.assert_not_called()

                self.assertEqual(
                    self.get.call_count,
                    2
                )

    def test_network_errors(self):

        for error in (
            requests.ConnectionError,
            requests.Timeout
        ):

            with self.subTest(error=error):

                self.get.reset_mock()

                final = response(200)

                self.get.side_effect = [
                    error(),
                    final
                ]

                self.assertIs(
                    self.request(),
                    final
                )

                self.assertEqual(
                    self.get.call_count,
                    2
                )

    def test_retry_limit(self):

        first, second, final = [
            response(503)
            for _ in range(3)
        ]

        self.get.side_effect = [
            first,
            second,
            final
        ]

        self.assertIs(
            self.request(),
            final
        )

        self.assertEqual(
            self.get.call_count,
            3
        )

        self.assertEqual(
            self.sleep.call_args_list,
            [
                call(2.0),
                call(4.0)
            ]
        )

        first.close.assert_called_once()

        second.close.assert_called_once()

        final.close.assert_not_called()

    def test_permanent_statuses(self):

        for status in (400, 401, 403, 404):

            with self.subTest(status=status):

                self.get.reset_mock()

                self.get.return_value = response(
                    status
                )

                self.assertEqual(
                    self.request().status_code,
                    status
                )

                self.get.assert_called_once()

        self.sleep.assert_not_called()

    def test_tls_failure(self):

        self.get.side_effect = (
            requests.exceptions.SSLError()
        )

        with self.assertRaises(
            requests.exceptions.SSLError
        ):

            self.request()

        self.get.assert_called_once()

        self.sleep.assert_not_called()

    def test_retry_after(self):

        self.get.side_effect = [
            response(429, "10"),
            response(200)
        ]

        self.request()

        self.sleep.assert_called_once_with(
            10.0
        )

    def test_excessive_retry_after(self):

        self.get.return_value = response(
            429,
            "3600"
        )

        self.assertEqual(
            self.request().status_code,
            429
        )

        self.get.assert_called_once()

        self.sleep.assert_not_called()

    def test_invalid_timeouts(self):

        for value in (
            None,
            0,
            -1,
            float("inf"),
            float("nan"),
            True,
            "20",
            (5, None),
            (5,),
            (5, 0)
        ):

            with self.subTest(value=value):

                with self.assertRaises(
                    ValueError
                ):

                    self.request(
                        timeout=value
                    )

        self.get.assert_not_called()

    def test_default_requests_get(self):

        with patch(
            "intelligence.api_retry.requests.get"
        ) as get:

            get.return_value = response(200)

            self.assertEqual(
                get_with_retry(URL).status_code,
                200
            )

            get.assert_called_once_with(
                URL,
                timeout=(5, 20)
            )


if __name__ == "__main__":

    unittest.main()
