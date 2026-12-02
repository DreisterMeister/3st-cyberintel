import unittest
import json
from unittest.mock import Mock, patch

import requests
import main
from collectors import kev, epss, nvd
from intelligence import api_retry
from intelligence.runtime_budget import (
    RuntimeBudget, BudgetExhausted, check_budget, collection_budget, budget_sleep
)


class TestRuntimeBudget(unittest.TestCase):
    def test_creation_and_monotonic_remaining(self):
        clock = Mock(side_effect=[10, 12, 15])
        budget = RuntimeBudget(5, clock)
        self.assertEqual(budget.remaining(), 3)
        self.assertEqual(budget.remaining(), 0)

    def test_invalid_budget(self):
        for value in (True, 0, -1, float("inf"), float("nan")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                RuntimeBudget(value)

    def test_exhausted(self):
        with collection_budget(RuntimeBudget(1, Mock(side_effect=[0, 2]))), \
             self.assertRaises(BudgetExhausted):
            check_budget()

    def test_exact_required_window_rejected(self):
        with collection_budget(RuntimeBudget(10, lambda: 0)), self.assertRaises(BudgetExhausted):
            check_budget(10)

    def test_context_resets_for_ai(self):
        with self.assertRaises(BudgetExhausted), collection_budget(RuntimeBudget(1, Mock(side_effect=[0, 2]))):
            check_budget()
        check_budget(10000)

    def test_delay_cannot_fit(self):
        sleep = Mock()
        with collection_budget(RuntimeBudget(5, lambda: 0)), self.assertRaises(BudgetExhausted):
            budget_sleep(6, sleep=sleep)
        sleep.assert_not_called()

    def test_retry_reservation(self):
        sleep = Mock()
        with collection_budget(RuntimeBudget(10, lambda: 0)), self.assertRaises(BudgetExhausted):
            budget_sleep(2, sleep=sleep, reserve=9)
        sleep.assert_not_called()

    def test_request_not_started_when_insufficient(self):
        get = Mock()
        with collection_budget(RuntimeBudget(10, lambda: 0)), self.assertRaises(BudgetExhausted):
            api_retry.get_with_retry("https://example.invalid", get=get)
        get.assert_not_called()

    def test_retry_after_cannot_fit_closes_response(self):
        response = Mock(status_code=429, headers={"Retry-After": "20"})
        get = Mock(return_value=response)
        with collection_budget(RuntimeBudget(30, lambda: 0)), \
             patch.object(api_retry.time, "sleep") as sleep, self.assertRaises(BudgetExhausted):
            api_retry.get_with_retry("https://example.invalid", get=get, timeout=(5, 10))
        sleep.assert_not_called()
        get.assert_called_once()
        response.close.assert_called_once()

    def test_network_retry_cannot_fit(self):
        clock = Mock(side_effect=[0, 0, 29])
        get = Mock(side_effect=requests.Timeout())
        with collection_budget(RuntimeBudget(30, clock)), patch.object(api_retry.time, "sleep") as sleep, \
             self.assertRaises(BudgetExhausted):
            api_retry.get_with_retry("https://example.invalid", get=get, timeout=(5, 10))
        get.assert_called_once()
        sleep.assert_not_called()

    def test_kev_stream_cleanup(self):
        response = Mock(status_code=200)
        response.iter_content.return_value = [b"{}"]
        with collection_budget(RuntimeBudget(1, Mock(side_effect=[0, 2]))), \
             patch.object(kev, "get_with_retry", return_value=response), self.assertRaises(BudgetExhausted):
            kev.collect_kev()
        response.close.assert_called_once()

    def test_epss_stream_cleanup(self):
        response = Mock(status_code=200, headers={})
        response.iter_content.return_value = [b"bytes"]
        with collection_budget(RuntimeBudget(1, Mock(side_effect=[0, 2]))), \
             patch.object(epss, "get_with_retry", return_value=response), self.assertRaises(BudgetExhausted):
            epss.download_dataset()
        response.close.assert_called_once()

    def test_epss_decompression_check(self):
        import gzip
        with collection_budget(RuntimeBudget(1, Mock(side_effect=[0, 2]))), self.assertRaises(BudgetExhausted):
            epss.parse_dataset(gzip.compress(b"cve,epss,percentile\n"), set())

    def test_nvd_response_cleanup(self):
        response = Mock()
        with collection_budget(RuntimeBudget(1, Mock(side_effect=[0, 2]))), \
             patch.object(nvd, "get_with_retry", return_value=response), self.assertRaises(BudgetExhausted):
            nvd.collect_cves()
        response.close.assert_called_once()

    def test_nvd_pagination_delay_reserves_request(self):
        elapsed = [0]
        def page():
            elapsed[0] = 80
            return {"startIndex": 0, "totalResults": 2, "resultsPerPage": 1,
                    "vulnerabilities": [{"cve": {"id": "CVE-2026-12345",
                        "published": "2026-12-02T00:00:00", "lastModified": "2026-12-02T00:00:00"}}]}
        response = Mock(status_code=200)
        response.json.side_effect = page
        response.headers = {}
        response.iter_content.side_effect = lambda **kwargs: [json.dumps(response.json()).encode()]
        with collection_budget(RuntimeBudget(100, lambda: elapsed[0])), \
             patch.object(nvd, "get_with_retry", return_value=response) as get, \
             patch.object(nvd.time, "sleep") as sleep, self.assertRaises(BudgetExhausted):
            nvd.collect_cves()
        get.assert_called_once()
        sleep.assert_not_called()
        response.close.assert_called_once()

    def test_interrupted_collection_preserves_cache(self):
        cached = {"data": [], "cached_at": "2026-12-01T00:00:00Z", "age_seconds": 60}
        with patch.object(main, "save_cache") as save, patch.object(main, "load_cache", return_value=cached):
            data, fresh, info = main.collect_with_cache("nvd", Mock(side_effect=BudgetExhausted()), main.validate_cves)
        save.assert_not_called()
        self.assertEqual(data, [])
        self.assertFalse(fresh)
        self.assertEqual(info["last_success"], cached["cached_at"])
        self.assertEqual(info["status"], "cached")
        self.assertTrue(info["cache_used"])
        self.assertTrue(info["available"])

    def test_unavailable_does_not_invent_success(self):
        with patch.object(main, "load_cache", return_value=None):
            _, fresh, info = main.collect_with_cache("nvd", Mock(side_effect=BudgetExhausted()), main.validate_cves)
        self.assertFalse(fresh)
        self.assertIsNone(info["last_success"])
        self.assertIsNone(info["age_seconds"])
        self.assertFalse(info["available"])


if __name__ == "__main__":
    unittest.main()
