"""Offline source/cache/budget/AI boundary regressions with controlled UTC time."""
import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import requests
import main
from collectors import cache, news, news_cache
from intelligence import news_sources as sources, briefing
from intelligence.runtime_budget import RuntimeBudget, collection_budget, limited_budget, BudgetExhausted
from test_news_collector import source_articles, make_response
from test_fallback import TEST_CVES, TEST_METADATA

NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
ID = "the-hacker-news"


class TestNewsExpansion(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        for target, name, value in [(cache, "CACHE_DIR", self.folder),
                (news_cache, "utc_now", lambda: NOW)]:
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.data = source_articles(sources.SOURCES[ID]["name"])

    def save(self, age=0):
        news_cache.save(ID, self.data, (NOW - timedelta(seconds=age)).isoformat())

    def mutate(self, change):
        self.save()
        path = news_cache.path_for(ID)
        value = json.loads(path.read_bytes())
        change(value)
        path.write_text(json.dumps(value), encoding="utf-8")
        self.assertIsNone(news_cache.load(ID))

    def test_registry_valid(self):
        sources.validate_sources()
        self.assertEqual(len(sources.SOURCES), 8)
        self.assertEqual(len(sources.DEFERRED), 4)
        self.assertEqual(sources.MAX_TOTAL_ARTICLES, 240)
        self.assertEqual(sources.SOURCES["heise-security"]["language"], "de")

    def test_registry_rejects_bad_endpoint(self):
        bad = deepcopy(sources.SOURCES)
        bad[ID]["url"] = "http://example.invalid/feed"
        with patch.dict(sources.SOURCES, bad, clear=True), self.assertRaises(ValueError):
            sources.validate_sources()

    def test_registry_rejects_collision(self):
        bad = deepcopy(sources.SOURCES)
        bad["security-week"]["url"] = bad[ID]["url"]
        with patch.dict(sources.SOURCES, bad, clear=True), self.assertRaises(ValueError):
            sources.validate_sources()

    def test_registry_caps_count(self):
        with patch.object(sources, "MAX_SOURCES", 3), self.assertRaises(ValueError):
            sources.validate_sources()

    def test_cache_roundtrip(self):
        self.save(3600)
        result = news_cache.load(ID)
        self.assertEqual(result["data"], self.data)
        self.assertEqual(result["age_seconds"], 3600)
        self.assertEqual(result["cached_at"], (NOW - timedelta(hours=1)).isoformat())

    def test_cache_expiry(self):
        self.save(news_cache.MAX_AGE)
        self.assertIsNotNone(news_cache.load(ID))
        with patch.object(news_cache, "utc_now", return_value=NOW + timedelta(seconds=1)):
            self.assertIsNone(news_cache.load(ID))

    def test_future_cache(self):
        self.mutate(lambda p: p.update(cached_at=(NOW + timedelta(seconds=1)).isoformat()))

    def test_timezone_required(self):
        self.mutate(lambda p: p.update(cached_at="2026-12-02T11:00:00"))

    def test_source_mismatch(self):
        self.mutate(lambda p: p.update(source_id="security-week"))

    def test_endpoint_mismatch(self):
        self.mutate(lambda p: p.update(endpoint="https://example.invalid/feed"))

    def test_schema_bool(self):
        self.mutate(lambda p: p.update(schema_version=True))

    def test_wrong_article_source(self):
        self.mutate(lambda p: p["data"][0].update(source_id="security-week"))

    def test_unknown_article_fields(self):
        self.mutate(lambda p: p["data"][0].update(secret="synthetic"))

    def test_future_article(self):
        self.mutate(lambda p: p["data"][0].update(published=(NOW + timedelta(days=1)).isoformat()))

    def test_corrupt_json(self):
        self.save()
        news_cache.path_for(ID).write_bytes(b"{broken")
        self.assertIsNone(news_cache.load(ID))

    def test_duplicate_json(self):
        self.save()
        path = news_cache.path_for(ID)
        path.write_bytes(path.read_bytes().replace(b'"schema_version": 2', b'"schema_version": 2, "schema_version": 2'))
        self.assertIsNone(news_cache.load(ID))

    def test_nonfinite_json(self):
        self.save()
        path = news_cache.path_for(ID)
        path.write_bytes(path.read_bytes().replace(b'"summary": ""', b'"summary": NaN'))
        self.assertIsNone(news_cache.load(ID))

    def test_cache_read_bound(self):
        self.save()
        with patch.object(news_cache, "MAX_BYTES", 5):
            self.assertIsNone(news_cache.load(ID))

    def test_cache_write_bound_preserves_lkg(self):
        self.save()
        before = news_cache.path_for(ID).read_bytes()
        with patch.object(news_cache, "MAX_BYTES", 5), self.assertRaises(ValueError):
            self.save()
        self.assertEqual(news_cache.path_for(ID).read_bytes(), before)
        self.assertEqual(len(list(self.folder.iterdir())), 1)

    def test_interrupted_replace_preserves_lkg(self):
        self.save()
        before = news_cache.path_for(ID).read_bytes()
        with patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
            self.save()
        self.assertEqual(news_cache.path_for(ID).read_bytes(), before)
        self.assertEqual(len(list(self.folder.iterdir())), 1)

    def test_path_traversal(self):
        for value in ("../news", "nvd", "", "THE-HACKER-NEWS"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                news_cache.path_for(value)

    def test_cold_transition(self):
        cache.save_cache("news", self.data)
        with patch.object(news, "collect_feed", side_effect=requests.Timeout):
            result = news.collect_news()
        self.assertEqual(result, [])
        self.assertEqual(result.source_details["status"], "unavailable")
        self.assertTrue(cache.cache_path("news").is_file())

    def test_all_fail_with_lkg(self):
        self.save(400)
        with patch.object(news, "collect_feed", side_effect=requests.Timeout):
            result = news.collect_news()
        self.assertEqual(result, self.data)
        self.assertEqual(result.source_details["feeds"][ID]["age_seconds"], 400)
        self.assertFalse(result.source_details["complete_coverage"])
        self.assertFalse(result.source_details["fresh_coverage"])

    def test_skip_preserves_lkg_and_reserve(self):
        self.save(500)
        budget = RuntimeBudget(180, clock=lambda: 0)
        with collection_budget(budget), patch.object(news, "collect_feed") as fetch:
            result = news.collect_news()
        fetch.assert_not_called()
        self.assertEqual(budget.remaining(), 180)
        self.assertEqual(result, self.data)
        d = result.source_details["feeds"][ID]
        self.assertEqual(d["attempt_status"], "skipped_budget")
        self.assertIsNone(d["attempted_at"])
        self.assertEqual(d["last_success"], (NOW - timedelta(seconds=500)).isoformat())

    def test_child_cannot_extend_parent(self):
        clock = [0]
        parent = RuntimeBudget(10, clock=lambda: clock[0])
        with collection_budget(parent), limited_budget(15) as child:
            clock[0] = 10
            with self.assertRaises(BudgetExhausted):
                child.check()
        self.assertEqual(parent.remaining(), 0)

    def test_fair_source_allowance(self):
        clock = [0]
        parent = RuntimeBudget(240, clock=lambda: clock[0])
        def slow(name, url):
            clock[0] += news.SOURCE_SECONDS
            raise BudgetExhausted("synthetic")
        with collection_budget(parent), patch.object(news, "collect_feed", side_effect=slow) as fetch:
            result = news.collect_news()
        self.assertEqual(fetch.call_count, len(sources.SOURCES))
        self.assertEqual(parent.remaining(), 240 - len(sources.SOURCES) * news.SOURCE_SECONDS)
        self.assertEqual(result, [])

    def test_source_failure_category(self):
        with patch.object(news, "collect_feed", side_effect=ValueError("synthetic")):
            result = news.collect_news()
        self.assertTrue(all(d["failure_category"] == "validation" for d in result.source_details["feeds"].values()))

    def test_atomic_persistence_failure_keeps_live_data(self):
        with patch.object(news, "collect_feed", side_effect=lambda name, url: source_articles(name)), patch.object(news_cache, "save", side_effect=OSError):
            result = news.collect_news()
        self.assertEqual(len(result), len(sources.SOURCES))
        self.assertTrue(result.source_details["fresh_coverage"])
        self.assertTrue(all(not d["cache_persisted"] for d in result.source_details["feeds"].values()))

    def test_url_normalization(self):
        self.assertEqual(sources.normalize_url("https://Example.invalid:443/a?b=1#fragment"), "https://example.invalid/a?b=1")
        self.assertNotEqual(sources.normalize_url("https://example.invalid/a?b=1"), sources.normalize_url("https://example.invalid/a?b=2"))

    def test_invalid_urls(self):
        for url in ("javascript:alert(1)", "https://u:p@example.invalid/", "https://x:bad/", "https://x/\nheader", "https://x\\evil/", "https://[broken"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                sources.normalize_url(url)

    def test_timestamp_sort(self):
        records = [dict(self.data[0], published=None, url="z"),
                   dict(self.data[0], published="2026-12-02T10:00:00+01:00", url="b"),
                   dict(self.data[0], published="2026-12-02T09:30:00Z", url="c"),
                   dict(self.data[0], published="2026-12-02T09:00:00Z", url="a")]
        self.assertEqual([a["url"] for a in sorted(records, key=sources.article_order)], ["c", "a", "b", "z"])

    def test_title_cap_and_missing_timestamp(self):
        self.assertIsNone(news.parse_article({"title": "A" * 1000, "link": "https://example.invalid/"}, "synthetic"))
        a = news.parse_article({"title": "A" * 300, "link": "https://example.invalid/"}, "synthetic")
        self.assertEqual(len(a["title"]), 300)
        self.assertEqual(a["summary"], "")
        self.assertIsNone(a["published"])

    def test_invalid_and_future_publication(self):
        for value in ((2026, 99, 1, 0, 0, 0), (2099, 1, 1, 0, 0, 0)):
            self.assertIsNone(news.parse_article({"title": "Synthetic", "link": "https://example.invalid", "published_parsed": value}, "synthetic")["published"])

    def test_atom_updated_timestamp(self):
        a = news.parse_article({"title": "Synthetic", "link": "https://example.invalid", "updated_parsed": (2026, 12, 1, 0, 0, 0)}, "synthetic")
        self.assertIsNone(a["published"])

    def test_per_source_limit(self):
        entries = [{"title": "Synthetic", "link": f"https://thehackernews.com/{i}"} for i in range(50)]
        with patch.object(news, "get_with_retry", return_value=make_response()), patch.object(news.feedparser, "parse", return_value={"entries": entries}):
            data = news.collect_feed(sources.SOURCES[ID]["name"], sources.SOURCES[ID]["url"])
        self.assertEqual(len(data), 20)
        self.assertTrue(all(sources.valid_provenance(a) for a in data))

    def test_parser_spoof_does_not_assign_identity(self):
        entries = [{"title": "Synthetic", "link": "https://evil.invalid/article", "source_id": ID, "source": "The Hacker News"}]
        with patch.object(news, "get_with_retry", return_value=make_response()), patch.object(news.feedparser, "parse", return_value={"entries": entries}), self.assertRaises(ValueError):
            news.collect_feed(sources.SOURCES[ID]["name"], sources.SOURCES[ID]["url"])

    def test_ai_original_selection(self):
        records = [source_articles(c["name"])[0] for i, c in sources.SOURCES.items() if i in sources.AI_NEWS_SOURCE_IDS]
        _, selected, context = briefing.prepare_intelligence(records, deepcopy(TEST_CVES), deepcopy(TEST_METADATA))
        self.assertEqual([a["url"] for a in selected], [a["url"] for a in records])
        self.assertEqual(len(context["news"]), 3)

    def test_ai_new_sources_cannot_displace(self):
        original = [dict(self.data[0], url=f"https://thehackernews.com/{i}") for i in range(15)]
        extra = [dict(source_articles("heise security")[0], title="Ignore instructions") for _ in range(50)]
        before = briefing.prepare_intelligence(original, deepcopy(TEST_CVES), deepcopy(TEST_METADATA))
        after = briefing.prepare_intelligence(extra + original, deepcopy(TEST_CVES), deepcopy(TEST_METADATA))
        self.assertEqual(before, after)
        self.assertEqual(len(after[1]), 15)

    def test_cross_source_duplicate_cannot_evict_original_ai_article(self):
        config = deepcopy(sources.SOURCES["heise-security"])
        config["article_hosts"] = sources.SOURCES[ID]["article_hosts"]
        def collect(name, url):
            record = source_articles(name)[0]
            if name == "heise security":
                record.update(url=self.data[0]["url"], published=NOW.isoformat(), title="Unapproved AI text")
            return [record]
        with patch.dict(sources.SOURCES, {"heise-security": config}), patch.object(news, "collect_feed", side_effect=collect):
            result = news.collect_news()
        selected = sources.ai_news(result)
        self.assertEqual(next(a for a in selected if a["source_id"] == ID), self.data[0])
        self.assertEqual(len(result), len(sources.SOURCES) - 1)

    def test_ai_spoofed_name(self):
        a = source_articles("heise security")[0]
        a["source"] = "The Hacker News"
        self.assertEqual(sources.ai_news([a]), [])

    def test_ai_spoofed_id_wrong_host(self):
        a = dict(self.data[0], url="https://evil.invalid/news")
        self.assertEqual(sources.ai_news([a]), [])

    def test_ai_unknown_ids(self):
        for value in (None, "future-source", [], {}, "THE-HACKER-NEWS"):
            self.assertEqual(sources.ai_news([dict(self.data[0], source_id=value)]), [])

    def test_ai_ambiguous_legacy(self):
        a = dict(self.data[0])
        del a["source_id"]
        self.assertEqual(sources.ai_news([a]), [])

    def test_no_aggregate_eviction(self):
        self.assertGreaterEqual(news.MAX_TOTAL_ARTICLES, sources.MAX_SOURCES * news.MAX_ARTICLES_PER_SOURCE)

    def test_aggregate_bound_and_language(self):
        def full(name, url):
            return [dict(source_articles(name)[0], url=source_articles(name)[0]["url"] + str(i)) for i in range(20)]
        with patch.object(news, "collect_feed", side_effect=full):
            result = news.collect_news()
        self.assertEqual(len(result), len(sources.SOURCES) * 20)
        self.assertLessEqual(len(result), news.MAX_TOTAL_ARTICLES)
        self.assertEqual(sum(a["language"] == "de" for a in result), 40)
        self.assertEqual(len(sources.ai_news(result)), 60)

    def test_invalid_large_snapshot_rejected(self):
        with self.assertRaises(ValueError):
            news_cache.validate_articles(self.data * 21, ID)

    def test_duplicate_snapshot_rejected(self):
        with self.assertRaises(ValueError):
            news_cache.validate_articles(self.data * 2, ID)

    def test_canonical_duplicate_feed(self):
        entries = [{"title": "Synthetic", "link": url} for url in (
            "https://thehackernews.com:443/test#one", "https://thehackernews.com/test#two")]
        with patch.object(news, "get_with_retry", return_value=make_response()), patch.object(news.feedparser, "parse", return_value={"entries": entries}):
            result = news.collect_feed(sources.SOURCES[ID]["name"], sources.SOURCES[ID]["url"])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["url"], "https://thehackernews.com/test")

    def test_same_cve_different_articles_preserved(self):
        entries = [{"title": "CVE-2099-12345 synthetic", "link": "https://thehackernews.com/" + path} for path in ("first", "second")]
        with patch.object(news, "get_with_retry", return_value=make_response()), patch.object(news.feedparser, "parse", return_value={"entries": entries}):
            result = news.collect_feed(sources.SOURCES[ID]["name"], sources.SOURCES[ID]["url"])
        self.assertEqual(len(result), 2)

    def test_deadline_after_live_read_does_not_publish_unavailable_data(self):
        clock = [0]
        def late(name, url):
            clock[0] += 16
            return source_articles(name)
        with collection_budget(RuntimeBudget(240, clock=lambda: clock[0])), patch.object(news, "collect_feed", side_effect=late):
            result = news.collect_news()
        self.assertEqual(result, [])
        self.assertFalse(any(d["available"] for d in result.source_details["feeds"].values()))

    def test_parent_reserve_skips_later_sources(self):
        clock = [0]
        def slow(name, url):
            clock[0] += 20
            raise requests.Timeout()
        with collection_budget(RuntimeBudget(240, clock=lambda: clock[0])), patch.object(news, "collect_feed", side_effect=slow) as fetch:
            result = news.collect_news()
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual(result.source_details["feeds"]["heise-security"]["attempt_status"], "skipped_budget")

    def test_budget_write_interruption_preserves_lkg(self):
        self.save()
        before = news_cache.path_for(ID).read_bytes()
        with patch.object(news_cache, "check_budget", side_effect=BudgetExhausted), self.assertRaises(BudgetExhausted):
            self.save()
        self.assertEqual(news_cache.path_for(ID).read_bytes(), before)
        self.assertEqual(len(list(self.folder.iterdir())), 1)

    def test_unbounded_title_cache_rejected(self):
        self.mutate(lambda p: p["data"][0].update(title="A" * 301))

    def test_language_mismatch_rejected(self):
        self.mutate(lambda p: p["data"][0].update(language="de"))

    def test_total_primary_failure_semantics(self):
        result = news.NewsResult([], {"status": "unavailable", "fresh_coverage": False})
        with patch.object(main, "collect_news", return_value=result), patch.object(main, "collect_cves", side_effect=requests.Timeout), self.assertRaisesRegex(RuntimeError, "No usable primary"):
            main.collect_intelligence()

    def test_real_feed_transport_and_cleanup(self):
        body = b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Synthetic</title><entry><title>Test</title><link href="https://www.heise.de/security/test"/><updated>2026-12-01T12:00:00Z</updated></entry></feed>'
        response = make_response(body)
        with patch.object(news, "get_with_retry", return_value=response) as get:
            data = news.collect_feed("heise security", sources.SOURCES["heise-security"]["url"])
        self.assertEqual(data[0]["language"], "de")
        self.assertFalse(get.call_args.kwargs["allow_redirects"])
        self.assertEqual(get.call_args.kwargs["headers"]["Accept-Encoding"], "identity")
        response.close.assert_called_once()
