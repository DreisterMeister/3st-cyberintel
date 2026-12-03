"""Offline character-reference, LKG and frontend contract regressions."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from copy import deepcopy
from datetime import timedelta
from html.entities import name2codepoint
from html import unescape
from pathlib import Path
from unittest.mock import patch

from collectors import cache, news, news_cache
from intelligence import news_titles as titles, news_sources as sources, briefing
from test_news_collector import source_articles, make_response
from test_news_expansion import NOW, ID
from test_fallback import TEST_CVES, TEST_METADATA


class TestNewsTitles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        for target, name, value in ((cache, "CACHE_DIR", self.folder), (news_cache, "utc_now", lambda: NOW)):
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def article(self, title, **changes):
        return dict(source_articles(sources.SOURCES[ID]["name"])[0], title=title, **changes)

    def normalize(self, value):
        return titles.normalize_article_title(self.article(value))

    def test_observed_headline_numeric_hex(self):
        self.assertEqual(self.normalize("&#x3f;Yes&#x21;&#x3f;: A Look, a Nod, and a Nudge to Dig Deeper")["title"], "?Yes!?: A Look, a Nod, and a Nudge to Dig Deeper")

    def test_decimal_references(self):
        self.assertEqual(self.normalize("&#63;Yes&#33;&#63;")["title"], "?Yes!?")

    def test_uppercase_hex_and_supplementary_unicode(self):
        self.assertEqual(self.normalize("&#X1F30D; &#x3F;")["title"], "🌍 ?")

    def test_all_supported_named_references(self):
        for name, point in {**name2codepoint, "apos": 39}.items():
            with self.subTest(name=name):
                self.assertEqual(self.normalize("prefix &"+name+"; suffix")["title"], "prefix "+unescape("&"+name+";")+" suffix")

    def test_unknown_names_and_missing_semicolons_stay_literal(self):
        for value in ("&notit;", "&unknown;", "&amp", "&#63", "&#x3f", "&NotEqualTilde;"):
            with self.subTest(value=value): self.assertEqual(self.normalize(value)["title"], value)

    def test_invalid_unicode_controls_and_noncharacters_stay_literal(self):
        for value in ("&#0;", "&#1;", "&#127;", "&#128;", "&#xD800;", "&#xFDD0;", "&#xFFFF;", "&#x110000;", "&#9999999999999999999999;"):
            with self.subTest(value=value): self.assertEqual(self.normalize(value)["title"], value)

    def test_numeric_whitespace_does_not_create_empty_article(self):
        self.assertIsNone(news.parse_article({"title":"&#9;&#10;&#13;","link":"https://example.invalid/a"}, "Synthetic"))

    def test_single_pass_for_double_encoded_markup(self):
        result=self.normalize("&amp;lt;img src=x onerror=run&amp;gt;")
        self.assertEqual(result["title"], "&lt;img src=x onerror=run&gt;")
        self.assertEqual(result["title_normalization"], titles.TITLE_NORMALIZATION)
        self.assertEqual(titles.normalize_article_title(result), result)

    def test_encoded_markup_remains_a_string(self):
        self.assertEqual(self.normalize("&lt;img src=x onerror=run&gt;")["title"], "<img src=x onerror=run>")

    def test_already_plain_titles_and_input_are_unchanged(self):
        original=self.article("A & B — original wording")
        self.assertEqual(titles.normalize_article_title(original), original)
        self.assertNotIn("title_normalization", original)
        before=self.article("A &amp; B"); titles.normalize_article_title(before)
        self.assertEqual(before["title"], "A &amp; B")

    def test_unknown_marker_rejected(self):
        for marker in ("future", True, None, [], {}):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                titles.normalize_article_title(self.article("&lt;script&gt;", title_normalization=marker))

    def test_parse_boundary_normalizes_without_changing_url_or_date(self):
        a=news.parse_article({"title":"A &amp; B", "link":"https://example.invalid/a?x=1&y=2", "published_parsed":(2026,12,1,0,0,0)}, "Synthetic")
        self.assertEqual(a["title"], "A & B")
        self.assertEqual(a["url"], "https://example.invalid/a?x=1&y=2")
        self.assertEqual(a["published"], "2026-12-01T00:00:00+00:00")

    def test_raw_title_bound_cannot_be_bypassed_by_decoding(self):
        self.assertIsNone(news.parse_article({"title":"&#63;"*61, "link":"https://example.invalid/a"}, "Synthetic"))

    def test_synthetic_cdata_feed_reproduces_and_corrects_residual_reference(self):
        raw=b'<rss version="2.0"><channel><title>Test</title><item><title><![CDATA[&#x3f;Yes&#x21;&#x3f;]]></title><link>https://isc.sans.edu/diary/rss/1</link></item></channel></rss>'
        config=sources.SOURCES["sans-isc"]
        with patch.object(news,"get_with_retry",return_value=make_response(raw)):
            result=news.collect_feed(config["name"], config["url"])
        self.assertEqual(result[0]["title"], "?Yes!?")
        self.assertEqual(result[0]["source_id"], "sans-isc")
        self.assertEqual(result[0]["summary"], "")

    def test_old_lkg_normalized_in_memory_without_rewrite_or_refreshed_time(self):
        data=[self.article("&amp;lt;script&amp;gt;")]; success=(NOW-timedelta(hours=2)).isoformat()
        news_cache.save(ID,data,success); path=news_cache.path_for(ID); before=path.read_bytes()
        loaded=news_cache.load(ID)
        self.assertEqual(loaded["data"][0]["title"], "&lt;script&gt;")
        self.assertEqual(loaded["cached_at"], success)
        self.assertEqual(loaded["age_seconds"],7200)
        self.assertEqual(path.read_bytes(),before)
        self.assertEqual(data[0]["title"], "&amp;lt;script&amp;gt;")

    def test_normalized_lkg_roundtrip_never_decodes_twice(self):
        data=[self.normalize("&amp;lt;script&amp;gt;")]
        for _ in range(3):
            news_cache.save(ID,data,NOW.isoformat()); data=news_cache.load(ID)["data"]
            self.assertEqual(data[0]["title"], "&lt;script&gt;")

    def test_invalid_marker_and_unknown_fields_fail_cache_validation(self):
        for field,value in (("title_normalization","future"),("title_normalization",True),("unreviewed","value")):
            with self.subTest(field=field), self.assertRaises(ValueError):news_cache.validate_articles([self.article("A",**{field:value})],ID)

    def test_title_only_change_does_not_relax_provenance(self):
        for changes in ({"url":"https://evil.invalid/a"},{"source":"spoof"},{"category":"Government Advisories"}):
            a=titles.normalize_article_title(self.article("A &amp; B",**changes))
            with self.subTest(changes=changes),self.assertRaises(ValueError):news_cache.validate_articles([a],ID)

    def test_304_preserves_normalization_marker(self):
        data=[self.normalize("&amp;lt;img&amp;gt;")]
        news_cache.save(ID,data,(NOW-timedelta(hours=2)).isoformat())
        control=news.next_control(ID,None,validators={"etag":'"test"'})
        control.update(last_attempt=(NOW-timedelta(hours=2)).isoformat(),next_check=(NOW-timedelta(seconds=1)).isoformat())
        news_cache.save_control(ID,control)
        with patch.object(news,"collect_feed",side_effect=lambda *a,**kw:news.FeedResult(not_modified=True)):
            result=news.collect_news()
        self.assertEqual(result,[data[0]])
        self.assertEqual(news_cache.load(ID)["data"][0]["title"],"&lt;img&gt;")

    def test_new_news_sources_still_excluded_from_ai(self):
        originals=[source_articles(c["name"])[0] for i,c in sources.SOURCES.items() if i in sources.AI_NEWS_SOURCE_IDS]
        extra=[titles.normalize_article_title(dict(source_articles(c["name"])[0], title="UNAPPROVED &amp; SOURCE")) for i,c in sources.SOURCES.items() if i not in sources.AI_NEWS_SOURCE_IDS]
        before=briefing.prepare_intelligence(originals,deepcopy(TEST_CVES),deepcopy(TEST_METADATA))
        after=briefing.prepare_intelligence(extra+originals,deepcopy(TEST_CVES),deepcopy(TEST_METADATA))
        self.assertEqual(before,after)

    def test_frontend_normalization_agrees_with_stdlib_named_table(self):
        root=Path(__file__).resolve().parents[1]
        script=(root/"assets/js/app.js").read_text(encoding="utf-8")
        raw=re.search(r"const NEWS_CHARACTER_REFS = Object.freeze\((\{.*?\})\);",script,re.S).group(1)
        # JSON property syntax is intentional so the static generated table can be audited.
        table=json.loads(raw)
        self.assertEqual(table,{name:unescape("&"+name+";") for name in titles.NAMED})

    def test_offline_news_frontend_and_cross_language_fixtures(self):
        node=shutil.which("node");self.assertIsNotNone(node,"Existing Node required; do not install automatically")
        values=["prefix &"+name+"; suffix" for name in titles.NAMED]
        values += ["&#63;Yes&#33;&#63;","&#x1F30D;","&amp;lt;img&amp;gt;","&lt;img&gt;","&#0;","&#xD800;","&#x110000;","&unknown;","&notit;","&amp"]
        fixtures=[{"input":value,"article":self.normalize(value)} for value in values]
        path=self.folder/"fixtures.json";path.write_text(json.dumps(fixtures),encoding="utf-8")
        result=subprocess.run([node,"tests/frontend_news.test.js",str(path)],cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True,encoding="utf-8",timeout=30)
        self.assertEqual(result.returncode,0,(result.stdout+result.stderr)[-12000:])
        self.assertIn("frontend news cases passed",result.stdout)
