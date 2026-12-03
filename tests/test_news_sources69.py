"""Synthetic publisher formats and persistent polling boundaries; no HTTP calls."""
import json
import tempfile
import unittest
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import requests
from collectors import cache, news, news_cache
from intelligence import news_sources as sources, briefing
from intelligence.runtime_budget import RuntimeBudget, collection_budget, BudgetExhausted
from test_news_collector import source_articles, make_response
from test_news_expansion import NOW, ID
from test_fallback import TEST_CVES, TEST_METADATA


class TestExpandedSources(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        for target, name, value in [(cache, "CACHE_DIR", self.folder), (news_cache, "utc_now", lambda: NOW)]:
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def seed(self, source_id=ID, age=4000, etag='"old"'):
        data = source_articles(sources.SOURCES[source_id]["name"])
        news_cache.save(source_id, data, (NOW-timedelta(seconds=age)).isoformat())
        state = news.next_control(source_id, None, validators={"etag": etag})
        state.update(last_attempt=(NOW-timedelta(seconds=age)).isoformat(),
                     next_check=(NOW+timedelta(seconds=max(sources.SOURCES[source_id]['refresh_seconds']-age,-1))).isoformat())
        news_cache.save_control(source_id, state)
        return data, state

    def collect(self, effect):
        with patch.object(news, "collect_feed", side_effect=effect):
            return news.collect_news()

    def test_requested_registry_and_deferred_no_endpoints(self):
        self.assertEqual(len(sources.SOURCES)+len(sources.DEFERRED), 12)
        self.assertFalse(set(sources.DEFERRED) & set(sources.SOURCES))
        self.assertTrue(all("url" not in c for c in sources.DEFERRED.values()))

    def test_every_active_rss_metadata_only(self):
        for i, c in sources.SOURCES.items():
            with self.subTest(source=i):
                url = 'https://'+c['article_hosts'][0]+'/synthetic'
                raw = f'''<rss version="2.0"><channel><title>Synthetic</title><item>
                  <title>Original &amp; unchanged headline</title><link>{url}</link>
                  <pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate>
                  <description>BODY_MUST_NOT_BE_PUBLISHED</description>
                  <enclosure url="https://evil.invalid/file"/></item></channel></rss>'''.encode()
                with patch.object(news, 'get_with_retry', return_value=make_response(raw)) as fetch:
                    result = news.collect_feed(c['name'], c['url'])
                self.assertEqual(fetch.call_count, 1)
                a = result[0]
                self.assertEqual((a['source_id'], a['language'], a['category']), (i, c['language'], c['category']))
                self.assertEqual(a['title'], 'Original & unchanged headline')
                self.assertEqual(a['published'], '2026-12-01T10:00:00+00:00')
                self.assertEqual(a['summary'], '')
                self.assertNotIn('BODY_MUST_NOT_BE_PUBLISHED', json.dumps(result))
                self.assertNotIn('enclosure', a)

    def test_atom_actual_published_not_updated(self):
        raw = b'''<feed xmlns="http://www.w3.org/2005/Atom"><title>Test</title><entry><title>Test</title>
          <link href="https://www.heise.de/security/test"/><published>2026-12-01T10:00:00+01:00</published>
          <updated>2026-12-02T10:00:00Z</updated></entry></feed>'''
        with patch.object(news, 'get_with_retry', return_value=make_response(raw)):
            a = news.collect_feed(sources.SOURCES['heise-security']['name'], sources.SOURCES['heise-security']['url'])[0]
        self.assertEqual(a['published'], '2026-12-01T09:00:00+00:00')

    def test_malformed_and_json_rejected(self):
        for raw in (b'<rss><channel>', b'{"items":[]}', b'', b'<rss/>'):
            with self.subTest(raw=raw), patch.object(news, 'get_with_retry', return_value=make_response(raw)), self.assertRaises(ValueError):
                news.collect_feed('Test', 'https://example.invalid/feed')

    def test_xml_entities_and_encoded_doctype_rejected(self):
        xml = '<!DOCTYPE rss [<!ENTITY x "canary">]><rss><channel><title>&x;</title></channel></rss>'
        for encoding in ('utf-8', 'utf-16', 'utf-32'):
            with self.subTest(encoding=encoding), self.assertRaises(ValueError):
                news.validate_xml(xml.encode(encoding))

    def test_xml_depth_bound(self):
        with self.assertRaises(ValueError):
            news.validate_xml(b'<n>'*25+b'</n>'*25)

    def test_xml_node_bound(self):
        with self.assertRaises(ValueError):
            news.validate_xml(b'<rss>'+b'<n/>'*20000+b'</rss>')

    def test_redirect_not_followed(self):
        r = make_response(); r.status_code = 302
        with patch.object(news, 'get_with_retry', return_value=r) as get, self.assertRaises(ValueError):
            news.collect_feed('Test', 'https://example.invalid/feed')
        self.assertFalse(get.call_args.kwargs['allow_redirects'])
        r.close.assert_called_once()

    def test_size_bound_precedes_parser(self):
        with patch.object(news, 'MAX_FEED_BYTES', 8), patch.object(news, 'get_with_retry', return_value=make_response(b'x'*9)), patch.object(news.feedparser, 'parse') as parse, self.assertRaises(ValueError):
            news.collect_feed('Test', 'https://example.invalid/feed')
        parse.assert_not_called()

    def test_conditional_headers_and_304_no_body(self):
        r = make_response(); r.status_code = 304
        with patch.object(news, 'get_with_retry', return_value=r) as get:
            result = news.collect_feed('Test', 'https://example.invalid/feed', conditional={'etag': 'W/"test"', 'last_modified': 'Tue, 01 Dec 2026 10:00:00 GMT'})
        self.assertTrue(result.not_modified)
        self.assertEqual(get.call_args.kwargs['headers']['If-None-Match'], 'W/"test"')
        self.assertIn('If-Modified-Since', get.call_args.kwargs['headers'])
        r.iter_content.assert_not_called()
        r.close.assert_called_once()

    def test_unsolicited_304_rejected(self):
        r = make_response(); r.status_code = 304
        with patch.object(news, 'get_with_retry', return_value=r), self.assertRaises(ValueError):
            news.collect_feed('Test', 'https://example.invalid/feed')

    def test_header_injection_never_sent(self):
        for key, value in [('etag', '"ok"\r\nAuthorization: bad'), ('etag', 'unquoted'), ('last_modified', 'not-a-date')]:
            with self.subTest(key=key), patch.object(news, 'get_with_retry') as get, self.assertRaises(ValueError):
                news.collect_feed('Test', 'https://example.invalid/feed', conditional={key: value})
            get.assert_not_called()

    def test_invalid_response_validators_dropped(self):
        result = news.FeedResult(headers={'ETag': 'bad\r\n', 'Last-Modified': 'bad'})
        self.assertEqual(result.validators, {'etag': None, 'last_modified': None})

    def test_304_revalidates_lkg_without_changing_publication(self):
        data, _ = self.seed()
        def fetch(name, url, **kw):
            self.assertEqual(kw['conditional']['etag'], '"old"') if name == sources.SOURCES[ID]['name'] else None
            return news.FeedResult(not_modified=True)
        result = self.collect(fetch)
        d = result.source_details['feeds'][ID]
        self.assertEqual((d['status'], d['attempt_status'], d['cache_used']), ('fresh', 'not_modified', True))
        self.assertEqual(news_cache.load(ID)['data'], data)
        self.assertEqual(news_cache.load(ID)['age_seconds'], 0)
        self.assertEqual(news_cache.load_control(ID)['etag'], '"old"')

    def test_304_without_lkg_rejected(self):
        result = self.collect(lambda *a, **k: news.FeedResult(not_modified=True))
        self.assertEqual(result, [])
        self.assertTrue(all(d['failure_category']=='validation' for d in result.source_details['feeds'].values()))

    def test_expired_lkg_does_not_send_validators(self):
        self.seed(age=news_cache.MAX_AGE)
        with patch.object(news_cache, 'utc_now', return_value=NOW+timedelta(seconds=1)):
            with patch.object(news, 'collect_feed', side_effect=lambda name,url,**kw: source_articles(name)) as get:
                news.collect_news()
        call = next(c for c in get.call_args_list if c.args[0] == sources.SOURCES[ID]['name'])
        self.assertEqual(call.kwargs, {})

    def test_not_due_no_fetch_and_last_attempt_preserved(self):
        self.collect(lambda name,url: source_articles(name))
        with patch.object(news, 'collect_feed') as fetch:
            result = news.collect_news()
        fetch.assert_not_called()
        self.assertTrue(all(d['attempt_status']=='not_due' and d['last_attempt']==NOW.isoformat() for d in result.source_details['feeds'].values()))

    def test_provider_ttl_only_lengthens_interval(self):
        self.collect(lambda name,url: news.FeedResult(source_articles(name), ttl='120'))
        self.assertEqual((sources.timestamp(news_cache.load_control(ID)['next_check'])-NOW).total_seconds(), 7200)

    def test_short_ttl_does_not_reduce_interval(self):
        self.collect(lambda name,url: news.FeedResult(source_articles(name), ttl='1'))
        self.assertEqual((sources.timestamp(news_cache.load_control(ID)['next_check'])-NOW).total_seconds(), 1800)

    def test_ttl_floor_survives_304_and_failed_refresh(self):
        self.collect(lambda name,url:news.FeedResult(source_articles(name),ttl='120',headers={'ETag':'"old"'}))
        later=NOW+timedelta(seconds=7201)
        with patch.object(news_cache,'utc_now',return_value=later):
            self.collect(lambda name,url,**kw:news.FeedResult(not_modified=True))
        # Read under the same controlled wall clock: future-dated controls fail closed.
        with patch.object(news_cache,'utc_now',return_value=later):
            control=news_cache.load_control(ID)
        self.assertEqual(control['poll_seconds'],7200)
        self.assertEqual((sources.timestamp(control['next_check'])-later).total_seconds(),7200)
        later+=timedelta(seconds=7201)
        with patch.object(news_cache,'utc_now',return_value=later):
            self.collect(lambda *a,**kw:(_ for _ in ()).throw(news.FeedFailure('1')))
            control=news_cache.load_control(ID)
        self.assertEqual(control['poll_seconds'],7200)
        self.assertEqual((sources.timestamp(control['next_check'])-later).total_seconds(),7200)

    def test_invalid_or_unbounded_ttl_blocks_further_polling(self):
        for ttl in ('-1', '9'*5000, '10081'):
            with self.subTest(ttl=ttl[:10]):
                result = self.collect(lambda name,url: news.FeedResult(source_articles(name), ttl=ttl))
                self.assertTrue(news_cache.load_control(ID)['blocked'])
                self.assertTrue(result.source_details['feeds'][ID]['available'])
                for f in self.folder.iterdir(): f.unlink()

    def test_retry_after_full_seconds_persisted(self):
        self.seed()
        self.collect(lambda *a,**kw: (_ for _ in ()).throw(news.FeedFailure('10800')))
        state = news_cache.load_control(ID)
        self.assertEqual((sources.timestamp(state['next_check'])-NOW).total_seconds(), 10800)
        with patch.object(news, 'collect_feed') as get:
            result = news.collect_news()
        get.assert_not_called()
        self.assertEqual(result.source_details['feeds'][ID]['status'], 'cached')

    def test_retry_after_http_date_and_past_date(self):
        self.assertEqual(news.retry_delay('Wed, 02 Dec 2026 15:00:00 GMT',1800), (10800,False))
        self.assertEqual(news.retry_delay('Tue, 01 Dec 2026 10:00:00 GMT',1800), (1800,False))

    def test_long_invalid_retry_after_blocks_without_clipping(self):
        for value in ('604801', 'nonsense', '9'*200, ''):
            with self.subTest(value=value[:10]): self.assertTrue(news.retry_delay(value,1800)[1])

    def test_no_retry_on_throttle_or_timeout(self):
        for status in (429, 503):
            r = make_response();r.status_code=status;r.headers={'Retry-After':'3600'}
            with self.subTest(status=status), patch.object(news,'get_with_retry',return_value=r) as fetch, self.assertRaises(news.FeedFailure):
                news.collect_feed('Test','https://example.invalid/feed')
            self.assertEqual(fetch.call_count,1)
        with patch.object(news,'get_with_retry',side_effect=requests.Timeout) as fetch, self.assertRaises(requests.Timeout):
            news.collect_feed('Test','https://example.invalid/feed')
        self.assertEqual(fetch.call_count,1)

    def test_control_corruption_and_identity_rejected(self):
        _, valid = self.seed()
        for change in (lambda v:v.update(endpoint='https://evil.invalid'),lambda v:v.update(source_id='../x'),lambda v:v.update(schema_version=True),lambda v:v.update(extra=1),lambda v:v.update(next_check=(NOW+timedelta(days=9)).isoformat()),lambda v:v.update(etag='bad\r\n')):
            value=deepcopy(valid);change(value)
            news_cache.control_path(ID).write_text(json.dumps(value),encoding='utf-8')
            self.assertIsNone(news_cache.load_control(ID))

    def test_control_json_duplicates_and_byte_limit(self):
        self.seed()
        path=news_cache.control_path(ID)
        for raw in (b'{bad',b'x'*4097,b'{"blocked":false,"blocked":true}',b'{"x":NaN}'):
            path.write_bytes(raw);self.assertIsNone(news_cache.load_control(ID))

    def test_control_atomic_failure_preserves_previous(self):
        _, state=self.seed();path=news_cache.control_path(ID);before=path.read_bytes()
        with patch.object(Path,'replace',side_effect=OSError),self.assertRaises(OSError):
            news_cache.save_control(ID,state)
        self.assertEqual(path.read_bytes(),before)
        self.assertEqual(len(list(self.folder.iterdir())),2)

    def test_no_network_if_scheduling_cannot_persist(self):
        with patch.object(news_cache,'save_control',side_effect=OSError),patch.object(news,'collect_feed') as fetch:
            result=news.collect_news()
        fetch.assert_not_called();self.assertEqual(result,[])

    def test_failed_backoff_write_leaves_blocked_marker(self):
        original=news_cache.save_control
        def save(i,v):
            if not v['blocked']: raise OSError('synthetic')
            return original(i,v)
        with patch.object(news_cache,'save_control',side_effect=save):
            self.collect(lambda *a,**kw: (_ for _ in ()).throw(news.FeedFailure('10800')))
        self.assertTrue(news_cache.load_control(ID)['blocked'])
        with patch.object(news,'collect_feed') as fetch: news.collect_news()
        fetch.assert_not_called()

    def test_failed_lkg_write_does_not_bind_new_etag_to_old_data(self):
        old,_=self.seed()
        with patch.object(news_cache,'save',side_effect=OSError):
            self.collect(lambda name,url,**kw: news.FeedResult([dict(source_articles(name)[0],title='New')],headers={'ETag':'"new"'}))
        self.assertEqual(news_cache.load(ID)['data'],old)
        self.assertIsNone(news_cache.load_control(ID)['etag'])

    def test_200_without_validators_clears_old_validator(self):
        self.seed()
        self.collect(lambda name,url,**kw: news.FeedResult(source_articles(name)))
        self.assertIsNone(news_cache.load_control(ID)['etag'])

    def test_oldest_attempt_scheduled_first(self):
        for n,i in enumerate(sources.SOURCES): self.seed(i,4000+n*100)
        calls=[]
        self.collect(lambda name,url,**kw: (calls.append(name) or source_articles(name)))
        self.assertEqual(calls,[c['name'] for c in reversed(list(sources.SOURCES.values()))])

    def test_cold_order_rotates_between_slots(self):
        orders=[]
        for time in (NOW,NOW+timedelta(minutes=30)):
            calls=[]
            with patch.object(news_cache,'utc_now',return_value=time):
                self.collect(lambda name,url: (calls.append(name) or source_articles(name)))
            orders.append(calls)
            for f in self.folder.iterdir():f.unlink()
        self.assertNotEqual(orders[0][0],orders[1][0])
        self.assertEqual(set(orders[0]),set(orders[1]))

    def test_twelve_source_limit_and_downstream_budget(self):
        registry=deepcopy(sources.SOURCES)
        for n in range(4):
            registry[f'synthetic-{n}']={**registry[ID],'name':f'Synthetic {n}','url':f'https://synthetic{n}.invalid/rss','article_hosts':(f'synthetic{n}.invalid',)}
        clock=[0];parent=RuntimeBudget(240,clock=lambda:clock[0])
        def full(name,url):
            c=next(c for c in registry.values() if c['name']==name)
            i=next(i for i,c in registry.items() if c['name']==name)
            clock[0]+=4
            return [{'source_id':i,'source':name,'language':c['language'],'category':c['category'],'title':f'Original {n}','url':f'https://{c["article_hosts"][0]}/{n}','summary':'','published':None} for n in range(20)]
        with patch.dict(sources.SOURCES,registry,clear=True),collection_budget(parent):
            result=self.collect(full)
        self.assertEqual(len(result),240)
        self.assertEqual(parent.remaining(),192)
        self.assertTrue(result.source_details['complete_coverage'])

    def test_twelve_timeouts_leave_at_least_180_seconds(self):
        registry=deepcopy(sources.SOURCES)
        for n in range(4):registry[f'synthetic-{n}']={**registry[ID],'name':f'Synthetic {n}','url':f'https://synthetic{n}.invalid/rss'}
        clock=[0];parent=RuntimeBudget(240,clock=lambda:clock[0]);calls=[]
        def timeout(name,url):
            calls.append(name);clock[0]+=5;raise BudgetExhausted('synthetic')
        with patch.dict(sources.SOURCES,registry,clear=True),collection_budget(parent):self.collect(timeout)
        self.assertEqual(len(calls),12);self.assertEqual(parent.remaining(),180)

    def test_deferred_status_is_not_an_outage_or_fetch(self):
        result=self.collect(lambda name,url:source_articles(name))
        self.assertEqual(len(result.source_details['deferred']),4)
        self.assertTrue(all(d['status']=='disabled_policy' and not d['available'] for d in result.source_details['deferred'].values()))
        self.assertTrue(result.source_details['complete_coverage'])

    def test_all_new_sources_cannot_enter_ai_context(self):
        originals=[source_articles(c['name'])[0] for i,c in sources.SOURCES.items() if i in sources.AI_NEWS_SOURCE_IDS]
        extra=[dict(source_articles(c['name'])[0],title='UNAPPROVED_SOURCE_CANARY') for i,c in sources.SOURCES.items() if i not in sources.AI_NEWS_SOURCE_IDS]
        before=briefing.prepare_intelligence(originals,deepcopy(TEST_CVES),deepcopy(TEST_METADATA))
        after=briefing.prepare_intelligence(extra+originals,deepcopy(TEST_CVES),deepcopy(TEST_METADATA))
        self.assertEqual(before,after)
        self.assertNotIn('UNAPPROVED_SOURCE_CANARY',json.dumps(after))

    def test_category_spoof_rejected_at_cache_boundary(self):
        data=source_articles(sources.SOURCES[ID]['name']);data[0]['category']='Government Advisories'
        with self.assertRaises(ValueError):news_cache.validate_articles(data,ID)

    def test_expired_lkg_is_not_revived_by_backoff(self):
        self.seed(age=news_cache.MAX_AGE)
        state=news.next_control(ID,None,blocked=True);news_cache.save_control(ID,state)
        with patch.object(news_cache,'utc_now',return_value=NOW+timedelta(seconds=1)):
            result=self.collect(lambda name,url:source_articles(name))
        self.assertFalse(result.source_details['feeds'][ID]['available'])

    def test_publication_does_not_refresh_on_cache_reuse(self):
        data,state=self.seed(age=100)
        state['next_check']=(NOW+timedelta(seconds=1800)).isoformat();news_cache.save_control(ID,state)
        result=self.collect(lambda name,url:source_articles(name))
        self.assertEqual(next(a for a in result if a['source_id']==ID)['published'],data[0]['published'])
        self.assertEqual(result.source_details['feeds'][ID]['last_success'],(NOW-timedelta(seconds=100)).isoformat())
