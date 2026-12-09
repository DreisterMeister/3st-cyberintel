"""Synthetic consolidated discovery; no account credentials/network/files."""
import io
import builtins
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

from tools.cloudflare_executor import main, Client
from tools.cloudflare_deployment import canonical, PlanError
from tools.cloudflare_namespace_envelope import namespace_envelope
from tools.cloudflare_diagnostics import PreflightDiagnostics
from tools.cloudflare_discovery_diagnostic import (
    ENDPOINTS, MAX_OUTPUT_BYTES, BoundedOutput, emit_report, inspect_structure, run_discovery_diagnostic,
)
from test_cloudflare_executor import ACCOUNT, TOKEN, Service, Reply, approved, NAMESPACE


class TestConsolidatedDiscovery(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory();self.addCleanup(folder.cleanup)
        self.folder=Path(folder.name);self.path=self.folder/'synthetic-plan.json'
        self.plan=approved();self.service=Service();self.calls=[]

    def run_cli(self, overrides=None, extra=(), live=True, configure=None):
        self.path.write_bytes(canonical(self.plan));before=self.path.read_bytes();original=self.service.request
        def request(method,url,**kwargs):
            self.assertEqual(method,'GET');self.assertTrue(kwargs['verify'])
            self.assertFalse(kwargs['allow_redirects']);self.assertEqual(kwargs['timeout'],(5,5))
            endpoint=next(name for name in ENDPOINTS if url.endswith(Client(ACCOUNT,TOKEN,self.service).routes()[name][0]))
            self.calls.append(endpoint)
            if overrides and endpoint in overrides:
                reply=overrides[endpoint]
                if isinstance(reply,Exception):raise reply
                return reply
            return original(method,url,**kwargs)
        with patch('requests.Session',return_value=self.service),patch.object(self.service,'request',side_effect=request),patch('tools.cloudflare_executor.prompt_token',return_value=TOKEN),patch('tools.cloudflare_bootstrap.PracticalExecutor',side_effect=AssertionError('Executor forbidden')),patch('sys.stdout',new_callable=io.StringIO) as out,patch('sys.stderr',new_callable=io.StringIO) as err:
            if configure:
                with patch('tools.cloudflare_discovery_diagnostic.run_discovery_diagnostic',side_effect=configure):
                    code=main(['--account-id',ACCOUNT,'--mode','diagnose','--approved-plan',str(self.path),*(['--live'] if live else []),*extra])
            else:code=main(['--account-id',ACCOUNT,'--mode','diagnose','--approved-plan',str(self.path),*(['--live'] if live else []),*extra])
        output=out.getvalue()+err.getvalue()
        for private in (TOKEN,ACCOUNT,NAMESPACE,str(self.path),'fixture-owner','Authorization'):
            self.assertNotIn(private,output)
        self.assertEqual(before,self.path.read_bytes());self.assertEqual(self.service.uploads,[])
        return code,output

    def test_four_fixed_independent_gets_never_construct_executor_or_approve(self):
        code,output=self.run_cli()
        self.assertEqual(code,0);self.assertEqual(self.calls,list(ENDPOINTS))
        self.assertIn('normal_preflight_validated=false',output);self.assertIn('deployment_authorized=false',output)

    def test_multiple_independent_rules_and_all_known_shapes_collected(self):
        value={'success':False,'errors':TOKEN,'messages':[False],
               'result':[{'id':False,'script':None,'class':0,'name':False,'use_sqlite':TOKEN}],
               'result_info':{'page':2,'per_page':0,'count':3,'total_count':0,'total_pages':0}}
        report=inspect_structure('namespaces',value)
        for rule in ('ns-success-true','ns-errors-empty','ns-messages-array','ns-first-page','ns-page-size','ns-count-consistency','ns-complete-pages','ns-item-identity','ns-item-name-type','ns-item-storage-type'):
            self.assertIn(rule,report['rules'])
        self.assertEqual(report['fields']['errors'],'string');self.assertEqual(report['pagination']['page'],'integer-positive')
        self.assertEqual(report['identities']['id'],('boolean-false',));self.assertNotIn(TOKEN,repr(report))

    def test_schema_failure_continues_other_independent_endpoints(self):
        value={'success':False,'errors':False,'messages':None,'result':None,'result_info':None}
        code,output=self.run_cli({'account-subdomain':Reply(None),'namespaces':Reply(raw=canonical(value))})
        self.assertEqual(code,0);self.assertEqual(self.calls,list(ENDPOINTS))
        self.assertIn('messages=null',output);self.assertIn('result_info=null',output)
        self.assertIn('ns-info-object',output);self.assertIn('endpoint=domains',output)

    def test_null_messages_and_errors_do_not_hide_other_fields(self):
        report=inspect_structure('namespaces',{'success':True,'errors':None,'messages':None,'result_info':None})
        self.assertNotIn('ns-errors-empty',report['rules']);self.assertNotIn('ns-messages-array',report['rules'])
        self.assertIn('ns-info-object',report['rules']);self.assertIn('ns-result-zero-proof',report['rules'])

    def test_auth_rate_limit_redirect_or_tls_stops_further_probes(self):
        for failure in (Reply(status=401),Reply(status=403),Reply(status=429),Reply(status=302),requests.exceptions.SSLError(TOKEN),requests.exceptions.ProxyError(TOKEN)):
            self.calls=[]
            with self.subTest(kind=type(failure)):
                code,output=self.run_cli({'account-subdomain':failure})
                self.assertEqual(code,1);self.assertEqual(self.calls,['account-subdomain'])
                self.assertIn('not-requested-after-stop',output)

    def test_http_missing_resource_is_not_resource_absence_and_other_gets_continue(self):
        code,output=self.run_cli({'scripts':Reply(status=404)})
        self.assertEqual(code,0);self.assertEqual(self.calls,list(ENDPOINTS))
        self.assertIn('http-not-found',output);self.assertIn('root=unavailable',output)

    def test_duplicate_keys_never_become_usable_data(self):
        code,output=self.run_cli({'namespaces':Reply(raw=b'{"success":true,"success":false,"result":[]}')})
        self.assertEqual(code,0);self.assertIn('category=response-json',output)
        self.assertIn('json-unavailable',output);self.assertEqual(self.calls,list(ENDPOINTS))

    def test_oversize_response_keeps_existing_limit_and_closes(self):
        reply=Reply(raw=b'x'*1048577)
        code,output=self.run_cli({'namespaces':reply})
        self.assertEqual(code,0);self.assertIn('response-bounds',output);self.assertTrue(reply.closed)
        self.assertEqual(self.calls,list(ENDPOINTS))

    def test_expired_or_incomplete_evidence_allows_diagnosis_without_refresh(self):
        self.plan['expires_at']=0;self.plan['owner_evidence']['privacy_reviewed']=False
        code,output=self.run_cli()
        self.assertEqual(code,0);self.assertEqual(self.calls,list(ENDPOINTS))
        self.assertNotIn('owner prerequisites ready',output)

    def test_explicit_live_and_source_integrity_still_required(self):
        code,_=self.run_cli(live=False);self.assertEqual(code,1);self.assertEqual(self.calls,[])
        self.plan['source_hashes']['release']='0'*64
        code,_=self.run_cli();self.assertEqual(code,1);self.assertEqual(self.calls,[])

    def test_diagnostic_rejects_output_receipt_and_evidence_options(self):
        for option in ('--output','--resource-evidence','--bootstrap-receipt'):
            code,_=self.run_cli(extra=(option,str(self.folder/'never-created.json')))
            self.assertEqual(code,1);self.assertEqual(self.calls,[])
            self.assertFalse((self.folder/'never-created.json').exists())

    def test_diagnostic_client_rejects_mutations_fixtures_and_unrelated_gets(self):
        def verify(client):
            for name,method in (('upload','PUT'),('scripts','POST'),('subscriptions','GET'),('content','GET')):
                with self.assertRaises(PlanError):client.api(name,method)
            with self.assertRaises(PlanError):client.fixture('x',TOKEN,'normalization')
            with self.assertRaises(PlanError):client.observation('subscriptions')
            return 0
        code,_=self.run_cli(configure=verify);self.assertEqual(code,0);self.assertEqual(self.calls,[])

    def test_existing_deadline_is_never_extended(self):
        real=run_discovery_diagnostic
        def expired(client):client.deadline=client.clock()-1;return real(client)
        code,output=self.run_cli(configure=expired)
        self.assertEqual(code,1);self.assertEqual(self.calls,[]);self.assertIn('category=deadline',output)

    def test_session_budget_is_at_most_eighty_seconds(self):
        def verify(client):
            client.clock=lambda:1000;client.deadline=2000
            client.observation=lambda name:{'success':True,'errors':[],'result':[]}
            run_discovery_diagnostic(client);self.assertEqual(client.deadline,1080)
            client.deadline=1030;run_discovery_diagnostic(client);self.assertEqual(client.deadline,1030)
            return 0
        code,_=self.run_cli(configure=verify);self.assertEqual(code,0)

    def test_depth_and_array_inspection_are_bounded(self):
        value={'success':True,'errors':[],'messages':[],'result':[{}]*101,'result_info':{},TOKEN:{TOKEN:[{TOKEN:TOKEN}]}}
        report=inspect_structure('namespaces',value)
        self.assertEqual(report['inspection'],'truncated');self.assertIn('inspection-truncated',report['rules'])
        self.assertEqual(report['root_unknown'],1);self.assertNotIn(TOKEN,repr(report))

    def test_unknown_property_names_and_resource_values_never_print(self):
        value={'success':True,'errors':[],'result':[{'id':TOKEN,'script':TOKEN,'class':TOKEN,TOKEN:TOKEN}],TOKEN:TOKEN}
        code,output=self.run_cli({'namespaces':Reply(raw=canonical(value))})
        self.assertEqual(code,0);self.assertNotIn(TOKEN,output);self.assertIn('root_unknown=1',output)

    def test_output_bound_and_tampered_summary_redaction(self):
        report=inspect_structure('namespaces',{'success':True,'errors':[],'result':[]})
        report['root']=TOKEN;report['fields']['errors']=TOKEN;report['identities']['id']=(TOKEN,)*1000;report['rules']=(TOKEN,)*1000
        writer=BoundedOutput()
        with patch('sys.stdout',new_callable=io.StringIO) as output:
            for _ in range(100):emit_report(writer,'namespaces',200,'observed',report)
        text=output.getvalue();self.assertLessEqual(len(text.encode()),MAX_OUTPUT_BYTES)
        self.assertNotIn(TOKEN,text);self.assertTrue(writer.truncated)

    def test_four_endpoint_output_stays_below_bound(self):
        code,output=self.run_cli()
        self.assertEqual(code,0);self.assertLess(len(output.encode()),MAX_OUTPUT_BYTES)
        for endpoint in ENDPOINTS:self.assertIn('endpoint='+endpoint,output)

    def test_raw_response_is_not_persisted(self):
        original=Path.open;original_builtin=builtins.open;writes=[]
        # Plan fixture preparation precedes the write monitor.
        self.path.write_bytes(canonical(self.plan))
        def guard(path,mode='r',*args,**kwargs):
            if any(flag in mode for flag in ('w','a','x','+')):writes.append(True)
            return original(path,mode,*args,**kwargs)
        def builtin_guard(path,mode='r',*args,**kwargs):
            if any(flag in mode for flag in ('w','a','x','+')):writes.append(True)
            return original_builtin(path,mode,*args,**kwargs)
        # run_cli writes only its explicitly synthetic input plan; production
        # collection itself is isolated below and must never open a file.
        def observe(client):
            with patch.object(Path,'open',guard),patch('builtins.open',builtin_guard):return run_discovery_diagnostic(client)
        code,_=self.run_cli(configure=observe);self.assertEqual(code,0);self.assertEqual(writes,[])

    def test_session_close_failure_never_exposes_exception(self):
        with patch.object(self.service,'close',side_effect=RuntimeError(TOKEN)):
            code,output=self.run_cli()
        self.assertEqual(code,1);self.assertIn('session_close=failed',output);self.assertNotIn(TOKEN,output)


class TestNamespaceNullMessages(unittest.TestCase):
    def test_null_messages_are_informational_for_empty_and_populated_lists(self):
        item={'id':NAMESPACE,'script':'other-worker','class':'Other','use_sqlite':True}
        for result in ([],[item]):
            self.assertEqual(namespace_envelope({'success':True,'errors':None,'messages':None,'result':result}),result)

    def test_null_messages_cannot_override_success_errors_or_discovery(self):
        base={'success':True,'errors':[],'messages':None,'result':[]}
        for changes in ({'success':False},{'errors':False},{'result':None},{'result_info':None},
                        {'result_info':{'total_count':1}},{'result':[{'id':NAMESPACE}]}):
            with self.subTest(changes=changes),self.assertRaises(PlanError):namespace_envelope({**base,**changes})

    def test_nonnull_malformed_messages_still_rejected(self):
        for messages in (False,0,'',{},[TOKEN]):
            with self.assertRaises(PlanError):namespace_envelope({'success':True,'errors':[],'messages':messages,'result':[]})
