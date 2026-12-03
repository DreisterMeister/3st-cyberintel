"""Synthetic introspection/analytics; no live account or provider requests."""
import copy
import io
import json
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from tools.cloudflare_executor import PlanError
from tools.cloudflare_measurements import AnalyticsClient, DATASETS, ENDPOINT, main, safe_report, utc, type_name
from test_cloudflare_executor import ACCOUNT, TOKEN, NAMESPACE, Reply

START=(datetime.now(timezone.utc)-timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
END=(datetime.now(timezone.utc)-timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%SZ')


def typed(name):return {'kind':'OBJECT','name':name,'ofType':None}
def field(name,kind='Scalar',**extra):return {'name':name,'type':typed(kind),**extra}


class SchemaClient(AnalyticsClient):
    def __init__(self):
        super().__init__(ACCOUNT,TOKEN)
        self.documents=[];self.schemas={};self.rows={}
        self.schemas['Viewer']={'fields':[field('accounts','Account')]}
        self.schemas['Account']={'fields':[]}
        for i,(name,(identity,aggregate,counters)) in enumerate(DATASETS.items()):
            prefix=f'Dataset{i}'
            self.schemas['Account']['fields'].append(field(name,prefix,args=[field('filter',prefix+'Filter')]))
            self.schemas[prefix+'Filter']={'inputFields':[field(k) for k in (identity,'datetime_geq','datetime_leq')]}
            self.schemas[prefix]={'fields':[field(aggregate,prefix+'Numbers')]}
            self.schemas[prefix+'Numbers']={'fields':[field(k) for k in counters]}
            row={aggregate:{k:4 for k in counters}}
            if i==0:
                self.schemas[prefix]['fields'].append(field('quantiles','Quantiles'))
                self.schemas['Quantiles']={'fields':[field('cpuTimeP99',description='CPU time percentile in microseconds')]}
                row['quantiles']={'cpuTimeP99':4000}
            self.rows[name]=[row]

    def query(self,document):
        self.documents.append(document)
        if '__schema' in document:return {'__schema':{'queryType':{'fields':[field('viewer','Viewer')]}}}
        if '__type' in document:
            name=json.loads(re.search(r'__type\(name:("[^"]+")',document).group(1))
            return {'__type':self.schemas.get(name)}
        name=next(k for k in DATASETS if k+'(' in document)
        return {'viewer':{'accounts':[{name:self.rows[name]}]}}


class TestMeasurements(unittest.TestCase):
    def setUp(self):
        self.client=SchemaClient();self.addCleanup(self.client.close)

    def collect(self):return self.client.collect(START,END,NAMESPACE)

    def test_all_available_datasets_are_scoped_and_collected(self):
        report=self.collect()
        self.assertTrue(all(v['status']=='observed_estimates_reconciliation_pending' for v in report['datasets'].values()))
        requests=[d for d in self.client.documents if '__' not in d]
        self.assertEqual(len(requests),4)
        self.assertTrue(all(ACCOUNT in d and START in d and END in d for d in requests))
        self.assertTrue(all(NAMESPACE in d for d in requests if 'workersInvocationsAdaptive(' not in d))

    def test_cpu_percentile_never_becomes_actual_maximum_or_acceptance(self):
        report=self.collect();worker=report['datasets']['workersInvocationsAdaptive']
        self.assertEqual(worker['cpu_p99_raw'],[4000]);self.assertEqual(worker['cpu_unit'],'microseconds')
        self.assertIsNone(report['cpu_max_ms']);self.assertFalse(report['full_runtime_acceptance'])
        self.assertEqual(report['reconciliation'],'pending')

    def test_unverified_units_stay_explicit(self):
        self.client.schemas['Quantiles']['fields'][0]['description']='Unknown unit'
        self.assertEqual(self.collect()['datasets']['workersInvocationsAdaptive']['cpu_unit'],'unverified')

    def test_sampled_fractional_counters_are_not_rounded_to_exact_counts(self):
        self.client.rows['workersInvocationsAdaptive'][0]['sum']['requests']=4.5
        report=self.collect();worker=report['datasets']['workersInvocationsAdaptive']
        self.assertEqual(worker['values'][0]['requests'],4.5)
        self.assertEqual(worker['measurement_kind'],'sampled_or_delayed_observations')

    def test_empty_delayed_data_is_pending_not_zero(self):
        self.client.rows['workersInvocationsAdaptive']=[]
        value=self.collect()['datasets']['workersInvocationsAdaptive']
        self.assertEqual(value['status'],'pending_no_data');self.assertEqual(value['values'],[])

    def test_missing_dataset_is_pending(self):
        self.client.schemas['Account']['fields']=[]
        self.assertTrue(all(v['status'].startswith('pending') for v in self.collect()['datasets'].values()))

    def test_missing_namespace_never_queries_account_wide_do_usage(self):
        report=self.client.collect(START,END)
        self.assertEqual(report['datasets']['durableObjectsPeriodicGroups']['values'],[])
        self.assertFalse(any('namespaceId:' in d for d in self.client.documents))

    def test_missing_scoped_filter_is_not_guessed(self):
        self.client.schemas['Dataset1Filter']['inputFields']=[field('datetime_geq'),field('datetime_leq')]
        self.assertTrue(self.collect()['datasets']['durableObjectsInvocationsAdaptiveGroups']['status'].startswith('pending'))
        self.assertFalse(any('durableObjectsInvocationsAdaptiveGroups(' in d for d in self.client.documents))

    def test_missing_rows_field_is_unavailable_not_fabricated(self):
        self.client.schemas['Dataset2Numbers']['fields']=[field('cpuTime')]
        value=self.collect()['datasets']['durableObjectsPeriodicGroups']
        self.assertEqual(value['values'],[]);self.assertTrue(value['status'].startswith('pending'))

    def test_truncated_listing_is_not_partially_accepted(self):
        self.client.rows['workersInvocationsAdaptive']*=100
        self.assertEqual(self.collect()['datasets']['workersInvocationsAdaptive']['values'],[])

    def test_negative_boolean_nonfinite_and_text_numbers_are_rejected(self):
        for number in (-1,True,float('nan'),float('inf'),TOKEN):
            with self.subTest(kind=type(number)):
                self.client.rows['workersInvocationsAdaptive'][0]['sum']['requests']=number
                self.assertEqual(self.collect()['datasets']['workersInvocationsAdaptive']['values'],[])

    def test_malformed_quantiles_fail_closed(self):
        self.client.rows['workersInvocationsAdaptive'][0]['quantiles']=None
        self.assertEqual(self.collect()['datasets']['workersInvocationsAdaptive']['values'],[])

    def test_unsafe_type_names_never_enter_queries(self):
        self.client.schemas['Viewer']['fields'][0]['type']=typed('Bad) mutation{evil')
        report=self.collect();self.assertTrue(all(v['status'].startswith('pending') for v in report['datasets'].values()))
        self.assertFalse(any('mutation' in d for d in self.client.documents))

    def test_time_window_and_namespace_validation(self):
        for start,end,namespace in [('bad',END,NAMESPACE),(END,START,NAMESPACE),(START,END,'invalid')]:
            with self.subTest(start=start),self.assertRaises(PlanError):self.client.collect(start,end,namespace)

    def test_future_measurement_window_rejected(self):
        future=(datetime.now(timezone.utc)+timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
        with self.assertRaises(PlanError):self.client.collect(START,future,NAMESPACE)

    def test_closed_report_rejects_unexpected_secret_fields(self):
        report=self.collect()
        with self.assertRaises(PlanError):safe_report({**report,'secret':TOKEN})
        report['datasets']['workersInvocationsAdaptive']['secret']=TOKEN
        with self.assertRaises(PlanError):safe_report(report)

    def test_report_drops_no_missing_measurements_into_zero(self):
        report=safe_report(self.collect())
        self.assertIsNone(report['cpu_max_ms']);self.assertIsNone(report['local_attempts'])
        self.assertFalse(report['full_runtime_acceptance']);self.assertNotIn(TOKEN,json.dumps(report))

    def test_report_rejects_forged_full_acceptance_or_cpu_maximum(self):
        for change in ({'cpu_max_ms':1},{'full_runtime_acceptance':True},{'reconciliation':'complete'},{'local_attempts':5}):
            with self.subTest(change=change),self.assertRaises(PlanError):safe_report({**self.collect(),**change})

    def test_analytics_token_cannot_use_worker_or_rest_mutations(self):
        with self.assertRaises(PlanError):self.client.api('upload','PUT')
        with self.assertRaises(PlanError):self.client.fixture('x','a'*64,'http-disabled')

    def test_transport_uses_fixed_graphql_endpoint_and_analytics_token_only(self):
        client=AnalyticsClient(ACCOUNT,TOKEN);self.addCleanup(client.close)
        with patch.object(client,'_request',return_value=(200,b'{"data":{"ok":true}}','application/json')) as request:
            self.assertEqual(client.query('query{__typename}'),{'ok':True})
        self.assertEqual(request.call_args.args[0:2],('POST',ENDPOINT))
        self.assertEqual(request.call_args.args[2]['Authorization'],'Bearer '+TOKEN)
        self.assertNotIn('.workers.dev',request.call_args.args[1])

    def test_graphql_errors_not_reflected_and_query_budget_bounded(self):
        client=AnalyticsClient(ACCOUNT,TOKEN);self.addCleanup(client.close)
        with patch.object(client,'_request',return_value=(200,json.dumps({'errors':[{'message':TOKEN}],'data':{}}).encode(),'application/json')),self.assertRaises(PlanError) as error:client.query('query{__typename}')
        self.assertNotIn(TOKEN,str(error.exception));client.queries=24
        with patch.object(client,'_request') as request,self.assertRaises(PlanError):client.query('query{__typename}')
        request.assert_not_called()

    def test_default_measurement_cli_is_offline_without_credentials(self):
        with patch('tools.cloudflare_measurements.prompt_token') as token,patch('requests.Session') as session,patch('sys.stdout',new_callable=io.StringIO):
            self.assertEqual(main(['--account-id',ACCOUNT,'--start',START,'--end',END]),0)
        token.assert_not_called();session.assert_not_called()

    def test_invalid_cli_input_rejected_before_credential_prompt(self):
        with patch('tools.cloudflare_measurements.prompt_token') as token,patch('sys.stderr',new_callable=io.StringIO):
            self.assertEqual(main(['--account-id','bad','--start',START,'--end',END,'--live']),1)
        token.assert_not_called()

    def test_cli_serialization_rejects_unexpected_result_graph(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'measurements.json'
            with patch('tools.cloudflare_measurements.prompt_token',return_value=TOKEN),patch('tools.cloudflare_measurements.AnalyticsClient',return_value=self.client),patch.object(self.client,'collect',return_value={'secret':TOKEN}),patch('sys.stdout',new_callable=io.StringIO) as out,patch('sys.stderr',new_callable=io.StringIO) as err:
                self.assertEqual(main(['--account-id',ACCOUNT,'--start',START,'--end',END,'--live','--output',str(path)]),1)
            self.assertNotIn(TOKEN,out.getvalue()+err.getvalue())
            self.assertFalse(path.exists())

    def test_cli_joins_only_verified_cleanup_local_attempt_counter(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'measurements.json';journal=Path(folder)/'journal.json'
            journal.write_text(json.dumps({'account_id':ACCOUNT,'namespace_id':NAMESPACE,'cleanup_verified':True,'external_attempts':4,'started_at':int(utc(START).timestamp())+10}),encoding='utf-8')
            with patch('tools.cloudflare_measurements.prompt_token',return_value=TOKEN),patch('tools.cloudflare_measurements.AnalyticsClient',return_value=self.client),patch('sys.stdout',new_callable=io.StringIO):
                self.assertEqual(main(['--account-id',ACCOUNT,'--namespace-id',NAMESPACE,'--start',START,'--end',END,'--live','--output',str(path),'--journal',str(journal)]),0)
            report=json.loads(path.read_bytes());self.assertEqual(report['local_attempts'],4);self.assertEqual(report['reconciliation'],'pending')
