"""Practical stages are mocked; never contact a Cloudflare account."""
import copy
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.cloudflare_deployment import PlanError, WORKER, canonical
from tools.cloudflare_executor import Client, main, approval_template
from tools.cloudflare_bootstrap import PracticalExecutor, SmokeJournal, SMOKE_CAPS, SMOKE_RESERVATION, receipt, save_receipt, validate_headroom
from test_cloudflare_executor import Service, approved, ROOT, ACCOUNT, TOKEN, NAMESPACE


# Preserve historical failure/safeguard assertions with synthetic I/O only.
@patch.object(Client, "reject_mutation", lambda self: None)
class TestPracticalBootstrap(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.folder=Path(temp.name)
        self.service=Service();self.client=Client(ACCOUNT,TOKEN,self.service);self.addCleanup(self.client.close)
        self.plan=approved();self.executor=PracticalExecutor(self.client,ROOT,self.plan)

    def room(self):
        return {"schema_version":1,"account_id":ACCOUNT,"namespace_id":NAMESPACE,"observed_at":int(time.time()),
            "source":"owner-obtained-cloudflare-platform-measurements","namespace_exclusive":True,
            "quiet_account_window":True,"headroom":{k:2*v for k,v in SMOKE_RESERVATION.items()}}

    def bootstrap(self):
        return self.executor.bootstrap()

    def smoke(self, proof=None, room=None):
        proof=self.bootstrap() if proof is None else proof
        return self.executor.smoke(proof,self.room() if room is None else room,self.folder)

    def test_preflight_only_gets_and_no_secret_or_fixture(self):
        with patch('secrets.token_hex') as random:
            report=self.executor.preflight()
        self.assertTrue(report['owner_prerequisites_ready']);self.assertFalse(report['state']['exists'])
        self.assertTrue(all(method=='GET' for method,_ in self.service.calls));random.assert_not_called()
        self.assertEqual(self.service.uploads,[])

    def test_expired_false_template_can_be_inspected_but_not_bootstrapped(self):
        self.executor.approval=approval_template(ROOT,ACCOUNT)
        self.assertFalse(self.executor.preflight()['owner_prerequisites_ready'])
        with self.assertRaises(PlanError):self.bootstrap()
        self.assertEqual(self.service.uploads,[])

    def test_bootstrap_needs_no_runtime_receipts(self):
        proof=self.bootstrap();self.assertTrue(proof['created_namespace']);self.assertTrue(proof['disabled_verified'])
        self.assertEqual(proof['namespace_id'],NAMESPACE);self.assertTrue(self.executor.cleanup_verified)

    def test_bootstrap_never_attaches_fixture_or_secret(self):
        with patch('secrets.token_hex') as random:
            self.bootstrap()
        random.assert_not_called();self.assertIsNone(self.service.secret)
        self.assertTrue(all('fixtures/harness.mjs' not in m['main_module'] for m in self.service.uploads))
        self.assertFalse(any(method=='PUT' and path.endswith('/secrets') for method,path in self.service.calls))

    def test_bootstrap_no_provider_or_fixture_calls(self):
        with patch.object(self.client,'fixture') as fixture:
            self.bootstrap()
        fixture.assert_not_called();self.assertFalse(self.service.exposure['enabled'])
        self.assertFalse(self.service.exposure['previews_enabled'])

    def test_initial_only_migration_then_update_preserves_namespace(self):
        self.bootstrap();initial=self.service.uploads[0]
        proof=self.bootstrap()
        self.assertIn('migrations',initial);self.assertNotIn('migrations',self.service.uploads[-1])
        self.assertFalse(proof['created_namespace']);self.assertEqual(proof['namespace_id'],NAMESPACE)

    def test_existing_update_not_eligible_for_fresh_smoke(self):
        self.bootstrap();proof=self.bootstrap()
        with self.assertRaisesRegex(PlanError,'fresh_namespace'):self.smoke(proof)
        self.assertIsNone(self.service.secret)

    def test_source_change_rejected_before_mutation(self):
        self.plan['source_hashes']['release']='0'*64
        with self.assertRaises(PlanError):self.bootstrap()
        self.assertEqual(self.service.uploads,[])

    def test_missing_owner_prerequisites_rejected_before_mutation(self):
        self.plan['owner_evidence']['privacy_reviewed']=False
        with self.assertRaises(PlanError):self.bootstrap()
        self.assertEqual(self.service.uploads,[])

    def test_custom_domain_blocks_bootstrap(self):
        self.service.domains=[{'service':WORKER}]
        with self.assertRaises(PlanError):self.bootstrap()
        self.assertEqual(self.service.uploads,[])

    def test_paid_subscription_blocks_even_with_owner_file(self):
        original=self.client.api
        with patch.object(self.client,'api',side_effect=lambda name,*a,**kw:[{'price':1}] if name=='subscriptions' else original(name,*a,**kw)),self.assertRaises(PlanError):self.bootstrap()
        self.assertEqual(self.service.uploads,[])

    def test_billing_permission_not_expanded(self):
        original=self.client.api
        def call(name,*a,**kw):
            if name=='subscriptions':raise PlanError('api_http_rejected')
            return original(name,*a,**kw)
        with patch.object(self.client,'api',side_effect=call):self.assertEqual(self.executor.preflight()['billing'],'unavailable_no_permission_expansion')

    def test_unknown_existing_remote_code_rejected(self):
        self.bootstrap();self.service.bad_content=True;before=len(self.service.uploads)
        with self.assertRaises(PlanError):self.executor.preflight()
        self.assertEqual(len(self.service.uploads),before)

    def test_bootstrap_ambiguous_upload_not_blindly_retried(self):
        self.service.fail=lambda method,path:method=='PUT' and path.endswith('/'+WORKER)
        with self.assertRaises(PlanError):self.bootstrap()
        self.assertEqual(sum('migrations' in m for m in self.service.uploads),1)
        self.assertTrue(all('migrations' not in m for m in self.service.uploads[1:]))

    def test_namespace_change_prevents_cleanup_recreation(self):
        self.bootstrap();self.service.namespace='c'*32;before=len(self.service.uploads)
        with self.assertRaises(PlanError):self.executor.cleanup()
        self.assertEqual(len(self.service.uploads),before)

    def test_partial_bootstrap_failure_runs_independent_cleanup(self):
        original=self.executor.inspect;calls=[0]
        def check(*a,**kw):
            calls[0]+=1
            if calls[0]==1:raise PlanError('fixed_readback_failure')
            return original(*a,**kw)
        with patch.object(self.executor,'inspect',side_effect=check),self.assertRaises(PlanError):self.bootstrap()
        self.assertTrue(self.executor.cleanup_verified);self.assertFalse(self.service.exposure['enabled'])

    def test_receipt_is_closed_and_nonsecret(self):
        proof=self.bootstrap();path=self.folder/'bootstrap.json';save_receipt(path,proof,ACCOUNT,ROOT)
        self.assertNotIn(TOKEN,path.read_text());self.assertEqual(json.loads(path.read_bytes()),proof)
        with self.assertRaises(FileExistsError):save_receipt(path,proof,ACCOUNT,ROOT)

    def test_receipt_unknown_field_and_wrong_identity_rejected(self):
        proof=self.bootstrap()
        for change in ({'token':TOKEN},{'account_id':'c'*32},{'namespace_id':'invalid'},{'source_hash':'0'*64},{'disabled_verified':False}):
            with self.subTest(change=list(change)),self.assertRaises(PlanError):receipt({**proof,**change},ACCOUNT,ROOT)

    def test_expired_receipt_allowed_only_for_emergency_readback_identity(self):
        proof=self.bootstrap();proof['observed_at']-=90000
        with self.assertRaises(PlanError):receipt(proof,ACCOUNT,ROOT)
        self.assertEqual(receipt(proof,ACCOUNT,ROOT,fresh=False)['namespace_id'],NAMESPACE)

    def test_smoke_small_fixed_batch_and_verified_cleanup(self):
        proof=self.bootstrap()
        with patch.object(self.client,'fixture',wraps=self.client.fixture) as calls:result=self.smoke(proof)
        self.assertEqual(result['external_attempts'],4);self.assertTrue(result['cleanup_verified'])
        self.assertFalse(result['full_runtime_acceptance']);self.assertEqual(calls.call_count,4)
        self.assertEqual([c.args[2] for c in calls.call_args_list],['http-disabled','http-disabled','http-boundary','normalization'])
        self.assertEqual(calls.call_args_list[0].kwargs,{'authorized':False})
        self.assertIsNone(self.service.secret);self.assertFalse(self.service.exposure['enabled'])
        self.assertNotEqual(self.service.uploads[-1]['main_module'],'fixtures/harness.mjs')

    def test_smoke_records_reservations_not_measured_resources(self):
        self.smoke();journal=json.loads(next(self.folder.glob('smoke-*.json')).read_bytes())
        self.assertEqual(journal['external_attempts'],4);self.assertEqual(journal['reservation'],SMOKE_RESERVATION)
        self.assertIsNone(journal['cpu_max_ms']);self.assertIsNone(journal['platform_rows_read'])
        self.assertEqual(journal['reconciliation'],'pending');self.assertFalse(journal['full_runtime_acceptance'])
        self.assertTrue(all(v<=SMOKE_CAPS[k] for k,v in SMOKE_RESERVATION.items()))

    def test_repeat_smoke_blocked_until_separate_reconciliation(self):
        self.smoke();journal=SmokeJournal(self.folder,ACCOUNT,NAMESPACE)
        with self.assertRaises(PlanError):journal.claim()

    def test_changed_version_blocks_smoke_before_fixture_upload(self):
        proof=self.bootstrap();self.service.version();before=len(self.service.uploads)
        with self.assertRaises(PlanError):self.smoke(proof)
        self.assertEqual(len(self.service.uploads),before)

    def test_headroom_missing_or_insufficient_stops_before_fixture(self):
        proof=self.bootstrap();before=len(self.service.uploads)
        for value in ({},{**self.room(),'headroom':{k:0 for k in SMOKE_CAPS}}):
            with self.subTest(value=list(value)),self.assertRaises(PlanError):self.smoke(proof,value)
        self.assertEqual(len(self.service.uploads),before)

    def test_headroom_stale_or_not_exclusive_rejected(self):
        for change in ({'observed_at':int(time.time())-901},{'namespace_exclusive':False},{'quiet_account_window':False},{'account_id':'c'*32}):
            with self.subTest(change=change),self.assertRaises(PlanError):validate_headroom({**self.room(),**change},ACCOUNT,NAMESPACE)

    def test_failed_request_is_charged_and_cleanup_still_runs(self):
        proof=self.bootstrap()
        with patch.object(self.client,'fixture',side_effect=PlanError('fixed_transport_failure')),self.assertRaises(PlanError):self.smoke(proof)
        value=json.loads(next(self.folder.glob('smoke-*.json')).read_bytes())
        self.assertEqual(value['external_attempts'],1);self.assertTrue(value['cleanup_verified'])
        self.assertIsNone(self.service.secret);self.assertFalse(self.service.exposure['enabled'])

    def test_smoke_secret_ambiguity_stops_without_repeat(self):
        proof=self.bootstrap();self.service.fail=lambda method,path:method=='PUT' and path.endswith('/secrets')
        with patch.object(self.client,'fixture') as request,self.assertRaises(PlanError):self.smoke(proof)
        request.assert_not_called();self.assertIsNone(self.service.secret);self.assertTrue(self.executor.cleanup_verified)
        self.assertEqual(sum(method=='PUT' and path.endswith('/secrets') for method,path in self.service.calls),1)

    def test_journal_rejects_skipped_or_excess_attempts(self):
        journal=SmokeJournal(self.folder,ACCOUNT,NAMESPACE);journal.claim()
        with self.assertRaises(PlanError):journal.attempt(2)
        for n in range(1,5):journal.attempt(n)
        with self.assertRaises(PlanError):journal.attempt(5)

    def test_journal_window_cannot_be_reset(self):
        journal=SmokeJournal(self.folder,ACCOUNT,NAMESPACE);journal.claim();journal.value['started_at']-=1801
        with self.assertRaises(PlanError):journal.attempt(1)
        with self.assertRaises(PlanError):SmokeJournal(self.folder,ACCOUNT,NAMESPACE).claim()

    def test_journal_atomic_failure_preserves_claim(self):
        journal=SmokeJournal(self.folder,ACCOUNT,NAMESPACE);journal.claim();before=journal.path.read_bytes()
        with patch.object(Path,'replace',side_effect=OSError),self.assertRaises(OSError):journal.attempt(1)
        self.assertEqual(journal.path.read_bytes(),before);self.assertEqual(len(list(self.folder.iterdir())),1)

    def test_journal_rejects_incidental_secret_before_creating_file(self):
        journal=SmokeJournal(self.folder,ACCOUNT,NAMESPACE);journal.value['secret']=TOKEN
        with self.assertRaises(PlanError):journal.claim()
        self.assertFalse(journal.path.exists())

    def test_journal_update_rejects_secret_and_preserves_original(self):
        journal=SmokeJournal(self.folder,ACCOUNT,NAMESPACE);journal.claim();before=journal.path.read_bytes()
        journal.value['reservation']={'secret':TOKEN}
        with self.assertRaises(PlanError):journal.finish(True)
        self.assertEqual(journal.path.read_bytes(),before);self.assertNotIn(TOKEN,journal.path.read_text())

    def test_explicit_mode_without_live_is_offline_failure(self):
        with patch('tools.cloudflare_executor.prompt_token') as token,patch('requests.Session') as session,patch('sys.stderr',new_callable=io.StringIO):
            self.assertEqual(main(['--account-id',ACCOUNT,'--mode','bootstrap']),1)
        token.assert_not_called();session.assert_not_called()

    def test_cli_bootstrap_getpass_and_nonsecret_output(self):
        # Superseded successful execution now requires no prompt or receipt.
        path=self.folder/'approved.json';path.write_bytes(canonical(self.plan));out=self.folder/'receipt.json'
        with patch('requests.Session') as session,patch('tools.cloudflare_executor.prompt_token') as prompt,patch('sys.stdout',new_callable=io.StringIO) as stdout,patch('sys.stderr',new_callable=io.StringIO):
            code=main(['--account-id',ACCOUNT,'--live','--mode','bootstrap','--approved-plan',str(path),'--output',str(out)])
        self.assertEqual(code,1);self.assertNotIn(TOKEN,stdout.getvalue());self.assertFalse(out.exists())
        prompt.assert_not_called();session.assert_not_called()

    def test_cli_preflight_get_only_even_with_writable_token(self):
        path=self.folder/'approved.json';path.write_bytes(canonical(approval_template(ROOT,ACCOUNT)))
        with patch('requests.Session',return_value=self.service),patch('tools.cloudflare_executor.prompt_token',return_value=TOKEN),patch('sys.stdout',new_callable=io.StringIO):
            self.assertEqual(main(['--account-id',ACCOUNT,'--live','--mode','preflight','--approved-plan',str(path)]),0)
        self.assertTrue(all(method=='GET' for method,_ in self.service.calls))
