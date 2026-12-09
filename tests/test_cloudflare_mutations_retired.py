"""Unpatched retirement barriers: no credentials, HTTP or operational writes."""
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.cloudflare_executor import Client, Executor, main, API
from tools.cloudflare_bootstrap import PracticalExecutor
from tools.cloudflare_deployment import PlanError, execute_live, canonical
from tools.cloudflare_measurements import AnalyticsClient, ENDPOINT
from test_cloudflare_executor import ACCOUNT, TOKEN, ROOT, Service, Monitor, Reply, approved


class TestRetiredMutations(unittest.TestCase):
    def test_cli_modes_and_implicit_live_default_stop_before_side_effects(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)/"never-created.json"
            for mode in ("bootstrap", "smoke", "cleanup", "full", None):
                for live in (False, True):
                    if mode is None and not live:
                        continue  # Default offline planning is retained.
                    args = ["--account-id",ACCOUNT,"--output",str(output)]
                    if mode: args += ["--mode",mode]
                    if live: args += ["--live"]
                    with self.subTest(mode=mode,live=live), patch('tools.cloudflare_executor.prompt_token') as prompt, patch('requests.Session') as session, patch('sys.stderr',new_callable=io.StringIO) as err, patch('tools.cloudflare_executor.approval_template') as planning:
                        self.assertEqual(main(args),1)
                        self.assertIn("mutations disabled",err.getvalue())
                        prompt.assert_not_called();session.assert_not_called();planning.assert_not_called()
                        self.assertFalse(output.exists())
            self.assertEqual(list(Path(folder).iterdir()),[])

    def test_direct_legacy_executor_methods_stop_before_prechecks_or_writes(self):
        service=Service();client=Client(ACCOUNT,TOKEN,service)
        executor=Executor(client,ROOT,approved(),Monitor())
        practical=PracticalExecutor(client,ROOT,approved())
        calls=(executor.run,executor.cleanup,executor.upload,executor.remove_secret,
               lambda:executor.exposure(True),practical.bootstrap,
               lambda:practical.smoke(None,None,Path('never-created')))
        with patch('tools.cloudflare_executor.prepare') as prepare, patch('tools.cloudflare_bootstrap.SmokeJournal') as journal:
            for call in calls:
                with self.assertRaisesRegex(PlanError,'legacy_cloudflare_mutations_disabled'):call()
            prepare.assert_not_called();journal.assert_not_called()
        self.assertEqual(service.calls,[])
        self.assertEqual(executor.events,[])

    def test_transport_and_api_cannot_bypass_mutation_or_fixture_barriers(self):
        service=Service();client=Client(ACCOUNT,TOKEN,service)
        for method in ('POST','PUT','PATCH','DELETE','HEAD'):
            with self.assertRaisesRegex(PlanError,'legacy_cloudflare_mutations_disabled'):
                client._request(method,API+ACCOUNT+'/workers/scripts/anything',{},None)
        for options in ({'mutation':True},{'cleanup':True}):
            with self.assertRaisesRegex(PlanError,'legacy_cloudflare_mutations_disabled'):
                client._request('GET',API+ACCOUNT+'/workers/subdomain',{},None,**options)
        with self.assertRaises(PlanError):client.api('upload','PUT',body=b'x')
        with self.assertRaises(PlanError):client.fixture('synthetic',TOKEN,'http-disabled')
        for document in ('mutation{change}', 'query{safe} mutation{change}', 'query{safe} subscription{events}'):
            with self.assertRaises(PlanError):client._request('POST',ENDPOINT,{},canonical({'query':document}))
        self.assertEqual(service.calls,[])

    def test_alternate_execute_live_entry_is_unconditionally_retired(self):
        with patch('tools.cloudflare_executor.Executor') as executor:
            for values in ({},{'client':object(),'root':ROOT,'approval':approved(),'monitor':Monitor()}):
                with self.assertRaisesRegex(PlanError,'legacy_cloudflare_mutations_disabled'):execute_live(**values)
            executor.assert_not_called()

    def test_offline_plan_and_plain_get_remain_available_without_guard_override(self):
        with patch('requests.Session') as session,patch('tools.cloudflare_executor.prompt_token') as prompt,patch('sys.stdout',new_callable=io.StringIO):
            self.assertEqual(main(['--account-id',ACCOUNT]),0)
            session.assert_not_called();prompt.assert_not_called()
        service=Service();client=Client(ACCOUNT,TOKEN,service)
        self.assertIsInstance(client.api('account-subdomain'),dict)
        self.assertTrue(service.calls)
        self.assertTrue(all(method=='GET' for method,_ in service.calls))
        # Existing independent read-only GraphQL measurements must not regress.
        analytics=AnalyticsClient(ACCOUNT,TOKEN,service)
        with patch.object(service,'request',return_value=Reply(raw=canonical({'data':{'safe':True}}))) as transport:
            self.assertEqual(analytics.query('query{safe}'),{'safe':True})
            self.assertEqual(transport.call_args.args[:2],('POST',ENDPOINT))
