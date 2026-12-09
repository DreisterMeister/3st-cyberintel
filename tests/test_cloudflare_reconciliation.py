"""Synthetic partial-resource states; no real Cloudflare requests or evidence."""
import builtins
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests
from tools.cloudflare_deployment import WORKER, PlanError, canonical, metadata, modules
from tools.cloudflare_executor import Client, main, emit_status
from tools.cloudflare_bootstrap import PracticalExecutor
from tools.cloudflare_operation_diagnostics import OperationDiagnostics
from tools.cloudflare_reconciliation import settings_findings
from test_cloudflare_executor import ACCOUNT, TOKEN, ROOT, NAMESPACE, Reply, Service, approved


class PartialService(Service):
    def __init__(self, worker=False, namespace=False):
        super().__init__()
        self.exists = worker
        self.namespace_visible = namespace
        self.meta = metadata("update-v1")
        self.files = modules(ROOT)[0]
        if worker: self.version()

    def request(self, method, url, **kwargs):
        if not self.exists and method == "GET" and ("workers/scripts/"+WORKER+"/") in url:
            self.calls.append((method,url.split(ACCOUNT+"/",1)[1]))
            return Reply(status=404)
        # Complete synthetic readbacks, including separately scoped telemetry.
        if url.endswith("/script-settings"):
            return Reply({"observability":{"enabled":False,"logs":{"enabled":False,"invocation_logs":False},"traces":{"enabled":False}},"logpush":False,"tail_consumers":[]})
        result = super().request(method,url,**kwargs)
        if url.endswith("/settings"):
            from tools.cloudflare_executor import strict
            value=strict(result.raw)
            value["result"]["observability"].update(logs={"enabled":False,"invocation_logs":False},traces={"enabled":False})
            value["result"].setdefault("tail_consumers",[])
            return Reply(raw=canonical(value))
        if url.endswith("/deployments"):
            from tools.cloudflare_executor import strict
            value=strict(result.raw)
            value["result"]["deployments"][0].update(id="00000000-0000-4000-8000-000000000001",created_on="2026-12-09T00:00:00Z",strategy="percentage")
            return Reply(raw=canonical(value))
        if url.endswith("workers/durable_objects/namespaces?per_page=100") and self.namespace_visible:
            return Reply([{"id":self.namespace,"script":WORKER,"class":"GlobalAdmission","use_sqlite":True}])
        return result


# Archived mutation failures remain synthetic; real CLI mutations are retired.
@patch.object(Client, "reject_mutation", lambda self: None)
class TestReconciliation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"synthetic-plan.json"
        self.receipt = Path(folder.name)/"synthetic-receipt.json"
        self.plan = approved()
        self.calls = []

    def run_cli(self, service, mode="reconcile", response=None, extra=()):
        self.path.write_bytes(canonical(self.plan)); before = self.path.read_bytes()
        original = service.request
        def request(method,url,**kwargs):
            self.calls.append((method,url))
            if mode == "reconcile": self.assertEqual(method,"GET")
            self.assertTrue(kwargs["verify"]); self.assertFalse(kwargs["allow_redirects"])
            self.assertEqual(kwargs["timeout"],(5,5))
            if response:
                reply = response(method,url,kwargs)
                if reply is not None: return reply
            return original(method,url,**kwargs)
        with patch("requests.Session",return_value=service),patch.object(service,"request",side_effect=request),patch("tools.cloudflare_executor.prompt_token",return_value=TOKEN),patch("sys.stdout",new_callable=io.StringIO) as out,patch("sys.stderr",new_callable=io.StringIO) as err:
            if mode == "bootstrap":
                # Preserve original fault-injection assertions below without
                # re-enabling a retired CLI. No receipt is written on failure.
                diagnostics = OperationDiagnostics()
                client = Client(ACCOUNT,TOKEN,service,diagnostics=diagnostics)
                executor = PracticalExecutor(client,ROOT,self.plan)
                try:
                    executor.bootstrap()
                except Exception as error:
                    emit_status(executor)
                    diagnostics.capture(error)
                    diagnostics.verified = executor.cleanup_verified is True
                    diagnostics.emit(executor.mutated is True)
                    code = 1
                else:
                    self.fail("Historical fault injection must fail")
            else:
                code = main(["--account-id",ACCOUNT,"--live","--mode",mode,"--approved-plan",str(self.path),*extra])
        output = out.getvalue()+err.getvalue()
        for private in (TOKEN,ACCOUNT,NAMESPACE,str(self.path),"fixture-owner","Authorization"):
            self.assertNotIn(private,output)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertLess(len(output.encode()),20000)
        return code,output

    def test_namespace_without_listed_worker_is_preserved_not_confirmed_orphan(self):
        service = PartialService(namespace=True)
        code,output = self.run_cli(service)
        self.assertEqual(code,0); self.assertIn("namespace-without-listed-worker",output)
        self.assertIn("confirmed_orphan=false",output); self.assertIn("namespace_relation=matching",output)
        self.assertIn("bootstrap_retry_authorized=false",output)
        self.assertEqual(len(self.calls),11); self.assertEqual(service.uploads,[])

    def test_existing_worker_even_when_dashboard_unknown_gets_full_readbacks(self):
        service = PartialService(worker=True,namespace=True)
        code,output = self.run_cli(service)
        self.assertEqual(code,0); self.assertIn("worker_listing=present",output)
        self.assertIn("migration=v1",output); self.assertIn("collection=complete state=validated",output)
        self.assertEqual(len(self.calls),11); self.assertEqual(service.uploads,[])

    def test_pristine_api_snapshot_never_authorizes_retry(self):
        code,output = self.run_cli(PartialService())
        self.assertEqual(code,0); self.assertEqual(len(self.calls),4)
        self.assertIn("bootstrap_retry_authorized=false",output); self.assertIn("state=unverified",output)

    def test_malformed_namespace_identity_never_unlocks_dependent_reads(self):
        code,output = self.run_cli(PartialService(),response=lambda m,u,k:Reply([{"id":NAMESPACE}]) if "durable_objects/namespaces" in u else None)
        self.assertEqual(code,0); self.assertEqual(len(self.calls),4)
        self.assertIn("namespace_relation=unknown",output)

    def test_namespace_only_with_404_readbacks_remains_uncertain(self):
        inventory = ("workers/subdomain","workers/scripts?per_page=100","workers/durable_objects/namespaces?per_page=100","workers/domains")
        code,output = self.run_cli(PartialService(namespace=True),response=lambda m,u,k:None if u.endswith(inventory) else Reply(status=404))
        self.assertEqual(code,0); self.assertEqual(output.count("validation=failed category=http-not-found"),7)
        self.assertIn("state=unverified",output); self.assertIn("confirmed_orphan=false",output)

    def test_independent_readback_schema_failures_are_collected_together(self):
        def invalid(method,url,kwargs):
            if url.endswith("/settings"): return Reply({"bindings":[],"observability":None})
            if url.endswith("/versions"): return Reply({"items":None})
            if url.endswith("/subdomain") and not url.endswith("workers/subdomain"): return Reply({"enabled":True})
        code,output = self.run_cli(PartialService(worker=True,namespace=True),response=invalid)
        self.assertEqual(code,0); self.assertIn("settings-compatibility",output)
        self.assertIn("settings-observability",output); self.assertIn("versions-invalid",output)
        self.assertIn("exposure-not-disabled",output); self.assertIn("endpoint=content validation=validated",output)

    def test_auth_rate_tls_and_deadline_stop_no_followup_requests(self):
        for failure in (Reply(status=403),Reply(status=429),Reply(status=302),requests.exceptions.SSLError(TOKEN)):
            self.calls=[]
            def fail(method,url,kwargs):
                if isinstance(failure,Exception): raise failure
                return failure
            code,output = self.run_cli(PartialService(namespace=True),response=fail)
            self.assertEqual(code,1); self.assertEqual(len(self.calls),1)
            self.assertIn("collection=stopped",output)

    def test_expired_evidence_is_not_refreshed_and_does_not_authorize_mutation(self):
        self.plan["expires_at"]=0
        code,output = self.run_cli(PartialService(namespace=True))
        self.assertEqual(code,0); self.assertIn("bootstrap_retry_authorized=false",output)

    def test_no_executor_receipt_or_raw_response_persistence(self):
        original_open = builtins.open
        original_path_open = Path.open
        def guard(path,mode="r",*args,**kwargs):
            if any(flag in mode for flag in ("w","a","x","+")): raise AssertionError("No diagnostic persistence")
            return original_open(path,mode,*args,**kwargs)
        def path_guard(path,mode="r",*args,**kwargs):
            if any(flag in mode for flag in ("w","a","x","+")): raise AssertionError("No diagnostic persistence")
            return original_path_open(path,mode,*args,**kwargs)
        # Synthetic input preparation is outside the monitored collection.
        from tools.cloudflare_reconciliation import run_reconciliation
        def monitored(client,root):
            with patch("builtins.open",guard),patch.object(Path,"open",path_guard),patch.object(Path,"write_bytes",side_effect=AssertionError("No writes")):
                return run_reconciliation(client,root)
        with patch("tools.cloudflare_bootstrap.PracticalExecutor",side_effect=AssertionError("No Executor")),patch("tools.cloudflare_reconciliation.run_reconciliation",side_effect=monitored):
            code,_ = self.run_cli(PartialService(namespace=True))
        self.assertEqual(code,0); self.assertFalse(self.receipt.exists())

    def test_diagnostic_write_options_are_rejected_before_network(self):
        for option in ("--output","--bootstrap-receipt","--resource-evidence"):
            self.calls=[]
            code,_=self.run_cli(PartialService(),extra=(option,str(self.receipt)))
            self.assertEqual(code,1); self.assertEqual(self.calls,[]); self.assertFalse(self.receipt.exists())

    def test_orphan_namespace_blocks_bootstrap_and_initial_migration_without_put(self):
        service=PartialService(namespace=True)
        code,output=self.run_cli(service,mode="bootstrap",extra=("--output",str(self.receipt)))
        self.assertEqual(code,1); self.assertTrue(all(method=="GET" for method,_ in self.calls))
        self.assertEqual(service.uploads,[]); self.assertFalse(self.receipt.exists())
        self.assertIn("rule=orphan_namespace",output); self.assertIn("mutation_attempted=false",output)

    def test_source_mismatch_blocks_before_credentials_and_network(self):
        self.plan["source_hashes"]["release"]="0"*64
        code,_=self.run_cli(PartialService())
        self.assertEqual(code,1); self.assertEqual(self.calls,[])

    def test_partial_creation_keeps_namespace_and_stops_initial_retry(self):
        service=PartialService(); original=service.request; initial=[0]
        def partial(method,url,kwargs):
            if method=="PUT":
                initial[0]+=1
                result=original(method,url,**kwargs)
                service.namespace_visible=True; service.exists=False
                return result
        code,output=self.run_cli(service,"bootstrap",partial,extra=("--output",str(self.receipt)))
        self.assertEqual(code,1); self.assertEqual(initial[0],1)
        self.assertTrue(service.namespace_visible); self.assertFalse(self.receipt.exists())
        self.assertIn("rule=orphan_namespace",output); self.assertIn("recovery_verified=false",output)

    def test_rejected_initial_upload_preserves_primary_before_failed_recovery(self):
        service=PartialService()
        def rejected(method,url,kwargs):
            if method=="PUT": return Reply(status=400,raw=TOKEN.encode())
            if method=="POST": return Reply(status=503,raw=TOKEN.encode())
            if url.endswith("/secrets"): return Reply(status=403,raw=TOKEN.encode())
        code,output=self.run_cli(service,"bootstrap",rejected,extra=("--output",str(self.receipt)))
        self.assertEqual(code,1)
        self.assertIn("kind=primary stage=upload endpoint=upload method=PUT http_status=400 category=http-rejected",output)
        self.assertIn("kind=recovery",output); self.assertFalse(service.exists)
        self.assertEqual(sum(method=="PUT" for method,_ in self.calls),1)
        self.assertFalse(self.receipt.exists())

    def test_accepted_upload_incompatible_envelope_is_not_success_receipt(self):
        service=PartialService(); original=service.request; puts=[0]
        def incompatible(method,url,kwargs):
            if method=="PUT":
                puts[0]+=1
                if puts[0]==1:
                    original(method,url,**kwargs)
                    return Reply(raw=canonical({"success":True,"errors":None,"result":None}))
        code,output=self.run_cli(service,"bootstrap",incompatible,extra=("--output",str(self.receipt)))
        self.assertEqual(code,1); self.assertFalse(self.receipt.exists())
        self.assertIn("kind=primary stage=upload endpoint=upload method=PUT http_status=200 category=api-envelope",output)
        self.assertIn("errors=null",output)
        self.assertEqual(sum("migrations" in upload for upload in service.uploads),1)

    def test_ambiguous_timeout_is_preserved_even_after_successful_cleanup(self):
        service=PartialService(); original=service.request; fired=[False]
        def timeout(method,url,kwargs):
            if method=="PUT" and not fired[0]:
                fired[0]=True; original(method,url,**kwargs)
                raise requests.Timeout(TOKEN)
        code,output=self.run_cli(service,"bootstrap",timeout,extra=("--output",str(self.receipt)))
        self.assertEqual(code,1); self.assertIn("category=timeout",output)
        self.assertIn("recovery_verified=true",output); self.assertFalse(self.receipt.exists())
        self.assertEqual(sum("migrations" in upload for upload in service.uploads),1)

    def test_individual_positive_readbacks_do_not_certify_whole_release(self):
        service=PartialService(); service.bad_content=True
        code,output=self.run_cli(service,"bootstrap",extra=("--output",str(self.receipt)))
        self.assertEqual(code,1); self.assertIn("Readback: Workers.dev and previews disabled.",output)
        self.assertIn("Final disabled-state readbacks NOT verified.",output)
        self.assertIn("kind=primary stage=content endpoint=content method=GET",output)
        self.assertFalse(self.receipt.exists())

    def test_duplicate_json_and_response_limits_never_establish_absence(self):
        for reply in (Reply(raw=b'{"success":true,"errors":[],"result":[],"result":null}'),Reply(raw=b"x"*1048577)):
            self.calls=[]
            code,output=self.run_cli(PartialService(),response=lambda m,u,k:reply if "durable_objects" in u else None)
            self.assertEqual(code,0); self.assertIn("namespace_relation=unknown",output)
            self.assertEqual(len(self.calls),4); self.assertTrue(reply.closed)

    def test_namespace_identity_migration_and_settings_flags_remain_required(self):
        service=PartialService(worker=True,namespace=True); service.meta["bindings"][1]["json"]=True
        code,output=self.run_cli(service)
        self.assertEqual(code,0); self.assertIn("bindings-flags",output); self.assertIn("state=unverified",output)

    def test_malicious_server_keys_and_nested_strings_are_never_echoed(self):
        def hostile(method,url,kwargs):
            if url.endswith("/settings"): return Reply({TOKEN:{TOKEN:TOKEN},"bindings":[{"name":TOKEN}],"observability":None})
        code,output=self.run_cli(PartialService(worker=True,namespace=True),response=hostile)
        self.assertEqual(code,0); self.assertNotIn(TOKEN,output)

    def test_diagnostic_primary_is_immutable_and_output_is_allowlisted_bounded(self):
        diagnostics=OperationDiagnostics(); diagnostics.at("upload"); diagnostics.request("upload","PUT"); diagnostics.response(400)
        diagnostics.capture(PlanError(TOKEN)); first=diagnostics.primary
        diagnostics.begin_recovery()
        for _ in range(100):
            diagnostics.at(TOKEN); diagnostics.request(TOKEN,TOKEN); diagnostics.capture(RuntimeError(TOKEN))
        self.assertEqual(diagnostics.primary,first); self.assertEqual(len(diagnostics.recovery),12)
        with patch("sys.stdout",new_callable=io.StringIO) as out: diagnostics.emit(True)
        self.assertNotIn(TOKEN,out.getvalue()); self.assertLessEqual(len(out.getvalue().encode()),16384)
        from tools.cloudflare_operation_diagnostics import RULES
        large=first[:6]+((("object",)*6,RULES),)
        diagnostics.recovery=[large]*12
        with patch("sys.stdout",new_callable=io.StringIO) as bounded: diagnostics.emit(True)
        self.assertLessEqual(len(bounded.getvalue().encode()),16384)
        self.assertIn("output=truncated",bounded.getvalue())
        self.assertNotIn("mutation_attempted=false",bounded.getvalue())

    def test_expired_session_deadline_cannot_be_extended(self):
        from tools.cloudflare_reconciliation import run_reconciliation
        def expired(client,root):
            client.deadline=client.clock()-1
            return run_reconciliation(client,root)
        with patch("tools.cloudflare_reconciliation.run_reconciliation",side_effect=expired):
            code,output=self.run_cli(PartialService(namespace=True))
        self.assertEqual(code,1); self.assertEqual(self.calls,[])
        self.assertIn("category=deadline",output)

    def test_reconciliation_capability_rejects_every_mutation_and_unrelated_get(self):
        def verify(client,root):
            for name,method in (("upload","PUT"),("exposure","POST"),("fixture-secret","DELETE"),("subscriptions","GET"),("settings","GET")):
                with self.assertRaises(PlanError):client.api(name,method)
            with self.assertRaises(PlanError):client.observation("settings")
            with self.assertRaises(PlanError):client.fixture("x",TOKEN,"normalization")
            client.worker_readbacks_allowed=True
            for name in ("subscriptions","upload","fixture-secret"):
                with self.assertRaises(PlanError):client.api(name)
                with self.assertRaises(PlanError):client.observation(name)
            return 0
        with patch("tools.cloudflare_reconciliation.run_reconciliation",side_effect=verify):
            code,_=self.run_cli(PartialService())
        self.assertEqual(code,0); self.assertEqual(self.calls,[])

    def test_malformed_binding_and_deployment_values_do_not_prevent_other_readbacks(self):
        def malformed(method,url,kwargs):
            if url.endswith("/settings"):return Reply({"bindings":[{"name":{TOKEN:TOKEN}}],"observability":{"enabled":False,"logs":{"enabled":False,"invocation_logs":False},"traces":{"enabled":False}}})
            if url.endswith("/deployments"):return Reply({"deployments":[{"versions":[{"percentage":100,"version_id":{TOKEN:TOKEN}}]}]})
        code,output=self.run_cli(PartialService(worker=True,namespace=True),response=malformed)
        self.assertEqual(code,0); self.assertIn("bindings-identity",output); self.assertIn("deployment-invalid",output)
        self.assertIn("endpoint=content validation=validated",output); self.assertEqual(len(self.calls),11)

    def test_unknown_migration_stays_unverified_and_cannot_bootstrap(self):
        def changed(method,url,kwargs):
            if url.endswith("workers/scripts?per_page=100"):return Reply([{"id":WORKER,"migration_tag":"unknown"}])
        code,output=self.run_cli(PartialService(worker=True,namespace=True),response=changed)
        self.assertEqual(code,0); self.assertIn("migration=other-or-missing",output); self.assertIn("state=unverified",output)
        self.calls=[]
        code,_=self.run_cli(PartialService(worker=True,namespace=True),"bootstrap",changed,extra=("--output",str(self.receipt)))
        self.assertEqual(code,1); self.assertTrue(all(method=="GET" for method,_ in self.calls))

    def test_session_close_failure_is_redacted_and_never_claims_success(self):
        service=PartialService(namespace=True)
        with patch.object(service,"close",side_effect=RuntimeError(TOKEN)):
            code,output=self.run_cli(service)
        self.assertEqual(code,1); self.assertIn("session_close=failed",output)
