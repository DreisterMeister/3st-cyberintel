"""One bounded settings operation on a synthetic REST service only."""
import copy
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import requests
from tools import cloudflare_telemetry_recovery as recovery
from tools.cloudflare_deployment import PlanError, canonical
from tools.cloudflare_executor import strict
from test_cloudflare_executor import ACCOUNT, TOKEN, NAMESPACE, Reply, approved
import test_cloudflare_reconciliation as existing

V1="00000000-0000-4000-8000-000000000001"
V2="00000000-0000-4000-8000-000000000002"
D1="00000000-0000-4000-8000-000000000003"
D2="00000000-0000-4000-8000-000000000004"


class TelemetryService(existing.PartialService):
    def __init__(self):
        super().__init__(worker=True,namespace=True); self.version()
        self.telemetry={"logpush":False,"tail_consumers":None,"observability":None}
        self.patches=[]; self.requests_seen=[]; self.after_patch=None
        self.version_change=False; self.deployment_change=False; self.binding_change=False; self.tag_change=False

    def request(self,method,url,**kwargs):
        self.requests_seen.append((method,url))
        if method=="PATCH":
            assert url==recovery.API+ACCOUNT+"/workers/scripts/"+recovery.WORKER+"/script-settings"
            assert kwargs["data"]==recovery.PATCH_BODY
            assert kwargs["verify"] is True and kwargs["allow_redirects"] is False and kwargs["timeout"]==(5,5)
            self.patches.append(kwargs["data"])
            self.telemetry=json.loads(recovery.PATCH_BODY)
            if self.after_patch:return self.after_patch()
            return Reply(copy.deepcopy(self.telemetry))
        if url.endswith("/script-settings"):
            return Reply({**copy.deepcopy(self.telemetry),"tags":["synthetic-tag"] if self.tag_change else []})
        if url.endswith("/deployments"):
            records=[{"id":D1,"created_on":"2026-12-09T00:00:00Z","strategy":"percentage","versions":[{"version_id":V2,"percentage":100}]},
                     {"id":D2,"created_on":"2026-12-08T00:00:00Z","strategy":"percentage","versions":[{"version_id":V1,"percentage":100}]}]
            if self.deployment_change:records[1]["id"]="00000000-0000-4000-8000-000000000099"
            return Reply({"deployments":records})
        result=super().request(method,url,**kwargs)
        if url.endswith("/settings"):
            value=strict(result.raw); del value["result"]["observability"]
            if self.binding_change:value["result"]["bindings"][0]["unexpected"]=True
            return Reply(raw=canonical(value))
        return result


class TestTelemetryRecovery(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        self.folder=Path(folder.name);self.source=self.folder/"historical-plan.json"
        plan=approved();plan["expires_at"]=0
        self.source.write_bytes(canonical(plan));self.historical=self.source.read_bytes()
        self.draft=self.folder/"new-draft.json";self.approval=self.folder/"new-approved.json"
        self.service=TelemetryService()

    def cli(self,mode,extra=(),source=None):
        with patch.object(recovery,"BUILD",self.folder),patch("requests.Session",return_value=self.service),patch.object(recovery,"prompt_token",return_value=TOKEN) as prompt,patch("sys.stdout",new_callable=io.StringIO) as out,patch("sys.stderr",new_callable=io.StringIO) as err:
            args=["--mode",mode,"--live","--account-id",ACCOUNT,"--source-plan",str(source or self.source)]
            args += ["--output",str(self.draft)] if mode=="prepare" else ["--operation-approval",str(self.approval)]
            code=recovery.main([*args,*extra])
        output=out.getvalue()+err.getvalue()
        for private in (TOKEN,ACCOUNT,NAMESPACE,V1,V2,D1,D2,str(self.source),"Authorization"):
            self.assertNotIn(private,output)
        self.assertLess(len(output.encode()),16384)
        return code,output,prompt.call_count

    def authorize(self):
        code,_,_=self.cli("prepare");self.assertEqual(code,0)
        value=json.loads(self.draft.read_bytes()); now=int(time.time())
        value.update(owner_approved=True,issued_at=now,expires_at=now+3600)
        value["route_review"]={"observed_at":now,"reviewed":True,"no_custom_routes":True}
        self.approval.write_bytes(canonical(value));self.service.requests_seen.clear()
        return value

    def change_approval(self,**changes):
        value=json.loads(self.approval.read_bytes());value.update(changes);self.approval.write_bytes(canonical(value))

    def test_prepare_is_twelve_gets_and_new_unapproved_fingerprint_draft(self):
        code,output,_=self.cli("prepare")
        self.assertEqual(code,0);self.assertEqual(len(self.service.requests_seen),12)
        self.assertTrue(all(method=="GET" for method,_ in self.service.requests_seen))
        value=json.loads(self.draft.read_bytes());self.assertIs(value["owner_approved"],False)
        self.assertEqual(value["issued_at"],0);self.assertEqual(value["expires_at"],0)
        self.assertEqual(set(value["baseline"]),set(recovery.BASELINE_KEYS))
        for identifier in (NAMESPACE,V1,V2,D1,D2,TOKEN):self.assertNotIn(identifier,self.draft.read_text())
        self.assertEqual(self.source.read_bytes(),self.historical);self.assertIn("No PATCH or attestation",output)

    def test_exact_reviewed_payload_and_successful_identity_preservation(self):
        self.authorize(); before=self.approval.read_bytes()
        code,output,_=self.cli("recover")
        self.assertEqual(code,0);self.assertEqual(self.service.patches,[recovery.PATCH_BODY])
        self.assertEqual(len(self.service.requests_seen),25)
        self.assertTrue(all(method in ("GET","PATCH") for method,_ in self.service.requests_seen))
        self.assertIn("api_acknowledged=true effective_settings_verified=true",output)
        self.assertEqual(self.source.read_bytes(),self.historical);self.assertEqual(self.approval.read_bytes(),before)
        marker=list(self.folder.glob("*.claim.json"));self.assertEqual(len(marker),1)
        self.assertEqual(json.loads(marker[0].read_bytes())["attestation"],False)
        self.assertEqual(len(list(self.folder.iterdir())),4)  # No result/receipt/response file.
        doc=(Path(__file__).resolve().parents[1]/"docs/CLOUDFLARE_TELEMETRY_RECOVERY_PROPOSAL.md").read_text()
        expected=json.loads(doc.split("```json\n",1)[1].split("```",1)[0])
        self.assertEqual(json.loads(recovery.PATCH_BODY),expected)

    def test_owner_approval_missing_or_false_blocks_before_credentials(self):
        self.authorize()
        for approved_value in (False,1,"true",None):
            self.change_approval(owner_approved=approved_value)
            code,_,prompts=self.cli("recover")
            self.assertEqual(code,1);self.assertEqual(prompts,0)
        self.assertEqual(self.service.patches,[]);self.assertEqual(self.service.requests_seen,[])

    def test_window_expiry_future_and_excess_duration_are_rejected(self):
        original=self.authorize();now=int(time.time())
        for changes in ({"expires_at":now},{"issued_at":now+60},{"expires_at":now+3601},{"issued_at":True}):
            self.approval.write_bytes(canonical({**original,**changes}))
            code,_,prompt=self.cli("recover");self.assertEqual(code,1);self.assertEqual(prompt,0)

    def test_custom_route_review_is_explicit_actual_bounded_evidence(self):
        original=self.authorize();now=int(time.time())
        for route in ({"observed_at":now,"reviewed":False,"no_custom_routes":True},
                      {"observed_at":now,"reviewed":True,"no_custom_routes":False},
                      {"observed_at":now-7200,"reviewed":True,"no_custom_routes":True}):
            self.change_approval(route_review=route)
            code,_,prompt=self.cli("recover");self.assertEqual(code,1);self.assertEqual(prompt,0)
        self.assertEqual(self.service.patches,[])

    def test_account_source_tool_payload_and_unknown_keys_are_bound(self):
        original=self.authorize()
        for changes in ({"account_id":"c"*32},{"worker":"other-worker"},{"payload_sha256":"0"*64},
                        {"tool_hashes":{}},{"source_hashes":{}},{"url":"https://other.invalid"},{"body":{}}):
            self.approval.write_bytes(canonical({**original,**changes}))
            code,_,prompts=self.cli("recover");self.assertEqual(code,1);self.assertEqual(prompts,0)

    def test_same_operation_is_not_rearmed_by_filename_or_expiry_change(self):
        value=self.authorize();code,_,_=self.cli("recover");self.assertEqual(code,0)
        calls=len(self.service.requests_seen)
        changed=self.folder/"renamed-approved.json";self.approval.rename(changed);self.approval=changed
        self.change_approval(expires_at=value["expires_at"]-1)
        code,output,prompts=self.cli("recover")
        self.assertEqual(code,1);self.assertEqual(prompts,0);self.assertIn("operation_consumed",output)
        self.assertEqual(len(self.service.requests_seen),calls);self.assertEqual(len(self.service.patches),1)

    def test_timeout_consumes_approval_and_never_rolls_back_or_retries(self):
        self.authorize()
        def timeout():raise requests.Timeout(TOKEN)
        self.service.after_patch=timeout
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("patch_request_attempted=true api_acknowledged=false",output)
        self.assertEqual(len(self.service.patches),1);self.assertEqual(len(self.service.requests_seen),13)
        self.cli("recover");self.assertEqual(len(self.service.patches),1)

    def test_malformed_acknowledgment_never_becomes_effective_verification(self):
        self.authorize();self.service.after_patch=lambda:Reply(raw=b'{"success":true,"errors":[],"result":{},"result":null}')
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("api_acknowledged=false effective_settings_verified=false",output)
        self.assertEqual(len(self.service.requests_seen),13)

    def test_http_failure_is_redacted_and_not_retried(self):
        self.authorize();self.service.after_patch=lambda:Reply(status=500,raw=TOKEN.encode())
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("http_status=500",output)
        self.assertEqual(len(self.service.patches),1);self.assertEqual(len(self.service.requests_seen),13)

    def test_acknowledged_patch_with_null_readback_stays_unverified(self):
        self.authorize()
        def normalized():self.service.telemetry["observability"]=None;return Reply(copy.deepcopy(self.service.telemetry))
        self.service.after_patch=normalized
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("api_acknowledged=true effective_settings_verified=false",output)
        self.assertIn("telemetry_unverified",output);self.assertEqual(len(self.service.patches),1)

    def test_namespace_change_after_patch_cannot_be_accepted(self):
        self.authorize()
        def changed():self.service.namespace="c"*32;return Reply(copy.deepcopy(self.service.telemetry))
        self.service.after_patch=changed
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("state_changed",output);self.assertEqual(len(self.service.patches),1)

    def test_unexpected_preexisting_namespace_blocks_before_patch(self):
        self.authorize();self.service.namespace="c"*32
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("state_changed",output);self.assertEqual(self.service.patches,[])
        self.assertEqual(len(list(self.folder.glob("*.claim.json"))),1)

    def test_version_inventory_change_after_patch_stops(self):
        self.authorize()
        def changed():self.service.version();return Reply(copy.deepcopy(self.service.telemetry))
        self.service.after_patch=changed
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("state_changed",output)

    def test_deployment_identity_change_after_patch_stops(self):
        self.authorize()
        def changed():self.service.deployment_change=True;return Reply(copy.deepcopy(self.service.telemetry))
        self.service.after_patch=changed
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("state_changed",output)

    def test_bindings_and_unrelated_settings_changes_stop(self):
        for field in ("binding_change","tag_change"):
            with self.subTest(field=field):
                # Separate synthetic operations, never re-arm the same ID.
                self.draft=self.folder/(field+"-draft.json");self.approval=self.folder/(field+"-approved.json")
                self.service=TelemetryService();self.authorize()
                def changed():setattr(self.service,field,True);return Reply(copy.deepcopy(self.service.telemetry))
                self.service.after_patch=changed
                code,output,_=self.cli("recover");self.assertEqual(code,1);self.assertIn("state_changed",output)

    def test_existing_operational_files_are_never_overwritten(self):
        self.draft=self.source
        code,_,prompts=self.cli("prepare")
        self.assertEqual(code,1);self.assertEqual(prompts,0);self.assertEqual(self.source.read_bytes(),self.historical)

    def test_client_denies_every_other_method_endpoint_and_payload(self):
        client=recovery.TelemetryClient(ACCOUNT,TOKEN,self.service,diagnostics=recovery.RecoveryDiagnostics())
        for name,method,body in (("upload","PUT",b"x"),("exposure","POST",None),("fixture-secret","DELETE",None),
                                 ("script-settings","PATCH",b"{}"),("subscriptions","GET",None)):
            with self.assertRaises(PlanError):client._fixed_request(name,method,body)
        with self.assertRaises(PlanError):client.patch_once()
        with self.assertRaises(PlanError):client.get("settings")
        with self.assertRaises(PlanError):client.api("scripts")
        with self.assertRaises(PlanError):client.fixture("x",TOKEN,"x")
        self.assertEqual(self.service.requests_seen,[])

    def test_single_process_patch_guard_remains_consumed_on_exception(self):
        client=recovery.TelemetryClient(ACCOUNT,TOKEN,self.service,diagnostics=recovery.RecoveryDiagnostics())
        client.patch_allowed=True;client.limit=25
        self.service.after_patch=lambda:Reply(status=500)
        with self.assertRaises(PlanError):client.patch_once()
        with self.assertRaises(PlanError):client.patch_once()
        self.assertEqual(len(self.service.patches),1)

    def test_explicit_live_flag_and_closed_argument_errors(self):
        with patch("sys.stderr",new_callable=io.StringIO) as err:
            with self.assertRaises(SystemExit):recovery.main(["--token",TOKEN])
        self.assertNotIn(TOKEN,err.getvalue())
        with patch.object(recovery,"prompt_token") as prompt,patch("sys.stdout",new_callable=io.StringIO),patch("sys.stderr",new_callable=io.StringIO):
            self.assertEqual(recovery.main(["--mode","prepare","--account-id",ACCOUNT,"--source-plan",str(self.source),"--output",str(self.draft)]),1)
        prompt.assert_not_called()

    def test_migration_change_before_patch_is_rejected(self):
        self.authorize(); original=self.service.request
        def changed(method,url,**kwargs):
            result=original(method,url,**kwargs)
            if url.endswith("workers/scripts?per_page=100"):
                value=strict(result.raw);value["result"][0]["migration_tag"]="v2"
                return Reply(raw=canonical(value))
            return result
        with patch.object(self.service,"request",side_effect=changed):code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("worker_identity",output);self.assertEqual(self.service.patches,[])

    def test_active_allocation_change_is_rejected_even_with_same_id_sets(self):
        self.authorize(); original=self.service.request
        def changed(method,url,**kwargs):
            result=original(method,url,**kwargs)
            if self.service.patches and url.endswith("/deployments"):
                value=strict(result.raw);value["result"]["deployments"][0]["versions"][0]["version_id"]=V1
                return Reply(raw=canonical(value))
            return result
        with patch.object(self.service,"request",side_effect=changed):code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("state_changed",output);self.assertEqual(len(self.service.patches),1)

    def test_binding_order_and_exact_hundred_numeric_representation_are_not_identity_changes(self):
        self.authorize();original=self.service.request
        def reordered(method,url,**kwargs):
            result=original(method,url,**kwargs)
            if self.service.patches and url.endswith("/settings"):
                value=strict(result.raw);value["result"]["bindings"].reverse()
                return Reply(raw=canonical(value))
            if self.service.patches and url.endswith("/deployments"):
                value=strict(result.raw);value["result"]["deployments"][0]["versions"][0]["percentage"]=100.0
                return Reply(raw=canonical(value))
            return result
        with patch.object(self.service,"request",side_effect=reordered):code,output,_=self.cli("recover")
        self.assertEqual(code,0);self.assertIn("effective_settings_verified=true",output)

    def test_changed_content_after_patch_stops_without_upload(self):
        self.authorize()
        def changed():self.service.bad_content=True;return Reply(copy.deepcopy(self.service.telemetry))
        self.service.after_patch=changed
        code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("effective_settings_verified=false",output)
        self.assertTrue(all(method in ("GET","PATCH") for method,_ in self.service.requests_seen))

    def test_unexpected_secret_blocks_before_patch(self):
        self.authorize();original=self.service.request
        def changed(method,url,**kwargs):
            if url.endswith("/secrets"):return Reply([{"name":TOKEN}])
            return original(method,url,**kwargs)
        with patch.object(self.service,"request",side_effect=changed):code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("settings_invariant",output);self.assertEqual(self.service.patches,[])

    def test_approval_expiring_during_prechecks_never_sends_patch(self):
        value=self.authorize();now=value["issued_at"]
        client=recovery.TelemetryClient(ACCOUNT,TOKEN,self.service,diagnostics=recovery.RecoveryDiagnostics())
        moments=iter((now,now+3601))
        with patch.object(recovery,"BUILD",self.folder),self.assertRaises(PlanError):
            recovery.recover(client,value,ACCOUNT,self.source,clock=lambda:next(moments))
        self.assertEqual(len(self.service.requests_seen),12);self.assertEqual(self.service.patches,[])

    def test_request_budget_deadline_and_unsent_patch_are_closed(self):
        diagnostic=recovery.RecoveryDiagnostics()
        client=recovery.TelemetryClient(ACCOUNT,TOKEN,self.service,diagnostics=diagnostic)
        client.requests=12
        with self.assertRaises(PlanError):client.get("account-subdomain")
        client.requests=0;client.deadline=client.clock()-1
        with self.assertRaises(PlanError):client.get("account-subdomain")
        client.patch_allowed=True;client.limit=25
        with self.assertRaises(PlanError):client.patch_once()
        self.assertTrue(client.patch_used);self.assertFalse(diagnostic.patch_attempted)
        self.assertEqual(self.service.requests_seen,[])

    def test_session_close_failure_is_fixed_and_does_not_rearm(self):
        self.authorize()
        with patch.object(self.service,"close",side_effect=RuntimeError(TOKEN)):
            code,output,_=self.cli("recover")
        self.assertEqual(code,1);self.assertIn("session_close=failed",output)
        code,_,prompts=self.cli("recover")
        self.assertEqual(code,1);self.assertEqual(prompts,0);self.assertEqual(len(self.service.patches),1)
