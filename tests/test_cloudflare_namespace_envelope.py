"""Namespace contract/structural evidence fixtures; no Cloudflare requests."""
import io
import itertools
import unittest
from unittest.mock import patch

from tools.cloudflare_executor import Client, envelope, strict
from tools.cloudflare_namespace_envelope import namespace_envelope
from tools.cloudflare_diagnostics import PreflightDiagnostics
from tools.cloudflare_bootstrap import PracticalExecutor
from tools.cloudflare_deployment import PlanError, canonical
from test_cloudflare_executor import ACCOUNT, TOKEN, ROOT, NAMESPACE, Service, Reply, approved
import test_cloudflare_diagnostics as diagnostic_fixtures


# Archived mutation algorithms run only against the synthetic Service.
@patch.object(Client, "reject_mutation", lambda self: None)
class TestNamespaceEnvelope(unittest.TestCase):
    def empty(self, **extra): return {"success": True, "errors": [], "result": [], **extra}

    def item(self, **extra):
        return {"id": NAMESPACE, "script": "other-worker", "class": "OtherAdmission", **extra}

    def reject(self, value, rule):
        diag = PreflightDiagnostics(); diag.request("namespaces")
        with self.assertRaises(PlanError): namespace_envelope(value, diag)
        self.assertEqual(diag.namespace_failure[0], rule)

    def test_explicit_empty_was_already_supported(self):
        self.assertEqual(envelope(canonical(self.empty())), [])
        self.assertEqual(namespace_envelope(self.empty()), [])

    def test_populated_listing_with_optional_resource_metadata_absent(self):
        value = self.empty(result=[self.item()])
        self.assertEqual(namespace_envelope(value), value["result"])

    def test_all_optional_pagination_combinations_for_explicit_results(self):
        for result in ([], [self.item()]):
            fields = {"page": 1, "per_page": 100, "count": len(result),
                      "total_count": len(result), "total_pages": 1 if result else 0}
            for flags in itertools.product((False, True), repeat=len(fields)):
                info = {key:value for (key,value), enabled in zip(fields.items(), flags) if enabled}
                with self.subTest(empty=not result, info=info):
                    self.assertEqual(namespace_envelope(self.empty(result=result, result_info=info)), result)

    def test_missing_result_only_with_explicit_consistent_global_zero(self):
        for info in ({"total_count":0}, {"total_count":0,"count":0,"total_pages":0,"page":1,"per_page":100}):
            self.assertEqual(namespace_envelope({"success":True,"errors":[],"result_info":info}), [])

    def test_unknown_missing_listing_is_not_empty(self):
        for info in ({}, {"count":0}, {"total_pages":0}, {"total_count":1}):
            with self.subTest(info=info):
                self.reject({"success":True,"errors":[],"result_info":info}, "ns-result-zero-proof")

    def test_null_result_is_not_missing_or_empty_even_with_zero_total(self):
        self.reject(self.empty(result=None, result_info={"total_count":0}), "ns-result-array")

    def test_success_requires_explicit_true(self):
        for success in (False, None, 1, "true"):
            self.reject(self.empty(success=success), "ns-success-true")
        self.reject({"errors":[],"result":[]}, "ns-success-true")

    def test_errors_require_explicit_empty_array_or_null(self):
        for errors in ({}, "", True, False, 0, 1, [{"message":TOKEN}]):
            self.reject(self.empty(errors=errors), "ns-errors-empty")
        self.reject({"success":True,"result":[]}, "ns-errors-empty")

    def test_messages_do_not_establish_absence(self):
        self.assertEqual(namespace_envelope(self.empty(messages=[])), [])
        self.assertEqual(namespace_envelope(self.empty(messages=[{"message":TOKEN}])), [])
        self.assertEqual(namespace_envelope(self.empty(messages=None)), [])
        for messages in ({}, "", [TOKEN]):
            self.reject(self.empty(messages=messages), "ns-messages-array")

    def test_zero_pages_only_when_result_empty(self):
        self.assertEqual(namespace_envelope(self.empty(result_info={"total_pages":0})), [])
        self.reject(self.empty(result=[self.item()],result_info={"total_pages":0}), "ns-complete-pages")

    def test_global_validator_is_not_relaxed(self):
        for value in (self.empty(result_info={"total_pages":0}), {"success":True,"errors":[],"result_info":{"total_count":0}}):
            with self.assertRaises(PlanError): envelope(canonical(value))

    def test_pagination_types_and_negative_values_fail_closed(self):
        for field in ("page","per_page","count","total_count","total_pages"):
            for bad in (True, False, -1, 0.5, "0", None):
                with self.subTest(field=field,bad=bad):
                    self.reject(self.empty(result_info={field:bad}), "ns-pagination-integer")

    def test_result_info_must_be_object_if_present(self):
        for info in (None, [], TOKEN): self.reject(self.empty(result_info=info), "ns-info-object")

    def test_result_count_and_total_must_match_actual_listing(self):
        for field in ("count","total_count"):
            for result, number in (([],1), ([self.item()],0), ([self.item()],2)):
                with self.subTest(field=field,result=result,number=number):
                    self.reject(self.empty(result=result,result_info={field:number}), "ns-count-consistency")

    def test_missing_result_zero_proof_cannot_override_contradictions(self):
        for info, rule in (({"total_count":0,"count":1},"ns-count-consistency"),
                           ({"total_count":0,"total_pages":2},"ns-complete-pages"),
                           ({"total_count":0,"page":2},"ns-first-page")):
            self.reject({"success":True,"errors":[],"result_info":info}, rule)

    def test_second_page_or_multi_page_is_incomplete(self):
        self.reject(self.empty(result_info={"page":2}), "ns-first-page")
        self.reject(self.empty(result_info={"page":0}), "ns-first-page")
        self.reject(self.empty(result_info={"total_pages":2}), "ns-complete-pages")

    def test_page_size_and_result_page_cap_are_preserved(self):
        for size in (0,101): self.reject(self.empty(result_info={"per_page":size}), "ns-page-size")
        self.reject(self.empty(result=[self.item()]*100), "ns-result-bound")
        self.reject(self.empty(result=[self.item(),self.item(id="c"*32)],result_info={"per_page":1}), "ns-page-capacity")

    def test_malformed_or_incomplete_resource_identity_is_not_ignored(self):
        self.reject(self.empty(result=[TOKEN]), "ns-item-object")
        for key in ("id","script","class"):
            item = self.item(); del item[key]
            self.reject(self.empty(result=[item]), "ns-item-identity")
            self.reject(self.empty(result=[self.item(**{key:None})]), "ns-item-identity")

    def test_duplicate_namespace_identity_is_ambiguous(self):
        self.reject(self.empty(result=[self.item(),self.item()]), "ns-item-unique")

    def test_optional_resource_field_types_remain_validated(self):
        for field, bad, rule in (("name",None,"ns-item-name-type"),("use_sqlite","true","ns-item-storage-type")):
            self.reject(self.empty(result=[self.item(**{field:bad})]), rule)

    def test_duplicate_json_fields_still_rejected_before_envelope(self):
        for raw in (b'{"success":true,"success":false,"errors":[],"result":[]}',
                    b'{"success":true,"errors":[],"result":[],"result_info":{"total_count":0,"total_count":1}}'):
            with self.assertRaises(PlanError): namespace_envelope(strict(raw))

    def test_unknown_namespace_discovery_never_attempts_initial_migration(self):
        for value in ({"success":True,"errors":[]}, self.empty(result=None),
                      self.empty(result=[{"id":NAMESPACE}]),self.empty(result_info={"total_count":1})):
            service=Service(); client=Client(ACCOUNT,TOKEN,service)
            original=service.request
            def request(method,url,**kwargs):
                return Reply(raw=canonical(value)) if "/durable_objects/namespaces?" in url else original(method,url,**kwargs)
            try:
                with patch.object(service,"request",side_effect=request),self.assertRaises(PlanError):
                    PracticalExecutor(client,ROOT,approved()).bootstrap()
                self.assertEqual(service.uploads,[])
                self.assertTrue(all(method=="GET" for method,_ in service.calls))
            finally:client.close()

    def test_proven_global_zero_uses_existing_initial_migration_controls(self):
        service=Service(); client=Client(ACCOUNT,TOKEN,service); original=service.request
        def request(method,url,**kwargs):
            if "/durable_objects/namespaces?" in url and not service.exists:
                return Reply(raw=canonical({"success":True,"errors":[],"result_info":{"total_count":0,"total_pages":0}}))
            return original(method,url,**kwargs)
        try:
            with patch.object(service,"request",side_effect=request):proof=PracticalExecutor(client,ROOT,approved()).bootstrap()
            self.assertTrue(proof["disabled_verified"])
            self.assertEqual(sum("migrations" in value for value in service.uploads),1)
        finally:client.close()


class TestNamespaceStructuralDiagnostic(unittest.TestCase):
    def run_cli(self, payload, expired=False):
        # Reuse only the fixture runner, not another test class's test methods.
        fixture=diagnostic_fixtures.TestPreflightDiagnostics();fixture.setUp()
        try:
            if expired:fixture.plan["expires_at"]=0
            return fixture.run_cli(lambda url:Reply(raw=canonical(payload)) if "/durable_objects/namespaces?" in url else None)
        finally:fixture.doCleanups()

    def test_owner_failure_gets_exact_rule_and_missing_field_without_values(self):
        code,output=self.run_cli({"success":True,"result":[],"server_message":TOKEN})
        self.assertEqual(code,1)
        self.assertIn("endpoint=namespaces http_status=200 category=api-envelope",output)
        self.assertIn("rule=ns-errors-empty field=errors expected=array-empty-or-null actual=missing relation=none",output)
        self.assertNotIn(TOKEN,output)

    def test_structural_diagnostic_does_not_copy_failed_result_or_count(self):
        code,output=self.run_cli({"success":True,"errors":[],"result":[],"result_info":{"total_count":314159}})
        self.assertEqual(code,1);self.assertIn("relation=greater-than-result",output)
        self.assertNotIn("314159",output)

    def test_expired_evidence_does_not_block_read_only_namespace_diagnosis(self):
        code,output=self.run_cli({"success":True,"errors":[]},expired=True)
        self.assertEqual(code,1);self.assertIn("rule=ns-result-zero-proof",output)
        code,output=self.run_cli({"success":True,"errors":[],"result":[]},expired=True)
        self.assertEqual(code,0);self.assertIn("category=plan-expired",output)

    def test_structural_state_injection_is_allowlisted_again_at_output(self):
        diag=PreflightDiagnostics();diag.request("namespaces")
        diag.namespace_failure=(TOKEN,)*5
        with patch("sys.stdout",new_callable=io.StringIO) as out:diag.emit()
        self.assertNotIn(TOKEN,out.getvalue());self.assertIn("rule=unknown field=unknown",out.getvalue())


@patch.object(Client, "reject_mutation", lambda self: None)
class TestNamespaceNullCompatibility(unittest.TestCase):
    def value(self, **extra):
        return {"success":True,"errors":None,"result":[],**extra}

    def test_explicit_null_and_empty_errors_accept_valid_empty_listing(self):
        for errors in (None, []):
            value=self.value(errors=errors,result_info={"count":0,"total_count":0,"total_pages":0})
            self.assertEqual(namespace_envelope(strict(canonical(value))),[])
            self.assertIn("errors",value);self.assertIs(value["errors"],errors)

    def test_null_errors_accept_valid_populated_listing(self):
        item=TestNamespaceEnvelope().item(use_sqlite=True)
        self.assertEqual(namespace_envelope(self.value(result=[item],result_info={"total_count":1})),[item])

    def test_null_errors_never_override_explicit_success(self):
        for success in (False,None,0,1,"true"):
            with self.subTest(success=success),self.assertRaises(PlanError):
                namespace_envelope(self.value(success=success))
        value=self.value();del value["success"]
        with self.assertRaises(PlanError):namespace_envelope(value)

    def test_null_errors_do_not_prove_empty_or_complete_discovery(self):
        for value in ({"success":True,"errors":None},self.value(result=None),
                      self.value(result_info={"total_count":1}),self.value(result_info={"total_pages":2})):
            with self.subTest(value=value),self.assertRaises(PlanError):namespace_envelope(value)

    def test_null_errors_do_not_override_contradictory_pagination(self):
        for info in ({"count":1,"total_count":0},{"total_count":0,"page":2},{"count":0,"total_pages":2}):
            with self.subTest(info=info),self.assertRaises(PlanError):namespace_envelope(self.value(result_info=info))

    def test_null_errors_do_not_override_resource_or_message_validation(self):
        fixture=TestNamespaceEnvelope()
        for value in (self.value(result=[{"id":NAMESPACE}]),self.value(result=[fixture.item(),fixture.item()]),
                      self.value(result=[fixture.item(use_sqlite="true")]),self.value(messages=TOKEN)):
            with self.subTest(value=value),self.assertRaises(PlanError):namespace_envelope(value)

    def test_null_compatibility_does_not_accept_missing_or_other_errors_types(self):
        value=self.value();del value["errors"]
        with self.assertRaises(PlanError):namespace_envelope(value)
        for errors in (False,True,0,1,0.0,"",TOKEN,{},[{}],[{"message":TOKEN}]):
            with self.subTest(errors=errors),self.assertRaises(PlanError):namespace_envelope(self.value(errors=errors))

    def test_global_and_other_endpoint_null_errors_remain_rejected(self):
        with self.assertRaises(PlanError):envelope(canonical(self.value()))
        service=Service();client=Client(ACCOUNT,TOKEN,service)
        try:
            # Domains now has its separately reviewed endpoint-only exception.
            for endpoint in ("scripts","subscriptions"):
                with self.subTest(endpoint=endpoint),patch.object(service,"request",return_value=Reply(raw=canonical(self.value()))),self.assertRaises(PlanError):
                    client.api(endpoint)
            with patch.object(service,"request",return_value=Reply(raw=canonical(self.value()))):
                self.assertEqual(client.api("domains"), [])
        finally:client.close()

    def test_null_errors_keep_duplicate_json_rejection(self):
        raw=b'{"success":true,"errors":null,"errors":[],"result":[]}'
        with self.assertRaises(PlanError):namespace_envelope(strict(raw))

    def test_null_unknown_discovery_blocks_initial_migration(self):
        for value in ({"success":True,"errors":None},self.value(result=None),
                      self.value(result=[{"id":NAMESPACE}]),self.value(result_info={"total_count":1})):
            service=Service();client=Client(ACCOUNT,TOKEN,service);original=service.request
            def request(method,url,**kwargs):
                return Reply(raw=canonical(value)) if "/durable_objects/namespaces?" in url else original(method,url,**kwargs)
            try:
                with patch.object(service,"request",side_effect=request),self.assertRaises(PlanError):
                    PracticalExecutor(client,ROOT,approved()).bootstrap()
                self.assertEqual(service.uploads,[])
            finally:client.close()

    def test_null_namespaces_work_through_preflight_bootstrap_readback_and_cleanup(self):
        service=Service();client=Client(ACCOUNT,TOKEN,service);original=service.request;observed=[]
        def request(method,url,**kwargs):
            reply=original(method,url,**kwargs)
            if "/durable_objects/namespaces?" in url:
                value=strict(reply.raw);value["errors"]=None;observed.append(bool(value["result"]))
                return Reply(raw=canonical(value))
            return reply
        try:
            with patch.object(service,"request",side_effect=request):
                executor=PracticalExecutor(client,ROOT,approved())
                self.assertFalse(executor.preflight()["state"]["exists"])
                first=executor.bootstrap();self.assertTrue(first["created_namespace"])
                self.assertEqual(executor.inspect()["namespace_id"],NAMESPACE)
                second=executor.bootstrap();self.assertFalse(second["created_namespace"])
                executor.cleanup();self.assertTrue(executor.cleanup_verified)
            self.assertIn(False,observed);self.assertIn(True,observed)
            self.assertEqual(sum("migrations" in value for value in service.uploads),1)
            self.assertTrue(all("migrations" not in value for value in service.uploads[1:]))
        finally:client.close()

    def test_owner_cli_null_acceptance_and_later_rules_remain_sanitised(self):
        fixture=TestNamespaceStructuralDiagnostic()
        code,output=fixture.run_cli(self.value(messages=[{"message":TOKEN}]),expired=True)
        self.assertEqual(code,0);self.assertIn("category=plan-expired",output);self.assertNotIn(TOKEN,output)
        code,output=fixture.run_cli({"success":True,"errors":None,"server_message":TOKEN})
        self.assertEqual(code,1);self.assertIn("rule=ns-result-zero-proof",output);self.assertNotIn(TOKEN,output)
