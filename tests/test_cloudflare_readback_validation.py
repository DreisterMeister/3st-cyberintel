"""Confirmed envelope compatibility and explicit read-only security evidence."""
import unittest
from tools.cloudflare_readback_validation import (versions_envelope, versions_findings,
    deployment_findings, observability_findings, list_shapes, tail_findings)
from tools.cloudflare_deployment import PlanError, canonical
from tools.cloudflare_executor import Client, envelope
from test_cloudflare_executor import ACCOUNT, TOKEN, Reply
import test_cloudflare_reconciliation as existing

VERSION="00000000-0000-4000-8000-000000000001"


def versions():
    return {"success":True,"errors":None,"messages":None,"result":{"items":[{"id":VERSION}]},
            "result_info":{"page":1,"per_page":10,"count":1,"total_count":1,"total_pages":1}}


def deployment():
    return {"success":True,"errors":[],"messages":[],"result":{"deployments":[{
        "id":VERSION,"created_on":"2026-12-09T00:00:00Z","strategy":"percentage",
        "versions":[{"version_id":VERSION,"percentage":100}]}]}}


def security_settings():
    return {"observability":{"enabled":False,"logs":{"enabled":False,"invocation_logs":False,"destinations":[]},
        "traces":{"enabled":False,"destinations":[]}},"logpush":False,"tail_consumers":[]}


class TestVersionsReadback(unittest.TestCase):
    def test_confirmed_null_envelope_is_endpoint_specific(self):
        value=versions()
        self.assertEqual(versions_envelope(value),value["result"])
        self.assertEqual(versions_findings(value),[])
        with self.assertRaises(PlanError):envelope(canonical(value))

    def test_explicit_success_and_errors_never_inferred(self):
        for changes in ({"success":False},{"success":1},{"errors":[{}]},{"errors":False},{"errors":{}},{"errors":""}):
            with self.assertRaises(PlanError):versions_envelope({**versions(),**changes})
        for field in ("errors","success"):
            value=versions(); del value[field]
            with self.assertRaises(PlanError):versions_envelope(value)

    def test_messages_are_informational_but_malformed_nonnull_rejected(self):
        for message in (None,[],[{}]):self.assertEqual(versions_findings({**versions(),"messages":message}),[])
        for message in (False,0,{},"",[TOKEN]):
            with self.assertRaises(PlanError):versions_envelope({**versions(),"messages":message})

    def test_version_identities_and_unique_complete_inventory_required(self):
        for items in ([],[None],[{}],[{"id":TOKEN}],[{"id":VERSION}]*2,[{"id":VERSION}]*100):
            value=versions();value["result"]["items"]=items
            with self.assertRaises(PlanError):versions_envelope(value)

    def test_missing_null_and_wrong_result_are_not_inventory(self):
        for result in (None,[],{},False):
            with self.assertRaises(PlanError):versions_envelope({**versions(),"result":result})

    def test_pagination_booleans_conflicts_partial_and_null_rejected(self):
        for info in (None,{"page":2},{"page":True},{"per_page":0},{"count":False},{"total_count":2},{"count":0},{"total_pages":2}):
            with self.assertRaises(PlanError):versions_envelope({**versions(),"result_info":info})

    def test_multiple_invalid_fields_collected_without_resource_values(self):
        value=versions();value.update(success=False,errors=[{}],messages=False,result_info=None)
        value["result"]["items"]=[{"id":TOKEN}]
        findings=versions_findings(value)
        for rule in ("versions-success","versions-errors","versions-messages","versions-identity","versions-pagination"):
            self.assertIn(rule,findings)
        self.assertNotIn(TOKEN,list_shapes(value,"versions"))

    def test_normal_client_uses_same_versions_policy_only(self):
        service=existing.PartialService(worker=True,namespace=True);client=Client(ACCOUNT,TOKEN,service)
        from unittest.mock import patch
        with patch.object(service,"request",return_value=Reply(raw=canonical(versions()))):
            self.assertEqual(client.api("versions"),versions()["result"])
            with self.assertRaises(PlanError):client.api("scripts")
        for raw in (b'{"success":true,"errors":null,"result":{},"result":null}',b'x'*1048577):
            reply=Reply(raw=raw)
            with patch.object(service,"request",return_value=reply),self.assertRaises(PlanError):client.api("versions")
            self.assertTrue(reply.closed)


class TestReadbackConditions(unittest.TestCase):
    def test_missing_observability_and_independent_tracing_are_unverified(self):
        for value in ({},{"observability":None},{"observability":{"enabled":False}}):
            self.assertTrue(observability_findings(value))
        value=security_settings();value["observability"]["traces"]["enabled"]=True
        self.assertIn("observability-traces",observability_findings(value))

    def test_explicit_disabled_logs_tracing_and_no_destinations_pass(self):
        self.assertEqual(observability_findings(security_settings()),[])
        for part,key,bad in (("logs","invocation_logs",True),("traces","destinations",[TOKEN]),("logs","enabled",0)):
            value=security_settings();value["observability"][part][key]=bad
            self.assertTrue(observability_findings(value))

    def test_valid_current_deployment_uses_first_record_and_known_version(self):
        self.assertEqual(deployment_findings(deployment(),[{"id":VERSION}]),[])
        value=deployment(); value["result"]["deployments"].append({"created_on":"2099-01-01T00:00:00Z"})
        self.assertEqual(deployment_findings(value,[{"id":VERSION}]),[])

    def test_missing_versions_is_unverified_not_proven_bad_reference(self):
        findings=deployment_findings(deployment(),None)
        self.assertEqual(findings,["deployment-versions-unavailable"])

    def test_multiple_deployment_failures_reported_together(self):
        value=deployment(); record=value["result"]["deployments"][0]
        record.update(id=False,created_on=TOKEN,strategy="unknown",versions=[{"version_id":{},"percentage":True},{"version_id":VERSION,"percentage":50}])
        findings=deployment_findings(value,[{"id":VERSION}])
        for rule in ("deployment-identity","deployment-timestamp","deployment-strategy","deployment-single-version","deployment-version-identity","deployment-traffic"):
            self.assertIn(rule,findings)
        self.assertNotIn(TOKEN,list_shapes(value,"deployments"))

    def test_invalid_allocation_reference_and_pagination_fail_closed(self):
        for percent in (None,True,"100",0,50,101,float("nan"),10**1000):
            value=deployment();value["result"]["deployments"][0]["versions"][0]["percentage"]=percent
            self.assertIn("deployment-traffic",deployment_findings(value,[{"id":VERSION}]))
        self.assertIn("deployment-reference",deployment_findings(deployment(),[{"id":"b"*8+"-0000-4000-8000-000000000001"}]))
        value=deployment(); value["result_info"]={"total_count":2}
        self.assertIn("deployment-pagination",deployment_findings(value,[{"id":VERSION}]))


class TestTailEvidence(unittest.TestCase):
    def test_explicit_combined_empty_does_not_require_duplicate_optional_field(self):
        self.assertEqual(tail_findings({"tail_consumers":[]},{"observability":None}),[])

    def test_missing_everywhere_is_not_absence(self):
        self.assertEqual(tail_findings({},{}),["settings-tails-unverified"])

    def test_null_is_unknown_even_when_other_source_is_empty(self):
        for combined,alternate in (({"tail_consumers":[]},{"tail_consumers":None}),({"tail_consumers":None},{"tail_consumers":[]})):
            self.assertEqual(tail_findings(combined,alternate),["settings-tails-unverified"])

    def test_populated_configuration_conflicts_with_empty_snapshot(self):
        for combined,alternate in (({"tail_consumers":[]},{"tail_consumers":[{"service":TOKEN}]}),({"tail_consumers":[{"service":TOKEN}]},{"tail_consumers":[]})):
            self.assertEqual(tail_findings(combined,alternate),["settings-tails-conflict"])

    def test_malformed_fields_cannot_be_overridden(self):
        for value in (False,0,"",{},TOKEN):
            self.assertEqual(tail_findings({"tail_consumers":[]},{"tail_consumers":value}),["settings-tails-invalid"])

    def test_explicit_authoritative_empty_is_independent_evidence(self):
        self.assertEqual(tail_findings({},{"tail_consumers":[]}),[])


class TestConsolidatedExistingWorker(unittest.TestCase):
    def harness(self):
        harness=existing.TestReconciliation();harness.setUp();self.addCleanup(harness.doCleanups)
        return harness

    def run_session(self, authoritative=None, bad_versions=False):
        harness=self.harness(); service=existing.PartialService(worker=True,namespace=True)
        original=service.request
        def response(method,url,kwargs):
            if url.endswith("/settings"):
                from tools.cloudflare_executor import strict
                value=strict(original(method,url,**kwargs).raw);del value["result"]["observability"]
                return Reply(raw=canonical(value))
            if url.endswith("/script-settings"):return Reply(security_settings() if authoritative is None else authoritative)
            if url.endswith("/versions"):
                value=versions()
                if bad_versions:value["result"]["items"]=None
                return Reply(raw=canonical(value))
            if url.endswith("/deployments"):return Reply(raw=canonical(deployment()))
        code,output=harness.run_cli(service,response=response)
        return harness,code,output

    def test_observed_session_can_verify_read_only_with_authoritative_evidence(self):
        harness,code,output=self.run_session()
        self.assertEqual(code,0);self.assertIn("state=validated",output)
        self.assertIn("source=script-settings",output);self.assertEqual(len(harness.calls),12)
        self.assertNotIn(VERSION,output)
        self.assertTrue(all(method=="GET" for method,_ in harness.calls));self.assertFalse(harness.receipt.exists())
        self.assertIn("initial_migration_authorized=false",output);self.assertIn("deployment_authorized=false",output)

    def test_missing_authoritative_observability_stays_unverified(self):
        harness,code,output=self.run_session(authoritative={"logpush":False,"tail_consumers":[]})
        self.assertEqual(code,0);self.assertIn("settings-observability",output);self.assertIn("state=unverified",output)
        self.assertEqual(len(harness.calls),12)

    def test_versions_failure_does_not_assert_invalid_deployment_reference(self):
        harness,code,output=self.run_session(bad_versions=True)
        self.assertEqual(code,0);self.assertIn("deployment-versions-unavailable",output)
        self.assertNotIn("findings=deployment-invalid",output);self.assertIn("state=unverified",output)

    def test_authoritative_positive_logpush_cannot_be_overridden_by_combined_false(self):
        value=security_settings();value["logpush"]=True
        _,code,output=self.run_session(authoritative=value)
        self.assertEqual(code,0);self.assertIn("settings-logpush",output);self.assertIn("state=unverified",output)

    def test_authoritative_missing_logs_or_traces_does_not_assume_defaults(self):
        for part in ("logs","traces"):
            value=security_settings(); del value["observability"][part]
            _,code,output=self.run_session(authoritative=value)
            self.assertEqual(code,0);self.assertIn("state=unverified",output)

    def test_null_observability_and_omitted_tail_keep_only_real_uncertainty(self):
        harness,code,output=self.run_session(authoritative={"observability":None,"logpush":False})
        self.assertEqual(code,0);self.assertIn("settings-observability",output)
        self.assertNotIn("settings-tails",output)
        self.assertIn("combined=array-empty script-settings=missing findings=none",output)
        self.assertIn("state=unverified",output);self.assertEqual(len(harness.calls),12)
        self.assertFalse(harness.receipt.exists())

    def test_null_tail_is_reported_separately_from_conflicting_configuration(self):
        _,code,output=self.run_session(authoritative={"observability":None,"logpush":False,"tail_consumers":None})
        self.assertEqual(code,0);self.assertIn("settings-tails-unverified",output)
        self.assertNotIn("settings-tails-conflict",output)
        self.assertIn("state=unverified",output)
