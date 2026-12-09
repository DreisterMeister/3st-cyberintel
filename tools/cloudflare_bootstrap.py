"""Practical stages over the reviewed REST executor; no ambient credentials."""
import os
import re
import secrets
import time
import tempfile
from pathlib import Path

from tools.cloudflare_deployment import WORKER, PlanError, canonical
from tools.cloudflare_executor import Executor, AmbiguousMutation, approval_template, verify_approval, strict

SMOKE_IDS = ("http-disabled", "http-boundary", "normalization")
SMOKE_CAPS = {"external_attempts": 15, "do_calls": 100, "rows_read": 5000,
              "rows_written": 1000, "storage_bytes": 1048576}
# Reservations, NOT measured Cloudflare counters. Only fresh, exclusive namespace;
# these cases never create scenario/probe tables or modify admission state.
# Include cold constructors/meter SQL; see native SQLite bound regression.
SMOKE_RESERVATION = {"external_attempts": 4, "do_calls": 3, "rows_read": 1024,
                     "rows_written": 256, "storage_bytes": 1048576}
UUID = re.compile(r"^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$")
HEX32 = re.compile(r"^[a-f0-9]{32}$")


def source_plan(root, account, approval):
    template = approval_template(root, account)
    if (not isinstance(approval, dict) or set(approval) != set(template) or
            type(approval["schema_version"]) is not int or approval["schema_version"] != 1 or
            approval["account_id"] != account or approval["source_hashes"] != template["source_hashes"]):
        raise PlanError("approved_source_mismatch")


def read_file(path, limit=16384):
    with Path(path).open("rb") as f:
        return strict(f.read(limit + 1), limit)


def receipt(value, account, root, *, fresh=True):
    keys = {"schema_version", "account_id", "worker", "source_hash", "namespace_id", "version_id",
            "created_namespace", "disabled_verified", "observed_at"}
    if (not isinstance(value, dict) or set(value) != keys or type(value["schema_version"]) is not int or
            value["schema_version"] != 1 or value["account_id"] != account or value["worker"] != WORKER or
            value["source_hash"] != approval_template(root, account)["source_hashes"]["release"] or
            not isinstance(value["namespace_id"], str) or not HEX32.fullmatch(value["namespace_id"]) or
            not isinstance(value["version_id"], str) or not UUID.fullmatch(value["version_id"]) or
            type(value["created_namespace"]) is not bool or value["disabled_verified"] is not True or
            type(value["observed_at"]) is not int or time.time() < value["observed_at"] or
            fresh and time.time()-value["observed_at"] > 86400):
        raise PlanError("bootstrap_receipt_unverified")
    # Reconstruct only reviewed nonsecret fields; never serialize execution graphs.
    return {key: value[key] for key in keys}


def save_receipt(path, value, account, root):
    value = receipt(value, account, root)
    # Do not overwrite historical operator evidence accidentally.
    with Path(path).open("xb") as f:
        f.write(canonical(value)); f.flush(); os.fsync(f.fileno())


class PracticalExecutor(Executor):
    def __init__(self, client, root, approval):
        super().__init__(client, root, approval, None)
        self.subdomain = None

    def preflight(self):
        self.client.diagnostic_stage("local-plan")
        source_plan(self.root, self.client.account, self.approval)
        self.client.diagnostic_stage("preflight-account")
        subdomain = self.client.api("account-subdomain")
        if (not isinstance(subdomain, dict) or not isinstance(subdomain.get("subdomain"), str) or
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", subdomain["subdomain"])):
            raise PlanError("account_subdomain_unverified")
        self.subdomain = subdomain["subdomain"]
        billing = "owner_evidence_required"
        self.client.diagnostic_stage("preflight-billing")
        try:
            subscriptions = self.client.api("subscriptions")
            if isinstance(subscriptions, list) and any(isinstance(v, dict) and type(v.get("price")) in (int, float) and v["price"] > 0 for v in subscriptions):
                raise PlanError("paid_subscription_observed")
            if subscriptions == []: billing = "empty_listing_owner_evidence_still_required"
        except PlanError as error:
            if str(error) == "paid_subscription_observed": raise
            billing = "unavailable_no_permission_expansion"
        self.client.diagnostic_stage("preflight-resources")
        state = self.snapshot()
        if state["exists"]:
            self.client.diagnostic_stage("preflight-release")
            state = self.inspect()
            if self.client.api("secrets") != []:
                raise PlanError("unexpected_secrets")
        ready = True
        self.client.diagnostic_stage("preflight-owner-evidence")
        try: verify_approval(self.root, self.client.account, self.approval)
        except PlanError as error:
            ready = False
            if self.client.diagnostics is not None:
                self.client.diagnostics.fail(error)
        # No mutation, secret generation, fixture, provider or measurement request.
        return {"state": state, "owner_prerequisites_ready": ready, "billing": billing}

    def bootstrap(self):
        self.client.reject_mutation()
        self.cleanup_verified = False
        self.diagnostic_stage("bootstrap-start")
        verify_approval(self.root, self.client.account, self.approval)
        state = self.preflight()["state"]
        try:
            if state["workers_dev"] or state["previews_enabled"]:
                self.mutated = True
                self.exposure(False)
            self.upload(initial=not state["exists"], fixture=False)
            final = self.inspect()
            self.diagnostic_stage("secrets")
            if final["workers_dev"] or final["previews_enabled"] or self.client.api("secrets") != []:
                raise PlanError("bootstrap_final_state_unverified")
            self.cleanup_verified = True
            version = next(e["version_id"] for e in reversed(self.events) if isinstance(e, dict) and e.get("artifact") == "release")
            return receipt({"schema_version": 1, "account_id": self.client.account, "worker": WORKER,
                "source_hash": self.approval["source_hashes"]["release"], "namespace_id": self.namespace,
                "version_id": version, "created_namespace": not state["exists"],
                "disabled_verified": True, "observed_at": int(time.time())}, self.client.account, self.root)
        except BaseException as error:
            self.capture_failure(error)
            if self.mutated: self.cleanup()
            raise

    def smoke(self, bootstrap_receipt, headroom, journal_dir):
        self.client.reject_mutation()
        self.cleanup_verified = False
        verify_approval(self.root, self.client.account, self.approval)
        proof = receipt(bootstrap_receipt, self.client.account, self.root)
        if not proof["created_namespace"]:
            raise PlanError("smoke_requires_fresh_namespace_proof")
        state = self.preflight()["state"]
        version = next((e["version_id"] for e in reversed(self.events) if isinstance(e, dict) and e.get("artifact") == "release"), None)
        if (not state["exists"] or state["workers_dev"] or state["previews_enabled"] or
                self.namespace != proof["namespace_id"] or version != proof["version_id"]):
            raise PlanError("bootstrap_state_changed")
        validate_headroom(headroom, self.client.account, self.namespace)
        journal = SmokeJournal(journal_dir, self.client.account, self.namespace)
        # Claim the entire batch before exposing anything; interrupted/failed runs
        # stay claimed. No automatic reset or second batch while metrics are pending.
        journal.claim()
        end = self.client.clock()+1800
        try:
            self.upload(fixture=True)
            secret = secrets.token_hex(32)
            try:
                self.client.api("secrets", "PUT", {"name":"FIXTURE_AUTH", "type":"secret_text", "text":secret})
            except AmbiguousMutation:
                self.client.api("secrets")
                raise PlanError("secret_outcome_reconciled_stop") from None
            self.inspect(True)
            if self.client.api("secrets") != [{"name":"FIXTURE_AUTH", "type":"secret_text"}]:
                raise PlanError("fixture_secret_presence_unverified")
            validate_headroom(headroom, self.client.account, self.namespace)
            self.exposure(True)
            for fixture_id, authorized in [("http-disabled", False)] + [(v, True) for v in SMOKE_IDS]:
                if self.client.clock() >= end or self.attempts >= 4:
                    raise PlanError("smoke_window_or_attempt_limit")
                self.attempts += 1
                journal.attempt(self.attempts)  # Persist BEFORE failed/ambiguous I/O too.
                self.client.fixture(self.subdomain, secret, fixture_id, authorized=authorized)
        finally:
            try:
                if self.mutated: self.cleanup()
            finally:
                journal.finish(self.cleanup_verified)
        return {"status":"smoke_complete_measurements_pending", "external_attempts":self.attempts,
                "cleanup_verified":self.cleanup_verified, "full_runtime_acceptance":False}


def validate_headroom(value, account, namespace):
    required = {"schema_version", "account_id", "namespace_id", "observed_at", "source",
                "namespace_exclusive", "quiet_account_window", "headroom"}
    if (not isinstance(value, dict) or set(value) != required or type(value["schema_version"]) is not int or
            value["schema_version"] != 1 or value["account_id"] != account or value["namespace_id"] != namespace or
            value["source"] != "owner-obtained-cloudflare-platform-measurements" or
            value["namespace_exclusive"] is not True or value["quiet_account_window"] is not True or
            type(value["observed_at"]) is not int or not 0 <= time.time()-value["observed_at"] <= 900 or
            not isinstance(value["headroom"], dict) or set(value["headroom"]) != set(SMOKE_CAPS)):
        raise PlanError("smoke_headroom_unverified")
    for key, number in value["headroom"].items():
        if type(number) is not int or number < 2*SMOKE_RESERVATION[key]:
            raise PlanError("smoke_headroom_insufficient")


class SmokeJournal:
    def __init__(self, folder, account, namespace):
        if not HEX32.fullmatch(account) or not HEX32.fullmatch(namespace):
            raise PlanError("journal_identity_invalid")
        self.path = Path(folder)/f"smoke-{account}-{namespace}.json"
        self.value = {"schema_version":1, "account_id":account, "namespace_id":namespace,
            "started_at":int(time.time()), "external_attempts":0, "reservation":dict(SMOKE_RESERVATION),
            "cleanup_verified":False, "reconciliation":"pending", "cpu_max_ms":None,
            "platform_do_calls":None, "platform_rows_read":None, "platform_rows_written":None,
            "platform_storage_bytes":None, "full_runtime_acceptance":False}

    def _encoded(self):
        # Never persist an execution graph or future incidental secret field.
        value = self.value
        keys = {"schema_version", "account_id", "namespace_id", "started_at", "external_attempts",
                "reservation", "cleanup_verified", "reconciliation", "cpu_max_ms", "platform_do_calls",
                "platform_rows_read", "platform_rows_written", "platform_storage_bytes", "full_runtime_acceptance"}
        if (not isinstance(value, dict) or set(value) != keys or
                type(value["schema_version"]) is not int or value["schema_version"] != 1 or
                any(not isinstance(value[k], str) or not HEX32.fullmatch(value[k]) for k in ("account_id", "namespace_id")) or
                type(value["started_at"]) is not int or not 0 < value["started_at"] <= time.time() or
                type(value["external_attempts"]) is not int or not 0 <= value["external_attempts"] <= 4 or
                type(value["cleanup_verified"]) is not bool or value["reconciliation"] != "pending" or
                value["full_runtime_acceptance"] is not False or value["reservation"] != SMOKE_RESERVATION or
                any(value[k] is not None for k in ("cpu_max_ms", "platform_do_calls", "platform_rows_read",
                                                   "platform_rows_written", "platform_storage_bytes"))):
            raise PlanError("nonsecret_journal_schema_rejected")
        # Rebuild IDs from bounded numeric representations and counters as numbers;
        # all other persisted values are fixed literals, not arbitrary objects.
        return canonical({"schema_version":1,
            "account_id":format(int(value["account_id"], 16), "032x"),
            "namespace_id":format(int(value["namespace_id"], 16), "032x"),
            "started_at":int(value["started_at"]), "external_attempts":int(value["external_attempts"]),
            "reservation":dict(SMOKE_RESERVATION), "cleanup_verified":value["cleanup_verified"] is True,
            "reconciliation":"pending", "cpu_max_ms":None, "platform_do_calls":None,
            "platform_rows_read":None, "platform_rows_written":None, "platform_storage_bytes":None,
            "full_runtime_acceptance":False})

    def claim(self):
        encoded = self._encoded()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self.path.open("xb") as f:
                f.write(encoded); f.flush(); os.fsync(f.fileno())
        except FileExistsError:
            raise PlanError("previous_smoke_requires_deferred_reconciliation") from None

    def _save(self):
        # Small fixed-schema nonsecret journal; failed writes stop the batch.
        encoded = self._encoded()
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as f:
                temporary = Path(f.name)
                f.write(encoded); f.flush(); os.fsync(f.fileno())
            temporary.replace(self.path)
        finally:
            if temporary is not None: temporary.unlink(missing_ok=True)

    def attempt(self, count):
        if type(count) is not int or count != self.value["external_attempts"]+1 or count > 4:
            raise PlanError("smoke_attempt_limit")
        if time.time()-self.value["started_at"] >= 1800 or time.time() < self.value["started_at"]:
            raise PlanError("smoke_window_closed")
        self.value["external_attempts"] = count
        self._save()

    def finish(self, verified):
        self.value["cleanup_verified"] = verified is True
        self._save()
