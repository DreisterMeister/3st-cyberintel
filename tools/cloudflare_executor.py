"""Bounded Cloudflare read-only verification; legacy mutations are retired.

No environment/credential-store discovery. A live operator enters a dedicated
token through getpass for read-only checks. Never log requests/responses/secrets.
"""
import argparse
import getpass
import json
import math
import re
import secrets
import sys
import time
import warnings
from email.parser import BytesParser
from email.policy import default
from pathlib import Path

import requests

from tools.cloudflare_deployment import (
    FLAGS, WORKER, COMPATIBILITY_DATE, PlanError, canonical, modules, metadata,
    prepare, sha256,
)

IDS = ("http-disabled", "http-boundary", "normalization", "sql-atomicity", "state-write",
       "state-read", "admission", "concurrency", "global-quota", "leases", "breakers",
       "clock", "storage", "utc")
CAPS = {"external_attempts": 50, "do_calls": 100, "rows_read": 5000,
        "rows_written": 1000, "storage_bytes": 1048576}
HEX = re.compile(r"^[a-f0-9]{32}$")
API = "https://api.cloudflare.com/client/v4/accounts/"
LIMIT = 1048576
DISCOVERY_ENDPOINTS = ("account-subdomain", "scripts", "namespaces", "domains")


def strict(raw, limit=LIMIT):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= limit:
        raise PlanError("response_bounds")
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise PlanError("ambiguous_json")
            out[key] = value
        return out
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise PlanError("invalid_json_response") from None


def envelope(raw):
    value = strict(raw)
    if not isinstance(value, dict) or value.get("success") is not True or value.get("errors") != [] or "result" not in value:
        raise PlanError("api_rejected")
    info = value.get("result_info", {})
    if not isinstance(info, dict) or type(info.get("total_pages", 1)) is not int or info.get("total_pages", 1) != 1:
        raise PlanError("incomplete_api_listing")
    if isinstance(value["result"], list) and (len(value["result"]) >= 100 or type(info.get("total_count", len(value["result"]))) is not int or info.get("total_count", len(value["result"])) > len(value["result"])):
        raise PlanError("incomplete_api_listing")
    return value["result"]


class AmbiguousMutation(PlanError):
    """A mutation may have reached the service. Reconcile, never blindly retry."""


class Client:
    def reject_mutation(self):
        # Permanently retired. No CLI flag, plan, token or environment override.
        raise PlanError("legacy_cloudflare_mutations_disabled")

    def __init__(self, account, token, session=None, clock=time.monotonic, diagnostics=None):
        if not isinstance(account, str) or not HEX.fullmatch(account):
            raise PlanError("invalid_account")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,256}", token):
            raise PlanError("credential_unavailable")
        self.account, self._token, self.clock = account, token, clock
        self.session = session or requests.Session()
        # Respect managed proxy/CA transport configuration. An explicit no-op
        # auth handler prevents Requests from consulting ambient netrc credentials;
        # the sole account credential is the explicitly supplied Bearer header.
        self.session.trust_env = True
        self.session.auth = lambda request: request
        self.deadline = clock() + 1800
        self.diagnostics = diagnostics

    def diagnostic_stage(self, stage):
        if self.diagnostics is not None:
            self.diagnostics.at(stage)

    def __repr__(self):
        return "<CloudflareClient credentials=redacted>"

    def routes(self):
        script = "workers/scripts/" + WORKER
        return {"scripts": ("workers/scripts?per_page=100", {"GET"}),
                "namespaces": ("workers/durable_objects/namespaces?per_page=100", {"GET"}),
                "account-subdomain": ("workers/subdomain", {"GET"}),
                "domains": ("workers/domains", {"GET"}),
                "subscriptions": ("subscriptions", {"GET"}),
                "upload": (script, {"PUT"}), "settings": (script + "/settings", {"GET"}),
                "script-settings": (script + "/script-settings", {"GET"}),
                "content": (script + "/content/v2", {"GET"}),
                "exposure": (script + "/subdomain", {"GET", "POST"}),
                "secrets": (script + "/secrets", {"GET", "PUT"}),
                "fixture-secret": (script + "/secrets/FIXTURE_AUTH", {"DELETE"}),
                "deployments": (script + "/deployments", {"GET"}),
                "versions": (script + "/versions", {"GET"}),
                "tails": (script + "/tails", {"GET"})}

    def _request(self, method, url, headers, data, *, mutation=False, cleanup=False, statuses=(200, 404)):
        # Preserve the existing analytics query transport, never GraphQL mutation
        # or subscription. It cannot target Workers REST or runtime endpoints.
        analytics_query = False
        if method == "POST" and url == "https://api.cloudflare.com/client/v4/graphql":
            value = strict(data, 16384)
            document = value.get("query") if isinstance(value, dict) and set(value) == {"query"} else None
            analytics_query = (isinstance(document, str) and len(document) <= 8192
                and document.startswith("query{") and not re.search(r"\b(?:mutation|subscription)\b", document))
        if method != "GET" and not analytics_query or mutation or cleanup:
            self.reject_mutation()
        # Cleanup has an independent small deadline, not an expired test budget.
        deadline = min(self.deadline, self.clock() + 20) if not cleanup else self.clock() + 20
        if self.clock() >= deadline:
            raise PlanError("deadline_exceeded")
        response = None
        try:
            if self.diagnostics is not None and hasattr(self.diagnostics, "sending"):
                self.diagnostics.sending(mutation)
            response = self.session.request(method, url, headers=headers, data=data,
                                            timeout=(5, 5), verify=True,
                                            allow_redirects=False, stream=True)
            if self.diagnostics is not None:
                self.diagnostics.response(response.status_code)
            if response.status_code not in statuses:
                if mutation:
                    raise AmbiguousMutation("mutation_outcome_requires_reconciliation")
                raise PlanError("api_http_rejected")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise PlanError("response_encoding")
            declared = response.headers.get("Content-Length")
            if declared is not None and (not re.fullmatch(r"[0-9]{1,9}", declared) or int(declared) > LIMIT):
                raise PlanError("response_bounds")
            chunks, size = [], 0
            for chunk in response.iter_content(16384):
                if self.clock() >= deadline:
                    raise PlanError("deadline_exceeded")
                size += len(chunk)
                if size > LIMIT or len(chunks) >= 128:
                    raise PlanError("response_bounds")
                chunks.append(chunk)
            body = b"".join(chunks)
            if self.clock() >= deadline or declared is not None and len(body) != int(declared):
                raise PlanError("response_incomplete")
            return response.status_code, body, response.headers.get("Content-Type", "")
        except AmbiguousMutation:
            if self.diagnostics is not None:
                self.diagnostics.fail(AmbiguousMutation("mutation_outcome_requires_reconciliation"))
            raise
        except (requests.RequestException, PlanError, OSError) as error:
            if self.diagnostics is not None:
                self.diagnostics.fail(error)
            if mutation:
                raise AmbiguousMutation("mutation_outcome_requires_reconciliation") from None
            raise PlanError("bounded_request_failed") from None
        finally:
            if response is not None:
                response.close()

    def api(self, name, method="GET", value=None, body=None, content_type=None, *, missing=False, cleanup=False):
        if method != "GET" or cleanup:
            self.reject_mutation()
        if self.diagnostics is not None:
            self.diagnostics.request(name, method)
        if name not in self.routes() or method not in self.routes()[name][1] or value is not None and body is not None:
            raise PlanError("destination_not_allowlisted")
        path = self.routes()[name][0]
        headers = {"Authorization": "Bearer " + self._token,
                   "Accept-Encoding": "identity", "User-Agent": "3ST-CyberIntel-Deployment/1"}
        if value is not None:
            body, content_type = canonical(value), "application/json"
        if content_type:
            headers["Content-Type"] = content_type
        status, raw, mime = self._request(method, API + self.account + "/" + path, headers, body,
                                          mutation=method != "GET", cleanup=cleanup)
        if status == 404:
            if missing:
                return None
            raise PlanError("required_resource_missing")
        if name == "content":
            return raw, mime
        if mime.split(";", 1)[0].strip().lower() != "application/json":
            raise PlanError("api_media_type")
        if self.diagnostics is not None and hasattr(self.diagnostics, "observe"):
            self.diagnostics.observe(strict(raw))
        if name == "namespaces":
            from tools.cloudflare_namespace_envelope import namespace_envelope
            return namespace_envelope(strict(raw), self.diagnostics)
        if name == "domains":
            from tools.cloudflare_domains_envelope import domains_envelope
            return domains_envelope(strict(raw))
        if name == "versions":
            from tools.cloudflare_readback_validation import versions_envelope
            return versions_envelope(strict(raw))
        result = envelope(raw)
        if self.diagnostics is not None and hasattr(self.diagnostics, "acknowledged"):
            self.diagnostics.acknowledged()
        return result

    def fixture(self, subdomain, secret, fixture_id, *, authorized=True):
        self.reject_mutation()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", subdomain) or fixture_id not in IDS:
            raise PlanError("fixture_destination_rejected")
        url = "https://" + WORKER + "." + subdomain + ".workers.dev/_fixtures"
        headers = {"Content-Type": "application/json", "Accept-Encoding": "identity"}
        if authorized:
            headers["Authorization"] = "Bearer " + secret
        status, raw, _ = self._request("POST", url, headers, canonical({"fixture_id": fixture_id}), statuses=(200, 401))
        # Do not attach the account deployment token to a Worker request.
        value = strict(raw, 1024)
        if not authorized:
            if status != 401 or value != {"schema_version": 1, "status": "unavailable", "error": "fixture_unauthorized"}:
                raise PlanError("fixture_auth_failed")
        elif status != 200 or value != {"schema_version": 1, "fixture_id": fixture_id, "passed": True}:
            raise PlanError("fixture_failed")
        return {"fixture_id": fixture_id, "status": status}

    def close(self):
        self._token = None
        self.session.close()


def source_hash(root, fixture=False, initial=False):
    files, edges, _ = modules(root, fixture)
    return sha256(canonical({"metadata": metadata("initial" if initial else "update-v1", fixture),
                             "modules": {name: sha256(data) for name, data in files.items()}, "edges": edges}))


def approval_template(root, account):
    if not HEX.fullmatch(account):
        raise PlanError("invalid_account")
    return {"schema_version": 1, "account_id": account,
            "source_hashes": {"initial": source_hash(root, initial=True), "release": source_hash(root), "fixture": source_hash(root, True)},
            "expires_at": 0, "allow_inert_first_upload": False,
            "owner_evidence": {"observed_at": 0, "paid_products_absent": False,
                               "privacy_reviewed": False, "terms_reviewed": False, "no_custom_routes": False}}


def verify_approval(root, account, approval, now=None):
    now = time.time() if now is None else now
    template = approval_template(root, account)
    if not isinstance(approval, dict) or set(approval) != set(template) or approval["schema_version"] != 1 or approval["account_id"] != account or approval["source_hashes"] != template["source_hashes"]:
        raise PlanError("approved_source_mismatch")
    expires = approval["expires_at"]
    if type(expires) not in (int, float) or not math.isfinite(expires) or not now < expires <= now + 86400:
        raise PlanError("approval_expired")
    e = approval["owner_evidence"]
    if not isinstance(e, dict) or set(e) != set(template["owner_evidence"]) or any(e[k] is not True for k in e if k != "observed_at"):
        raise PlanError("owner_account_evidence_unavailable")
    if type(e["observed_at"]) not in (int, float) or not 0 <= now-e["observed_at"] <= 86400:
        raise PlanError("owner_account_evidence_stale")
    if type(approval["allow_inert_first_upload"]) is not bool:
        raise PlanError("exposure_approval_invalid")


class EvidenceMonitor:
    """Explicit owner-supplied platform metric receipts, never invented telemetry.

    The file must be refreshed externally from actual platform observations.
    No automatic credential/metrics-permission expansion or log activation.
    Missing/stale/unobservable evidence stops execution, including before mutation.
    """
    def __init__(self, path, account, clock=time.time):
        self.path, self.account, self.clock = Path(path), account, clock
        self.previous = None

    def observe(self, attempts):
        try:
            if self.path.stat().st_size > 8192:
                raise PlanError("resource_evidence_invalid")
            value = strict(self.path.read_bytes(), 8192)
        except OSError:
            raise PlanError("resource_evidence_unavailable") from None
        expected = {"account_id", "worker", "observed_at", "source", "complete_through_attempt",
                    "batch", "account_headroom", "cpu_max_ms"}
        if not isinstance(value, dict) or set(value) != expected or value["account_id"] != self.account or value["worker"] != WORKER or value["source"] != "owner-obtained-cloudflare-platform-measurements":
            raise PlanError("resource_evidence_invalid")
        stamp = value["observed_at"]
        if type(stamp) not in (int, float) or not 0 <= self.clock()-stamp <= 120:
            raise PlanError("resource_evidence_stale")
        if type(value["complete_through_attempt"]) is not int or value["complete_through_attempt"] < attempts:
            raise PlanError("resource_measurement_pending")
        for field in ("batch", "account_headroom"):
            if not isinstance(value[field], dict) or set(value[field]) != set(CAPS):
                raise PlanError("resource_evidence_invalid")
            for key, cap in CAPS.items():
                number = value[field][key]
                if type(number) is not int or number < 0 or (field == "batch" and number > cap) or (field == "account_headroom" and number < cap):
                    raise PlanError("resource_limit")
                if field == "batch" and self.previous is not None and number < self.previous[key]:
                    raise PlanError("resource_counter_rollback")
        if value["batch"]["external_attempts"] < attempts:
            raise PlanError("resource_measurement_pending")
        cpu = value["cpu_max_ms"]
        if cpu is not None and (type(cpu) not in (int, float) or not math.isfinite(cpu) or cpu < 0 or cpu > 8):
            raise PlanError("cpu_acceptance_margin")
        self.previous = value["batch"].copy()
        return {"source": value["source"], "observed_at": stamp, "batch": value["batch"],
                "cpu_max_ms": cpu, "cpu_acceptance": "pending" if cpu is None else "observed_margin_only"}


def verify_content(raw, mime, expected):
    if len(raw) > LIMIT or not mime.lower().startswith("multipart/form-data;") or "\r" in mime or "\n" in mime:
        raise PlanError("content_format_unverified")
    message = BytesParser(policy=default).parsebytes(("Content-Type: " + mime + "\r\nMIME-Version: 1.0\r\n\r\n").encode() + raw)
    actual = {}
    for part in message.iter_parts():
        name = part.get_filename() or part.get_param("name", header="content-disposition")
        if name == "metadata":
            continue
        if name not in expected or name in actual or part.is_multipart() or part.get_content_type() != "application/javascript+module":
            raise PlanError("remote_module_mismatch")
        actual[name] = part.get_payload(decode=True)
    if set(actual) != set(expected) or any(sha256(actual[n]) != sha256(expected[n]) for n in expected):
        raise PlanError("remote_module_mismatch")


class Executor:
    def __init__(self, client, root, approval, monitor):
        self.client, self.root, self.approval, self.monitor = client, Path(root), approval, monitor
        self.namespace = None
        self.mutated = False
        self.events, self.attempts = [], 0
        self.cleanup_verified = False

    def diagnostic_stage(self, stage, retain_request=False):
        if self.client.diagnostics is not None and hasattr(self.client.diagnostics, "capture"):
            if retain_request:
                from tools.cloudflare_operation_diagnostics import STAGES
                from tools.cloudflare_diagnostics import member
                self.client.diagnostics.stage = member(stage, STAGES, "unknown")
            else:
                self.client.diagnostic_stage(stage)

    def capture_failure(self, error):
        if self.client.diagnostics is not None and hasattr(self.client.diagnostics, "capture"):
            self.client.diagnostics.capture(error)

    def exposure(self, enabled, cleanup=False):
        self.client.reject_mutation()
        self.diagnostic_stage("exposure-write")
        try:
            self.client.api("exposure", "POST", {"enabled": enabled, "previews_enabled": False}, cleanup=cleanup)
        except AmbiguousMutation:
            # A readback can reconcile only this exact desired exposure state.
            self.events.append("exposure_mutation_reconciled_by_readback")
        self.diagnostic_stage("exposure-read")
        result = self.client.api("exposure", cleanup=cleanup)
        if result != {"enabled": enabled, "previews_enabled": False}:
            raise PlanError("exposure_readback_failed")
        self.events.append({"workers_dev": enabled, "previews_enabled": False})

    def snapshot(self, cleanup=False):
        self.diagnostic_stage("snapshot")
        scripts = self.client.api("scripts", cleanup=cleanup)
        namespaces = self.client.api("namespaces", cleanup=cleanup)
        domains = self.client.api("domains", cleanup=cleanup)
        if self.client.diagnostics is not None:
            # Cross-list validation has no single failing HTTP endpoint.
            self.client.diagnostics.request("none")
        if not all(isinstance(v, list) and all(isinstance(item, dict) for item in v) for v in (scripts, namespaces, domains)):
            raise PlanError("invalid_state_listing")
        found = [v for v in scripts if v.get("id") == WORKER]
        ns = [v for v in namespaces if v.get("script") == WORKER]
        if any(v.get("service") == WORKER for v in domains) or len(found) > 1 or len(ns) > 1:
            raise PlanError("resource_identity_conflict")
        if not found:
            if ns:
                raise PlanError("orphan_namespace")
            return {"exists": False, "migration_tag": None, "namespace_id": None,
                    "workers_dev": False, "previews_enabled": False, "routes": []}
        if found[0].get("migration_tag") != "v1" or len(ns) != 1 or ns[0].get("class") != "GlobalAdmission" or ns[0].get("use_sqlite") is not True or not isinstance(ns[0].get("id"), str) or not HEX.fullmatch(ns[0]["id"]):
            raise PlanError("namespace_or_migration_unverified")
        if self.namespace is not None and self.namespace != ns[0]["id"]:
            raise PlanError("namespace_changed")
        self.namespace = ns[0]["id"]
        exposure = self.client.api("exposure", cleanup=cleanup)
        if not isinstance(exposure, dict) or set(exposure) != {"enabled", "previews_enabled"} or any(type(v) is not bool for v in exposure.values()):
            raise PlanError("exposure_unverified")
        return {"exists": True, "migration_tag": "v1", "namespace_id": self.namespace,
                "workers_dev": exposure["enabled"], "previews_enabled": exposure["previews_enabled"], "routes": []}

    def inspect(self, fixture=False, cleanup=False):
        state = self.snapshot(cleanup)
        if not state["exists"]:
            raise PlanError("worker_absent")
        self.diagnostic_stage("settings")
        settings = self.client.api("settings", cleanup=cleanup)
        if not isinstance(settings, dict) or settings.get("compatibility_date") != COMPATIBILITY_DATE or settings.get("compatibility_flags", []) != [] or settings.get("observability", {}).get("enabled") is not False or settings.get("logpush") is not False or settings.get("tail_consumers", []) != []:
            raise PlanError("disabled_settings_unverified")
        self.diagnostic_stage("bindings", retain_request=True)
        bindings = settings.get("bindings")
        if not isinstance(bindings, list):
            raise PlanError("bindings_unverified")
        names = [b.get("name") for b in bindings]
        allowed = set(FLAGS) | {"ADMISSION"} | ({"FIXTURE_AUTH"} if fixture else set())
        if len(names) != len(set(names)) or not set(FLAGS).union({"ADMISSION"}) <= set(names) <= allowed:
            raise PlanError("unexpected_bindings")
        for binding in bindings:
            name = binding["name"]
            if name in FLAGS and (binding.get("type") != "json" or binding.get("json") is not FLAGS[name]):
                raise PlanError("provider_or_api_flag_mismatch")
            if name == "ADMISSION" and (binding.get("type") != "durable_object_namespace" or binding.get("class_name") != "GlobalAdmission" or binding.get("namespace_id") != self.namespace):
                raise PlanError("namespace_binding_mismatch")
            if name == "FIXTURE_AUTH" and binding.get("type") != "secret_text":
                raise PlanError("fixture_secret_binding_unverified")
        self.diagnostic_stage("tails")
        if self.client.api("tails", cleanup=cleanup) != []:
            raise PlanError("active_tail_unverified")
        self.diagnostic_stage("content")
        raw, mime = self.client.api("content", cleanup=cleanup)
        verify_content(raw, mime, modules(self.root, fixture)[0])
        self.diagnostic_stage("versions")
        versions = self.client.api("versions", cleanup=cleanup)
        items = versions.get("items") if isinstance(versions, dict) else None
        if not isinstance(items, list) or not all(isinstance(v, dict) for v in items):
            raise PlanError("versions_unverified")
        version_ids = {v.get("id") for v in items}
        self.diagnostic_stage("deployments")
        deployments = self.client.api("deployments", cleanup=cleanup)
        current = deployments.get("deployments", []) if isinstance(deployments, dict) else []
        if not current or len(current[0].get("versions", [])) != 1:
            raise PlanError("deployment_unverified")
        active = current[0]["versions"][0]
        if active.get("percentage") != 100 or active.get("version_id") not in version_ids or not isinstance(active.get("version_id"), str) or not re.fullmatch(r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}", active["version_id"]):
            raise PlanError("deployment_unverified")
        self.events.append({"artifact": "fixture" if fixture else "release", "version_id": active["version_id"], "namespace_id": self.namespace})
        return state

    def upload(self, initial=False, fixture=False, cleanup=False):
        self.client.reject_mutation()
        if cleanup:
            # Expiry terminates tests, not emergency restoration of already
            # approved exact disabled bytes. Never bypass source integrity.
            expected = approval_template(self.root, self.client.account)["source_hashes"]
            if self.approval.get("source_hashes") != expected:
                raise PlanError("cleanup_source_changed")
        else:
            verify_approval(self.root, self.client.account, self.approval)
        state = self.snapshot(cleanup)
        mode = "initial" if initial else "update-v1"
        if initial and self.approval["allow_inert_first_upload"] is not True:
            raise PlanError("initial_exposure_not_approved")
        self.diagnostic_stage("package")
        package = prepare(self.root, mode, state, fixture)
        # Compare the actual packaged snapshot, not just a prior filesystem read.
        digest = sha256(canonical({"metadata": package["metadata"],
                                  "modules": {v["name"]: v["sha256"] for v in package["manifest"]["modules"]},
                                  "edges": {v["name"]: v["imports"] for v in package["manifest"]["modules"]}}))
        key = "initial" if initial else ("fixture" if fixture else "release")
        if digest != self.approval["source_hashes"][key]:
            raise PlanError("packaged_source_changed")
        self.mutated = True  # Before sending: even a timeout must enter cleanup.
        self.diagnostic_stage("upload")
        try:
            self.client.api("upload", "PUT", body=package["multipart"],
                            content_type=package["plan"]["operations"][0]["content_type"], cleanup=cleanup)
        except (AmbiguousMutation, PlanError) as error:
            self.capture_failure(error)
            if self.client.diagnostics is not None and hasattr(self.client.diagnostics, "begin_recovery"):
                self.client.diagnostics.begin_recovery()
            # Inspect/reconcile; never repeat the initial migration automatically.
            self.exposure(False, cleanup=True)
            self.inspect(fixture, cleanup=True)
            raise PlanError("upload_reconciled_stop_for_review") from None
        self.exposure(False, cleanup=True)
        self.inspect(fixture, cleanup)

    def remove_secret(self, cleanup=False):
        self.client.reject_mutation()
        self.diagnostic_stage("secrets")
        listed = self.client.api("secrets", cleanup=cleanup)
        if not isinstance(listed, list) or any(v.get("name") != "FIXTURE_AUTH" for v in listed):
            raise PlanError("unexpected_secrets")
        if listed:
            try:
                self.client.api("fixture-secret", "DELETE", cleanup=cleanup, missing=True)
            except AmbiguousMutation:
                self.events.append("secret_delete_reconciled_by_readback")
        if self.client.api("secrets", cleanup=cleanup) != []:
            raise PlanError("secret_removal_unverified")
        self.events.append({"fixture_secret_present": False})

    def cleanup(self):
        self.client.reject_mutation()
        # A previous bootstrap/run readback cannot certify a later cleanup.
        self.cleanup_verified = False
        if self.client.diagnostics is not None and hasattr(self.client.diagnostics, "begin_recovery"):
            self.client.diagnostics.begin_recovery()
        errors = []
        # Independent best-effort steps; a failed hide must not prevent secret
        # revocation or release restoration. Never delete/reset the namespace.
        for action in (lambda: self.exposure(False, True), lambda: self.remove_secret(True),
                       lambda: self.upload(cleanup=True), lambda: self.remove_secret(True),
                       lambda: self.exposure(False, True)):
            try:
                action()
            except Exception as error:
                self.capture_failure(error)
                errors.append("cleanup_step_unverified")
        try:
            final = self.inspect(cleanup=True)
            if final["workers_dev"] or final["previews_enabled"]:
                raise PlanError("final_exposure_unverified")
            self.remove_secret(True)
            self.cleanup_verified = True
        except Exception as error:
            self.capture_failure(error)
            errors.append("final_state_unverified")
        if errors:
            self.events.append({"cleanup_warnings": errors, "final_readback_verified": self.cleanup_verified})
        if not self.cleanup_verified:
            raise PlanError("EMERGENCY_OWNER_DISABLE_WORKERS_DEV_AND_PREVIEWS_CHECK_ROUTES_REVOKE_FIXTURE_SECRET")

    def run(self):
        self.client.reject_mutation()
        verify_approval(self.root, self.client.account, self.approval)
        subdomain = self.client.api("account-subdomain")
        if not isinstance(subdomain, dict) or not isinstance(subdomain.get("subdomain"), str):
            raise PlanError("account_subdomain_unverified")
        try:
            subscriptions = self.client.api("subscriptions")
            if isinstance(subscriptions, list) and any(isinstance(item, dict) and type(item.get("price")) in (int, float) and item["price"] > 0 for item in subscriptions):
                raise PlanError("paid_subscription_observed")
            # Do not infer no-paid state from an unfamiliar billing schema.
            self.events.append({"billing_api": "empty_listing" if subscriptions == [] else "requires_owner_evidence"})
        except PlanError as error:
            if str(error) == "paid_subscription_observed":
                raise
            self.events.append({"billing_api": "unavailable_no_permission_expansion"})
        self.monitor.observe(0)  # Unavailable headroom stops before mutation.
        state = self.snapshot()
        if state["exists"]:
            self.inspect()
        try:
            self.upload(initial=not state["exists"])
            self.upload(fixture=True)
            secret = secrets.token_hex(32)
            try:
                self.client.api("secrets", "PUT", {"name": "FIXTURE_AUTH", "type": "secret_text", "text": secret})
            except AmbiguousMutation:
                # Secret readback cannot reveal its value. Do not resend it.
                self.client.api("secrets")
                raise PlanError("secret_outcome_reconciled_stop") from None
            self.inspect(True)
            listed = self.client.api("secrets")
            if not isinstance(listed, list) or len(listed) != 1 or listed[0].get("name") != "FIXTURE_AUTH" or listed[0].get("type") != "secret_text":
                raise PlanError("fixture_secret_presence_unverified")
            self.events.append({"fixture_secret_present": True})
            self.monitor.observe(0)
            self.exposure(True)
            results = []
            for fixture_id, authorized in [("admission", False)] + [(v, True) for v in IDS]:
                self.monitor.observe(self.attempts)
                if self.attempts >= 50:
                    raise PlanError("fixture_attempt_limit")
                self.attempts += 1  # Charge failed/ambiguous requests too.
                results.append(self.client.fixture(subdomain["subdomain"], secret, fixture_id, authorized=authorized))
                self.monitor.observe(self.attempts)
            self.events.append({"fixtures": results, "metrics": self.monitor.observe(self.attempts)})
        finally:
            if self.mutated:
                self.cleanup()
        return {"status": "bounded_fixtures_complete", "cleanup_verified": self.cleanup_verified,
                "external_attempts": self.attempts, "events": self.events,
                "remaining_acceptance": "RT-01 through RT-13, distributed/restart/CPU/privacy evidence remains separately scoped"}


def prompt_token(purpose="deployment"):
    if purpose not in ("deployment", "analytics", "read-only preflight"):
        raise PlanError("credential_purpose_invalid")
    if not sys.stdin.isatty():
        raise PlanError("secure_local_terminal_required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass("Dedicated short-lived Cloudflare "+purpose+" token (hidden): ")
        except (getpass.GetPassWarning, EOFError, OSError):
            raise PlanError("secure_credential_handoff_unavailable") from None


def emit_status(executor):
    """Only fixed status text reaches the terminal, never result/API objects.

    Even a future unexpected result field must not turn a credential-tainted
    execution object into clear-text logs. Detailed validated results remain in
    the programmatic run() return value; they are not implicitly serialized.
    """
    if executor is None:
        print("No mutation attempted; secure handoff/preflight incomplete.")
        return
    print("Mutation attempted." if executor.mutated else "No mutation attempted.")
    print("Final disabled-state readbacks verified." if executor.cleanup_verified else "Final disabled-state readbacks NOT verified.")
    for event in executor.events:
        if not isinstance(event, dict):
            continue
        if event.get("workers_dev") is True:
            print("Readback: Workers.dev enabled; previews disabled.")
        elif event.get("workers_dev") is False:
            print("Readback: Workers.dev and previews disabled.")
        if event.get("fixture_secret_present") is True:
            print("Readback: temporary fixture binding present.")
        elif event.get("fixture_secret_present") is False:
            print("Readback: temporary fixture binding absent.")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--account-id", required=True)
    p.add_argument("--live", action="store_true")
    p.add_argument("--approved-plan", type=Path)
    p.add_argument("--resource-evidence", type=Path)
    p.add_argument("--mode", choices=("plan", "preflight", "diagnose", "reconcile", "bootstrap", "smoke", "cleanup", "full"))
    p.add_argument("--bootstrap-receipt", type=Path)
    p.add_argument("--output", type=Path)
    args = p.parse_args(argv)
    mode = args.mode or ("full" if args.live else "plan")
    if mode in ("bootstrap", "smoke", "cleanup", "full"):
        print("Legacy Cloudflare mutations disabled; no credential prompt, request or file creation.", file=sys.stderr)
        return 1
    root = Path(__file__).resolve().parents[1] / "backend/cloudflare"
    client = executor = None
    from tools.cloudflare_diagnostics import PreflightDiagnostics
    diagnostics = PreflightDiagnostics()
    if args.mode == "bootstrap":
        from tools.cloudflare_operation_diagnostics import OperationDiagnostics
        diagnostics = OperationDiagnostics()
    try:
        mode = args.mode or ("full" if args.live else "plan")
        if mode != "plan" and not args.live:
            raise PlanError("explicit_live_mode_required")
        if not args.live:
            print(json.dumps(approval_template(root, args.account_id), indent=2, sort_keys=True))
            return 0
        if mode in ("preflight", "diagnose", "reconcile", "bootstrap", "smoke", "cleanup"):
            from tools.cloudflare_bootstrap import PracticalExecutor, read_file, source_plan, receipt, save_receipt
            if mode in ("diagnose", "reconcile") and any((args.output, args.resource_evidence, args.bootstrap_receipt)):
                raise PlanError("diagnostic_input_scope")
            if not args.approved_plan:
                raise PlanError("explicit_source_plan_required")
            approval = read_file(args.approved_plan)
            source_plan(root, args.account_id, approval)
            if mode not in ("preflight", "diagnose", "reconcile", "cleanup"):
                verify_approval(root, args.account_id, approval)
            if mode == "bootstrap" and (not args.output or args.output.exists()):
                raise PlanError("new_nonsecret_bootstrap_receipt_path_required")
            if mode in ("smoke", "cleanup") and not args.bootstrap_receipt:
                raise PlanError("explicit_bootstrap_receipt_required")
            proof = receipt(read_file(args.bootstrap_receipt), args.account_id, root, fresh=mode != "cleanup") if args.bootstrap_receipt else None
            headroom = read_file(args.resource_evidence) if mode == "smoke" and args.resource_evidence else None
            if mode == "smoke" and headroom is None:
                raise PlanError("one_time_actual_headroom_required")
            class ReadOnlyClient(Client):
                worker_readbacks_allowed = False
                def api(self, name, method="GET", *values, **options):
                    allowed = DISCOVERY_ENDPOINTS
                    if mode == "reconcile" and self.worker_readbacks_allowed:
                        allowed += ("settings", "script-settings", "exposure", "secrets", "tails", "content", "versions", "deployments")
                    if method != "GET" or mode in ("diagnose", "reconcile") and name not in allowed:
                        raise PlanError("read_only_preflight")
                    return super().api(name, method, *values, **options)
                def fixture(self, *values, **options):
                    raise PlanError("read_only_preflight")
                def observation(self, name):
                    # Only diagnostic mode may inspect pre-envelope JSON, and
                    # only these four fixed independent account GETs exist here.
                    allowed = DISCOVERY_ENDPOINTS
                    if mode == "reconcile" and self.worker_readbacks_allowed:
                        allowed += ("settings", "script-settings", "exposure", "secrets", "tails", "versions", "deployments")
                    if mode not in ("diagnose", "reconcile") or name not in allowed:
                        raise PlanError("read_only_preflight")
                    self.diagnostic_stage("preflight-account" if name == "account-subdomain" else "preflight-resources")
                    self.diagnostics.request(name)
                    path = self.routes()[name][0]
                    headers = {"Authorization":"Bearer "+self._token, "Accept-Encoding":"identity",
                               "User-Agent":"3ST-CyberIntel-Deployment/1"}
                    _, raw, mime = self._request("GET", API+self.account+"/"+path, headers, None, statuses=(200,))
                    if mime.split(";",1)[0].strip().lower() != "application/json":
                        raise PlanError("api_media_type")
                    return strict(raw)
            kind = ReadOnlyClient if mode in ("preflight", "diagnose", "reconcile") else Client
            diagnostics.at("credential")
            token = prompt_token("read-only preflight" if mode in ("preflight", "diagnose", "reconcile") else "deployment")
            client = kind(args.account_id, token, **({"diagnostics": diagnostics} if mode in ("preflight", "diagnose", "reconcile", "bootstrap") else {}))
            if mode == "reconcile":
                from tools.cloudflare_reconciliation import run_reconciliation
                return run_reconciliation(client, root)
            if mode == "diagnose":
                from tools.cloudflare_discovery_diagnostic import run_discovery_diagnostic
                # Executor/PracticalExecutor is deliberately never constructed.
                return run_discovery_diagnostic(client)
            executor = PracticalExecutor(client, root, approval)
            if mode == "preflight":
                result = executor.preflight()
                print("Read-only preflight finished; owner prerequisites ready." if result["owner_prerequisites_ready"] else "Read-only preflight finished; owner prerequisites still required.")
                if not result["owner_prerequisites_ready"]:
                    diagnostics.emit()
            elif mode == "bootstrap":
                result = executor.bootstrap()
                executor.diagnostic_stage("receipt")
                save_receipt(args.output, result, args.account_id, root)
                print("Disabled bootstrap and nonsecret receipt verified. No fixture or provider request.")
            elif mode == "smoke":
                executor.smoke(proof, headroom, root/".worker-build")
                print("Bounded smoke finished; cleanup verified. Platform reconciliation/CPU maximum/full acceptance pending.")
            else:
                executor.namespace = proof["namespace_id"]
                executor.cleanup()
                print("Emergency disabled-release restoration readbacks verified; namespace preserved.")
            emit_status(executor)
            if mode == "bootstrap":
                diagnostics.verified = executor.cleanup_verified is True
                diagnostics.emit(executor.mutated is True)
            return 0
        if mode != "full":
            raise PlanError("invalid_live_mode")
        if not args.approved_plan or not args.resource_evidence:
            raise PlanError("explicit_plan_and_resource_evidence_required")
        if args.approved_plan.stat().st_size > 16384:
            raise PlanError("approval_bounds")
        approval = strict(args.approved_plan.read_bytes(), 16384)
        verify_approval(root, args.account_id, approval)
        monitor = EvidenceMonitor(args.resource_evidence, args.account_id)
        monitor.observe(0)
        client = Client(args.account_id, prompt_token())
        executor = Executor(client, root, approval, monitor)
        executor.run()
        emit_status(executor)
        print("Bounded sequence finished. Full RT-01 through RT-13 acceptance still requires its scoped evidence.")
        return 0
    except Exception as error:
        # Do not serialize exception text or a credential-tainted execution/result
        # graph, even when currently inspected fields appear innocuous.
        emit_status(executor)
        if args.mode == "bootstrap":
            diagnostics.capture(error)
            diagnostics.verified = executor is not None and executor.cleanup_verified is True
            diagnostics.emit(executor is not None and executor.mutated is True)
        if (args.mode or ("full" if args.live else "plan")) in ("preflight", "diagnose", "reconcile"):
            diagnostics.fail(error)
            diagnostics.emit(executor is not None and executor.mutated is True)
        print("Execution stopped. No success claimed; inspect preflight prerequisites. If mutation began and cleanup could not be verified, disable Workers.dev/previews, check routes and remove FIXTURE_AUTH in the dashboard.", file=sys.stderr)
        return 1
    finally:
        if client:
            if args.mode in ("diagnose", "reconcile", "bootstrap"):
                try: client.close()
                except Exception:
                    if args.mode == "bootstrap":
                        print("Bootstrap diagnostic: session_close=failed deployment_authorized=false", file=sys.stderr)
                    else:
                        print("Discovery diagnostic: session_close=failed mutation_attempted=false deployment_authorized=false", file=sys.stderr)
                    return 1
            else:
                client.close()


if __name__ == "__main__":
    sys.exit(main())
