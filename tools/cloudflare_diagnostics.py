"""Closed, nonsecret GET-preflight diagnostics; never serialize error objects."""
import requests

from tools.cloudflare_deployment import PlanError

STAGES = ("local-plan", "credential", "preflight-account", "preflight-billing",
          "preflight-resources", "preflight-release", "preflight-owner-evidence", "unknown")
ENDPOINTS = ("none", "account-subdomain", "subscriptions", "scripts", "namespaces", "domains", "script-settings",
             "settings", "content", "exposure", "secrets", "deployments", "versions", "tails")
REASONS = {
    "approved_source_mismatch": "source-integrity", "approval_expired": "plan-expired",
    "owner_account_evidence_stale": "owner-evidence-stale",
    "owner_account_evidence_unavailable": "owner-evidence-incomplete",
    "explicit_source_plan_required": "local-input", "invalid_account": "local-input",
    "credential_unavailable": "credential-format", "secure_local_terminal_required": "secure-terminal",
    "secure_credential_handoff_unavailable": "secure-terminal",
    "invalid_json_response": "response-json", "ambiguous_json": "response-json",
    "response_bounds": "response-bounds", "response_encoding": "response-encoding",
    "response_incomplete": "response-incomplete", "api_media_type": "response-media-type",
    "api_rejected": "api-envelope", "incomplete_api_listing": "incomplete-listing",
    "required_resource_missing": "http-not-found", "deadline_exceeded": "deadline",
    "account_subdomain_unverified": "account-subdomain-unverified",
    "paid_subscription_observed": "paid-product-observed",
    "invalid_state_listing": "remote-state", "resource_identity_conflict": "remote-state",
    "orphan_namespace": "remote-state", "namespace_or_migration_unverified": "remote-state",
    "namespace_changed": "remote-state", "worker_absent": "remote-state",
    "exposure_unverified": "remote-state", "disabled_settings_unverified": "remote-state",
    "bindings_unverified": "remote-state", "unexpected_bindings": "remote-state",
    "provider_or_api_flag_mismatch": "remote-state", "namespace_binding_mismatch": "remote-state",
    "active_tail_unverified": "remote-state", "unexpected_secrets": "remote-state",
    "remote_module_mismatch": "remote-content", "content_format_unverified": "remote-content",
    "versions_unverified": "remote-state", "deployment_unverified": "remote-state",
    "read_only_preflight": "read-only-boundary",
}
CATEGORIES = tuple(sorted(set(REASONS.values()))) + (
    "http-authentication", "http-authorization", "http-rate-limit", "http-redirect",
    "http-server", "http-rejected", "tls", "proxy", "timeout", "network", "local-file",
    "unexpected-error", "unknown")
NAMESPACE_RULES = ("ns-root-object", "ns-success-true", "ns-errors-empty", "ns-messages-array",
    "ns-info-object", "ns-pagination-integer", "ns-result-zero-proof", "ns-result-array",
    "ns-result-bound", "ns-first-page", "ns-page-size", "ns-page-capacity",
    "ns-count-consistency", "ns-complete-pages", "ns-item-object", "ns-item-identity",
    "ns-item-unique", "ns-item-storage-type", "ns-item-name-type")
NAMESPACE_FIELDS = ("root", "success", "errors", "messages", "result_info", "result",
    "result_info.page", "result_info.per_page", "result_info.count", "result_info.total_count",
    "result_info.total_pages", "result.item", "result.item.id", "result.item.script",
    "result.item.class", "result.item.use_sqlite", "result.item.name")
NAMESPACE_EXPECTED = ("object", "boolean-true", "array-empty", "array-empty-or-null", "array-of-objects", "array-of-objects-or-null",
    "nonnegative-integer", "array-or-proven-zero", "array", "below-page-cap", "first-page",
    "requested-page-bound", "covers-result", "equals-result-length", "complete-single-page",
    "resource-identity", "unique-identity", "boolean", "bounded-string")
NAMESPACE_ACTUAL = ("missing", "null", "boolean-true", "boolean-false", "integer-zero",
    "integer-positive", "integer-negative", "number", "array-empty", "array-nonempty",
    "object", "string", "unknown")
NAMESPACE_RELATIONS = ("none", "at-or-above-limit", "not-first", "outside-limit",
    "less-than-result", "greater-than-result", "inconsistent-pages", "duplicate")


def member(value, choices, fallback):
    # Return the literal choice, never the possibly sensitive input string.
    return next((choice for choice in choices if type(value) is str and value == choice), fallback)


class PreflightDiagnostics:
    def __init__(self):
        self.at("local-plan")

    def at(self, stage):
        self.stage = member(stage, STAGES, "unknown")
        self.endpoint, self.status, self.category = "none", None, None
        self.namespace_failure = None

    def request(self, endpoint, method="GET"):
        self.endpoint = member(endpoint, ENDPOINTS, "none")
        self.status, self.category = None, None
        self.namespace_failure = None

    def namespace_rejection(self, rule, field, expected, actual, relation="none"):
        self.namespace_failure = (member(rule, NAMESPACE_RULES, "unknown"),
            member(field, NAMESPACE_FIELDS, "unknown"), member(expected, NAMESPACE_EXPECTED, "unknown"),
            member(actual, NAMESPACE_ACTUAL, "unknown"), member(relation, NAMESPACE_RELATIONS, "none"))

    def response(self, status):
        self.status = int(status) if type(status) is int and 100 <= status <= 599 else None

    def fail(self, error):
        if self.category is not None:
            return
        status = self.status
        if status is not None and status >= 300:
            if status == 401: self.category = "http-authentication"
            elif status == 403: self.category = "http-authorization"
            elif status == 404: self.category = "http-not-found"
            elif status == 429: self.category = "http-rate-limit"
            elif 300 <= status < 400: self.category = "http-redirect"
            elif status >= 500: self.category = "http-server"
            else: self.category = "http-rejected"
        elif isinstance(error, requests.exceptions.SSLError): self.category = "tls"
        elif isinstance(error, requests.exceptions.ProxyError): self.category = "proxy"
        elif isinstance(error, requests.Timeout): self.category = "timeout"
        elif isinstance(error, requests.RequestException): self.category = "network"
        elif isinstance(error, OSError): self.category = "local-file" if self.endpoint == "none" else "network"
        elif isinstance(error, PlanError) and error.args and type(error.args[0]) is str:
            self.category = REASONS.get(error.args[0], "unexpected-error")
        else: self.category = "unexpected-error"

    def emit(self, mutation_attempted=False):
        stage = member(self.stage, STAGES, "unknown")
        endpoint = member(self.endpoint, ENDPOINTS, "none")
        category = member(self.category, CATEGORIES, "unknown")
        status = str(int(self.status)) if type(self.status) is int and 100 <= self.status <= 599 else "none"
        mutation = "true" if mutation_attempted is True else "false"
        print(f"Preflight diagnostic: stage={stage} endpoint={endpoint} http_status={status} category={category} mutation_attempted={mutation}")
        if endpoint == "namespaces" and type(self.namespace_failure) is tuple and len(self.namespace_failure) == 5:
            rule, field, expected, actual, relation = self.namespace_failure
            # Re-validate at output; incidental/modified state is never trusted.
            rule = member(rule, NAMESPACE_RULES, "unknown")
            field = member(field, NAMESPACE_FIELDS, "unknown")
            expected = member(expected, NAMESPACE_EXPECTED, "unknown")
            actual = member(actual, NAMESPACE_ACTUAL, "unknown")
            relation = member(relation, NAMESPACE_RELATIONS, "none")
            print(f"Namespace validation: rule={rule} field={field} expected={expected} actual={actual} relation={relation}")
