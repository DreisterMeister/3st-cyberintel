"""Closed bootstrap/recovery observations; no raw execution graph serialization."""
from tools.cloudflare_diagnostics import PreflightDiagnostics, member, CATEGORIES, NAMESPACE_RULES, REASONS
from tools.cloudflare_namespace_envelope import shape, _MISSING

STAGES = ("local-plan", "credential", "preflight-account", "preflight-billing",
    "preflight-resources", "preflight-release", "preflight-owner-evidence",
    "bootstrap-start", "snapshot", "package", "upload", "exposure-write", "exposure-read",
    "settings", "bindings", "tails", "content", "versions", "deployments", "secrets",
    "bootstrap-final", "receipt", "recovery-final", "unknown")
ENDPOINTS = ("none", "account-subdomain", "subscriptions", "scripts", "namespaces", "domains",
    "upload", "settings", "content", "exposure", "secrets", "fixture-secret", "deployments", "versions", "tails")
FIELDS = ("success", "errors", "messages", "result", "result_info")
METHODS = ("none", "GET", "PUT", "POST", "DELETE")
RULES = NAMESPACE_RULES + tuple(REASONS) + ("root-object", "success-true", "errors-empty", "result-present",
    "messages-shape", "info-object", "validation-failed")


def structure(value, endpoint="none"):
    root = value if isinstance(value, dict) else {}
    types = (shape(value),) + tuple(shape(root.get(key, _MISSING)) for key in FIELDS)
    rules = []
    if not isinstance(value, dict): rules.append("root-object")
    else:
        if root.get("success") is not True: rules.append("success-true")
        nullable = endpoint in ("namespaces", "domains", "versions")
        if not ("errors" in root and (root["errors"] == [] or nullable and root["errors"] is None)): rules.append("errors-empty")
        if "result" not in root: rules.append("result-present")
        if "messages" in root and not (isinstance(root["messages"], list) or nullable and root["messages"] is None): rules.append("messages-shape")
        if "result_info" in root and not isinstance(root["result_info"], dict): rules.append("info-object")
    return types, tuple(rules)


class OperationDiagnostics(PreflightDiagnostics):
    """Primary failure is frozen before recovery; cleanup gets separate records."""
    def __init__(self):
        super().__init__()
        self.primary = None
        self.recovery = []
        self.in_recovery = False
        self.sent_mutation = False
        self.http_accepted = False
        self.api_acknowledged = False
        self.method = "none"
        self.structural = None

    def at(self, stage):
        super().at(stage)
        self.stage = member(stage, STAGES, "unknown")
        self.method, self.structural = "none", None

    def request(self, endpoint, method="GET"):
        super().request(endpoint)
        self.endpoint = member(endpoint, ENDPOINTS, "none")
        self.method = member(method, METHODS, "none")
        self.structural = None

    def sending(self, mutation):
        if mutation: self.sent_mutation = True

    def response(self, status):
        super().response(status)
        if self.method in ("PUT", "POST", "DELETE") and self.status is not None and 200 <= self.status < 300:
            self.http_accepted = True

    def observe(self, value):
        self.structural = structure(value, self.endpoint)

    def acknowledged(self):
        if self.method in ("PUT", "POST", "DELETE"): self.api_acknowledged = True

    def capture(self, error):
        self.fail(error)
        # Keep only bounded primitive observations, never the error/value object.
        rule = "validation-failed"
        if isinstance(error, Exception) and error.args and type(error.args[0]) is str:
            rule = member(error.args[0], RULES, "validation-failed")
        if self.namespace_failure is not None: rule = self.namespace_failure[0]
        record = (member(self.stage, STAGES, "unknown"), member(self.endpoint, ENDPOINTS, "none"),
                  member(self.method, METHODS, "none"), self.status,
                  member(self.category, CATEGORIES, "unknown"), member(rule, RULES, "validation-failed"),
                  self.structural)
        if self.in_recovery:
            if len(self.recovery) < 12: self.recovery.append(record)
        elif self.primary is None: self.primary = record

    def begin_recovery(self):
        self.in_recovery = True

    def emit(self, mutation_attempted=False):
        from tools.cloudflare_diagnostics import NAMESPACE_ACTUAL
        from tools.cloudflare_discovery_diagnostic import BoundedOutput
        write = BoundedOutput(bootstrap=True).write
        records = [("primary", self.primary)] if self.primary is not None else []
        records += [("recovery", value) for value in self.recovery[:12]]
        for kind, record in records:
            stage, endpoint, method, status, category, rule, observed = record
            status = str(int(status)) if type(status) is int and 100 <= status <= 599 else "none"
            write("Bootstrap diagnostic: kind="+kind+" stage="+member(stage,STAGES,"unknown")+
                  " endpoint="+member(endpoint,ENDPOINTS,"none")+" method="+member(method,METHODS,"none")+
                  " http_status="+status+" category="+member(category,CATEGORIES,"unknown")+
                  " rule="+member(rule,RULES,"validation-failed"))
            if type(observed) is tuple and len(observed) == 2:
                types, rules = observed
                if type(types) is tuple and len(types) == 6 and type(rules) is tuple:
                    write("Bootstrap structure: "+" ".join(key+"="+member(value,NAMESPACE_ACTUAL,"unknown")
                        for key,value in zip(("root",)+FIELDS,types))+
                        " findings="+("+".join(member(value,RULES,"validation-failed") for value in rules[:len(RULES)]) or "none"))
        write("Bootstrap status: mutation_attempted="+("true" if mutation_attempted is True else "false")+
              " request_mutation_attempted="+("true" if self.sent_mutation is True else "false")+
              " any_mutation_http_accepted="+("true" if self.http_accepted is True else "false")+
              " any_mutation_api_acknowledged="+("true" if self.api_acknowledged is True else "false")+
              " mutation_state_confirmed=unknown recovery_verified="+("true" if getattr(self,"verified",False) is True else "false"))
