"""One fixed telemetry PATCH; owner-operated only after separate approval.

prepare: GET-only, creates a new unapproved operation draft, never an attestation.
recover: consumes one approval, checks its actual baseline, attempts at most one
fixed PATCH and independently reads state. No upload, rollback, retry or receipt.
"""
import argparse
import hashlib
import re
import sys
import time
import uuid
from pathlib import Path

from tools.cloudflare_executor import Client, API, strict, envelope, prompt_token, approval_template, verify_content
from tools.cloudflare_bootstrap import source_plan
from tools.cloudflare_deployment import WORKER, PlanError, canonical, modules
from tools.cloudflare_namespace_envelope import namespace_envelope
from tools.cloudflare_domains_envelope import domains_envelope
from tools.cloudflare_readback_validation import versions_envelope, deployment_findings, complete_info, UUID, OBS_RULES
from tools.cloudflare_reconciliation import settings_findings
from tools.cloudflare_diagnostics import PreflightDiagnostics, member, CATEGORIES

ROOT = Path(__file__).resolve().parents[1] / "backend/cloudflare"
BUILD = ROOT / ".worker-build"
OPERATION = "disable-worker-telemetry-once-v1"
# Exact reviewed schema. There is no caller-provided body or mutable settings.
PATCH_BODY = b'{"logpush":false,"tail_consumers":[],"observability":{"enabled":false,"logs":{"enabled":false,"invocation_logs":false,"destinations":[],"persist":false},"traces":{"enabled":false,"destinations":[],"persist":false},"agents":{"enabled":false,"persist":false},"issues":{"enabled":false}}}'
READS = ("account-subdomain", "scripts", "namespaces", "domains", "settings", "script-settings",
         "exposure", "secrets", "tails", "versions", "deployments", "content")
TOOL_FILES = ("cloudflare_telemetry_recovery.py", "cloudflare_executor.py", "cloudflare_bootstrap.py",
    "cloudflare_deployment.py", "cloudflare_namespace_envelope.py", "cloudflare_domains_envelope.py",
    "cloudflare_readback_validation.py", "cloudflare_reconciliation.py", "cloudflare_diagnostics.py",
    "cloudflare_operation_diagnostics.py", "cloudflare_discovery_diagnostic.py")
BASELINE_KEYS = ("namespace", "versions", "deployments", "active_allocation", "content", "bindings", "settings", "telemetry")
HEX32 = re.compile(r"[a-f0-9]{32}")
HEX64 = re.compile(r"[a-f0-9]{64}")
RULES = ("none", "approval_invalid", "source_changed", "operation_consumed", "request_scope", "request_budget",
    "inventory_invalid", "worker_identity", "namespace_identity", "settings_invariant", "telemetry_unverified",
    "state_changed", "acknowledgment_invalid", "new_file_required", "credential_echo", "unexpected")
STAGES = ("local", "approval", "credential", "claim", "prepare", "pre-state", "patch", "acknowledgment", "post-state", "compare", "complete")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def read_json(path):
    with Path(path).open("rb") as stream: raw = stream.read(16385)
    return strict(raw,16384), hashlib.sha256(raw).hexdigest()


def tool_hashes():
    result = {}
    for name in TOOL_FILES:
        with (Path(__file__).parent/name).open("rb") as stream: raw=stream.read(1048577)
        if len(raw)>1048576: raise PlanError("source_changed")
        result[name]=hashlib.sha256(raw).hexdigest()
    return result


def local_identity(account, source_path):
    if not isinstance(account,str) or not HEX32.fullmatch(account): raise PlanError("approval_invalid")
    old, old_hash=read_json(source_path)
    source_plan(ROOT,account,old)  # Expired historical evidence is never renewed.
    return approval_template(ROOT,account)["source_hashes"], old_hash, tool_hashes()


def validate_approval(value, account, source_path, now=None):
    now=time.time() if now is None else now
    keys={"schema_version","operation","operation_id","account_id","worker","source_hashes","source_plan_sha256",
        "tool_hashes","payload_sha256","baseline","baseline_observed_at","owner_approved","issued_at","expires_at","route_review"}
    if not isinstance(value,dict) or set(value)!=keys or type(value["schema_version"]) is not int or value["schema_version"]!=1:
        raise PlanError("approval_invalid")
    if (value["operation"]!=OPERATION or value["worker"]!=WORKER or value["account_id"]!=account
            or not isinstance(value["operation_id"],str) or not HEX32.fullmatch(value["operation_id"])
            or value["owner_approved"] is not True): raise PlanError("approval_invalid")
    issued, expires, observed=value["issued_at"],value["expires_at"],value["baseline_observed_at"]
    if (any(type(stamp) is not int for stamp in (issued,expires,observed)) or
            not 0<=observed<=issued<=now<expires<=issued+3600 or now-observed>3600): raise PlanError("approval_invalid")
    routes=value["route_review"]
    if (not isinstance(routes,dict) or set(routes)!={"observed_at","reviewed","no_custom_routes"}
            or routes["reviewed"] is not True or routes["no_custom_routes"] is not True
            or type(routes["observed_at"]) is not int or not 0<=issued-routes["observed_at"]<=3600): raise PlanError("approval_invalid")
    baseline=value["baseline"]
    if not isinstance(baseline,dict) or set(baseline)!=set(BASELINE_KEYS) or any(not isinstance(item,str) or not HEX64.fullmatch(item) for item in baseline.values()):
        raise PlanError("approval_invalid")
    hashes,old_hash,tools=local_identity(account,source_path)
    if (value["source_hashes"]!=hashes or value["source_plan_sha256"]!=old_hash or value["tool_hashes"]!=tools
            or value["payload_sha256"]!=hashlib.sha256(PATCH_BODY).hexdigest()): raise PlanError("source_changed")


def claim_path(approval):
    # Renaming the approval file or changing expiry cannot re-arm its operation.
    return BUILD/("telemetry-once-"+hashlib.sha256(bytes.fromhex(approval["operation_id"])).hexdigest()+".claim.json")


class RecoveryDiagnostics(PreflightDiagnostics):
    def __init__(self):
        super().__init__(); self.patch_attempted=False; self.api_acknowledged=False; self.effective=False
        self.stage="local"; self.method="none"; self.rule="unexpected"

    def sending(self, mutation):
        if mutation: self.patch_attempted=True

    def emit(self):
        status=str(int(self.status)) if type(self.status) is int and 100<=self.status<=599 else "none"
        print("Telemetry recovery: stage="+member(self.stage,STAGES,"local")+" endpoint="+member(self.endpoint,READS,"none")+
            " method="+member(self.method,("none","GET","PATCH"),"none")+" http_status="+status+
            " category="+member(self.category,CATEGORIES+("none",),"unknown")+" rule="+member(self.rule,RULES,"unexpected")+
            " patch_request_attempted="+("true" if self.patch_attempted is True else "false")+
            " api_acknowledged="+("true" if self.api_acknowledged is True else "false")+
            " effective_settings_verified="+("true" if self.effective is True else "false")+
            " bootstrap_receipt_created=false runtime_authorized=false")


class TelemetryClient(Client):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.worker_known=False; self.patch_allowed=False; self.patch_used=False; self.requests=0; self.limit=12

    def api(self,*args,**kwargs): raise PlanError("request_scope")
    def fixture(self,*args,**kwargs): raise PlanError("request_scope")

    def get(self,name):
        if name not in READS or name not in READS[:4] and not self.worker_known: raise PlanError("request_scope")
        raw,mime=self._fixed_request(name,"GET",None)
        if name=="content": return raw,mime
        if mime.split(";",1)[0].strip().lower()!="application/json": raise PlanError("acknowledgment_invalid")
        return strict(raw)

    def _fixed_request(self,name,method,body):
        if method=="PATCH":
            if name!="script-settings" or body!=PATCH_BODY or not self.patch_allowed or self.patch_used:
                raise PlanError("request_scope")
            self.patch_used=True
        elif method!="GET" or body is not None or name not in READS or name not in READS[:4] and not self.worker_known:
            raise PlanError("request_scope")
        if self.requests>=self.limit: raise PlanError("request_budget")
        self.requests+=1
        self.diagnostics.request(name); self.diagnostics.method=method
        path=super().routes()[name][0]
        headers={"Authorization":"Bearer "+self._token,"Accept-Encoding":"identity","User-Agent":"3ST-CyberIntel-Deployment/1"}
        if method=="PATCH": headers["Content-Type"]="application/json"
        _,raw,mime=super()._request(method,API+self.account+"/"+path,headers,body,mutation=method=="PATCH",statuses=(200,))
        return raw,mime

    def patch_once(self):
        if not self.patch_allowed or self.patch_used: raise PlanError("operation_consumed")
        raw,mime=self._fixed_request("script-settings","PATCH",PATCH_BODY)
        self.diagnostics.stage="acknowledgment"
        if mime.split(";",1)[0].strip().lower()!="application/json": raise PlanError("acknowledgment_invalid")
        value=strict(raw)
        result=envelope(raw)
        messages=value.get("messages",[])
        if (not isinstance(result,dict) or not isinstance(messages,list) or len(messages)>100
                or any(not isinstance(item,dict) for item in messages)): raise PlanError("acknowledgment_invalid")
        self.diagnostics.api_acknowledged=True


def disabled_subset(actual, expected):
    if isinstance(expected,dict):
        return isinstance(actual,dict) and all(key in actual and disabled_subset(actual[key],item) for key,item in expected.items())
    if type(expected) is bool: return actual is expected
    return type(actual) is type(expected) and actual==expected


def snapshot(client):
    account=envelope(canonical(client.get("account-subdomain")))
    if not isinstance(account,dict) or not isinstance(account.get("subdomain"),str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",account["subdomain"]): raise PlanError("worker_identity")
    raw_scripts=client.get("scripts"); scripts=envelope(canonical(raw_scripts))
    if (not isinstance(scripts,list) or not all(isinstance(item,dict) and isinstance(item.get("id"),str)
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",item["id"]) for item in scripts)
            or len({item["id"] for item in scripts})!=len(scripts) or not complete_info(raw_scripts,len(scripts))): raise PlanError("inventory_invalid")
    found=[item for item in scripts if item["id"]==WORKER]
    if len(found)!=1 or found[0].get("migration_tag")!="v1": raise PlanError("worker_identity")
    namespaces=namespace_envelope(client.get("namespaces"))
    matching=[item for item in namespaces if item["script"]==WORKER]
    if len(matching)!=1 or matching[0]["class"]!="GlobalAdmission" or matching[0].get("use_sqlite") is not True:
        raise PlanError("namespace_identity")
    namespace=matching[0]["id"]
    domains=domains_envelope(client.get("domains"))
    if any(item["service"]==WORKER for item in domains): raise PlanError("settings_invariant")
    client.worker_known=True
    combined=envelope(canonical(client.get("settings")))
    authoritative=envelope(canonical(client.get("script-settings")))
    if not isinstance(combined,dict) or not isinstance(authoritative,dict): raise PlanError("settings_invariant")
    # Only target telemetry uncertainty is allowed before recovery. Other
    # bindings/exposure/identity invariants never become optional.
    findings=settings_findings(combined,namespace,authoritative)
    if any(rule not in OBS_RULES+("settings-tails-unverified",) for rule in findings): raise PlanError("settings_invariant")
    if authoritative.get("logpush",False) is not False or combined.get("logpush") is not False: raise PlanError("settings_invariant")
    exposure=envelope(canonical(client.get("exposure")))
    if exposure!={"enabled":False,"previews_enabled":False}: raise PlanError("settings_invariant")
    if envelope(canonical(client.get("secrets")))!=[] or envelope(canonical(client.get("tails")))!=[]: raise PlanError("settings_invariant")
    versions=versions_envelope(client.get("versions"))["items"]
    raw_deployments=client.get("deployments"); deployed=envelope(canonical(raw_deployments))
    if deployment_findings(raw_deployments,versions): raise PlanError("inventory_invalid")
    records=deployed["deployments"]
    if (not all(isinstance(item.get("id"),str) and UUID.fullmatch(item["id"]) for item in records)
            or len({item["id"] for item in records})!=len(records)): raise PlanError("inventory_invalid")
    raw,mime=client.get("content"); verify_content(raw,mime,modules(ROOT)[0])
    # Bind known source bytes rather than mutable multipart boundary formatting.
    content=digest({name:hashlib.sha256(body).hexdigest() for name,body in modules(ROOT)[0].items()})
    target=("observability","logpush","tail_consumers")
    preserved={key:item for key,item in combined.items() if key not in target}
    preserved["bindings"]=sorted(combined["bindings"],key=lambda binding:binding["name"])
    baseline={"namespace":digest(namespace),"versions":digest(sorted(item["id"] for item in versions)),
        "deployments":digest(sorted(item["id"] for item in records)),
        "active_allocation":digest({"id":records[0]["id"],"versions":[{"version_id":records[0]["versions"][0]["version_id"],"percentage":100}]}),
        "content":content,"bindings":digest(preserved["bindings"]),
        "settings":digest({"combined":preserved,
                           "script-settings":{key:item for key,item in authoritative.items() if key not in target}}),
        "telemetry":digest({"combined":{key:{"present":key in combined,"value":combined.get(key)} for key in target},
                            "script-settings":{key:{"present":key in authoritative,"value":authoritative.get(key)} for key in target}})}
    verified=not findings and disabled_subset(authoritative,strict(PATCH_BODY))
    return baseline,verified


def prepare(client, account, source_path, output, clock=time.time):
    if output.resolve().parent!=BUILD.resolve() or output.exists(): raise PlanError("new_file_required")
    hashes,old_hash,tools=local_identity(account,source_path)
    baseline,_=snapshot(client)
    if local_identity(account,source_path)!=(hashes,old_hash,tools): raise PlanError("source_changed")
    draft={"schema_version":1,"operation":OPERATION,"operation_id":uuid.uuid4().hex,"account_id":account,"worker":WORKER,
        "source_hashes":hashes,"source_plan_sha256":old_hash,"tool_hashes":tools,
        "payload_sha256":hashlib.sha256(PATCH_BODY).hexdigest(),"baseline":baseline,"baseline_observed_at":int(clock()),
        "owner_approved":False,"issued_at":0,"expires_at":0,"route_review":{"observed_at":0,"reviewed":False,"no_custom_routes":False}}
    data=canonical(draft)
    if client._token.encode() in data: raise PlanError("credential_echo")
    with output.open("xb") as stream: stream.write(data); stream.flush()
    print("New operation approval draft created; owner approval absent. No PATCH or attestation.")


def recover(client, approval, account, source_path, clock=time.time):
    validate_approval(approval,account,source_path,clock())
    # Immutable, constant claim is not a result receipt. It must survive failures.
    client.diagnostics.stage="claim"
    BUILD.mkdir(exist_ok=True)
    try:
        with claim_path(approval).open("xb") as stream:
            stream.write(b'{"schema_version":1,"operation":"disable-worker-telemetry-once-v1","claim":"consumed-no-retry","attestation":false}\n')
            stream.flush()
            import os
            os.fsync(stream.fileno())
    except FileExistsError: raise PlanError("operation_consumed") from None
    client.limit=25; client.deadline=min(client.deadline,client.clock()+500)
    client.diagnostics.stage="pre-state"
    before,_=snapshot(client)
    if before!=approval["baseline"]: raise PlanError("state_changed")
    validate_approval(approval,account,source_path,clock())
    client.patch_allowed=True; client.diagnostics.stage="patch"
    client.patch_once()
    client.diagnostics.stage="post-state"
    after,verified=snapshot(client)
    client.diagnostics.stage="compare"
    if local_identity(account,source_path)!=(approval["source_hashes"],approval["source_plan_sha256"],approval["tool_hashes"]):
        raise PlanError("source_changed")
    if any(after[key]!=before[key] for key in BASELINE_KEYS if key!="telemetry"): raise PlanError("state_changed")
    if not verified: raise PlanError("telemetry_unverified")
    client.diagnostics.effective=True; client.diagnostics.stage="complete"
    print("Telemetry-only recovery independently verified. No upload, migration, bootstrap receipt or runtime authorization.")


def main(argv=None):
    class ClosedParser(argparse.ArgumentParser):
        def error(self,message):
            self.print_usage(sys.stderr); self.exit(2,"Invalid arguments; no request attempted.\n")
    parser=ClosedParser(description=__doc__)
    parser.add_argument("--mode",choices=("prepare","recover"),required=True)
    parser.add_argument("--live",action="store_true")
    parser.add_argument("--account-id",required=True)
    parser.add_argument("--source-plan",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--operation-approval",type=Path)
    args=parser.parse_args(argv)
    diagnostic=RecoveryDiagnostics(); client=None
    try:
        if not args.live: raise PlanError("approval_invalid")
        local_identity(args.account_id,args.source_plan)
        approval=None
        if args.mode=="prepare":
            if args.operation_approval or not args.output or args.output.resolve().parent!=BUILD.resolve() or args.output.exists(): raise PlanError("new_file_required")
        else:
            diagnostic.stage="approval"
            if args.output or not args.operation_approval: raise PlanError("approval_invalid")
            approval,_=read_json(args.operation_approval)
            validate_approval(approval,args.account_id,args.source_plan)
            if claim_path(approval).exists(): raise PlanError("operation_consumed")
        diagnostic.stage="credential"
        token=prompt_token("read-only preflight" if args.mode=="prepare" else "deployment")
        client=TelemetryClient(args.account_id,token,diagnostics=diagnostic)
        if args.mode=="prepare":
            client.deadline=min(client.deadline,client.clock()+240); diagnostic.stage="prepare"
            prepare(client,args.account_id,args.source_plan,args.output)
        else: recover(client,approval,args.account_id,args.source_plan)
        diagnostic.rule="none"; diagnostic.category="none"; diagnostic.emit()
        return 0
    except Exception as error:
        diagnostic.fail(error)
        if isinstance(error,PlanError) and error.args: diagnostic.rule=member(error.args[0],RULES,"unexpected")
        diagnostic.emit()
        print("Stopped; state unverified. Preserve operation files and claim. No automatic retry or rollback.",file=sys.stderr)
        return 1
    finally:
        if client:
            try:client.close()
            except Exception:
                print("Telemetry recovery: session_close=failed state=unverified runtime_authorized=false",file=sys.stderr)
                return 1


if __name__=="__main__":sys.exit(main())
