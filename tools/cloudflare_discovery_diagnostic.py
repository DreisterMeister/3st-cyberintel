"""Bounded structural observations only; never a deployment approval packet."""
import re

from tools.cloudflare_deployment import WORKER
from tools.cloudflare_diagnostics import member, CATEGORIES, NAMESPACE_ACTUAL, NAMESPACE_RULES
from tools.cloudflare_namespace_envelope import shape, _MISSING
from tools.cloudflare_domains_envelope import empty_zero_page

ENDPOINTS = ("account-subdomain", "scripts", "namespaces", "domains")
ENVELOPE = ("success", "errors", "messages", "result", "result_info")
PAGINATION = ("page", "per_page", "count", "total_count", "total_pages")
IDENTITIES = {"account-subdomain":("subdomain",), "scripts":("id","migration_tag"),
              "namespaces":("id","script","class","name","use_sqlite"),
              "domains":("id","service","hostname","environment")}
STATES = NAMESPACE_ACTUAL + ("unavailable", "mixed", "none", "100-plus", "explicit-array",
    "global-zero", "unknown", "complete", "truncated", "equal", "less", "greater", "invalid")
RULES = NAMESPACE_RULES + ("root-object", "success-true", "errors-empty", "messages-shape",
    "result-shape", "info-object", "pagination-number", "first-page", "page-size",
    "page-capacity", "count-consistency", "complete-pages", "result-bound", "identity-object",
    "identity-missing", "identity-format", "migration-state", "custom-domain-present",
    "inspection-truncated", "json-unavailable")
MAX_INSPECT = 100
MAX_OUTPUT_BYTES = 16384
MAX_RULES = len(RULES)
STOP = ("http-authentication", "http-authorization", "http-rate-limit", "http-redirect",
        "tls", "proxy", "timeout", "network", "deadline", "unexpected-error", "local-file")


def length(value):
    return min(len(value), MAX_INSPECT) if isinstance(value, (list,dict)) and len(value) <= MAX_INSPECT else "100-plus" if isinstance(value,(list,dict)) else "unavailable"


def unknown_count(value, known):
    # No traversal or output of unknown property names, even malicious ones.
    return min(len(value)-sum(key in value for key in known), MAX_INSPECT) if isinstance(value,dict) else "unavailable"


def inspect_structure(endpoint, value=_MISSING):
    """Independent type-guarded checks; no data from here reaches another GET."""
    report={"root":shape(value), "fields":{}, "pagination":{}, "relations":{}, "identities":{},
            "result_length":"unavailable", "root_unknown":unknown_count(value,ENVELOPE),
            "pagination_unknown":"unavailable", "resource_unknown":0,
            "listing_evidence":"unknown", "inspection":"complete", "rules":[]}
    def issue(rule):
        if rule not in report["rules"]: report["rules"].append(rule)
    def trunc():
        report["inspection"]="truncated";issue("inspection-truncated")
    root=value if isinstance(value,dict) else {}
    for field in ENVELOPE: report["fields"][field]=shape(root.get(field,_MISSING)) if isinstance(value,dict) else "unavailable"
    info=root.get("result_info",{})
    for field in PAGINATION:
        report["pagination"][field]=shape(info.get(field,_MISSING)) if isinstance(info,dict) and isinstance(value,dict) and "result_info" in root else "unavailable"
        report["relations"][field]="unavailable"
    for field in IDENTITIES[endpoint]:report["identities"][field]=()
    if value is _MISSING:
        report["root"]="unavailable";issue("json-unavailable");return report
    if not isinstance(value,dict):issue("root-object");return report
    ns=endpoint=="namespaces"
    domains=endpoint=="domains"
    if root.get("success") is not True:issue("ns-success-true" if ns else "success-true")
    errors=root.get("errors",_MISSING)
    if not (errors is None and (ns or domains) or isinstance(errors,list) and len(errors)==0):
        issue("ns-errors-empty" if ns else "errors-empty")
    messages=root.get("messages",_MISSING)
    if messages is not _MISSING:
        if messages is None and (ns or domains):pass
        elif not isinstance(messages,list):issue("ns-messages-array" if ns else "messages-shape")
        else:
            if len(messages)>MAX_INSPECT:trunc()
            if any(not isinstance(item,dict) for item in messages[:MAX_INSPECT]):issue("ns-messages-array" if ns else "messages-shape")
    if not isinstance(info,dict):issue("ns-info-object" if ns else "info-object")
    else:
        if "result_info" in root:report["pagination_unknown"]=unknown_count(info,PAGINATION)
        for field in PAGINATION:
            if field in info and (type(info[field]) is not int or info[field]<0):
                issue("ns-pagination-integer" if ns else "pagination-number")
    result=root.get("result",_MISSING)
    actual_array=isinstance(result,list)
    effective_count=len(result) if actual_array else None
    if actual_array:
        report["result_length"]=length(result);report["listing_evidence"]="explicit-array"
        if len(result)>=100:issue("ns-result-bound" if ns else "result-bound")
        if len(result)>MAX_INSPECT:trunc()
    elif result is _MISSING and ns and isinstance(info,dict) and type(info.get("total_count")) is int and info["total_count"]==0:
        effective_count=0;report["listing_evidence"]="global-zero"
    elif endpoint=="account-subdomain" and isinstance(result,dict):pass
    else:issue("ns-result-zero-proof" if ns and result is _MISSING else "ns-result-array" if ns else "result-shape")
    if isinstance(info,dict):
        for field in PAGINATION:
            if field not in info:continue
            number=info[field]
            if type(number) is not int or number<0:report["relations"][field]="invalid";continue
            valid=True
            if field=="page":valid=number==1
            elif field=="per_page":valid=1<=number<=100 or domains and empty_zero_page(root)
            elif field=="total_pages":valid=number in ((0,1) if effective_count==0 else (1,))
            elif effective_count is not None:
                report["relations"][field]="equal" if number==effective_count else "greater" if number>effective_count else "less"
                if number!=effective_count:issue("ns-count-consistency" if ns else "count-consistency")
                continue
            else:continue
            report["relations"][field]="equal" if valid else "invalid"
            if not valid:issue(("ns-" if ns else "")+{"page":"first-page","per_page":"page-size","total_pages":"complete-pages"}[field])
        if type(info.get("per_page")) is int and effective_count is not None and effective_count>info["per_page"]:
            issue("ns-page-capacity" if ns else "page-capacity")
    items=[result] if endpoint=="account-subdomain" and isinstance(result,dict) else result[:MAX_INSPECT] if actual_array else []
    states={field:set() for field in IDENTITIES[endpoint]};seen=set()
    for item in items:
        if not isinstance(item,dict):
            issue("ns-item-object" if ns else "identity-object")
            for field in states:states[field].add("unavailable")
            continue
        report["resource_unknown"]=min(MAX_INSPECT,report["resource_unknown"]+unknown_count(item,IDENTITIES[endpoint]))
        for field in states:states[field].add(shape(item.get(field,_MISSING)))
        if endpoint=="account-subdomain":
            entry=item.get("subdomain")
            if not isinstance(entry,str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",entry):issue("identity-format")
        elif ns:
            for field in ("id","script","class"):
                entry=item.get(field)
                pattern=r"[a-f0-9]{32}" if field=="id" else r"[A-Za-z0-9_-]{1,128}"
                if not isinstance(entry,str) or not re.fullmatch(pattern,entry):issue("ns-item-identity")
            if isinstance(item.get("id"),str) and re.fullmatch(r"[a-f0-9]{32}",item["id"]):
                if item["id"] in seen:issue("ns-item-unique")
                seen.add(item["id"])
            if "use_sqlite" in item and type(item["use_sqlite"]) is not bool:issue("ns-item-storage-type")
            if "name" in item and (not isinstance(item["name"],str) or not 1<=len(item["name"])<=256):issue("ns-item-name-type")
        elif endpoint=="scripts":
            if not isinstance(item.get("id"),str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",item["id"]):issue("identity-format")
            if item.get("id")==WORKER and item.get("migration_tag")!="v1":issue("migration-state")
        elif endpoint=="domains":
            if not isinstance(item.get("service"),str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",item["service"]):issue("identity-missing")
            if item.get("service")==WORKER:issue("custom-domain-present")
    for field in states:report["identities"][field]=tuple(sorted(states[field]))
    report["rules"]=tuple(report["rules"])
    return report


def safe_value(value):
    if type(value) is int and 0<=value<=100:return str(int(value))
    return member(value, STATES, "unknown")


class BoundedOutput:
    def __init__(self, bootstrap=False):
        self.used=0;self.truncated=False;self.bootstrap=bootstrap is True
    def write(self, line):
        # Callers pass fixed labels plus revalidated primitive observations only.
        if self.truncated:return
        size=len(line.encode("ascii"))+1
        if self.used+size>MAX_OUTPUT_BYTES-120:
            if self.bootstrap:
                print("Bootstrap diagnostic: output=truncated deployment_authorized=false")
            else:
                print("Discovery diagnostic: output=truncated mutation_attempted=false deployment_authorized=false")
            self.truncated=True;return
        self.used+=size;print(line)


def emit_report(writer, endpoint, status, category, report):
    endpoint=member(endpoint,ENDPOINTS,"unknown")
    status=str(int(status)) if type(status) is int and 100<=status<=599 else "none"
    category=member(category,CATEGORIES+("observed","not-requested-after-stop"),"unknown")
    writer.write(f"Discovery endpoint={endpoint} http_status={status} category={category}")
    fields=report.get("fields",{});pagination=report.get("pagination",{});relations=report.get("relations",{});identities=report.get("identities",{})
    writer.write(" envelope root="+safe_value(report.get("root"))+" "+" ".join(field+"="+safe_value(fields.get(field)) for field in ENVELOPE))
    writer.write(" pagination "+" ".join(field+"="+safe_value(pagination.get(field)) for field in PAGINATION))
    writer.write(" relations "+" ".join(field+"="+safe_value(relations.get(field)) for field in PAGINATION))
    tokens=[]
    for field in IDENTITIES.get(endpoint,()):
        values=identities.get(field,())
        states=tuple(member(value,STATES,"unknown") for value in values[:len(STATES)]) if type(values) is tuple else ("unknown",)
        tokens.append(field+"="+("+".join(states) or "none"))
    writer.write(" identities "+" ".join(tokens))
    writer.write(" bounds "+" ".join(field+"="+safe_value(report.get(field)) for field in ("result_length","root_unknown","pagination_unknown","resource_unknown","listing_evidence","inspection")))
    rules=report.get("rules",())
    rules=tuple(member(rule,RULES,"unknown") for rule in rules[:MAX_RULES]) if type(rules) in (tuple,list) else ("unknown",)
    writer.write(" findings="+("+".join(rules) or "none"))


def run_discovery_diagnostic(client):
    writer=BoundedOutput();stopped=False
    client.deadline=min(client.deadline,client.clock()+80)
    writer.write("Discovery diagnostic-only: max_requests=4 max_inspected_items=100 max_depth=3 mutation_attempted=false deployment_authorized=false")
    for endpoint in ENDPOINTS:
        if stopped:
            emit_report(writer,endpoint,None,"not-requested-after-stop",inspect_structure(endpoint))
            continue
        try:
            value=client.observation(endpoint)
            report=inspect_structure(endpoint,value)
            del value
            emit_report(writer,endpoint,client.diagnostics.status,"observed",report)
        except Exception as error:
            client.diagnostics.fail(error)
            category=member(client.diagnostics.category,CATEGORIES,"unknown")
            emit_report(writer,endpoint,client.diagnostics.status,category,inspect_structure(endpoint))
            stopped=category in STOP
        if client.clock()>=client.deadline or writer.truncated:stopped=True
    writer.write("Discovery collection "+("stopped" if stopped else "complete")+"; normal_preflight_validated=false mutation_attempted=false deployment_authorized=false")
    return 1 if stopped else 0
