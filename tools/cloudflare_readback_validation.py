"""Pure, bounded existing-Worker readback checks; no network or authority."""
import re
from datetime import datetime
from tools.cloudflare_deployment import PlanError
from tools.cloudflare_namespace_envelope import shape, _MISSING

UUID = re.compile(r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}")
PAGES = ("page", "per_page", "count", "total_count", "total_pages")
VERSION_RULES = ("versions-root", "versions-success", "versions-errors", "versions-messages",
    "versions-result", "versions-items", "versions-identity", "versions-unique", "versions-pagination")
DEPLOYMENT_RULES = ("deployment-result", "deployment-list", "deployment-record", "deployment-pagination",
    "deployment-single-version", "deployment-version-record", "deployment-version-identity",
    "deployment-traffic", "deployment-versions-unavailable", "deployment-reference", "deployment-timestamp",
    "deployment-identity", "deployment-strategy")
OBS_RULES = ("settings-observability", "observability-logs", "observability-invocations",
    "observability-traces", "observability-destinations", "observability-agents", "observability-issues")
TAIL_RULES = ("settings-tails", "settings-tails-conflict", "settings-tails-unverified", "settings-tails-invalid")


def tail_findings(combined, authoritative=_MISSING):
    """An explicit empty array is evidence; omitted fields are not conflicts."""
    left=combined.get("tail_consumers",_MISSING) if isinstance(combined,dict) else _MISSING
    right=authoritative.get("tail_consumers",_MISSING) if isinstance(authoritative,dict) else _MISSING
    values=(left,right)
    empty=any(isinstance(value,list) and not value for value in values)
    populated=any(isinstance(value,list) and value for value in values)
    if populated:return ["settings-tails-conflict" if empty else "settings-tails"]
    if any(value is not _MISSING and value is not None and not isinstance(value,list) for value in values):
        return ["settings-tails-invalid"]
    if any(value is None for value in values) or not empty:return ["settings-tails-unverified"]
    return []


def complete_info(value, count):
    info = value.get("result_info", {})
    if not isinstance(info, dict): return False
    if any(key in info and (type(info[key]) is not int or info[key] < 0) for key in PAGES): return False
    return (info.get("page", 1) == 1 and info.get("total_pages", 1) == 1
        and info.get("count", count) == count and info.get("total_count", count) == count
        and ("per_page" not in info or max(1,count) <= info["per_page"] <= 100))


def versions_findings(value):
    if not isinstance(value,dict): return ["versions-root"]
    findings=[]
    if value.get("success") is not True: findings.append("versions-success")
    if "errors" not in value or not (value["errors"] is None or value["errors"] == []): findings.append("versions-errors")
    info=value.get("result_info",{})
    if not isinstance(info,dict) or any(key in info and (type(info[key]) is not int or info[key]<0) for key in PAGES):
        findings.append("versions-pagination")
    messages=value.get("messages",_MISSING)
    if messages is not _MISSING and messages is not None and (not isinstance(messages,list)
            or any(not isinstance(item,dict) for item in messages[:100]) or len(messages)>100): findings.append("versions-messages")
    result=value.get("result")
    if not isinstance(result,dict): return findings+["versions-result"]
    items=result.get("items")
    if not isinstance(items,list) or not 0<len(items)<100: return findings+["versions-items"]
    valid=[item for item in items if isinstance(item,dict) and isinstance(item.get("id"),str) and UUID.fullmatch(item["id"])]
    if len(valid)!=len(items): findings.append("versions-identity")
    if len({item["id"] for item in valid})!=len(valid): findings.append("versions-unique")
    if not complete_info(value,len(items)): findings.append("versions-pagination")
    return findings


def versions_envelope(value):
    findings=versions_findings(value)
    if findings:
        raise PlanError("api_rejected" if any(rule in findings for rule in VERSION_RULES[:4]) else "versions_unverified")
    return value["result"]


def observability_findings(settings):
    if not isinstance(settings,dict): return ["settings-observability"]
    obs=settings.get("observability")
    if not isinstance(obs,dict): return ["settings-observability"]
    findings=[]
    if obs.get("enabled") is not False: findings.append("settings-observability")
    logs=obs.get("logs"); traces=obs.get("traces")
    if not isinstance(logs,dict) or logs.get("enabled") is not False: findings.append("observability-logs")
    if not isinstance(logs,dict) or logs.get("invocation_logs") is not False: findings.append("observability-invocations")
    if not isinstance(traces,dict) or traces.get("enabled") is not False: findings.append("observability-traces")
    for section in (logs,traces):
        if isinstance(section,dict) and "destinations" in section and section["destinations"]!=[]: findings.append("observability-destinations")
    for key in ("agents","issues"):
        if key in obs and (not isinstance(obs[key],dict) or obs[key].get("enabled") is not False): findings.append("observability-"+key)
    return list(dict.fromkeys(findings))


def deployment_findings(value, versions):
    """First deployment is active per API; never select by arbitrary timestamps."""
    findings=[]
    result=value.get("result") if isinstance(value,dict) else None
    if not isinstance(result,dict): return ["deployment-result"]
    records=result.get("deployments")
    if not isinstance(records,list) or not 0<len(records)<100: return ["deployment-list"]
    if not complete_info(value,len(records)): findings.append("deployment-pagination")
    if any(not isinstance(record,dict) for record in records): findings.append("deployment-record")
    current=records[0]
    if not isinstance(current,dict): return findings
    if not isinstance(current.get("id"),str) or not UUID.fullmatch(current["id"]): findings.append("deployment-identity")
    if current.get("strategy")!="percentage": findings.append("deployment-strategy")
    # Timestamp is not used for selection; malformed supplied dates are unsafe.
    if "created_on" not in current: findings.append("deployment-timestamp")
    else:
        try:
            timestamp=current["created_on"]
            if not isinstance(timestamp,str) or len(timestamp)>64 or datetime.fromisoformat(timestamp.replace("Z","+00:00")).tzinfo is None: raise ValueError()
        except (ValueError,TypeError): findings.append("deployment-timestamp")
    active=current.get("versions")
    if not isinstance(active,list) or len(active)!=1: findings.append("deployment-single-version")
    if not isinstance(active,list): return findings
    known={item["id"] for item in versions} if isinstance(versions,list) and all(isinstance(item,dict) and isinstance(item.get("id"),str) and UUID.fullmatch(item["id"]) for item in versions) else None
    if known is None: findings.append("deployment-versions-unavailable")
    for item in active[:100]:
        if not isinstance(item,dict): findings.append("deployment-version-record"); continue
        identifier=item.get("version_id")
        valid=isinstance(identifier,str) and UUID.fullmatch(identifier)
        if not valid: findings.append("deployment-version-identity")
        elif known is not None and identifier not in known: findings.append("deployment-reference")
        percent=item.get("percentage")
        if type(percent) not in (int,float) or percent!=100: findings.append("deployment-traffic")
    return list(dict.fromkeys(findings))


def list_shapes(value, endpoint):
    """Only allowlisted field/type/length states; no IDs/timestamps/numbers."""
    result=value.get("result") if isinstance(value,dict) else None
    field="items" if endpoint=="versions" else "deployments"
    items=result.get(field,_MISSING) if isinstance(result,dict) else _MISSING
    parts=[field+"="+shape(items)]
    info=value.get("result_info",{}) if isinstance(value,dict) else {}
    parts += [key+"="+shape(info.get(key,_MISSING) if isinstance(info,dict) else _MISSING) for key in PAGES]
    if isinstance(items,list):
        parts.append("length="+(str(len(items)) if len(items)<=100 else "100-plus"))
        fields=("id",) if endpoint=="versions" else ("id","created_on","source","strategy","versions")
        for key in fields:
            parts.append(key+"="+("+".join(sorted({shape(item.get(key,_MISSING)) if isinstance(item,dict) else "unknown" for item in items[:100]})) or "missing"))
        if endpoint=="deployments" and items and isinstance(items[0],dict):
            active=items[0].get("versions")
            parts.append("selection=first-record")
            if isinstance(active,list):
                parts.append("allocations="+(str(len(active)) if len(active)<=100 else "100-plus"))
                for key in ("version_id","percentage"):
                    parts.append(key+"="+("+".join(sorted({shape(item.get(key,_MISSING)) if isinstance(item,dict) else "unknown" for item in active[:100]})) or "missing"))
    return " ".join(parts)
