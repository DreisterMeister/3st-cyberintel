"""Bounded GET-only partial-resource reconciliation; never retry authority."""
import re

from tools.cloudflare_deployment import WORKER, FLAGS, COMPATIBILITY_DATE, PlanError, canonical, modules
from tools.cloudflare_namespace_envelope import namespace_envelope, shape, _MISSING
from tools.cloudflare_domains_envelope import domains_envelope
from tools.cloudflare_diagnostics import member, CATEGORIES, NAMESPACE_ACTUAL
from tools.cloudflare_discovery_diagnostic import ENDPOINTS, STOP, BoundedOutput, inspect_structure, emit_report
from tools.cloudflare_operation_diagnostics import structure, FIELDS, RULES
from tools.cloudflare_readback_validation import (complete_info, versions_envelope, versions_findings,
    deployment_findings, list_shapes, observability_findings, tail_findings, VERSION_RULES, DEPLOYMENT_RULES, OBS_RULES, TAIL_RULES)

READBACKS = ("settings", "exposure", "secrets", "tails", "versions", "deployments", "content")
STATES = ("present", "not-listed", "unknown", "matching", "conflicting", "none-listed",
          "v1", "other-or-missing", "sqlite", "validated", "unverified", "failed", "skipped")
DETAILS = ("compatibility_date", "compatibility_flags", "bindings", "observability", "logpush",
           "tail_consumers", "enabled", "previews_enabled", "items", "deployments")
CHECKS = VERSION_RULES + DEPLOYMENT_RULES + OBS_RULES + TAIL_RULES + ("settings-compatibility", "settings-observability", "settings-logpush", "settings-tails",
    "bindings-shape", "bindings-identity", "bindings-flags", "bindings-namespace", "fixture-binding-present",
    "exposure-not-disabled", "secret-list-not-empty", "tails-not-empty", "versions-invalid",
    "deployment-invalid", "content-not-reviewed", "pagination-incomplete", "unvalidated-inventory")


def settings_findings(value, namespace, authoritative=_MISSING):
    findings = []
    if not isinstance(value, dict): return ["bindings-shape"]
    if value.get("compatibility_date") != COMPATIBILITY_DATE or value.get("compatibility_flags", []) != []:
        findings.append("settings-compatibility")
    source = authoritative if "observability" not in value and isinstance(authoritative,dict) else value
    findings += observability_findings(source)
    if value.get("logpush") is not False: findings.append("settings-logpush")
    findings += tail_findings(value,authoritative)
    bindings = value.get("bindings")
    if not isinstance(bindings, list) or len(bindings) > 100 or not all(isinstance(item,dict) for item in bindings[:100]):
        return findings + ["bindings-shape"]
    names = [item.get("name") for item in bindings]
    if any(not isinstance(name,str) for name in names) or len(set(name for name in names if isinstance(name,str))) != len(names):
        findings.append("bindings-identity")
    if set(name for name in names if isinstance(name,str)) != set(FLAGS) | {"ADMISSION"}:
        findings.append("bindings-identity")
    for binding in bindings:
        name = binding.get("name")
        if name == "FIXTURE_AUTH": findings.append("fixture-binding-present")
        if isinstance(name,str) and name in FLAGS and (binding.get("type") != "json" or binding.get("json") is not FLAGS[name]):
            findings.append("bindings-flags")
        if name == "ADMISSION" and (namespace is None or binding.get("type") != "durable_object_namespace"
                or binding.get("class_name") != "GlobalAdmission" or binding.get("namespace_id") != namespace):
            findings.append("bindings-namespace")
    return findings


def run_reconciliation(client, root):
    from tools.cloudflare_executor import envelope, verify_content
    writer = BoundedOutput()
    client.deadline = min(client.deadline, client.clock() + 240)
    writer.write("Reconciliation GET-only: max_requests=12 max_inspected_items=100 max_depth=3 mutation_attempted=false bootstrap_retry_authorized=false deployment_authorized=false")
    values, stopped = {}, False
    for endpoint in ENDPOINTS:
        if stopped:
            emit_report(writer,endpoint,None,"not-requested-after-stop",inspect_structure(endpoint)); continue
        try:
            value = client.observation(endpoint)
            emit_report(writer,endpoint,client.diagnostics.status,"observed",inspect_structure(endpoint,value))
            if endpoint == "namespaces": values[endpoint] = namespace_envelope(value)
            elif endpoint == "domains": values[endpoint] = domains_envelope(value)
            else: values[endpoint] = envelope(canonical(value))
            if endpoint == "account-subdomain":
                account = values[endpoint]
                if not isinstance(account,dict) or not isinstance(account.get("subdomain"),str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",account["subdomain"]):
                    raise PlanError("account_subdomain_unverified")
            if endpoint == "scripts":
                scripts = values[endpoint]
                if not isinstance(scripts,list) or not all(isinstance(item,dict) and isinstance(item.get("id"),str)
                        and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",item["id"]) for item in scripts):
                    raise PlanError("invalid_state_listing")
                if len({item["id"] for item in scripts}) != len(scripts) or not complete_info(value,len(scripts)):
                    raise PlanError("incomplete_api_listing")
        except Exception as error:
            values.pop(endpoint,None)
            client.diagnostics.fail(error)
            category = member(client.diagnostics.category,CATEGORIES,"unknown")
            writer.write("Reconciliation inventory: endpoint="+endpoint+" validation=failed category="+category)
            stopped = category in STOP
        if client.clock() >= client.deadline or writer.truncated: stopped = True

    scripts = values.get("scripts")
    namespaces = values.get("namespaces")
    found = [item for item in scripts if item["id"] == WORKER] if isinstance(scripts,list) else None
    matching = [item for item in namespaces if item["script"] == WORKER] if isinstance(namespaces,list) else None
    worker = "unknown" if found is None else "present" if found else "not-listed"
    namespace = None
    relation = "unknown" if matching is None else "none-listed"
    if matching:
        relation = "matching" if len(matching) == 1 and matching[0]["class"] == "GlobalAdmission" else "conflicting"
        if relation == "matching": namespace = matching[0]["id"]
    migration = "unknown" if not found else "v1" if found[0].get("migration_tag") == "v1" else "other-or-missing"
    storage = "unknown" if relation != "matching" else "sqlite" if matching[0].get("use_sqlite") is True else "other-or-missing"
    # Only a validated known Worker ID or validated matching namespace may
    # unlock these fixed-name readbacks. No returned identifier enters a URL.
    client.worker_readbacks_allowed = bool(found) or relation == "matching"
    writer.write("Reconciliation state: worker_listing="+member(worker,STATES,"unknown")+
                 " namespace_relation="+member(relation,STATES,"unknown")+" namespace_storage="+member(storage,STATES,"unknown")+" migration="+member(migration,STATES,"unknown"))
    writer.write("Reconciliation limits: custom_routes=owner-review-required atomic_snapshot=false initial_migration_authorized=false")
    inventory = all(endpoint in values for endpoint in ENDPOINTS)
    issue_count = 0
    if worker == "not-listed" and relation in ("matching","conflicting"):
        writer.write("Reconciliation finding: namespace-without-listed-worker potential_orphan=true confirmed_orphan=false preserve_namespace=true")
        issue_count += 1
    if not inventory or relation in ("unknown","conflicting") or migration == "other-or-missing" or storage != "sqlite": issue_count += 1
    domains = values.get("domains")
    if isinstance(domains,list) and any(item["service"] == WORKER for item in domains):
        writer.write("Reconciliation finding: custom-domain-present"); issue_count += 1
    readbacks = {}
    for endpoint in READBACKS:
        if stopped or not client.worker_readbacks_allowed:
            writer.write("Reconciliation readback: endpoint="+endpoint+" validation=skipped"); continue
        try:
            if endpoint == "content":
                raw, mime = client.api("content")
                verify_content(raw,mime,modules(root)[0])
                del raw
                readbacks[endpoint] = True
                writer.write("Reconciliation readback: endpoint=content validation=validated findings=none")
                if client.clock() >= client.deadline or writer.truncated: stopped = True
                continue
            value = client.observation(endpoint)
            types, rules = structure(value,endpoint)
            if rules: issue_count += 1
            writer.write("Reconciliation readback: endpoint="+endpoint+" http_status=200 "+
                " ".join(key+"="+member(state,NAMESPACE_ACTUAL,"unknown") for key,state in zip(("root",)+FIELDS,types))+
                " envelope_findings="+("+".join(member(rule,RULES,"validation-failed") for rule in rules) or "none"))
            if endpoint in ("versions","deployments"):
                writer.write("Reconciliation list structure: endpoint="+endpoint+" "+list_shapes(value,endpoint))
            result = value.get("result") if endpoint in ("versions","deployments") and isinstance(value,dict) else envelope(canonical(value))
            if isinstance(result,dict):
                writer.write("Reconciliation types: "+" ".join(key+"="+shape(result.get(key,_MISSING)) for key in DETAILS))
            findings = []
            if endpoint == "settings":
                authoritative=_MISSING
                if isinstance(result,dict) and "observability" not in result:
                    try:
                        alternate=client.observation("script-settings")
                        alt_types,alt_rules=structure(alternate,"script-settings")
                        writer.write("Reconciliation authoritative: endpoint=script-settings http_status=200 "+" ".join(key+"="+member(state,NAMESPACE_ACTUAL,"unknown") for key,state in zip(("root",)+FIELDS,alt_types)))
                        if alt_rules: raise PlanError("api_rejected")
                        messages=alternate.get("messages",[])
                        if not isinstance(messages,list) or len(messages)>100 or any(not isinstance(item,dict) for item in messages):
                            raise PlanError("api_rejected")
                        authoritative=envelope(canonical(alternate))
                        if not isinstance(authoritative,dict): raise PlanError("disabled_settings_unverified")
                        if authoritative.get("logpush") is not False: findings.append("settings-logpush")
                    except Exception as error:
                        client.diagnostics.fail(error)
                        category=member(client.diagnostics.category,CATEGORIES,"unknown")
                        status=client.diagnostics.status
                        status=str(int(status)) if type(status) is int and 100<=status<=599 else "none"
                        writer.write("Reconciliation authoritative: endpoint=script-settings http_status="+status+" validation=failed category="+category)
                        stopped=category in STOP
                source=authoritative if isinstance(result,dict) and "observability" not in result and isinstance(authoritative,dict) else result
                writer.write("Reconciliation tail-consumers: combined="+shape(result.get("tail_consumers",_MISSING) if isinstance(result,dict) else _MISSING)+
                    " script-settings="+shape(authoritative.get("tail_consumers",_MISSING) if isinstance(authoritative,dict) else _MISSING)+
                    " findings="+("+".join(tail_findings(result,authoritative)) or "none"))
                obs=source.get("observability") if isinstance(source,dict) else None
                writer.write("Reconciliation observability: source="+("script-settings" if source is authoritative else "settings")+" root="+shape(obs))
                if isinstance(obs,dict):
                    writer.write("Reconciliation observability types: enabled="+shape(obs.get("enabled",_MISSING))+" "+" ".join(key+"="+shape(obs.get(key,_MISSING)) for key in ("logs","traces","agents","issues")))
                    for component in ("logs","traces"):
                        part=obs.get(component)
                        if isinstance(part,dict):writer.write("Reconciliation observability component="+component+" "+" ".join(key+"="+shape(part.get(key,_MISSING)) for key in ("enabled","invocation_logs","destinations")))
                findings += settings_findings(result,namespace,authoritative)
                bindings = result.get("bindings") if isinstance(result,dict) else None
                if isinstance(bindings,list):
                    for role in tuple(FLAGS) + ("ADMISSION", "FIXTURE_AUTH"):
                        selected = [binding for binding in bindings[:100] if isinstance(binding,dict) and binding.get("name") == role]
                        writer.write("Reconciliation binding: role="+role+" count="+str(min(len(selected),100))+
                            " "+" ".join(field+"="+("+".join(sorted({shape(binding.get(field,_MISSING)) for binding in selected})) or "missing")
                                for field in ("type","json","namespace_id","class_name")))
            elif endpoint == "exposure" and result != {"enabled":False,"previews_enabled":False}: findings.append("exposure-not-disabled")
            elif endpoint == "secrets" and result != []: findings.append("secret-list-not-empty")
            elif endpoint == "tails" and result != []: findings.append("tails-not-empty")
            elif endpoint == "versions":
                findings += versions_findings(value)
                if findings: findings.append("versions-invalid")
                else: result=versions_envelope(value)
            elif endpoint == "deployments":
                envelope(canonical(value))
                findings += deployment_findings(value,readbacks.get("versions",{}).get("items"))
                if any(rule!="deployment-versions-unavailable" for rule in findings): findings.append("deployment-invalid")
            writer.write("Reconciliation validation: endpoint="+endpoint+" findings="+
                ("+".join(member(rule,CHECKS,"unvalidated-inventory") for rule in dict.fromkeys(findings)) or "none"))
            if findings: issue_count += 1
            else: readbacks[endpoint] = result
        except Exception as error:
            client.diagnostics.fail(error)
            category = member(client.diagnostics.category,CATEGORIES,"unknown")
            status = client.diagnostics.status
            status = str(int(status)) if type(status) is int and 100 <= status <= 599 else "none"
            writer.write("Reconciliation readback: endpoint="+endpoint+" http_status="+status+" validation=failed category="+category)
            issue_count += 1
            stopped = category in STOP
        if client.clock() >= client.deadline or writer.truncated: stopped = True
    if not client.worker_readbacks_allowed: issue_count += 1
    writer.write("Reconciliation collection="+("stopped" if stopped else "complete")+
                 " state="+("unverified" if stopped or issue_count else "validated")+
                 " mutation_attempted=false bootstrap_retry_authorized=false deployment_authorized=false")
    return 1 if stopped else 0
