"""Bounded read-only GraphQL discovery/collection; never an acceptance receipt."""
import argparse
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from tools.cloudflare_deployment import WORKER, PlanError, canonical
from tools.cloudflare_executor import Client, HEX, strict, prompt_token

ENDPOINT = "https://api.cloudflare.com/client/v4/graphql"
TYPE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,120}$")
TYPE_TREE = "kind name ofType{kind name ofType{kind name ofType{kind name}}}"
DATASETS = {
    "workersInvocationsAdaptive": ("scriptName", "sum", ("requests", "errors", "subrequests")),
    "durableObjectsInvocationsAdaptiveGroups": ("namespaceId", "sum", ("requests",)),
    "durableObjectsPeriodicGroups": ("namespaceId", "sum", ("rowsRead", "rowsWritten")),
    "durableObjectsStorageGroups": ("namespaceId", "max", ("storedBytes",)),
}


def utc(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        raise PlanError("explicit_utc_window_required")
    try: return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError: raise PlanError("invalid_metrics_window") from None


def type_name(value):
    for _ in range(4):
        if not isinstance(value, dict): break
        name = value.get("name")
        if isinstance(name, str) and TYPE.fullmatch(name): return name
        value = value.get("ofType")
    raise PlanError("analytics_schema_unverified")


def fields(value):
    if not isinstance(value, list) or len(value) > 1000:
        raise PlanError("analytics_schema_unverified")
    result = {}
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not TYPE.fullmatch(item["name"]) or item["name"] in result:
            raise PlanError("analytics_schema_unverified")
        result[item["name"]] = item
    return result


class AnalyticsClient(Client):
    def __init__(self, account, token, session=None, clock=None):
        import time
        super().__init__(account, token, session, clock or time.monotonic)
        self.deadline = self.clock()+300
        self.queries = 0
        self.types = {}

    def api(self, *args, **kwargs):
        raise PlanError("analytics_credential_cannot_use_rest_mutations")

    def fixture(self, *args, **kwargs):
        raise PlanError("analytics_credential_cannot_invoke_workers")

    def query(self, document):
        if self.queries >= 24 or not isinstance(document, str) or not document.startswith("query{") or len(document) > 8192:
            raise PlanError("analytics_query_budget")
        self.queries += 1
        _, raw, mime = self._request("POST", ENDPOINT,
            {"Authorization":"Bearer "+self._token,"Content-Type":"application/json","Accept-Encoding":"identity"},
            canonical({"query":document}), statuses=(200,))
        if mime.split(";",1)[0].strip().lower() != "application/json": raise PlanError("analytics_media_type")
        payload = strict(raw)
        if not isinstance(payload, dict) or payload.get("errors") not in (None, []) or not isinstance(payload.get("data"),dict):
            raise PlanError("analytics_unavailable_or_unauthorized")
        return payload["data"]

    def inspect_type(self, name):
        if not TYPE.fullmatch(name): raise PlanError("analytics_schema_unverified")
        if name not in self.types:
            value = self.query('query{__type(name:'+json.dumps(name)+'){fields{name description args{name type{'+TYPE_TREE+'}} type{'+TYPE_TREE+'}} inputFields{name type{'+TYPE_TREE+'}}}}').get("__type")
            if not isinstance(value,dict): raise PlanError("analytics_schema_unavailable")
            self.types[name] = value
        return self.types[name]

    def account_fields(self):
        root = self.query('query{__schema{queryType{fields{name type{'+TYPE_TREE+'}}}}}')
        try:
            viewer = fields(root["__schema"]["queryType"]["fields"])["viewer"]
            accounts = fields(self.inspect_type(type_name(viewer["type"]))["fields"])["accounts"]
            return fields(self.inspect_type(type_name(accounts["type"]))["fields"])
        except (KeyError,TypeError): raise PlanError("analytics_schema_unverified") from None

    def collect(self, start, end, namespace=None):
        begin, finish = utc(start), utc(end)
        now = datetime.now(timezone.utc)
        if not 0 < (finish-begin).total_seconds() <= 86400 or finish > now:
            raise PlanError("invalid_metrics_window")
        if namespace is not None and (not isinstance(namespace,str) or not HEX.fullmatch(namespace)):
            raise PlanError("invalid_namespace")
        report = {"schema_version":1,"account_id":self.account,"worker":WORKER,"namespace_id":namespace,
            "start":start,"end":end,"observed_at":int(now.timestamp()),"datasets":{},
            "cpu_max_ms":None,"full_runtime_acceptance":False,"reconciliation":"pending","local_attempts":None}
        try: account = self.account_fields()
        except PlanError:
            account = {}
        for dataset, (identity, aggregate, counters) in DATASETS.items():
            output = {"status":"pending_schema_permission_or_reporting", "values":[],
                      "measurement_kind":"sampled_or_delayed_observations", "cpu_p99_raw":[],"cpu_unit":"unverified"}
            report["datasets"][dataset] = output
            if dataset not in account or identity == "namespaceId" and namespace is None: continue
            try:
                node = account[dataset]
                args = fields(node.get("args"))
                filter_fields = fields(self.inspect_type(type_name(args["filter"]["type"]))["inputFields"])
                if not {identity,"datetime_geq","datetime_leq"} <= set(filter_fields):
                    raise PlanError("namespace_or_time_filter_unverified")
                result_fields = fields(self.inspect_type(type_name(node["type"]))["fields"])
                aggregate_fields = fields(self.inspect_type(type_name(result_fields[aggregate]["type"]))["fields"])
                if not set(counters) <= set(aggregate_fields): raise PlanError("metric_fields_unavailable")
                quantile = ""
                if dataset == "workersInvocationsAdaptive" and "quantiles" in result_fields:
                    q = fields(self.inspect_type(type_name(result_fields["quantiles"]["type"]))["fields"])
                    if "cpuTimeP99" in q:
                        quantile = " quantiles{cpuTimeP99}"
                        if "microsecond" in str(q["cpuTimeP99"].get("description","")).lower(): output["cpu_unit"]="microseconds"
                scope = WORKER if identity == "scriptName" else namespace
                query = ('query{viewer{accounts(filter:{accountTag:'+json.dumps(self.account)+'}){'+dataset+
                    '(limit:100,filter:{'+identity+':'+json.dumps(scope)+',datetime_geq:'+json.dumps(start)+
                    ',datetime_leq:'+json.dumps(end)+'}){'+aggregate+'{'+' '.join(counters)+'}'+quantile+'}}}}')
                data = self.query(query)
                viewer = data.get("viewer")
                if not isinstance(viewer,dict): raise PlanError("analytics_identity_unverified")
                accounts = viewer.get("accounts")
                if not isinstance(accounts,list) or len(accounts)!=1 or not isinstance(accounts[0],dict): raise PlanError("analytics_identity_unverified")
                rows = accounts[0].get(dataset)
                if not isinstance(rows,list) or len(rows)>=100: raise PlanError("analytics_empty_or_truncated")
                values, cpu = [], []
                for row in rows:
                    if not isinstance(row,dict) or not isinstance(row.get(aggregate),dict): raise PlanError("analytics_invalid_numbers")
                    def number(value):
                        if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=10**15:
                            raise PlanError("analytics_invalid_numbers")
                        return value
                    values.append({name:number(row[aggregate].get(name)) for name in counters})
                    if quantile:
                        if not isinstance(row.get("quantiles"),dict): raise PlanError("analytics_invalid_numbers")
                        cpu.append(number(row["quantiles"].get("cpuTimeP99")))
                output.update(status="observed_estimates_reconciliation_pending" if rows else "pending_no_data", values=values,cpu_p99_raw=cpu)
            except (PlanError,KeyError,TypeError,ValueError):
                # No API error text, unexpected response field or credential is copied.
                output.update(status="pending_schema_permission_or_reporting",values=[],cpu_p99_raw=[])
        return report


def safe_report(report):
    """Closed numeric/enum report, never arbitrary API/result serialization."""
    keys={"schema_version","account_id","worker","namespace_id","start","end","observed_at","datasets",
          "cpu_max_ms","full_runtime_acceptance","reconciliation","local_attempts"}
    if (not isinstance(report,dict) or set(report)!=keys or type(report["schema_version"]) is not int or report["schema_version"]!=1 or
            not isinstance(report["account_id"],str) or not HEX.fullmatch(report["account_id"]) or report["worker"]!=WORKER or
            report["namespace_id"] is not None and (not isinstance(report["namespace_id"],str) or not HEX.fullmatch(report["namespace_id"])) or
            report["cpu_max_ms"] is not None or report["full_runtime_acceptance"] is not False or report["reconciliation"]!="pending" or
            type(report["observed_at"]) is not int or not isinstance(report["datasets"],dict) or set(report["datasets"])!=set(DATASETS)):
        raise PlanError("nonsecret_report_schema_rejected")
    begin,end=utc(report["start"]),utc(report["end"])
    if not 0<(end-begin).total_seconds()<=86400 or not 0<=datetime.now(timezone.utc).timestamp()-report["observed_at"]<=3600:
        raise PlanError("nonsecret_report_window_rejected")
    clean={"schema_version":1,"account_id":report["account_id"],"worker":WORKER,"namespace_id":report["namespace_id"],
        "start":report["start"],"end":report["end"],"observed_at":report["observed_at"],"datasets":{},
        "cpu_max_ms":None,"full_runtime_acceptance":False,"reconciliation":"pending","local_attempts":None}
    if report["local_attempts"] is not None:
        if type(report["local_attempts"]) is not int or not 0<=report["local_attempts"]<=4:
            raise PlanError("nonsecret_local_counter_rejected")
        clean["local_attempts"]=report["local_attempts"]
    for name,(_,_,counters) in DATASETS.items():
        value=report["datasets"][name]
        if (not isinstance(value,dict) or set(value)!={"status","values","measurement_kind","cpu_p99_raw","cpu_unit"} or
                value["status"] not in ("pending_schema_permission_or_reporting","pending_no_data","observed_estimates_reconciliation_pending") or
                value["measurement_kind"]!="sampled_or_delayed_observations" or value["cpu_unit"] not in ("unverified","microseconds") or
                not isinstance(value["values"],list) or len(value["values"])>=100 or not isinstance(value["cpu_p99_raw"],list) or len(value["cpu_p99_raw"])>=100):
            raise PlanError("nonsecret_report_fields_rejected")
        rows=[]
        def numeric(number):
            if type(number) not in (int,float) or not math.isfinite(number) or not 0<=number<=10**15:
                raise PlanError("nonsecret_report_numbers_rejected")
            return number
        for row in value["values"]:
            if not isinstance(row,dict) or set(row)!=set(counters): raise PlanError("nonsecret_report_fields_rejected")
            rows.append({key:numeric(row[key]) for key in counters})
        clean["datasets"][name]={"status":value["status"],"values":rows,"measurement_kind":"sampled_or_delayed_observations",
            "cpu_p99_raw":[numeric(n) for n in value["cpu_p99_raw"]],"cpu_unit":value["cpu_unit"]}
    return clean


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--account-id",required=True);p.add_argument("--namespace-id")
    p.add_argument("--start",required=True);p.add_argument("--end",required=True)
    p.add_argument("--live",action="store_true");p.add_argument("--output",type=Path)
    p.add_argument("--journal",type=Path)
    args=p.parse_args(argv);client=None
    try:
        if not HEX.fullmatch(args.account_id): raise PlanError("invalid_account")
        if args.namespace_id is not None and not HEX.fullmatch(args.namespace_id): raise PlanError("invalid_namespace")
        begin,finish=utc(args.start),utc(args.end)
        if not 0<(finish-begin).total_seconds()<=86400: raise PlanError("invalid_metrics_window")
        if not args.live:
            print("Offline analytics plan: bounded schema discovery, then account/namespace/time-filtered observations. No credential or request.")
            return 0
        if not args.output: raise PlanError("explicit_nonsecret_output_required")
        if args.output.exists(): raise PlanError("preserve_existing_observations")
        local_attempts=None
        if args.journal:
            from tools.cloudflare_bootstrap import read_file
            journal=read_file(args.journal)
            if (not isinstance(journal,dict) or journal.get("account_id")!=args.account_id or
                    journal.get("namespace_id")!=args.namespace_id or journal.get("cleanup_verified") is not True or
                    type(journal.get("external_attempts")) is not int or not 0<=journal["external_attempts"]<=4 or
                    type(journal.get("started_at")) is not int or begin.timestamp()>journal["started_at"] or
                    finish.timestamp()<journal["started_at"]):
                raise PlanError("cleanup_or_reconciliation_window_unverified")
            local_attempts=journal["external_attempts"]
        client=AnalyticsClient(args.account_id,prompt_token("analytics"))
        report=client.collect(args.start,args.end,args.namespace_id)
        report["local_attempts"]=local_attempts
        encoded=canonical(safe_report(report))
        with args.output.open("xb") as f: f.write(encoded)
        print("Read-only observations recorded. Estimates/delays/CPU maximum/full acceptance remain pending.")
        return 0
    except Exception:
        print("Read-only measurement collection stopped; no acceptance claimed.",file=sys.stderr);return 1
    finally:
        if client: client.close()


if __name__=="__main__":sys.exit(main())
