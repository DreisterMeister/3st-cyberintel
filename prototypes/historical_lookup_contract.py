"""Offline architecture model only: no server, HTTP client or production imports.

The injected transport consumes synthetic normalized pages, not live NVD/OSV JSON.
Thread locks model atomic admission locally; they do not implement Durable Objects.
"""
import base64
import copy
from datetime import date, datetime
import hashlib
import hmac
import ipaddress
import json
import re
import threading
from urllib.parse import urlencode

BODY_BYTES = 8192
PAGE_BYTES = 262144
ORIGINS = {"nvd": "https://services.nvd.nist.gov", "osv": "https://api.osv.dev",
           "github": "https://api.github.com", "epss": "https://api.first.org"}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")


class ContractError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def reject(code="invalid_request"):
    raise ContractError(code)


def text(value, maximum=128, empty=False):
    if (not isinstance(value, str) or len(value) > maximum or value != value.strip()
            or not empty and not value or re.search(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", value)):
        reject()
    return value


def strict_json(raw, maximum=BODY_BYTES):
    if not isinstance(raw, bytes) or len(raw) > maximum:
        reject("request_limit")
    # Bound nesting before the standard parser allocates recursive structures.
    depth, quoted, escaped = 0, False, False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > 8:
                reject("complexity_limit")
        elif byte in (93, 125):
            depth -= 1

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result or key in {"__proto__", "constructor", "prototype"}:
                reject("ambiguous_fields")
            result[key] = value
        return result

    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                            parse_int=lambda value: int(value) if len(value) <= 20 else reject("invalid_json"),
                            parse_constant=lambda _: reject("invalid_json"))
    except (UnicodeError, json.JSONDecodeError, RecursionError, OverflowError):
        reject("invalid_json")
    stack, nodes = [result], 0
    while stack:
        value = stack.pop()
        nodes += 1
        if nodes > 2048 or isinstance(value, str) and len(value) > 4096:
            reject("complexity_limit")
        if isinstance(value, (dict, list)):
            if len(value) > 256:
                reject("complexity_limit")
            stack.extend(value.values() if isinstance(value, dict) else value)
        elif isinstance(value, float) and not (-1e100 < value < 1e100):
            reject("invalid_json")
    return result


def keys(value, required, optional=()):
    if not isinstance(value, dict) or set(value) - set(required) - set(optional) or not set(required) <= set(value):
        reject()


def cpe(value, concrete=False):
    """Deliberately narrow CPE 2.3 formatted-string subset, not a full binding parser."""
    text(value, 512)
    parts = value.split(":")
    if (len(parts) != 13 or parts[:2] != ["cpe", "2.3"] or parts[2] not in {"a", "o", "h"}
            or any(not re.fullmatch(r"(?:[A-Za-z0-9._-]+|\*)", item) for item in parts[3:])):
        reject("unsupported_cpe")
    if concrete and any(item in {"*", "-"} for item in parts[3:6]):
        reject("ambiguous_identity")
    return value


def validate_request(raw):
    value = strict_json(raw)
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        reject()
    action = value.get("action")
    if not isinstance(action, str):
        reject()
    common = {"schema_version", "action"}
    if action == "discover":
        if "cpe" in value:
            keys(value, common | {"cpe"})
            cpe(value["cpe"])
        else:
            keys(value, common | {"vendor", "product", "version"})
            for key in ("vendor", "product", "version"):
                text(value[key], empty=key != "product")
                if not re.fullmatch(r"[A-Za-z0-9 ._+()!~-]*", value[key]):
                    reject()
    elif action in {"cpe", "package"}:
        keys(value, common | {"targets", "confirmed"}, {"cursor"})
        targets = value["targets"]
        if value["confirmed"] is not True or not isinstance(targets, list) or not 1 <= len(targets) <= 2:
            reject()
        for target in targets:
            if action == "cpe":
                keys(target, {"cpe", "selection_token"})
                cpe(target["cpe"], concrete=True)
                text(target["selection_token"], 2048)
            else:
                keys(target, {"ecosystem", "package", "version"})
                eco = target["ecosystem"]
                patterns = {"npm": r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*",
                            "pip": r"[A-Za-z0-9][A-Za-z0-9._-]*", "maven": r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+"}
                if not isinstance(eco, str) or eco not in patterns or not re.fullmatch(patterns[eco], text(target["package"], 214)):
                    reject()
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+!~-]*", text(target["version"])):
                    reject("unresolved_version")
                version = target["version"]
                if eco == "npm":
                    match = re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?", version)
                    if not match or match[1] and any(part.isdecimal() and len(part) > 1 and part[0] == "0" for part in match[1].split(".")):
                        reject("unresolved_version")
                if (eco == "pip" and not re.fullmatch(r"(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?(?:\+[A-Za-z0-9.-]+)?", version)
                        or eco == "maven" and version.upper() in {"LATEST", "RELEASE"}):
                    reject("unresolved_version")
        if "cursor" in value:
            text(value["cursor"], 2048)
    elif action == "cve":
        keys(value, common | {"cve_id", "confirmed"})
        if value["confirmed"] is not True or not CVE.fullmatch(text(value["cve_id"], 32)):
            reject()
    elif action == "enrich":
        keys(value, common | {"cve_ids", "confirmed"}, {"as_of"})
        ids = value["cve_ids"]
        if value["confirmed"] is not True or not isinstance(ids, list) or not 1 <= len(ids) <= 20:
            reject()
        if any(not CVE.fullmatch(text(item, 32)) for item in ids) or len(set(ids)) != len(ids):
            reject()
        if "as_of" in value:
            try:
                if date.fromisoformat(text(value["as_of"], 10)).isoformat() != value["as_of"]:
                    reject()
            except ValueError:
                reject()
    else:
        reject()
    return value


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Tokens:
    def __init__(self, key, clock):
        if not isinstance(key, bytes) or len(key) < 32:
            reject("invalid_token_key")
        self.key, self.clock = key, clock

    def issue(self, purpose, binding):
        body = json.dumps({"purpose": purpose, "binding": binding, "expires": self.clock() + 300},
                          sort_keys=True, separators=(",", ":")).encode()
        encoded = base64.urlsafe_b64encode(body).decode().rstrip("=")
        return encoded + "." + hmac.new(self.key, encoded.encode(), hashlib.sha256).hexdigest()

    def verify(self, token, purpose):
        try:
            encoded, signature = text(token, 2048).split(".")
            if not hmac.compare_digest(signature, hmac.new(self.key, encoded.encode(), hashlib.sha256).hexdigest()):
                reject("invalid_token")
            body = strict_json(base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True))
            keys(body, {"purpose", "binding", "expires"})
            if body["purpose"] != purpose or type(body["expires"]) not in (int, float) or not self.clock() < body["expires"] <= self.clock() + 300:
                reject("invalid_token")
            return body["binding"]
        except (ValueError, TypeError):
            reject("invalid_token")


class GlobalBudget:
    """Single-process atomic model. Production needs durable globally shared admission."""
    def __init__(self, clock, daily=1000):
        self.clock, self.daily = clock, daily
        self.day, self.used, self.last, self.next_allowed = int(clock() // 86400), 0, clock(), {}
        self.lock = threading.Lock()

    def reserve(self, provider):
        with self.lock:
            if not isinstance(provider, str) or provider not in ORIGINS:
                reject("unknown_provider")
            now = self.clock()
            if now < self.last:
                reject("clock_rollback")
            self.last = now
            if int(now // 86400) != self.day:
                self.day, self.used = int(now // 86400), 0
            if self.used >= self.daily:
                reject("global_quota")
            if now < self.next_allowed.get(provider, 0):
                reject("rate_limited")
            self.used += 1  # No refund after failures/cancellation.
            self.next_allowed[provider] = now + (6.1 if provider == "nvd" else 1)


class PublicCache:
    """Only validated public CVE evidence, never client queries or private package inventory."""
    def __init__(self, clock):
        self.clock, self.entries = clock, {}

    def key(self, provider, cve_id, snapshot=None):
        if not isinstance(provider, str) or provider not in ORIGINS or not isinstance(cve_id, str) or not CVE.fullmatch(cve_id):
            reject("private_cache_key")
        if snapshot is not None:
            try:
                if date.fromisoformat(snapshot).isoformat() != snapshot:
                    reject("private_cache_key")
            except (ValueError, TypeError):
                reject("private_cache_key")
        return (1, provider, cve_id, snapshot)

    def put(self, provider, cve_id, value, snapshot=None):
        key = self.key(provider, cve_id, snapshot)
        validate_page(value, provider, self.clock())
        if not value["items"] or any(item["id"] != cve_id for item in value["items"]):
            reject("cache_identity")
        self.entries[key] = (self.clock() + 3600, self.clock(), copy.deepcopy(value))
        if len(self.entries) > 100:
            del self.entries[next(iter(self.entries))]

    def get(self, provider, cve_id, snapshot=None):
        entry = self.entries.get(self.key(provider, cve_id, snapshot))
        return copy.deepcopy(entry[2]) if entry and entry[1] <= self.clock() < entry[0] else None


def trusted_client(peer_ip, forwarded_headers=None):
    """Caller must supply a trusted edge peer; arbitrary forwarding headers are ignored."""
    try:
        ip = ipaddress.ip_address(peer_ip)
    except ValueError:
        reject("invalid_peer")
    return str(ipaddress.ip_network(f"{ip}/64", strict=False)) if ip.version == 6 else str(ip)


def plan(request, offset=0):
    action = request["action"]
    if type(offset) is not int or offset not in (0, 10):
        reject("pagination_limit")
    if action == "discover":
        query = {"resultsPerPage": 5, "startIndex": 0}
        query.update({"cpeMatchString": request["cpe"]} if "cpe" in request else
                     {"keywordSearch": " ".join(request[k] for k in ("vendor", "product", "version") if request[k])})
        return [("nvd", ORIGINS["nvd"] + "/rest/json/cpes/2.0?" + urlencode(query))]
    if action == "cpe":
        return list(dict.fromkeys(("nvd", ORIGINS["nvd"] + "/rest/json/cves/2.0?" + urlencode(
            {"cpeName": t["cpe"], "resultsPerPage": 10, "startIndex": offset})) for t in request["targets"]))
    if action == "cve":
        return [("nvd", ORIGINS["nvd"] + "/rest/json/cves/2.0?" + urlencode({"cveIds": request["cve_id"]}))]
    if action == "enrich":
        return [("epss", ORIGINS["epss"] + "/data/v1/epss?" + urlencode({"cve": ",".join(request["cve_ids"]),
                  **({"date": request["as_of"]} if "as_of" in request else {})}))]
    # Symbolic POST plan only: existing prototype does not adapt live OSV responses.
    return [("osv", ORIGINS["osv"] + "/v1/query") for _ in request["targets"]]


def timestamp(value, now=None):
    try:
        parsed = datetime.fromisoformat(text(value, 64).replace("Z", "+00:00"))
        if parsed.tzinfo is None or now is not None and parsed.timestamp() > now + 300:
            reject("invalid_upstream")
        return parsed.timestamp()
    except ValueError:
        reject("invalid_upstream")


def validate_page(page, provider, now=None):
    keys(page, {"provider", "retrieved_at", "source_modified_at", "items", "total", "next_offset"})
    if page["provider"] != provider or type(page["total"]) is not int or page["total"] < 0:
        reject("invalid_upstream")
    retrieved = timestamp(page["retrieved_at"], now)
    if page["source_modified_at"] is not None:
        timestamp(page["source_modified_at"], retrieved)
    if type(page["next_offset"]) not in (int, type(None)) or page["next_offset"] is not None and page["next_offset"] < 0:
        reject("invalid_upstream")
    if not isinstance(page["items"], list) or len(page["items"]) > 10:
        reject("invalid_upstream")
    if page["total"] < len(page["items"]):
        reject("invalid_upstream")
    for item in page["items"]:
        keys(item, {"id", "description", "scores"}, {"status"})
        if not isinstance(item.get("status", "unknown"), str) or item.get("status", "unknown") not in {"published", "withdrawn", "rejected", "unknown"}:
            reject("invalid_upstream")
        if not CVE.fullmatch(text(item["id"], 32)):
            reject("invalid_upstream")
        text(item["description"], 4000, empty=True)
        if not isinstance(item["scores"], list) or len(item["scores"]) > 8:
            reject("invalid_upstream")
        for score in item["scores"]:
            keys(score, {"source", "version", "score"})
            text(score["source"], 128)
            if not isinstance(score["version"], str) or score["version"] not in {"2.0", "3.0", "3.1", "4.0"} or type(score["score"]) not in (int, float) or not 0 <= score["score"] <= 10:
                reject("invalid_upstream")


class OfflineAction:
    def __init__(self, gate, tokens, clock):
        self.gate, self.tokens, self.clock = gate, tokens, clock

    def run(self, raw, mock_fetch, cancelled=lambda: False):
        request = validate_request(raw)
        if request["action"] == "discover":
            reject("discovery_fixture_required")  # Selection issued separately from reviewed synthetic candidates.
        if request["action"] == "cpe":
            for target in request["targets"]:
                if target["cpe"] not in self.tokens.verify(target["selection_token"], "selection"):
                    reject("unselected_identity")
        binding = digest({k: v for k, v in request.items() if k != "cursor"})
        offset = 0
        if "cursor" in request:
            cursor = self.tokens.verify(request["cursor"], "cursor")
            if cursor != {"query": binding, "offset": 10}:
                reject("invalid_cursor")
            offset = 10
        start, used, total_bytes = self.clock(), 0, 0
        result = {"schema_version": 1, "mode": "offline-prototype", "records": [], "sources": [],
                  "coverage": "bounded_unknown", "issue": None, "next_cursor": None, "epss": None, "kev": None}
        for provider, destination in plan(request, offset):
            try:
                if cancelled():
                    reject("cancelled")
                if self.clock() - start >= 90 or used >= 5:
                    reject("action_limit")
                self.gate.reserve(provider)
                used += 1
                body = mock_fetch(provider, destination)
                if cancelled():
                    reject("cancelled")
                if self.clock() - start >= 90:
                    reject("action_limit")
                if not isinstance(body, bytes) or len(body) > PAGE_BYTES or total_bytes + len(body) > 1048576:
                    reject("upstream_limit")
                total_bytes += len(body)
                page = strict_json(body, PAGE_BYTES)
                validate_page(page, provider, self.clock())
                if request["action"] == "cve" and any(item["id"] != request["cve_id"] for item in page["items"]):
                    reject("invalid_upstream")
                if len(result["records"]) + len(page["items"]) > 20:
                    reject("result_limit")
                result["sources"].append({key: page[key] for key in ("provider", "retrieved_at", "source_modified_at")})
                result["records"].extend({**copy.deepcopy(item), "provenance": copy.deepcopy(result["sources"][-1])} for item in page["items"])
                if page["next_offset"] is not None or page["total"] > offset + len(page["items"]):
                    result["issue"] = "page_limit"
                    if offset == 0:
                        result["next_cursor"] = self.tokens.issue("cursor", {"query": binding, "offset": 10})
            except ContractError as error:
                result["issue"] = error.code
                break
            except (TimeoutError, OSError):
                result["issue"] = "provider_unavailable"
                break
        result["upstream_requests"] = used
        if len(json.dumps(result).encode()) > 524288:
            reject("response_limit")
        return result


def selected_candidates(candidates, tokens):
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 5 or any(not isinstance(item, str) for item in candidates) or len(set(candidates)) != len(candidates):
        reject("candidate_limit")
    for candidate in candidates:
        cpe(candidate)
    return tokens.issue("selection", candidates)


def applicability(node, target, comparator=None, context=(), depth=0, _remaining=None):
    """Three-valued conservative normalized-fixture model; no vendor comparator inferred."""
    if _remaining is None:
        _remaining = [200]
    _remaining[0] -= 1
    if _remaining[0] < 0 or depth > 8 or not isinstance(node, dict) or node.get("negate", False) is not False:
        return "unknown"
    if "criteria" in node:
        if set(node) - {"criteria", "vulnerable", "bounds", "negate"}:
            return "unknown"
        try:
            pattern = cpe(node["criteria"]).split(":")
            observed = cpe(target, concrete=True).split(":")
        except ContractError:
            return "unknown"
        if node.get("vulnerable") is not True:
            return "context_match" if node.get("vulnerable") is False and node.get("criteria") in context else "unknown"
        for index in range(2, 13):
            if index == 5 or pattern[index] == "*":
                continue
            if observed[index] == "*":
                return "unknown"
            if pattern[index] != observed[index]:
                return "no_match"
        if node.get("bounds"):
            if comparator != "reviewed-numeric-dotted" or pattern[5] != "*" or not isinstance(node["bounds"], dict) or len(node["bounds"]) > 4:
                return "unknown"
            def numeric(value):
                if not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}", value):
                    raise ValueError()
                values = tuple(map(int, value.split(".")))
                return values + (0,) * (4 - len(values))
            try:
                version = numeric(observed[5])
                for key, limit in node["bounds"].items():
                    boundary = numeric(limit)
                    if key not in {"start_including", "start_excluding", "end_including", "end_excluding"}:
                        return "unknown"
                    allowed = {"start_including": version >= boundary, "start_excluding": version > boundary,
                               "end_including": version <= boundary, "end_excluding": version < boundary}[key]
                    if not allowed:
                        return "no_match"
            except (TypeError, ValueError):
                return "unknown"
        elif pattern[5] != "*" and observed[5] != pattern[5]:
            return "unknown" if observed[5] == "*" else "no_match"
        return "source_match"
    children = node.get("children")
    if set(node) - {"operator", "children", "negate"}:
        return "unknown"
    if not isinstance(children, list) or not 1 <= len(children) <= 20 or not isinstance(node.get("operator"), str) or node.get("operator") not in {"AND", "OR"}:
        return "unknown"
    states = [applicability(child, target, comparator, context, depth + 1, _remaining) for child in children]
    if _remaining[0] < 0:
        return "unknown"
    if node["operator"] == "AND":
        if "no_match" in states:
            return "no_match"
        if "unknown" in states:
            return "unknown"
        return "source_match" if "source_match" in states else "context_match"
    if "source_match" in states:
        return "source_match"
    if "unknown" in states or "context_match" in states:
        return "unknown"
    return "no_match"
