"""Conservative namespace-only resource discovery; no raw diagnostics."""
import re

from tools.cloudflare_deployment import PlanError

_MISSING = object()


def shape(value):
    if value is _MISSING: return "missing"
    if value is None: return "null"
    if type(value) is bool: return "boolean-true" if value else "boolean-false"
    if type(value) is int:
        return "integer-zero" if value == 0 else "integer-positive" if value > 0 else "integer-negative"
    if type(value) is float: return "number"
    if isinstance(value, list): return "array-empty" if not value else "array-nonempty"
    if isinstance(value, dict): return "object"
    if isinstance(value, str): return "string"
    return "unknown"


def namespace_envelope(value, diagnostics=None):
    def reject(rule, field, expected, actual, relation="none", error="api_rejected"):
        if diagnostics is not None:
            diagnostics.namespace_rejection(rule, field, expected, shape(actual), relation)
        raise PlanError(error)

    if not isinstance(value, dict):
        reject("ns-root-object", "root", "object", value)
    if value.get("success", _MISSING) is not True:
        reject("ns-success-true", "success", "boolean-true", value.get("success", _MISSING))
    errors = value.get("errors", _MISSING)
    # Owner-observed namespace compatibility only: explicit JSON null is an
    # alternative to [], never evidence of an empty resource listing.
    if errors is not None and not (isinstance(errors, list) and len(errors) == 0):
        reject("ns-errors-empty", "errors", "array-empty-or-null", errors)
    # Informational messages never establish success or resource absence.
    if "messages" in value and value["messages"] is not None and (not isinstance(value["messages"], list) or
                                any(not isinstance(item, dict) for item in value["messages"])):
        reject("ns-messages-array", "messages", "array-of-objects-or-null", value["messages"])
    info = value.get("result_info", {})
    if not isinstance(info, dict):
        reject("ns-info-object", "result_info", "object", info, error="incomplete_api_listing")
    for field in ("page", "per_page", "count", "total_count", "total_pages"):
        if field in info and (type(info[field]) is not int or info[field] < 0):
            reject("ns-pagination-integer", "result_info."+field, "nonnegative-integer", info[field], error="incomplete_api_listing")

    result = value.get("result", _MISSING)
    if result is _MISSING:
        # Optional result is NOT inherently an empty listing. An explicit global
        # zero total is required; all other pagination checks still run below.
        if info.get("total_count", _MISSING) != 0:
            reject("ns-result-zero-proof", "result", "array-or-proven-zero", result)
        result = []
    if not isinstance(result, list):
        reject("ns-result-array", "result", "array", result)
    count = len(result)
    if count >= 100:
        reject("ns-result-bound", "result", "below-page-cap", result, "at-or-above-limit", "incomplete_api_listing")
    if "page" in info and info["page"] != 1:
        reject("ns-first-page", "result_info.page", "first-page", info["page"], "not-first", "incomplete_api_listing")
    if "per_page" in info and not 1 <= info["per_page"] <= 100:
        reject("ns-page-size", "result_info.per_page", "requested-page-bound", info["per_page"], "outside-limit", "incomplete_api_listing")
    if "per_page" in info and count > info["per_page"]:
        reject("ns-page-capacity", "result_info.per_page", "covers-result", info["per_page"], "less-than-result", "incomplete_api_listing")
    for field in ("count", "total_count"):
        if field in info and info[field] != count:
            relation = "greater-than-result" if info[field] > count else "less-than-result"
            reject("ns-count-consistency", "result_info."+field, "equals-result-length", info[field], relation, "incomplete_api_listing")
    if "total_pages" in info and info["total_pages"] not in ((0, 1) if count == 0 else (1,)):
        reject("ns-complete-pages", "result_info.total_pages", "complete-single-page", info["total_pages"], "inconsistent-pages", "incomplete_api_listing")

    seen = set()
    for item in result:
        if not isinstance(item, dict):
            reject("ns-item-object", "result.item", "object", item, error="invalid_state_listing")
        # Documented optional identity fields cannot be treated as known absence.
        # All returned resources need enough identity to rule out our Worker.
        for field in ("id", "script", "class"):
            entry = item.get(field, _MISSING)
            pattern = r"[a-f0-9]{32}" if field == "id" else r"[A-Za-z0-9_-]{1,128}"
            if not isinstance(entry, str) or not re.fullmatch(pattern, entry):
                reject("ns-item-identity", "result.item."+field, "resource-identity", entry, error="invalid_state_listing")
        if item["id"] in seen:
            reject("ns-item-unique", "result.item.id", "unique-identity", item["id"], "duplicate", "invalid_state_listing")
        seen.add(item["id"])
        if "use_sqlite" in item and type(item["use_sqlite"]) is not bool:
            reject("ns-item-storage-type", "result.item.use_sqlite", "boolean", item["use_sqlite"], error="invalid_state_listing")
        if "name" in item and (not isinstance(item["name"], str) or not 1 <= len(item["name"]) <= 256):
            reject("ns-item-name-type", "result.item.name", "bounded-string", item["name"], error="invalid_state_listing")
    return result
