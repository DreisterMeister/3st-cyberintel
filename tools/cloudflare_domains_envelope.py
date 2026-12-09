"""Worker Domains compatibility only; no values establish absence implicitly."""
import re

from tools.cloudflare_deployment import PlanError


def empty_zero_page(value):
    """Shared operational/diagnostic predicate for the observed empty page."""
    if not isinstance(value, dict) or value.get("success") is not True:
        return False
    if "errors" not in value or not (value["errors"] is None or value["errors"] == []):
        return False
    result, info = value.get("result"), value.get("result_info")
    if not isinstance(result, list) or result or not isinstance(info, dict):
        return False
    if any(type(info.get(key)) is not int or info[key] != number
           for key, number in (("page", 1), ("per_page", 0), ("count", 0), ("total_count", 0))):
        return False
    return "total_pages" not in info or (type(info["total_pages"]) is int and info["total_pages"] in (0, 1))


def domains_envelope(value):
    if (not isinstance(value, dict) or value.get("success") is not True or "errors" not in value
            or not (value["errors"] is None or value["errors"] == [])):
        raise PlanError("api_rejected")
    # Informational messages cannot establish success or domain absence.
    if "messages" in value and value["messages"] is not None and (
            not isinstance(value["messages"], list)
            or any(not isinstance(item, dict) for item in value["messages"])):
        raise PlanError("api_rejected")
    result = value.get("result")
    if not isinstance(result, list):
        raise PlanError("api_rejected")
    info = value.get("result_info", {})
    if not isinstance(info, dict) or len(result) >= 100:
        raise PlanError("incomplete_api_listing")
    for field in ("page", "per_page", "count", "total_count", "total_pages"):
        if field in info and (type(info[field]) is not int or info[field] < 0):
            raise PlanError("incomplete_api_listing")
    if "page" in info and info["page"] != 1:
        raise PlanError("incomplete_api_listing")
    if "per_page" in info and not (1 <= info["per_page"] <= 100 or empty_zero_page(value)):
        raise PlanError("incomplete_api_listing")
    if "per_page" in info and len(result) > info["per_page"]:
        raise PlanError("incomplete_api_listing")
    if any(field in info and info[field] != len(result) for field in ("count", "total_count")):
        raise PlanError("incomplete_api_listing")
    if "total_pages" in info and info["total_pages"] not in ((0, 1) if not result else (1,)):
        raise PlanError("incomplete_api_listing")
    for item in result:
        if (not isinstance(item, dict) or not isinstance(item.get("service"), str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", item["service"])):
            raise PlanError("invalid_state_listing")
    return result
