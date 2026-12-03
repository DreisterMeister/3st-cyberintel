"""Offline-only, dependency-free Cloudflare ES-module deployment preparation.

No credential discovery or live CLI mode here. The separate explicit executor
requires an approved source plan, supplied client and resource observer.
The multipart body is data to review, never authority to deploy.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

WORKER = "3st-cyberintel-research"
COMPATIBILITY_DATE = "2026-12-03"
BASE = "https://api.cloudflare.com/client/v4/accounts/{account_id}/workers/scripts/" + WORKER
MIME = "application/javascript+module"
RELEASE = ("admission.mjs", "plans.mjs", "validation.mjs", "worker.mjs")
FIXTURE = RELEASE + ("fixtures/harness.mjs", "fixtures/scenarios.mjs")
FLAGS = {"EMERGENCY_STOP": True, "API_ENABLED": False, "NVD_ENABLED": False,
         "FIRST_ENABLED": False, "GITHUB_ENABLED": False, "OSV_ENABLED": False}


class PlanError(ValueError):
    """Fixed safe errors; never include file contents, API messages or credentials."""


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def modules(root, fixture=False):
    """Closed reviewed graph. Refuse unsupported imports, symlinks and new syntax.

    This deliberately restricted scanner is not a general JavaScript parser.
    Syntax/regression checks remain mandatory. Imports must be single-line static
    declarations with named bindings; no executable import expressions or escapes.
    """
    root = Path(root).resolve(strict=True)
    allowed = FIXTURE if fixture else RELEASE
    result, edges = {}, {}
    for name in allowed:
        path = root / name
        if any(part.is_symlink() for part in [path, *path.parents] if part != root.parent):
            raise PlanError("symlink_not_allowed")
        if path.resolve(strict=True).is_relative_to(root) is False:
            raise PlanError("module_outside_root")
        data = path.read_bytes()
        if not 0 < len(data) <= 131072:
            raise PlanError("module_size")
        try:
            source = data.decode("utf-8")
        except UnicodeError:
            raise PlanError("module_encoding") from None
        # Conservatively inspect even comments/strings for unsupported import
        # tokens. Do not strip // inside a string and accidentally hide an edge.
        clean = source
        declarations = re.findall(
            r'(?m)^\s*(?:import|export)\s*\{[^}\n]*\}\s*from\s*"([^"\n]+)"\s*;', clean)
        residue = re.sub(
            r'(?m)^\s*(?:import|export)\s*\{[^}\n]*\}\s*from\s*"[^"\n]+"\s*;', "", clean)
        if re.search(r"\bimport\b|\brequire\s*\(|\bexport\s*\*", residue):
            raise PlanError("unsupported_module_syntax")
        resolved = []
        for specifier in declarations:
            if not re.fullmatch(r"(?:\./|\.\./)[A-Za-z0-9_./-]+\.mjs", specifier):
                raise PlanError("nonrelative_module")
            target = (path.parent / specifier).resolve(strict=True)
            if not target.is_relative_to(root):
                raise PlanError("module_outside_root")
            relative = target.relative_to(root).as_posix()
            if relative not in allowed:
                raise PlanError("module_not_allowlisted")
            resolved.append(relative)
        result[name], edges[name] = data, sorted(set(resolved))
    main = "fixtures/harness.mjs" if fixture else "worker.mjs"
    reachable, pending = set(), [main]
    while pending:
        item = pending.pop()
        if item not in reachable:
            reachable.add(item)
            pending.extend(edges[item])
    if reachable != set(allowed):
        raise PlanError("unreachable_allowlisted_module")
    return result, edges, main


def metadata(mode, fixture=False):
    if mode not in ("initial", "update-v1") or fixture and mode != "update-v1":
        raise PlanError("migration_mode")
    value = {"main_module": "fixtures/harness.mjs" if fixture else "worker.mjs",
             "compatibility_date": COMPATIBILITY_DATE, "compatibility_flags": [],
             "bindings": [{"name": "ADMISSION", "type": "durable_object_namespace",
                           "class_name": "GlobalAdmission"}] +
                         [{"name": key, "type": "json", "json": val} for key, val in sorted(FLAGS.items())],
             "observability": {"enabled": False}, "logpush": False}
    if mode == "initial":
        value["migrations"] = {"old_tag": "", "new_tag": "v1", "new_sqlite_classes": ["GlobalAdmission"]}
    # Updating v1 never creates/deletes/transfers namespaces or reapplies migrations.
    # Secrets are not part of a review artifact. Future separate secret API operation
    # attaches FIXTURE_AUTH; fail-closed harness stays inaccessible until it exists.
    return value


def multipart(meta, files):
    if set(files) not in (set(RELEASE), set(FIXTURE)) or any(not isinstance(data, bytes) or not 0 < len(data) <= 131072 for data in files.values()):
        raise PlanError("multipart_module_allowlist")
    parts = [("metadata", None, "application/json", canonical(meta))]
    parts += [(name, name, MIME, files[name]) for name in sorted(files)]
    seed = canonical(meta) + b"".join(name.encode() + data for name, data in sorted(files.items()))
    boundary = "cyberintel-" + sha256(seed)
    if any(boundary.encode() in data for _, _, _, data in parts):
        raise PlanError("multipart_boundary_collision")
    body = bytearray()
    for name, filename, mime, data in parts:
        # All names come from immutable ASCII allowlists, never caller filenames.
        disposition = f'Content-Disposition: form-data; name="{name}"'
        if filename:
            disposition += f'; filename="{filename}"'
        body.extend(f"--{boundary}\r\n{disposition}\r\nContent-Type: {mime}\r\n\r\n".encode())
        body.extend(data)
        body.extend(b"\r\n")
    body.extend(f"--{boundary}--\r\n".encode())
    return bytes(body), "multipart/form-data; boundary=" + boundary


def validate_state(state, mode):
    expected = {"exists", "migration_tag", "namespace_id", "workers_dev", "previews_enabled", "routes"}
    if not isinstance(state, dict) or set(state) != expected or type(state["exists"]) is not bool:
        raise PlanError("invalid_observed_state")
    if state["workers_dev"] is not False or state["previews_enabled"] is not False or state["routes"] != []:
        raise PlanError("exposure_not_disabled")
    if mode == "initial":
        if state["exists"] or state["migration_tag"] is not None or state["namespace_id"] is not None:
            raise PlanError("initial_state_conflict")
    elif mode == "update-v1":
        if not state["exists"] or state["migration_tag"] != "v1" or not isinstance(state["namespace_id"], str) or not re.fullmatch(r"[a-f0-9]{32}", state["namespace_id"]):
            raise PlanError("existing_namespace_unverified")
    else:
        raise PlanError("migration_mode")


def prepare(root, mode, state, fixture=False):
    validate_state(state, mode)
    files, edges, main = modules(root, fixture)
    meta = metadata(mode, fixture)
    body, content_type = multipart(meta, files)
    manifest = {"schema_version": 1, "worker": WORKER, "main_module": main,
                "artifact": "fixture-only" if fixture else "disabled-release",
                "mode": mode, "observed_state": state, "metadata_sha256": sha256(canonical(meta)),
                "multipart_sha256": sha256(body), "multipart_bytes": len(body),
                "modules": [{"name": name, "mime": MIME, "bytes": len(files[name]),
                             "sha256": sha256(files[name]), "imports": edges[name]} for name in sorted(files)]}
    plan = {"schema_version": 1, "offline_only": True, "manifest_sha256": sha256(canonical(manifest)),
            "requires_owner_deployment_approval": True,
            "operations": [{"method": "PUT", "url_template": BASE,
                            "effect": "Upload creates a version AND deployment; initial creates SQLite namespace",
                            "content_type": content_type, "body_sha256": sha256(body)},
                           {"method": "POST", "url_template": BASE + "/subdomain",
                            "json": {"enabled": False, "previews_enabled": False}},
                           {"method": "GET", "url_template": BASE + "/subdomain",
                            "expect": {"enabled": False, "previews_enabled": False}}],
            "gates": ["Fresh authenticated state/routes/namespace/exposure read and reviewed manifest required",
                      "No automatic retry of upload: reconcile response/remote state after ambiguous outcome",
                      "Initial exposure defaults are not atomic metadata: approve inert-first-upload window or establish disabled precreation",
                      "Fixture secret and temporary exposure require consolidated owner approval; never included here",
                      "Verify exact retained namespace, migration v1, disabled flags and actual uploaded artifact"]}
    return {"manifest": manifest, "metadata": meta, "plan": plan, "multipart": body}


def validate_response(raw, operation, status=200):
    """Validate only bounded expected API envelopes; never echo API errors."""
    if not isinstance(raw, bytes) or len(raw) > 65536 or status != 200:
        raise PlanError("api_response_rejected")
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise PlanError("api_response_rejected")
            value[key] = item
        return value
    try:
        value = json.loads(raw, object_pairs_hook=pairs)
        if value.get("success") is not True or value.get("errors") != []:
            raise ValueError()
        result = value["result"]
        if not isinstance(result, dict):
            raise ValueError()
        if operation == "upload":
            if result.get("id") != WORKER or result.get("migration_tag") != "v1":
                raise ValueError()
            return {"id": WORKER, "migration_tag": "v1"}
        if operation == "disabled-exposure":
            if result.get("enabled") is not False or result.get("previews_enabled") is not False:
                raise ValueError()
            return {"enabled": False, "previews_enabled": False}
        raise ValueError()
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError):
        raise PlanError("api_response_rejected") from None


def execute_live(*args, **kwargs):
    if args or set(kwargs) != {"client", "root", "approval", "monitor"} or any(v is None for v in kwargs.values()):
        raise PlanError("live_deployment_requires_separately_approved_executor")
    from tools.cloudflare_executor import Executor
    return Executor(**kwargs).run()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", required=True)
    parser.add_argument("--mode", choices=("initial", "update-v1"), required=True)
    parser.add_argument("--fixture", action="store_true")
    args = parser.parse_args(argv)
    # Explicit synthetic state for offline review only. Never represent it as an API observation.
    state = {"exists": args.mode != "initial", "migration_tag": None if args.mode == "initial" else "v1",
             "namespace_id": None if args.mode == "initial" else "0" * 32,
             "workers_dev": False, "previews_enabled": False, "routes": []}
    try:
        package = prepare(Path(__file__).resolve().parents[1] / "backend/cloudflare", args.mode, state, args.fixture)
        print(json.dumps({"state_evidence": "synthetic-offline-placeholder-not-remote-observation",
                          **{key: package[key] for key in ("manifest", "metadata", "plan")}}, indent=2, sort_keys=True))
        return 0
    except (PlanError, OSError, UnicodeError):
        print("Deployment preparation failed; no network operation performed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
