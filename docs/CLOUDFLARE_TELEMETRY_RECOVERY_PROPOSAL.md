# Rejected telemetry-only recovery proposal — historical and superseded

**Rejected and superseded by the [deployment phase closure](CLOUDFLARE_BOOTSTRAP_RECONCILIATION.md#deployment-phase-closure-without-further-mutations--2026-12-09).** No actual telemetry configuration defect was established. The owner observed disabled Production Logs, Traces and Issues and no export destinations in the official dashboard. The unnecessary recovery module, dedicated tests and execution guide have been removed. Preserve the existing unapproved operation draft and all historical evidence unchanged; do not approve or execute it. This document retains the original proposed JSON and reasoning as history, not execution instructions or authority. Null API telemetry is still not globally interpreted as disabled.

Review date: 2026-12-09. Continue Draft PR #40; no new deployment workflow, remote operation, settings mutation or operational evidence writer is implemented here.

## Current evidence and narrow local correction

Owner's GET-only session on `76eb0f1` confirms the existing Worker, matching SQLite GlobalAdmission namespace, migration v1, two versions, two deployment records, successful versions/deployment validation, reviewed content and disabled exposure/API/providers. Emergency stop is true; no secrets, fixture binding, domains or active tails were observed. These resolved checks are not reopened. Custom routes still require actual owner review. No bootstrap receipt exists and the original attempt remains failed.

Combined settings explicitly reports logpush false and tail_consumers empty. Script-settings returned HTTP 200 with observability null; final state remains unverified. The old local code also required `authoritative.get('tail_consumers', _MISSING) == []`, independently of the explicit combined evidence. Therefore `settings-tails` meant merely that the separate response did not contain an explicit empty array: missing, null, populated and malformed were conflated. The provided owner output does not identify which of those four representations occurred; do not invent that observation.

The [combined contract](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/script_and_version_settings/methods/get/) explicitly includes tail_consumers, independently of its optional observability field. Its explicit empty array is valid field-specific evidence at that snapshot; missing optional duplication in another response is not evidence of conflict. The tiny pure tail predicate now requires an explicit empty array from at least one validated settings source, rejects populated/malformed evidence, and reports null as unverified. It never substitutes an empty array for missing data. In particular:

| Combined / script-settings | Decision |
| --- | --- |
| Explicit [] / missing (or inverse) | Empty proven by the explicit source; missing is not interpreted as empty. |
| Explicit [] / explicit [] | Consistent explicit evidence. |
| Explicit [] / null (or inverse) | `settings-tails-unverified`; nullable schema alone does not define equivalence. |
| Explicit [] / populated array (or inverse) | `settings-tails-conflict`; preserve the discrepancy, do not choose the convenient response. |
| Either malformed type | `settings-tails-invalid`. |
| Neither explicit empty, no populated list | `settings-tails-unverified`; unknown is not absence. |

The existing GET session prints only the two field shapes and the fixed rule, without new requests, arbitrary resource names, credentials or response dumps. This can clarify existing observations if used later; the recommended next step is review of this proposal, not another series of diagnostic GETs. A positive tail list is a real nonempty observation and cannot be dismissed as formatting. The normal transport, budgets, versions/deployments/namespace/content guards and original expected failure remain intact.

## Observability null: no supported disabled inference

The [script-settings GET](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/settings/methods/get/) declares observability optional and nullable. The [PATCH schema](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/settings/methods/edit/) does the same. Neither inspected contract defines `observability:null` as effective disabling of logs, invocation logs, tracing, export, persistence, agents or issues. Schema validity is not an effective-state attestation. A separate note defining null for trace propagation policy is about that different nested field, not root observability.

Do not accept root null, use an undocumented default, invoke the Worker, or keep adding GET endpoints. The existing read-only routes have reached their useful limit for the current evidence. If Cloudflare returns null after explicit disabling, stop: retain API acknowledgment separately from verified effective state, preserve the readbacks and obtain an authoritative provider explanation/documented normalization mapping for this representation and required controls. Until such evidence exists, telemetry remains unverified. Do not silently convert it to false, repeat PATCH, loosen validators or issue additional deployment attempts. A documented mapping, if later obtained, must state scope/version, independently disabled components and any limitations before an acceptance rule is reviewed.

## Proposed single settings-only operation

**Proposal only: no live PATCH is authorized and no executor PATCH route is added.**

Method and fixed target:

```text
PATCH /accounts/{designated_account_id}/workers/scripts/3st-cyberintel-research/script-settings
Content-Type: application/json
```

Exact proposed JSON body:

```json
{
  "logpush": false,
  "tail_consumers": [],
  "observability": {
    "enabled": false,
    "logs": {
      "enabled": false,
      "invocation_logs": false,
      "destinations": [],
      "persist": false
    },
    "traces": {
      "enabled": false,
      "destinations": [],
      "persist": false
    },
    "agents": {
      "enabled": false,
      "persist": false
    },
    "issues": {
      "enabled": false
    }
  }
}
```

All fields are documented optional PATCH properties or required booleans within those chosen objects. No sampling-rate zero inference is used. Tags, bindings, modules, compatibility date/flags, routes, domain exposure, migration definitions, namespace IDs, quotas and meters are deliberately absent from the body. Missing fields are not copied from an arbitrary response. The operation targets script-level telemetry; it is not an upload, version creation, deployment selection or Durable Object migration request.

Permission: the existing account-scoped **Workers Scripts Write** (dashboard Scripts/Edit) is accepted by the endpoint. No permission expansion, paid product, broader account/zone token or credential collection is proposed. The existing hidden owner credential process would apply only after explicit owner authorization for the exact operation. Do not create an executable command or install another client merely for this proposal.

Expected effect: explicitly turn off the requested telemetry/export/persistence controls and remove tail consumers, without uploading matching Worker bytes or applying migration v1 again. Removing consumers/log destinations changes observability delivery; disabling does not delete historical retained data, reverse earlier billing/consumption or prove zero use. It does not certify privacy/retention outside these settings. The API describes script-level patching rather than version/deployment creation, so no new code version or deployment is intended. The inspected contract does **not** provide an explicit no-side-effect/transactional guarantee about all version/deployment metadata. Compare before/after identity sets and the active deployment relation; unexpected additions, changes or omissions are a stop condition, never silently accepted. Do not promise that counts cannot change or that a successful HTTP status proves the state.

### Required pre-mutation identity and authorization checks

Before any future authorized operation, obtain real current read-only observations binding the designated account and exact reviewed Worker, one matching namespace ID/class with SQLite and migration v1, exact reviewed source/content/flags/bindings, active version and full deployment/allocation relation. Retain the actual two-version/two-deployment identity sets as the comparison baseline, not hard-coded future counts. Check no concurrent owner changes, disabled exposure/API/providers/emergency stop, absent secrets/fixture binding/tails/domains, and actual owner custom-route review. Validate source hashes without editing the existing plan to fit unexpected changes. Preserve the actual failed plan/operational evidence. A new narrowly scoped future operation approval/evidence must reflect current observations and actual expiry; this document neither renews them nor grants mutation authority.

### Post-mutation verification and failure policy

For a separately approved owner execution: allow exactly one bounded PATCH attempt, no automatic retry, followed by the existing bounded script-settings/combined-settings and state/content/version/deployment/namespace readbacks. Require explicit disabled telemetry or an independently documented authoritative normalization meaning; an acknowledgment with null is not sufficient. Require no tail conflict, no changed content/source/bindings/migration/namespace identity, unchanged version/deployment sets and active version/allocation, and continued disabled exposure/providers/secrets. A setting-only operation cannot authorize public exposure, smoke or provider activity.

Timeout, connection loss, non-success status, malformed/partial success or failed readback means unknown outcome: preserve evidence, stop mutations and use bounded read-only reconciliation if it can establish state. Never automatically repeat PATCH, upload a release, roll back deployment, retry migration, detach/delete/reset/rename the namespace or manufacture a receipt. If null persists, use the provider-semantics path above, not another diagnostic subsystem. No changes to existing independent emergency controls are proposed here.

## Small independent current-state acceptance record — proposal only

After effective telemetry and custom routes are resolved, the owner could create a separate dated current-state verification record. Minimum evidence: exact reviewed tool/source commit and module hashes; designated account/Worker identity; preserved namespace ID/class/SQLite/v1; actual current version/deployment IDs/allocation and inventory completeness; matching content and disabled settings/telemetry/exposure/flags; no secrets, fixture binding, tails or domains; actual custom-route review; observation time/window and any missing, non-atomic or provider-normalized evidence. Include any approved settings-only request acknowledgment and independent readback evidence as distinct observations.

Label it **current state independently verified**, never a bootstrap receipt, proof of historical success, zero cost/CPU, platform/runtime acceptance or automatic permission for smoke/provider/public activation. Keep failed-bootstrap history intact. Any remaining null/route/identity uncertainty stays explicit and blocks complete acceptance. No such record or operational timestamp is generated by this PR. The smallest current blocker is effective telemetry evidence; a new full deployment or adoption/reset path is not proposed.

## Deployment tooling decision

See the [2026-12-09 metadata-only Wrangler reassessment](WRANGLER_4_172_1_METADATA_REASSESSMENT.md). The previously known ws dependency path is improved, but a different package release is not installed, executed, locked or approved. Native dependency/lifecycle/licence/provenance and complete locked-graph review remain. Prefer the reviewed targeted settings endpoint for this bounded recovery proposal; do not implement a Wrangler workflow to solve a single nullable readback.
