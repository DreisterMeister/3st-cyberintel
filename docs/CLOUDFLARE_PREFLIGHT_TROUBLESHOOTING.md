# GET-only preflight troubleshooting

**Current boundary — 2026-12-09:** [deployment phase closure](CLOUDFLARE_BOOTSTRAP_RECONCILIATION.md#deployment-phase-closure-without-further-mutations--2026-12-09) retains GET-only preflight/diagnose/reconcile but disables all legacy mutating modes. Earlier bootstrap/cleanup/smoke advice is historical, not executable recovery guidance. Null telemetry remains unknown; dashboard evidence does not weaken API validators.

## Consolidated Domains correction — 2026-12-09

Owner completed diagnostic mode on head `26de6ee`: all four GETs returned HTTP 200, inspection complete, exit 0, no mutation and no deployment authority. Account-subdomain returned a valid subdomain string in an object; scripts returned an explicit empty array, both with true success, empty errors/messages and omitted pagination. Namespaces returned true success, null errors/messages, an explicit empty array, first page, positive page size and zero count/total count, with total pages absent and no findings. Domains returned the same empty structure but page size zero, producing exactly `errors-empty+messages-shape+page-size`. These are owner observations, not agent API verification or successful normal preflight.

The Domains-only validator now accepts explicitly present null or empty errors, independently requires exact true success, and accepts informational null/omitted/object-array messages. Nonempty errors and malformed non-null messages remain rejected. An explicit empty result array is mandatory for absence; missing/null results never become empty. The shared pure `empty_zero_page` predicate permits page size zero only with exact integer page 1, count 0 and total count 0, explicit empty result and a successful explicit errors envelope. Total pages must be absent or exact integer 0/1. Boolean/numeric coercions, missing counts, contradictory totals, nonempty/unknown results, partial listings and invalid identities fail closed. Other page sizes remain bounded to 1–100; returned resource counts stay below 100. Every listed domain needs a valid bounded service identity before it can be excluded from the reviewed Worker. Diagnostic collection uses the same zero-page predicate and endpoint-specific envelope policy, so the observed structure has no findings.

[Official Domains documentation](https://developers.cloudflare.com/api/resources/workers/subresources/domains/methods/list/) was checked on 2026-12-09. It describes the account-scoped GET, service identity and paginated list; the observed null fields/zero page size are narrowly documented compatibility exceptions, not additional assumed observations or a global envelope change. Existing Client dispatch applies the validator to preflight, bootstrap prerequisites, repeated/post-deployment snapshot and cleanup verification. Namespace/migration protections and unrelated endpoint validators remain unchanged. No Worker, transport, resource-budget or runtime-acceptance changes.

Next owner execution on the updated reviewed PR #34 checkout is **normal GET-only preflight**, using the existing variables and unchanged plan:

```powershell
& $pythonExe -m tools.cloudflare_executor --account-id $ownerPlan.account_id --live --mode preflight --approved-plan $planPath
```

Enter the valid owner-held token only through hidden getpass, never in argv/files/chat. Return the sanitized status/diagnostic output and exit code. Expired evidence still permits read-only discovery but reports owner prerequisites missing; neither remote discovery success nor exit 0 with missing prerequisites authorizes bootstrap. Before bootstrap, actual current owner evidence, expiry, token validity and reviewed source/account/state must independently hold. Nothing refreshes evidence/timestamps or overwrites plans/receipts/journals. Full live compatibility remains pending a successful normal owner preflight; managed-runtime acceptance is not claimed.

## Consolidated diagnostic-only session — 2026-12-09

Owner's next actual observation is `ns-messages-array / messages / actual=null`, after the confirmed namespace HTTP 200 and explicit null errors. No mutation was reported. These are the only newly confirmed response observations; result, pagination and resource identity shapes remain unverified. Messages are informational in the namespace validator and do not establish success/absence. Explicit namespace `messages:null`, omitted messages and valid object arrays are now accepted; malformed non-null messages still fail. No other speculative representation (including `result_info:null`) is accepted by normal validation.

Use **`--mode diagnose`**, rather than repeated fail-fast preflight retests, to collect all available structural evidence in one owner execution. This path reuses the existing authenticated transport and fixed inventory but never constructs an Executor, returns resource objects for downstream operations, calls fixtures or invokes deployment/cleanup. It is independently GET-only and restricted to account-subdomain, scripts, namespaces and domains. There is no subscriptions, identity-dependent script inspection or unrelated discovery call. The normal preflight/bootstrap/readback paths retain their fail-closed validation.

After the existing `$pythonExe`, `$ownerPlan` and `$planPath` setup, the single owner command is:

```powershell
& $pythonExe -m tools.cloudflare_executor --account-id $ownerPlan.account_id --live --mode diagnose --approved-plan $planPath
```

The agent did not execute this command against Cloudflare. Enter the owner-held valid token only at hidden getpass. Expired or incomplete owner evidence permits diagnosis without refresh; source/account/plan integrity is still required. Output/receipt/resource-evidence arguments are rejected, and no response dump is written. Diagnostic observations are neither operational evidence receipts nor deployment approval.

For each endpoint, the output includes status/category, JSON root and all known envelope field presence/types, explicit true-success state (`boolean-true`), empty/nonempty array states, result length/category, known pagination types/relationships, aggregate known resource identity types, unknown-key counts, inspection coverage and **all independently evaluable structural findings**. Fixed type enums represent values; no strings or identifiers are echoed. Unknown property names are never traversed or printed. Identity format checks and page completeness checks remain findings even when independent envelope fields are malformed. Invalid identities never influence the next request: all destinations are fixed before reading any response. A schema failure does not suppress other independent GETs. A malformed/duplicate-key JSON response stays unavailable, not partially trusted.

Bounds: four requests maximum, one attempt per endpoint, existing five-second connect/read timeout, cooperative twenty-second request budget, session at most eighty seconds without extending an earlier deadline, unchanged 1 MiB/128-chunk body limit, structural traversal depth three, first 100 resource/message entries inspected and 16 KiB total ASCII output. Counts saturate at 100; larger result lengths use `100-plus`. `inspection=truncated`/`inspection-truncated` explicitly marks uninspected entries. JSON parsing itself retains duplicate-key/depth/error rejection; observations never recursively dump nested values. Unknown property counts use dictionary length and known-key membership only. A late malformed message beyond the diagnostic inspection cap remains subject to the unchanged normal validator's full validation; a diagnostic summary does not validate such data.

401/403, redirects, 429, TLS/proxy/network/timeout, exhausted deadline and unexpected errors stop further requests; remaining endpoints are marked not-requested. Other bounded HTTP/schema failures can be reported while independent GETs continue. TLS verification, managed proxy/CA settings, no redirects and existing transport limits remain. No fallback network, policy bypass or retry loop is introduced. Session-close errors are fixed/redacted and return failure.

Exit **0** means the four-endpoint collection completed, even if structural findings exist. Exit **1** means the collection stopped/was incomplete. Both print `mutation_attempted=false deployment_authorized=false`; completion explicitly prints `normal_preflight_validated=false`. These are diagnostic findings, including conservative schema/consistency concerns, not a replacement for normal validator results. Return the complete sanitised output and exit code to consolidate any remaining confirmed compatibility corrections in PR #34. Do not infer account absence, successful preflight or bootstrap acceptance from this mode. Full regression/CI and owner review remain required before final corrective integration; no merge is requested by this diagnostic preparation.

## Confirmed namespace errors null compatibility — 2026-12-09

Owner's actual retest on 6e918f4 confirmed `ns-errors-empty / field=errors / expected=array-empty / actual=null`, HTTP 200, no mutation. **The rejected field is now confirmed: explicit JSON null in errors.** Token permission, TLS, network and empty-result explanations are not the cause of this particular rejection. The remaining response fields have not yet passed the full validator in a live owner run.

The [official namespace response contract](https://developers.cloudflare.com/api/resources/durable_objects/subresources/namespaces/methods/list/) documents an errors array. Explicit null is an **owner-observed compatibility representation**, not a documented array and not a claim that discovery is empty. Only this endpoint now accepts an explicitly present `errors: null` or exact empty array, conditional on HTTP/JSON success, explicit `success is True` and every remaining message/result/pagination/completeness/identity check. Missing errors, nonempty arrays and boolean/numeric/string/object values remain rejected; no truthiness test is used. Global and unrelated endpoint validators still reject null errors.

The existing Client namespace dispatch applies this rule to GET-only preflight, bootstrap snapshots, release inspection/readback and cleanup; no alternate HTTP client or endpoint is added. Mocked caller-path tests verify consistent null handling, one initial migration only, namespace preservation and refusal to migrate on unknown discovery. The diagnostic expectation is now `array-empty-or-null`; rule identifiers and closed structural fields remain stable and sanitised. Null errors cannot override later failures, which retain their own rule/category. No live acceptance is claimed until the owner completes the full GET-only preflight. The command at the end of this document remains unchanged; expired local evidence still permits diagnosis, whereas bootstrap requires current valid evidence/expiry and verified state. No operational evidence or token is refreshed here.

## Namespace envelope refinement — 2026-12-09

Owner's earlier diagnostic identified `preflight-resources / namespaces / HTTP 200 / api-envelope`, with no mutation. This proved the namespace HTTP/media/JSON stages completed, not that discovery succeeded. In head 611d799, exactly four predicate groups produced this category: root not an object; success missing/not exact true; errors missing/not an empty array; result missing. Explicit `result: []` already passed that gate. Pagination zero/multiple pages would instead produce `incomplete-listing`; invalid/null result with otherwise valid envelope reached later state validation. At that earlier stage the field was unresolved; the subsequent owner retest above confirmed errors null. No raw account response was collected by the agent.

[Official namespace API](https://developers.cloudflare.com/api/resources/durable_objects/subresources/namespaces/methods/list/) marks result/result_info and pagination properties optional; errors/messages are arrays and success must be true. Response pagination numbers have no documented positive minimum; requested page starts at one. Resource identity properties are optional in the schema. These facts do not make absent discovery data proof of absence.

Namespace-only compatibility permits an omitted result only with explicit global `total_count=0` and consistent pagination; explicit empty arrays support zero or one total page. No missing/null listing is otherwise converted to empty. Global envelope validation is unchanged. Explicit success remains mandatory; errors must meet the current namespace-only empty-array/null rule above. Messages may be omitted as before, but present messages must be an array of objects. Whole nonnegative integer pagination values must agree with actual length; only first-page discovery below the existing 100-item cap is accepted. Fractions/booleans/coercion, contradictory totals, multiple pages and identity-incomplete resources fail closed. Returned resources need validated id/script/class to rule out an unknown namespace belonging to this Worker; missing optional identity is not silently ignored. Existing migration/storage/namespace protections still apply.

Failed namespace validation now adds one closed structural line, for example (synthetic, not an owner observation):

```text
Namespace validation: rule=ns-errors-empty field=errors expected=array-empty-or-null actual=missing relation=none
```

Only fixed rule/field/type/presence/relationship enums are output, never server strings, counts, identifiers or raw JSON. `ns-result-zero-proof` means an omitted result lacks sufficient global-zero evidence; `ns-count-consistency` plus `greater-than-result` means incomplete/conflicting discovery; `ns-complete-pages` rejects incompatible pagination. Preserve and share both diagnostic lines and exit code only. Do not add HTTP debug logging or persist the response. The existing GET-only command below is unchanged, expired local evidence still allows diagnosis, and no timestamp/plan/receipt/journal is refreshed. A successful GET-only owner retest is required before claiming live compatibility. Before bootstrap, separately ensure current valid owner evidence/expiry and exact reviewed source/account/state; no bootstrap is performed by diagnosis.

## Confirmed implementation findings

The owner reported the hidden token prompt, `No mutation attempted.`, `Final disabled-state readbacks NOT verified.`, the fixed abort message and exit 1. In the original merged executor, that exact two-line status means a Client and PracticalExecutor already existed: local source-plan checks and local token grammar had passed. It does not prove remote token validity or account authorization. Earlier plan/file/token-format failures instead print `No mutation attempted; secure handoff/preflight incomplete.`

Owner additionally confirmed working Python/JSON, matching account format/comparison and unchanged source hashes, four true evidence fields, and an unexpired plan (reported expiry 2026-12-04 14:55:15 CET). These are owner observations, not agent Cloudflare verification. **Expiry alone does not cause the reported abort:** GET-only preflight deliberately catches expiry/stale/incomplete owner evidence and returns readiness false with exit 0. Bootstrap remains blocked by the same invalid evidence. A failed token's activation, expiry, revocation, account scope or IP condition can cause a remote authentication/authorization failure; none is established by the generic output.

Original transport handling replaced HTTP rejection, TLS/network/deadline/body-bound errors with a generic PlanError. The CLI intentionally hid all exceptions to avoid credential leakage. This prevented useful failure classification. The narrow change retains that redaction and adds a closed diagnostic only for GET-only preflight failures or incomplete owner evidence. No diagnostic credential store, raw response, arbitrary exception string, account ID, subdomain, URL, body/header, personal path, request ID or execution object is emitted or saved.

## Stages and safe output

```text
Preflight diagnostic: stage=preflight-account endpoint=account-subdomain http_status=403 category=http-authorization mutation_attempted=false
```

This is a synthetic format example, not an observation of the owner's account. Output permits only literal stage/endpoint/category choices, numeric status 100–599 (otherwise `none`) and a boolean mutation flag. `none` means no applicable/observed HTTP status, never success. Cross-list state validation uses endpoint/status `none` rather than blaming the last completed GET. Successful ready preflight keeps its existing output. An optional denied subscriptions read does not contaminate the next failure's diagnostic. No new CLI flags, endpoints, retries, schema acceptance or mutation paths are introduced. Diagnostic context is attached only to the GET-only client's existing request path; deployment, fixture, analytics and cleanup transport behavior remains unchanged.

| Stage | Possible failure / owner action |
| --- | --- |
| `local-plan` | Explicit plan missing/unreadable/malformed, account/source mismatch. Verify the intended file/account/source locally; preserve evidence, never edit hashes to match unexpected code. |
| `credential` | Local grammar/no-echo/terminal failure. Use the existing authorized owner's interactive terminal; no token in argv, files or chat. |
| `preflight-account` | First GET `account-subdomain`; authentication, authorization, missing resource, transport, envelope or subdomain shape. A valid 200 can still lack the required valid subdomain. |
| `preflight-billing` | Optional subscriptions read; missing permission/transport is caught. A positive-price subscription observation stops with `paid-product-observed`. |
| `preflight-resources` | Required scripts/namespaces/domains reads, strict envelope/pagination/type validation, conflicting/orphan namespace or existing migration/state mismatch. An empty account is supported, not itself an error. |
| `preflight-release` | Existing Worker only: repeated snapshot, settings/bindings/flags, tails, content bytes, versions/deployment, secret-list validation. Unknown schemas/content fail closed; do not widen permissions or validators. |
| `preflight-owner-evidence` | Readiness false for expiry/stale/incomplete evidence; diagnostic is informational, exit remains 0. No evidence is refreshed automatically. |

HTTP 401/403 indicate authentication/authorization classes, not proof of a particular token problem. Owner checks intended account, token start/end/status and restrictions in the normal authorized account interface without sharing its value. 404 indicates an unavailable resource/account/endpoint, not definitive proof of missing scope. 429 means stop and respect service pacing; no retry loop is added. 3xx is rejected without following redirects. 5xx is an external service class. A 200 with `response-json`, `api-envelope`, `response-media-type`, `incomplete-listing`, `remote-state` or `remote-content` remains a failed validation. Do not dump the response to work around redaction.

`tls`, `proxy`, `timeout`, `network` and `deadline` identify transport classes, not a confirmed school-network cause. Retain TLS verification, managed proxy/CA settings, no redirects and existing time/size bounds. Owner may have school IT check approved connectivity/trust configuration; do not disable TLS, alter managed policy or use a bypass. Unexpected exceptions emit only `unexpected-error`, never their message.

## Endpoint permissions (official documentation checked 2026-12-04)

Dashboard Workers Scripts/Edit corresponds to API Workers Scripts Write. It is accepted for every required GET below; a read-only execution mode does not require a separately created read-only token.

| Symbolic endpoint | Fixed GET suffix under the designated account | Workers Scripts Write |
| --- | --- | --- |
| `account-subdomain` | `workers/subdomain` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/subdomains/methods/get/) |
| `scripts` | `workers/scripts?per_page=100` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/list/) |
| `namespaces` | `workers/durable_objects/namespaces?per_page=100` | [Accepted](https://developers.cloudflare.com/api/resources/durable_objects/subresources/namespaces/methods/list/) |
| `domains` | `workers/domains` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/domains/methods/list/) |
| `settings` | `workers/scripts/{reviewed-worker}/settings` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/settings/methods/get/) |
| `exposure` | `workers/scripts/{reviewed-worker}/subdomain` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/subdomain/methods/get/) |
| `tails` | `workers/scripts/{reviewed-worker}/tails` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/tail/methods/get/) |
| `content` | `workers/scripts/{reviewed-worker}/content/v2` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/content/methods/get/) |
| `versions` | `workers/scripts/{reviewed-worker}/versions` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/versions/methods/list/) |
| `deployments` | `workers/scripts/{reviewed-worker}/deployments` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/deployments/methods/list/) |
| `secrets` | `workers/scripts/{reviewed-worker}/secrets` | [Accepted](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/secrets/methods/list/) |
| `subscriptions` | `subscriptions` | **Not sufficient:** [Billing Read/Write](https://developers.cloudflare.com/api/resources/accounts/subresources/subscriptions/methods/get/). Optional failure remains nonfatal; retain dated owner evidence, never broaden token permissions. |

Permission documentation is not actual account/schema acceptance. Account provisioning, token state/conditions, service behavior and response schemas remain unverified without an actual owner diagnostic. No token-verify/account-discovery endpoint is added.

## Exact owner-operated command on the reviewed diagnostic checkout

The agent did not run this live command. Run from the existing repository root. Existing account/plan remain the owner's explicit local inputs. Do not regenerate or overwrite them, refresh expiry/evidence automatically, print raw API errors or add debug/verbose HTTP logging.

```powershell
$ErrorActionPreference = 'Stop'
$repo = (Get-Location).Path
$pythonExe = Join-Path $repo '.venv\Scripts\python.exe'
Set-Location -LiteralPath $repo
$planPath = Join-Path $repo 'backend\cloudflare\.worker-build\approved-plan.json'
$ownerPlan = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
& $pythonExe -m tools.cloudflare_executor --account-id $ownerPlan.account_id --live --mode preflight --approved-plan $planPath
Write-Host ('Preflight exit code: ' + $LASTEXITCODE)
```

Enter the existing token only at hidden getpass. Share only the fixed diagnostic/status/exit-code lines if needed, not the plan/token/terminal transcript. A diagnostic never authorizes bootstrap or proves final disabled release/runtime acceptance. Remain in GET-only mode until the specific failure is understood. No additional general architecture approval is introduced.
