# GET-only preflight troubleshooting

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
