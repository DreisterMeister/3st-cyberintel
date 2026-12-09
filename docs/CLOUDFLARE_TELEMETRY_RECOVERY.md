# Bounded owner-operated telemetry recovery

Engineering approval covers implementation and synthetic testing only. **No live execution is authorized yet.** The [reviewed proposal/body](CLOUDFLARE_TELEMETRY_RECOVERY_PROPOSAL.md) remains the fixed operation contract. This document supersedes its earlier statement that no implementation exists, not its live-execution restriction. No new deployment workflow, Wrangler dependency, Worker upload, migration, rollback or runtime test is added.

## Exact capability and checks

`python -m tools.cloudflare_telemetry_recovery` has only `prepare` and `recover`. Both require explicit `--live`; without it no credential prompt/request/file creation occurs. The token is entered solely through the existing hidden getpass prompt. TLS/proxy/CA behavior, no redirects, identity encoding, 5-second connect/read timeout, cooperative 20-second request budget, 1 MiB/128-chunk bounds and strict duplicate-key JSON handling use the existing Client transport. All diagnostic text uses closed stages/endpoints/method/status/category/rule/boolean fields, not raw responses, account/resource IDs, URLs, arbitrary errors or credentials. Unknown CLI arguments are redacted rather than echoed.

The specialized client exposes only twelve fixed existing GET targets and exactly one fixed `PATCH .../workers/scripts/3st-cyberintel-research/script-settings` using constant reviewed JSON bytes. There are no input parameters for endpoints, Worker names or settings. General Client.api, fixture operations, other methods/paths/bodies, subscriptions, upload, exposure writes, secrets writes and namespace operations are rejected. Dependent Worker GETs are gated by validated inventory identity. No generic executor is constructed.

Before creating a draft or mutating, snapshot verification requires the designated account/source, one matching Worker with migration v1, a matching GlobalAdmission SQLite namespace, complete valid version/deployment inventories, exact active one-version/100-percent allocation, reviewed module content, correct admission/disabled provider/API/emergency-stop bindings, disabled Workers.dev/previews, no fixture binding/secrets/active tails/custom domains, and no conflicting/nonempty tail-consumer evidence. Only target observability uncertainty and nullable tail uncertainty are permitted before this explicitly disabling operation; neither is described as disabled. Actual custom-route review is a separate mandatory owner attestation, never inferred from the domain API or historical plan.

`prepare` performs at most **12 GETs / 240 cooperative seconds**, capped by any earlier client deadline. It verifies the current read-only snapshot and creates a new unapproved operation draft in the existing ignored `.worker-build` directory, with exclusive-create protection. The draft contains source and tooling fingerprints, a fixed-payload hash, operation ID, the real snapshot observation time and fingerprints binding actual namespace/version/deployment identities, active allocation, content, bindings, unrelated settings and pre-operation telemetry. Resource IDs/responses are not exported; account identity is the owner's explicit nonsecret local input. Owner approval, issue/expiry and custom-route evidence remain false/zero. This is an authorization draft, **not a verified-state attestation or bootstrap receipt**. The original failed-bootstrap plan is read-only and its exact byte hash is bound; its expiry does not renew or supply operation authority.

`recover` requires a separately reviewed new operation approval: exact closed schema/account/Worker/operation/payload/source/tooling fingerprints and baseline; owner_approved exactly true; integer issue/expiry within at most **one hour**; snapshot no older than one hour; and actual reviewed/no-custom-routes booleans with a genuine recent observation time. Tooling fingerprints cover the fixed implementation/validation dependencies; use only the exact PR head separately approved by the owner. The new local approval is not a cryptographic signature or a substitute for that human approval.

After validating approval and the hidden token format, exclusive creation of a deterministic operation-ID-derived claim consumes that operation **before any recovery GET or PATCH**. The claim contains constant nonsecret text and `attestation:false`, is flushed/fsynced, and is never updated or overwritten. An existing/empty claim blocks the same operation before credentials; renaming an approval file or editing its expiry cannot re-arm it. A failed precheck consumes the operation even with zero PATCH attempts. Preserve the claim after crashes, failures and success. This is local single-use enforcement in the preserved checkout, not a distributed Cloudflare idempotency guarantee. Do not delete claims, copy approvals to other checkouts/machines for reuse or create new IDs to bypass an unknown outcome.

Recovery then reads a fresh baseline and compares it with the owner-approved draft before any mutation. Source/account/tooling, historical-plan bytes and validity are rechecked immediately before PATCH. At most **25 HTTP attempts / 500 cooperative seconds** are possible: twelve pre-state GETs, one PATCH and twelve post-state GETs, with no automatic retries. The fixed PATCH is consumed even if deadline/transport stops it before wire transmission. Invalid/ambiguous acknowledgment aborts; no automatic rollback or further mutation is attempted. A valid explicit success/empty-errors/object-result acknowledgment is distinct from independently verified settings.

Post-state must retain the same namespace/SQLite/v1, source/content, version/deployment identity sets, active allocation, bindings and unrelated settings, plus the same security/exposure/secret invariants. Bindings are compared by unique role rather than array ordering; validated numeric 100 and 100.0 have the same allocation meaning. Required requested disabled telemetry fields must be explicitly present and match the fixed body, including persistence/destinations/agents/issues; omitted/null data is not a disabled default. Combined missing observability may use the explicit script-level evidence, while conflicting combined evidence is not ignored. `observability:null` after acknowledgment returns **unverified** and never repeats PATCH. Final source/tool checks do not require an expired approval to be silently renewed for readbacks.

The file set contains no result receipt, response dump or generated current-state attestation. Success/failure is reported only with bounded status booleans: attempted request, API acknowledgment and independent effective-state verification. Preparation emits false mutation/approval state. Unexpected remote changes, credentials/permissions/transport failures, malformed replies or null telemetry stop the operation. Existing claims/history remain intact; use already available read-only reconciliation only after reviewing an unknown outcome, never another mutation retry. Full RT/CPU/cost acceptance, historical success and public/provider/smoke permission are not implied.

## Proposed owner commands — future authorized use only

**Do not execute the live lines until separate owner live approval is given for this exact reviewed head and operation.** Commands are shown for later owner operation, not agent execution. Use the approved local Python 3.13.14 virtual environment from the repository root. Copy each interactive command alone and wait for it to finish; never paste subsequent lines into a pending hidden prompt.

Keep the existing actual failed-bootstrap plan path in `$planPath`; do not regenerate, rename, overwrite or refresh it. Noninteractive setup:

```powershell
$ErrorActionPreference = 'Stop'
$pythonExe = Join-Path (Get-Location).Path '.venv\Scripts\python.exe'
$failedSourcePlanPath = $planPath
$work = Join-Path (Get-Location).Path 'backend\cloudflare\.worker-build'
$draftPath = Join-Path $work ('telemetry-draft-' + [guid]::NewGuid().ToString('N') + '.json')
$operationApprovalPath = Join-Path $work ('telemetry-approved-' + [guid]::NewGuid().ToString('N') + '.json')
```

After future authorization, GET-only preparation (one interactive command, token only at getpass):

```powershell
& $pythonExe -m tools.cloudflare_telemetry_recovery --mode prepare --live --account-id $accountId --source-plan $failedSourcePlanPath --output $draftPath
```

After return, inspect its status and independently review the new draft and the exact reviewed tool/source/body before proceeding. No PATCH has occurred. This next block is noninteractive:

```powershell
if ($LASTEXITCODE -ne 0) { throw 'Preparation stopped; preserve files and review' }
$operation = Get-Content -LiteralPath $draftPath -Raw | ConvertFrom-Json
if ($operation.owner_approved -ne $false) { throw 'Expected an unapproved new operation draft' }
```

Perform the actual custom-route review now. The following single interactive line is a statement of already separately granted operation authority and real observations, not a request to bypass review. Do not type YES if either condition is false:

```powershell
$confirmTelemetryOperation = (Read-Host 'After separate owner live approval: I reviewed this exact one-PATCH scope and actual current custom routes; no custom routes exist. Type YES only if both are true') -ceq 'YES'
```

Record real current evidence/one-hour approval in a **new** file; preserve operation ID, source/tool hashes, payload and actual baseline/observation time. No timestamp is refreshed automatically:

```powershell
if (-not $confirmTelemetryOperation) { throw 'Explicit operation approval and actual route evidence required' }
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$operation.owner_approved = $true
$operation.issued_at = $now
$operation.expires_at = $now + 3600
$operation.route_review = [pscustomobject]@{ observed_at = $now; reviewed = $true; no_custom_routes = $true }
$bytes = [Text.Encoding]::UTF8.GetBytes(($operation | ConvertTo-Json -Depth 8))
$stream = [IO.File]::Open($operationApprovalPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
```

The snapshot must still be no older than one hour even if approval expiry is later. If stale or mismatched, stop and review rather than alter hashes/baselines/timestamps. The operation itself verifies all gates and refuses a changed state. Later owner-only recovery (one interactive command):

```powershell
& $pythonExe -m tools.cloudflare_telemetry_recovery --mode recover --live --account-id $accountId --source-plan $failedSourcePlanPath --operation-approval $operationApprovalPath
```

After return, inspect separately:

```powershell
Write-Host ('Telemetry recovery exit code: ' + $LASTEXITCODE)
```

Exit 0 in recover means the bounded independent readbacks passed, not a newly written attestation or bootstrap receipt. Exit 1 means stop and preserve both operation files and the claim; do not rerun recover. Share only fixed status/diagnostic lines, never token, plan contents or private operational artifacts. Null telemetry stays unverified pending supported provider semantics; no schema assumptions, smoke or live invocation are introduced.
