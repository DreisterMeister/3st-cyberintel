# Architecture

Repository inspection date: 2026-12-02. This describes checked-in behaviour, not a live production audit.

## Runtime and data flow

There is no always-on backend or database. Python 3.12 batch jobs run in GitHub Actions; GitHub Pages serves static HTML/CSS/vanilla JavaScript and JSON. `CNAME` identifies `intel.3st.ch`. Direct runtime dependencies are `requests` and `feedparser`; `requirements.txt` pins transitive packages and hashes.

The supported local development environment is Windows/Python 3.13.14 in the existing `.venv`. Python 3.12 is the Pull Request CI and production compatibility target; local test success does not prove Python 3.12 compatibility. New application code must avoid Python 3.13-exclusive syntax/APIs. The school-managed laptop must not receive another interpreter or device-policy workarounds. Actual workflow inventory is described below; implemented workflow configuration is distinct from verified execution.

```text
RSS feeds ------> collectors/news.py ----> validated news ----+
NVD CVE API ----> collectors/nvd.py ------> validated CVEs ----+--> main.py
                        RSS/NVD Last-Known-Good cache <------>+      |
CISA KEV -------> collectors/kev.py ------> KEV enrichment ---------+
FIRST EPSS -----> collectors/epss.py -----> EPSS enrichment --------+
                                                                  |
                                     data/{news,cves,metadata}.json
                                                                  |
             intelligence/briefing.py <----------------------------+
               | sanitized, limited external context
               v
         OpenRouter qualitative analysis
               | strict JSON parsing, field/pattern validation
               v
   deterministic report_builder + recommendations / fallback
               | final validation
               v
       data/briefing.json --> GitHub Pages --> assets/js/app.js
```

## Collection and persistence

- `main.py` orchestrates independent RSS and NVD collection, validation, enrichment and publication. If both primary sources are unavailable without usable cache, collection aborts. Otherwise metadata reports normal or degraded collection and per-source details.
- `collectors/news.py` fetches The Hacker News, BleepingComputer and SecurityWeek. It validates feed parsing and article links, deduplicates URLs and caps selection at 20 entries per feed / 60 articles overall. A partial feed collection is rejected as a live snapshot, protecting the previous complete cache. Per-feed status is included in metadata.
- `collectors/nvd.py` requests the previous seven days from NVD API 2.0. Pagination is capped at eight pages of 2,000 records with six-second inter-page delays. It validates page completeness, stable totals, duplicates, identifiers, timestamps and CVSS versions/ranges. Rejected records count towards pagination but are not published. Missing CVSS remains unknown.
- `collectors/cache.py` supports only `news` and `nvd`, in ignored `.collector-cache/` files. Do not commit local caches. Schema/source/timestamp checks reject corrupt, future-dated or older-than-48-hour caches. `main.collect_with_cache` validates fresh data before saving and cached data before use. Writes use temporary files followed by replacement. KEV is not cached. EPSS uses the separate validated full-source cache described below.
- Enrichment operates on copies; old KEV/EPSS fields are reset. Failures leave unknown metrics. Final enrichment validation precedes publication. JSON files are individually replaced atomically; the dataset as a whole is not a transactional snapshot.
- `collectors/kev.py` uses shared retries, timeout `(5, 20)`, no redirects and an 8 MiB streamed JSON limit. `validate_catalog` validates required metadata, timezone-aware release time, positive integer count matching every record, unique CVE IDs, required text/date fields and optional consumed ransomware status. Duplicate JSON keys fail. No malformed record is skipped; enrichment receives a catalog only after validation succeeds.
- `collectors/epss.py` uses shared retries and timeout `(5, 30)`. Transport and parsing are separate (`download_dataset`, `parse_dataset`). A single manual redirect is allowed only to an HTTPS current/dated CSV file on `epss.empiricalsecurity.com`, default HTTPS port, without credentials, query or fragment. Every response is closed, including redirects and rejected responses. Only final HTTP 200 is accepted.

## Persistent EPSS cache — Phase 5.6

`collectors/epss_cache.py` wraps the existing hardened transport/parser. Schema **1** stores one bounded JSON header (maximum 4 KiB, newline terminated) followed by the **original gzip CSV** in ignored `.epss-cache/dataset.bin`. Header fields are schema version, fixed source URL, source `dataset_date`, successful download/validation `validated_at` and SHA-256 of the gzip body. Duplicate metadata keys fail. The checksum detects corruption; it is not authenticity evidence. The parser's legacy metadata-optional direct API remains compatible, but the production cache path requires source score-date metadata to enforce expiry.

Compressed source storage avoids a second normalized database and retains arbitrary CVEs for future lookups. A normalized JSON map would expand storage and memory; SQLite would add migration/index/transaction complexity without a current random-access workload. Every lookup revalidates the full gzip, all rows and trailer, retains only requested matches, and consumes the shared cooperative budget. Lookups are O(all records), not indexed; absent IDs remain unknown and zero matches are valid. No historical scanner or public cache endpoint is implemented.

Storage is the source gzip plus at most 4 KiB, capped at **32 MiB + 4 KiB**. Expect source-scale compressed CSV storage (a few MiB as a planning assumption, not a Phase 5.6 measurement). Atomic replacement temporarily requires space for both old and new files. Memory includes bounded compressed input/BytesIO copies, the duplicate-detection set (up to two million identifiers, potentially hundreds of MiB of Python overhead) and requested matches; the 64 MiB expanded ceiling is not a total RSS ceiling. No full decoded dataset/list is materialised. Existing 4 KiB lines, 64 MiB expansion, two-million-record and finite [0,1] probability limits apply to disk and network input. Deployment performance and peak memory still need post-merge measurement.

The configurable module defaults are **six hours between successful download validations** and **48 hours maximum dataset age, inclusive**. These are engineering choices, not FIRST availability guarantees. FIRST documents a [daily source and score-date metadata](https://www.first.org/epss/data). A date-only value is conservatively measured from **00:00 UTC** of that day, without an extra day of grace. Aware timestamps are also supported; future dates/times and future validation timestamps fail closed. Re-downloading the same dataset updates validation time but never its source date or actual age. A repeated failed refresh may be retried next run; cache reuse does not postpone it.

A valid in-interval cache avoids HTTP entirely. Refresh validates the complete live file before a temporary-file/flush/fsync/atomic replacement, checking the budget during parsing and chunked writes. Older source dates cannot replace a newer valid restored dataset. Malformed, incomplete or interrupted writes preserve the old file; a persistence I/O failure can still publish validated live scores and is logged. Expected transport/data errors permit validated, unexpired fallback. Programming errors are not swallowed by the cache layer. Deadline exhaustion cannot authorize partially validated cache data; already-expired budget makes EPSS unknown rather than bypassing validation. Cooperative checks do not interrupt blocking I/O and are not an absolute deadline.

Public `source_details.epss` preserves existing fields and adds `dataset_date`, `last_validated_at`, `reused_at`, `refresh_failed` and policy seconds. `last_success` denotes the last successful download/validation, not a reuse; `attempted_at` is the current collection invocation (not proof of HTTP). EPSS `age_seconds` is source age, recomputed at publication. Intentional validated cache reuse has `cached`, `cache_used=true`, `refresh_failed=false`, with source availability true and normal overall mode if other sources are healthy. Failed-refresh fallback keeps availability true (scores remain usable) but explicitly sets `refresh_failed=true` and degrades overall mode. No usable dataset leaves unavailable/unknown scores. The frontend derives age from the source date, distinguishes daily cache from failed refresh, and treats 6-hour validation / 48-hour source-age policy as healthy only with valid provenance. Older metadata keeps the previous conservative display. All text uses safe DOM APIs.

Both production workflows restore/save only the EPSS envelope separately from RSS/NVD using the existing pinned cache Action, same file path/version and a new `cyberintel-epss-v1-` namespace. No RSS/NVD migration/purge occurs. Saves use the envelope hash: identical reuse creates no new snapshot; a successful revalidation can create one at most every six hours in normal operation. An unchanged upstream file therefore still produces up to four validation snapshots/day; worst-case raw storage is roughly 128 MiB/day at the configured maximum, before service compression/eviction. Cache persistence is best-effort, not durable archival storage. Only public source bytes/metadata are cached, never credentials or briefing/AI input. EPSS is excluded from the Pages whitelist and Git. PR CI has no cache writes or production collectors; production cache steps remain main-only with unchanged permissions/schedules.

GitHub caches are [immutable, with most-recently-created prefix matches](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching). Both workflows now share `cyberintel-production-cache` with `queue: max` and `cancel-in-progress=false`, serializing the complete restore/validate/save sequence across ordinary runs. The local comparison rejects publisher date downgrades. The current [GitHub concurrency contract](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency) permits up to 100 pending runs with `queue: max`, preventing ordinary replacement of a pending daily briefing by a newer run. Runs wait in queue-entry order, not guaranteed dispatch order; additional runs are canceled if the queue is full. In-flight runs are preserved. The changed group cannot serialize an old workflow already running during rollout. Eviction, manual deletion, restore/save failures, reruns of historical workflow definitions or other authorized writers can remove the latest reference or escape this group; the cache is not a durable global high-water mark and cannot prove cross-run monotonicity after such events. Failed persistence is logged; each restored snapshot is revalidated and expires by original source date. Assess these residuals, queue saturation and delayed production work in Phase 5.7. Phase 5.6 cold-cache creation/save and Pages deployment are now verified by run 46864704781 after PR #11 merge. Cross-run EPSS reuse and scheduled briefing execution remain unverified; see PROJECT_STATUS.md for exact evidence.

## Dependency remediation — SEC-DEP

Requirements input and hashed lock now pin **Requests 2.34.2**, replacing 2.32.5 on the remediation branch; production/main retains the old dependency until a separate owner-approved merge. The [official release](https://github.com/psf/requests/releases/tag/v2.34.2) and [PyPI metadata](https://pypi.org/project/requests/2.34.2/) identify the selected stable, non-yanked 2026-05-14 release, requiring Python >=3.10. Existing certifi/charset-normalizer/idna/urllib3 pins satisfy its constraints; feedparser/sgmllib3k are unchanged. Universal Requests wheel plus sdist hashes and the existing platform-spanning transitive hashes are retained.

The [upstream changelog](https://github.com/psf/requests/blob/v2.34.2/HISTORY.md) was reviewed across 2.33.0–2.34.2: temporary-file fix, Python 3.9 removal (outside supported targets), PEP 517 packaging, netrc/header parsing fixes, inline typing, response history/proxy/path fixes and custom iterable-body handling. Existing urllib3 2.8.0 already satisfies the >=2.7 path-fix note. The application uses public Requests GET/POST interfaces with fixed headers, JSON bodies and buffered or streamed responses, without custom adapters/sessions or direct zip extraction. No incompatible call site was found. Collector response-finally cleanup, default certificate verification, explicit redirect validation, finite timeouts, three bounded retries and the shared runtime budget remain unchanged. Existing deterministic tests cover these boundaries on the updated installed library; mock-based tests do not constitute live provider verification.

The repository-approved non-production lockfile workflow regenerates with Python 3.12 / pip-tools 7.6.2 and verifies --require-hashes installation in a clean environment; SEC-DEP explicitly authorized that workflow only. Its generated artifact is authoritative, matched against trusted PyPI digests and the narrowly updated local lock. Production/live-AI workflows were not dispatched. Lock tooling and temporary isolated source-build tools still lack a fully hash-pinned toolchain; runtime hashes, pip check and CodeQL do not establish complete supply-chain security. Reassess in Phase 5.7. The advisory remains open until patched requirements reach main and GitHub confirms resolution.

## Intelligence generation

`intelligence/briefing.py` loads collection JSON, normalizes and ranks up to ten CVEs by KEV, EPSS and CVSS, and selects up to ten news articles. Source availability gates enrichment metrics. `input_sanitizer.py` normalizes Unicode, strips markup/blocked content and control characters, caps input lengths and allowlists AI context fields. Plain-text malicious instructions can survive sanitation.

OpenRouter uses `openrouter/free`; the API key is read from the environment. The AI may supply only `executive_summary` and `news_analysis`. `report_builder.py` rejects duplicate JSON keys, unexpected fields and selected unsafe patterns. CVE metrics and the recommendations in `recommendations.py` come from Python logic, not AI. Recommendation triggers include confirmed KEV membership, CVSS >= 9.0, EPSS >= 0.10 and missing metrics.

`api_retry.py` provides up to three attempts, exponential backoff with jitter and a 30-second delay cap for transient network/status failures. Excessive Retry-After values prevent an early retry; TLS failures are not retried. RSS/NVD/KEV/EPSS use GET helpers; AI uses POST with explicit timeout `(10, 180)` and redirects disabled. Stream-body and validation failures are not retried by the shared helper; they degrade through existing orchestration. Retry semantics are unchanged.

## KEV/EPSS validation and resource budget

KEV validation follows the required fields in the official [CISA source schema](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json), including its CVE suffix length limit. It retains the original CVE-keyed dictionary and enrichment fields. The 8 MiB body ceiling provides growth room for a catalog measured in a few megabytes without accepting unbounded JSON. KEV `False` is assigned only after successful catalog validation; collection failure leaves `None` through the existing orchestrator.

EPSS follows the publisher's [daily CSV documentation](https://www.first.org/epss/data): exactly three unique columns (`cve`, `epss`, `percentile`), accepted in any order. Every row, including unrequested CVEs, must have a unique valid ID and finite decimal probabilities in [0, 1]. Metadata, when present, must contain a valid model-version date and score date/timestamp; legacy files without the documented comment remain supported. Blank/malformed rows, unexpected comments, unterminated lines and corrupt/truncated gzip streams fail the entire collection. The gzip stream is read to EOF even after all requested matches, verifying its trailer. A missing score in a structurally validated nonempty dataset remains unknown, never zero.

| Limit | Value | Rationale |
| --- | --- | --- |
| EPSS compressed body | 32 MiB | Bounded streaming download with growth headroom; Content-Length is checked when supplied, never trusted alone. HTTP content encoding must be identity to avoid nested transport compression. |
| EPSS decompressed bytes | 64 MiB | Bounds gzip expansion without materialising the entire decoded CSV. |
| EPSS physical line | 4 KiB | Metadata and three scalar fields do not need unbounded or multiline CSV records. |
| EPSS unique records | 2,000,000 | Bounds the duplicate-detection set while allowing substantial scored-population growth. |
| EPSS redirect hops | 1 | Supports the documented redirecting current-file endpoint while bounding extra requests and forbidding arbitrary destinations. |

These are application operational ceilings, not official source-size/count guarantees; review them as the dataset grows. Only requested score records are retained, plus the bounded set of all IDs for duplicate detection. The compressed buffer/BytesIO copy is bounded; there is no full decompressed-text/list copy. Phase 5.6 adds the separate persistent cache described below.

The source publishes no documented total-row count in this CSV contract. CRC, metadata, complete lines and validation of every observed row detect many failures but cannot prove full upstream population coverage or detect omission of complete rows from an otherwise valid gzip file. No minimum-count heuristic or invented count guarantee is used. Published source success means transport/structural validation succeeded, not independently proven coverage or freshness. EPSS now enforces the source-date age policy below; other sources retain snapshot-age semantics.

KEV permits at most three requests; EPSS at most two URLs with three attempts each (six requests). Each URL can incur at most two sleeps of up to 30 seconds; combined maximum sleep allowance is 180 seconds. A simplified connect-plus-one-read-timeout calculation gives KEV `3 * (5 + 20) + 60 = 135s` and EPSS `2 * (3 * (5 + 30) + 60) = 330s`, combined 465s before the other collectors. These are planning estimates, not absolute deadlines: read timeouts measure inactivity, and repeated reads, DNS, parsing and other work add runtime. The ten-minute workflow can still terminate a run. Phase 5.5b.4 now adds the cooperative collection budget described below; the workflow limit itself is unchanged.

Expected AI availability/output failures permit deterministic fallback only when enabled by the production briefing entry point. Fallback keeps cost unknown. Unexpected nonzero reported API cost and final report integrity failures remain fatal. `validation.py` checks final report structure, size, unsafe patterns and CVE allowlisting. Structural controls do not establish semantic correctness; AI-001 through AI-003 remain open.

## Frontend and trust boundaries

### Collection deadline and publication freshness

`intelligence/runtime_budget.py` supplies a ContextVar-scoped, monotonic 240-second cooperative collection budget. `main.collect_intelligence` creates and resets it; AI generation runs outside that context. Against the ten-minute build/job limit this reserves a nominal six minutes for setup/tests/cache actions, validation/serialization and deployment preparation (and the separate daily briefing work). This is a planning reserve, not a guarantee: the job timer starts before collection, and the daily AI request/retry policy can itself exceed the remaining job time. No AI deadline was introduced or AI retry semantics changed.

Shared global time was chosen over independent full per-source budgets to bound cumulative work; slow early sources can leave later sources reliant on cache or unknown enrichment. Before each request the full configured connect/read allowance must fit. Retry sleeps also reserve the next request allowance; Retry-After is never shortened. NVD pagination sleeps reserve its next request allowance. KEV/EPSS download chunks and validation rows check the same deadline; RSS/NVD check processing boundaries. `BudgetExhausted` is an explicit expected collection failure. Cache fallback and already validated datasets remain usable after the deadline; timed-out/incomplete live collections never replace Last-Known-Good data.

Enforcement is cooperative, not a hard process deadline: DNS/connect internals, a blocking read, buffered RSS/NVD download/JSON/feed parsing, cache filesystem operations and serialization cannot be interrupted safely by these checks. Requests read timeouts bound inactivity rather than total download time. No worker threads or unsafe cancellation were added. The existing workflow timeout remains the final process-level bound. Multi-file publication is still not transactional.

Cached NVD publication filters deep copies using inclusive `[now - 7 days, now]` UTC boundaries. Invalid timestamps reject the cached dataset; valid NVD timestamps without offsets are interpreted as UTC. Cache files and their original success timestamps are untouched. An aged-out cache may yield a valid, available empty publication instead of becoming unavailable. Historical scanning remains independent.

Backward-compatible source details add `attempted_at`, `available` and `cache_used`; `last_success` stays the original successful snapshot collection time. `age_seconds` is recomputed at publication, and `published_at` aliases the publication marker `last_update`. RSS/NVD/KEV source age measures successful collection/snapshot age; EPSS measures the parsed source dataset date. Neither independently authenticates upstream release age or full coverage. Unavailable sources have no invented success timestamp. Existing RSS feed-status details describe the latest attempt, including when the published aggregate falls back to cache.

The daily briefing path now restores/saves only `.collector-cache` using the same production cache namespace and verified Action SHAs, gated to main. Its schema/source/48-hour expiry validators still apply. PR CI has no cache operations. No secret/header/environment/AI data is cached; permissions, schedules and the briefing's existing persistence behaviour are unchanged.

The source-status view displays fixed source names, freshness state, derived age, last success, per-feed attempt state and overall mode using safe DOM text. Malformed or old metadata yields unknown freshness rather than a healthy indicator. Overall warnings also consider per-source cache/unknown/stale status. No CSS redesign or frontend dependencies were introduced.

Frontend checks: `node --check assets/js/app.js` and `node tests/frontend_freshness.test.js` (six metadata cases). Full responsive/visual DOM behaviour is not automatically tested with existing tooling. Owner manual verification: load normal metadata; verify all four timestamps/ages; simulate cached NVD and check cached label/original success; remove or corrupt source details and verify neutral unknown labels; test over-two-hour age/degraded mode; inspect RSS per-feed statuses; at narrow/mobile width check wrapping and navigation; exercise CVE search/filter, KEV unknown, EPSS/CVSS missing values and both briefing modes. Browser/PC automation was not used.

`index.html`, `assets/css/style.css` and `assets/js/app.js` implement overview, briefing, news, CVE explorer, KEV subset, EPSS ranking and source status views. The browser fetches same-origin JSON; briefing availability is optional. Search/filter/pagination use the current seven-day CVE dataset, not a historical index.

DOM helpers use `createElement`, `textContent` and `replaceChildren`. Link helpers restrict schemes to HTTP(S) and set `noopener noreferrer`. The HTML contains a restrictive meta CSP and no-referrer policy. Frontend validation is partial, not a complete JSON schema validator. The two-hour overall stale-data warning is extended with per-source fresh/cached/unavailable/unknown status and snapshot age.

External providers, cache files, AI responses and published JSON cross validation boundaries. AI text is unverified narrative. Software detection or a CVE match alone cannot establish asset applicability. No browser-side secret is required.

## Automation and architectural exception

| Workflow | Checked-in behaviour |
| --- | --- |
| `pull-request-ci.yml` | Pull requests targeting main and manual dispatch; Python 3.12 dependency integrity/checks and deterministic unit tests only, with a five-minute timeout and read-only token. No deployment, live APIs or production cache. |
| `update-intel.yml` | Main push, manual dispatch and twice-hourly schedule; tests, cache restore, collection, cache save, static artifact and Pages deployment. Build is main-only; deploy has scoped Pages/OIDC write permissions. |
| `daily-briefing.yml` | Daily at 05:17 UTC or manual dispatch; checks out main, tests, collects, generates briefing using the secret, restores other data files and commits/pushes only the briefing. |
| `ai-security-lab.yml` | Manual deterministic tests plus live AI security laboratory. |
| `test-openrouter.yml` | Manual live API connection diagnostic. |
| `generate-lockfile.yml` | Manual pip-tools lock generation, hash verification and artifact upload. |

All checked-in `uses:` references are commit-SHA pinned. Dependabot proposes weekly pip and Action updates. Production dependency installation uses `--require-hashes`; lock-generation tooling itself is installed by version without hashes.

The owner explicitly approves the existing daily briefing bot's direct main push as a persistence mechanism. A downstream deployment trigger is intended but unverified. The prohibition on direct main pushes applies to agents and unreviewed development changes. This is an architectural exception, not a confirmed vulnerability. The workflow uses job-level `contents: write` and checkout credentials. Its privileges, review bypass, concurrent update handling and actual downstream trigger behaviour require Phase 5.7 review. In particular, do not assume a push made with the default Actions token triggers another workflow; verify the effective token and deployment mechanism during that review.

GitHub documents that a `GITHUB_TOKEN` push does not trigger a subsequent push workflow: [Triggering a workflow](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow). The independent twice-hourly deployment schedule also exists; actual production execution history was not inspected.

## Development and Pull Request CI

Start from the latest reviewed main, create a feature branch, implement only the authorised task, run local deterministic tests and inspect the entire diff. Commit after owner authorisation, push only the feature branch when authorised and open a PR targeting main. Verify Python 3.12 CI on the latest PR revision, obtain owner approval and merge only after explicit approval. Then inspect the resulting production deployment and published data. CI is not a deployment mechanism.

`pull-request-ci.yml` uses `pull_request` (default opened, synchronize and reopened activities) filtered to base branch `main`, plus `workflow_dispatch`. Default checkout tests the PR merge ref. The only job has ID `deterministic-tests` and stable display/check name `Python 3.12 deterministic tests`. It runs on `ubuntu-latest` with Python 3.12 and a five-minute job timeout. Commands install `requirements.txt` with `--require-hashes`, run `pip check` and discover the deterministic suite without hardcoding its count.

Permissions are exactly workflow-level `contents: read`; unspecified token permissions are not granted. Checkout sets `persist-credentials: false`. Checkout and setup-python SHAs are reused exactly from existing workflows. No production secrets, environments, write/Pages/OIDC grants, collector execution, live AI tests, caches or artifact deployment are configured. PR-controlled code is still executed as part of testing; least privilege limits its authority, not its ability to execute on the ephemeral hosted runner.

Concurrency group `pull-request-ci-${{ github.event_name }}-${{ github.event.pull_request.number || github.ref }}` and `cancel-in-progress: true` cancel superseded runs for the same PR. Manual dispatches use their ref and a separate event namespace. Metadata is used only in concurrency configuration, never interpolated into shell commands. See GitHub's [workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) and [concurrency guidance](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency).

### Recommended main protection — owner action only

After the first actual successful PR CI run, configure protection/rulesets for `main` to require a PR, owner review, resolved conversations and the check `Python 3.12 deterministic tests` from GitHub Actions. Select the actual check shown by GitHub rather than guessing a composite UI label. Keep job names unique, require the branch to be current with main, dismiss stale approvals after relevant changes, and block force pushes/deletion. Where supported, restrict bypass and apply protections to administrators. A solo owner cannot approve their own PR in GitHub; review/approval settings must reflect available independent reviewers while retaining explicit owner merge authorisation.

Do not enable these settings automatically. Required PR reviews and status checks can block the daily briefing bot's intentional direct main push, which has no PR CI result for its generated commit. Broad bypasses would weaken controls. Before enforcement, Phase 5.7 must assess effective bot identity, rule interactions, narrowly scoped supported exceptions versus reviewed PR/artifact persistence alternatives, and continued production availability. No bypass is approved by this recommendation. Actual protection settings remain unverified and unchanged.

Do not enable a merge queue without a separately reviewed `merge_group` trigger; this workflow currently handles PRs and manual dispatch only. Manual dispatch availability depends on the workflow being present on the default branch. See GitHub's [protected branches guidance](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches) and [workflow events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows).
