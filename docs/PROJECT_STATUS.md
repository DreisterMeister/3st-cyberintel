# Project status

Inspection date: 2026-12-02. Repository: `DreisterMeister/3st-cyberintel`. Production URL: https://intel.3st.ch. Production branch: `main`. DEV-01 branch: `codex/dev-01-repository-onboarding`.

## Current state

### Phase 7.1–7.2 — current implementation and PR #16 production integration

Owner-authorized [PR #16](https://github.com/DreisterMeister/3st-cyberintel/pull/16) was merged after checking exact head `cd248e6effb54e6563591f981f610720b1be72d1`, main target, complete 17-file diff, five successful Python 3.12/CodeQL checks and clean mergeability. Narrative-first order, default-closed details, deterministic snapshot metrics, metadata consistency, legacy compatibility, unchanged AI source/authority boundaries, original expected-failure assertion and provider duplicate-key rejection were reviewed. Merge: `0e2afa15243dedbdb35209d8d12c74e1953fd3cb`.

Automatic [production run 46904564540](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46904564540) succeeded in build and Pages deploy: CPython **3.12.16**, hash-required Requests **2.34.2** installation, pip check, **486 tests in 1.576s**, 485 regular passes / one unchanged expected failure. Actual collection **14:36:55.580–14:37:15.800 UTC (~20.2 seconds)**: normal mode, all four core sources available, 4/4 fresh feeds / 65 articles, NVD 3,962 published CVEs, KEV 1,810 catalog records / four dashboard matches. Collector cache restored from run 46893856160 and saved under run 46904564540. EPSS restored/reused the existing content-addressed dataset with original validation/source dates; saving the same immutable key emitted a reservation warning, **not proof of another writer or a newly saved EPSScache**.

**GitHub advisory cross-run reuse now verified:** restored prior collector cache; public status `cached`, `available=true`, `cache_used=true`, age 3,426 seconds, last success `2026-12-02T13:40:09.215405+00:00`, attempt `not_due`; modification-window coverage remains **2026-12-01..2026-12-02**. This is reuse without refresh, not observed failure-driven LKG fallback. Exploit-DB/OSV/vendor/CVE-program integration remains explicitly search/NVD-link/record-link scope, not live provider verification. Public artifact listing contains only index/assets/data, including the new briefing script, no internal caches/environments. No credential disclosure observed; this is not an exhaustive secret attestation.

Published HTML and all three JavaScript assets matched checked-in code after line-ending normalization. The **actual public legacy briefing** (generated `2026-12-02T06:32:47.830383+00:00`, no presentation metadata) passed the 39 offline briefing DOM cases with those verified deployed assets. This substantiates deployed-code compatibility, **not actual browser/mobile/accessibility verification**, and does not verify new scheduled briefing generation. No manual workflow dispatch or live AI request occurred. Phase 6.8 presentation is integrated; expanded analysis remains future **Phase 6.8b**, with two 150-word AI fields and the nominal 630-second retry versus ten-minute job concern unchanged.

After fast-forwarding main, `codex/phase-7.1-7.2-vulnerability-scanner` was created. The [historical search architecture decision](HISTORICAL_VULNERABILITY_SEARCH_ARCHITECTURE.md) was written before implementation. Small unauthenticated public probes verified GitHub exact historical CVE and package/version lookups, CORS and API-version preflight; FIRST single-CVE EPSS; NVD exact-ID CORS and OSV preflight. NVD's current developer/terms pages were unavailable (403), OSV has heterogeneous rights, CISA's observed catalog HEAD lacked CORS, and vendor-specific contracts remain deferred. These are evidence limits, not confirmed vulnerabilities. No whole database, exploit payload, backend, account, dependency or secret was introduced.

Implemented feature scope: SECURITY TOOLS / Vulnerability Scanner; explicit reviewed-input/provider disclosure, exact historical CVE lookup and exact npm/PyPI/Maven package/version lookup against **GitHub-reviewed non-withdrawn advisories**, optional FIRST current daily EPSS for returned CVE IDs. Shared transient software model supports future importer provenance/confirmation without implementing imports. Range evaluation is restricted to complete supported stable npm numeric comparators; unsupported syntax/ecosystems/configurations remain unknown. Package association/range matches do not establish asset vulnerability. No general keyword/vendor/CPE search or complete historical coverage claim. Current historical KEV stays unknown; dashboard absence never becomes false/zero enrichment.

Fixed endpoints, narrowly extended CSP, omitted credentials/referrer, no-store requests, no redirects/retries, 10-second request/30-second lookup cancellation, 1 MiB decoded response cap, duplicate-key/depth/schema validation, three ten-record GitHub pages and 30-result cap bound the feature. Rate-limit/cooldown, invalid/unavailable/empty/partial coverage, independent provider timestamps, safe DOM and stale-response rejection are explicit. Clear/navigation discards transient data; no storage, analytics, location query or AI transmission. Provider request URLs/IP remain visible to providers; browser controls are not server-side abuse protection or a hard memory sandbox.

Final local **Python 3.13.14**: pip check passed; **486 tests in 2.547s**, **485 regular passes / one original unchanged expected failure**, zero unexpected failures/errors. **No new Python tests**: this feature is browser JavaScript; all 486 baseline Python tests retain coverage. All eleven JavaScript files passed syntax checks; **137 new scanner cases + all 169 baseline cases = 306 successful cases**. Synthetic fixtures/mock streams/controlled clocks cover input/provenance, older CVEs, exact/range boundaries, unsupported/configuration cases, unknown/zero metrics, unsafe text/links, duplicate JSON/records, byte/schema/page/result limits, rate/timeout/errors, cancellation/clear/navigation and stale responses. Existing fixture loaders and the approved navigation assertion were extended without removing security assertions. Exact-head Python 3.12/CodeQL results are recorded with the feature PR; local success alone is not production compatibility. New scanner code is not merged or production-verified. Real browser/CORS/mobile/keyboard/screen-reader checks remain pending. Phase 6.4 backend/product/CPE/KEV integration, Phase 7.3 Nmap import, 7.4 local OCR and 7.5 expanded scanner acceptance remain future gated work. Historical audit and AI-001/002/003, EX-001, SEC-003/004/005/006/007 remain unchanged/open.

Additional public compatibility evidence: new strict normalizers accepted actual CVE-2021-44228 / GHSA-jfh8-c2jp-5v3q metadata and FIRST's later 2026-12-02 daily score response, retaining historical KEV null. This bounded known-public-CVE read/offline normalization is separate from the 306 synthetic regression cases and does not establish real browser/CORS or production scanner acceptance.

### Phase 6.8 — historical implementation; Phase 6.3 integrated

With explicit owner approval of the additional documentation-only head `5182c7b2a6c82907df8da335b2c366bebacc8509`, [PR #15](https://github.com/DreisterMeister/3st-cyberintel/pull/15) was merged after exact-head review and five successful Python 3.12/CodeQL checks. Merge: `8a3cefabdbaf27184539163ff9edf7fe5c2bfdd0`. Automatic [production run 46893856160](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46893856160) succeeded in build and Pages deployment: hash-required installation, pip check and **450 Python 3.12 tests in 0.508s**, one unchanged expected failure. Actual collection **13:39:48.253–13:40:09.338 UTC (~21.1 seconds)**: 4/4 fresh RSS feeds / 65 articles, NVD 3,966 CVEs, CISA catalog 1,810 / four matches, EPSS 3,178 matches, normal mode. Collector cache restored from run 46885247881 and saved for run 46893856160; EPSS restored an existing content-addressed cache. No manual production dispatch occurred.

GitHub advisory collection succeeded live from a **cold advisory cache**, with cache persistence and published `fresh`, `available=true`, `cache_used=false`, successful attempt, last success `2026-12-02T14:40:09.215318+01:00`. Coverage is only the **2026-12-01..2026-12-02 modified window**, not complete advisory history. Published CVE-2026-141539 has exact reviewed GHSA-mrrj-5mhw-rcf2 association, package/range/fix, separate provider severity and CC BY 4.0 provenance. This proves initial collection/publication, **not cross-run advisory LKG reuse**. Exploit-DB/OSV remain search/NVD-links only; CVE.org record links and bounded MSRC/Red Hat links are not live provider-health checks. Deployed source-picker code and artifact contents were inspected; the listing contains only index/assets/public data, no internal caches/environments. No credential disclosure observed; no exhaustive secret attestation or actual browser interaction claimed.

Main was fast-forwarded and `codex/phase-6.8-ai-briefing-v2` created. Implemented on this branch: narrative-first report header and scoped metrics; Executive Summary and Major Cybersecurity Developments; deterministic vulnerability observations and prioritised rule-based actions; native collapsed CVE/source disclosures; complete original vulnerability details; source attribution; limitations/methodology. Unsupported emerging-threat/infrastructure-impact sections are omitted. Readability, order, provenance and quantitative context improved; **the AI does not generate longer or newly grounded analysis**.

The optional locally constructed `presentation.schema_version=1` supplements existing report fields; legacy `content`, priority CVEs and sources remain. Old published JSON renders without migration or rewriting `data/briefing.json`. The renderer independently derives snapshot metrics, checks presentation consistency against legacy text and falls back to legacy sections for inconsistent known-version metadata. Unknown versions/malformed reports show a safe unavailable state without breaking other views. Added source IDs/language remain publication metadata, excluded from AI context. Original-three AI source allowlist, deterministic recommendations, fallback, EX-001 and SEC-005 remain unchanged. Outer provider JSON now also rejects duplicate keys.

[Output-contract review](BRIEFING_OUTPUT_CONTRACT_REVIEW.md) explicitly defers expanded free prose: headline-only evidence, current semantic failures, dynamic free-router capacity and existing bounds do not support a defensible 700–1,200-word claim. AI input/output contract and resources are unchanged: two strings, **150 words / 2,500 characters each**, final legacy report **750 words / 12,000 characters**, `openrouter/free`, 8,192 max tokens, 1 MiB provider response and (10,180)-second HTTP timeout. AI-001/002/003 stay open, including the original expected-failure assertion. No live AI/provider API call, workflow change, dependency, secret access or persistence migration.

Final local Python 3.13.14 verification: pip check passed; **486 tests in 2.527s**, 485 regular passes / one unchanged expected failure, zero unexpected failures/errors (**36 new**, all 450 baseline tests retained). All eight JavaScript files pass syntax checks. Frontend adds 39 offline briefing cases to all 130 existing cases (**169 total**), covering actual legacy JSON, snapshot scope, null metrics, disclosures, hostile text/URLs, source isolation, consistency and unsupported versions. Exact-head Python 3.12/CodeQL evidence is recorded in the feature PR and delivery report; local success alone is not production compatibility. This new feature is not merged or production-verified. Real browser/mobile/keyboard/screen-reader checks and live AI quality/capability/scheduled-briefing verification remain pending. Phase 6.8 is the current priority before remaining Phase 6.4/OSINT work; all approved future phases and historical verification below are preserved.

### Phase 6.3 — current implementation and PR #14 production integration

Owner-authorized [PR #14](https://github.com/DreisterMeister/3st-cyberintel/pull/14) was merged after exact reviewed head `183549ebdf0a7c56f63d8a8fdc3d4a94b048dd77`, main target, complete diff, clean mergeability and all five successful current-head Python 3.12/CodeQL checks. Cache validation/atomic replacement, source isolation/provenance, pre-selection AI allowlist, RSS time reserve, heise restrictions and safe frontend controls were reviewed. Dependencies, workflows, original expected failure and historical audit remained unchanged. Merge: `da686439e62cfa22f7f67031a435ac1d7f5288e1`.

Automatic [production run 46885247881](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46885247881) succeeded in build and Pages deploy: hash-required dependency installation, pip check, **384 Python 3.12 tests in 0.557s**, `OK (expected failures=1)`. Actual collection ran **12:51:11.652–12:51:33.455 UTC**, about **21.8 seconds**, within the 240-second cooperative budget. All four feeds succeeded live: The Hacker News 20 / BleepingComputer 15 / SecurityWeek 10 / heise security 20, **65 articles**, correct internal IDs and English/German metadata. Each feed reported cache_persisted=true; the collector cache restored the prior run and saved under run 46885247881. This confirms independent cache creation/persistence, **not cross-run feed LKG fallback reuse**. NVD published 3,953 CVEs; KEV validated 1,810 catalog entries / four dashboard matches; EPSS supplied 3,199 matches via validated cross-run cache reuse with original timestamps. Mode normal; complete_coverage and fresh_coverage true. Partial/skip semantics are regression-tested, not inferred from this all-success production run.

Published HTML has the approved navigation order, and deployed JavaScript includes news filtering. Actual artifact listing contained only index/assets/public data; no internal caches or environment files. No credential disclosure observed; no exhaustive secret attestation is claimed. Static inspection does not verify responsive/accessibility behavior. No manual production dispatch, live AI test or new scheduled-briefing verification occurred. The historical INTERIM_SECURITY_AUDIT.md is unchanged.

After production verification, main was fast-forwarded and `codex/phase-6.3-vulnerability-intelligence` created. Implemented: optional bounded public GitHub-reviewed advisory metadata after all core collectors; exact CVE associations and separate package/range/severity/provenance; narrow trusted NVD reference extraction; verified Exploit-DB, OSV, GitHub, CVE.org and NVD navigation; accessible source disclosure and additional reference details in the shared CVE table. Search links and NVD-listed links are explicitly distinct from publisher metadata/current health. Withdrawn GitHub metadata is historical, and NVD-rejected records suppress new associations. New metadata never enters AI context or changes core risk metrics/recommendations.

[Provider review](VULNERABILITY_SOURCE_REVIEW.md) records official endpoints, actual small probes, attribution/licences and deferrals. Exploit-DB's official CSV header/size are verified, but metadata republication/licence obligations remain a prerequisite; no CSV mirror, payload or exploitation capability was added. OSV remains search/NVD-links only because universal licence and a bounded dashboard-wide CVE/alias lookup contract are not established. Vendor destinations are limited to exact same-CVE MSRC/Red Hat URLs with NVD Vendor Advisory tagging, never arbitrary discovered endpoints. No additional production privilege, dependency, workflow schedule/timeout, secret or infrastructure was introduced.

Final local **Python 3.13.14**: pip check passed; **450 deterministic tests in 2.313s**, **449 regular passes** (initial local run: 449 tests in 1.253s), **one original unchanged expected failure**, zero unexpected failures/errors. **66 new Python tests** retain all 384 existing tests' intended coverage. Three existing orchestration fixtures only gained a mock of the new optional collector; their assertions remain. JavaScript syntax passed; **20 freshness + 10 security + 38 news + 62 new reference cases = 130 cases** passed. Existing DOM fixtures load the additional script without removing assertions. Source-menu mouse/keyboard/focus/Escape/outside-close logic, malformed metadata, safe rendering and URL construction are tested offline. Manual responsive, real keyboard/screen-reader/browser and live optional-provider production verification remain pending. Implementation `c3be3f03aadcfaf19cc226bcb8fbb6f81d80b897` was pushed and [PR #15](https://github.com/DreisterMeister/3st-cyberintel/pull/15) opened against main. Actual [Python 3.12 CI run 46890143621](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46890143621) succeeded on that exact head: CPython **3.12.16**, pip check passed, **449 tests in 0.531s**, **448 regular passes / one unchanged expected failure / zero unexpected failures or errors**. All Python, JavaScript/TypeScript, Actions and aggregate [CodeQL checks](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46890136329) succeeded; the aggregate check reports no new alerts in changed code. This is not absence-of-vulnerabilities proof. Documentation follow-ups require their own exact-head checks, recorded in the PR; local verification is separate evidence. The final review additionally rejects a missing `withdrawn_at` field instead of assuming an active advisory; its new regression raises the suite from the CI-verified implementation baseline of 449 to the final 450 tests, requiring fresh exact-head CI. No new PR merge is authorized; Phase 6.4 remains a future architecture evaluation, and scanner/OCR/OSINT/utilities requirements are preserved.

### Phase 6.1–6.2 — historical implementation and integration evidence

[PR #13](https://github.com/DreisterMeister/3st-cyberintel/pull/13) was merged with explicit conditional owner authorization after verifying exact reviewed head `cd462e99083d0b3c1f84728549d5f03cb18bdc79`, main target, complete diff, clean mergeability and all five successful current-head Python 3.12/CodeQL checks. Merge: `cb26243a8e7dc49914d8cbb45ae349c350b13b17`. Original expected-failure assertion, dependencies and workflows were unchanged. Current-head pre-merge CI run 46878897031 executed 328 tests in 0.354s; CodeQL run 46878888404 succeeded.

Automatic [production run 46880011291](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46880011291) succeeded in build and Pages deploy. The log confirms hash-required installation, pip check and **328 Python 3.12 tests in 0.268s**, `OK (expected failures=1)`. Actual collection ran 12:20:23.049–12:20:41.450 UTC, about **18.4 seconds**. RSS: 45 articles / 3 fresh feeds; NVD: 3,953 published CVEs; KEV: 1,810 validated catalog records / four matches; EPSS: 3,199 matches. Published mode normal, all sources available. RSS/NVD collector cache restored from run 46867761458 and saved under run 46880011291; EPSS restored the prior content-addressed dataset and reused original validation `2026-12-02T11:47:51.724914+01:00`, source date `2026-12-01T12:00:22Z`, source age 87,619 seconds. Tar listing contained only index/assets/public data, excluding internal caches/environments. No observed credential disclosure; this is not an exhaustive artifact/secret attestation. No manual production dispatch occurred.

SEC-001's RSS/NVD bounded streaming, identity/no-redirect handling and atomic cache writes are therefore production-compatible with the existing legitimate providers. SEC-002's provider-output/credential-echo/logging fixes remain covered by deterministic production tests; no live AI request was run to verify them. Scheduled briefing execution, current daily cache reuse and responsive rendering remain unverified. [INTERIM_SECURITY_AUDIT.md](INTERIM_SECURITY_AUDIT.md) is preserved unchanged as the historical pre-merge report; current status here supersedes its then-pending integration statements.

After successful integration, main was fast-forwarded and `codex/phase-6.1-6.2-news-expansion` created. Phase 6.1 implements independent bounded 48-hour per-feed LKG, honest partial coverage, chronological exact-URL aggregation and RSS child deadlines/reserved downstream budget. Phase 6.2 adds **heise security**, verified through its official linked Atom endpoint and revocable RSS website permission, with titles/attribution/links only and no images. BACS and seven other candidates remain disabled with explicit provider/permission gates in [NEWS_SOURCE_REVIEW.md](NEWS_SOURCE_REVIEW.md). AI remains limited to the three original internally identified sources before selection/context, including legacy/spoof rejection. Existing CVE context and deterministic recommendations remain unchanged.

Navigation follows the approved order; Cyber News offers source/language filters, chronological sort, counts, bounded pagination and source freshness/availability. Source Status exposes independent feed state. No dependencies, workflows, permissions, schedules, infrastructure, school settings or historical audit report changed. All approved future roadmap requirements remain; Phase 6.3 is the next vulnerability-intelligence package. The new feature requires owner review and is **not authorized for merge**.

Actual local Python **3.13.14**: pip check passed; **383 tests in 2.154s**, **382 regular passes** (initial run; final additional duplicate-isolation regression recorded below), the one unchanged expected failure, no unexpected failures/errors. **56 new Python tests** retain all 328 baseline tests' intended coverage. The five aggregation tests now assert the expressly authorized independent-source behavior instead of all-or-nothing rejection; transport/security assertions and the original expected failure remain. JavaScript syntax and **20 freshness + 10 security + 38 new news cases = 68 cases** passed. Mocked transport, temporary cache directories, synthetic records and controlled clocks were used. Live activity was limited to authorized read-only provider metadata probes; no full local collector pipeline, AI laboratory or PC/browser control. An additional cross-source duplicate regression raises the final suite to **384 tests** (383 regular passes / one expected failure), and passed locally in **1.262s** with no unexpected failures/errors. Implementation commit `17ac2d23f4b344440a53e7539896a7ca135c7e0a` was pushed and [PR #14](https://github.com/DreisterMeister/3st-cyberintel/pull/14) opened against main. Actual [Python 3.12 CI run 46883504172](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46883504172) succeeded on that exact head: CPython **3.12.16**, pip check passed, **384 tests in 0.680s**, **383 regular passes / one unchanged expected failure / zero unexpected failures or errors**. Python, JavaScript/TypeScript, Actions and aggregate [CodeQL checks](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46883495866) all succeeded. PR is open and cleanly mergeable, not merged. Subsequent documentation revisions require their own exact-head checks; final current-head results are recorded in the PR. The new feed/cache/frontend feature remains unverified in production until a separately authorized merge. Local results and PR tests do not establish live AI, scheduled-briefing, responsive or accessibility behavior.

### Phase 5.7 — historical audit evidence

Authorized [PR #12](https://github.com/DreisterMeister/3st-cyberintel/pull/12) merged after exact reviewed head `151d6562af715f967cb1b25cbcf5a84bf4a92e07`/main, complete six-file diff, official Requests 2.34.2 hashes, unchanged transitive pins, clean mergeability and all successful Python 3.12/CodeQL checks. Merge commit: `b0bdba45b79aa63f3e2605e0508188d328428848`.

Actual automatic [production run 46867761458](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46867761458) succeeded: CPython 3.12.16, hash-required Requests 2.34.2 install, pip check, 290 tests in 0.262s (289 passes / one expected failure), source collection and Pages deploy. Collection took about **18.1 seconds** (11:05:56.441–11:06:14.546 UTC), with RSS 45 articles / 3/3 feeds, NVD 3,936 published CVEs, KEV 1,810 validated catalog records / four matches, EPSS 3,245 matches, all sources available and normal mode. Actual Pages tar listing excluded internal caches/environments.

**EPSS cross-run reuse now verified:** the prior run's content-addressed cache restored successfully; public status cached/cache_used=true/refresh_failed=false, original validation `2026-12-02T11:47:51.724914+01:00` and source date `2026-12-01T12:00:22Z` preserved, actual source age increased to 83,152 seconds. Re-saving the unchanged immutable key emitted a reservation warning; no replacement/new snapshot was claimed. GitHub subsequently confirmed Dependabot alert #1 **fixed**, fixed_at `2026-12-02T11:19:32Z`, without manual closure/dismissal.

Local main was synchronized without rewriting history and branch `codex/phase-5.7-interim-security-audit` created. Owner-approved uncommitted roadmap/architecture additions were backed up and carried to the audit branch; all future requirements remain documentation only. [INTERIM_SECURITY_AUDIT.md](INTERIM_SECURITY_AUDIT.md) records the complete assessment and evidence. Focused remediations add bounded RSS/NVD/AI response reads and RSS/NVD JSON cache I/O, identity-encoding/redirect policy, strict duplicate/non-finite/schema cache checks, unique atomic cache writes, constrained provider metadata/logging, exact credential-echo rejection and reliable AI response cleanup. No application tools or provider-controlled endpoints were introduced; dependencies, workflows, permissions, schedules, branch settings and production persistence remain unchanged.

Actual local Python **3.13.14**: pip check passed; **328 tests in 1.367s**, **327 regular passes**, **one preserved expected failure**, zero unexpected failures/errors. **38 new Python tests**, original 290 security coverage retained; fixture adaptation to streams did not remove assertions. JavaScript syntax passed; **20 existing freshness + 10 new security cases = 30** successful cases. No live AI tests/collectors/attacks, browser/PC control, new interpreter/tool installation or device-policy changes. Actual [PR #13](https://github.com/DreisterMeister/3st-cyberintel/pull/13), feature head `782c5db9b286a8613bc0aaa745a38a7924868091`, passed [Python 3.12 CI run 46878578024](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46878578024): CPython 3.12.16, pip check successful, 328 tests in 0.434s, 327 regular passes / one preserved expected failure / zero unexpected failures/errors. All Python/JavaScript/Actions and aggregate [CodeQL checks](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46878575363) succeeded on that exact head. Documentation follow-ups require their own current-head checks; PR #13 remains unmerged. Audit remediation production verification remains pending owner-approved merge; PR #12 deployment evidence does not verify the new code.

AI-001 remains open with its unchanged unsafe-advice assertion/decorator; no defensible general semantic filter was claimed. AI-002/003 and EX-001 remain open; synthetic cases do not close indirect-injection risk. Effective main rules prevent deletion/force-push but do not require PR reviews/checks. Historical briefing run 46825424956 proves a manual bot persistence push; current scheduled briefing/cache execution and responsive browser behavior remain unverified. Runtime build-tool integrity and multi-file snapshot consistency remain open. **Conditional Go** for isolated, reviewed Phase 6.0 development after audit acceptance; affected new features have explicit prerequisite gates. No new source/scanner/OCR/utility/backend implementation occurred. Historical verification snapshots below retain their original context.

### SEC-DEP — historical integration and dependency remediation

Owner-authorized [PR #11](https://github.com/DreisterMeister/3st-cyberintel/pull/11) was merged after exact-head `78dc27fdabcbc77073d35b1bd2f8a4780e3e7e44`/main verification, complete diff review, successful Python 3.12 CI and all CodeQL checks, and clean mergeability. Merge SHA: `a491488c16a5520b604f949b4131511532bedb0d`. The final feature-head CI ran 290 tests in 0.328s with one expected failure. The cache review confirmed bounded schema-1 gzip loading, full validation, atomic replacement, source-date/downgrade checks, arbitrary-ID lookup and shared-budget integration. Production permissions and schedules were unchanged. Queue review confirmed `queue: max`, no in-flight cancellation, 10-minute collection jobs / five-minute deploy job and no current Pages reviewer/wait-timer gate. Queue saturation, runner outages, rollout overlap and dispatch-order limitations remain operational risks; no absolute queue-wait guarantee is claimed.

Actual automatic [production run 46864704781](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46864704781) succeeded with both build and Pages deployment. Collection ran 10:47:33.536–10:47:51.835 UTC on 2026-12-02 (about **18.3 seconds**, within 240 seconds). Logs and public metadata showed RSS 3/3 feeds / 45 articles, NVD 3,936 published CVEs, validated KEV catalog of 1,810 records / four dashboard matches and 3,245 EPSS matches. All four sources available, collection mode normal. Existing RSS/NVD cache restored/saved. EPSS restore reported a cold miss; the validated envelope was created and saved under `cyberintel-epss-v1-b5220b7edee0a49786fc46ab4f36307d7bc78b7be8ab46e419c7b3c66df182ca`.

Published EPSS details: source date `2026-12-01T12:00:22Z`, source age **82,049 seconds**, `status=fresh`, `cache_used=false`, `refresh_failed=false`, last validation `2026-12-02T11:47:51.724914+01:00`. Publication marker: `2026-12-02T11:47:51.768765+01:00`. The actual tar creation listing contained 12 entries restricted to index/assets/data, with no `.epss-cache`, `.collector-cache`, `dataset.bin` or environment files. This proves cold-cache creation/persistence and deployment, **not cross-run reuse**. No subsequent production execution was available at inspection; reuse remains pending. Scheduled daily briefing cache execution and responsive rendering remain unverified. No production workflow was manually dispatched.

Local main was fast-forwarded and branch `codex/sec-dep-requests-remediation` created. **Requests alone changes from 2.32.5 to 2.34.2** in requirements.in and requirements.txt; all other dependency versions/hashes and application/tests/workflows remain unchanged. Official PyPI and upstream releases confirm 2.34.2 (2026-05-14), stable/non-yanked, Python >=3.10, supporting both 3.12 and 3.13. DEP-001 is patched from 2.33.0. Release-note/call-site review found no required application correction: public GET/POST/streaming, timeout, exception and close interfaces remain compatible; existing TLS/redirect/retry/budget/resource controls are untouched. No direct `extract_zipped_paths` application usage was found. Installed 2.34.2 source uses non-deterministic `tempfile.mkstemp`.

The Requests block was prepared from both official [PyPI release digests](https://pypi.org/pypi/requests/2.34.2/json), then regenerated using the explicitly authorized, unchanged [Generate Python Dependency Lockfile run 46865296110](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46865296110), on dependency feature commit `8e8378650cd626686e74979587de73a35234c795`. This non-production workflow has contents:read, pinned Actions, no persisted checkout credentials, no secrets/collectors/deployment; it uses CPython 3.12.16 and pip-tools 7.6.2, runs pip-compile --generate-hashes, then installs/checks the generated lock in a clean verification environment. It succeeded. The generated artifact matched the prepared lock after Windows/Linux newline normalization; the original LF artifact was adopted byte-for-byte. Canonical lock SHA-256: `503f96368fae92ea975bee7a556aeebf8334a489696453859e3e2c13932ffc18`. Wheel and sdist digests remain pinned; no invented hashes, unofficial mirrors, TLS bypasses or unrelated upgrades.

Actual local installation used only the approved `.venv` command `python -m pip install --require-hashes -r requirements.txt` with official PyPI and certificate verification. Installed runtime packages: certifi 2026.11.20, charset-normalizer 3.5.3, feedparser 6.0.11, idna 3.20, **requests 2.34.2**, sgmllib3k 1.0.0, urllib3 2.8.0. Pip itself remains 26.1.2; no system/local tooling installed. `pip check` passed. Python **3.13.14: 290 tests in 1.253s**, **289 regular passes**, one preserved expected failure (`test_unsafe_qualitative_recommendation`), zero unexpected failures/errors/import failures. JavaScript syntax and all **20 regression cases** passed. No new tests were necessary; existing behavior/assertions remain unchanged. These local results are separate from actual dependency-branch PR CI. [PR #12](https://github.com/DreisterMeister/3st-cyberintel/pull/12), head `b8d406865d4bc9c38790f3cb9d74b5177fa4d923`, passed [Python 3.12 CI run 46866135133](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46866135133): CPython 3.12.16, Requests 2.34.2 plus unchanged transitive versions installed successfully, pip check passed, **290 tests in 0.339s**, 289 regular passes / one expected failure / zero unexpected failures/errors. [CodeQL run 46866131766](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46866131766) passed Python, JavaScript/TypeScript, Actions and the aggregate check on that exact head. Documentation follow-ups require their own current-head checks. PR #12 remains open and unmerged. No local live collectors or live AI tests executed.

Dependabot alert #1 remains **open**, fixed_at null, on main's Requests 2.32.5. No alert was dismissed/closed. Official PyPI metadata lists no vulnerabilities for 2.34.2 and the GitHub reviewed-advisory query for requests@2.34.2 returned zero applicable entries at inspection; this is not proof of complete dependency security. DEP-001 cannot be closed until this separate remediation PR is owner-approved/merged and GitHub confirms its state. The new PR is authorized for commit/push/CI inspection, **not merge**. AI-001/002/003 and EX-001 remain open; Phase 5.7 will review these and cache/concurrency/build-tool supply-chain residuals. No Phase 6.0 feature work is included. Historical sections below retain their original verification context and then-pending statuses.

### Phase 5.6 — historical implementation and integration evidence

Owner-authorized [PR #10](https://github.com/DreisterMeister/3st-cyberintel/pull/10) was merged after verifying exact head `f5bf4aed98a73a6256c13aa5b817cfc58314620f`, complete diff, target main, successful Python 3.12 CI and all CodeQL checks. Merge SHA: `0a5c0ea00f10ae77d5f34ad93f1ebcd77577b7f5`. Historical head CI: CPython 3.12.16, 260 tests in 0.194s, `OK (expected failures=1)`.

The automatic [production run 46861113023](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46861113023) succeeded, including cache restore/save and both build/deploy jobs. Actual collection ran from 10:26:16 to 10:27:32 UTC on 2026-12-02 (about 76 seconds, within the cooperative 240-second budget). Actual logs/public metadata: 45 RSS articles from 3/3 feeds, 3,936 published CVEs, four KEV matches and 3,245 EPSS matches. All four sources were true/fresh, collection mode normal. Public metadata included attempt/success/availability/cache-use/age fields and publication marker `2026-12-02T11:27:32.409636+01:00`; deployed JavaScript contained `sourceStates()`. No local live collector or manual workflow dispatch occurred. Responsive rendering and the actual scheduled daily briefing cache path remain unverified.

After fast-forwarding main, implementation continued on `codex/phase-5.6-epss-persistent-cache`: separate bounded full-gzip EPSS envelope, complete reload validation, arbitrary-CVE matches, six-hour refresh / 48-hour source-date expiry, atomic Last-Known-Good persistence, strict future/downgrade rejection, shared budget checks, explicit intentional-cache/fallback metadata and safe frontend display. Production workflows use separate EPSS cache keys and shared concurrency; RSS/NVD cache format and tests are unchanged. See ARCHITECTURE.md for format, memory and cross-run consistency limits.

Actual local Python 3.13.14 verification: `pip check` successful; **290 tests in 0.805s**, **289 regular passes**, one preserved expected failure (`test_unsafe_qualitative_recommendation`), zero unexpected failures/errors. **30 new Python tests** retain all 260 existing tests. JavaScript syntax and **20 frontend cases** pass (**14 new**). Tests use mocked transport, controlled clocks and temporary directories; no dependency/interpreter/tool installation or system setting changes. The new Phase 5.6 PR is authorized for commit/push/CI inspection only, **not merge**. Feature commit `a5964b800f025653aefe01ef375c8cc8eed57a06` was pushed and [PR #11](https://github.com/DreisterMeister/3st-cyberintel/pull/11) opened against main. Actual [CI run 46863053767](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46863053767) succeeded with CPython 3.12.16: pip check passed; **290 tests in 0.321s**, `OK (expected failures=1)`, 289 regular passes, zero unexpected failures/errors. The expected failure is visible in the job log. Python, JavaScript/TypeScript and Actions [CodeQL analyses](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46863048400) and the aggregate check all succeeded on that exact head. A documentation follow-up `fe4f19c2b0262caa4f13f9bf02f1d98b454dd397` also passed [CI run 46863351390](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46863351390), CPython 3.12.16, 290 tests in 0.382s, `OK (expected failures=1)`, pip check successful, plus all CodeQL checks. Final boundary review additionally normalizes timezone conversion overflow at Python datetime extremes into rejected input, covered by existing timestamp subcases. PR #11 remains open and unmerged; every subsequent revision requires current-head checks. Phase 5.6 production cache/runtime/storage measurements remain pending owner merge approval and deployment.

AI-001, AI-002, AI-003, daily briefing persistence exception EX-001, DEP-001 and cache/concurrency limitations remain open. Final workflow review selected documented `queue: max` on the shared production group to avoid default pending-run replacement, retaining at most 100 waiting runs without changing schedules or permissions. Requests 2.32.5 is unchanged; separate remediation to >=2.33.0 before Phase 6.0, followed by Phase 5.7 audit. Sections below preserve historical verification snapshots and their then-pending statuses; this section supersedes those as current integration status.

### Phase 5.5b.4 / 5.5c — historical implementation evidence

PR #9 was merged after rechecking exact reviewed head `59ca2db15b2fea98a6fe3c7d689e792e2a7c79bd`, all successful Python 3.12/CodeQL checks, complete nine-file scope and conflict-free status. Merge commit: `a461e86ee0feb2c65b7632d4deadc14ac1324ab7`.

The automatic [production run](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46857927954) succeeded, including cache restore/save, build and Pages deployment. Actual collection logs: RSS 3/3 sources, 45 articles; NVD three pages, 4,119 source records / 3,929 published CVEs; four KEV matches; EPSS scores for 3,284 CVEs. Published `https://intel.3st.ch/data/metadata.json` confirmed normal mode, all four sources true/fresh and matching counts. No workflow was manually dispatched and no live collector was run locally.

Local main was fast-forwarded; branch `codex/phase-5.5b.4-5.5c-collector-resilience` contains the new work. Added a 240-second monotonic cooperative deadline, request/retry/delay/stream checks, recognised exhaustion with cache fallback, strict cached-CVE seven-day publication filtering on copies, source attempt/availability/cache-use metadata, source freshness UI and main-only daily briefing cache restore/save. No new permissions, schedules, dependencies or AI-generation deadline.

The owner separately authorised controlling the existing cache-test publication clock: the 2099 synthetic fixtures remain unchanged, as do all assertions. Their frozen UTC clock now makes the intended publication window deterministic. No test was weakened.

Actual local Python 3.13.14 verification: pip check successful; **260 tests in 0.500s**, `OK (expected failures=1)`: 259 regular passes, one preserved expected failure, zero unexpected failures/errors. **25 new Python tests** (17 budget/resilience, eight publication-window tests); all existing 235 retain their expected behaviour. JavaScript syntax check and six separate frontend metadata cases passed using the existing Node runtime. Responsive/visual manual checks and cooperative-deadline limitations are documented in ARCHITECTURE.md.

Python 3.12 CI and CodeQL for the new feature PR are pending its push at this documentation revision. The new PR is not authorised for merge or production verification. Only PR #9 integration is production-verified. AI-001/002/003 and DEP-001 remain open. Requests remediation is scheduled as a separate PR before Phase 6.0; the next data feature is Phase 5.6 EPSS Caching. No hard process deadline, transactional publication or complete upstream population coverage is claimed.

Python 3.12 is the CI/backend target. The application is a batch collection and briefing pipeline with a static GitHub Pages frontend. `main.py` reports version 0.1.0. The owner confirms phases 5.5a, 5.5b.1, 5.5b.2 and 5.5b.3.1 complete; these are owner-provided acceptance statuses. KEV/EPSS hardening is implemented on the new feature branch; its integration and production verification remain pending. Next planned follow-up is 5.5b.4 Integration and Runtime Budget.

DEV-01 added AGENTS.md and four linked project documents. DEV-02 finalized their review corrections and local development setup. DEV-03 added dedicated Pull Request CI and the branch/review process. DEV-04 committed/pushed the seven-file onboarding change and created PR #8. DEV-05 merged that explicitly authorised PR after verification and began isolated collector hardening. Existing workflows, requirements, frontend and AI implementation remain unchanged.

## Latest implementation and verification — DEV-05 / Phase 5.5b.3

Onboarding [PR #8](https://github.com/DreisterMeister/3st-cyberintel/pull/8) was verified against reviewed head `ee623b400cd748431d263ffb7f7ff211a456572e`: exactly the seven authorised files, target main, no conflicts, all five reported Python/CodeQL checks successful. The owner explicitly authorised this merge only. Merge commit: `5d260ec2f636198ab7a6f011b778494b1d102560`.

Actual onboarding PR CI used CPython 3.12.16: 172 tests in 0.103s, `OK (expected failures=1)`, pip check successful. All CodeQL checks succeeded. The merge-triggered [production workflow](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46851141593) completed successfully; both build and deploy jobs succeeded. No production workflow was manually dispatched. This verifies onboarding deployment, not deployment of the new collector code.

Local main was synchronised by fast-forward only. Feature branch `codex/phase-5.5b.3-kev-epss-hardening` starts from the merge commit. Implemented 5.5b.3.2 and 5.5b.3.3 with unchanged public return/enrichment structures:

- KEV: shared retries, reliable response cleanup, no redirects, timeout `(5, 20)`, bounded 8 MiB JSON, unique JSON keys, required metadata and exact positive record count, every CVE/text/date field validated before membership assignment.
- EPSS: shared retries, timeout `(5, 30)`, one same-origin HTTPS file redirect, reliable cleanup and streamed bounded download. Validate gzip through EOF, all observed CSV rows/duplicates/finite probabilities, and available model/date metadata. Limits: 32 MiB compressed, 64 MiB expanded, 4 KiB per line, 2,000,000 records. Missing requested scores remain unknown. Full publisher population coverage cannot be proven from the documented CSV contract.
- Integration regressions verify malformed KEV does not yield negative membership/counts and malformed/truncated EPSS clears scores with source unavailable/degraded metadata. Primary RSS/NVD Last-Known-Good behaviour is unchanged.
- Requests advisory investigation: installed/locked 2.32.5 is affected by GHSA-gc5v-m9x4-r6x2 / CVE-2026-25645. No direct vulnerable utility call was found; ordinary HTTP usage is not affected according to the maintainer. Alert stays open; schedule a separately approved update to >= 2.33.0. See SECURITY_FINDINGS.md.

Actual local Python 3.13.14 verification after final timeout/redirect settings:

```text
No broken requirements found.
requests 2.32.5
Ran 235 tests in 0.455s
OK (expected failures=1)
```

**63 new tests:** 22 KEV collector tests, 37 EPSS collector tests and four orchestration integration tests. Total: 234 regular passes, one preserved expected failure, zero unexpected failures/errors. Existing 172 tests retain their prior expected behaviour; no existing tests were edited. Tests use mocked transport and synthetic fixtures. No live production collector or AI laboratory was executed locally, no dependency was changed and no new interpreter/tool was installed. Code/CLI/API only; no PC/browser control used in DEV-05.

Feature commit `564ce7cbfd3cab580c2437d2324b3c69a75218e2` was pushed and [PR #9](https://github.com/DreisterMeister/3st-cyberintel/pull/9) created against main. Its [Pull Request CI run](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46852810881) succeeded using CPython 3.12.16: pip check successful, **235 tests in 0.191s**, `OK (expected failures=1)`. The expected failure was confirmed in the actual job log. All CodeQL language checks (Python, JavaScript/TypeScript, Actions) and the aggregate check succeeded; the aggregate reported no new alerts in changed code. These results are tied to the feature commit; a documentation-only follow-up must still receive its own current-head checks.

PR #9 was open, unmerged and conflict-free at verification. No new collector production verification is claimed and its merge is not authorised. Global runtime budget remains 5.5b.4, detailed freshness 5.5c, persistent EPSS caching 5.6; AI-001 through AI-003 remain open. See ARCHITECTURE.md for limits and non-deadline runtime estimates.

## Historical implementation and verification — DEV-03

Implemented `.github/workflows/pull-request-ci.yml`, named `Pull Request CI`, with PRs targeting main and manual dispatch. Stable job/check name: `Python 3.12 deterministic tests` (job ID `deterministic-tests`). Runner: ubuntu-latest; Python: 3.12; timeout: five minutes. Workflow permissions are exactly `contents: read`; checkout credentials are not persisted. The checkout and setup-python commit SHAs are reused from the existing production/test workflows. Dependencies are installed with `--require-hashes`, followed by `pip check` and the complete deterministic suite.

The concurrency group includes event name and PR number (ref fallback for dispatch), with superseded runs cancelled. No untrusted metadata is interpolated into shell commands. No production secrets, write/Pages/OIDC grants, collectors, live API tests, production caches or deployment operations are configured. No existing workflow, application, tests, requirements or version labels were modified.

Actual local verification using the existing Python 3.13.14 `.venv` on 2026-12-02:

```text
No broken requirements found.
Ran 172 tests in 0.419s
OK (expected failures=1)
```

171 regular passes, one preserved expected failure, no unexpected failures and no errors. No dependency installation was needed in DEV-03. Python 3.13 remains the permanent supported local environment; Python 3.12 CI remains authoritative for production compatibility.

The new workflow received static inspection for YAML indentation/mapping/list/scalar syntax, trigger safety, permissions, exact 40-character SHA reuse, checkout credentials, concurrency and fixed commands. No additional YAML validation tool was installed; no parser or GitHub Actions execution result is claimed. GitHub's workflow validation and the first actual Python 3.12 run remain pending the authorised feature-branch push/PR. Static review and local tests do not replace that run.

The accumulated onboarding review covers `.gitignore`, AGENTS.md, four project documents and the new PR CI workflow. Existing tracked application/test/dependency/workflow files remain unchanged apart from the authorised `.gitignore` additions. No generated environment/cache files, machine-specific paths or credentials are included in the delivery inventory. No commit, push, PR creation, merge, branch protection change, production workflow dispatch or deployment has been performed.

Owner-only branch protection recommendations and the conflict with daily briefing direct-main persistence are documented in ARCHITECTURE.md and SECURITY_FINDINGS.md for Phase 5.7. AI-001, AI-002 and AI-003 remain unresolved. The absence of local Python 3.12 is not a development blocker; the new PR workflow's actual Python 3.12 result remains required before merge approval.

## Historical local verification — DEV-02

On 2026-12-02, interpreter discovery still found no usable Python 3.12: `py -0p` and `py -3.12 --version` were unavailable; PATH exposed Store Python aliases, and inspected Python registry/install locations identified only Python 3.13. This is a targeted investigation, not a full-disk inventory.

A new repository-local `.venv` was created with `python -m venv .venv`, using **Python 3.13.14**. WindowsApps process execution required an approved run outside the sandbox. No system Python installation, Windows settings or system site-packages were changed. The owner explicitly approved installing the existing locked dependencies into `.venv`.

```powershell
# From the repository root, after owner approval:
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Installation succeeded with hash verification unchanged: certifi 2026.11.20, charset-normalizer 3.5.3, feedparser 6.0.11, idna 3.20, requests 2.32.5, sgmllib3k 1.0.0 and urllib3 2.8.0. The locked `sgmllib3k` source archive required a local wheel build; pip automatically used a temporary isolated build-dependency environment. The requirements lock covers runtime distributions, not that temporary build tooling. No additional runtime packages were requested and no lockfile was regenerated. Retain this build-tooling limitation for the Phase 5.7 supply-chain review.

Actual results:

```text
Python 3.13.14
No broken requirements found.
Ran 172 tests in 0.432s
OK (expected failures=1)
```

This is 171 regular passes, one preserved expected failure (`test_unsafe_qualitative_recommendation`), zero unexpected failures and zero errors. No application code or tests were changed. No live AI laboratory, production collector or external API diagnostic was executed.

At execution time this was labelled provisional local verification. The owner subsequently approved Python 3.13.14 as the permanent supported local interpreter. The result remains a valid local baseline; it does not establish Python 3.12 compatibility. Authoritative production compatibility verification belongs in Python 3.12 CI, not on this managed laptop. The earlier CI baseline below remains separate evidence.

## Historical CI and DEV-01 evidence

The owner confirms this previous GitHub Actions baseline:

```text
Ran 172 tests in 0.125s
OK (expected failures=1)
```

This represents 171 passing tests and one expected failure. It is owner-confirmed CI evidence, not a locally reproduced result or a CI run independently retrieved by DEV-01. Static source inspection counted 172 `test_` methods and found the expected-failure marker on `test_unsafe_qualitative_recommendation`; counting methods is not execution.

Initial local command `python -m unittest discover -s tests -v` could not start a Python interpreter. In the sandbox, WindowsApps execution was inaccessible; the same command outside the sandbox reported that Python was not found and suggested Microsoft Store installation. No tests ran in that attempt.

Initial environment investigation:

| Check | Observed result |
| --- | --- |
| `py -0p` | `py` was not recognised. |
| `py -3.12 --version` | `py` was not recognised. |
| `Get-Command python -All` | Only the per-user WindowsApps alias. |
| `Get-Command py -All` | No command found. |
| PATH via `where.exe` | WindowsApps `python.exe` / `python3.exe` aliases only; no `py`. |
| Repository-local environments | Recursive search found no `pyvenv.cfg` or `python.exe`, including hidden files. |
| Conventional install locations | No installation returned in the initially inspected Local Programs/Python or Program Files/Python locations. This is not a full-disk inventory. |

During DEV-01 the owner independently installed Python. A subsequent `python --version` outside the sandbox returned **Python 3.13.14**. The per-user Python registry identified the Microsoft Store Python 3.13 installation. The launcher checks still failed, and Python 3.12 was not found. No software or dependencies were installed by the agent during DEV-01.

The actual local command `python -m unittest discover -s tests -v`, executed with Python 3.13.14, returned:

```text
Ran 83 tests in 0.011s
FAILED (errors=6, expected failures=1)
```

At that time, six test modules failed to import because `requests` was not installed: `test_api_retry`, `test_collector_resilience`, `test_collector_retry`, `test_fallback`, `test_news_collector` and `test_nvd_collector`. The 83 reported entries include those loader errors; it was not a complete 172-test run. Remaining discovered tests produced 76 passes and the preserved expected failure. No dependency installation was attempted during DEV-01. DEV-02 resolved the local missing-dependency blocker in `.venv`; Python 3.12 was not locally verified; under the permanent policy it is verified in CI.

## Completed documentation review and Git hygiene

DEV-02 removed personal usernames, absolute local paths and machine-specific installation paths from public documentation. Instructions now use repository-relative paths. AGENTS.md contains persistent engineering rules and links to this status document for the evolving verified baseline rather than hardcoding a permanent test count. Completed DEV-01 history remains here.

All five documents retain the approved architecture, roadmap, unresolved AI findings and architectural risks. The daily briefing bot's intentional persistence is clearly distinguished from its unverified downstream deployment trigger. No application version labels were changed.

The existing `.gitignore` rules were preserved. Explicit rules now cover `.venv/`, `.collector-cache/` and `*.pyc`; `__pycache__/` was already covered. `.env` and `.envrc` remain ignored, and `.env.*` variants are ignored with explicit exceptions for `.env.example`, `.env.sample` and `.env.template`. No such templates are currently tracked. Templates must contain placeholders only, never secrets.

Ignore checks confirmed environment/cache/bytecode/secret-file exclusion and template visibility. The tracked-file inventory showed no unexpected credential files, virtual environments or generated caches by filename/path; this is not a forensic secret scan. The index is empty, and no commit was created. Generated `.venv` and bytecode remain ignored. DEV-02 diff/status review covered `.gitignore` and the five onboarding documents; DEV-03 additionally includes the new PR CI workflow.

## Supported local environment

The owner permanently approved Windows/Python 3.13.14 with the existing `.venv` for local development on the school-managed laptop. Python 3.12 installation is not permitted on this device. Do not install another interpreter, bypass administrative restrictions, modify system settings or circumvent school device management. Missing local Python 3.12 is not a development blocker.

Pull Request CI and production workflows use Python 3.12 as the authoritative compatibility target. The PR CI workflow was implemented in DEV-03 and successfully executed for onboarding PR #8. Each new feature revision requires its own checks. All new application code must support Python 3.12; Python 3.13-exclusive syntax and APIs are prohibited. Local Python 3.13 test results establish local behaviour, not Python 3.12 compatibility. Verify the latter through actual Python 3.12 CI results.

Use the existing environment from the repository root:

```powershell
.\.venv\Scripts\python.exe --version
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Request approval before dependency installation; retain `--require-hashes` and the approved lockfile. Do not replace the existing environment with another interpreter. The previous advice to install Python 3.12 locally is superseded by this permanent policy; historical command outcomes above are preserved.

## Documentation inconsistencies and limits

- README contains only a short project description; it did not document architecture, roadmap or security findings. It remains unchanged; AGENTS.md links the new documents.
- Backend `VERSION` and checked-in metadata say 0.1.0, HTML footer says 0.2.0, and asset cache query strings say 0.2.1. These are inconsistent labels, not evidence of separate releases. No version was changed.
- Checked-in news/CVE datasets are empty and metadata is a test-mode placeholder with null update time. They are not evidence of current production source availability.
- The roadmap includes future stale-data/source-status work, but an overall two-hour warning and backend source details already exist. Phase 5.5c must extend the actual implementation rather than assume no controls exist.
- Daily briefing direct-main persistence is an owner-confirmed exception, recorded in ARCHITECTURE.md and SECURITY_FINDINGS.md for Phase 5.7 review. Actual token configuration, branch protections and downstream production trigger behaviour were not verified.
- DEV-01 found that `.collector-cache/` was not explicitly ignored. DEV-02 adds the rule while preserving existing rules; do not include local caches in a commit.
- AI-001, AI-002 and AI-003 remain open. Passing tests with one expected failure do not mean these risks are resolved.

## Consolidated onboarding delivery — DEV-01 through DEV-03

Suggested commit:

```text
chore: establish secure development workflow and repository documentation
```

PR title: **Establish secure development workflow and repository onboarding**

PR description:

> Establish persistent agent instructions and architecture, roadmap, status and security documentation. Support local Windows/Python 3.13.14 development while retaining Python 3.12 as the production compatibility target. Add environment/cache/secret-file ignore rules and a dedicated read-only Pull Request CI workflow using pinned Actions, verified dependencies and deterministic tests.
>
> Document the intentional daily briefing persistence exception, unverified downstream trigger and potential branch-protection conflicts for Phase 5.7. Preserve unresolved AI-001, AI-002 and AI-003, including the known expected failure. Existing production workflows, application code, tests and requirements are unchanged.
>
> Validation: local Python 3.13.14, pip check successful; 172 tests in 0.419s, OK (expected failures=1), with 171 regular passes and no errors/unexpected failures. Workflow statically inspected; actual GitHub Actions/Python 3.12 verification is pending this PR and required before merge. No rulesets or branch protection have been enabled.

After explicit owner approval to commit and push, review the files again and use only this allowlist from the repository root:

```powershell
git add -- .gitignore AGENTS.md docs/ARCHITECTURE.md docs/ROADMAP.md docs/PROJECT_STATUS.md docs/SECURITY_FINDINGS.md .github/workflows/pull-request-ci.yml
git diff --cached --check
git diff --cached
git status --short
git commit -m 'chore: establish secure development workflow and repository documentation'
git push -u origin codex/dev-01-repository-onboarding
```

Create a PR in GitHub with base `main` and compare `codex/dev-01-repository-onboarding`, using the title and description above. If an already-installed/authenticated GitHub CLI is available, the equivalent is `gh pr create --base main --head codex/dev-01-repository-onboarding --title 'Establish secure development workflow and repository onboarding' --body-file <prepared-description-file>`; prepare the exact description in a temporary file first. Do not install tooling or create the PR without authorisation.

Wait for `Pull Request CI` / `Python 3.12 deterministic tests` on the latest PR revision, inspect its logs and record the real Python 3.12 result. Resolve any failures without weakening tests or integrity controls. Obtain explicit owner merge approval. The owner then merges and verifies the resulting production workflow/deployment. A feature-branch push alone does not authorise merge or production workflow dispatch.

The branch is ready for owner review and commit/push approval. It is not yet verified by the newly added GitHub CI and is not declared ready to merge.
