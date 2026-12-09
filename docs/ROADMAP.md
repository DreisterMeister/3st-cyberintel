# Roadmap

## Phase 6.4f — engineering closure, no further mutation

Owner closes this deployment engineering phase through Draft PR #40 simplification; merge approval and full managed-runtime/cost/privacy acceptance are separate and not granted. Retire the custom REST executor for normal mutation/deployment; retain Python independent read-only verification/reconciliation. Unnecessary telemetry PATCH recovery is removed and all legacy mutating entry points are disabled. [Closure evidence and limitations](CLOUDFLARE_BOOTSTRAP_RECONCILIATION.md#deployment-phase-closure-without-further-mutations--2026-12-09) retain the failed-bootstrap history, existing namespace and unknown nested telemetry/Agents plus pending account-wide zone/routes and actual observation time. Evaluate exact-version Wrangler in GitHub Actions separately when a real deployment need arises; no installation/workflow/credential or replacement architecture is part of this PR. The operational handoff and older bootstrap/smoke instructions below are historical and must not be executed.

## Phase 6.4f — implemented tooling, owner-local runtime pending

Final local after strict nonsecret journal serialization: **788 Python tests**, one original expected failure; initial 786-test Python 3.12 CI passed, but CodeQL identified a potential whole-object storage path. Corrected-head CI/CodeQL re-verification remains a delivery gate. Historical local counts below precede this correction.

Implemented [staged executable handoff](CLOUDFLARE_REST_DEPLOYMENT_PLAN.md#phase-64f--executable-owner-handoff-2026-12-03): offline plan, GET-only preflight, disabled bootstrap independent of per-fixture receipts, fresh-only four-attempt smoke with conservative reservations/persistent claims, separate read-only schema-discovered measurements and independent cleanup. Local 786 Python (one unchanged expected failure), 955 frontend, 68 Worker, 53 fixture, 31 syntax checks and synthetic report/renderer integration pass. Current-head Python 3.12/CodeQL are PR delivery gates; the new PR is not authorized for merge.

PR #31 exact approved 2febff7 merged as ccb7e97; automatic Pages 47172220270 passed 728 Python 3.12 tests and production-asset checks. Remaining account-wide paid-product/privacy/terms/route evidence and secure owner-local credentials gate bootstrap, without repeating existing Free-plan confirmation. Actual exclusive namespace/resource headroom gates smoke. Delayed/sampled metrics do not prove exact counters, remaining daily quota or maximum CPU; deferred reconciliation and full RT-01–13 remain pending. No agent Cloudflare/live provider/AI operation or production API activation. Preserve all findings, NVD refresh/CPE, unchanged draft PR #19/native OCR, passive OSINT and original AI allowlist/news restrictions; historical pending statements below describe prior phases.

## Phase 9.2 — compact news implementation, review pending

PR #30 approved exact 1a30add integrated as fdfc8d7; automatic Pages run 47166229359 passed 706 Python 3.12 tests/original expected failure and deployed-asset compatibility. [Current news layout/one-pass normalization](NEWS_SOURCE_EXPANSION.md#phase-92--compact-news-and-one-pass-title-references) is implemented, preserving source/rights/AI/resource boundaries and detailed Source Status. Local 728 Python (one original expected failure), 955 frontend, 68 Worker, 52 fixture and 31 syntax checks passed; exact-head Python 3.12/CodeQL are PR delivery gates. New PR is not approved for merge. Actual browser/mobile/disclosure/focus/screen-reader/layout acceptance remains; preserve pending Cloudflare 6.4f, NVD/CPE, native OCR 7.4d/unchanged draft PR #19, passive OSINT, all findings and historical evidence.

## Phase 9.1 — implemented utility output improvements, review pending

[Readable utility results](LOCAL_SECURITY_UTILITIES.md#phase-91--readable-results-and-explicit-output-actions) implement owner feedback: hash size summary/candidate groups/ambiguity, collapsed full JSON and readable/raw copies; checksum metadata/four comparison states; encoder input/output/counts; JWT header/payload/signature/time sections. All original recognition/algorithms/privacy/resource/CSP limits remain. Local 706 Python (one original expected failure), 918 frontend, 68 Worker, 52 fixture and 31 syntax checks passed; exact-head Python 3.12/CodeQL are PR delivery gates. New utility PR is not approved for merge. Desktop/mobile/keyboard/focus/screen-reader/clipboard/file/browser Web Crypto acceptance remains.

PR #29 exact approved head d8db72d integrated as 1e3aa9d; automatic Pages run 47161791168 passed 705 Python 3.12 tests, normal eight-fresh-source collection (~2.67s RSS/~26s collection step), cache persistence and deployed-asset compatibility. [Dated snapshot](NEWS_SOURCE_EXPANSION.md) does not remove four policy-deferred publishers or licence/noncommercial monitoring. **Cloudflare 6.4f remains pending and unimplemented in this task**; preserve NVD refresh/CPE integration, native OCR 7.4d/unchanged draft PR #19, passive OSINT, AI-quality/browser tasks, all original findings and historical evidence.

## Phase 6.9 — implemented news expansion, review pending

PR #28 merged only at owner-approved 2bd74417f60b0b2e4e0b41f3cacc8e2587da4fbc, merge 8fe7fa1; automatic Pages run 47143859013 passed 664 Python 3.12 tests/original expected failure and deployed-asset compatibility. [Phase 6.9 implementation/evidence](NEWS_SOURCE_EXPANSION.md) adds SANS ISC, Cisco Talos, CISA advisories and BSI/CERT-Bund alongside the original four: eight active, four requested sources explicitly disabled pending rights evidence. BACS endpoint/publisher 49 is established; its permission gate, Krebs, Microsoft and Unit 42 must be resolved before later activation. Noncommercial operation is owner-confirmed; monitor revocable terms/attribution and reassess before commercial changes. No automatic AI allowlist expansion.

Implemented independent refresh/conditional HTTP/LKG/status, fair scheduling, actual publication times, 240-record twelve-source capacity, combined category/source/language filters and twelve compact source states. Core/RSS/reserve budgets remain 240/60/180 seconds. Local 705 Python (one original expected failure), 857 frontend, 68 Worker, 52 fixture and 31 syntax checks passed; current-head Python 3.12 CI and CodeQL are delivery gates. New Phase 6.9 PR is **not authorised for merge**. Actual new-feed production and desktop/mobile/keyboard/accessibility acceptance remain after owner review.

**Next backend objective remains Phase 6.4f:** owner-local secure credential/prerequisite evidence and bounded isolated managed-runtime acceptance, observed CPU/SQL/global quota/persistence/privacy/Free limits and emergency cleanup. No Cloudflare token/request/deployment occurred during news work. Do not replace this objective. Preserve NVD >=2-hour persisted refresh/checkpoint follow-up, NVD/CPE integration, native OCR 7.4d/unchanged draft PR #19, passive OSINT, AI-quality/browser work and all AI/EX/SEC findings. Historical phases and verification below remain dated records.

## Phase 6.4e — implemented executor, secure handoff pending

PR #27 integrated as d363c29 with successful automatic Pages run 47133255214 (616 Python 3.12 tests/original expected failure). [Working REST executor and exact handoff](CLOUDFLARE_REST_DEPLOYMENT_PLAN.md#phase-64e--implemented-executor-and-credential-handoff) implement the already-authorized consolidated isolated deployment/temporary fixture secret/exposure/bounded tests/cleanup procedure. No new approval-only phase: complete deterministic implementation, CI and PR delivery despite absent credentials; continue actual managed testing only after secure owner-local token entry and observed prerequisites/resource evidence. No token/Cloudflare operation/native binary/provider/production activation occurred. New PR must not be merged without owner approval.

Update NVD policy status using owner-obtained official browser evidence: basic public-service use, 5/50-per-rolling-30-second quotas, sequential/six-second recommendation, key handling and attribution are established; referenced NIST/redistribution/provider-specific requirements remain. Separate follow-up correction: persistently gate NVD refetch to >=2 hours with LKG freshness, later reviewed lastMod checkpointing, accounting for push/manual runs; preserve 30-minute other-source/UI refresh. Current collector queries recent publications, not an existing lastMod maintenance loop; do not conflate them. Do not change scheduling here. Preserve RT-01–13 actual CPU/global/persistence/privacy/quota evidence, all security findings, draft PR #19/native OCR and all later roadmap requirements.

## Phase 6.4d — implement REST preparation, 2026-12-03

PR #26 integrated as a8356df, automatic production run 47126585742/577 Python 3.12 tests/original expected failure and Pages/artifact compatibility verified. [Working offline REST package and isolated fixture harness](CLOUDFLARE_REST_DEPLOYMENT_PLAN.md) avoid Wrangler/native-tool installation; optional standalone config is prepared but not executed. Three approval levels now distinguish autonomous approved development, one consolidated tooling/disabled-infrastructure/synthetic-runtime packet, and strict later credentials/public-production/live-provider/user-data/cost authorization. No new planning-only prerequisite phase is introduced.

Next authorized implementation task may approve the documented packet as a whole: reviewed bounded executor/fresh state verification, existing owner-confirmed Free account, one Worker/SQLite namespace, explicit initial exposure handling, disabled initial deployment, temporary secret/authenticated test reachability, bounded RT-01–13 measurements, cleanup and preserved counters. Optional native workerd is not mandatory and must satisfy its exact artifact/provenance/licence/date gates if selected. Then separately review live policy/adapters/signing/cache and production activation/frontend/CSP. No current Cloudflare API/account/resource/secret/deployment/provider operation. Preserve all original phases, AI/EX/SEC findings, unchanged draft PR #19/native OCR 7.4d, NVD policy and later OSINT/AI-quality/browser acceptance work. New PR needs current-head CI/CodeQL and owner review; no merge is authorized.

## Phase 6.4c — deployment toolchain preparation, 2026-12-03

PR #25 is integrated as f13c1b79a9cf291a9640c46ad32fd9d2c476b32a; automatic production run 47120717020 passed 577 Python 3.12 tests (original expected failure) and Pages. Backend source remains excluded from publication; no Cloudflare deployment. [Runtime acceptance and owner setup packet](CLOUDFLARE_RUNTIME_ACCEPTANCE_PLAN.md) and [static dependency review](WRANGLER_4_170_0_SUPPLY_CHAIN_REVIEW.md) are preparation only, with no app/test/workflow/dependency/CSP change.

Next: resolve Wrangler 4.170.0's exact Miniflare/ws advisory before execution approval, native sharp/libvips licence/notices/provenance and lifecycle risks; separately approve the exact isolated Actions environment (local npm absent), lock generation/review/install/native execution and resource budget. No alternate version or override is selected. Then owner confirms Free/no-paid account/privacy/scoped identity, resource/disabled-deployment and authenticated fixture harness/CPU measurement approvals. Execute real bounded Cloudflare SQL/restart/concurrency/quota/UTC/clock/storage/cancellation/privacy/zero-cost acceptance only after authorization. Current Node/SQLite cases are not remote runtime evidence. Live NVD remains gated on readable official terms/public-service/key/quota/attribution/cache/redistribution evidence (latest direct 403, prior 200 shells not approval). Only subsequent separately reviewed transport/token/cache/activation/CSP work may enable the service. No tooling workflow is created/dispatched here; this new PR must not be merged without owner approval. Preserve every later phase, all security findings, draft PR #19/native OCR 7.4d, AI quality and OSINT gates.

## Phase 6.4b — owner-authorized preparation, 2026-12-03

PR #24 is integrated as cedf481 with successful automatic production run 47113158247 and deployed utility/scanner/briefing compatibility evidence. This task implements only the [isolated Worker foundation and owner setup proposal](CLOUDFLARE_WORKER_IMPLEMENTATION_PLAN.md): strict versioned local HTTP schemas/CORS/no-store errors, permanently absent provider transport, fixed symbolic NVD/FIRST plans/mocked evidence and SQLite-compatible transactional quota/lease/breaker state. Earlier no-code/configuration statements are historical; no provisioning, deployment, tool/dependency install, new frontend origin/CSP or live provider is implied.

Next gates remain explicit: actual account Free/no-card/terms/privacy, approved pinned native tooling and least-privilege credentials, single Worker/SQLite namespace/migration and fixture invocation approval, NVD full policy/auth/quota/cache clarification, signed selection/cursor and real bounded adapters/admission wiring, then actual runtime CPU/global concurrency/restart/cancellation/storage-exhaustion/no-log/abuse tests. Only later approve service exposure and frontend integration. Static-only remains fallback; never upgrade to paid capacity. Preserve every original phase/requirement including draft PR #19/native OCR 7.4d, product/CPE applicability, passive OSINT/reputation, later audits and open AI findings. This foundation PR requires CI/owner review and is not authorized for merge.

## Phases 8.1–8.5 — owner-authorized local implementation, 2026-12-03

The current owner task supersedes earlier future-only Phase 8 descriptions for the [documented utility subset](LOCAL_SECURITY_UTILITIES.md): ambiguous raw/strict structured hash recognition (8.1), bounded native SHA checksums (8.2), UTF-8/Base64/URL/hex/binary/timestamp transformations (8.3), unverified local JWT inspection (8.4), and integrated offline/privacy/native Node crypto verification (8.5). New sidebar entries are functional; no nonfunctional future control, crypto library, provider query, backend or CSP change. Browser/file/clipboard/Web Crypto/mobile/accessibility acceptance remains pending. Additional digest calculation and unsupported hash/JWT serializations are explicitly deferred, not claimed implemented.

PR #23 is integrated/automatically deployed as ae54641/run 47108707061; exact scoped artifact/public/legacy renderer evidence is in PROJECT_STATUS.md and LOCAL_SECURITY_UTILITIES.md. This verifies deployed expanded-renderer support, not new scheduled narrative quality. Preserve every previous requirement: unchanged draft PR #19/native OCR 7.4d, general product/CPE and backend/provider-policy/free-runtime/provisioning gates, passive OSINT/reputation, AI residual findings, historical/export/multilingual follow-ups and later UI/audit/release phases. Utility PR needs exact-head CI/CodeQL and owner review; no merge is authorized here.

## Phase 6.8b — owner-authorized implementation, 2026-12-03

The owner's current explicit semantic-risk acceptance and implementation approval supersede earlier future-only/deferred prose requirements below for this task; historical records remain. [Expanded contract](EXPANDED_AI_BRIEFING_CONTRACT.md): five bounded analytical sections, up to 25 approved-source news headlines/20 CVE descriptions, local references/group hints, independent cooperative 240-second AI budget, strict validation/fallback and legacy-compatible safe rendering. No RSS excerpts without an established permission basis; no additional AI sources, paid fallback or workflow timeout increase. AI-001/002/003 remain open.

PR #22 is integrated and automatically production-verified as 1674812/run 47104814559, including code-equal scanner assets and 527 Python 3.12 tests. The new AI branch requires exact-head CI/CodeQL and owner review; it must not be merged by this task. Actual scheduled expanded report quality/capacity/runtime and real browser/accessibility acceptance remain pending. Preserve every other roadmap requirement, including native OCR 7.4d/unchanged draft PR #19, historical product/provider approval, conditional backend free-runtime/privacy/quota/provisioning gates, future history/export/language/comparison work and unresolved findings. No Cloudflare resources or backend adapter is introduced.

## Scanner development-status UI — 2026-12-03

PR #21 architecture/prototype work is integrated with successful automatic production verification; no backend implementation/provisioning is implied. The current scoped UI feature adds a scanner-only informational Work in Progress/BETA dialog once per page load, a permanent compact banner and manual reopen. See [notice behavior and acceptance](SCANNER_BETA_NOTICE.md). It makes provider/format limitations and planned functionality visible without authorizing lookups or changing their limits.

Preserve every phase requirement: general product/CPE and scalable assessment remain unavailable, native screenshot/photo OCR remains deferred 7.4d with PR #19 unchanged, and expanded AI analysis remains subsequent 6.8b. Native modal/browser/accessibility acceptance remains pending; no new provider, infrastructure, dependency, storage or CSP scope.

## Phase 6.4 / 7.1b architecture evaluation — 2026-12-03

PR #20 structured imports are production-integrated via 6dc2240; verified automatic run 47092815829 and deployed-code offline regressions are recorded in PROJECT_STATUS.md. Preserve all earlier phase requirements and acceptance caveats.

Current task delivers [serverless comparison, threat model and approval packet](SERVERLESS_BACKEND_ARCHITECTURE.md), [general-product contract](GENERAL_PRODUCT_LOOKUP_CONTRACT.md) and isolated synthetic contract tests. Conditional Workers Free/SQLite DO preference preserves Pages and scheduled jobs. Phase 6.4 remains architecture evaluation; 7.1b general-product/CPE functionality is **not implemented**. NVD current terms/rate access, account/privacy/free CPU and globally durable admission tests are prerequisites, not completed gates. No infrastructure, production adapter, origin, SDK, secret or paid service.

Next concrete step, only after separate owner approval: minimal pinned free-runtime implementation/benchmark of discovery, explicit CPE selection and bounded historical CVE lookup, with fixed destinations, global quotas, exact provenance and unknown applicability. Prove policy/zero-cost/privacy/runtime feasibility before provisioning, then separately approve test deployment and eventual UI/CSP activation. OSV/package/enrichment and bounded SBOM batches remain incremental future contracts, not broad automatic scanning. Native OCR 7.4d remains deferred with PR #19 untouched; 6.8b expanded AI analysis remains subsequent work. No current lookup-limit increase or AI change.

## Revised owner-approved scanner sequence — 2026-12-03

Preserve every earlier requirement; the following subdivisions refine Phase 7.4 without cancelling screenshot/photo OCR. Prefer dependency-free imports and historical product coverage before introducing a native OCR runtime. Details and acceptance limits: [structured import architecture](STRUCTURED_SOFTWARE_IMPORT_ARCHITECTURE.md).

| Phase | Revised scope and state |
| --- | --- |
| 7.4a | Paste Software Text: local editable software/version and supported Nmap-shaped text, explicit Parse/clear/review/consent; source is pasted text, never verified OCR. Implemented on the new feature branch. |
| 7.4b | Dependency File Import: supported npm package-lock v1/2/3/package.json, requirements/pip freeze and direct pom.xml subsets; exact/range/resolved/declaration evidence stays distinct. Implemented on the new feature branch. |
| 7.4c | CycloneDX 1.5/1.6 JSON and SPDX-2.3 JSON partial inventory extraction with validated explicit PURL/CPE assertions, bounded complexity and shared review. Implemented on the new feature branch; full-schema and bulk assessment excluded. |
| 7.4d | Native Screenshot and Photo OCR remains approved future product work. Preserve blocked draft PR #19 / 0915d12 untouched. Conceptual minimal reproducible WASM/raw-pixel build investigation only; no compiler/download/codec-risk acceptance. |
| 7.1b | High-priority General Historical Product and CPE Lookup decision: common infrastructure/explicit Nmap CPEs, NVD historical queries, OSV package queries, dated KEV/EPSS and backend quota/privacy controls. Separate provider approval; no infrastructure provisioned. |
| 7.5 | Integrated Scanner Security Verification spans manual/Nmap/new imports and future OCR. Offline regression is distinct from pending real browser/file/privacy/accessibility acceptance. No universal or complete scanner-security claim. |
| 6.8b | Expanded AI analysis remains a subsequent objective after current scanner work and separate contract approval. No AI behavior change here. |

Actual new branch codex/phase-7.4a-c-structured-software-import starts from main 1be2f31, excluding PR #19's 13 tests and all OCR assets. Current provider limits remain two unique targets/four requests; scalable bulk SBOM assessment requires future backend design. Older implementation statuses below are historical snapshots, not cancellation of these revised priorities.

Owner-provided plan, recorded 2026-12-02. Phases are not completion claims unless explicitly identified below.

## Baseline

The owner confirms completion of 5.5a, 5.5b.1, 5.5b.2 and 5.5b.3.1. Repository code and regression tests show shared retry support, collector resilience, RSS completeness handling and NVD pagination/validation. Historical phase acceptance records are not present in this checkout. Completed onboarding work is recorded in PROJECT_STATUS.md.

| Phase | Planned work |
| --- | --- |
| 5.5b.3.2 | CISA KEV Collector Hardening: implemented and verified locally and by Python 3.12 CI/CodeQL in PR #9; merged as PR #9 and production-verified by run 46857927954. |
| 5.5b.3.3 | FIRST EPSS Collector Hardening: implemented with bounded download/decompression and full observed-row validation; local/Python 3.12 CI/CodeQL verified in PR #9, merged as PR #9 and production-verified by run 46857927954. |
| 5.5b.4 | Merged in PR #10; automatic production run 46861113023 verified within budget with normal mode. Scheduled daily briefing execution remains unverified. |
| 5.5c | Merged in PR #10; published metadata and frontend assets verified. Responsive visual verification remains pending. |
| 5.6 | PR #11 merged as a491488; automatic production run 46864704781 verified cold-cache creation/save, source-age metadata, normal mode and Pages. Cross-run EPSS restore/reuse now verified by run 46867761458; scheduled briefing execution and responsive rendering remain pending. |
| 5.7 | PR #13 merged as cb26243 after exact-head CI/CodeQL and owner authorization. Automatic production run 46880011291 verified collector/cache compatibility, 328 tests and Pages. SEC-002 live AI behavior and scheduled briefing remain unverified; AI-001/002/003 and EX-001 remain open. Historical audit evidence is preserved unchanged in INTERIM_SECURITY_AUDIT.md. |
| 6.0 | Additional Intelligence Sources programme; implement only after dependency remediation acceptance and the Phase 5.7 audit, through separately approved tasks. |
| 6.1 | Integrated through PR #14 as da68643; automatic production run 46885247881 confirms independent news-cache creation/persistence and 4/4 fresh feeds. Cross-run feed LKG fallback remains unverified. |
| 6.2 | PR #14 production verified: 65 articles, including 20 heise German articles, trusted IDs/languages, navigation/filter assets and normal mode. BACS/seven candidates stay behind documented gates; new feeds remain excluded from AI. |
| 6.3 | Integrated through PR #15 as 8a3cefa after explicit current-head approval; automatic run 46893856160 passed 450 Python 3.12 tests and deployed fresh bounded GitHub advisory metadata. Narrow modified-window coverage; cross-run advisory LKG remains unverified. |
| 6.4 | Serverless Backend Architecture Evaluation: compare Cloudflare Workers and suitable alternative free-tier services for authenticated on-demand lookups; owner approval required before infrastructure selection/provisioning. |
| 6.5 | Passive IP Intelligence: reputation, ASN, RDAP, DNS and geolocation, gated on provider review and the approved backend/privacy design where required. |
| 6.6 | Passive Domain Intelligence: passive DNS, registration, certificate transparency and reputation with the same provider/backend controls. |
| 6.7 | URL and Hash Reputation Analysis: prefer existing reports and hash lookups; explicit user initiation, provider disclosure and privacy/quota controls. |
| 6.8 | Presentation integrated through owner-approved PR #16 / 0e2afa1; automatic run 46904564540 passed 486 Python 3.12 tests and deployed compatible assets. No live AI/new briefing generation or real browser acceptance verified. |
| 6.8b | Future evidence-based expanded analysis; retain flexible 700–1,200-word objective, reviewed evidence/output contract and source-isolation gates. Current two 150-word fields and nominal 630-second retry versus ten-minute job concern remain unchanged. |
| 7.1 | Integrated with PR #17 / a17242b; bounded direct GitHub historical CVE/package/version lookup and optional FIRST scores. Static index/backend/product/CPE/KEV/OSV/vendor extensions remain gated. |
| 7.2 | Owner-approved PR #17 integrated; automatic run 46911892682 passed 486 Python 3.12 tests and deployed scanner assets/CSP. No actual browser or live interactive lookup acceptance claimed. |
| 7.3 | Current feature branch implements local normal text/XML paste, .txt/.nmap/.xml files/drop, bounded safe parser, editable original/corrected candidates, shared manual/import model and at most two confirmed deduplicated package targets. General product/CPE adapter remains gated by documented NVD policy/quota/identity blockers. New PR requires CI/owner review, not authorized for merge. |
| 7.4 | Screenshot and Photo Upload/OCR, including drag and drop; local image processing by default and user verification before matching. |
| 7.5 | Scanner Security and Regression Tests. |
| 8.0 | Local Security Utilities, with the dedicated phases and privacy constraints below. |
| 8.1 | Hash Analyzer: candidate algorithm identification, raw/structured-format distinction and security explanations. |
| 8.2 | Checksum Calculator: local text/file hashing, checksum verification and hash comparison. |
| 8.3 | Encoder / Decoder: local encoding and timestamp transformations with clear terminology. |
| 8.4 | JWT Decoder: local untrusted header/payload inspection, without implying signature verification. |
| 8.5 | Utilities Security and Regression Tests: limits, responsiveness, privacy, dependency review and documented test vectors. |
| 9.0 | UI/UX Improvements (formerly 8.0), retaining accessibility, the approved navigation plan and dark cybersecurity identity. |
| 10.0 | Final Security Audit and Production Hardening (formerly 9.0). |
| 11.0 | Stable Release v1.0.0 (formerly 10.0). |

The owner-approved additions recorded on 2026-12-02 are **future requirements only**. Phase 8 insertion renumbers the former UI/UX, final audit and stable-release phases without dropping their requirements. Existing scanner phases 7.1–7.5 and the interim security audit remain intact. This documentation extension does not authorize feature implementation, provider calls, dependency installation, infrastructure provisioning or changes to production workflows during SEC-DEP. Detailed trust boundaries are in [architecture](ARCHITECTURE.md#planned-navigation-and-security-tools).

## Planned navigation and CVE source selection

Reorder the future **INTELLIGENCE** navigation to: **Overview → Cyber News → AI Briefing → CVE Explorer → Known Exploited → EPSS Ranking**. Preserve **SYSTEM** and the dark cybersecurity visual identity.

Plan **SECURITY TOOLS** with Vulnerability Scanner, Exploit Search (subject to final architecture justification), IP Intelligence, Domain Intelligence and URL & Hash Analysis. Add **UTILITIES** with Hash Analyzer, Checksum Calculator, Encoder / Decoder and JWT Decoder. These categories describe future navigation, not currently available tools.

Phase 6.3 implements the accessible source-selection disclosure from a clickable CVE identifier: NVD, Exploit-DB CVE search, CVE.org, OSV/GitHub search and validated references. Further sources require official URL-format verification before expansion. Validate CVE identifiers, use fixed trusted destination origins and safe URL construction/external-link attributes. Do not automatically open multiple tabs. Label search destinations separately from confirmed matching references; an Exploit-DB search link does not establish that an exploit exists.

## Phase 6.3 integration status and remaining gates

Owner-authorized PR #14 and Phase 6.3 PR #15 are merged and production-verified; exact evidence is in PROJECT_STATUS.md. Phase 6.3 preserves existing workflows, dependencies, caches, core metrics and AI scope. See [VULNERABILITY_SOURCE_REVIEW.md](VULNERABILITY_SOURCE_REVIEW.md) for verified provider interfaces, licences/attribution, narrow scheduled GitHub window and search-link-only/deferred ingestion decisions. Exploit-DB full metadata republication obligations and broader OSV source/licence/resource design remain explicit prerequisites, not claimed integrations. Provider associations and package ranges are not proof of target applicability or in-the-wild exploitation.

PR #15 is now merged after exact-head owner approval, successful Python 3.12/CodeQL checks and actual automatic production verification; PROJECT_STATUS.md records the evidence. The CVE source-selection requirement is implemented in the shared table with keyboard/focus/Escape controls; further browser/responsive/accessibility verification is manual. **Phase 6.8 now takes priority** before remaining **6.4 — Serverless Backend Architecture Evaluation** and OSINT work. Phase numbering and all scanner phases 7.1–7.5, OSINT and local utility requirements remain; no active scanner/OCR/exploit/backend implementation is included or authorized by Phase 6.8.

## Phase 6.1–6.2 historical implementation status

PR #13 was conditionally owner-authorized and merged after exact reviewed-head CI/CodeQL and diff checks; production verification is recorded in PROJECT_STATUS.md. The historical audit report is unchanged. The current isolated feature implements per-source resilience and heise integration, approved navigation ordering and safe news filters/status. It preserves all original test/security coverage, Python 3.12 compatibility and existing production/dependency configuration. New feature PR merge remains an owner decision.

See [NEWS_SOURCE_REVIEW.md](NEWS_SOURCE_REVIEW.md) for actual sources, official evidence, revocable permissions and exact deferred-source gates. BACS cannot be silently enabled from the old NCSC redirect or an assumed NSB publisher ID. AI-001/002/003 remain unresolved: the explicit original-three AI source allowlist isolates expansion but does not solve unsafe free prose. Future AI source expansion needs separate approval. Phase **6.3 remains the next vulnerability-intelligence work package**; the following preserved plans remain requirements rather than completion claims.

## News sources and aggregation — Phases 6.1–6.2

Preserve The Hacker News, BleepingComputer and SecurityWeek. Prioritise **heise security** and the **Swiss Federal Office for Cybersecurity (BACS/NCSC)**. Evaluate KrebsOnSecurity, SANS Internet Storm Center, CISA Security Advisories, CERT-Bund, Microsoft Security Blog, Google Threat Intelligence and Cisco Talos.

Before each integration, verify official RSS/Atom feeds or APIs, licensing, attribution, redistribution permissions and rate limits. Preserve original article links; for heise, specifically respect RSS redistribution conditions and image restrictions. Support German and English articles, source/language filtering, duplicate detection, per-source freshness and chronological ordering. No current feed URL, permission or quota is assumed verified by this plan.

The owner-authorized Phase 6.1–6.2 feature replaces the old all-or-nothing RSS policy with independently validated per-source snapshots, original timestamps, explicit freshness/coverage and bounded resource use. A failed source cannot invalidate healthy sources. Implementation/test evidence is recorded above; future feeds must satisfy the same gates.

## Additional sources and passive lookups — Phases 6.3–6.7

Evaluate Exploit-DB metadata references, OSV, GitHub Security Advisories, vendor security advisories, DNS lookups, RDAP, IP geolocation/ASN, Certificate Transparency through crt.sh, VirusTotal, AbuseIPDB and URLhaus. Distinguish scheduled intelligence collection from on-demand user lookups. Verify official provider documentation, authentication, limits, licensing and permitted public usage before integration; third-party screenshots are not evidence of current endpoints or free quotas.

IP Intelligence should provide passive reputation, ASN, RDAP, DNS and geolocation. Domain Intelligence should provide passive DNS, registration information, certificate transparency and reputation. URL & Hash Analysis should prefer existing reputation reports and hash lookups. Do not automatically upload user files or submit confidential URLs; do not execute suspicious files or directly visit suspicious URLs. No active network scanning, exploit execution or automatic exploitation is planned.

GitHub Pages remains static hosting; private interactive API keys require a separately evaluated backend. Phase 6.4 must compare Cloudflare Workers with suitable alternative free-tier serverless services, without selecting/provisioning infrastructure before owner approval. Require server-side secrets, strict request/response validation, fixed provider allowlists, SSRF prevention, rate limits, quotas/abuse protection, restricted CORS, bounded timeouts/response sizes, no arbitrary proxy endpoints, no sensitive input logging, local/private screenshot handling, clear provider disclosure and safe external-indicator handling. No paid API usage without approval.

## AI Intelligence Briefing v2 — Phase 6.8

**Current implementation update:** the owner subsequently authorized Phase 6.8. The feature branch implements narrative-first presentation, scoped deterministic metrics/observations, categorised existing rule-based actions, default-closed native CVE/source details, safe source attribution and legacy compatibility. All 450 Python / 130 JavaScript baseline cases retain intended coverage, with 36 Python and 39 JavaScript additions. See current status and the [output-contract decision](BRIEFING_OUTPUT_CONTRACT_REVIEW.md). Expanded free prose, unsupported emerging/enterprise sections, claim citations and the 700–1,200-word target are deferred; current two-field AI bounds/resources are unchanged. AI-001/002/003 stay open. The following original proposal preserves approved future requirements; its documentation-only authorization describes its historical recording, superseded only for the explicitly implemented scope above. New feature PR requires exact-head CI/CodeQL and owner review, and is not authorized for merge. Actual browser/live AI acceptance remains pending.

Owner-approved planning addition, recorded 2026-12-02. **Documentation only:** improve the compact Daily Intelligence Report into a professional daily threat intelligence briefing, prioritising meaningful analysis, readability, source traceability and security. This addition does not interrupt or expand Phase 6.3 implementation, change its AI boundary or authorize Briefing v2 implementation. Preserve every existing phase/requirement and its numbering. See the [architecture design gates](ARCHITECTURE.md#ai-intelligence-briefing-v2--phase-68-planned).

Proposed reading order:

1. Report header and deterministic summary metrics.
2. Executive Summary.
3. Major Cybersecurity Developments.
4. Vulnerability Intelligence Analysis.
5. Emerging Threats and Trends.
6. Enterprise and Infrastructure Impact.
7. Prioritised deterministic Recommended Actions.
8. Collapsible Priority Vulnerabilities.
9. Collapsible Referenced Sources.
10. Intelligence Limitations and Methodology.

Move detailed CVEs below narrative analysis and recommended actions. Keep detailed CVE records and source references collapsed by default, with accessible expandable sections and keyboard support. Preserve the dark cybersecurity identity.

Evaluate approximately **700–1,200 total narrative words**, only when validated evidence and an appropriate free-model token budget support it. Flexible section targets: Executive Summary 150–250; Major Cybersecurity Developments 250–400; Vulnerability Intelligence 150–250; Emerging Threats 100–200; Infrastructure Impact 100–200. These are independent planning ranges, not cumulative minimums; reconcile them with the total budget and available evidence. Never add filler or unsupported claims to reach a count. Analyse related reporting together while retaining each source's provenance and explicit references tied to validated source IDs.

Distinguish confirmed incidents, reported/suspected incidents, vulnerabilities, confirmed exploitation, potential operational impact and unknown information. Never infer active exploitation solely from CVSS, EPSS or a vulnerability description; do not invent incident details, affected systems, attribution or exploitation evidence.

**Security gate before expanding narrative length or accepted AI structure:** design and review a defensible versioned output contract. Evaluate constrained source-bound analysis, validated claim references, deterministic rendering and safe fallback. Increasing max_tokens alone is insufficient. Preserve input sanitation, response validation, output bounds, credential protections and `test_unsafe_qualitative_recommendation` until its underlying issue is genuinely remediated. AI-001/002/003 remain open. Authoritative metrics, rankings and recommended actions remain deterministic.

Keep the explicit original-three AI news allowlist. heise and future advisory providers must not automatically enter AI context; any permitted-source expansion requires separate owner approval and security verification. This documentation does not change the current contract or source scope.

Evaluate input/output tokens, free OpenRouter model capabilities, context windows, response byte limits, generation timeouts, rate limits, truncated/incomplete responses and deterministic fallback. Preserve zero cost; no silent paid-model substitution and no production workflow timeout increase without separate approval. Model selection and numeric resource changes are future review decisions, not changes made by recording this plan.

Evaluate historical daily briefing archives, date-based selection, Markdown export, PDF/print-friendly export, English/German variants, compact/expanded reading modes, changes since the previous report and inline validated source references. History requires bounded storage/retention; comparisons must derive from validated snapshots rather than model estimates. Review EX-001 briefing persistence and SEC-005 snapshot consistency before implementing historical report storage.

Treat external and AI text as untrusted. Preserve safe DOM APIs and CSP; no unsafe HTML/Markdown rendering. Plan deterministic regressions for the versioned report schema, claim/source references, truncation, fallback, collapsible default states/keyboard behavior and AI trust boundaries. Actual browser/accessibility verification remains a separate implementation acceptance step. No application code, tests, dependencies, model settings, workflow or persistence change is authorized here.

## Phase 6.8b — additional owner requirements (roadmap only)

Recorded 2026-12-02 during Phase 7.1/7.2. **Do not interrupt the authorized scanner delivery or implement AI Briefing changes in it.** A separate future Phase 6.8b must prepare a concrete implementation plan and obtain owner approval before adopting a revised output contract. No model, prompt, source projection, resource limit, renderer, workflow or output contract changes are authorized by this roadmap addition.

The owner is willing to **consider** accepting documented residual semantic risks of longer informational AI analysis if strict technical isolation and explicit unverified-analysis labels remain. Complete semantic correctness and universal prompt-injection resistance are not mandatory acceptance criteria. This is not final revised-contract approval or closure of AI-001/002/003; preserve their findings and existing adversarial coverage.

Evaluate actual analytical depth/readability through approximately **20–25 selected news items**, **bounded RSS excerpts only where legally permitted**, and **15–20 selected CVE descriptions**. Keep the original-three AI source allowlist unless separately approved; do not introduce heise, scanner inputs/results or new advisory sources into AI. Review excerpt rights, provenance and bounded field selection before inclusion; no implied permission for full-article retrieval. Assess a versioned report schema, validated source references, related-story grouping and clear distinctions among reported incidents, confirmed facts, uncertainty and potential impact. Valid references do not guarantee truth or semantic safety.

Evaluate Executive Summary, Major Cybersecurity Developments, Vulnerability Analysis, Emerging Threats and Trends, and Enterprise and Infrastructure Impact. Retain a flexible **700–1,200 narrative-word** objective, limited by available evidence; never invent material or fill unsupported sections to meet a target. Recommended Actions remain deterministic, as do CVSS, EPSS, KEV and rankings. Preserve AI/execution isolation, no executed model instructions, no model URLs/endpoints/tools, credential-echo safeguards, strict bounded JSON/output validation, safe DOM, unverified-analysis labels and deterministic fallback. Preserve unresolved findings and existing adversarial assertions.

Evaluate whether the current **8,192-token output ceiling** suffices, without assuming free-router context capacity, availability or quality. **Address the nominal 630-second AI retry envelope versus the ten-minute daily job before increasing generation workloads.** Maintain zero-cost usage with no paid fallback. Current two 150-word narrative fields and all current runtime/output limits remain unchanged until a separately reviewed/approved implementation. New capacity, licensing, runtime, schema/backward-compatibility and semantic-risk decisions belong to that future task.

## Unified Vulnerability Scanner — Phases 7.1–7.5

**Phase 7.3 update:** PR #17 is integrated and production-verified as documented in PROJECT_STATUS.md. New local import/review code remains on `codex/phase-7.3-nmap-import`. It preserves version uncertainty, original observations/local associations and explicit selection/confirmation before bounded existing-provider lookups. Nmap is never executed or uploaded. Restricted XML has no entity/DTD/XSL/resource execution; unsupported formats/caps are explicit. General product/CPE lookup is evaluated honestly, with fixed research links only and Phase 6.4 follow-up priorities. All 486 Python / 306 JavaScript baseline cases retain coverage; 94 new import cases bring JavaScript to 400. Phase **7.4 remains local screenshot/photo OCR**, requiring separate approved dependency/licence/worker/image-resource review and reuse of this candidate model; no upload/OCR feature is implemented here. Phase 7.5 retains expanded security/real browser acceptance. Phase 6.8b requirements remain future documentation-only; no AI changes during 7.3.

**Current Phase 7.1/7.2 update:** the owner authorized this package after Phase 6.8 integration. The [architecture decision](HISTORICAL_VULNERABILITY_SEARCH_ARCHITECTURE.md) precedes code and records provider documentation/CORS/rights/quota probes, alternatives and backend follow-up. Implemented on `codex/phase-7.1-7.2-vulnerability-scanner`: exact historical CVE and npm/PyPI/Maven package/version lookup through public reviewed GitHub advisories, optional FIRST daily EPSS, confirmed transient input, limited deterministic npm range comparisons, bounded cancellable transport and safe result/provenance UI. No complete historical database, general product/CPE search, current KEV negatives or confirmed asset vulnerability claim. Broader source/backend/range support and real browser acceptance remain gated. Phase 7.3 and 7.4 populate the shared input model only after bounded parser/dependency/privacy review and user confirmation; their import/OCR controls are not implemented. Phase 7.5 adds further adversarial and real acceptance testing. All other numbered requirements remain intact.

Provide one future interface with three input methods: screenshot/photo upload including drag and drop; imported Nmap text/XML; manual software, vendor and version entry. Prefer local browser OCR using an evaluated, security-reviewed library such as **Tesseract.js**, without selecting or installing it now. Images remain local by default. Present extracted software names and versions for user correction/verification **before** vulnerability matching.

Historical vulnerability lookup must be independent of the seven-day dashboard dataset. Results should include CVE details, CVSS, EPSS, KEV, available vendor advisories and relevant external references, preserving unknown values and source provenance. Distinguish potential software matches from confirmed applicability; validate affected versions, configuration and vendor guidance. Validate files, images, OCR output, XML, text and external data, with explicit file-size, image-dimension, parsing and resource limits plus security regressions. Nmap import processes existing reports; it does not authorize active scanning. No exploit execution or automatic exploitation.

## Local Security Utilities — Phase 8

**Hash Analyzer (8.1):** evaluate MD4, MD5, NTLM, SHA-1, SHA-2 and SHA-3 families, RIPEMD-160, BLAKE2, bcrypt, scrypt, Argon2, PBKDF2 and Unix crypt formats. Analyse input length, character sets, prefixes, separators and structured signatures, informed by CyberChef and established hash identification utilities. Return **possible candidates**, not definitive identification from digest length alone. Distinguish raw digests from structured password-hash formats; explain algorithm properties and security limitations.

**Checksum Calculator (8.2):** local text/file hashing, multiple digest algorithms, checksum verification and hash comparison. Prefer native Web Crypto where supported; evaluate audited libraries only for algorithms unavailable natively. Legacy algorithms are for interoperability/identification and must not be recommended for modern password storage or security-sensitive integrity protection.

**Encoder / Decoder (8.3):** Base64/Base64URL, hexadecimal, URL encoding, binary, UTF-8 text and Unix timestamp conversion. Clearly distinguish encoding, hashing and encryption.

**JWT Decoder (8.4):** inspect headers/payloads locally, treat decoded data as untrusted and render safely. Successful decoding is **not** signature verification. Never send tokens to external providers.

**Privacy, limits and tests (8.5):** process locally in the browser by default; never transmit utility hashes, files, tokens or decoded content to external services. Do not persist sensitive input in localStorage, analytics, URLs or logs. Validate all inputs; enforce file/input-size limits and prevent expensive operations from freezing the browser, using Web Workers where justified. Preserve safe DOM APIs and Content Security Policy. Review third-party library security, licensing and dependency integrity; add deterministic regressions with publicly documented test vectors. No password cracking, brute-force or dictionary-attack functionality.

VirusTotal hash reputation lookup belongs to the separate URL & Hash Analysis tool, explicitly initiated by the user under approved backend privacy/quota/provider-disclosure controls. It must never be an automatic side effect of a local utility.

## Future design constraints

Evaluate Exploit-DB, OSV, GitHub Security Advisories and vendor advisories through official interfaces, licensing and data quality before integrating them. No paid API use without explicit approval.

Historical vulnerability search must operate independently of the current seven-day dashboard dataset. Design a historical source/index and applicability model before implementing the scanner. Software/version detection alone must not be labelled confirmed vulnerability applicability; verify affected versions, configuration and vendor guidance.

Prefer local, privacy-preserving screenshot/OCR processing. Treat manual input, Nmap text/XML and OCR output as untrusted. Define parser limits, safe handling and regression coverage before exposing import features. These capabilities are future work, not current product features.

The Phase 5.7 review is a roadmap commitment, not a newly scheduled automation or permission to execute workflows. Owner review is required for production changes.

SEC-DEP remediation is integrated through PR #12 (merge b0bdba4): Requests 2.34.2 with official hashes, unchanged transitive pins and actual Python 3.12 production verification. GitHub alert #1 is fixed (2026-12-02T11:19:32Z), without manual dismissal. Build-tool integrity remains open under SEC-004; vulnerability resolution is not complete supply-chain assurance.

## Phase 6.0 security gates

The Phase 5.7 recommendation is **Conditional Go**, not automatic implementation/deployment authorization. Accept/review the audit PR and exact-head Python 3.12/CodeQL evidence first. AI-001's original expected failure remains; before expanding AI-fed news/source inputs, adopt a defensible constrained output contract or obtain an explicit owner risk decision. No growing keyword blacklist is claimed to provide semantic safety.

Retain per-source resilience/licensing/provenance gates before new feeds; snapshot/applicability and file/XML/OCR limits before historical scanning; reviewed server-side secret, SSRF, privacy and quota controls before authenticated tools; and local privacy/CSP/worker/library/test-vector controls before utilities. Main review/check enforcement and EX-001 migration require separate owner configuration/architecture decisions. Do not automatically provision infrastructure, change privileges or enable protection. Follow-up priorities and all open risks are in [INTERIM_SECURITY_AUDIT.md](INTERIM_SECURITY_AUDIT.md).
