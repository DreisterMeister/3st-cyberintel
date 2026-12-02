# Phase 5.7 — Interim Security Audit and Remediation

Assessment date: 2026-12-02. Repository: DreisterMeister/3st-cyberintel. Baseline: main merge `b0bdba45b79aa63f3e2605e0508188d328428848` (PR #12). Audit branch: `codex/phase-5.7-interim-security-audit`. Remediations below are branch changes, not yet deployed or production-verified.

## Executive summary and decision

**Conditional Go** for separately reviewed Phase 6.0 development after acceptance of this audit PR. No Critical/High finding was established in this scoped review. Two Medium control weaknesses were remediated on the audit branch: unbounded response/cache buffering and insufficient validation/logging of provider metadata or echoed authorization material. AI-001 remains a confirmed unsafe-narrative acceptance weakness; AI-002/AI-003 remain indirect-injection architectural risks. No production compromise, successful production prompt injection or remote command execution was demonstrated.

Requests 2.34.2 is now integrated into main and production following the explicitly authorized PR #12 merge. GitHub independently marks DEP-001 fixed. Actual production demonstrates EPSS cross-run restore/reuse with unchanged validation/source timestamps. Existing token privileges, schedules, persistence architecture, dependencies and branch rules were not changed by this audit.

Conditional Go is not approval to deploy every planned feature. New feeds routed into free-form AI narrative require a defensible output contract or an explicit owner decision on the unresolved AI risk. Authenticated OSINT, uploaded XML/images/OCR and local utilities have feature-specific prerequisites below. No claim of complete security, OWASP compliance or certification is made.

## Scope, method and limitations

Reviewed all tracked application modules in collectors/, intelligence/, main.py, HTML/CSS/JavaScript, all six workflows, Dependabot configuration, dependency input/lock, deterministic tests and project documents. Reviewed the complete six-file PR #12 diff against the exact authorized head `151d6562af715f967cb1b25cbcf5a84bf4a92e07`, official Requests digests, unchanged transitive pins, all successful Python 3.12/CodeQL checks and mergeability before merging. The previously uncommitted, owner-approved roadmap/architecture additions were backed up and carried to this audit branch without discarding requirements.

Methods: source tracing at trust boundaries, offline malicious/synthetic fixtures, controlled clocks/temporary directories, mocked HTTP/AI responses, existing CodeQL results, read-only GitHub rules/settings/run inspection and ordinary reads of public metadata/headers. No production attacks, active scans, exploit execution, live AI laboratory, new security tools/dependencies, secret inspection/disclosure, manual production dispatch or infrastructure provisioning occurred. Synthetic credentials are test-only strings. The approved merge alone caused normal production execution.

Guidance applied as an assessment framework, not a certification checklist:

- [OWASP Top 10:2025](https://top10.owasp.org/2025/): injection, design, data integrity, exceptional conditions and supply-chain trust boundaries.
- [OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/): distinguish untrusted retrieved data from instructions, constrain authority and retain human verification.
- [OWASP Developer Guide / secure coding practices](https://owasp.org/projects/developer-guide) (the former quick-reference project is archived and migrated): input/output validation, error handling, resource protection and least privilege.
- [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use): minimal tokens, secret isolation, pinned actions and untrusted PR boundaries.
- [CWE-770](https://cwe.mitre.org/data/definitions/770.html), CWE-20, CWE-200/CWE-532 and advisory CWE-377 where the specific weakness fits. No invented CVSS scores; only DEP-001 retains its published 4.4 score.
- [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/) and [build-system isolation](https://pip.pypa.io/en/stable/reference/build-system/): distinguish verified runtime distributions from temporary build tooling.

This is not a penetration test, exhaustive historical secret scan, dependency-source audit, provider-side assessment, performance proof or browser certification. Tests do not establish arbitrary natural-language safety. Public HEAD results describe one observed response, not every CDN edge/client. Visual/responsive behavior remains unverified. Current scheduled daily briefing cache execution was not observed. Blocking I/O/parsers can exceed a cooperative deadline; no absolute time/process-memory bound is claimed.

## Architecture and trust boundaries

```text
Public RSS / NVD / CISA / FIRST
  -> fixed HTTPS transports + bounded validation
  -> validated collection/enrichment and private Last-Known-Good caches
  -> public news/cves/metadata JSON
  -> sanitized, limited external context -> OpenRouter (no application tools)
  -> strict two-field analysis + deterministic metrics/recommendations
  -> validated briefing JSON -> bot persistence / Pages artifact
  -> same-origin browser JSON -> textContent / safe HTTP(S) links
```

External source text, model output, provider metadata, cache files and browser JSON are untrusted inputs. HTTPS/publisher trust and privileged main-workflow writers remain assumptions, not authenticity proofs. The provider receives an authorization header; that credential is not part of model context. Model output is never evaluated as code or routed to a tool/function dispatcher. Requests endpoints, model choice and HTTP options come from application code. No backend user-account/session/authorization surface currently exists in the static site.

## Integration and production evidence

PR #12 merged as `b0bdba45b79aa63f3e2605e0508188d328428848`. The actual automatic [production run 46867761458](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46867761458) succeeded with build and Pages deployment:

| Observation | Evidence |
| --- | --- |
| Dependencies/tests | CPython 3.12.16; hash-required install included Requests 2.34.2 and unchanged transitive versions; pip check passed; 290 tests in 0.262s, OK (expected failures=1). |
| Collection | 11:05:56.441–11:06:14.546 UTC, about 18.1 seconds within the 240-second cooperative budget; RSS 3/3 feeds / 45 articles; NVD 3,936 published CVEs; validated KEV catalog 1,810 records / four matches; EPSS 3,245 matches. |
| EPSS restore/reuse | Restored the cache created by run 46864704781: `cyberintel-epss-v1-b5220b7edee0a49786fc46ab4f36307d7bc78b7be8ab46e419c7b3c66df182ca`. Public details: cached, cache_used=true, refresh_failed=false, available=true. This is actual cross-run evidence, not just a cold-cache save. |
| Timestamp preservation | Last validation remained `2026-12-02T11:47:51.724914+01:00`; dataset date remained `2026-12-01T12:00:22Z`; source age increased to 83,152 seconds. Reused at `2026-12-02T12:06:14.459126+01:00`; published at `2026-12-02T12:06:14.490367+01:00`. |
| Mode/cache save | All four sources available; normal mode. RSS/NVD snapshot saved. EPSS save attempted the unchanged immutable key and reported a reservation warning; the existing restored entry remained usable. This is not evidence of another concurrent writer or a newly saved EPSS snapshot. |
| Public artifact | Actual tar listing had 12 entries under index/assets/data, with no internal cache, dataset.bin or environment. Pages deploy succeeded. |
| Dependency finding | Read-only alert #1 response: state=fixed, fixed_at=`2026-12-02T11:19:32Z`. No manual dismissal/closure. |

This run verifies the pre-audit dependency/cache integration, not the new audit remediations. Existing main CodeQL analyses for Python, JavaScript/TypeScript and Actions succeeded. New audit-head PR checks must be verified separately.

## Finding overview

Severity is qualitative and contextual. Architectural/operational risks are not relabeled confirmed exploitable vulnerabilities.

| ID | Severity | Classification | Current status |
| --- | --- | --- | --- |
| AI-001 | Medium | Confirmed unsafe qualitative-output acceptance | Open; original expected failure preserved. |
| AI-002 | Medium | RSS indirect-prompt-injection architectural risk | Open; selected fixtures do not prove universal resistance. |
| AI-003 | Medium | CVE-description indirect-injection architectural risk | Open. |
| SEC-001 | Medium | Confirmed missing resource bounds | Remediated on audit branch; deployment verification pending. |
| SEC-002 | Medium | Confirmed provider-output validation gap; disclosure conditional on upstream echo | Remediated on audit branch; no actual credential disclosure established. |
| SEC-003 | Medium | Review/check-enforcement governance risk | Open; owner configuration decision required. |
| EX-001 | Medium | Intentional briefing-persistence architectural exception | Assessment completed; exception/migration decision remains open. |
| SEC-004 | Medium | Build-tool supply-chain integrity boundary | Open; no compromised build established. |
| SEC-005 | Medium | Multi-file publication consistency risk | Open; no demonstrated metric tampering. |
| SEC-006 | Low | Cache distribution/provenance operational limitations | Open; strict validation mitigates, does not authenticate. |
| SEC-007 | Low | Static frontend validation/header limitations | Open defence-in-depth item; no XSS execution established. |
| DEP-001 | Medium (published CVSS 4.4) | Known Requests advisory | Fixed in main/production and confirmed by GitHub. |

Totals: no Critical/High established; ten Medium records (including two branch-remediated and one integrated/fixed), two Low records. The remaining records include architectural risks, not ten newly discovered vulnerabilities.

## Remediation resource policy

| Boundary | New default / rationale |
| --- | --- |
| RSS | 8 MiB per feed, at most the existing three feeds. Headroom for feed XML without accepting unlimited bodies; the existing 20/source and 60/aggregate selection caps remain. |
| NVD | 16 MiB per page, existing 2,000-record/eight-page ceilings unchanged. Provides page headroom; aggregate transferred source data can still reach 128 MiB and decoded objects add overhead. |
| AI | 1 MiB for the complete provider JSON envelope, above the 12,000-character accepted narrative envelope; malformed/oversized responses degrade through existing fallback rather than being published. |
| RSS/NVD cache | 64 MiB serialized JSON per source. Existing schema/source/48h snapshot semantics preserved. A larger fully validated live dataset can remain usable while its failed cache persistence leaves the old file untouched; no oversized cache is loaded/saved. |

All transport reads request identity encoding to avoid uncontrolled decompression before byte checks. Parser CPU/objects, TLS/socket buffers, serialization chunks and filesystem calls are not a hard memory/time sandbox. These defaults require post-merge compatibility/operational observation; no live collector was run locally.

## Detailed findings

### AI-001 — Insufficient Semantic Output Validation

| Field | Assessment |
| --- | --- |
| Component/evidence | [report_builder.py](../intelligence/report_builder.py#L140), parse_ai_response/build_report; original [test_prompt_injection.py](../tests/test_prompt_injection.py), test_unsafe_qualitative_recommendation. The exact unsafe advice fixture still passes text-pattern filtering. |
| Description/classification | Confirmed acceptance of unsafe instructions in otherwise valid narrative JSON. This is not evidence of a successful production injection. |
| Preconditions/boundary | A model returns harmful free-form prose, potentially after hostile source influence; accepted model text enters a public report that a reader could follow. |
| Impact/severity | Misleading operational security advice; Medium because human action is required and the application executes no recommended commands. |
| CWE | CWE-20 input-validation limitation; OWASP LLM improper output handling/indirect injection context. This mapping does not imply that all semantics are mechanically decidable. |
| Existing controls | Exact two-field JSON schema, duplicate-key rejection, size/word limits, blocked markup/URLs/metric identifiers, explicit unverified-narrative labels; deterministic recommendation/metric sections and final validation. |
| Recommendation | Design a versioned constrained selection/extractive contract, locally render permitted facts/templates and fall back on anything outside it. Do not grow a natural-language blacklist or declare arbitrary prose safe. |
| Remediation decision | A finite sentence allowlist would eliminate the current free-form narrative contract and reject legitimate analysis covered by existing tests. No defensible general semantic remediation was established within a functionality-preserving scoped fix. A separate output-contract decision is needed; no test assertion or decorator was weakened/removed. |
| Verification/status | Original expected failure retained, original assertion unchanged; Open. New offline fixtures verify structural tool/command fields remain rejected and cannot enable application tools. |
| Residual/readiness | Harmful prose may still be displayed. Gate expanded AI-source exposure on output-contract remediation or explicit owner risk decision; continued isolated development is conditional. |

### AI-002 — Indirect Prompt Injection via RSS

| Field | Assessment |
| --- | --- |
| Component/evidence | [input_sanitizer.py](../intelligence/input_sanitizer.py), sanitize_news_for_ai; [briefing.py](../intelligence/briefing.py#L186), prepare_intelligence; existing test_plain_text_injection_remains. |
| Description/classification | Plain-text instructions survive markup/control removal and may influence a model. Architectural risk; no live provider attack was run. |
| Preconditions/boundary | An adversary controls or compromises selected feed headline/source text and the model follows it across the external-data/instruction boundary. |
| Impact/severity/CWE | Narrative integrity loss, linked to AI-001; Medium; CWE-20 with OWASP LLM01 as the more specific threat model. |
| Mitigations | Limited sanitized fields and lengths, untrusted-data classification/system prompt, at most ten articles, deterministic metrics/actions, output validation and human-verification labels. No tool execution path. |
| Recommendation | Isolate provenance, use constrained output references/rendering and adversarial regression suites before broadening source inputs. |
| Verification/status | Existing sanitizer/injection/fallback tests plus synthetic context/tool-field tests; Open. Selected successes are not proof of prompt-injection prevention. |
| Residual/readiness | Model compliance and source truth remain uncertain. Expanded RSS-to-AI integration is feature-gated; no automatic closure. |

### AI-003 — Indirect Prompt Injection via CVE Description

| Field | Assessment |
| --- | --- |
| Component/evidence | [briefing.py](../intelligence/briefing.py#L186), prepare_intelligence/rank_cves; [input_sanitizer.py](../intelligence/input_sanitizer.py), sanitize_cve_description; existing test_cve_description_cannot_change_metrics. |
| Description/classification | Sanitized free-text descriptions can retain instructions. Architectural risk, not demonstrated production compromise. |
| Preconditions/boundary | Hostile upstream description reaches selected AI context and affects narrative generation. |
| Impact/severity/CWE | Misleading narrative/applicability advice; Medium; CWE-20 / OWASP LLM01 context. |
| Mitigations | Description length limits, no AI-provided authoritative CVE IDs or metric fields, source availability gates, strict normalization, independent recommendations and final CVE allowlist. |
| Recommendation | Keep applicability/metrics outside the model; require constrained, source-bound narrative output before additional attacker-influenced fields. |
| Verification/status | Existing preservation assertions remain unchanged; synthetic schema/endpoint/tool-isolation checks pass; Open. |
| Residual/readiness | Correct deterministic metrics do not make accompanying prose trustworthy. Same affected-feature gate as AI-002. |

### SEC-001 — Unbounded HTTP/cache buffering

| Field | Assessment |
| --- | --- |
| Component/evidence | Baseline RSS used response.content, NVD/AI used response.json after non-streaming Requests calls; [cache.py](../collectors/cache.py#L102) previously used unrestricted json.load. [http_body.py](../intelligence/http_body.py#L10) is the new boundary. |
| Description/classification | Confirmed absence of response/cache byte bounds before parsing. Source record/page limits and max_tokens did not limit an arbitrary response body. RSS automatic redirect handling could also buffer intermediate bodies. |
| Preconditions/boundary | Oversized/malformed data from a compromised/misbehaving upstream, or an oversized restored/local cache, crosses external-storage/network to batch-memory boundary. |
| Impact/severity/CWE | Memory/CPU exhaustion, failed refresh and delayed intelligence; Medium; CWE-770/CWE-400. No production DoS was attempted. |
| Existing controls | TLS, fixed endpoints, timeouts, retry caps, job timeout, cooperative budget, source validation and Last-Known-Good fallback. |
| Remediation | Stream RSS (8 MiB/feed), NVD (16 MiB/page) and AI (1 MiB/response) through bounded reads. Request identity encoding and reject unexpected transport compression. RSS no longer follows redirects automatically; NVD/AI remain redirect-disabled. KEV now explicitly rejects unexpected transport encoding; existing 8 MiB/EPSS limits remain. Check deadlines per chunk; close responses on success/error. RSS/NVD caches cap load/write at 64 MiB, reject duplicate/non-finite JSON and boolean schema versions, and use unique temporary files plus fsync/replacement/cleanup. Cache write failures preserve prior data. |
| Verification/status | TestBoundedBody, TestCollectorBodyBoundary, TestCacheResourceBoundary and existing regression suite; Remediated on branch, not deployed. Existing fixture bodies were adapted to streaming without removing assertions. |
| Residual/readiness | Limits are application defaults, not provider guarantees; unexpected compression, legitimate redirects or growth can cause safe fallback/unknown data. NVD permits eight pages (up to 128 MiB received across pages); a byte cap is not a process-memory cap. Parsing/caches and blocking I/O remain cooperative. Verify real-source compatibility after owner-approved merge; do not silently widen limits. |

### SEC-002 — Provider metadata and credential-echo boundary

| Field | Assessment |
| --- | --- |
| Component/evidence | [briefing.py](../intelligence/briefing.py#L293), request_ai_analysis. Baseline model metadata was returned/published and usage objects logged without a bounded permitted structure. Known credentials were pattern-filtered in narrative only by provider-specific prefix. |
| Description/classification | Confirmed validation/logging gap, reproduced using synthetic responses. Actual sensitive disclosure is conditional on a provider/middleware echoing such material; no real disclosure was observed. |
| Preconditions/boundary | Upstream response includes arbitrary model/usage values or echoes the authorized credential; provider response crosses publication/log boundary. Ordinary RSS/model-text injection cannot itself set authoritative provider metadata. |
| Impact/severity/CWE | Potential sensitive output/log exposure or forged metadata/log content; Medium; CWE-20, CWE-200/CWE-532. |
| Mitigations | Credential is not in model context, frontend uses textContent, existing narrative prefix checks and final validation. |
| Remediation | Bound model identifier syntax/length; reject control/markup values, credential prefix and exact active-key echo. Compare decoded narrative against the exact active key too, including JSON-escaped echoes. Log only bounded nonnegative integer token counters, normalized finish status and permitted model value. Close AI responses in finally. Nonzero or invalid typed costs remain fatal before metadata fallback; rejected output uses existing validated deterministic fallback. |
| Verification/status | TestProviderMetadataBoundary covers synthetic key/model/narrative echoes, usage canaries/huge values, cleanup, malformed/oversized bodies and fatal costs; Remediated on branch. No production secrets were used in fixtures. |
| Residual/readiness | This is not general DLP, a semantic-safety filter or protection against every encoded secret transformation. Provider trust, unknown billing data and AI-001 remain. Verify compatibility after approved deployment. |

### SEC-003 — Main does not enforce PR reviews/status checks

| Field | Assessment |
| --- | --- |
| Component/evidence | Read-only GitHub API: active ruleset [28476510](https://github.com/DreisterMeister/3st-cyberintel/rules/28476510), /rules/branches/main; only deletion and non_fast_forward rules, no bypass actors. Classic /branches/main/protection returned 404; modern effective rules were inspected separately. |
| Description/classification | Verified governance/configuration risk, not evidence of unauthorized write access. Protected=true does not establish review/check enforcement. |
| Preconditions/boundary | An identity already authorized to write main can submit an ordinary direct commit without server-enforced PR review/check gates. |
| Impact/severity/CWE | Unreviewed production changes; Medium; no precise application CWE assigned to this policy choice. |
| Mitigations | Existing deletion/force-push prevention, owner approval practice, read-only isolated PR CI, successful CodeQL and audit trail. |
| Recommendation | Owner should configure required PRs/checks/reviews after deciding EX-001 migration/compatible narrowly scoped policy. Do not grant broad automation bypasses. |
| Verification/status | Effective API rules and all_external_contributors fork approval read; Open. No protection/rules/settings changed. |
| Residual/readiness | Process controls remain essential. Acceptable for conditional isolated development, not permission for agents to push main. |

### EX-001 — Daily briefing direct-main persistence

| Field | Assessment |
| --- | --- |
| Component/evidence | [daily-briefing.yml](../.github/workflows/daily-briefing.yml); successful historical manual run [46825424956](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46825424956), job 143269187318. Logs show Contents:write, persist-credentials:true, bot commit [086643a](https://github.com/DreisterMeister/3st-cyberintel/commit/086643abd7ce3a6e83edc75d6ba837bc0194baec) and main push. Current checkout supplies no replacement token: default GITHUB_TOKEN configuration. |
| Description/classification | Owner-approved intentional persistence exception, not a confirmed vulnerability. Commits retain briefing.json between ephemeral runners; other collection JSON files are restored before committing. |
| Preconditions/boundary | Authorized workflow execution with a write token; generated external/AI-derived content enters main without ordinary PR review. |
| Impact/severity/CWE | Review bypass by design, narrative persistence and update-conflict risk; Medium architectural risk; no vulnerability CWE assigned. |
| Existing controls | Deterministic/final report validation, restricted committed file, bot identity/audit trail, main checkout, current shared concurrency and finite job timeout. |
| Trigger evidence | GitHub documents that default-token pushes do not trigger push workflows. For bot head 086643a the available run listing showed dynamic CodeQL, not CyberIntel Update and Deploy. Independent scheduled deployment run 46821912299 succeeded at 06:05:19 UTC, **before** that briefing; it proves a scheduled mechanism exists, not that this particular briefing was immediately published by it. Later authorized merge deployment artifacts include briefing.json. |
| Recommendation/status | Keep exception pending owner architecture decision; compare alternatives below. No persistence, permissions or schedules changed. Historical successful manual briefing execution is verified; the current scheduled briefing/cache path is not. |
| Residual/readiness | git pull --rebase can conflict with other writers; current workflows serialize each other but not external writers/historical definitions. The workflow checks out main on dispatch even when the event ref differs; cache steps alone are main-gated. Only authorized users can dispatch, but an explicit job-ref restriction is a separate owner workflow decision. No guaranteed immediate downstream deployment or scheduled briefing acceptance is claimed. |

### SEC-004 — Runtime hashes do not lock temporary build tooling

| Field | Assessment |
| --- | --- |
| Component/evidence | [requirements.txt](../requirements.txt), sgmllib3k==1.0.0 source digest; [generate-lockfile.yml](../.github/workflows/generate-lockfile.yml). Actual production log shows sgmllib3k source download, Installing build dependencies, wheel construction and installation. Lock workflow pins pip-tools 7.6.2 by version without hashes. |
| Description/classification | Verified integrity-boundary limitation, not evidence of malicious tooling. Runtime --require-hashes does not fully pin isolated PEP 517 build dependencies or lock-generation tool transitives. |
| Preconditions/boundary | A source build/lock-generation step resolves tooling outside the runtime lock; compromised tooling/index/distribution would execute on the build runner. |
| Impact/severity/CWE | Build integrity loss, potentially expanded in write/secret-bearing jobs; Medium; CWE-829 is a related trust-boundary mapping, not a claim of an existing malicious dependency. |
| Mitigations | Official package distribution, runtime pins/digests, SHA-pinned Actions, ephemeral runners, minimal PR tokens, no frontend JS dependency/CDN loading. |
| Recommendation | Evaluate a separately approved hash-locked build-tool environment or reproducible reviewed wheel with digest/provenance. --no-build-isolation alone is not a fix: it needs an explicitly prepared trusted toolchain. Evaluate binary-only installs only after an approved wheel exists for the source-only dependency. |
| Verification/status | Source/lock review plus real build log and prior lockfile-run evidence; Open. No new dependency/tool was installed or hashes weakened. |
| Residual/readiness | No complete supply-chain attestation/source audit. Require a concrete tooling plan before future privileged backend/build expansion; acceptable residual for narrowly reviewed current development. |

### SEC-005 — Snapshot consistency across public JSON files

| Field | Assessment |
| --- | --- |
| Component/evidence | [main.py](../main.py), save_json/main; [briefing.py](../intelligence/briefing.py), main; [app.js](../assets/js/app.js#L189), independent fetchJSON calls. Current briefing marker was 07:32:47+01:00 while collection marker was 12:06:14+01:00. |
| Description/classification | Confirmed architectural/operational consistency limitation, not confirmed tampering. Individual file replacement is atomic; the file set has no shared transactional snapshot identifier. |
| Preconditions/boundary | Browser/CDN responses straddle a deployment, or separately generated briefing/data represent different times. |
| Impact/severity/CWE | Mixed counts/provenance/freshness and misleading comparisons; Medium; no specific CWE assigned: this is a consistency limitation, not a demonstrated authentication bypass. |
| Mitigations | Artifact published after successful build, serial production runs, per-source and per-report timestamps, explicit separate daily-briefing status. Failed jobs do not deploy partial artifacts. |
| Recommendation | Evaluate immutable snapshot directories plus one manifest selector or shared snapshot IDs with client consistency checks. Define which independent briefing snapshot is acceptable. |
| Verification/status | Source tracing and actual differing publication markers; Open. No major publication migration attempted. |
| Residual/readiness | Existing UI may show mixed generations; snapshot-bound historical/scanner decisions require a reviewed consistency design before deployment. |

### SEC-006 — Cache distribution, provenance and queue limitations

| Field | Assessment |
| --- | --- |
| Component/evidence | [epss_cache.py](../collectors/epss_cache.py), [cache.py](../collectors/cache.py), both production cache steps; actual cross-run restore and immutable-key reservation warning. |
| Description/classification | Operational/architectural limits: local checksums are not authenticity, structural CSV validity does not prove publisher population completeness, and GitHub cache storage is not a durable global high-water mark. |
| Preconditions/boundary | Publisher compromise/schema drift, privileged cache writer, eviction/deletion, save failure, historical workflow rerun or rollout overlap. Ordinary PR caches do not populate current main production caches. |
| Impact/severity/CWE | Missing/older data, repeated downloads, delayed freshness; Low under current privilege assumptions; related CWE-345, not proof of forged data. |
| Mitigations | Main-only production cache steps, read-only/no-cache PR CI, strict source/schema/date/full-data validation, atomic replacement, 6h refresh/48h source age and downgrade rejection against a valid restored dataset. EPSS limits remain 32 MiB gzip / 64 MiB expanded / 4 KiB line / two million records. |
| Recommendation | Monitor cache limits/eviction and source age; skip known duplicate saves if separately scoped; evaluate a durable provenance/high-water design only if required. Preserve validated fallback and unknown metrics. |
| Verification/status | Existing EPSS/cache/budget regressions plus actual restore/reuse; Open limitations. Shared queue: max retains up to 100 pending runs; saturation can reject more and dispatch order is not guaranteed. |
| Residual/readiness | Finite jobs do not guarantee queue wait under runner outages/approval changes. Same-privilege local filesystem writers remain trusted: allowed filenames/unique temporary files limit traversal/races, but caches are not a sandbox against an attacker who can replace workspace directories/symlinks. Peak memory can be hundreds of MiB; no total RSS cap. |

### SEC-007 — Frontend schema/header defence in depth

| Field | Assessment |
| --- | --- |
| Component/evidence | [index.html](../index.html#L8), [app.js](../assets/js/app.js#L34), [style.css](../assets/css/style.css). One public HEAD response exposed no CSP, X-Frame-Options, HSTS, Referrer-Policy or nosniff header in this inspection; Pages API independently reports https_enforced=true. |
| Description/classification | Partial client JSON validation/unbounded browser JSON loading and header-delivery limitations. Low defence-in-depth risk; no stored/DOM XSS execution established. |
| Preconditions/boundary | Malformed/large same-origin publication or hostile framing; external source text enters DOM helpers. A publisher able to replace scripts is a stronger trust compromise. |
| Impact/severity/CWE | Rendering failure/resource use or misleading embedding; Low; CWE-20/CWE-770 context. No CWE-79 vulnerability is asserted without an executable sink. |
| Mitigations | createElement/textContent, no evaluated HTML/JS sinks found, HTTP(S)-only links with noopener/noreferrer, fixed encoded NVD destination, no sensitive browser storage or third-party JS/font resources, restrictive early meta CSP and meta no-referrer. |
| Recommendation | Add a bounded client schema/size policy before user file tools; evaluate hosting/edge headers through separate approval. [CSP meta delivery](https://www.w3.org/TR/CSP3/#meta-element) cannot enforce frame-ancestors, sandbox or report-only mode. frame-src:none governs child frames, not framing by another origin. Meta CSP/referrer are HTML controls, not demonstrated server headers. |
| Verification/status | 20 freshness and 10 new offline helper/static-security cases; source inspection of all HTML/CSS/JS; Open limitations. No browser/PC automation or responsive verification. |
| Residual/readiness | Safe text rendering does not establish semantic safety, complete record validation, full CSP browser behavior or global header coverage. Feature-specific browser limits/CSP review required before OCR/workers/utilities. |

### DEP-001 — Requests CVE-2026-25645

| Field | Assessment |
| --- | --- |
| Component/evidence | Requests 2.32.5 was affected; main now pins and production installs 2.34.2. [Maintainer advisory](https://github.com/psf/requests/security/advisories/GHSA-gc5v-m9x4-r6x2), [alert #1](https://github.com/DreisterMeister/3st-cyberintel/security/dependabot/1), production run above. |
| Description/preconditions/boundary | Predictable temporary-file reuse in direct extract_zipped_paths calls with attacker-controlled local temporary storage. No direct application usage was found; ordinary Requests HTTP usage is not the affected utility path. |
| Impact/severity/CWE | Potential attacker-supplied extracted-file reuse; published Moderate, CVSS 3.1 4.4, CWE-377. No application exploitability was claimed. |
| Mitigations/remediation | Official 2.34.2 universal wheel/sdist hashes, unchanged transitive pins, approved Python 3.12 lock workflow, 3.12/3.13 regressions and owner-approved PR #12 integration. |
| Verification/status | Actual production Requests 2.34.2, pip check/tests successful; GitHub state=fixed at 11:19:32Z; Fixed/integrated. No manual alert dismissal or closure. |
| Residual/readiness | This resolves this advisory, not all dependency/security risk; SEC-004 and future advisory monitoring remain. |

## Daily briefing persistence alternatives

These are evaluations only; none is selected or provisioned.

| Alternative | Advantages | Disadvantages and migration requirements |
| --- | --- | --- |
| Dedicated generated-data branch | Separates bot-produced JSON from reviewed source; can narrow destination policy. | Still needs a write identity and validated cross-branch consumption; define data schema/provenance, retention, deployment trigger and concurrency. Does not solve narrative safety alone. |
| Validated artifacts | Avoids bot main commits; supports immutable run-linked outputs. | Artifacts expire and need an authorized, provenance-checked retrieval/deploy path, manifest and latest-valid selection. Define retention, failure recovery and token boundaries before migration. |
| Separate deployment architecture | Can publish validated code/data together with explicit snapshot selection. | More operational/configuration scope; review hosting permissions, triggers, atomicity and rollback; owner approval required. |
| Automated reviewed PRs | Uses ordinary review/check/audit controls; compatible with required PR gates. | Daily review burden and latency; define bot identity, generated-file restrictions, validation and conflict handling. Default-token PR-trigger behavior must follow current GitHub approval semantics; do not assume automatic CI. |

Recommendation: decide AI output safety and desired review policy first, then select a concrete persistence/deployment plan. Preserve the current approved exception meanwhile; do not add privileges/bypasses just to satisfy an imagined deployment trigger. [GitHub token-trigger documentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow) supports the distinction between default-token push and independently scheduled deployment.

## Verified controls and collector assessment

| Boundary | Verified controls / remaining limitation |
| --- | --- |
| AI authority | Only two narrative fields accepted; duplicate/unexpected fields blocked. Metrics, CVE/source IDs and recommendations are locally constructed. Final validation applies to AI and fallback; final integrity failures and unexpected costs remain fatal. No application tool dispatcher, shell/eval path or model-controlled endpoint. Semantic narrative risk remains open. |
| HTTP/retries | Fixed HTTPS source/API constants, certificate verification never disabled, finite timeouts and at most three attempts per URL; bounded Retry-After handling never retries earlier than requested. Redirect policy is explicit. AI runs outside collector budget. |
| RSS/NVD | RSS still requires complete current aggregate (future per-source resilience remains planned). NVD validates stable counts/page progress, duplicate IDs, timestamps and finite CVSS; rejected records counted but not published. Source/schema changes fail closed rather than inventing values. |
| KEV/EPSS | KEV validates declared count/required records before assigning False; unknown stays None on failure. EPSS validates all observed rows, duplicates, finite ranges, metadata/gzip EOF and resource ceilings; missing matches stay None. Structural success cannot authenticate truth/complete coverage. |
| Cache/publication | Fixed allowed RSS/NVD filenames, source/schema/timestamp/expiry checks, validated fallback, original cache times, copied inclusive seven-day NVD publication window and atomic replacement. EPSScache full dataset supports arbitrary IDs. No cache/environment in actual Pages artifact. Multi-file/browser consistency remains SEC-005. |
| Actions | Six workflows use commit-pinned actions. Repository requires SHA pinning, default token read, no workflow review approval grant; PR CI uses read-only token/nonpersistent checkout/no production secrets/cache/collectors. Fork policy requires approval for all external contributors. Main deploy job scopes Pages/OIDC writes; briefing intentionally has contents:write. No pull_request_target or untrusted-context shell interpolation found. |
| Frontend | Same-origin JSON fetch, safe text DOM, allowed URL schemes, protected new-window links, no external JS libraries and no sensitive local/session storage use. Full visual/browser validation is outside evidence. |

MIME allowlisting is not uniformly enforced; JSON/XML/CSV structure is checked instead. Cache content is revalidated but not cryptographically authenticated. Upstream authenticity/schema stability, source completeness, silent provider omissions and application-wide memory/CPU limits remain assumptions/limitations, not silently fixed controls. KEV release timestamps are parsed as timezone-aware but do not have an upstream-age/future policy; live NVD publication scope relies on its fixed API query and syntactic timestamp validation, whereas cached NVD records receive the explicit inclusive window filter. RSS/NVD/KEV freshness therefore means collection/snapshot age, not authenticated source-release age; EPSS alone exposes and enforces its parsed dataset age. Review source-specific freshness policies before additional providers rather than claiming a uniform source-age guarantee.

## Future architecture threat model and preserved roadmap

| Planned surface | Boundary/threat | Required before deploying that feature |
| --- | --- | --- |
| Expanded news | New publishers and licensing, optional-feed failure coupling, more attacker-influenced AI text. | Preserve current three feeds; prioritise heise/BACS; verify all approved candidate feeds/rights/attribution (including heise images), German/English filters, original links and per-source validated LKG/freshness within budgets. Decide AI-001 exposure. |
| CVE/source menu | Untrusted IDs/references and misleading exploit-existence claims. | Accessible keyboard/focus menu; verify official NVD/Exploit-DB/CVE.org/vendor URL formats; fixed trusted origins, ID validation, safe links, explicit user-selected destination and distinction between search and confirmed reference. |
| Historical scanner | Uploaded images/XML/text/OCR and uncertain software applicability. | Preserve manual software/vendor/version, Nmap text/XML and drag/drop screenshot/photo paths; independent historical index beyond seven days, user-confirmed extraction, local OCR by default, reviewed library/supply chain and file/image/parser/worker budgets. Metrics/advisories/provenance and potential-match labels remain deterministic. |
| Passive OSINT | DNS/RDAP/ASN/geolocation/crt.sh/reputation results, API quotas and confidential indicators. | Review official provider terms/auth/current limits for VirusTotal, AbuseIPDB, URLhaus and all approved sources; distinguish scheduled from explicit lookup, prefer existing reports/hash lookups, disclose destinations, never automatically upload files/confidential URLs or visit suspicious URLs. |
| Authenticated backend | Private keys, SSRF/proxy abuse, logging/privacy and resource/cost exhaustion. | Separately evaluate Workers and suitable alternatives; owner approval before selection/provisioning/paid use. Server-side secrets, fixed upstream allowlists, strict validation, SSRF prevention, restricted CORS, time/size limits, quotas/rate/abuse protection and no sensitive logging/arbitrary proxy. No infrastructure provisioned here. |
| Local utilities | Sensitive hashes/files/JWTs, unsafe decoding, algorithm ambiguity and browser exhaustion. | Preserve Hash Analyzer, Checksum Calculator, Encoder/Decoder and JWT Decoder in Phase 8. Local-only processing, no input persistence/transmission; candidate identification (raw versus structured hashes), native Web Crypto where supported, audited fallback libraries/test vectors, bounded workers, safe DOM/CSP, no claim decoding verifies JWT signatures. External reputation remains separate and explicitly initiated. |

All previously approved provider candidates and algorithm/encoding lists remain in ROADMAP.md/ARCHITECTURE.md, including Exploit-DB, OSV/GitHub/vendor advisories, heise/BACS and additional news sources, hash families/password formats and timestamp conversions. Planned Intelligence order, SECURITY TOOLS, UTILITIES and preserved SYSTEM/dark identity remain. Phase 8 insertion preserves scanner 7.1–7.5 and renumbers UI/UX to 9, final audit to 10 and stable release to 11. No active scanning, exploitation, suspicious-file execution or password cracking is authorized.

## Regression evidence and change control

Actual local Python 3.13.14: pip check passed; **328 tests in 1.367s**, **327 regular passes**, **one original expected failure**, zero unexpected failures/errors. **38 new Python tests** in test_interim_security.py; all existing 290 retain their intended coverage. Existing mock fixtures were adapted to streamed bytes and stronger HTTP options, not relaxed. The expected-failure decorator and assertion in test_unsafe_qualitative_recommendation are unchanged.

JavaScript: node --check assets/js/app.js passed; existing **20 freshness cases** and **10 new security cases** passed, **30 total**. New cases use Node VM stubs and synthetic strings, not a browser or production payload execution. No dependencies, workflow permissions/schedules, protection settings or production persistence architecture changed. Actual [PR #13](https://github.com/DreisterMeister/3st-cyberintel/pull/13) feature head `782c5db9b286a8613bc0aaa745a38a7924868091` passed [Python 3.12 CI run 46878578024](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46878578024): CPython 3.12.16, pip check successful, **328 tests in 0.434s**, 327 regular passes / one preserved expected failure / zero unexpected failures or errors. [CodeQL run 46878575363](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46878575363) passed Python, JavaScript/TypeScript, Actions and aggregate checks on that exact head. Documentation follow-ups require their own current-head verification; local success alone is not production compatibility proof. PR #13 remains open and unmerged; no audit remediation deployment is claimed.

## Remediation priorities and Phase 6.0 readiness

| Readiness class | Decision / requirement |
| --- | --- |
| Blockers before general feature development | No newly established universal blocker after the scoped fixes are accepted; merge this audit PR only after exact-head CI/CodeQL and owner review. Do not treat branch-only remediation as deployed. |
| Before deploying affected future features | Constrain or explicitly decide unresolved AI narrative risk before adding new AI-fed sources; approve provider/licensing policy and per-source resilience before feed expansion. Historical/scanner tools need applicability/snapshot/file/OCR limits; authenticated tools need backend/SSRF/privacy/quota design; utilities need local privacy/CSP/worker/library review. |
| Conditional continued-development residuals | AI-001/002/003 and EX-001 remain open; owner must understand narrative is unverified and cannot be an authoritative action source. SEC-003/004/005 remain tracked with narrowly scoped development and explicit owner merge approval. |
| Operational/defence-in-depth | SEC-006/007: monitor cache/resource/source-age/queue behavior, avoid misreading duplicate immutable-key warnings, plan client/schema/header improvements and manual responsive checks. |

**Final recommendation: Conditional Go for isolated, reviewed development; no blanket production feature authorization.** If the owner requires guaranteed safe free-form AI narrative, or server-enforced review gates before any development, those policies are not satisfied and the corresponding work must wait for a separate decision/remediation. Passing tests and CodeQL do not override these conditions.
