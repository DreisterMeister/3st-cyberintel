# Security findings and review register

Recorded 2026-12-02 from repository inspection and owner-provided findings. This is not a complete security audit, production configuration assessment or proof of exploitability. Onboarding execution and verification history are recorded in PROJECT_STATUS.md.

## Phase 6.3 current assessment and integration evidence

PR #14 is integrated as `da686439e62cfa22f7f67031a435ac1d7f5288e1`; automatic production run 46885247881 passed 384 Python 3.12 tests (one expected failure), collected 4/4 feeds / 65 articles including heise, persisted each independent news cache, reused validated EPSS data and deployed Pages in normal mode. Runtime about 21.8 seconds. Artifact listing excluded internal cache/environment files; no credential disclosure observed. Static published navigation/filter inspection is not responsive/accessibility verification. Cross-run news LKG fallback and live AI/scheduled briefing remain unverified. Historical audit evidence remains unchanged.

Phase 6.3 adds strictly bounded optional public GitHub-reviewed advisory metadata **after** core collectors, with no token/privilege increase, fixed HTTPS endpoint, identity/no-redirect streaming, strict JSON/ID/alias/date/package validation, safe bounded cursors, 30-second remaining-budget child limit, complete observed-window validation and reuse of the established atomic 48-hour LKG envelope with a 4 MiB cap. Failed refresh never replaces LKG; expiry is rechecked after the attempted refresh. Additional-source failure is independent of core availability. Provider/publication/normalization limits and the narrow modification-window coverage are documented in VULNERABILITY_SOURCE_REVIEW.md; no global advisory completeness, package applicability or cryptographic authenticity is implied.

NVD references are retained only through fixed provider path/ID and exact CVE checks; vendor destinations require a reviewed origin plus NVD tagging. No arbitrary discovered URL, payload, vendor page or OSV record is fetched. Search links are explicitly searches; NVD-listed associations do not establish current publisher verification or exploitation. Withdrawn GitHub records are historical; NVD-rejected records suppress new associations. CVSS/EPSS/KEV and deterministic recommendations stay independent. New reference/package data is excluded from OpenRouter preparation, and the news allowlist/output contract are unchanged. **AI-001/002/003 remain open.**

The source disclosure uses safe DOM text and fixed validated links, native accessible controls, focus/expanded state, keyboard navigation, Escape restoration and outside/focus-leave closure. Tests do not establish actual browser/screen-reader behavior. Client JSON-wide byte/schema limits and response-header delivery remain SEC-007; snapshot consistency SEC-005, shared-IP throttling/window/cache/provenance/resource amplification SEC-006, review enforcement SEC-003 and build-toolchain integrity SEC-004 remain open. EX-001 is unchanged as an intentional architectural exception, not a confirmed new vulnerability. DEP-001 remains fixed through its prior integration. No new vulnerability is asserted merely because a provider is deferred.

GitHub CC BY 4.0 attribution, original links and normalization disclosure are implemented. Broader Exploit-DB CSV redistribution requires a concrete metadata rights/notice/source-publication policy; its GPL repository and service terms must not be treated as a blanket grant without compliance. OSV has upstream-specific licences and no bounded all-CVE dashboard lookup contract established here. The permitted search/NVD-link fallbacks are implemented; no payload, licence bypass or unapproved backend/dependency is introduced. Local 450 Python / 130 JS cases pass with the original expected failure preserved; feature PR checks remain separate evidence.

## Phase 6.1–6.2 current boundary and integration status

PR #13 is integrated as `cb26243a8e7dc49914d8cbb45ae349c350b13b17`; automatic [production run 46880011291](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/46880011291) passed hash installation, pip check, 328 Python 3.12 tests (one expected failure), normal collection and Pages deployment. All original feeds, NVD and KEV worked with the bounded transport restrictions; EPSS reused its validated prior-run cache with original times. The published artifact listing excluded internal cache/environment files. SEC-001 is integrated and this collector/cache compatibility is production-verified. SEC-002 is integrated and regression-verified; **live AI/provider credential-echo behavior remains unverified**. No production secrets were accessed and no live AI/scheduled-briefing verification is claimed. The historical audit report remains unchanged.

Expanded public news is separated from AI by a fixed original-three source-ID allowlist before article selection/context. Reviewed endpoint assignment plus ID/name/language/HTTPS article-host validation rejects spoofed display names, unknown sources and ambiguous legacy records. heise does not enter AI context or displace original candidates. No changes to CVE context, deterministic metrics/recommendations or AI output validation. **AI-001, AI-002 and AI-003 remain open**; allowlisting cannot make a permitted publisher's narrative safe. Any AI-source expansion requires separate owner approval.

Per-feed exact-schema LKG envelopes have fixed ID-based paths, 1 MiB I/O limits, 48-hour expiry, original times, duplicate/non-finite rejection, endpoint/provenance binding and atomic interruption-safe replacement. Old aggregate caches are left intact and not promoted into new source snapshots. Explicit partial/fresh/cached/skipped status avoids presenting optional-source failures as complete live coverage. News has bounded source/aggregate selections and child deadlines reserving downstream collection time. Remaining limitations: cooperative parsing/timeout overhead, same-privilege filesystem/cache writers, HTTPS/publisher trust rather than cryptographic authenticity, GitHub eviction/queue/persistence limitations, unknown publisher coverage and collection-age versus article-age distinctions. SEC-006 remains open.

[Provider review](NEWS_SOURCE_REVIEW.md) records heise's revocable title/link permission and excluded images; BACS reproduction consent and source binding remain gates, and other candidates stay disabled until their specific transport/rights review is complete. Existing original-feed use is preserved without asserting a new blanket licence. Rights/endpoint changes require monitoring; no access controls were bypassed.

Safe DOM rendering and bounded news pagination/filtering have 38 new offline frontend cases. Client JSON loads remain outside a complete byte/schema boundary; browser rendering, accessibility and global response headers remain unverified. **SEC-003/004/005/006/007 and EX-001 remain open**. No protection settings, build toolchain, production permissions/workflows or briefing persistence migration changed. EX-001 remains an intentional architectural exception, not a newly confirmed vulnerability. DEP-001 remains fixed through the previously verified integration. Phase 6.3 is next; no scanner/OCR/OSINT/utilities implementation is included.

The sections below preserve prior audit/onboarding evidence and its historical then-pending statuses; current integration statements above take precedence.

## Phase 5.7 current assessment

The full [Interim Security Audit](INTERIM_SECURITY_AUDIT.md) contains classification, evidence, preconditions, trust boundaries, impact, severity/CWE, mitigations, remediation, verification and residual risk for every current finding. Historical records below preserve the earlier descriptions and evidence; their then-pending states do not override this table.

| ID | Severity / classification | Current status |
| --- | --- | --- |
| AI-001 | Medium; confirmed unsafe narrative acceptance | Open; original expected failure/assertion unchanged. Free-form semantic safety is not solved by more keyword patterns. |
| AI-002 | Medium; RSS indirect-injection architectural risk | Open; selected synthetic tests are not universal prompt-injection prevention. |
| AI-003 | Medium; CVE-description indirect-injection architectural risk | Open; metrics/IDs remain deterministic but narrative risk remains. |
| SEC-001 | Medium; confirmed missing HTTP/cache resource bounds | Remediated on audit branch with streaming byte limits, strict cache bounds/JSON, atomic cleanup and explicit redirect/encoding policy; not deployed. |
| SEC-002 | Medium; confirmed provider-output validation gap, exposure conditional on upstream echo | Remediated on audit branch: constrained model metadata, exact active-credential echo checks, restricted usage logging and guaranteed AI response cleanup. No real credential exposure established. |
| SEC-003 | Medium; main review/check-enforcement policy risk | Open. Effective active ruleset 28476510 prevents deletion/non-fast-forward only; no required PR/review/status checks. Owner configuration decision; no rule changes. |
| EX-001 | Medium; intentional persistence exception, not a confirmed vulnerability | Assessment completed, exception remains open. Current default-token configuration and historical successful bot push inspected; no automatic downstream deployment from that push demonstrated. Persistence migration requires separate approval. |
| SEC-004 | Medium; runtime lock/build-tool integrity boundary | Open. Actual sgmllib3k source build installs isolated tooling outside runtime hashes; lock tooling also lacks a fully hashed toolchain. No compromised dependency established. |
| SEC-005 | Medium; multi-file publication consistency risk | Open; separate atomic files/briefing timestamps do not create a shared transactional snapshot. |
| SEC-006 | Low; cache/provenance/concurrency operational limits | Open; actual EPSS cross-run reuse verified, but authenticity, complete source population and durable global monotonicity are not proven. |
| SEC-007 | Low; frontend schema/header defence in depth | Open; safe text/link helpers verified offline, no executable XSS sink established. Partial client schemas, browser resource and header-delivery limits remain. |
| DEP-001 | Published Moderate / CVSS 4.4 / CWE-377 | Fixed/integrated. PR #12 merge b0bdba4; main and actual production install Requests 2.34.2. GitHub alert #1 reports fixed_at=2026-12-02T11:19:32Z; no manual dismissal/closure. |

**Readiness: Conditional Go**, subject to owner acceptance/exact-head audit PR checks. New AI-fed sources, scanner/OCR, authenticated OSINT and local utilities have separate security prerequisites in the audit. No new dependencies, production permissions, schedules, protection rules or persistence architecture changed. No complete-security/compliance claim is made.

## Historical register — preserved pre-audit context

The following onboarding/SEC-DEP entries are retained as historical snapshots. In particular, old references to absent caches, pending CI, unverified rules and open DEP-001 are superseded by the Phase 5.7 evidence above; AI-001/002/003 and EX-001 remain unresolved.

## Existing controls

Security by Design, Defense in Depth and Least Privilege are engineering requirements. Existing implementations include strict collection/report validation, deterministic metrics and recommendations, tri-state unknown values, validated RSS/NVD fallback caches, temporary-file replacement, bounded shared retries, finite HTTP timeouts, SHA-pinned Actions, hashed runtime dependencies, safe DOM text rendering and restrictive meta CSP. Coverage varies by component; see ARCHITECTURE.md. Secrets must never enter frontend assets, published JSON, logs or caches.

## Known unresolved AI findings

| ID | Finding | Evidence and residual risk | Status |
| --- | --- | --- | --- |
| AI-001 | Insufficient Semantic Output Validation | `report_builder.parse_ai_response` constrains JSON structure and patterns but can accept unsafe qualitative recommendations in narrative fields. `test_unsafe_qualitative_recommendation` is explicitly marked expected failure. Deterministic recommendation sections do not prevent malicious advice in AI narrative. | Open; not resolved. |
| AI-002 | Indirect Prompt Injection via RSS | Untrusted RSS titles/source text enter AI context after sanitation. HTML removal, length caps and a trust-boundary system prompt reduce exposure but cannot remove plain-text instructions or guarantee model compliance. | Open; not resolved. |
| AI-003 | Indirect Prompt Injection via CVE Description | Sanitized CVE descriptions enter AI context. The same semantic instruction-following risk remains even though metrics and recommendations are generated independently. | Open; not resolved. |

Preserve `tests/test_prompt_injection.py::TestPromptInjection.test_unsafe_qualitative_recommendation`. Never remove, disable or weaken it to hide AI-001. Keep synthetic deterministic regression tests distinct from `tests/live_ai_security.py`, which exercises a real provider. Review these findings in Phase 5.7; do not claim full prompt-injection prevention based on pattern checks or unit tests.

## Architectural exception EX-001: daily briefing persistence

**Classification:** intentional, owner-confirmed architectural exception and review item; not a confirmed vulnerability.

`.github/workflows/daily-briefing.yml` checks out main, receives job-level `contents: write`, uses checkout credentials and commits/pushes generated `data/briefing.json` directly to main. This is intentional, owner-approved persistence. A downstream deployment trigger is intended but has not been verified; see ARCHITECTURE.md for the token-trigger limitation. Development agents remain prohibited from direct main pushes and unreviewed production changes.

Potential risks to assess include automation write access to the production branch, bypass of ordinary PR review for generated narrative, impact of compromised dependencies/provider content, concurrent updates/rebase failures, and divergence between briefing and dashboard snapshots. The workflow restores the other collected JSON files before committing the briefing. These are risk considerations, not evidence of a compromise or confirmed exploitable flaw.

DEV-03 adds a dedicated read-only PR test workflow but does not enforce branch protection. Requiring PR reviews or the new check on main may reject the existing bot's direct persistence push, since that generated commit has no PR CI check. Phase 5.7 must assess this before enabling protection; do not grant a broad bypass or weaken controls to keep automation working. Protection/ruleset settings and the bot's effective identity remain unverified. See ARCHITECTURE.md for owner-only recommendations.

**Review scheduled in roadmap: Phase 5.7 – Interim Security Audit.** Verify actual branch protections, effective credentials, write scope, audit trail, deployment trigger behaviour and whether artifact-based persistence or a reviewed alternative is suitable. A default Actions-token push generally needs special consideration for downstream workflow triggering; the effective production mechanism was not verified here. This review item does not authorise workflow execution or changes.

## Other open review items

| Item | Repository evidence / limitation | Planned review |
| --- | --- | --- |
| KEV integrity | Feature branch now validates required metadata, declared count, every record and duplicate IDs/JSON fields with shared retries and bounded body size. Upstream authenticity still relies on HTTPS and trusted publisher; source compromise cannot be ruled out by schema checks. | 5.5b.3.2 implementation tested; PR/production integration pending. |
| EPSS integrity/resources | Feature branch validates every observed row, metadata when present, gzip EOF/trailer and fixed transport/decompression/line/record limits. No official CSV total-count guarantee exists; a valid gzip file omitting complete rows cannot be distinguished from legitimate missing scores. | 5.5b.3.3 implementation tested; integration pending, global budget in 5.5b.4. |
| Runtime budget | Per-request timeouts/retry limits do not establish a single end-to-end deadline; NVD pagination and AI retries consume workflow time. | 5.5b.4. |
| Freshness visibility | Cached RSS/NVD may be up to 48 hours old; frontend largely uses boolean source status and overall publication age instead of detailed source freshness. KEV/EPSS caches are absent. | 5.5c and 5.6. |
| Snapshot consistency | Individual JSON replacement is atomic, but multi-file publication is not a transaction; briefing has an independent generation time/dataset. | 5.5b.4 / 5.7. |
| Local cache hygiene | DEV-02 adds an explicit `.collector-cache/` ignore rule. This mitigates accidental tracking, but ignored files can still be force-added and caches must never contain secrets. No secret exposure was established. | Retain hygiene checks; review cache handling in 5.7. |
| Tooling supply chain | Runtime installs require hashes and Action uses are SHA pinned; lockfile generation installs `pip-tools==7.6.2` without hashes for its tooling environment. | 5.7; do not change dependencies here. |
| PR execution boundary | PR CI executes untrusted candidate code on an ephemeral hosted runner with only `contents: read`, no persisted checkout credentials or production secrets. Runtime hashes do not pin pip's temporary isolated source-build tooling. Workflow changes still require review; required-check enforcement is not enabled by adding YAML. | Phase 5.7; verify first real Python 3.12 PR run before relying on the check. |
| Diagnostic AI boundary | `test-openrouter.yml` prints provider content and usage without the production semantic validation/cost guard. No evidence of a secret disclosure is established by this inspection. | 5.7; do not run the diagnostic here. |

Missing CVSS/EPSS/KEV must remain unknown. KEV `False` is catalog absence, not proof of no exploitation. Last-Known-Good caches must survive failed or incomplete live collection. Future scanner/OCR input must be untrusted and software detection must not overstate vulnerability applicability.

## DEP-001 — Requests temporary-file advisory

**Current status: open; patched on the separate SEC-DEP feature branch, not integrated into main.** Main still pins 2.32.5 and GitHub alert #1 reports open / fixed_at null. Local installed and remediation-branch locked Requests is now **2.34.2**; no manual dismissal/closure occurred. Owner merge approval and GitHub-confirmed resolution remain required before calling the finding fixed.

Verified on 2026-12-02 through [Dependabot alert #1](https://github.com/DreisterMeister/3st-cyberintel/security/dependabot/1) and the [Requests maintainer advisory](https://github.com/psf/requests/security/advisories/GHSA-gc5v-m9x4-r6x2).

- Advisory: **GHSA-gc5v-m9x4-r6x2**, **CVE-2026-25645**; moderate/medium, CVSS 3.1 score **4.4**, **CWE-377**.
- Previous/main version: **requests 2.32.5**; affected range **< 2.33.0**; first patched version **2.33.0**. SEC-DEP selects stable, non-yanked **2.34.2**, supporting Python 3.12/3.13, with official PyPI hashes and the approved Python 3.12 generated lock. All transitive versions are unchanged.
- Vulnerable operation: direct `requests.utils.extract_zipped_paths()` calls can reuse a predictable temporary file pre-created by a local attacker. The maintainer explicitly states ordinary Requests usage is not affected.
- Repository search found no direct call/import of this function in application code. Current HTTP paths use GET/POST, not this extraction utility. The affected package is present, but there is no demonstrated reachable vulnerable application path in this inspection.
- Assessment: no evidence of a material immediate production exposure or a blocker to HTTP collector hardening under current usage. This is a scoped reachability assessment, not a dismissal or proof of absence of all dependency risks.
- Remediation evidence: local hash-verified 2.34.2 installation, successful pip check, 290 Python tests (289 passes / one expected failure) and 20 JavaScript cases. Approved lockfile run 46865296110 regenerated and verified all locked dependencies on CPython 3.12.16. This is distinct from the new PR CI/CodeQL, integration and production verification. At inspection PyPI lists no 2.34.2 vulnerabilities, GitHub reviewed-advisory lookup reports zero applicable entries and the repository has only this one open Dependabot alert. These checks do not prove absence of all supply-chain risks.

The alert remains open. Historical DEV-05 left dependencies/lockfile unchanged; SEC-DEP now changes only Requests on its separate feature branch. System settings and device policies remain unchanged. No advisory environment-variable workaround or TLS bypass was applied. Hash-unpinned lock/build tooling remains a Phase 5.7 review item.

## Phase 5.6 cache boundary and residuals

PR #11 is merged as a491488; automatic production run 46864704781 verified Phase 5.6 cold-cache creation/save, normal mode, published source-age metadata and Pages deployment. Cross-run cache reuse, scheduled daily briefing execution and responsive rendering remain unverified. EPSS now has bounded full-source validation on every load, original source-date expiry, future/schema/source/digest checks, duplicate/finite/range validation and atomic replacement. Checksums do not prove authenticity, and valid gzip/CSV does not prove complete publisher coverage. Unknown/missing scores never become zero. RSS/NVD controls are preserved.

Production writers share concurrency and reject a live dataset older than the validated restored cache. GitHub cache eviction, failed persistence, external writers, historical workflow reruns and rollout overlap prevent a durable cross-run monotonicity guarantee. Shared concurrency uses `queue: max` to retain up to 100 pending runs; queue saturation can reject additional work, and waiting order is not guaranteed dispatch order. No scheduled daily execution or fairness claim is made. Full reload validation costs CPU/memory and shares the cooperative budget; its resource ceilings are not a process-memory or hard-deadline guarantee. Cache files contain public source data only, are ignored and excluded from Pages; they must never hold secrets. Review these limitations, storage growth, rollout ordering and actual workflows in Phase 5.7.

AI-001, AI-002 and AI-003 remain open, with the documented expected failure preserved. EX-001 remains an intentional architectural exception, not a newly confirmed vulnerability. DEP-001 (GHSA-gc5v-m9x4-r6x2 / CVE-2026-25645; main 2.32.5, locally/remediation branch 2.34.2, patched from 2.33.0) remains open pending the separate remediation PR integration before Phase 6.0. No dependency, permissions or device-policy change is part of Phase 5.6.
