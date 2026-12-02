# Security findings and review register

Recorded 2026-12-02 from repository inspection and owner-provided findings. This is not a complete security audit, production configuration assessment or proof of exploitability. Onboarding execution and verification history are recorded in PROJECT_STATUS.md.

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
