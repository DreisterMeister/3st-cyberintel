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
| KEV integrity | Single direct GET; limited catalog schema/completeness validation; duplicate IDs collapse in a dictionary. False membership is trustworthy only after successful catalog validation. No shared retry integration yet. | 5.5b.3.2, not implemented here. |
| EPSS integrity/resources | Direct gzip download and CSV parsing; requested scores checked downstream, without comprehensive dataset/resource bounds or shared retry integration. | 5.5b.3.3 and 5.5b.4. |
| Runtime budget | Per-request timeouts/retry limits do not establish a single end-to-end deadline; NVD pagination and AI retries consume workflow time. | 5.5b.4. |
| Freshness visibility | Cached RSS/NVD may be up to 48 hours old; frontend largely uses boolean source status and overall publication age instead of detailed source freshness. KEV/EPSS caches are absent. | 5.5c and 5.6. |
| Snapshot consistency | Individual JSON replacement is atomic, but multi-file publication is not a transaction; briefing has an independent generation time/dataset. | 5.5b.4 / 5.7. |
| Local cache hygiene | DEV-02 adds an explicit `.collector-cache/` ignore rule. This mitigates accidental tracking, but ignored files can still be force-added and caches must never contain secrets. No secret exposure was established. | Retain hygiene checks; review cache handling in 5.7. |
| Tooling supply chain | Runtime installs require hashes and Action uses are SHA pinned; lockfile generation installs `pip-tools==7.6.2` without hashes for its tooling environment. | 5.7; do not change dependencies here. |
| PR execution boundary | PR CI executes untrusted candidate code on an ephemeral hosted runner with only `contents: read`, no persisted checkout credentials or production secrets. Runtime hashes do not pin pip's temporary isolated source-build tooling. Workflow changes still require review; required-check enforcement is not enabled by adding YAML. | Phase 5.7; verify first real Python 3.12 PR run before relying on the check. |
| Diagnostic AI boundary | `test-openrouter.yml` prints provider content and usage without the production semantic validation/cost guard. No evidence of a secret disclosure is established by this inspection. | 5.7; do not run the diagnostic here. |

Missing CVSS/EPSS/KEV must remain unknown. KEV `False` is catalog absence, not proof of no exploitation. Last-Known-Good caches must survive failed or incomplete live collection. Future scanner/OCR input must be untrusted and software detection must not overstate vulnerability applicability.
