# Roadmap

Owner-provided plan, recorded 2026-12-02. Phases are not completion claims unless explicitly identified below.

## Baseline

The owner confirms completion of 5.5a, 5.5b.1, 5.5b.2 and 5.5b.3.1. Repository code and regression tests show shared retry support, collector resilience, RSS completeness handling and NVD pagination/validation. Historical phase acceptance records are not present in this checkout. Completed onboarding work is recorded in PROJECT_STATUS.md.

| Phase | Planned work |
| --- | --- |
| 5.5b.3.2 | CISA KEV Collector Hardening: implemented and verified locally and by Python 3.12 CI/CodeQL in PR #9; merged as PR #9 and production-verified by run 46857927954. |
| 5.5b.3.3 | FIRST EPSS Collector Hardening: implemented with bounded download/decompression and full observed-row validation; local/Python 3.12 CI/CodeQL verified in PR #9, merged as PR #9 and production-verified by run 46857927954. |
| 5.5b.4 | Merged in PR #10; automatic production run 46861113023 verified within budget with normal mode. Scheduled daily briefing execution remains unverified. |
| 5.5c | Merged in PR #10; published metadata and frontend assets verified. Responsive visual verification remains pending. |
| 5.6 | Validated persistent full-dataset EPSS caching implemented on feature branch; local 290 Python / 20 JavaScript cases pass. Python 3.12 CI/CodeQL passed for feature head a5964b8 in PR #11; subsequent revisions need current-head checks. Owner merge and production verification required. |
| 5.7 | Interim Security Audit, including the daily briefing direct-main-push exception, conflicts with proposed required PR reviews/status checks, bot identity and least-privilege alternatives, token/permission scope, effective deployment triggers, update races and auditability; reassess AI-001 through AI-003 and tooling supply-chain controls. |
| 6.0 | Additional Intelligence Sources. |
| 7.1 | Historical Vulnerability Search Architecture. |
| 7.2 | Manual Software and Version Scanner. |
| 7.3 | Nmap Text and XML Import. |
| 7.4 | Screenshot and Photo OCR. |
| 7.5 | Scanner Security and Regression Tests. |
| 8.0 | UI/UX Improvements. |
| 9.0 | Final Security Audit and Production Hardening. |
| 10.0 | Stable Release v1.0.0. |

## Future design constraints

Evaluate Exploit-DB, OSV, GitHub Security Advisories and vendor advisories through official interfaces, licensing and data quality before integrating them. No paid API use without explicit approval.

Historical vulnerability search must operate independently of the current seven-day dashboard dataset. Design a historical source/index and applicability model before implementing the scanner. Software/version detection alone must not be labelled confirmed vulnerability applicability; verify affected versions, configuration and vendor guidance.

Prefer local, privacy-preserving screenshot/OCR processing. Treat manual input, Nmap text/XML and OCR output as untrusted. Define parser limits, safe handling and regression coverage before exposing import features. These capabilities are future work, not current product features.

The Phase 5.7 review is a roadmap commitment, not a newly scheduled automation or permission to execute workflows. Owner review is required for production changes.

Before Phase 6.0, prepare a separate dependency remediation PR for Requests GHSA-gc5v-m9x4-r6x2 / CVE-2026-25645 (upgrade to >= 2.33.0 with verified hashes and Python 3.12 regressions). No dependency change or alert dismissal is included in collector resilience work. Phase 5.6 requires owner review and production acceptance; Phase 5.7 audits the cache consistency/queue limitations before additional source work.
