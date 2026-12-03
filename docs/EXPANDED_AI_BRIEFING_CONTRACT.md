# Expanded AI briefing contract — Phase 6.8b

Implementation: 2026-12-03 on `codex/phase-6.8b-expanded-ai-analysis`. This document supersedes the earlier **defer expanded prose** decision for the owner-approved scope only. No live inference or new scheduled report has been verified. Existing published reports are not rewritten.

## Owner decision and technical authority

The owner explicitly accepts residual semantic risk in bounded, clearly labelled informational analysis. Universal factual correctness and universal prompt-injection resistance are not acceptance requirements. **AI-001, AI-002 and AI-003 remain open**: a narrative can still contain false claims, misleading associations or unsafe suggestions. A valid reference proves registry membership, not support for every associated statement. An original-source headline is not a verified incident dossier.

Only application code selects/ranks CVEs, copies validated CVSS/EPSS/KEV, creates URLs, generates Recommended Actions, validates a complete report and decides whether to publish. The model controls only validated narrative text and selections from application-assigned source IDs. It cannot supply metrics, CVE identities, actions, URLs, endpoints, tools, commands or publication flags. Plain-text malicious instructions may still occur within prose; they are never executed. Existing sanitization, credential-echo checks, strict JSON boundaries, safe DOM/textContent, CSP and the original expected-failure assertion remain. No claim of semantic remediation follows from this technical isolation.

## Evidence actually supported

- Up to **25** validated original-three news records: The Hacker News, BleepingComputer and SecurityWeek, with exact configured source ID/name/language/HTTPS-host provenance. Legacy ID-less news, heise and additional advisories remain excluded from AI context. Empty/invalid titles and duplicate normalized URLs cannot consume selection slots. IDs `news-1` through `news-25` belong to this report's ordered source registry.
- News context contains sanitized title (300 characters), source name (100), internal ID and a deterministic `group_id`. The latter is a SHA-256-derived hint for identical normalized headlines, **not semantic clustering or confirmation of a shared incident**. The prompt asks for related reporting to be discussed together without inventing relationships.
- Up to **20** independently normalized/ranked CVE descriptions (800 sanitized characters each), source-derived severity and internal `cve-1` through `cve-20` IDs. Duplicate input CVE IDs reject. Deterministic priority vulnerability records remain the existing **top ten**; the larger evidence registry does not expand the authoritative priority scope. Scores/KEV/rankings are not model fields.
- **No RSS excerpts:** the existing [source rights review](NEWS_SOURCE_REVIEW.md) does not establish permission for expanded original-three summary reuse. Untrusted input `summary` or permission-looking fields cannot enable it. Keep title/name/description fields; no article scraping, image retrieval, paywall access, new provider, scanner or inventory input.
- Context JSON is at most **40,000 characters**, with an independent **44,000-character combined system/user message ceiling**. These count Unicode characters, not tokenizer tokens or total HTTP envelope bytes. Limits include IDs/group metadata; source counts are fixed before prompting. Original article URLs are retained locally in validated report sources and never supplied as model-controlled destinations.

## Version 2 output contract

The inner model object must have exactly `schema_version` (integer `2`) and `sections` (one to five objects). Every section has exactly `id`, `text` and `source_refs`. Executive Summary is required; unsupported other sections are omitted. The application puts accepted sections into this order:

| Enumerated ID | Display name | Maximum words |
| --- | --- | --- |
| `executive_summary` | Executive Summary | 300 |
| `major_developments` | Major Cybersecurity Developments | 600 |
| `vulnerability_analysis` | Vulnerability Analysis | 400 |
| `emerging_threats` | Emerging Threats and Trends | 250 |
| `enterprise_impact` | Enterprise and Infrastructure Impact | 250 |

Additional aggregate ceilings: **1,200 narrative words and 12,000 narrative characters**. The individual maxima are not additive allowances. Target 700–1,200 words only if evidence supports it; no minimum, filler or fabricated content is required. Section text must be nonempty, trimmed and plain text. Newlines are allowed; controls/invisible formatting, markup, URLs, credential patterns, explicit metric/CVE claims and existing forbidden numerical-claim patterns reject. These syntax filters are not semantic safety guarantees.

Each section requires 1–45 distinct references, all from the immutable report-local registry. Duplicate/unknown sections or references, unknown fields/versions, wrong types and duplicate JSON keys reject. Inner JSON is bounded to **20,000 characters** including structure/reference overhead; the existing outer **1 MiB identity-encoded response boundary** remains. Non-completed/truncated responses reject, even if their text resembles valid JSON. Credential checking uses decoded JSON and the exact active credential; response bodies are not logged. Outer duplicate JSON keys reject before cost/model decisions. Provider model metadata is bounded printable identifier syntax; choices must be unambiguous. Invalid/nonzero reported cost remains fatal, never hidden by fallback. Missing cost remains unknown rather than asserted zero.

Example (short evidence-supported reports are valid):

```json
{
  "schema_version": 2,
  "sections": [{
    "id": "executive_summary",
    "text": "Source reporting describes software security developments. Headline-only evidence leaves incident details and operational impact uncertain.",
    "source_refs": ["news-1", "cve-1"]
  }]
}
```

## Published representation and compatibility

Expanded reports add top-level `schema_version: 2` and the validated `analysis` object. `sources.news` carries up to 25 locally validated article records; `sources.cves` maps up to 20 local CVE reference IDs to fixed NVD URLs. Section links resolve against those records, never an AI URL. The priority snapshot is still ten deterministic records.

The existing five-heading `content` field remains a bounded compatibility digest: up to 100 words/1,800 characters from each of Executive Summary and Major Developments plus existing deterministic vulnerability/actions/limitations sections. Its original 750-word/12,000-character integrity limits remain. Full expanded text is in `analysis`, not duplicated into legacy prose. V2 omits presentation-v1 metadata to avoid conflicting authority. Legacy published JSON and strictly validated legacy two-field responses remain supported under their original 150-word/2,500-character field limits. Legacy/fallback source presentation retains ten news records; it is not represented as expanded analysis.

The frontend validates v2 structure/limits, registry membership, source provenance, fixed CVE URLs and priority membership before display. Invalid v2 fails closed rather than silently displaying a partial expanded report. It recomputes summary metrics and rule-based recommendations from the priority snapshot. Each displayed analytical section carries **Unverified AI-generated analysis** and a reference-membership warning. Reading order: five available narrative sections, deterministic Recommended Actions, closed Priority Vulnerabilities, closed Referenced Sources, Intelligence Limitations. Snapshot metric cards remain above the narrative; unavailable narrative sections are omitted. Legacy layout remains readable. No unsafe Markdown/HTML renderer or additional asset dependency.

## Cooperative AI execution budget

The former nominal three-attempt **630-second** envelope is replaced by an **AI-only 240-second monotonic cooperative budget**, independent of the unchanged 240-second collector budget. Nominal collection plus AI is 480 seconds, leaving a planning reserve of 120 seconds within the unchanged ten-minute daily job for setup/tests/cache/validation/persistence. This is **not a measured guarantee** that all workflow steps always fit.

At most three header/request attempts use **10-second connect / 30-second read inactivity timeouts**. A new attempt must have more than its full 40-second allowance remaining. Retry-After is never shortened: waits above 30 seconds return the HTTP failure; otherwise the full chosen delay plus another 40-second attempt must fit. Check the budget before and after sleep, after response headers, before/during/after streaming and after validation. Stream reads use 4 KiB chunks under the unchanged byte cap. Returned responses are closed by the caller; retry/discarded/deadline-expired responses close before fallback. Connection/read failures, stream failures and deadline exhaustion permit deterministic fallback only when enabled. Final report integrity and invalid/nonzero costs remain fatal.

DNS, blocking socket reads, repeated trickle reads until a chunk arrives, OS scheduling and bounded parsing cannot be interrupted by cooperative checks. A read can overshoot the deadline; no hard wall-clock guarantee or unsafe cancellation/threading is claimed. The unchanged Actions job timeout is the outer process limit. No workflow timeout, schedule, permission, collector budget or daily bot-to-main persistence change.

## Model/cost and pending verification

Keep the fixed OpenRouter endpoint, `openrouter/free`, **8,192 output tokens**, temperature 0.2 and reasoning disabled; no paid fallback or new feature-dependent response-format setting. For ordinary English, the 1,200-word target plus bounded JSON/reference overhead appears feasible within 8,192 tokens, but this is a planning assessment, **not a tokenizer measurement or model-capacity guarantee**. Character ceilings do not ensure a universal context-window fit. Prefer rejection/fallback on truncation over increasing limits. The [official free-router documentation](https://openrouter.ai/docs/guides/routing/routers/free-router) describes variable available model routing; no actual model, quota, capacity, latency or quality is guaranteed. [Requests timeout documentation](https://requests.readthedocs.io/en/latest/user/advanced/#timeouts) distinguishes inactivity timeouts from total elapsed time.

All development inference is mocked. Actual expanded analytical quality, adherence to section/reference instructions, output-token sufficiency, free-model compatibility and normal scheduled runtime remain **pending a normal authorized scheduled briefing after separate merge approval**. No manual workflow dispatch or live AI request was performed. Actual browser/mobile/screen-reader acceptance also remains pending; offline DOM fixtures do not prove it.

## Regression and integration evidence

PR #22 merged only at approved head `cab1bc8de031731b6a15f4e0ae871f41dcbf7eb0`, with exact-head/main/clean mergeability/five passing checks and full scoped-diff review. Merge `167481235432ab9f8956fdd05308c51a889a384f`; automatic [production run 47104814559](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/47104814559) passed build/Pages, CPython 3.12.16/pip check/**527 tests in 0.652s**, one original expected failure. Public HTML, CSS, scanner_ui.js and nmap_ui.js all returned HTTP 200 and matched the merge text. That verifies deployed implementation assets, not actual browser interaction or this new AI contract. No manual dispatch.

New branch baseline: local Python 3.13.14/pip check, **527 tests in 4.919s**, one unchanged expected failure; **603** JS cases. Existing expected-failure test/assertion is untouched. Three old test expectations are updated solely for approved changes: new local reference/group IDs, 30-second AI read timeout and 15 available news records within the new cap; their allowlist/authority/transport assertions remain. All other existing regression assertions remain.

New synthetic coverage includes versioned/legacy parsing, source counts/allowlist/IDs/exclusions, duplicate keys/identifiers, per-section and aggregate boundaries, cost/model metadata, decoded credential echoes, truncation, hostile structural/prompt-injection fixtures, explicit retained semantic risk, unchanged metric/action authority, retry/deadline/sleep/stream exhaustion/cleanup/fallback and safe ordered DOM rendering. A real Python-produced synthetic report is also passed to the JavaScript renderer, without inference/network requests. Final local and exact-head CI evidence is recorded in project status and the submitted PR after execution.

All unresolved findings and historical verification remain. Draft PR #19 is untouched/unmerged; native OCR 7.4d and backend/provider-policy/free-runtime/provisioning requirements remain deferred. No Cloudflare resources, new provider, dependency, permission, storage capability, live collector, exploit or active scan is introduced.

Final local Python **3.13.14**: pip check passed; **576 tests in 5.503s**, 575 regular passes and one original expected failure (49 added Python tests). All **19 JS files** passed syntax and **660 offline cases** passed (603 existing + 57 new); one additional Python-produced synthetic JSON/JS-renderer case passed. Full scoped diff/whitespace review passed. Exact-head Python 3.12 CI/CodeQL is recorded in the PR after inspection, independently of these local results.
