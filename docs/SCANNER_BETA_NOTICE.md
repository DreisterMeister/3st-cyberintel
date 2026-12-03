# Scanner beta and development notice

Implementation date: **2026-12-03**. Branch: `codex/scanner-beta-notice`. Informational UI only; no new permission, provider, backend or legal-consent mechanism.

## Integration baseline

Owner-authorized PR #21 merged only at exact approved head `4b4161c96c15bfc2ed2d17855e42dfbed2d1a64e`, main target, clean mergeability and five successful current-head checks. Complete 10-file review confirmed docs/offline prototype/tests only, with no production application, dependency, workflow, credential or CSP changes. Merge: `aceee906089d68d1b750885436fdf4643168ebc3`. Local main was fast-forwarded and this UI branch created from that merge.

Automatic [production run 47099301949](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/47099301949) succeeded in build and Pages deployment on that exact merge. CPython **3.12.16**, hash-required Requests **2.34.2** installation, pip check and **527 tests in 1.111s**, one unchanged expected failure. Actual collection was normal: 4/4 fresh feeds, 4,803 NVD CVEs and 1,810 KEV catalog entries. Collector cache restored from run 47092815829 and saved for 47099301949; existing EPSS cache restored. No new EPSS save, complete source history, actual browser acceptance or exhaustive artifact/credential attestation is inferred from those observations. No manual workflow dispatch. The architecture prototypes remain outside the Pages staging allowlist and collector/AI runtime.

Actual local merged baseline: Python **3.13.14**, pip check passed; **527 tests in 5.877s**, 526 regular passes and the original expected failure. **570 existing JavaScript cases passed** before UI edits. This notice feature is not merged or production-verified by the PR #21 run above.

## Scope, lifecycle and consent

SCANNER_NOTICE is defined inside the already loaded `scanner_ui.js`; it creates no DOM until a scanner renderer calls mount. Both Manual Input and the shared Nmap/text/dependency/SBOM renderer prepend one compact status banner. Unrelated Overview/news/briefing/CVE/KEV/EPSS/source pages never mount it. Existing `#scanner` startup navigation reaches the same path; no new routes are added.

One private module boolean records the first scanner notice **per page load**. Switching input methods, clearing forms or returning during the same page session does not reset it. A hard reload creates a fresh module state. No cookies, web storage, identifiers or user-input persistence. The banner's View development notice button explicitly reopens it; no duplicate active notice is created.

The notice labels supported manual/import functionality within provider/format limitations, and lists general historical product/CPE lookup, extended assessment, scalable SBOM assessment and screenshot/photo OCR as planned/unavailable. It explicitly states that incomplete/missing results do not establish software safety. The compact banner remains after dismissal. No lookup consent, candidate selection, validation, provider budget or pending request is approved/altered by Continue, Close, Escape or reopening.

## Accessibility and design

Native `<dialog>.showModal()` provides modal top-layer/background inertness and native keyboard focus containment; Continue to Scanner receives explicit initial focus. Accessible name/description IDs identify the Work in Progress title, development description and results limitation. Continue and Close explicitly dismiss; the native cancel event handles Escape. Focus returns to the connected prior trigger, or the persistent banner button when direct entry had no meaningful trigger. See [native dialog behavior](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/dialog).

Scanner disposal closes/removes the dialog before navigation or input-method replacement, without restoring focus to a removed view. Entry identity checks ignore stale close/cancel events. If native modal support is missing or opening fails, the same content is a dismissible **non-modal region**, with explicit actions/Escape and ordinary keyboard navigation; no simulated modal containment is claimed. There is no new dialog polyfill.

All content uses existing DOM/textContent helpers. CSS is scoped to scanner-development/scanner-beta classes: existing dark surfaces, green action styling, amber status, wrapping controls, viewport-bounded scrolling, small-screen padding and visible focus rings. Existing scripts/styles receive cache-version updates but the number of loaded scripts remains **nine**; no extra script/asset, image, font, network request from the notice, library or CSP capability is introduced.

## Verification and remaining acceptance

Deterministic tests exercise scanner-only scope and direct hash startup, once-per-load behavior, all input-method transitions, Continue/Close/cancel/Escape, focus logic, persistent banner/reopen, navigation and stale events, non-native fallback, absence of notice-caused requests, unchanged provider consent/storage/CSP/script count and all existing scanner cases. Native API calls and lifecycle are mocked; these tests do **not** establish actual browser top-layer focus containment, screen-reader behavior, visual/mobile layout or real keyboard/file-drop acceptance.

Before merge/deployment acceptance, verify in supported browsers: first scanner visit/direct hash; keyboard-only Tab/Shift+Tab/Escape and initial/returned focus; close controls on mobile; scroll at small viewport/zoom; screen-reader title/description; no dialog/banner on other pages; no repeated dialog between input methods; provider consent unchanged and no network calls when dismissing/reopening. No browser/PC control was used by the agent.

PR #19 stays untouched/draft/unmerged. Native OCR 7.4d, expanded AI 6.8b, the backend approval gates and all unresolved findings/expected-failure assertions remain preserved. No infrastructure, production provider adapter, AI behavior, backend prototype or dependency changes are part of this UI feature.

## Final local verification — 2026-12-03

Python **3.13.14**: pip check passed; **527 tests in 4.715s**, 526 regular passes and the unchanged expected failure, no unexpected failures/errors. No Python code, prototype or existing test changes. All **18 JavaScript files** passed syntax; **603 offline cases passed: 570 existing plus 33 new notice cases**. Existing test files/assertions remain unchanged. The native API/lifecycle are mocked; actual browser top-layer containment, keyboard/mobile layout and screen-reader acceptance remain pending.

Complete scoped diff review and whitespace checks passed. CSP, provider consent, request limits, dependencies, workflows and the nine-script count are unchanged. No new notice-caused request or persistence. Exact-head Python 3.12 CI and CodeQL evidence is recorded in the submitted UI PR after inspection; this local snapshot does not claim those checks passed. This new PR is not authorized for merge/deployment. The successful production run above verifies PR #21 integration only, not this notice feature.
