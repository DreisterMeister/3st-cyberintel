# Local OCR architecture and dependency approval proposal

## Owner-approved inspection outcome — adoption blocked

The exact package/CSP/limit proposal below was approved on 2026-12-03, subject to mandatory gates. Its earlier approval-boundary wording is retained as historical design context and is superseded by this outcome. Acquisition and static inspection occurred in an external quarantine; **no OCR application assets or implementation were adopted**. All three archive SHA-512 values and nine payload SHA-256/size values matched. Selected bytes: 28,933,525; payload bytes: 28,904,967; expanded model: 5,199,098; deployed vendor bytes: zero.

The native-code gate failed to establish binary-bound patches/reachability: all six WASM payloads contain WebP decoder strings and the pinned source explicitly links old WebP. Licensing/model provenance and complete native notices also remain unresolved. Under approval sections 3–4, adoption is stopped. See [verified evidence, limits and concrete alternative](OCR_ADOPTION_REVIEW.md) and [per-file manifest](OCR_SUPPLY_CHAIN_MANIFEST.json). No CSP permission was added; worker/network/browser/engine acceptance and Phase 7.4/7.5 remain incomplete. The inspection branch may be submitted only as draft/blocked; it is not a completed OCR feature. No acquired asset is executed or committed.

Assessment date: **2026-12-03**. Branch: `codex/phase-7.4-7.5-local-ocr-scanner`. **Proposal only; no OCR dependency, binary, executable asset, image processor, worker, UI, CSP change or OCR implementation has been introduced.** The owner's Phase 7.4/7.5 request, section 5, explicitly requires approval before introducing dependencies. Existing baseline/integration evidence is in PROJECT_STATUS.md.

## Decision and approval scope

Tesseract.js is a viable browser OCR candidate, subject to approval and the security/acceptance gates below. Propose **Tesseract.js 7.0.0 + tesseract.js-core 7.0.0 + @tesseract.js-data/eng 1.0.0**, self-hosted under fixed versioned asset paths. English LSTM recognition only initially; no arbitrary languages, model URLs, legacy recognition, remote images, OSD/detect or PDF. Read [official release](https://github.com/naptha/tesseract.js/releases/tag/v7.0.0), [pinned API](https://github.com/naptha/tesseract.js/blob/42eae669e4b3a66429d8516f078912cc747a89df/docs/api.md) and [pinned worker selection](https://github.com/naptha/tesseract.js/blob/42eae669e4b3a66429d8516f078912cc747a89df/src/worker-script/browser/getCore.js). Core's `latest` dist-tag returned 6.1.2, but exact 7.0.0 exists and matches runtime 7.0.0's declared major; do not resolve a moving tag or silently substitute 6.x.

Approval requested covers bounded acquisition/verification and project-local vendoring of these exact assets, implementation of the local adapter/review flow, and the two precisely proposed CSP capabilities below. It does **not** authorize deployment/merge, a system install, npm lifecycle scripts, paid services, additional packages/models, backend or unresolved native-code risk acceptance. Native component/provenance/notice and actual network/lifecycle acceptance must pass before any feature PR can be described as ready. If those gates fail, report the blocker rather than silently adopt another version or bypass them.

## Exact package provenance

Read public registry metadata and source/licence text only; no package archive, compiled runtime, WASM or traineddata payload was downloaded or executed. Preserve these metadata snapshots in a future approved manifest; verify archive bytes against SHA-512 **before** selecting files. The registry supplied signing metadata, but its signatures were not independently verified. SHA-512 integrity is not proof of publisher authenticity or a vulnerability audit.

| Package | Official exact archive | Registry integrity (SHA-512 SRI) / source |
| --- | --- | --- |
| tesseract.js 7.0.0 | https://registry.npmjs.org/tesseract.js/-/tesseract.js-7.0.0.tgz | `sha512-exPBkd+z+wM1BuMkx/Bjv43OeLBxhL5kKWsz/9JY+DXcXdiBjiAch0V49QR3oAJqCaL5qURE0vx9Eo+G5YE7mA==`; git `42eae669e4b3a66429d8516f078912cc747a89df` |
| tesseract.js-core 7.0.0 | https://registry.npmjs.org/tesseract.js-core/-/tesseract.js-core-7.0.0.tgz | `sha512-WnNH518NzmbSq9zgTPeoF8c+xmilS8rFIl1YKbk/ptuuc7p6cLNELNuPAzcmsYw450ca6bLa8j3t0VAtq435Vw==`; git `acffef2b66eb44a31df297e11d905f4b39001068` |
| @tesseract.js-data/eng 1.0.0 | https://registry.npmjs.org/@tesseract.js-data/eng/-/eng-1.0.0.tgz | `sha512-mbTumm6KQPUHyzTPQaF3ObXYnx0SqqfV2nabqFVQBwD6Kl7PhGSLSzOlfFTWy0P3BjghaSKA2W9GB19Jk+ZcTg==`; immutable package/model selection below |

Use existing Python/CLI tooling to verify and select allowlisted regular files; no `npm install`, package postinstall, unbounded extraction, links or arbitrary archive paths. Declared combined package unpacked sizes are about 60.6 MB; impose a 64 MiB expanded acquisition budget and reject mismatches. Publish only the selected browser assets/licences, not packages, source maps, Node modules or build tooling. Generate an actual per-file SHA-256 manifest after approval; cross-check catalog sizes/hashes and verified archive provenance before execution. No new compiler/toolchain is approved by this proposal.

## Exact proposed runtime payload

Sizes and SHA-256 Base64 below are **catalog metadata**, not locally verified file hashes. Catalogs: [runtime](https://data.jsdelivr.com/v1/package/npm/tesseract.js@7.0.0/flat), [core](https://data.jsdelivr.com/v1/package/npm/tesseract.js-core@7.0.0/flat), [English](https://data.jsdelivr.com/v1/package/npm/@tesseract.js-data/eng@1.0.0/flat). CDN metadata is a cross-check, not a substitute for the official archive-integrity gate. No CDN execution or model retrieval will be configured in the application.

| Package-relative asset | Bytes | Catalog SHA-256 Base64 |
| --- | ---: | --- |
| runtime `dist/tesseract.min.js` | 62,961 | `AAwn2c0N72Vfd7NscqOJwKsTeTqjHLTXqrVtCcCvvH4=` |
| runtime `dist/worker.min.js` | 111,307 | `V2t99+M5PhN+UYSTV8mttT/nrBu2m/oGzz1hUg8YLG0=` |
| core `tesseract-core.wasm.js` | 4,687,944 | `C8bOPl+70M2JcGzy/XCWDjNy9PAe4kJlsmmQgIqusoY=` |
| core `tesseract-core-lstm.wasm.js` | 3,896,484 | `7vX4svjiDhUGgLIK2uxKYLq6/uOtvoqUWDyB/uRuhoA=` |
| core `tesseract-core-simd.wasm.js` | 4,690,932 | `a2HvTpEbXPV+ZWu/6YPW4rNxGgLdFkFU3doGRWbo4J0=` |
| core `tesseract-core-simd-lstm.wasm.js` | 3,899,472 | `xYtGpMeWwLivzPd1kdW4dbaJa0XUArvOjKpvU2JEezg=` |
| core `tesseract-core-relaxedsimd.wasm.js` | 4,697,227 | `hDB0qlutHMZCG3SoYgF2jO2fJEeV5NgUNUNaYaQM5TU=` |
| core `tesseract-core-relaxedsimd-lstm.wasm.js` | 3,905,767 | `hhpTbPnvjmPLZE1XurOcOI8399a29gAkt0HF9rOaWbM=` |
| English `4.0.0_best_int/eng.traineddata.gz` | 2,952,873 | `RbTLNGckrBd08cNvQvGCuIe82yjr5j5v/5CsQfP8/5E=` |

**Nine payload files: 28,904,967 bytes (about 27.57 MiB)**, plus licences/notices/manifest. Approval ceiling: **32 MiB added deployed vendor content including all notices**; exact final total must be measured after verification, not guessed. Include the six variants required by the versioned directory-selection contract; only one LSTM variant is expected to load per OCR job. The `.wasm.js` builds embed WASM; separate `.wasm`/alternate `.js`, source maps and legacy language data are not needed for this configuration. A three-LSTM-file-only package would reduce payload to 14,828,864 bytes but departs from the full-directory recommendation; not the selected compatibility proposal.

Expected first-job source payload for API + worker + one LSTM core + English is about **7.0 MB before HTTP compression**, not a measured browser transfer/startup time. Keep the API lazy-loaded on explicit Recognize, never file drop. Selected model is integerized **best**, not `tessdata_fast`; do not mislabel it. Browser/CPU/model accuracy and startup cost are unverified. Public static HTTP caching may reduce repeat asset transfer, but disable library IndexedDB model caching (`cacheMethod: 'none'`); images/text/candidates must never be persisted. Fully offline startup/reload is not promised and no service worker is proposed.

## Licences, bundled components and security review

- Runtime/core declare **Apache-2.0**. Preserve their complete licences/copyright and any NOTICE. Preserve both runtime bundle `.LICENSE.txt` files (149 and 466 bytes); they identify regenerator-runtime/buffer/zlib.js MIT and ieee754 BSD-3-Clause notices, whose full applicable notices must accompany distribution.
- English npm metadata declares **MIT**, while the [upstream tessdata repository licence](https://github.com/naptha/tessdata/blob/gh-pages/LICENSE) is **Apache-2.0**. Do not assume package metadata supersedes corpus rights; retain both relevant notices, trace the selected model provenance and resolve any inconsistency before publishing. No broad model-redistribution certification is claimed.
- Core's pinned tree references native Tesseract, Leptonica, libjpeg, libpng, libtiff, libwebp, giflib, zlib and openlibm submodules. Retain applicable Apache/BSD/MIT/IJG/libpng/zlib and component-specific licence/copyright notices from the exact pinned sources. Browser bundles also contain selected transitive JavaScript; Node-only packages/postinstall are not installed or executed, and their absence does not remove bundled-component review requirements. Produce a component/notice inventory before vendoring completion; a top-level Apache licence alone is insufficient evidence.
- On 2026-12-03, public repository advisory endpoints and reviewed npm advisory queries for runtime/core 7.0.0 returned zero records. This is a narrow observation, not a clean bill of health or native-library scan.
- **Open native-code gate:** core git `acffef2...` references libwebp `20ef03ee351d4ff03fc5ff3ec4804a879d1b9d5c` (`configure.ac`: 1.2.2) and Leptonica `4af068b56a9674da915debea4ed7e1b9885b17e8` (1.83.0). The [upstream libwebp security fix](https://github.com/webmproject/libwebp/blob/main/NEWS) associates CVE-2023-4863 with the 1.3.2 release. **Published WASM inclusion, backports/build flags and reachable application paths have not been established**; do not classify the proposed artifact or current site as confirmed vulnerable from version strings alone. Before feature acceptance, establish patched/non-included/unreachable codec status and review other pinned native dependencies. No exploit test or malformed-CVE payload is authorized. If the required evidence cannot be obtained, stop adoption and propose a maintained patched artifact/version with new approval.

Initial proposal excludes WebP pending this review. PNG/JPEG inputs should be browser-decoded and re-encoded to an application-owned bounded PNG before sending bytes to the engine; no original uploaded image, arbitrary file/URL or user text may enter engine image loading. Re-encoding reduces native attack surface but is **not evidence by itself** that the native gate is solved. Browser decoder risks/resource use and upstream-code trust remain residuals. Approval to acquire/review is not approval to ship an unresolved exploitable native decoder.

## Proposed CSP and worker/network design

Current live policy has `script-src 'self'`, `worker-src 'none'`, fixed self/GitHub/FIRST connect-src and `img-src 'self'`. **No directive is changed now.** Proposed deltas requiring approval:

```text
script-src 'self' 'wasm-unsafe-eval';
worker-src 'self' blob:;
```

Retain every other directive/origin. No unsafe-inline, unrestricted unsafe-eval, wildcard/CDN origin, data-script permission or backend. Preview uses a canvas from a bounded decoded bitmap, avoiding an img-src blob/data expansion. Feature-detect WebAssembly, dedicated/blob workers, UTF-8/bitmap/canvas APIs and this exact CSP behavior; unsupported browsers fail closed. Non-SIMD, SIMD and relaxed-SIMD builds accommodate different engines, but no browser/device version or memory guarantee is asserted without actual tests.

[Worker policy documentation](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API/Using_web_workers#content_security_policy) distinguishes standalone-worker response CSP from blob-worker inheritance; [CSP3](https://www.w3.org/TR/CSP3/) distinguishes WASM compilation from JavaScript eval. Do not assume a meta CSP controls a standalone URL worker. Proposed controlled blob bootstrap inherits the document policy and imports only the pinned same-origin worker; `workerBlobURL: true` is intentional, not accidental CDN fallback. Record the resulting worker policy and network in real browser acceptance. Existing permitted GitHub/FIRST origins remain for explicit scanner search; CSP is not a separate sandbox for a malicious same-origin dependency. Restrict worker fetch/import requests to the immutable OCR manifest and verify no off-manifest requests; third-party-code provenance remains a trust assumption.

Configure fixed same-origin `workerPath`, directory `corePath`, English `langPath`, OEM LSTM-only (`1`), `legacyCore:false`, `legacyLang:false`, `gzip:true`, `cacheMethod:'none'`, logging disabled, allowlisted progress/error handling, and text-only output (no hOCR/TSV/PDF/images). No image bytes or recognized text may appear in URLs, request bodies, logs or telemetry. Network acceptance must show only known public same-origin asset GETs during initialization and zero provider/AI requests during import/recognition/review. A separate confirmed Search may use the unchanged minimal package/version/CVE boundary.

## Proposed image, execution and cleanup bounds

| Surface | Initial proposed limit / control |
| --- | --- |
| Input | PNG/JPEG only initially; extension + actual signature + bounded header/marker validation. Reject SVG/HTML/PDF/executables, animated/multi-image constructs and invalid/truncated formats. WebP deferred. |
| File | 5 MiB compressed; one file/job; dimensions checked before full decode where possible. |
| Pixels | **8 megapixels / 4,096 pixels per side**, more conservative than the owner's 12 MP/6,000 starting suggestion; no upscale by default. Eight-MP RGBA alone is 32 MB/copy, excluding decoder/canvas/worker/engine overhead. |
| Work | One active OCR job; **60-second wall-clock attempt including initialization**, cancellation/timeout must terminate the actual native worker, not merely abandon a Promise. No unbounded scheduler, retry or worker pool. |
| Output | 256 KiB UTF-8 plain text, 100 candidates, bounded lines/fields and separate recognition-confidence versus identity uncertainty. Request only text to avoid large optional result structures. |
| Model | One fixed verified English gzip file; validate expanded model size after approved acquisition, proposed 32 MiB expanded cap. No arbitrary language/model selection. |
| Preprocessing | Preview/orientation as supported by browser, bounded optional grayscale/contrast and downscale; avoid repeated copies or silent digit/version repairs. Measure before enabling thresholding/rotation variants. |

A scoped spawn adapter must capture the **native Worker at construction before initialization resolves**, enforce one known bootstrap/worker creation and restore any temporary constructor interception immediately in finally. Keeping only the public `createWorker()` Promise cannot guarantee cleanup if initialization hangs. Revoke tracked bootstrap object URLs and close bitmaps/release canvases/buffers on success/failure/cancel/reset/navigation; explicitly terminate failed/late workers. Generation tokens suppress stale initialization/progress/text/candidate/search results. No hidden background recognition after cancel. The adapter's interaction with browser APIs and updates is an acceptance gate, not implemented proof. Browser memory, codecs and event-loop scheduling are not hard-sandbox guarantees.

## Proposed shared review integration and Phase 7.5 acceptance

After approval, add a real Screenshot/OCR method with select/drop, local canvas preview, explicit Recognize, bounded progress, Cancel and Clear. No automatic recognition or search on drop. Editable plain OCR text comes before extraction; edits invalidate candidates/confirmation/results. Do not silently repair 0/O, 1/l/I, punctuation or suffixes. Reuse NMAP_IMPORT for genuinely supported Nmap-shaped text, but mark source OCR and preserve recognition uncertainty. For ordinary screenshots, initially extract only explicit product/version labels or supported conservative patterns; leave ambiguous text unknown. Never infer vendor/ecosystem/package/CPE/host/applicability.

Refactor existing candidate-review UI for reuse rather than copy matching logic. Use SOFTWARE_CANDIDATES and SCANNER for all three methods; retain original/corrected values/stable IDs, individual review, provider consent, two unique targets and four requests/action. General infrastructure products remain unsupported with fixed external research links. Phase 6.4 remains the separately approved broader provider/backend decision.

Required deterministic tests after approval: signatures/spoofs/format rejection, dimension/byte/decompression/work/text/candidate caps, worker init/failure/timeout/cancel/late results/cleanup/progress, hostile OCR text, ambiguous versions, Nmap/ordinary extraction, source-confidence separation, edit invalidation, no pre-confirmation request, no image/text/host leakage, fixed asset endpoints, unsupported products and all existing 486 Python/400 JS cases. Mock-worker success must never be reported as recognition accuracy. Real engine/browser acceptance needs synthetic owner-approved screenshots/photos and measured request/lifecycle evidence.

Owner acceptance checklist: Chrome/Edge and another supported engine; light/dark terminal/Nmap/About/software-list images; adversarial/spoofed and oversized samples without exploit payloads; cancel during initialization/recognition and navigate/clear; verify worker termination and no late output; inspect network for same-origin manifest-only loads and no image/OCR/provider/AI transmission; exercise file/drop, keyboard/focus/status/screen-reader names, mobile layout, recognition errors and manual corrections. Record cold/warm startup, CPU/memory observations and accuracy separately from mocks. If actual browser tooling is unavailable, these checks remain pending.

Current Phase 7.5 review covers existing manual/Nmap bounded parsing, immutable originals, confirmation revocation, deduplicated request limits, cancellation, safe DOM, independent metric provenance and unknown coverage. OCR-specific conclusions remain **planned**, not verified. AI-001/002/003, EX-001 and SEC-003/004/005/006/007 remain open. Phase 6.8b remains the next planned implementation **after scanner completion**, under its separate contract approval; no AI changes here.

## Current verification and stop boundary

No OCR or mock-worker tests were added because no OCR code/dependency is approved or implemented. Existing local Python 3.13.14: pip check passed; **486 tests in 4.120s**, 485 regular passes / one unchanged expected failure. All fifteen existing JavaScript files passed syntax; **400 existing cases passed**, including reruns against code-equal deployed assets in offline fixtures. No actual browser, OCR engine, accuracy, photo, mobile or accessibility execution occurred. PR #18 integration/production is verified separately in PROJECT_STATUS.md.

At this boundary only documentation is changed. No new feature commit/PR is created: the owner's commit/PR authorization applies after dependency approval, implementation and successful verification. Obtain explicit owner approval of the exact proposal before acquisition or implementation; retain the native-code/notice/network/worker gates before future merge readiness.
