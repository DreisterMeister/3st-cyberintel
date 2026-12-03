# OCR acquisition review — adoption stopped

Decision date: **2026-12-03**. Owner approval covers exact runtime/core **7.0.0** and English model package **1.0.0**, subject to mandatory native-code and licensing gates. Approval section 3 requires stopping adoption when evidence cannot be established; section 4 independently prohibits redistribution with unresolved licensing. These gates are **blocked**, not accepted residual risks. Phase 7.4/7.5 is incomplete; this branch is an inspection/documentation delivery and must remain draft, not merge-ready.

## What actually ran

`tools/inspect_ocr_supply_chain.py` used the existing approved Python environment and Requests, with no installation or lifecycle scripts. Three exact official npm archives passed their approved SHA-512 checks **before decompression**. Bounded gzip/tar inspection selected only allowlisted regular payload/metadata/notice files into a fresh quarantine outside the repository. Traversal, special/link entries, duplicate case-insensitive paths, missing files, package identity and size/hash mismatches fail closed. Acquisition rejects redirects, content encoding and excessive bytes; read/connect timeouts and a cooperative 120-second transport envelope apply. These are inspection bounds, not a hard OS resource sandbox or signature verification.

All nine payload sizes and SHA-256 values matched the approved catalogue. [The manifest](OCR_SUPPLY_CHAIN_MANIFEST.json) records exact archive URLs/SHA-512, source references, all 16 selected file sizes/SHA-256, expanded model and six embedded WASM hashes. **28,904,967 payload bytes; 28,933,525 selected bytes** including four available notices and three package metadata files; expanded English model **5,199,098 bytes**, below 32 MiB. This is not a complete redistributable vendor size: additional native/model notices remain unresolved. **Added deployed vendor content: zero bytes.** No acquired JavaScript, WASM or model was executed, installed, staged or published. Decoding embedded base64 for static inspection does not instantiate WASM.

## Native-code evidence and limits

Pinned [core source](https://github.com/naptha/tesseract.js-core/tree/acffef2b66eb44a31df297e11d905f4b39001068) builds static codecs, Leptonica and Tesseract. `build-scripts/build-leptonica.sh` explicitly supplies `WEBP_LIBRARY` and WebP include/mux paths. `build-libwebp.sh` disables tools, extras, SIMD and threading, **not the decoder**. No project patch files were found in the reviewed core tree. Build-script intent is not a binary-bound build attestation.

| Pinned source component | Source identifier/version observed | Outstanding evidence |
| --- | --- | --- |
| libwebp | `20ef03ee351d4ff03fc5ff3ec4804a879d1b9d5c`, 1.2.2 | Security fix/backport and decoder reachability in distributed binaries |
| Leptonica | `4af068b56a9674da915debea4ed7e1b9885b17e8`, 1.83.0 | Actual compiled configuration, decoder exposure and advisory/backport review |
| libpng | `a37d4836519517bdce6cb9d956092321eca3e73b`, `1.6.38.git` in png.h | Exact release/patch provenance and applicable advisory review |
| zlib | `21767c654d31d2dccdde4330529775c6c5fd5389`, 1.2.12 | CVE-2022-37434 patch/reachability assessment; version alone is insufficient |
| libjpeg | `6c0fcb8ddee365e7abc4d332662b06900612e923`, 9a | Compiled codec/backport/advisory assessment |
| Tesseract | `2a9c1c49c360462733c386d2a44fcd22c4e21411`, 5.3.0 | Binary-bound source/build provenance |
| libtiff / giflib / openlibm | `b51bb157123264e26d34c09cc673d213aea61fc7` / `fa37672085ce4b3d62c51627ab3c8cf2dda8009a` / `ae2d91698508701c83cab83714d42a1146dccf85` | Full version/build/patch/inclusion/reachability and notice assessment incomplete |

All six verified embedded WASM payloads contain `invalid WebP file`, `WebP decode failed` and `pixReadStreamWebP`. Together with explicit static linking, this defeats an unsupported assertion that WebP decoders are absent. Strings do not establish exact vulnerable instructions, runtime reachability, exploitability or complete linked versions.

The upstream [libwebp CVE-2023-4863 fix](https://github.com/webmproject/libwebp/commit/902bc9190331343b2017211debcec8d2ab87e17a) changes Huffman allocation. Its `VP8LHuffmanTablesAllocate` implementation is present at that fix and absent at the pinned old source. No equivalent binary/backport evidence was established. [Upstream release notes](https://github.com/webmproject/libwebp/blob/main/NEWS) identify the 1.3.2 security fix. [CVE-2022-37434](https://www.cve.org/CVERecord?id=CVE-2022-37434) is a further zlib review input, not a confirmed reachable flaw in this application. Restricting uploads to PNG/JPEG and browser PNG re-encoding are defence in depth, **not proof of native-code remediation**. No exploit or malformed CVE payload was run. The current site has no OCR assets: do not label it vulnerable solely from this rejected proposal.

## Licensing gate

Runtime/core top-level and bundled JavaScript notices were collected but do not cover every native component automatically. English npm metadata says MIT while the referenced upstream traineddata repository uses Apache-2.0; an exact model-to-upstream commit/blob binding and applicable redistribution notices have not been established. A public provenance API query was rate-limited (429); no bypass was attempted. No statement of lawful redistribution or legal resolution is made. The model discrepancy and complete native notices remain independently blocking even if codec security is later resolved.

## Application boundary and deferred acceptance

Manual Input, Nmap Import and the shared candidate/provider boundary remain unchanged: two unique confirmed lookup targets, at most four provider requests, local sensitive context, safe DOM and explicit consent. **No Screenshot/OCR UI, worker adapter, image processor or mock recognition was introduced.** Final live CSP remains `script-src 'self'` and `worker-src 'none'`, with all other directives unchanged. Approved conditional WASM/blob capabilities were not needed for static inspection and were not applied.

Worker ownership before initialization, termination on cancellation/timeouts/late init/clear/navigation, image/output caps, same-origin manifest-only requests and absence of data leakage remain **unimplemented and unverified**, not passing gates. There was no engine execution, actual browser/file-drop/accessibility/accuracy test or new production verification. The owner browser checklist and conservative limits remain in LOCAL_OCR_ARCHITECTURE.md for a future permitted implementation. Existing AI-001/002/003, EX-001, SEC-003/004/005/006/007 remain open; Phase 6.8b remains deferred.

## Concrete alternative requiring separate approval

1. Request an upstream-maintained core artefact with immutable hashes, a binary-bound SBOM, exact native source/build flags, all applicable security-fix mappings (including libwebp and zlib) and complete native/model licence notices. Verify the English model against an immutable upstream blob. Merely selecting another npm version does not satisfy this requirement.
2. If unavailable, separately approve a reproducible minimal core rebuild in a pinned CI toolchain: retain supported Tesseract/Leptonica compatibility, use reviewed maintained codec sources, remove unnecessary WebP/TIFF/GIF decoders from the link where possible, generate build logs/SBOM/notices, independently compare output hashes and assess retained decoder reachability. Exact replacement revisions/toolchain and their costs/licences require a concrete follow-up proposal and owner approval; none were installed, substituted or provisioned here.
3. Before adoption, independently verify fix inclusion and binary composition, finish model provenance/redistribution, recheck the complete 32 MiB deployed ceiling including notices/manifests, then implement the approved bounded browser flow and execute worker/network/engine/browser acceptance. Keep manual/Nmap input available meanwhile. Browser-specific native OCR APIs or simulated recognition are not a portable substitute.

No new decoder version, build service, dependency or residual native-code acceptance is implicitly authorized by this plan.

## Local verification

Python 3.13.14: pip check passed; 499 tests in 4.839s, OK (expected failures=1): 486 original cases retained plus 13 new inspection-tool tests, 498 regular passes. The original prompt-injection expected-failure assertion is unchanged. All 15 JavaScript files passed syntax; 400 existing cases passed in seven offline test files. Synthetic archive/transport and static base64 decoding tests do not exercise OCR or real worker/browser behavior. Python 3.12 CI and CodeQL must be verified on the submitted head; no production workflow is dispatched.
