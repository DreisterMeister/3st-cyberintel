# Local Security Utilities — Phases 8.1–8.5

## Phase 9.1 — readable results and explicit output actions

Implementation date: **2026-12-03**. This presentation update supersedes the
original raw-JSON-first UI below without changing `LOCAL_TOOLS` recognition,
cryptography, serializations or resource limits. No new algorithm/dependency,
provider/network capability, persistence, telemetry, worker, CSP or backend change.

Hash Analyzer now presents a compact definition-list summary and responsive
candidate cards. Counts from the existing analyzer describe the **trimmed input**:
Unicode code points and UTF-8 bytes. Decoded byte/bit size is shown only for the
supported complete raw hexadecimal digest representation, not for structured
password strings, odd/incomplete hex or unsupported values. For
`60d0dee1319cf0453d6237a1278b416e`: **32 input characters, 32 input UTF-8 bytes,
16 decoded bytes, 128 digest bits, five candidates** (MD4, MD5, NTLM, BLAKE2s,
BLAKE2b). This does not identify the algorithm.

Groups distinguish recognised structured formats, other compatible structured
syntax (e.g. possible legacy DES crypt), common fixed-length matches and other
compatible variable-length formats. Every existing candidate is preserved, with
format/digest size, match basis and security limitation. Structured parameter
details remain visible. One shared ambiguity notice explains that group order is
not likelihood; no percentages, preferred algorithm or security certification.
Legacy labels describe algorithms, not a danger in examining their syntax.
Unknown/malformed formats get a useful no-supported-match state.

The full unchanged analysis object remains available in **View raw JSON**, a
native keyboard-operable `details` disclosure **closed by default**. **Copy
analysis** writes a readable plain-text report; **Copy raw JSON** writes the
complete existing machine-readable result. Neither reads the clipboard or runs
without an explicit click. Reset/edit closes the disclosure, clears raw output
and summary state and removes/clears result nodes; navigation disposes the view.
Late clipboard completion cannot replace reset/navigation status. An already
requested clipboard write may complete and persist in OS history; this is not
physical cancellation or secure erasure.

Checksum Calculator shows selected algorithm, UTF-8-text/local-file input type,
actual input byte count, a selectable wrapped digest and explicit copy. Comparison
states include text and symbols: **✓ Match**, **✕ Mismatch**, **— No expected
checksum provided**, **! Invalid expected checksum**. Invalid expected text no
longer discards an otherwise successfully calculated digest. Expected edits
update only the local comparison; algorithm/source/input edits invalidate the
digest. SHA-1 remains visibly legacy. Equality never proves authenticity or
signature validity. Native Web Crypto, exact algorithm set, 32 MiB file admission,
file-size consistency, one admitted operation across revisits and generation-token
guards remain. Reset/navigation cannot necessarily stop native reads/digests.

Encoder/Decoder retains separate labelled input/output textareas with explicit
Encode, Decode, Copy output, Swap input/output and Clear/reset. A compact result
summary reports the selected transformation plus input/output Unicode code-point
and UTF-8 byte counts. Swap validates output against the input ceiling before
changing it; no transformation runs automatically. Existing Unicode/canonical
format/size validation remains; decoded scripts/URLs stay inert and are never
visited or executed.

JWT Decoder displays separate **Header**, **Payload**, **Signature information**
and **Time-related claims** sections. Pretty JSON is inert preformatted text with
wrapping, not HTML. Signature declaration and encoded/decoded lengths remain
untrusted; valid supported NumericDate claims show UTC ISO timestamps and local
clock observations, invalid dates stay explicitly invalid/unknown, absent claims
have an empty state. The complete decoded JSON remains in the collapsed raw
disclosure with explicit copy. **Decoded only — signature not verified.** stays
prominent. No claim/algorithm/date authenticates anything, and no key/JWKS/issuer
metadata lookup, signing or verification is added.

Shared styles retain dark surfaces, green actions, amber limitations/legacy
notices, compact cards, visible focus, polite atomic status updates, labelled
result regions and monospace technical values. No fixed-height nested result
scrollbars; ordinary content wraps with the page, and raw JSON scrolls only when
the user opens its bounded textarea. Readonly technical output stays selectable.
Actual browser layout, native disclosure/focus, clipboard permissions, file APIs,
screen readers, narrow mobile and browser Web Crypto still require owner acceptance.

Actual local baseline: Python **3.13.14**, pip check, **705 tests in 20.590s**,
original expected failure; **857 frontend / 68 Worker / 52 fixture** cases passed.
Final local: pip check, **706 tests in 15.352s**, 705 regular passes and the same
unchanged expected failure; **918 frontend cases**, including **87 UI/privacy
cases (61 added)** and the unchanged **137 native Node Web Crypto/core cases**;
**68 Worker**, **52 fixture**, **31 JS/MJS syntax checks** passed. One added Python
wrapper runs the same core/UI fixtures in Python 3.12 PR CI, not extra distinct
JavaScript cases. Existing synthetic Python-v2/JS renderer integration is a
separate offline assertion, never live AI. Exact-head CI/CodeQL evidence belongs
to the submitted Phase 9.1 PR after inspection. Historical results below remain.

Implementation date: 2026-12-03. Branch: `codex/phase-8-local-security-utilities`. Four functional sidebar entries under **UTILITIES** reuse the static application's existing navigation and dark/green visual identity. No dependency, worker, backend, provider or CSP change. Two additional self-hosted scripts contain pure operations and transient UI lifecycle logic.

## Design limits and lifecycle

The initial owner-proposed ceilings were selected before implementation: **256 KiB UTF-8 input**, **1 MiB UTF-8 transformed output**, **32 MiB checksum file**, **64 KiB ASCII/UTF-8 JWT**. JS character-count preflight is followed by actual UTF-8 byte measurement; unpaired UTF-16 surrogates reject instead of silently becoming replacement characters. Output amplification rejects rather than truncates. Binary output size is checked before allocating its expanded string. Other transforms allocate only bounded expansions before their final byte check.

JWT JSON additionally uses depth **16**, **2,048 value nodes**, **8,192 UTF-8 bytes per string**, **256 bytes per key**, and the existing strict scanner JSON preflight (maximum 256 members/object and 1,000 entries/array). The preflight rejects duplicate decoded keys before JSON.parse, malformed/non-finite numbers and excessive complexity; the JWT pass applies tighter node/string bounds and rejects unsafe integer representations and prototype-sensitive names. Reusing this pure parser does not invoke scanner lookup or consent.

Exactly **one checksum operation across utility revisits** is admitted, including file reading and native digest. Calculate is explicit; selection/drop never reads or hashes a file. Validate the file's declared size before arrayBuffer(), then verify actual byte count and the digest byte ceiling. Input/algorithm/source edits, reset and navigation invalidate a generation token. Native completion cannot update a changed/disposed view. A pending operation retains the admission slot until its finally handler runs, even after navigating away; repeated revisits cannot queue additional native work. Clear/navigation drops file/input/output references where practical. A native digest or arrayBuffer read may continue; suppression is not physical cancellation or secure memory erasure. Full-buffer processing can require multiple copies beyond the file size; these are conservative application bounds, not hard CPU/memory isolation. No streaming-hash claim or custom cryptographic primitive.

## 8.1 Hash Analyzer

The analyzer trims surrounding whitespace and reports character count, byte count, representation and these labels: **Possible format match**, **Recognised structured format**, **Unsupported or unknown format**. There are no statistical confidence scores, password checks or strength certifications.

| Representation | Supported recognition |
| --- | --- |
| Raw even-length hexadecimal | 32 characters: MD4/MD5/NTLM; 40: SHA-1/RIPEMD-160; 56: SHA-224/SHA3-224; 64: SHA-256/SHA3-256; 96: SHA-384/SHA3-384; 128: SHA-512/SHA3-512. Also variable-output BLAKE2s candidates at 1–32 bytes and BLAKE2b at 1–64 bytes. Same-length, truncated, keyed and unrelated outputs remain ambiguous. |
| bcrypt | Exact 60-character `$2a$`, `$2b$`, `$2y$` forms, decimal cost 04–31, bcrypt-base64 alphabet and canonical salt/checksum tail character classes. Salt 22/checksum 31 encoded characters (16/23 bytes). Older variants have historical compatibility issues; recognition does not endorse them. |
| Argon2 PHC | `$argon2id$`, `$argon2i$`, `$argon2d$`; explicit version 19; ordered m/t/p positive canonical decimal parameters; m/t <= 2^32−1, p <= 2^24−1 and m >= 8p. Canonical unpadded standard Base64 salt 8–64 bytes and output 4–64 bytes. Narrow supported subset, never executed. |
| PBKDF2 | Django `pbkdf2_sha256$iterations$salt$base64` and `pbkdf2_sha1$...`; 1–2,147,483,647 iterations, 1–128 alphanumeric salt characters, canonical padded Base64 digest exactly 32/20 bytes. Other PBKDF2 serializations remain unsupported. |
| Unix crypt | `$1$` MD5-crypt: 1–8 salt / 22 digest characters, no rounds parameter; `$5$` SHA-256-crypt: 1–16 salt / 43 digest; `$6$` SHA-512-crypt: 1–16 salt / 86 digest. Salt subset is crypt-base64; optional SHA rounds 1,000–999,999,999. Digest alphabet/length syntax is checked, not recomputation. |
| scrypt | Unix `$7$` with 11 encoded parameter characters plus 1–86 salt characters and 43-character checksum, crypt-base64 alphabet; decoded log2(N) 1–63, positive r/p and r×p < 2^30. Parameters are displayed, never evaluated. Other scrypt serializations are deferred. |
| Traditional DES crypt | Thirteen crypt-base64 characters are a **possible** legacy match, not unique identification. |

Format review used primary publisher/specification sources: [libxcrypt crypt format manual](https://raw.githubusercontent.com/besser82/libxcrypt/develop/doc/crypt.5), [C2SP PHC strings](https://c2sp.org/phc-strings), [Argon2 reference encoder](https://github.com/P-H-C/phc-winner-argon2/blob/master/src/encoding.c), [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) and [Django hash serialization](https://github.com/django/django/blob/stable/5.2.x/django/contrib/auth/hashers.py). The implementation independently recognizes the documented subset, without importing those implementations. Unsupported examples include yescrypt, BSD extended DES, bcrypt 2x, Argon2 version 16, alternative salt alphabets/parameter orders and generic PHC/PBKDF2/scrypt formats. No password recovery, cracking, brute force, lookup or hash reversal.

## 8.2 Checksum Calculator

Actual native `crypto.subtle.digest` computes **SHA-256, SHA-384, SHA-512 and legacy SHA-1** for explicitly selected UTF-8 text or one local file. Require Web Crypto in a supported secure browser context; failure is shown rather than fabricated results. Text encoding is UTF-8 without an added BOM; file bytes are unchanged. Select/drop, Calculate, hexadecimal output, explicit Copy output, expected-checksum comparison and Clear/reset work locally. Algorithm/input changes clear the old result. Comparison requires exact algorithm-length hexadecimal and accepts letter case/surrounding whitespace only.

Equality demonstrates equality to the supplied checksum, **not authenticity, trust, signature verification or protection against an attacker replacing both file and checksum**. SHA-1 has no modern collision-resistance claim and is visibly marked legacy. MD5, SHA-224, SHA-3, RIPEMD, BLAKE2 and password-hash computation are deferred because the chosen native digest API does not provide them. Recognition support is separate from calculation support. No dependency or new primitive is introduced. [Web Crypto digest documentation](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/digest) describes full-buffer/non-streaming operation.

## 8.3 Encoder / Decoder

Encode/Decode explicitly transform between Unicode text and a selected representation. Output remains inert, read-only text, with explicit copy, swap and clear. Swap rejects outputs above the input byte ceiling. Encoding is not encryption or hashing.

- **Base64:** RFC 4648 standard alphabet, canonical required padding where needed. Whitespace, invalid padding and nonzero unused pad bits reject. Empty input is supported.
- **Base64URL:** RFC 4648 URL-safe alphabet, canonical **unpadded** subset. Reject standard alphabet, padding and noncanonical trailing bits.
- **Hexadecimal:** complete contiguous byte pairs, case-insensitive decode; lowercase encode. No prefixes, whitespace or odd nibbles.
- **Binary:** eight-bit byte groups separated by exactly one ASCII space. Encodes UTF-8 bytes; malformed groups reject.
- **UTF-8 byte conversion:** a JSON array of integer-valued decimal bytes 0–255. Decode requires valid UTF-8; no lossy byte-to-character conversion. BOM text is preserved. No arbitrary JSON evaluation.
- **URL percent encoding:** encodeURIComponent/decodeURIComponent semantics for **components**, never a whole-URL parser or navigation. `+` remains literal; malformed percent sequences or UTF-8 reject. Decoded URLs/scripts are never visited or executed.
- **Unix timestamps:** Encode accepts explicit UTC `YYYY-MM-DDTHH:mm:ss[.sss]Z`, validates the calendar date and returns seconds. Decode accepts signed decimal Unix seconds with up to three fractional digits, bounded to the native Date range, and returns UTC ISO text at millisecond precision. No milliseconds/seconds guessing, locale inference, leap-second support or implicit timezone conversion. Extended-year decode outputs are beyond the four-digit-year encoder subset.

Reference: [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648). Transformations are bounded data conversions, never decoded-content execution.

## 8.4 JWT Decoder

Supports three-segment compact JWS-shaped JWTs with canonical unpadded Base64URL header/payload/signature. Header and payload must be strict bounded UTF-8 JSON objects. Show header, payload, algorithm declaration, signature encoded-character/decoded-byte lengths, and valid iat/nbf/exp NumericDate observations using the **local clock**. Invalid dates are marked unknown/invalid without coercion. Header `alg` is required and bounded; it is only an untrusted declaration, not an algorithm selected for verification. `alg: none` is displayed as unsecured and requires an empty signature; other declarations require a nonempty signature. This is inspection, not a bypass or acceptance decision.

Always display **Decoded only — signature not verified.** A token, its dates, issuer, algorithm and claims are untrusted assertions; expiration/not-before observations do not authenticate or authorize anything. Hostile JSON/HTML appears only as inert text in structured sections and collapsed raw textareas. No JWK/JWKS, jku, x5u, issuer or claim URL fetch; no remote key, cryptographic verification, signing, forgery or decryption. Five-part encrypted JWE and crit/b64 extension headers are explicitly unsupported. Missing/bad segments, duplicate/escaped-duplicate fields, malformed UTF-8, oversized fields/JSON and ambiguous integer numbers reject.

References: [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515). No decoded claim can affect application endpoints, permissions or tool execution.

## 8.5 Privacy and verification

No utility fetch/XHR, AI request, remote file, telemetry, log, application storage, sensitive URL parameter, automatic clipboard read, external script/dependency or new CSP origin. The ordinary application's existing startup intelligence JSON loading remains separate; local utility actions add no request. Navigation stores the fixed view name only. Clipboard writes occur only after an explicit Copy action; content copied by the user may remain in OS/clipboard history. Browser autocomplete/spelling are disabled as hints, not guarantees about browser/extension/OS behavior. Reset/navigation release practical references; no secure erasure claim.

Visible labels, polite live status, focus indicators, responsive wrapping and readonly selectable outputs are implemented with existing DOM/textContent helpers. No unsafe HTML, eval, Function or Markdown interpretation. The scanner development notice remains scanner-only. Real supported-browser/mobile/file-drop/file-picker/clipboard/Web Crypto/accessibility acceptance remains **pending**. Offline DOM mocks prove callbacks/state/structure only. Native checksum vectors run through actual Node Web Crypto, distinct from mocked delayed/rejected digests used for lifecycle tests and from actual browser cryptography.

## PR #23 integration evidence

Exact owner-approved head ea3aeccdf589ed6b9cfafe3135af6b94d7633424, main target, clean mergeability and all five passing head checks were verified, with the complete scoped AI diff reviewed. Merge **ae54641541424d85f65c10845bf7fb59c18ac48f**. Automatic [production run 47108707061](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/47108707061) passed CPython **3.12.16**, hash-required Requests **2.34.2** dependency installation, pip check, **576 tests in 1.188s** (original expected failure), normal collection (4,833 NVD CVEs / 1,810 KEV records) and Pages build/deploy. No manual workflow or live AI execution by the agent.

The actual Pages artifact had **15 public files**, no internal cache/environment paths, and no known OpenRouter/GitHub token or private-key pattern matches in those files. This is a scoped pattern/path inspection, **not exhaustive secret absence attestation**. Artifact HTML/CSS/all nine scripts matched the merge. Actual HTTP public HTML/CSS/nine scripts/legacy briefing JSON (12 files) returned 200 and matched the artifact. The deployed code passed **39 legacy briefing / 57 expanded-renderer offline cases** against actual artifact data/scripts; this establishes shipped renderer compatibility, not real-browser behavior or a newly generated AI narrative. Scanner beta-notice assets matched. Expanded narrative quality/free capacity/scheduled runtime remain pending a normal scheduled briefing; no manual regeneration.

Local branch baseline: Python **3.13.14**, pip check, **576 tests in 1.727s**, one unchanged expected failure; **660 JS cases** plus the existing Python-produced synthetic report/JS integration case. Final local verification and exact-head CI/CodeQL evidence are recorded in project status and the new PR after execution. Two old assertions are adjusted only for the explicitly added four sidebar entries and the two self-hosted scripts; their ordering/CSP/no-unsafe-capability checks remain. No Python application, dependency, workflow, scanner or briefing behavior is changed by this utility branch.

Preserve AI-001/002/003, EX-001 and SEC-003/004/005/006/007, the original expected-failure assertion, unchanged draft PR #19, deferred native OCR 7.4d, general product/CPE lookup, backend/provider-policy/free-runtime/provisioning gates, passive OSINT/reputation plans and every other roadmap requirement. Utilities never initiate reputation requests. The utility PR requires owner review and is not authorized for merge or deployment.

## Final local verification — 2026-12-03

Python **3.13.14**: pip check passed; **576 tests in 4.261s**, 575 passes and one unchanged expected failure, no unexpected failures/errors. No Python source or tests changed. All **23 JS files** passed syntax. **823 JS cases** passed: 660 existing, **137 new core cases** (including actual native Node Web Crypto against fixed SHA abc vectors and independent native-hash empty/Unicode comparisons), and **26 new offline UI/privacy cases**. The existing additional Python-serialized synthetic v2 report/JS-renderer case passed. Standard SHA example references are available from [NIST example values](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values). Lifecycle tests explicitly mock delayed/rejected native operations; they do not prove browser API acceptance.

Coverage includes raw ambiguity/structured hash parameters and invalid lengths, canonical encodings/UTF-8/BOM/Unicode errors, byte/output amplification boundaries, UTC/Unix calendars and precision, file metadata admission/drop without read, actual checksums/comparison, native-work admission and stale results after edit/reset/navigation, JWT malformed/duplicate/escaped-duplicate/unsafe-number/hostile claims/JWE/complexity cases, unverified labels, safe DOM, no requests/storage/automatic clipboard reads, explicit copying, navigation and scanner-only notice behavior. Only the authorized sidebar/asset-count expectations changed in existing tests. Diff/whitespace review passed. Current-head Python 3.12 CI/CodeQL results belong to the submitted PR after inspection, separately from local evidence.
