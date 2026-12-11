# NVD schema compatibility and candidate evidence availability

## Independent approval and integration — PR #55

The owner authorized exact head `539d9be9c054077853927089a0ca35e21d21b238` after Claude's **APPROVE** delta review against `650cb8b904f6524743b895fc7a35ad86715a9034`. PR #55 was integrated with a merge commit, `1b4ad34cea7ebce05599c5bb0ff041176ce5e6a3`; the reviewed head was not modified. Its five exact-head Python 3.12/CodeQL checks succeeded. The CI log records CPython 3.12.16: **955 total = 954 regular passes + one unchanged expected failure**, zero unexpected failures/errors, 18.037 seconds.

### Resolved within the documented isolated implementation

- Official affected-schema compatibility is implemented within the project's explicit grammar, parser, field and resource restrictions; unsupported evidence stays unresolved.
- The long-CPE candidate availability regression is resolved: deterministic candidate payload overflow leaves its identity visible without a token, while other valid tokens remain usable; systemic failures remain fail closed.
- The provider-string control-character regression is resolved. Multiline descriptions and legitimate surrounding whitespace remain supported; structured affected metadata has stricter string validation. No Unicode format-character exception was introduced.
- Token format/lifetime/payload, accounting, parser/transport ceilings, query page size, Admission budgets and breaker behavior remain unchanged. The private service, selection evidence, RPC and NVD transports remain absent from production route composition and the production upload graph.

### Verification attribution

**Independently executed by Claude:** 151 schema/string, 64 private research, 77 selection evidence, 84 CVE transport, 65 CPE transport, 65 RPC, 45 identity, 68 Worker and 53 fixture cases — **672 backend cases** — plus the Python Worker foundation wrapper and additional adversarial Unicode/structured-field probes. Claude confirmed that the long-CPE correction remains unchanged.

**Reported existing Codex measurements, not independently reproduced by Claude:** 942/1,000 individual records parsed, 941/1,000 completely normalized, all 1,946 reconstructed page outcomes unchanged by the corrective commit and all 1,553 successful normalized outputs unchanged. The reviewer did not have the local assessment artifacts. The genuine feed/sample, reconstruction, Unicode and performance measurements in the earlier sections retain their Codex attribution; they are neither independent reproduction nor genuine live REST/Dictionary or managed-runtime acceptance.

### Mandatory pre-activation findings

- The complete previously acquired feeds contain U+200B, U+200C and U+200D despite their absence from the fixed sample. Current policy intentionally rejects them. Before activation, evaluate availability implications for legitimate provider records. Any future exception requires **explicit owner approval**, justification for narrowly scoped fields, continued rejection of bidi controls, strict structured metadata validation and inert evidence handling. No exception is introduced by this integration.
- **Intentional separator distinction:** U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR are accepted in CVE descriptions but rejected in structured affected metadata. They are not category-C format-character exceptions.
- A single record violating local validation or resource limits can discard the **entire provider page after accounting** and trigger the existing **60-second failure breaker**. Preserve this finding for the future owner-approved local rejection/breaker-policy assessment. No accounting, partial-result or breaker change is made here.
- Preserve genuine live REST API and CPE Dictionary compatibility; combined CVE depth/node/page-size assessment and explicit owner approval before resource changes; controlled classification of local validation/capacity failures; managed HTTP compression/Content-Length and Durable Object RPC compatibility; HTTP 403/429 recovery; trusted production dependency composition; production key provisioning/rotation; native Web Crypto/runtime clock acceptance; distributed Admission/persistent accounting; free-plan CPU/memory/storage/cost acceptance; emergency-stop/shutdown verification. Local Node wall-clock measurements do not establish Worker CPU acceptance.

### Optional findings — no implementation in this integration

Preserve packageURL version restrictions, additional affectedData uniqueness and empty source strings as optional review backlog. Raw affected_evidence/references_evidence remain inert and must not be linked directly; future navigation must use the validated HTTP/HTTPS reference projection. Existing historical evidence and earlier dated verification sections below remain unchanged.

## Targeted provider-string security correction — PR #55

Delta against independently reviewed head `650cb8b904f6524743b895fc7a35ad86715a9034`. The original length-only source-string helper accepted prohibited control/format characters. The correction restores the previous `text()` Unicode-category-C prohibition without changing that shared validator or general parser. Only the existing source-string helper and its description call opt-in change; the approved long-CPE implementation, affected schema/status/applicability semantics and all limits remain unchanged. The earlier evidence sections below describe the original reviewed implementation; this section supersedes its provider-string acceptance policy.

### Explicit string policies

- **CVE descriptions:** preserve exact international Unicode, legitimate leading/trailing whitespace, LF (U+000A), CR (U+000D), and horizontal tab (U+0009). Retain the existing 4,000 UTF-16-unit description limit and 4,096-unit parser limit. No trimming, character removal, replacement, normalization or evidence rewriting.
- **All new affected structured strings:** source, vendor/product/packageName, modules, platforms, programFiles/programRoutines.name, versions/versionType/range bounds/change positions, URI strings and CPE evidence retain their existing lengths/types and reject category C without multiline exceptions. Unicode line/paragraph separators U+2028/U+2029 are also rejected in structured strings, preventing alternate line-break bypasses. Spaces and ordinary international letters/combining marks remain supported; this is not an ASCII-only rule.
- **Prohibited:** all other C0 controls, NUL, ESC, DEL, C1, every Unicode format character (Cf), including bidi embeddings/overrides/isolates/marks, zero-width characters and soft hyphen. Private-use (Co) and unassigned (Cn) characters remain prohibited as under the previous restrictive text policy. Unpaired surrogates (Cs) are still rejected by unchanged parser preflight; the helper also retains category-C rejection. Allowed CR/LF/HT apply only to descriptions.
- **Controlled failure:** prohibited helper content returns `invalid_source_string`, never a raw value/exception. Existing parser/resource/type/length failures keep their existing classifications. Transport handling, consumed reservations and the 60-second failure breaker do not change.
- Official affected/unaffected/unknown status enums remain unchanged and independently exclude injected characters. Status-change positions use the same structured version-string validator; actual changes pages still fail the unchanged depth-10 preflight before nested validation. No alternate parsing path is introduced to reach depth-12 content.

### Offline Unicode evidence; no exceptions

The existing two hash-verified feeds were traversed with the prior bounded streaming decoder: **50,997 records**; the exact existing pool contains **1,161 unique sampled records**. No new feed/schema/REST/reference/Cloudflare requests or dependencies. Diagnostics record escaped code points and escaped contexts only. No U+200B/U+00AD/U+200C/U+200D/U+FEFF occurs anywhere in the sampled records, and no prohibited character occurs in sampled descriptions or affected string paths. Existing sampled description whitespace is CR (84 occurrences/45 records), LF (1,605/122), HT (7/2), across all source description languages.

Whole-feed observations (not a prevalence claim about all NVD or genuine REST/Dictionary results):

| Code point | Field | Occurrences | Distinct records | Examples |
| --- | --- | --- | --- | --- |
| U+200C ZERO WIDTH NON-JOINER | $.cve.descriptions[].value | 1 | 1 | CVE-2025-32383 |
| U+200B ZERO WIDTH SPACE | $.cve.descriptions[].value | 17 | 7 | CVE-2025-2418, CVE-2025-4386, CVE-2025-43865 |
| U+200D ZERO WIDTH JOINER | $.cve.descriptions[].value | 1 | 1 | CVE-2025-36853 |
| U+200B ZERO WIDTH SPACE | $.cve.affected[].affectedData[].vendor | 2 | 1 | CVE-2025-2418 |

U+00AD and U+FEFF were absent from both acquired feeds. Observed U+200C occurs in English between `privileged<U+200C> users` (CVE-2025-32383); U+200D follows `malloc().<U+200D>` (CVE-2025-36853). U+200B appears as invisible formatting in English prose and in the vendor name `TR7 Cyber <U+200B><U+200B>Defense Inc.` (CVE-2025-2418). These contexts do not demonstrate necessary linguistic shaping. ZWNJ/ZWJ can be legitimate in other scripts or sequences generally, but no field-specific compatibility exception is justified here. **No Cf exception is implemented**, including no broad permission merely to improve counts. A future necessary linguistic exception requires separate evidence/security review and owner decision, not silent weakening. Feed presence alone does not establish malicious intent.

### Identical genuine-data repeat

Actual normalizers from reviewed head and corrected working tree process the same unmodified members, seed, IDs, timestamp, full page groups and 2,048-node limits. All **1,946** page outcomes/error codes are unchanged; all **1,553** successful normalized outputs are exactly equal. **Zero** sampled record/page rejections are attributable to the corrected string policy. The previous **941/1,000** complete normalization and **942/1,000** parser acceptance are preserved. First failures remain 56 depth, one node, one container and the existing URI failure. These are reconstructed API-shaped static-feed pages, not live query results.

| Group | Records/page | Pages | Parser before = after | Complete normalization before = after |
| --- | --- | --- | --- | --- |
| random | 1 | 1000 | 942 | 941 |
| stress | 1 | 100 | 18 | 18 |
| random | 3 | 332 | 284 | 283 |
| stress | 3 | 33 | 4 | 4 |
| random | 5 | 200 | 150 | 149 |
| stress | 5 | 20 | 1 | 1 |
| random | 10 | 100 | 41 | 40 |
| stress | 10 | 10 | 0 | 0 |

Infrastructure groups are also unchanged, including all available 1/3/5/10-record pages (full per-page results remain in the bounded external comparison artifact). Individual-group results:

| Infrastructure group | Records | Parser before = after | Normalizer before = after |
| --- | --- | --- | --- |
| apache_tomcat | 10 | 10 | 10 |
| apache_http | 10 | 10 | 10 |
| openssl | 10 | 9 | 9 |
| openssh | 6 | 6 | 6 |
| windows_server | 10 | 10 | 10 |
| esxi | 10 | 10 | 10 |
| vcenter | 1 | 1 | 1 |
| fortios | 10 | 10 | 10 |
| cisco_ios | 10 | 0 | 0 |
| pfsense | 10 | 10 | 10 |
| postgresql | 9 | 9 | 9 |

### URI boundary and review backlog

The URI syntax check is unchanged; CVE-2025-11447 remains rejected. URI syntax validity does **not** establish safe browser navigation. affected_evidence URI strings are inert provider data; schemes such as javascript must never become clickable links/navigation through this evidence. Neither raw affected_evidence nor references_evidence may be rendered directly as links. Future clickable references must use the existing explicitly validated HTTP/HTTPS references representation. No frontend or URI-policy redesign is included.

Optional independent-review observations remain backlog only: packageURL currently does not enforce the documented no-version constraint; affectedData does not enforce an additional uniqueness policy; empty source strings remain accepted. This correction does not implement those optional changes. All prior key, HTTP/RPC, distributed Admission/resource, clock/shutdown, breaker recovery and genuine REST/Dictionary activation prerequisites remain open.

### Actual correction verification

Local Python **3.13.14**: **955 total = 954 regular passes + one unchanged expected failure**, zero unexpected failures/errors, **34.010 s**. **151 schema/string cases** (110 new), **672 backend cases**, **1,093 frontend cases**, and **45 syntax checks** pass. Focused coverage exhausts C0/C1 code points, bidi controls and selected prohibited format/private-use/unassigned cases, tests structured paths separately from descriptions, malformed surrogates, exact evidence preservation, 4,000/4,096 boundaries, duplicate keys and unchanged URI rejection. Existing long-CPE/native crypto/session/accounting/isolation cases pass without implementation changes. CI/CodeQL for the corrective head is separately verified at delivery. No new public provider path, limit/budget/breaker change, activation or managed-runtime/browser/mobile/accessibility acceptance.

## Scope and official evidence — 2026-12-11

Implementation starts at main `d606c5fe1e66d715e416a75aa25a2d02194ecd78`. The private transports/service remain disconnected from production routes and the fixed four-module upload graph is unchanged. This is not production activation, genuine REST/Dictionary compatibility or managed-runtime acceptance. No resource ceiling, query plan, page size, Admission, lease, accounting, timeout, breaker, key format/lifetime, migration, dependency, frontend or workflow changed.

The owner allowed at most eight official documentation/schema GETs and 2 MiB. Actual: three requests, 28259 response bytes, no retry/redirect/authentication. The documentation page returned HTTP 403; the two direct official schemas returned HTTP 200. No new feeds, REST, reference URLs or Cloudflare requests.

| Official source | UTC retrieval | HTTP / bytes | SHA-256 |
| --- | --- | --- | --- |
| [Vulnerabilities documentation](https://nvd.nist.gov/developers/vulnerabilities) | 2026-12-11T12:32:26.458516+00:00 | 403 / 5657 | `4dcc0240742890ed0e5d4df188d951cbd24d8538bb2d34a1043e940ba11ea3fb` |
| [CVE API schema](https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema) | 2026-12-11T12:32:27.018804+00:00 | 200 / 10394 | `2b9c4e8ab7e6e42aa17ea787f58167beff47c119c6f291405f86ac19c6149e01` |
| [Affected v1.0](https://csrc.nist.gov/schema/nvd/api/2.0/cve_affected_1.0.json) | 2026-12-11T12:32:53.942292+00:00 | 200 / 12208 | `6ad105e90486f4b82a949aef1af369b1ef1ce6720918d31cc158e11a26ff68ff` |

The API schema title is **NVD Vulnerability Data API version 2.2.4**; the protocol envelope remains version 2.0. Its affected wrapper requires source (string) and affectedData (nonempty array) and forbids additional wrapper fields. The linked affected v1.0 schema documents these product fields:

- vendor (1–512), product/packageName (1–2,048), collectionURL/repo/packageURL (URI, 1–2,048). URI evidence remains inert; even a schema-valid non-HTTP scheme is never a destination or clickable reference. The WHATWG URL structural check is deliberately conservative and not a complete RFC 3986 validator.
- cpes, modules (1–4,096 per string), programFiles (1–1,024), programRoutines (objects containing only name, 1–4,096), platforms (nonempty unique array; strings up to 1,024). Documented uniqueItems constraints are checked including object-key-order independence.
- defaultStatus and versions. Only **affected, unaffected, unknown** are official status enums. There is no fixed status or verified patched-version field. An unaffected range/status transition can be source evidence but is not proof of a patch or installed-product safety.
- Version entries require version (1–1,024) and status; optional versionType (1–128), exactly one range upper bound lessThan/lessThanOrEqual where used, and bounded changes entries containing only at/status. Range/change forms require the documented versionType/range structure. No comparison, sorting, equivalence or universal fixed version is inferred.

The product schema has no required root fields despite prose recommending versions/defaultStatus. Missing values stay missing; no fabricated default, identity or negative conclusion. Unknown fields at every affected object level reject, even where the official product schema itself leaves extensions open. All validation runs **after unchanged strictJSON preflight**. Arrays retain the 256-entry cap; strings use project UTF-16 bounds, possibly stricter than schema code-point bounds. The existing 512-character CPE ceiling remains; plain CPE 2.2 strings are retained only as provider evidence using the documented bounded simple binding. Trusted cpe()/selection stay 2.3-only. Escaped 2.3 syntax remains unsupported and rejects rather than being dropped or converted.

Normalized affected_evidence preserves source grouping, product/version strings, defaults, ranges and provenance exactly, labelled affected_evidence_kind: provider_reported_not_asset_applicability. It is untrusted evidence, not installed identity, trusted selection, exploitability, severity or a verified patch. Existing metrics/configurations/references remain separate. When nonempty affected evidence exists, the conservative CPE evaluator returns unknown with provider_affected_evidence_not_evaluated; it does not override conflicting or unsupported evidence. Without affected evidence the existing literal evaluator is unchanged.

An additional measured compatibility correction concerns the existing descriptions field: 65 random records were blocked by input-style single-line/trim validation, whereas official lang_string permits multiline strings. Source descriptions now preserve whitespace and line breaks as inert strings, keeping the existing **4,000 UTF-16-unit field ceiling**. Request validation and general parser controls are unchanged. No additional top-level field was added beyond affected; SSVC/CVSS metadata was already preserved as inert metrics_evidence. This is not new trusted metric interpretation or general schema permissiveness.

## Candidate availability

After successful identity/provenance validation, deterministic payload overflow alone emits private selection_evidence_size_unavailable before HMAC. The issuer recognizes only its locally created error instance; a signing/clock error spoofing that code remains systemic. The service retains that candidate with selection_token: null and evidence_status: payload_size_unavailable; the page declares evidence_limitations: [candidate_payload_size_unavailable]. Provider coverage/status remains distinct from token availability. Other candidates retain independently valid tokens. All-unavailable candidates remain visible, without implying no vulnerabilities.

The 509-character synthetic mixed page now retains both candidates; the ordinary token verifies and can start independently admitted history research. The long identity/provenance remains unchanged but cannot authorize research without a token. Candidate order, multiple oversized candidates and maximum 512-character identities are covered. Missing/invalid keys, unexpected crypto errors, invalid provenance, cancellation, uncertain accounting or required closure still suppress the whole response. No provider retry, additional discovery call or refund; closed-session/Trusted-Discovery composition, HMAC-SHA-256 domain, spe1 claims, 300-second default/600-second maximum lifetime, 1,480-byte payload and 2,048-character token limits are unchanged.

## Genuine-data repeat methodology

Reuse the prior two verified 2010/2025 static feeds (50,997 records), seed **3ST-NVD-PHASE2-20261211-v1**, original 1,000 year-stratified pseudorandom IDs, separate 100 stress records (one overlap), product groups and all original record values. No additional acquisition. This sample is not representative of the whole NVD. Feed cohort is CVE ID year, not publication year.

Identical compact API-shaped pages use the prior assessment timestamp/offset/count assumptions and complete members, sizes 1/3/5/10, no trimming or discarded complex fields. These do not reproduce live cpeName results/order/pagination. Original main plans/validation were extracted with git show; all **1,946** original baseline page outcomes were independently rerun and matched the previous assessment. Corrected actual parser/normalizer and diagnostic 2,048 copy agree on every page. 4,096/8,192 are isolated copies changing only node budget; **5,838** corrected page-budget outcomes. Rejected full-tree structural measurements are analytical, not a bypass acceptance path.

Four whole genuine fixtures, 20 KiB total, retain original content values; numeric spelling/JSON whitespace/escaping can differ after JS serialization. Provenance records feed hashes, original Python-ASCII member hashes and fixture JSON.stringify UTF-8 hashes. Examples cover multiple sources/SSVC (CVE-2010-0037), multiline description (CVE-2025-0412), unchanged depth rejection (CVE-2025-48088), and Rejected status (CVE-2010-0251). No full feeds or temporary assessment datasets are committed/published.

## Baseline individual random records

| Status | n | Parser before/after | Normalizer before | Normalizer after |
| --- | --- | --- | --- | --- |
| Modified | 529 | 524 | 0 | 524 |
| Rejected | 48 | 48 | 48 | 48 |
| Deferred | 196 | 147 | 0 | 147 |
| Analyzed | 222 | 218 | 0 | 217 |
| Awaiting Analysis | 5 | 5 | 0 | 5 |

Total: parser **942/1,000 unchanged**; normalizer **48 → 941/1,000**. Previously all accepted records were Rejected; now 893 accepted records have other statuses. Status acceptance does not establish vulnerability applicability.

| Remaining first rejection | Random single records | Example | Evidence |
| --- | --- | --- | --- |
| maximum_depth | 56 | CVE-2025-48088 | {"nodes":90,"depth":12,"container":12,"string_utf16":300,"bytes":2504} |
| node_complexity | 1 | CVE-2025-27057 | {"nodes":4749,"depth":10,"container":213,"string_utf16":91,"bytes":96153} |
| invalid_affected | 1 | CVE-2025-11447 | {"nodes":149,"depth":10,"container":12,"string_utf16":356,"bytes":3938} |
| container_size | 1 | CVE-2025-20200 | {"nodes":2975,"depth":10,"container":410,"string_utf16":987,"bytes":76510} |

56 depth failures include documented affected → affectedData → versions → changes → at/status at depth 12. This proves depth 12 is necessary for that particular schema-valid shape; it does not approve increasing the cap. CVE-2025-11447 contains repo git://git@gitlab.com:gitlab-org/gitlab.git, rejected by the URI check (nonnumeric port); it is preserved in the assessment, not silently removed. CVE-2025-20200 exceeds both nodes (2,975) and container size (410); increasing only nodes cannot fix it. CVE-2025-27057 has 4,749 nodes at only 96,153 bytes; CVE-2025-61726 exceeds body/container/nodes simultaneously.

## Reconstructed page / node matrix

P = parser acceptance, N = full normalization; original N at 2,048 is shown separately. Denominators are pages, not records. Other limits remain unchanged in all copies.

| Group | Records/page | Pages | Original N | 2,048 P/N | 4,096 P/N | 8,192 P/N |
| --- | --- | --- | --- | --- | --- | --- |
| random | 1 | 1000 | 48 | 942 / 941 | 942 / 941 | 943 / 942 |
| random | 3 | 332 | 0 | 284 / 283 | 285 / 284 | 286 / 285 |
| random | 5 | 200 | 0 | 150 / 149 | 157 / 156 | 158 / 157 |
| random | 10 | 100 | 0 | 41 / 40 | 66 / 65 | 69 / 68 |
| stress | 1 | 100 | 0 | 18 / 18 | 31 / 31 | 64 / 64 |
| stress | 3 | 33 | 0 | 4 / 4 | 5 / 5 | 6 / 6 |
| stress | 5 | 20 | 0 | 1 / 1 | 3 / 3 | 3 / 3 |
| stress | 10 | 10 | 0 | 0 / 0 | 1 / 1 | 1 / 1 |

Product groups below were selected using CPE associations in the feeds, not actual provider filtering or confirmed asset identity; sparse groups and overlapping IDs limit conclusions.

| Product group | Records/page | Pages | Original N | 2,048 P/N | 4,096 P/N | 8,192 P/N |
| --- | --- | --- | --- | --- | --- | --- |
| apache_tomcat | 1 | 10 | 0 | 10 / 10 | 10 / 10 | 10 / 10 |
| apache_tomcat | 3 | 3 | 0 | 3 / 3 | 3 / 3 | 3 / 3 |
| apache_tomcat | 5 | 2 | 0 | 1 / 1 | 2 / 2 | 2 / 2 |
| apache_tomcat | 10 | 1 | 0 | 0 / 0 | 1 / 1 | 1 / 1 |
| apache_http | 1 | 10 | 0 | 10 / 10 | 10 / 10 | 10 / 10 |
| apache_http | 3 | 3 | 0 | 2 / 2 | 3 / 3 | 3 / 3 |
| apache_http | 5 | 2 | 0 | 1 / 1 | 2 / 2 | 2 / 2 |
| apache_http | 10 | 1 | 0 | 0 / 0 | 0 / 0 | 1 / 1 |
| openssl | 1 | 10 | 0 | 9 / 9 | 9 / 9 | 9 / 9 |
| openssl | 3 | 3 | 0 | 2 / 2 | 2 / 2 | 2 / 2 |
| openssl | 5 | 2 | 0 | 0 / 0 | 1 / 1 | 1 / 1 |
| openssl | 10 | 1 | 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| openssh | 1 | 6 | 0 | 6 / 6 | 6 / 6 | 6 / 6 |
| openssh | 3 | 2 | 0 | 2 / 2 | 2 / 2 | 2 / 2 |
| openssh | 5 | 1 | 0 | 0 / 0 | 1 / 1 | 1 / 1 |
| windows_server | 1 | 10 | 0 | 10 / 10 | 10 / 10 | 10 / 10 |
| windows_server | 3 | 3 | 0 | 3 / 3 | 3 / 3 | 3 / 3 |
| windows_server | 5 | 2 | 0 | 0 / 0 | 2 / 2 | 2 / 2 |
| windows_server | 10 | 1 | 0 | 0 / 0 | 0 / 0 | 1 / 1 |
| esxi | 1 | 10 | 0 | 10 / 10 | 10 / 10 | 10 / 10 |
| esxi | 3 | 3 | 0 | 3 / 3 | 3 / 3 | 3 / 3 |
| esxi | 5 | 2 | 0 | 2 / 2 | 2 / 2 | 2 / 2 |
| esxi | 10 | 1 | 0 | 0 / 0 | 1 / 1 | 1 / 1 |
| vcenter | 1 | 1 | 0 | 1 / 1 | 1 / 1 | 1 / 1 |
| fortios | 1 | 10 | 0 | 10 / 10 | 10 / 10 | 10 / 10 |
| fortios | 3 | 3 | 0 | 3 / 3 | 3 / 3 | 3 / 3 |
| fortios | 5 | 2 | 0 | 2 / 2 | 2 / 2 | 2 / 2 |
| fortios | 10 | 1 | 0 | 0 / 0 | 1 / 1 | 1 / 1 |
| cisco_ios | 1 | 10 | 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| cisco_ios | 3 | 3 | 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| cisco_ios | 5 | 2 | 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| cisco_ios | 10 | 1 | 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| pfsense | 1 | 10 | 0 | 10 / 10 | 10 / 10 | 10 / 10 |
| pfsense | 3 | 3 | 0 | 3 / 3 | 3 / 3 | 3 / 3 |
| pfsense | 5 | 2 | 0 | 2 / 2 | 2 / 2 | 2 / 2 |
| pfsense | 10 | 1 | 0 | 1 / 1 | 1 / 1 | 1 / 1 |
| postgresql | 1 | 9 | 0 | 9 / 9 | 9 / 9 | 9 / 9 |
| postgresql | 3 | 3 | 0 | 2 / 2 | 3 / 3 | 3 / 3 |
| postgresql | 5 | 1 | 0 | 0 / 0 | 1 / 1 | 1 / 1 |

At current limits 1,553 successful reconstructed pages (including overlapping product cohorts) produce at most **73,230 normalized bytes**. Across all evaluated budgets no new 512-KiB output rejection occurred. Richer/larger otherwise unsupported records remain unmeasured behind earlier body/depth/container rejection; this is not proof that output capacity is universally sufficient. Stream segmentation, actual compression and Dictionary long-name prevalence were not measured from static feeds.

## Successful-processing local performance

Node v24.22.3, Windows x64, Intel Core Ultra 7 155H / 22 logical CPUs, about 31.46 GiB RAM; local harness heap cap 1,536 MiB, unrelated to production resource ceilings. Five warm-ups + 20 measured iterations per case/budget, same timing operations as the prior final 5+20 benchmark; accepted/rejected cases are selected deterministically (up to four each per cohort/size). **82 cases × three budgets = 4,920 case measurements**. Unlike before, successful cases now include rich non-Rejected records and multi-record pages. The workload differs, so pooled before/after timings are not a speedup comparison. Host activity/GC/JIT can affect local wall time; no pinned core or Worker CPU claim.

Parsing and combined processing use actual functions at 2,048; higher budgets are the isolated copies. Normalization-only uses a separately labelled already-parsed-object copy, successful cases only, with exact output equality checked. Serialization is normalized JSON only. Operations are separately timed and are not additive. Following aggregates contain **successful normalizations only**; raw arrays and per-cohort/size distributions remain outside the repository.

| Budget | Operation ms | n | Min | Median | p90 | p95 | p99 | Max |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2048 | parse | 820 | 0.0362 | 0.4815 | 1.0080 | 1.2936 | 1.6230 | 2.1064 |
| 2048 | normalization_only | 820 | 0.0194 | 0.1757 | 0.4765 | 0.6289 | 0.8444 | 4.8138 |
| 2048 | combined | 820 | 0.0565 | 0.7144 | 1.6572 | 1.9938 | 2.6920 | 4.7264 |
| 2048 | serialization | 820 | 0.0026 | 0.0413 | 0.0862 | 0.1155 | 0.1660 | 1.3961 |
| 4096 | parse | 980 | 0.0352 | 0.5922 | 1.3297 | 1.6599 | 2.7987 | 4.2730 |
| 4096 | normalization_only | 980 | 0.0186 | 0.2033 | 0.5392 | 0.6645 | 0.8796 | 1.1654 |
| 4096 | combined | 980 | 0.0518 | 0.8574 | 1.9479 | 2.5451 | 3.4947 | 4.4149 |
| 4096 | serialization | 980 | 0.0027 | 0.0500 | 0.1207 | 0.1560 | 0.2458 | 0.6333 |
| 8192 | parse | 1060 | 0.0355 | 0.6379 | 1.9874 | 2.9018 | 4.0843 | 5.5200 |
| 8192 | normalization_only | 1060 | 0.0189 | 0.2456 | 0.6747 | 0.8267 | 1.5718 | 4.3757 |
| 8192 | combined | 1060 | 0.0543 | 0.8912 | 2.8112 | 3.6586 | 5.6617 | 7.7091 |
| 8192 | serialization | 1060 | 0.0026 | 0.0543 | 0.1810 | 0.2542 | 0.5294 | 1.2153 |

Observed benchmark process RSS max 311574528 B, heapUsed 95132304 B. These snapshots include retained input/harness/Buffer data, are not guaranteed peaks or per-request allocations and prove no managed-runtime memory acceptance.

## Resource and breaker decisions remain separate

No limit change is implemented. Ordinary ten-record pages normalize **40/100** currently, **65/100** at an isolated 4,096 and **68/100** at 8,192. 4,096 is the smallest material node candidate if ten-record plans are retained; 8,192 adds only three ordinary pages. A three-record/2,048 plan normalizes **283/332 (85.2%)** without raising nodes, versus ten-record/4,096 at 65%; reducing pages is therefore the conservative next comparison, with roughly 3.3× requests for equal record coverage and unchanged Admission budgets/pacing. Single-record/2,048 normalizes 94.1%, but offers lower throughput. No automatic pagination or retries are justified.

For stress singles 2,048/4,096/8,192 normalize 18/31/64 of 100. Larger budgets expose container/body ceilings; at 8,192, 30 still exceed containers and six bodies. Stress ten-record pages remain body-limited (nine of ten). No blanket node/body/container/depth expansion is justified; obtain separate owner approval before any resource/page-size/breaker changes. Depth 12 is an independent necessary condition for some documented status changes, with CPU/memory implications still to measure.

Local capacity rejection still consumes reserved budget and triggers the existing 60-second failure breaker. A future internal local-resource classification should be reviewed separately from malformed response, upstream outage, 403/429 quota and ambiguous accounting, without retries/refunds or unmetered fallback. Preserve the unresolved indefinite 403/429-without-valid-Retry-After recovery requirement.

## Actual verification and remaining gates

Local Python 3.13.14: **955 tests in 38.555 s**, OK with one unchanged expected failure. **562 backend cases** (41 new schema / 64 private research / 77 evidence / 84 historical CVE / 65 CPE transport / 45 identity / 65 RPC / 68 Worker / 53 fixture), **1,093 frontend cases** and **45 JavaScript syntax checks** pass. Tests use injected HTTP, synthetic keys/clock, mocked DO/in-memory SQLite, bounded genuine fixtures and no live provider calls. Exact-head Python 3.12 CI/CodeQL results belong to the delivery PR; local Python is not production compatibility proof.

Outstanding: actual NVD REST/Dictionary response shapes/duplicate pages and coverage; Cloudflare HTTP decompression/Content-Encoding/Content-Length/URL/cancellation/deadline behavior; RPC serialization/content/deadlines; distributed singleton Admission/atomicity/restarts/persistence/CPU/SQLite/free-plan budgets; breaker recovery; production key provisioning/rotation; clock and shutdown semantics. Trusted session ownership and accounting-before-evidence remain enforced synthetically but need managed-runtime acceptance. Raw references_evidence and affected URI/CPE strings must never become direct clickable links; frontend destinations must use validated HTTP/HTTPS reference projections only. No frontend, browser/mobile/accessibility or managed-runtime acceptance is claimed.
