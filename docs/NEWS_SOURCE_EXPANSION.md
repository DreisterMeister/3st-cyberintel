# News source expansion — Phase 6.9

## Phase 9.2 — compact news and one-pass title references

Current Cyber News order: heading, existing filters, result count, **article grid,
pagination, collapsed News Source Availability**. Natural-height cards retain full
titles, publication time/original links, compact source/language/category metadata
and readable inline attribution. Grid remains three wide / two tablet / one narrow
(<=640px), twelve articles/page; no equal-height stretching or auto-margin links.
SANS attribution/site/CC BY-NC-SA, Cisco Systems attribution and quoted BSI titles
stay on the cards, outside disclosures. All rights/noncommercial limits remain.

The native closed-by-default availability disclosure derives confirmed availability,
unknown counts and fresh/cached/degraded/unavailable status from source-local
identity/status/boolean/count/success-age validation, never claimed aggregate
counts. Expired data is stale; contradictory/missing metadata remains unknown.
Eight active sources use compact rows; four policy-deferred sources have a separate
closed subsection with unchanged restrictions. Source Status retains its complete
diagnostic cards, attempts/cache/scheduling and separate NVD/KEV/EPSS information.

Root cause verified on 2026-12-03: published SANS JSON retained numeric references;
one bounded official RSS probe returned 200 / **9,360 bytes / 10 entries**, with
literal numeric references still in feedparser's title output. The collector had
only trimmed titles. No assertion about the publisher's exact XML escaping form;
synthetic CDATA fixtures independently reproduce the residual-reference path.
No linked articles, attachments, production collector or live AI were executed.

`intelligence/news_titles.py` now resolves **one pass** of semicolon-terminated
decimal/hex Unicode references and 252 HTML4 named references plus XML `apos`
(253 names total), using standard-library `html.unescape` resolution. Unsupported
names, missing semicolons, controls except TAB/LF/CR, invalid scalars and
noncharacters remain literal. No recursive/fixed-point decode, HTML parser or
markup insertion. Raw title bounds remain before decoding. Changed titles carry
strict optional `title_normalization: character-refs-v1`; cache reuse/304 skips a
second decode. Old valid v2 LKG is normalized in memory without rewriting it or
inventing success/publication times, then revalidated. Unknown markers fail closed.
Rollback to an older cache reader may reject the new optional field safely.

Older published JSON receives the same single-pass text-only frontend fallback,
using a stdlib-generated static name table; a marker, even an unknown future one,
prevents further decoding. Rendering never mutates source records. Decoded markup
remains literal textContent, and double-encoded text stays singly encoded. URLs,
source validation, eight/four registry, 240/60/180-second budgets, polling/ETag/
Last-Modified/backoff, dependencies, CSP and original three-source AI scope remain.

Local final: Python 3.13.14 / pip check / **728 tests in 21.700s**, original expected
failure; **955 frontend** (109 news), **68 Worker**, **52 fixture**, **31 syntax**
checks passed. Added 22 Python and 37 frontend cases; wrappers repeat the same JS
cases, not extra distinct tests. Cross-language fixtures cover all 253 supported
names plus numeric/hostile cases; the optional fixture assertion is separate from
the ordinary 109 news cases. Existing synthetic Python-v2/JS integration passed.
Exact-head Python 3.12 CI/CodeQL belongs to the submitted PR. Desktop/mobile,
native disclosure/keyboard/focus, wrapping/contrast and screen-reader acceptance
remain pending; offline DOM/CSS checks are not visual/accessibility proof.

## PR #29 production integration — 2026-12-03

Owner-authorised exact head `d8db72d08eb4d8c67900a8e50a2b8ba65ca6ceba` passed
main/full-diff/mergeability/all-five-check review; merged as
`1e3aa9d86e15d52378e9d0977adb35050400db33`. Automatic
[run 47161791168](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/47161791168)
passed build/deploy, pip check and **705 Python 3.12 tests in 5.963s**, unchanged
expected failure. No manual workflow dispatch or agent production collector run.

The published snapshot at **2026-12-03T17:24:05.673340Z** reports normal collection,
eight available/fresh feeds, no LKG fallback, complete/fresh coverage. Every source
reports successful data-cache and scheduling-state persistence. This is evidence
for this run, not continuous availability or production proof of conditional 304
handling (the latter remains covered by deterministic fixtures).

| Active source | Published records | Snapshot status / cache |
| --- | --- | --- |
| The Hacker News | 20 | fresh / no fallback |
| BleepingComputer | 15 | fresh / no fallback |
| SecurityWeek | 10 | fresh / no fallback |
| heise security | 20 | fresh / no fallback |
| SANS ISC | 10 | fresh / no fallback |
| Cisco Talos | 15 | fresh / no fallback |
| CISA advisories | 20 | fresh / no fallback |
| BSI / CERT-Bund | 20 | fresh / no fallback |

Actual log interval from news start to NVD start was approximately **2.67s**;
the entire intelligence collection step was approximately **26s**, within the
unchanged cooperative RSS/core budgets. Individual new-feed attempt-to-success
intervals (transport plus parse/validation, not isolated network timings) were
approximately SANS 0.11s, Talos 0.26s, CISA 0.40s, CERT-Bund 0.86s. Publication
metadata success ages were 23–26 seconds. Four policy-deferred sources remained
explicitly disabled, not outages. Terms/noncommercial restrictions, original
attribution, fixed hosts and the three-source AI allowlist remain unchanged.

Artifact **15754361138** contained 17 public files, excluded internal/backend/cache/
environment paths; 13 static files matched the merge and 16 HTTP files (static
files plus briefing/news/metadata) matched the artifact. All **857 baseline
frontend cases** passed against the deployed assets. Scoped path/equality checks
are not exhaustive secret attestation or actual-browser acceptance. Phase 9.1
changes only local utility presentation; news collection/provider configuration
is preserved. The dated implementation/research record follows unchanged.

Review date: **2026-12-03**. Eight active publishers, four deferred requested
publishers; capacity twelve sources / 240 records. This dated scoped integration
assessment supersedes the current-state assumptions in the historical
[Phase 6.2 review](NEWS_SOURCE_REVIEW.md), whose evidence is preserved.

The owner confirmed that CyberIntel is publicly accessible and exclusively
noncommercial: no advertising, sales or paid use of these feed contents. This
decision is necessary for SANS/Cisco use; reassess before any commercial change.
An accessible feed alone is not a republication grant. Assessments below cover
unmodified headline quotations, publisher attribution and original webpage links,
not a blanket licence to publisher content or third-party advisory material.

## Active sources

All eight endpoints use fixed HTTPS configuration, no redirects, no credentials,
identity encoding and a 2 MiB streamed response ceiling. Article hosts are exact
allowlists, not feed-controlled destinations. No article or attachment is fetched.

| ID / publisher | Official feed / language / category | Refresh floor | Evidence and restrictions |
| --- | --- | --- | --- |
| `the-hacker-news` / The Hacker News | https://feeds.feedburner.com/TheHackersNews / en / Security News | 30 min | Existing integration retained; original https://thehackernews.com links. Prior production transport evidence is historical, not a new copyright grant. |
| `bleeping-computer` / BleepingComputer | https://www.bleepingcomputer.com/feed/ / en / Security News | 30 min | Existing integration retained; original publisher links and attribution. No new rights grant asserted. |
| `security-week` / SecurityWeek | https://www.securityweek.com/feed/ / en / Security News | 30 min | Existing integration retained; original publisher links and attribution. No new rights grant asserted. |
| `heise-security` / heise security | https://www.heise.de/security/feed.xml / de / Security News | 30 min | [Official RSS conditions](https://www.heise.de/news-extern/news.html) permit revocable website reuse with active original links/new windows, no feed images. Prior Atom probe preserved in Phase 6.2 review. |
| `sans-isc` / SANS Internet Storm Center | https://isc.sans.edu/rssfeed.xml / en / Threat Research | 30 min | [Official inventory](https://isc.sans.edu/xml.html) distinguishes this title feed from full-text feeds. [Data use licence](https://isc.sans.edu/linkback.html): [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). Cards retain attribution **SANS Technology Institute, Internet Storm Center, https://isc.sans.edu**, licence link, unchanged headlines, no full text/images. No endorsement implied. |
| `cisco-talos` / Cisco Talos Intelligence | https://blog.talosintelligence.com/rss/ / en / Threat Research | 60 min | Official Cisco-owned blog links its RSS. [Cisco RSS syndication terms](https://sec.cloudapps.cisco.com/security/center/rss.x) permit noncommercial website/blog augmentation, attribution, no full articles, no charge, revocable and subject to Cisco website terms. Applying that Cisco syndication permission to the Cisco-owned Talos feed is a scoped integration inference. Cards explicitly attribute **Cisco Systems, Inc.**; no permission for unrelated Cisco content asserted. |
| `cisa-advisories` / CISA Cybersecurity Advisories | https://www.cisa.gov/cybersecurity-advisories/all.xml / en / Government Advisories | 60 min | [Official Linking Policy](https://www.cisa.gov/linking-policy) describes CISA.gov as public domain and permits text links without specific permission; no affiliation/endorsement/commercial implication. Scope is CISA-hosted headline/date/source/webpage links only. Joint-advisory bodies, external copyrighted material, logos and attachments are excluded. TLP:CLEAR is not treated as a copyright licence. This source is separate from KEV. |
| `cert-bund` / BSI / CERT-Bund | https://wid.cert-bund.de/content/public/securityAdvisory/rss / de / Government Advisories | 60 min | Exact WID endpoint linked by the [official BSI RSS page](https://www.bsi.bund.de/DE/Service-Navi/Abonnements/RSS/rss_node.html). [BSI terms](https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html), sections III/IV: attributed verbatim quotations retaining meaning/context and text links permitted. Cards show unchanged headlines **in quotation marks**, attribution BSI / CERT-Bund and original advisory webpage links. No downloaded publications/software, logos, full advisories or attachments; section II is not a blanket republication grant. |

These floors apply to extra push/daily runs as well as the normal half-hour
schedule when the existing collector cache is successfully restored. SANS RSS TTL
is 30 minutes, Talos 60 minutes. No numerical publisher cap was found for CISA/BSI
in the inspected official pages; 60 minutes is our conservative configuration,
not a claimed provider requirement or unlimited-service permission.

## Actual bounded public probes

Read-only official feed/policy discovery was authorised separately from running
the production pipeline. No production collector, live AI, authenticated provider
or Cloudflare request was executed by the agent. Every seven candidate RSS probes
below returned **HTTP 200, no redirect, RSS 2.0, no feedparser bozo flag** on the
review date. No original article or enclosure was followed. Feed bodies were
transient transport/parser input; no bodies, descriptions, images or attachments
were retained in repository data, caches or fixtures. Tests use synthetic XML.

| Candidate | Response bytes / entries observed | Language evidence | HTTP validators / RSS TTL observed |
| --- | --- | --- | --- |
| SANS ISC | 8,974 / 10 | en-us feed; English headlines | ETag and Last-Modified / 30 min |
| Cisco Talos | 649,489 / 15 | English publisher/headlines; absent feed language | weak ETag / 60 min |
| Krebs | 132,507 / 10 | en-US | Last-Modified / none |
| Microsoft | 361,732 / 10 | en-US | ETag and Last-Modified / none |
| Unit 42 | 23,913 / 15 | en-US | ETag and Last-Modified / none |
| CISA advisories | 373,096 / 30 | en | none observed |
| CERT-Bund WID | 139,036 / 250 | German official service/headlines; absent feed language | none observed |

Publication fields and original publisher URLs were observed, not replaced by
collection time. The configured language describes each reviewed feed, not an
automatic language classifier or guarantee for every future item. No new probe
of the original four was needed to preserve their established integration.

## Deferred requested sources

All four appear as **Disabled pending policy review**, not outages. They have
no fetch endpoint in the runtime registry and never enter public article data or
AI input. Technical accessibility does not override the rights gate.

| Candidate / language / category | Verified interface and current evidence | Exact blocker / evidence needed |
| --- | --- | --- |
| BACS / de / Government Advisories | https://www.bacs.admin.ch/de and `/de/medienmitteilungen`; [official NSB interface factsheet](https://www.admin.ch/de/nsb-schnittstellen). New REST organisation metadata identifies **publisher ID 49**, Bundesamt für Cybersicherheit BACS; do not substitute a legacy RSS organisation ID. Bounded `https://www.newsd.admin.ch/v1/search?languages=de&limit=2&offset=0&publisherIDs=49&start_date=2026-11-01T00%3A00%3A00Z&end_date=2026-12-03T23%3A59%3A59Z` returned 200 JSON (`items`, `pageResults`, `limit`, `offset`), German records and ISO-Z publishDate. Required dated parameters were established, no scraping workaround. | Current [federal conditions](https://www.admin.ch/de/rechtliches), directly readable HTTP 200, require prior written reproduction permission; no applicable open-interface or metadata website-republication exception found. Obtain written permission or applicable licence. Earlier 403/unresolved publisher evidence is preserved as historical, now superseded technically. |
| Krebs on Security / en / Cybercrime | https://krebsonsecurity.com/feed/ works; [official publisher](https://krebsonsecurity.com/about/) confirmed. | No explicit public website headline syndication grant found. Obtain publisher permission or applicable website RSS reuse conditions; RSS availability alone is insufficient. |
| Microsoft Security Blog / en / Threat Research | https://www.microsoft.com/en-us/security/blog/feed/ works. [Official website terms](https://www.microsoft.com/en-us/legal/terms-of-use) and [copyright guidance](https://www.microsoft.com/en-us/legal/intellectualproperty/copyright) inspected. | Personal/noncommercial access does not establish public network republication rights; terms restrict copying/distribution/publication. Need an applicable RSS-specific public syndication exception or permission. |
| Palo Alto Networks Unit 42 / en / Threat Research | https://unit42.paloaltonetworks.com/feed/ works; [official terms](https://www.paloaltonetworks.com/legal-notices/terms-of-use) inspected. | Internal personal/noncommercial copying does not establish public display/republication rights. Need applicable syndication exception or permission. |

No publisher was contacted and no permission was invented. No numeric polling
quota was established for deferred feeds; no runtime requests are made to them.
Activation requires a separately reviewed fixed configuration/rights update.

## Runtime, validation and cache contract

- Preserve **240 s cooperative core / 60 s RSS / 180 s downstream reserve**.
  Sequential collection, **5 s child/source**, connect/read `(1, 3)` seconds,
  **one HTTP attempt**, no in-run retries or sleeps. A request needs more than
  four seconds remaining. Later retry occurs only in a future eligible run.
  Oldest persisted actual attempt goes first; equal/cold states rotate by UTC
  half-hour slot. Twelve synthetic timeouts retain 180 seconds; twelve full
  synthetic snapshots publish 240 records. No workflow timeout/permission change.
- Response: 2 MiB identity-only stream, close all responses, no redirect following,
  certificate checks unchanged. Reject malformed/empty RSS/Atom, DOCTYPE/ENTITY
  (including NUL-interleaved encodings), XML depth >24 or nodes >20,000 before
  feedparser. Examine at most 1,000 entries and stop at 20 usable/source.
  No external entities, XSL, enclosures or article requests.
- Publish title, canonical original URL, trusted publisher ID/name, language,
  category and **actual parsed publication time**; compatibility `summary` is
  always empty. Reject >300-character titles rather than misleading truncation.
  Invalid/missing/future publication times remain null; Atom `updated` alone is
  not publication. Exact canonical URLs deduplicate; query strings remain
  significant. Similar headlines/CVEs never collapse independent reporting.
  Chronology is deterministic, unknown times last. Approved original AI
  provenance wins an actual cross-source URL collision.
- Independent existing **schema-v2 LKG**, 1 MiB/source, max 48-hour successful
  check age; strict closed fields, exact source/endpoint/category/HTTPS host,
  duplicate/nonfinite JSON rejection, canonical unique URLs and UTC validation.
  Legacy seven-field articles remain valid; category is derived from trusted
  registry when absent. Atomic temporary/fsync/replace, cleanup, no purge or
  migration of unrelated caches. Failures preserve usable LKG and original
  publication/success times; healthy source data survives another outage.
- New 4 KiB **news-http-v1-ID.json** control sidecar within the existing ignored
  `.collector-cache`: fixed ID/endpoint, last actual request/result, next check,
  validated printable bounded ETag/Last-Modified, learned polling floor and blocked flag. Existing
  serialized production workflows already restore/save that directory. No
  cache, raw feed, validator or endpoint control is published to Pages.
  Before network I/O, persist a blocked pending marker; if that fails, no fetch.
  Persist validated LKG before associating response validators. Failed LKG
  persistence clears validators; failed final control persistence leaves the
  blocked marker, requiring review rather than early retry.
- Eligible valid LKG + matching stored validators permit conditional headers.
  Solicited 304 reads no body, revalidates that LKG and advances successful-check
  age while preserving article publication time; absent/expired LKG cannot be
  revived. A 200 without valid response validators clears old validators. Not-due
  reuse leaves the original last-success time. Learned RSS TTL floors survive
  304 responses and failed refreshes, separately from a one-off provider backoff.
  Refresh floors can only lengthen
  through RSS TTL or provider backoff. HTTP 429/503 Retry-After seconds/date is
  persisted in full up to seven days; absent value waits at least one hour;
  invalid/longer values block polling until manual review, never clipped shorter.
  Blocked controls deliberately outlive content expiry; expired content is still
  unavailable. Clearing a provider block requires reviewed evidence, never an
  automated reset to bypass restrictions.
- Metadata reports eight configured/four deferred, source category/language,
  last success/age, current-cycle attempt and persisted last-request outcome,
  independent counts, cache/persistence and bounded failure categories.
  Complete coverage refers to active sources only; it is not a claim that
  deferred publishers work. Cache reuse may make the existing overall pipeline
  status degraded even when reuse was intentional. No NVD/KEV/EPSS changes.

These are cooperative limits, not hard process preemption: OS/DNS, idle streamed
reads, parsing/fsync and workflow-cache availability can exceed/lose local timing
state. Cache eviction/corruption can lose validators/backoff; floors and one
attempt still apply per available state. No global multi-installation quota or
signed publisher authenticity is claimed. Small timeouts trade availability for
the protected core budget. Reassess if real production feeds exceed the observed
size/time/XML constraints. Do not silently relax controls to hide an outage.

## Frontend and AI separation

Cyber News combines source, language and category filters with chronological
12-card pagination and explicit empty states. Static trusted labels/categories
override feed-supplied claims; legacy data remains browsable. Cards show source,
category, language, actual publication date (or unknown), original link and
required attribution/quotations/licence. DOM uses createElement/textContent and
existing safe new-window HTTP(S) links, never feed HTML/images/execution.

Both news and Latest Collection Status use compact responsive per-source cards;
active missing metadata stays unknown. Four policy-deferred rows stay disabled
even if untrusted metadata claims success. NVD, CISA KEV and FIRST EPSS remain
separate. No frontend provider fetch, new dependency, script, CSP or storage.

AI allowlist remains **The Hacker News, BleepingComputer, SecurityWeek only**,
filtered before the existing expanded briefing selection. SANS/Talos/BACS/Krebs/
Microsoft/Unit42/CISA/CERT-Bund/heise are excluded. No model/prompt/report contract,
AI limits, deterministic metrics/recommendations/fallback or security findings
changed. Any future AI-source expansion needs separate owner approval.

## Verification and remaining acceptance

Actual baseline: Python 3.13.14 pip check, **664 tests in 10.316 s**, original
expected failure; **823 frontend**, **68 Worker**, **52 fixture** cases. The 823
frontend cases also passed against PR #28's public deployed assets. PR #28 exact
approved head `2bd74417f60b0b2e4e0b41f3cacc8e2587da4fbc` merged as
`8fe7fa1b5e4418bc2bb3b4eb863e088d344542f4`; automatic
[run 47143859013](https://github.com/DreisterMeister/3st-cyberintel/actions/runs/47143859013)
passed pip check / **664 Python 3.12 tests in 4.635 s**, one unchanged expected
failure, build/deploy. Artifact 15744884110 held 17 public files and excluded
internal/backend/cache/environment paths; 13 static files matched the merge and
14 HTTP files including briefing matched the artifact. Scoped path/equality
inspection is not exhaustive secret attestation or actual browser acceptance.

Implementation local results: Python 3.13.14 pip check; **705 tests in 14.984 s**,
704 regular passes/one unchanged expected failure, **41 new Python cases**.
All **857 frontend cases** passed (**34 new**, news suite 72), **68 Worker** and
**52 fixture** cases passed; **31 JS/MJS syntax checks** passed. Python wrappers
execute the same Worker/fixture cases, not additional distinct JS cases. Latest
current-head Python 3.12 CI/CodeQL must be inspected on the submitted PR.

The existing additional Python-to-JavaScript integration also passed: a newly
serialized synthetic v2 report (mocked analysis, no provider request) was accepted
by the renderer, preserving deterministic actions. Its optional extra assertion
reported 58 expanded-briefing cases versus the normal 57; the repeated 57 are not
additional distinct cases.

Synthetic RSS/Atom covers all active source identities, UTC dates/unknowns,
body omission, XML/redirect/size/URL boundaries, independent LKG, 304, validator
injection/corruption, failed atomic writes, full backoff/TTL, fair scheduling,
twelve-source limits and all-source AI exclusion. Frontend cases cover combined
filters, categories, pagination/legacy, attribution/quoted titles, deferred
status versus outages and safe rendering. Original adversarial tests/assertions
and the expected failure are untouched.

Owner browser acceptance remains: desktop/narrow phone layout, keyboard/focus,
filter combinations/page resets/last page, long literal headlines, original-link
targets/attribution, contrast/screen-reader behaviour and unavailable/cached/
policy-disabled states. Code-only/offline fixtures do not prove these. New feeds
are not claimed production-verified until a separately approved merge and normal
automatic production run. Preserve pending **Cloudflare 6.4f**, NVD refresh/CPE,
native OCR 7.4d/unchanged draft PR #19, passive OSINT and AI/EX/SEC findings.
