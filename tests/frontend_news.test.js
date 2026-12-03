"use strict";
// Deterministic DOM fixtures, including interaction callbacks; no browser/network.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
function node(tag) {
    return {tag, children: [], events: {}, style: {}, classList: {toggle() {}},
        append(...items) {this.children.push(...items);},
        replaceChildren(...items) {this.children = items;},
        setAttribute(k, v) {this[k] = v;}, removeAttribute(k) {delete this[k];},
        addEventListener(k, fn) {this.events[k] = fn;}};
}
const content = node("div");
const context = vm.createContext({URL, console: {error() {}, warn() {}},
    document: {addEventListener() {},querySelectorAll: () => [], getElementById: () => content, createElement: node},
    window: {addEventListener() {}}, fetch: async () => {throw new Error("Offline fixture");}});
vm.runInContext(fs.readFileSync("assets/js/references.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/briefing.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/scanner.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/software_candidates.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/nmap_import.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/structured_import.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/nmap_ui.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/scanner_ui.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/app.js", "utf8"), context);
const run = code => vm.runInContext(code, context);
let cases = 0;
function test(fn) {fn(); cases++;}
function setup(news = [], metadata = {}) {
    context.fixture = {news, metadata};
    run('Object.assign(state, fixture, {newsSource: "ALL", newsLanguage: "ALL", newsCategory: "ALL", newsSort: "newest", page: 1, view: "news"})');
}
const article = (id, language, url, published) => ({source_id: id, language, source: "Untrusted display name",
    title: "<img src=x onerror=SYNTHETIC_CANARY>", url, published});
const english = article("the-hacker-news", "en", "https://thehackernews.com/a", "2026-12-01T11:00:00Z");
const german = article("heise-security", "de", "https://www.heise.de/b", "2026-12-01T12:00:00Z");
function texts(n) {return [n.textContent ?? "", ...n.children.flatMap(texts)];}
function find(n, predicate) {return predicate(n) ? n : n.children.map(c => find(c, predicate)).find(Boolean);}

test(() => {setup([english, german]); assert.equal(run('filteredNews().length'), 2);});
test(() => {run('state.newsSource="heise-security"'); assert.equal(run('filteredNews()[0].url'), german.url);});
test(() => {setup([english, german]); run('state.newsLanguage="en"'); assert.equal(run('filteredNews()[0].url'), english.url);});
test(() => {run('state.newsLanguage="de"'); assert.equal(run('filteredNews()[0].url'), german.url);});
test(() => {run('state.newsSource="the-hacker-news"'); assert.equal(run('filteredNews().length'), 0);});
test(() => {setup([english, german]); assert.equal(run('filteredNews()[0].url'), german.url);});
test(() => {run('state.newsSort="oldest"'); assert.equal(run('filteredNews()[0].url'), english.url);});
test(() => {setup([article("heise-security", "de", "https://www.heise.de/z", null), english]); assert.equal(run('filteredNews()[1].published'), null);});
test(() => {setup([{...english, published: "bad"}, german]); assert.equal(run('filteredNews()[0].url'), german.url);});
test(() => {setup([{...german, url: "https://www.heise.de/z"}, german]); assert.equal(run('filteredNews()[0].url'), german.url);});
test(() => {setup([english, {...english, source_id: "new", language: "de"}]); run('state.newsLanguage="de"'); assert.equal(run('filteredNews().length'), 0);});
test(() => {setup([{title: "Legacy", source: "The Hacker News", url: "https://thehackernews.com/old"}]); run('state.newsSource="legacy"'); assert.equal(run('filteredNews().length'), 1);});
test(() => {setup([null, 42, "bad", {}, english]); assert.equal(run('filteredNews().length'), 1);});
test(() => {setup(null); assert.equal(run('filteredNews().length'), 0);});
test(() => {setup(); assert.ok(run('newsFeedStates().filter(f => f.enabled).every(f => f.status === "unknown")'));});
const feed = {source_id: "heise-security", status: "cached", available: true, last_success: "2026-12-02T11:00:00Z", attempt_status: "failed", article_count: 20};
function feeds(value) {setup([], {source_details: {news: {feeds: {"heise-security": value}}}}); return run('newsFeedStates().find(f => f.id === "heise-security")');}
run('Date.now=()=>Date.parse("2026-12-02T12:00:00Z")');
test(() => {const f = feeds(feed); assert.equal(f.age, 3600); assert.equal(f.status, "cached"); assert.equal(f.attempt, "failed"); assert.equal(f.available, true);});
test(() => {assert.equal(feeds({...feed, last_success: "2026-12-03T12:00:00Z"}).available, false);});
test(() => {assert.equal(feeds({...feed, last_success: "2026-11-29T12:00:00Z"}).available, false);});
test(() => {assert.equal(feeds({...feed, source_id: "other"}).status, "unknown");});
test(() => {assert.equal(feeds({...feed, status: "<script>"}).status, "unknown");});
test(() => {assert.equal(feeds({...feed, article_count: 50000}).count, null);});
test(() => {assert.equal(feeds({...feed, attempt_status: "skipped_budget"}).attempt, "skipped_budget");});
test(() => {assert.equal(feeds({...feed, last_success: "invalid"}).age, null);});
test(() => {setup([german]); run('renderNews(document.getElementById("content"))'); assert.ok(texts(content).includes(german.title)); assert.equal(find(content, n => n.tag === "img"), undefined);});
test(() => {assert.ok(texts(content).some(t => t.includes("heise security | DE")));});
test(() => {setup([german]); run('state.newsLanguage="en"; render()'); assert.ok(texts(content).includes("No articles match these filters."));});
test(() => {setup(); run('render()'); assert.ok(texts(content).some(t => t.startsWith("News unavailable:")));});
test(() => {setup([german]); run('render()'); assert.ok(texts(content).some(t => t.includes("Source coverage unknown")));});
test(() => {setup([german], {source_details: {news: {complete_coverage: false, feeds: {"heise-security": feed}}}}); run('render()'); assert.ok(texts(content).includes("Partial source coverage")); assert.ok(texts(content).some(t => t.includes("Attempt: failed")));});
test(() => {setup([german, english]); run('render()'); const select = find(content, n => n["aria-label"] === "News language"); select.value = "de"; run('state.page=5'); select.events.change(); assert.equal(run('state.page'), 1); assert.ok(texts(content).includes("1 articles matching filters"));});
test(() => {setup(Array.from({length: 40}, (_, i) => ({...english, url: english.url + i}))); run('render()'); let cards = 0; const count = n => {if(n.tag === "article") cards++; n.children.forEach(count);}; count(content); assert.equal(cards, 12); const next = find(content, n => n.tag === "button" && n.textContent === "Next"); next.events.click(); assert.equal(run('state.page'), 2);});
for (const url of ["javascript:alert(1)", "https://user:pass@example.invalid", "https://example.invalid/\nheader", "https://x\\evil/", "data:text/html,test"]) {
    test(() => {context.url = url; assert.equal(run('link("Original", url).tag'), "span");});
}
test(() => {const html = fs.readFileSync("index.html", "utf8"); assert.deepEqual([...html.matchAll(/data-view="([^"]+)"/g)].map(m => m[1]), ["overview", "news", "briefing", "cves", "kev", "epss", "scanner", "hash-analyzer", "checksum", "encoding", "jwt", "sources"]);});
test(() => {setup([], {source_details: {news: {status: "fresh", last_success: "2026-12-02T11:00:00Z", complete_coverage: false}}}); assert.equal(run('sourceStates().news.healthy'), false);});
// Expanded registry, combined filters and attribution use only trusted constants.
const added = [
    ["sans-isc", "en", "Threat Research", "https://isc.sans.edu/diary/rss/1"],
    ["cisco-talos", "en", "Threat Research", "https://blog.talosintelligence.com/test/"],
    ["cisa-advisories", "en", "Government Advisories", "https://www.cisa.gov/news-events/test"],
    ["cert-bund", "de", "Government Advisories", "https://wid.cert-bund.de/portal/wid/securityadvisory?name=SYNTHETIC"]
];
const expanded = added.map(([id, language, category, url]) => ({...article(id, language, url, "2026-12-01T10:00:00Z"), category}));
test(() => {assert.equal(run('Object.keys(NEWS_SOURCES).length'), 8); assert.equal(run('Object.keys(NEWS_DEFERRED).length'), 4);});
for (const [i, [id, lang, category]] of added.entries()) {
    test(() => {setup(expanded); context.sourceId=id; run('state.newsSource=sourceId'); assert.equal(run('filteredNews().length'),1); assert.equal(run('filteredNews()[0].source_id'),id);});
    test(() => {setup(expanded); context.category=category;context.language=lang; run('state.newsCategory=category;state.newsLanguage=language'); const items=run('filteredNews()');assert.ok(items.some(a=>a.source_id===id));assert.ok(items.every(a=>a.language===lang&&a.category===category));});
    test(() => {setup([expanded[i]]);run('render()'); assert.ok(texts(content).includes(category));assert.ok(find(content,n=>n.tag==='a'&&n.href===expanded[i].url));});
}
test(() => {setup([english,german,...expanded]); run('state.newsCategory="Security News"'); assert.equal(run('filteredNews().length'),2);});
test(() => {setup(expanded);run('state.newsCategory="Cybercrime";render()');assert.equal(run('filteredNews().length'),0);assert.ok(texts(content).includes('No articles match these filters.'));});
test(() => {setup(expanded);run('state.newsSource="sans-isc";state.newsLanguage="de";state.newsCategory="Threat Research"');assert.equal(run('filteredNews().length'),0);});
test(() => {setup(expanded);run('state.newsSource="cert-bund";state.newsLanguage="de";state.newsCategory="Government Advisories"');assert.equal(run('filteredNews().length'),1);});
test(() => {setup([{...english,category:'Government Advisories',language:'de'}]);run('state.newsCategory="Security News";state.newsLanguage="en"');assert.equal(run('filteredNews().length'),1);});
test(() => {run('state.newsCategory="Government Advisories"');assert.equal(run('filteredNews().length'),0);});
test(() => {setup([{title:'Legacy',source:'Original',url:'https://example.invalid',category:'Threat Research'}]);run('state.newsCategory="Threat Research"');assert.equal(run('filteredNews().length'),0);run('state.newsCategory="ALL"');assert.equal(run('filteredNews().length'),1);});
test(() => {setup(expanded);run('render()');const select=find(content,n=>n['aria-label']==='News category');select.value='Government Advisories';run('state.page=4');select.events.change();assert.equal(run('state.page'),1);assert.equal(run('filteredNews().length'),2);});
test(() => {setup(Array.from({length:25},(_,i)=>({...expanded[0],url:expanded[0].url+i})));run('state.newsCategory="Threat Research";state.page=3;render()');let n=0;const count=x=>{if(x.tag==='article')n++;x.children.forEach(count);};count(content);assert.equal(n,1);});
test(() => {setup([expanded[0]]);run('render()');assert.ok(texts(content).includes('SANS Technology Institute, Internet Storm Center'));assert.ok(find(content,n=>n.href==='https://creativecommons.org/licenses/by-nc-sa/4.0/'));assert.ok(find(content,n=>n.href==='https://isc.sans.edu/'));});
test(() => {setup([expanded[1]]);run('render()');assert.ok(texts(content).includes('Source: Cisco Systems, Inc.'));});
test(() => {setup([expanded[3]]);run('render()');assert.ok(texts(content).includes(`“${expanded[3].title}”`));assert.equal(find(content,n=>n.tag==='img'),undefined);});
test(() => {setup([{...expanded[0],published:null}]);run('render()');assert.ok(texts(content).includes('Publication time unavailable'));});
test(() => {setup();const states=run('newsFeedStates()');assert.equal(states.length,12);assert.equal(states.filter(f=>f.status==='disabled_policy').length,4);assert.ok(states.filter(f=>!f.enabled).every(f=>!f.available&&f.attempt==='not_configured'));});
test(() => {setup([],{source_details:{news:{feeds:{bacs:{source_id:'bacs',status:'fresh',available:true,last_success:'2026-12-02T11:00:00Z'}}}}});assert.equal(run('newsFeedStates().find(f=>f.id==="bacs").status'),'disabled_policy');});
for(const attempt of ['not_due','not_modified','provider_backoff']) test(()=>{assert.equal(feeds({...feed,attempt_status:attempt}).attempt,attempt);});
test(()=>{const f=feeds({...feed,last_attempt:'2026-12-02T11:30:00Z',cache_used:true});assert.equal(f.lastAttempt,'2026-12-02T11:30:00Z');assert.equal(f.cacheUsed,true);});
test(()=>{setup(expanded);run('renderSources(document.getElementById("content"))');assert.ok(texts(content).includes('CISA Cybersecurity Advisories'));assert.ok(texts(content).some(t=>t.includes('CISA KEV')));assert.ok(texts(content).includes('Disabled pending policy review'));});
test(()=>{setup([expanded[0]]);run('render()');assert.equal(find(content,n=>['script','iframe','img'].includes(n.tag)),undefined);});
console.log(`${cases} frontend news cases passed`);
