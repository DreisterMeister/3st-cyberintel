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
    run('Object.assign(state, fixture, {newsSource: "ALL", newsLanguage: "ALL", newsSort: "newest", page: 1, view: "news"})');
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
test(() => {setup(); assert.ok(run('newsFeedStates().every(f => f.status === "unknown")'));});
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
console.log(`${cases} frontend news cases passed`);
