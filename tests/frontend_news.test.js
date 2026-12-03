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
test(() => {setup([german], {source_details: {news: {complete_coverage: false, feeds: {"heise-security": feed}}}}); run('render()'); assert.ok(texts(content).some(t => t.includes("Collection: partial / unknown"))); assert.ok(!texts(content).some(t => t.includes("Attempt: failed"))); run('renderSources(document.getElementById("content"))'); assert.ok(texts(content).includes("Partial source coverage")); assert.ok(texts(content).some(t => t.includes("Attempt: failed")));});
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
// Phase 9.2: news first, compact disclosure, and one-pass inert text decoding.
const all=(n,p)=>[...(p(n)?[n]:[]),...n.children.flatMap(c=>all(c,p))];
function healthy() {
    const ids=run('Object.keys(NEWS_SOURCES)');
    return {source_details:{news:{status:'fresh',complete_coverage:true,feeds:Object.fromEntries(ids.map(id=>[id,{source_id:id,status:'fresh',available:true,article_count:10,last_success:'2026-12-02T11:00:00Z',attempt_status:'success',cache_used:false}]))}}};
}
function availability() {return find(content,n=>n.className==='news-availability');}
function displayTitle(value,marker) {const a={...expanded[0],title:value};if(marker!==undefined)a.title_normalization=marker;setup([a]);run('render()');return find(content,n=>n.tag==='h3').textContent;}
test(()=>{setup([english,german]);run('render()');const grid=content.children.findIndex(n=>n.className==='news-grid'),pages=content.children.findIndex(n=>n.className==='pagination'),details=content.children.findIndex(n=>n.className==='news-availability');assert.ok(grid>=0&&pages>grid&&details>pages);assert.equal(content.children[0].className,'filters');assert.ok(content.children[1].textContent.includes('articles matching filters'));});
test(()=>{setup([english]);run('render()');assert.equal(availability().open,false);assert.equal(availability().children[0].tag,'summary');});
test(()=>{const details=availability();details.open=true;assert.equal(details.open,true);assert.equal(all(details,n=>n.className==='news-availability-row').length,8);details.open=false;assert.equal(details.open,false);});
test(()=>{const details=availability();const list=find(details,n=>n['aria-label']==='Active news sources');assert.equal(list.tag,'ul');assert.equal(list.children.length,8);assert.ok(list.children.every(n=>n.tag==='li'));assert.equal(find(details,n=>n.className==='news-source-card'),undefined);});
test(()=>{const deferred=find(availability(),n=>n.className==='news-deferred');assert.equal(deferred.tag,'details');assert.equal(deferred.open,false);assert.equal(deferred.children.filter(n=>n.tag==='p').length,4);assert.ok(texts(deferred).some(t=>t.includes('not operational failures')));assert.ok(texts(deferred).some(t=>t.includes('BACS')));});
test(()=>{setup([english],healthy());run('render()');const summary=availability().children[0].textContent;assert.ok(summary.includes('8 active'));assert.ok(summary.includes('8 confirmed available'));assert.ok(summary.includes('4 policy-deferred'));assert.ok(summary.includes('Collection: fresh'));});
test(()=>{const m=healthy();m.source_details.news.available_source_count=999;m.source_details.news.configured_source_count=999;setup([],m);assert.equal(run('newsHealth().available.length'),8);assert.equal(run('newsHealth().active.length'),8);});
test(()=>{setup([],{source_details:{news:{status:'fresh',available_source_count:8,complete_coverage:true}}});run('render()');assert.equal(run('newsHealth().available.length'),0);assert.equal(run('newsHealth().status'),'unknown');assert.ok(availability().children[0].textContent.includes('8 unknown'));});
test(()=>{const m=healthy();m.source_details.news.feeds['sans-isc']={source_id:'sans-isc',status:'unavailable',available:false,article_count:0,last_success:null};setup([],m);assert.equal(run('newsHealth().available.length'),7);assert.equal(run('newsHealth().status'),'degraded');});
test(()=>{const m=healthy();for(const f of Object.values(m.source_details.news.feeds)){f.status='cached';f.cache_used=true;}setup([],m);assert.equal(run('newsHealth().status'),'cached');assert.equal(run('newsHealth().available.length'),8);});
test(()=>{const m=healthy();for(const f of Object.values(m.source_details.news.feeds)){f.status='unavailable';f.available=false;f.last_success=null;f.article_count=0;}setup([],m);assert.equal(run('newsHealth().status'),'unavailable');});
test(()=>{const m=healthy();m.source_details.news.feeds['sans-isc'].source_id='spoof';setup([],m);assert.equal(run('newsHealth().available.length'),7);assert.equal(run('newsHealth().unknown'),1);assert.equal(run('newsHealth().status'),'partial / unknown');});
test(()=>{const m=healthy();m.source_details.news.feeds['sans-isc'].article_count=999;setup([],m);assert.equal(run('newsHealth().available.length'),7);assert.equal(run('newsHealth().unknown'),1);});
test(()=>{const m=healthy();m.source_details.news.feeds['sans-isc'].article_count=0;setup([],m);assert.equal(run('newsHealth().available.length'),7);assert.equal(run('newsHealth().unknown'),1);});
test(()=>{const m=healthy();m.source_details.news.feeds['sans-isc'].status='unavailable';setup([],m);assert.equal(run('newsHealth().available.length'),7);assert.equal(run('newsHealth().unknown'),1);});
test(()=>{const m=healthy();m.source_details.news.feeds['sans-isc'].last_success='2026-11-29T11:00:00Z';setup([],m);run('render()');assert.equal(run('newsHealth().available.length'),7);assert.ok(texts(availability()).some(t=>t.includes('State: stale')));});
test(()=>{const m=healthy();m.source_details.news.feeds['sans-isc'].last_success='2099-01-01T00:00:00Z';setup([],m);assert.equal(run('newsHealth().unknown'),1);});
test(()=>{setup([english]);run('render()');availability().open=true;const select=find(content,n=>n['aria-label']==='News category');select.value='Security News';select.events.change();assert.equal(availability().open,false);});
test(()=>{setup(Array.from({length:25},(_,i)=>({...english,url:english.url+i})));run('render()');assert.equal(all(content,n=>n.tag==='article').length,12);find(content,n=>n.tag==='button'&&n.textContent==='Next').events.click();assert.equal(run('state.page'),2);assert.equal(all(content,n=>n.tag==='article').length,12);});
test(()=>{setup([expanded[0],expanded[1],expanded[3]]);run('render()');const cards=all(content,n=>n.tag==='article'),sans=cards.find(c=>find(c,n=>n.href===expanded[0].url)),cisco=cards.find(c=>find(c,n=>n.href===expanded[1].url)),bsi=cards.find(c=>find(c,n=>n.href===expanded[3].url));assert.ok(texts(sans).includes('SANS Technology Institute, Internet Storm Center'));assert.ok(find(sans,n=>n.href==='https://isc.sans.edu/'));assert.ok(find(sans,n=>n.href==='https://creativecommons.org/licenses/by-nc-sa/4.0/'));assert.ok(texts(cisco).includes('Source: Cisco Systems, Inc.'));assert.ok(texts(bsi).includes(`“${expanded[3].title}”`));});
test(()=>{setup([english],healthy());run('render()');assert.equal(find(content,n=>n.className==='news-source-grid'),undefined);run('renderSources(document.getElementById("content"))');assert.equal(all(content,n=>n.className==='news-source-card').length,12);});
for(const [input,expected] of [
    ['&#x3f;Yes&#x21;&#x3f;: A Look, a Nod, and a Nudge to Dig Deeper','?Yes!?: A Look, a Nod, and a Nudge to Dig Deeper'],
    ['&#63;Yes&#33;&#63;','?Yes!?'], ['&#X1F30D;','🌍'],
    ['A &amp; B &copy; &auml; &apos;','A & B © ä \u0027'],
    ['&lt;img src=x onerror=run&gt;','<img src=x onerror=run>'],
    ['&amp;lt;script&amp;gt;','&lt;script&gt;'],
    ['&unknown; &notit; &amp','&unknown; &notit; &amp'],
    ['&#0; &#xD800; &#x110000;','&#0; &#xD800; &#x110000;']
]) test(()=>{assert.equal(displayTitle(input),expected);assert.equal(find(content,n=>['img','script','iframe'].includes(n.tag)),undefined);});
test(()=>{assert.equal(displayTitle('&lt;script&gt;','character-refs-v1'),'&lt;script&gt;');});
test(()=>{assert.equal(displayTitle('&#63;','future-version'),'&#63;');});
test(()=>{const value='&amp;lt;script&amp;gt;';displayTitle(value);assert.equal(run('state.news[0].title'),value);run('render()');assert.equal(find(content,n=>n.tag==='h3').textContent,'&lt;script&gt;');});
test(()=>{const long='Original '+'word '.repeat(58);assert.equal(displayTitle(long),long);});
test(()=>{setup([{title:'Legacy &#63;',source:'Legacy publisher',url:'https://example.invalid'}]);run('render()');assert.equal(find(content,n=>n.tag==='h3').textContent,'Legacy ?');});
test(()=>{setup([{...expanded[3],title:'&#91;Advisory&#93;'}]);run('render()');assert.equal(find(content,n=>n.tag==='h3').textContent,'“[Advisory]”');});
test(()=>{setup(null);run('render()');assert.ok(texts(content).some(t=>t.startsWith('News unavailable:')));assert.equal(availability().open,false);});
test(()=>{const css=fs.readFileSync('assets/css/style.css','utf8');assert.match(css,/\.news-grid\s*\{[^}]*align-items:\s*start/s);assert.doesNotMatch(css,/\.news-grid a\s*\{[^}]*margin-top:\s*auto/);assert.ok(css.lastIndexOf('@media (max-width: 640px)')>css.lastIndexOf('@media (max-width: 1200px)'));assert.match(css,/summary:focus-visible/);});
if(process.argv[2]) test(()=>{const fixtures=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));assert.ok(fixtures.length>250);for(const fixture of fixtures){context.headlineFixture=fixture;assert.equal(run('newsTitle({title:headlineFixture.input})'),fixture.article.title);assert.equal(run('newsTitle(headlineFixture.article)'),fixture.article.title);}});
console.log(`${cases} frontend news cases passed`);
