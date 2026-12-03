"use strict";
// Offline rendering and hostile report fixtures; no browser or provider requests.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
function node(tag) {
    return {tag, children: [], events: {}, style: {}, classList: {add() {}, toggle() {}},
        append(...items) {this.children.push(...items);}, replaceChildren(...items) {this.children = items;},
        setAttribute(k,v) {this[k]=v;}, removeAttribute(k) {delete this[k];},
        addEventListener(k,fn) {this.events[k]=fn;}, focus() {},
        contains(other) {return this === other || this.children.some(c => c.contains(other));}};
}
const content = node("main");
const context = vm.createContext({URL, console: {error() {}, warn() {}}, fetch: async () => {throw new Error("Offline fixture");}, document: {addEventListener() {}, querySelectorAll: () => [],
    getElementById: () => content, createElement: node}, window: {addEventListener() {}}});
for (const file of ["references", "briefing", "scanner", "software_candidates","nmap_import","structured_import","nmap_ui","scanner_ui", "app"]) vm.runInContext(fs.readFileSync(`assets/js/${file}.js`, "utf8"), context);
const run = code => vm.runInContext(code, context);
const current = JSON.parse(fs.readFileSync("data/briefing.json", "utf8"));
// Keep adversarial fixtures independent of daily generated data. The first
// case separately exercises the actual checked-in report without rewriting it.
const published = {generated_at:"2026-12-02T06:00:00Z", model:"synthetic/model:free", cost:0,
    ai_generated:true, generation_mode:"ai", content:[
        "EXECUTIVE SUMMARY", "Unverified AI-generated analysis:\n\nReported incidents need source verification.",
        "PRIORITY VULNERABILITIES", "Source-derived metrics:\n\nSynthetic original CVE details.",
        "CYBERSECURITY NEWS", "Unverified AI-generated analysis:\n\nSynthetic source reporting.",
        "RECOMMENDED ACTIONS", "Rule-based recommendations:\n\n- Verify affected software versions against original vendor advisories.",
        "INTELLIGENCE LIMITATIONS", "Missing metrics remain unknown."].join("\n\n"),
    priority_vulnerabilities:Array.from({length:10},(_,i)=>({id:`CVE-2099-${10000+i}`,
        severity:i<2?"CRITICAL":"HIGH",cvss:9.8,epss:0.2,kev:i<4})),
    sources:{news:Array.from({length:10},(_,i)=>({title:`Synthetic news ${i}`,source:"The Hacker News",url:`https://thehackernews.com/synthetic-${i}`}))}};
let cases = 0;
const test = fn => {fn(); cases++;};
const texts = n => [n.textContent ?? "", ...n.children.flatMap(texts)];
const all = (n, predicate) => [...(predicate(n) ? [n] : []), ...n.children.flatMap(c => all(c, predicate))];
function setup(data = structuredClone(published)) {
    context.fixture = data;
    run('state.briefing=fixture; state.cves=Array(999).fill({}); state.news=Array(777).fill({});');
    content.replaceChildren();
    run('renderBriefing(document.getElementById("content"))');
    return texts(content).join("\n");
}
function projection() {
    setup();
    const p = run('({schema_version:1, summary_metrics:reportView(fixture).metrics, narrative_sections:{executive_summary:reportSections(fixture.content)["EXECUTIVE SUMMARY"], major_developments:reportSections(fixture.content)["CYBERSECURITY NEWS"]}, recommended_actions:reportSections(fixture.content)["RECOMMENDED ACTIONS"].replace(/^Rule-based recommendations:\\s*/, "").split("\\n\\n").map(t=>({priority:"general_security_hygiene",text:t.replace(/^- /,"")}))})');
    return {...structuredClone(published), presentation: JSON.parse(JSON.stringify(p))};
}
test(() => {assert.ok(setup(current).includes("Daily Intelligence Report")); assert.equal(run('reportView(fixture).cves.length'),current.priority_vulnerabilities.length);});
test(() => {assert.ok(setup().includes("Legacy reference: source ID unavailable")); assert.equal(run('reportView(fixture).news.length'),10);});
test(() => {const t=setup(); assert.ok(t.indexOf("Executive Summary") < t.indexOf("Major Cybersecurity Developments")); assert.ok(t.indexOf("Recommended Actions") < t.indexOf("Priority Vulnerabilities ("));});
test(() => {setup(); const details=all(content,n=>n.tag==="details"); assert.equal(details.length,3); assert.ok(details.every(d=>d.open===false && d.children[0].tag==="summary"));});
test(() => {setup(); assert.ok(texts(content).includes(run('reportSections(fixture.content)["PRIORITY VULNERABILITIES"]')));});
test(() => {setup(); assert.equal(run('reportView(fixture).metrics.priority_count'),10); assert.equal(run('reportView(fixture).metrics.news_count'),10);});
test(() => {const d=structuredClone(published); d.priority_vulnerabilities=[{id:"CVE-2026-1234", cvss:null,epss:null,kev:null}]; const t=setup(d); assert.ok(t.includes("Highest known EPSS: Unknown")); assert.ok(t.includes("CVSS 1, EPSS 1, KEV 1"));});
test(() => {const d=structuredClone(published); d.priority_vulnerabilities=[{id:"CVE-2026-1234",cvss:0,epss:0,kev:false,severity:"LOW"}]; setup(d); assert.equal(run('reportView(fixture).metrics.highest_epss'),0); assert.equal(run('reportView(fixture).metrics.missing_epss'),0);});
for(const key of ["cvss","epss","kev"]) test(() => {const d=structuredClone(published); d.priority_vulnerabilities[0][key]="false"; setup(d); assert.equal(run(`reportView(fixture).cves[0].${key}`),null);});
test(() => {const d=structuredClone(published); d.priority_vulnerabilities.push(d.priority_vulnerabilities[0]); setup(d); assert.equal(run('reportView(fixture).metrics'),null);});
test(() => {const d=structuredClone(published); d.priority_vulnerabilities[0].id="<img>"; setup(d); assert.equal(run('reportView(fixture).cves'),null);});
test(() => {const d=structuredClone(published); delete d.sources; assert.ok(setup(d).includes("complete reference count are unknown"));});
for(const url of ["javascript:alert(1)","https://user:pass@thehackernews.com/a","https://evil.invalid/a","https://thehackernews.com:8443/a","https://thehackernews.com/\nfoo"]) test(() => {const d=structuredClone(published); d.sources.news=[{source:"The Hacker News",title:"x",url}]; setup(d); assert.equal(run('reportView(fixture).news.length'),0); assert.equal(run('reportView(fixture).metrics.news_count'),null);});
test(() => {const d=structuredClone(published); d.sources.news=[{source:"heise security",title:"x",url:"https://www.heise.de/x",source_id:"heise-security",language:"de"}]; setup(d); assert.equal(run('reportView(fixture).news.length'),0);});
test(() => {const d=structuredClone(published); d.sources.news=[{source:"The Hacker News",title:"x",url:"https://thehackernews.com/x",source_id:"the-hacker-news",language:"en"}]; setup(d); assert.equal(run('reportView(fixture).news[0].legacy'),false);});
test(() => {const d=structuredClone(published); d.sources.news[0].source_id="spoof"; setup(d); assert.equal(run('reportView(fixture).newsComplete'),false);});
test(() => {const d=structuredClone(published); d.sources.news.push(d.sources.news[0]); setup(d); assert.equal(run('reportView(fixture).news'),null);});
test(() => {const d=structuredClone(published); d.content=d.content.replace("Reported incidents", "<img src=x onerror=CANARY> Reported incidents"); assert.ok(setup(d).includes("<img src=x onerror=CANARY>")); assert.equal(all(content,n=>n.tag==="img").length,0);});
test(() => {setup(); assert.ok(all(content,n=>n.tag==="a").every(a=>a.href.startsWith("https://") && a.rel.includes("noopener")));});
test(() => {setup(); assert.ok(all(content,n=>n["aria-label"]===`Choose sources for ${published.priority_vulnerabilities[0].id}`).length===1);});
test(() => {const d=projection(); setup(d); assert.equal(run('reportView(fixture).metadataRejected'),false); assert.ok(all(content,n=>n.tag==="h4").length>0);});
test(() => {const d=projection(); d.presentation.summary_metrics.kev_count=999; assert.ok(setup(d).includes("metadata was inconsistent")); assert.notEqual(run('reportView(fixture).metrics.kev_count'),999);});
test(() => {const d=projection(); d.presentation.narrative_sections.executive_summary="Invented"; setup(d); assert.equal(run('reportView(fixture).actions'),null); assert.ok(!texts(content).includes("Invented"));});
test(() => {const d=projection(); d.presentation.recommended_actions[0].text="Unsafe invented advice"; setup(d); assert.equal(run('reportView(fixture).actions'),null); assert.ok(!texts(content).includes("Unsafe invented advice"));});
for(const change of [d=>d.schema_version=99,d=>d.presentation={schema_version:99},d=>d.content="broken",d=>d.content="x".repeat(12001)]) test(() => {const d=structuredClone(published); change(d); assert.ok(setup(d).includes("No supported, valid briefing"));});
test(() => {const d=structuredClone(published); d.cost=null; assert.ok(setup(d).includes("Reported API cost: Unknown"));});
test(() => {const d=structuredClone(published); d.generated_at="2099-01-01T00:00:00Z"; assert.ok(setup(d).includes("Generated: Unknown"));});
test(() => {const d=structuredClone(published); d.model="sk-or-v1-CANARY"; assert.ok(setup(d).includes("Model: Unknown"));});
test(() => {const d=structuredClone(published); d.ai_generated=false; d.generation_mode="fallback"; d.model="Deterministic Python Engine"; assert.ok(setup(d).includes("Deterministic fallback"));});
test(() => {const t=setup(); assert.ok(!t.includes("Emerging Threats and Trends")); assert.ok(!t.includes("Enterprise and Infrastructure Impact")); assert.ok(t.includes("AI-001, AI-002 and AI-003 remain open"));});
console.log(`${cases} frontend briefing cases passed`);
