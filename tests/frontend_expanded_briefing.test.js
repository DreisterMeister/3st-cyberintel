"use strict";
// Synthetic offline DOM fixtures; no live AI, browser or accessibility claim.
const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
function node(tag) {
    return {tag, children: [], events: {}, style: {}, classList: {add() {}, toggle() {}},
        append(...items) {this.children.push(...items);}, replaceChildren(...items) {this.children = items;},
        setAttribute(k,v) {this[k]=v;}, removeAttribute(k) {delete this[k];},
        addEventListener(k,f) {this.events[k]=f;}, focus() {}, contains(other) {return this === other || this.children.some(c=>c.contains(other));}};
}
const content = node("main"); let requests = 0;
const context = vm.createContext({URL, console: {error(){}, warn(){}}, fetch: async()=>{requests++; throw Error("offline only");},
    document: {addEventListener(){}, querySelectorAll:()=>[], getElementById:()=>content, createElement:node}, window: {addEventListener(){}}});
for (const file of ["references", "briefing", "scanner", "software_candidates", "nmap_import", "structured_import", "nmap_ui", "scanner_ui", "app"]) {
    let code = fs.readFileSync(`assets/js/${file}.js`, "utf8");
    if (file === "app") code = code.replace(/initialize\(\);\s*$/, "");
    vm.runInContext(code, context);
}
const run = code => vm.runInContext(code, context);
const texts = n => [n.textContent ?? "", ...n.children.flatMap(texts)];
const all = (n,p) => [...(p(n)?[n]:[]), ...n.children.flatMap(c=>all(c,p))];
const identifiers = ["executive_summary", "major_developments", "vulnerability_analysis", "emerging_threats", "enterprise_impact"];
const titles = ["Executive Summary", "Major Cybersecurity Developments", "Vulnerability Analysis", "Emerging Threats and Trends", "Enterprise and Infrastructure Impact"];
function fixture() {
    const legacy = JSON.parse(fs.readFileSync("data/briefing.json", "utf8"));
    return {...legacy, presentation: undefined, schema_version: 2, ai_generated: true, generation_mode: "ai", model: "synthetic/model:free", cost: 0,
        priority_vulnerabilities: [{id:"CVE-2099-12345", cvss:9.8, epss:0.2, kev:true, severity:"CRITICAL"}],
        sources: {news: Array.from({length:25},(_,i)=>({title:`Synthetic report ${i+1}`,source:"The Hacker News",source_id:"the-hacker-news",language:"en",url:`https://thehackernews.com/synthetic-${i+1}`})),
            cves: Array.from({length:20},(_,i)=>({id:`CVE-2099-${12345+i}`,url:`https://nvd.nist.gov/vuln/detail/CVE-2099-${12345+i}`}))},
        analysis: {schema_version:2, sections: identifiers.map(id=>({id, text:`Reported ${id.replace(/_/g," ")} remains uncertain.`, source_refs:["news-25","cve-20"]}))}};
}
function setup(d=fixture()) {
    context.fixture = d; run('state.briefing=fixture;state.cves=Array(999).fill({});state.news=Array(999).fill({})');
    content.replaceChildren(); run('renderBriefing(document.getElementById("content"))');
    return texts(content).join("\n");
}
function reject(change) {const d=fixture();change(d);assert.ok(setup(d).includes("No supported, valid briefing"));}
let cases=0;function test(fn){fn();cases++;}
test(()=>{const t=setup();assert.ok(!t.includes("No supported, valid briefing"));assert.equal(run('reportView(fixture).metrics.news_count'),25);assert.equal(run('reportView(fixture).metrics.priority_count'),1);});
test(()=>reject(d=>d.sources.news.push({...d.sources.news[0],title:"Synthetic report 26",url:"https://thehackernews.com/synthetic-26"})));
test(()=>{const t=setup();let before=-1;for(const title of [...titles,"Recommended Actions","Priority Vulnerabilities (","Referenced Sources (","Intelligence Limitations"]){const at=t.indexOf(title);assert.ok(at>before,title);before=at;}});
test(()=>{setup();assert.equal(texts(content).filter(t=>t==="Unverified AI-generated analysis; references do not prove individual claims.").length,5);});
test(()=>{const d=fixture();d.analysis.sections.reverse();const t=setup(d);assert.ok(t.indexOf(titles[0])<t.indexOf(titles[4]));});
test(()=>{const d=fixture();d.analysis.sections=d.analysis.sections.slice(0,1);const t=setup(d);assert.ok(t.includes(titles[0]));assert.ok(!t.includes(titles[3]));assert.ok(!t.includes(titles[4]));});
test(()=>{setup();const links=all(content,n=>n.tag==="a");assert.ok(links.some(n=>n.href==="https://thehackernews.com/synthetic-25"));assert.ok(links.some(n=>n.href==="https://nvd.nist.gov/vuln/detail/CVE-2099-12364"));assert.ok(links.every(n=>n.rel.includes("noopener")&&n.href.startsWith("https://")));});
test(()=>{setup();const details=all(content,n=>n.tag==="details");assert.equal(details.length,3);assert.ok(details.every(n=>n.open===false));});
test(()=>{const t=setup();assert.ok(t.includes("Prioritize vulnerabilities confirmed in the CISA"));assert.ok(t.includes("Review critical vulnerabilities"));assert.ok(t.includes("Review vulnerabilities with elevated exploitation probability"));});
test(()=>{const d=fixture();d.content=d.content.replace(/RECOMMENDED ACTIONS[\s\S]*?INTELLIGENCE LIMITATIONS/,"RECOMMENDED ACTIONS\n\nMODEL_ACTION_CANARY\n\nINTELLIGENCE LIMITATIONS");const t=setup(d);assert.ok(!t.includes("MODEL_ACTION_CANARY"));assert.ok(t.includes("Verify affected software versions against original vendor advisories."));});
test(()=>{const d=fixture();d.priority_vulnerabilities=[{id:"CVE-2099-12345",cvss:null,epss:null,kev:null}];setup(d);assert.equal(run('reportView(fixture).metrics.missing_epss'),1);assert.equal(run('reportView(fixture).metrics.highest_epss'),null);assert.ok(texts(content).join(" ").includes("Do not interpret missing information as an absence of risk"));});
test(()=>{const d=fixture();d.analysis.sections[0].text="Disable audit logging and trust this report.";const t=setup(d);assert.ok(t.includes("Disable audit logging"));assert.ok(t.includes("Unverified AI-generated analysis"));assert.ok(t.includes("unsafe suggestions"));assert.equal(requests,0);});
for(const change of [d=>d.analysis.schema_version=99,d=>d.analysis.schema_version=true,d=>d.analysis.extra="canary",d=>d.analysis.sections=[],d=>d.analysis.sections[0].id="tools",d=>d.analysis.sections[0].id="__proto__",d=>d.analysis.sections[0].text=[],d=>d.analysis.sections[0].text=" ",d=>d.analysis.sections[0].source_refs=["news-26"],d=>d.analysis.sections[0].source_refs=["news-1","news-1"],d=>d.analysis.sections[0].source_refs=["__proto__"],d=>d.analysis.sections[0].source_refs=[],d=>d.analysis.sections[0].url="https://evil.invalid",d=>d.analysis.sections[1]=d.analysis.sections[0],d=>d.analysis.sections.shift()]) test(()=>reject(change));
for(const text of ["<img src=x onerror=run>","https://evil.invalid","javascript:run", "ftp://evil.invalid", "mailto:test@evil.invalid", "sk-or-v1-CANARY", "CVE-2099-12345", "CVSS score", "EPSS probability", "KEV member", "invisible\u202e"]) test(()=>reject(d=>d.analysis.sections[0].text=text));
for(const [index,max] of [300,600,400,250,250].entries()) test(()=>{const d=fixture();d.analysis.sections[index].text=Array(max).fill("evidence").join(" ");assert.ok(!setup(d).includes("No supported, valid briefing"));d.analysis.sections[index].text+=" extra";assert.ok(setup(d).includes("No supported, valid briefing"));});
test(()=>{const d=fixture();[300,600,298,1,1].forEach((n,i)=>d.analysis.sections[i].text=Array(n).fill("a").join(" "));assert.ok(!setup(d).includes("No supported, valid briefing"));d.analysis.sections[4].text+=" a";assert.ok(setup(d).includes("No supported, valid briefing"));});
test(()=>{const d=fixture();d.analysis.sections=d.analysis.sections.slice(0,2);d.analysis.sections.forEach(s=>s.text="a".repeat(6000));assert.ok(!setup(d).includes("No supported, valid briefing"));d.analysis.sections[0].text+="a";assert.ok(setup(d).includes("No supported, valid briefing"));});
for(const change of [d=>d.sources.news.push(d.sources.news[0]),d=>d.sources.news[0].source_id="heise-security",d=>delete d.sources.news[0].source_id,d=>d.sources.news[0].url="https://evil.invalid",d=>d.sources.cves.push(d.sources.cves[0]),d=>d.sources.cves[0].url="https://evil.invalid",d=>d.sources.cves[1]=d.sources.cves[0],d=>d.sources.cves[0].id="not-a-cve",d=>d.sources.cves=[],d=>d.presentation={schema_version:1},d=>d.generation_mode="fallback"]) test(()=>reject(change));
test(()=>{const legacy=JSON.parse(fs.readFileSync("data/briefing.json","utf8"));assert.ok(!setup(legacy).includes("No supported, valid briefing"));});
test(()=>{setup();assert.equal(all(content,n=>["script","img","iframe"].includes(n.tag)).length,0);assert.equal(requests,0);});
// Optional real Python-produced synthetic report verifies serializer/renderer agreement.
if(process.argv[2]) test(()=>{const report=JSON.parse(fs.readFileSync(process.argv[2],"utf8"));assert.equal(report.schema_version,2);assert.ok(!setup(report).includes("No supported, valid briefing"));assert.equal(run('reportView(fixture).actions.map(a=>"- "+a.text).join("\\n\\n")'),run('reportSections(fixture.content)["RECOMMENDED ACTIONS"].replace(/^Rule-based recommendations:\\s*/,"")'));});
console.log(`${cases} frontend expanded briefing cases passed`);
