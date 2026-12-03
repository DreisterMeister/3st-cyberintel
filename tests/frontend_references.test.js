"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const listeners = {};
let document;
function node(tag) {
    return {tag, children: [], events: {}, style: {}, classList: {toggle() {}},
        append(...items) {for(const item of items) {item.parent = this; this.children.push(item);}},
        replaceChildren(...items) {this.children = []; this.append(...items);},
        setAttribute(k,v) {this[k]=v;}, removeAttribute(k) {delete this[k];},
        addEventListener(k,fn) {this.events[k]=fn;}, focus() {document.activeElement = this;},
        contains(other) {return this === other || this.children.some(c => c.contains(other));}};
}
const root = node("div");
document = {activeElement: null, addEventListener(k,fn) {listeners[k]=fn;}, querySelectorAll:()=>[],
    getElementById:()=>root, createElement:node};
const context=vm.createContext({URL, document, console:{error(){},warn(){}}, window:{addEventListener(){},scrollTo(){}},
    fetch:async()=>{throw new Error("Offline fixture");}});
for(const file of ["assets/js/references.js","assets/js/briefing.js","assets/js/scanner.js","assets/js/software_candidates.js","assets/js/nmap_import.js","assets/js/structured_import.js","assets/js/nmap_ui.js","assets/js/scanner_ui.js","assets/js/app.js"]) vm.runInContext(fs.readFileSync(file,"utf8"),context);
const run=code=>vm.runInContext(code,context);
run('Date.now=()=>Date.parse("2026-12-02T12:00:00Z")');
const CVE="CVE-2026-12345", GHSA="GHSA-2345-6789-cfgh";
function reference(overrides={}) {
    return {provider:"github-advisory",id:GHSA,reference_type:"security_advisory",cve_ids:[CVE],
        title:"<img src=x onerror=SYNTHETIC_CANARY>",url:"https://github.com/advisories/"+GHSA,
        published:"2026-12-01T10:00:00Z",modified:"2026-12-02T01:00:00Z",withdrawn_at:null,status:"active",
        provenance:{source:"https://api.github.com/advisories",license:"CC-BY-4.0",normalized:true},
        packages:[{ecosystem:"pip",name:"<script>SYNTHETIC</script>",affected_range:">=1, <2",fixed_version:"2"}],
        provider_severity:"high",...overrides};
}
function setup(refs=[]) {context.fixture={id:CVE,references:refs}; run('closeSourceMenu(); state.metadata={};');}
function validated(refs) {setup(refs); return run('validatedReferences(fixture)');}
function picker() {setup(); return run('sourcePicker(fixture)');}
function key(target,key) {const e={key,preventDefault(){this.prevented=true;}};target.events.keydown(e);return e;}
function texts(n) {return [n.textContent??"",...n.children.flatMap(texts)];}
function find(n,test) {return test(n)?n:n.children.map(c=>find(c,test)).find(Boolean);}
let cases=0;function test(fn){fn();cases++;}

test(()=>{setup();assert.equal(run('cveSourceLinks(fixture).length'),5);});
test(()=>{setup();assert.equal(run('cveSourceLinks(fixture)[0].url'),"https://nvd.nist.gov/vuln/detail/"+CVE);});
test(()=>{assert.equal(run('cveSourceLinks(fixture)[1].url'),"https://www.exploit-db.com/search?cve=2026-12345");});
test(()=>{assert.equal(run('cveSourceLinks(fixture)[2].url'),"https://www.cve.org/CVERecord?id="+CVE);});
test(()=>{assert.equal(run('cveSourceLinks(fixture)[3].url'),"https://osv.dev/list?q="+CVE);});
test(()=>{assert.equal(run('cveSourceLinks(fixture)[4].url'),"https://github.com/advisories?query="+CVE);});
for(const id of ["CVE-2026-1","CVE-2026-12345?next=evil","CVE-２０２６-12345",null,[],"<script>",CVE+"\n",CVE+"\r"]) {
    test(()=>{setup();context.bad=id;assert.equal(run('cveSourceLinks({id:bad}).length'),0);});
}
test(()=>{assert.equal(validated([reference()]).length,1);});
test(()=>{setup([reference()]);run('fixture.record_status="rejected"');assert.equal(run('validatedReferences(fixture).length'),0);run('document.getElementById("root").replaceChildren();appendReferenceDetails(document.getElementById("root"),fixture)');assert.ok(texts(root).some(t=>t.includes("record as rejected")));});
test(()=>{assert.equal(validated([null,{},42,{url:null}]).length,0);});
test(()=>{assert.equal(validated([reference({provider:"evil"})]).length,0);});
test(()=>{assert.equal(validated([reference({cve_ids:["CVE-2026-99999"]})]).length,0);});
test(()=>{assert.equal(validated([reference({cve_ids:[CVE,CVE]})]).length,0);});
test(()=>{assert.equal(validated([reference({id:"GHSA-aaaa-bbbb-cccc"})]).length,0);});
test(()=>{assert.equal(validated([reference({id:GHSA+"\n",url:"https://github.com/advisories/"+GHSA+"\n"})]).length,0);});
for(const url of ["javascript:alert(1)","data:text/html,test","https://user:pass@github.com/advisories/"+GHSA,
    "https://github.com.evil.invalid/advisories/"+GHSA,"https://github.com/advisories/"+GHSA+"#fragment",
    "https://github.com/advisories/"+GHSA+"?next=evil","http://github.com/advisories/"+GHSA]) {
    test(()=>assert.equal(validated([reference({url})]).length,0));
}
test(()=>{assert.equal(validated([reference({status:"unreviewed"})]).length,0);});
test(()=>{assert.equal(validated([reference({status:"withdrawn",withdrawn_at:"2026-12-02T01:00:00Z"})]).length,1);});
test(()=>{assert.equal(validated([reference({withdrawn_at:"2026-12-02T01:00:00Z"})]).length,0);});
test(()=>{assert.equal(validated([reference({modified:"2099-01-01T00:00:00Z"})]).length,0);});
test(()=>{assert.equal(validated([reference({modified:"invalid"})]).length,0);});
test(()=>{assert.equal(validated([reference({packages:[{ecosystem:"pip",name:"test",affected_range:{bad:true},fixed_version:null}]})]).length,0);});
test(()=>{assert.equal(validated([reference({title:"A".repeat(301)})]).length,0);});
test(()=>{assert.equal(validated([reference({packages:Array(21).fill({})})]).length,0);});
test(()=>{assert.equal(validated([reference({provenance:{source:"untrusted",license:"CC-BY-4.0",normalized:true}})]).length,0);});
test(()=>{const p=picker();assert.equal(p.children[0]["aria-expanded"],"false");assert.equal(p.children[1].hidden,true);assert.equal(p.children[0]["aria-label"],"Choose sources for "+CVE);});
test(()=>{const p=picker();p.children[0].events.click();assert.equal(p.children[1].hidden,false);assert.equal(p.children[0]["aria-expanded"],"true");assert.equal(document.activeElement,p.children[1].children[0]);});
test(()=>{const p=picker();key(p.children[0],"ArrowDown");assert.equal(p.children[1].hidden,false);});
test(()=>{const p=picker();p.children[0].events.click();key(p.children[1],"Escape");assert.equal(p.children[1].hidden,true);assert.equal(document.activeElement,p.children[0]);});
test(()=>{const p=picker();p.children[0].events.click();key(p.children[1],"ArrowDown");assert.equal(document.activeElement,p.children[1].children[1]);});
test(()=>{const p=picker();p.children[0].events.click();key(p.children[1],"End");assert.equal(document.activeElement,p.children[1].children[4]);key(p.children[1],"Home");assert.equal(document.activeElement,p.children[1].children[0]);});
test(()=>{const p=picker();p.children[0].events.click();key(p.children[1],"ArrowUp");assert.equal(document.activeElement,p.children[1].children[4]);});
test(()=>{const p=picker();p.children[0].events.click();listeners.click({target:node("outside")});assert.equal(p.children[1].hidden,true);assert.equal(document.activeElement,p.children[0]);});
test(()=>{const p=picker();p.children[0].events.click();listeners.click({target:p.children[1].children[0]});assert.equal(p.children[1].hidden,false);});
test(()=>{const p=picker();p.children[0].events.click();p.events.focusout({relatedTarget:node("outside")});assert.equal(p.children[1].hidden,true);});
test(()=>{const p=picker();p.children[0].events.click();p.events.focusout({relatedTarget:p.children[1].children[1]});assert.equal(p.children[1].hidden,false);});
test(()=>{const p=picker();p.children[0].events.click();listeners.keydown({key:"Escape"});assert.equal(p.children[1].hidden,true);assert.equal(document.activeElement,p.children[0]);});
test(()=>{const p=picker();p.children[0].events.click();p.children[0].events.click();assert.equal(p.children[1].hidden,true);});
test(()=>{const p=picker();const q=run('sourcePicker(fixture)');p.children[0].events.click();q.children[0].events.click();assert.equal(p.children[1].hidden,true);assert.equal(q.children[1].hidden,false);});
test(()=>{const p=picker();p.children[0].events.click();run('state.view="news";state.news=[];render()');assert.equal(p.children[1].hidden,true);});
test(()=>{const p=picker();for(const a of p.children[1].children){assert.equal(a.target,"_blank");assert.equal(a.rel,"noopener noreferrer");}});
test(()=>{setup([reference()]);run('document.getElementById("root").replaceChildren();appendReferenceDetails(document.getElementById("root"),fixture)');assert.ok(texts(root).includes(reference().title));assert.equal(find(root,n=>n.tag==="img"||n.tag==="script"),undefined);});
test(()=>{assert.ok(texts(root).some(t=>t.includes("Potential package association:")&&t.includes("Applicability to an installation is unverified")));});
test(()=>{setup([reference({status:"withdrawn",withdrawn_at:"2026-12-02T01:00:00Z"})]);run('document.getElementById("root").replaceChildren();appendReferenceDetails(document.getElementById("root"),fixture)');assert.ok(texts(root).some(t=>t.includes("Withdrawn advisory: historical")));});
test(()=>{setup();run('fixture.advisory_coverage="no_match_in_window";document.getElementById("root").replaceChildren();appendReferenceDetails(document.getElementById("root"),fixture)');assert.ok(texts(root).some(t=>t.includes("not a complete historical search")));});
test(()=>{setup();run('document.getElementById("root").replaceChildren();appendReferenceDetails(document.getElementById("root"),fixture)');assert.equal(root.children.length,0);});
test(()=>{setup();run('document.getElementById("root").replaceChildren();appendAdvisoryStatus(document.getElementById("root"))');assert.ok(texts(root).some(t=>t.includes("GitHub Advisory Database: unknown")));assert.ok(texts(root).some(t=>t.includes("not live provider health checks")));});
test(()=>{const html=fs.readFileSync("index.html","utf8");assert.ok(html.indexOf("assets/js/references.js")<html.indexOf("assets/js/app.js"));});
test(()=>{const code=fs.readFileSync("assets/js/references.js","utf8");assert.doesNotMatch(code,/innerHTML|outerHTML|insertAdjacentHTML|\bfetch\s*\(|window\.open|localStorage|sessionStorage/);});
console.log(`${cases} frontend reference cases passed`);
