"use strict";
// All transport is mocked; no real provider, collector, AI or browser calls.
const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
const NOW = Date.parse("2026-12-02T15:00:00Z");
function node(tag) {return {tag, children:[], events:{}, value:"", checked:false, style:{}, classList:{add(){},toggle(){}},
    append(...items){this.children.push(...items);},replaceChildren(...items){this.children=items;},
    setAttribute(k,v){this[k]=v;},removeAttribute(k){delete this[k];},addEventListener(k,fn){this.events[k]=fn;},focus(){},contains(n){return n===this||this.children.some(c=>c.contains(n));}};}
const root=node("main"), document={createElement:node,getElementById:()=>root,querySelectorAll:()=>[],addEventListener(){}};
const context=vm.createContext({URL,AbortController,TextDecoder,Uint8Array,setTimeout,clearTimeout,document,
    window:{addEventListener(){},scrollTo(){}},console:{error(){},warn(){}},fetch:async()=>{throw Error("Offline");}});
for(const file of ["references","briefing","scanner","software_candidates","nmap_import","structured_import","nmap_ui","scanner_ui","app"]) {
    let code=fs.readFileSync(`assets/js/${file}.js`,"utf8");
    if(file==="app") {assert.match(code,/initialize\(\);\s*$/);code=code.replace(/initialize\(\);\s*$/,"");}
    vm.runInContext(code,context);
}
const run=code=>vm.runInContext(code,context), S=run("SCANNER"); run(`Date.now=()=>${NOW}`);
const input=(extra={})=>({mode:"package",ecosystem:"npm",package_name:"lodash",version:"4.17.20",vendor:"Local vendor",confirmed:true,include_epss:false,...extra});
const cveInput=()=>({mode:"cve",cve_id:"CVE-2021-44228",confirmed:true,include_epss:false});
function advisory(extra={}) {return {ghsa_id:"GHSA-2345-6789-cfgh",cve_id:"CVE-2021-44228",type:"reviewed",withdrawn_at:null,
    html_url:"https://github.com/advisories/GHSA-2345-6789-cfgh",summary:"<img src=x onerror=CANARY>",description:"Synthetic source description",
    published_at:"2021-12-10T00:40:56Z",updated_at:"2026-12-01T00:00:00Z",github_reviewed_at:"2021-12-10T00:40:56Z",
    cvss:{score:7.5,vector_string:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    vulnerabilities:[{package:{ecosystem:"npm",name:"lodash"},vulnerable_version_range:">= 4.0.0, < 4.17.21",first_patched_version:"4.17.21"}],...extra};}
function response(data,extra={}) {return new Response(typeof data==="string"?data:JSON.stringify(data),{status:200,headers:{"content-type":"application/json",...extra}});}
const normal=(data=advisory(),q=S.query(input()))=>S.advisory(data,q,NOW);
const all=(n,p)=>[...(p(n)?[n]:[]),...n.children.flatMap(c=>all(c,p))];
const texts=n=>[n.textContent??"",...n.children.flatMap(texts)];
let cases=0; async function test(fn) {await fn();cases++;}
const rejects=(promise,code)=>assert.rejects(promise,e=>e.code===code);
async function main() {
await test(()=>{const x=S.softwareInput(input());assert.equal(x.schema_version,1);assert.equal(x.user_confirmed,true);assert.equal(x.cpe,null);assert.equal(x.original_text,"Local vendor lodash 4.17.20");});
await test(()=>assert.notEqual(S.softwareInput(input()).id,S.softwareInput(input()).id));
for(const source of ["manual","nmap","ocr","user-corrected"]) await test(()=>{const x=S.softwareInput(input({source,confirmed:false}));assert.equal(x.confidence,"unverified");assert.equal(x.source,source);});
for(const extra of [{package_name:""},{package_name:"x".repeat(215)},{package_name:"a,b"},{package_name:"lodash@9"},{package_name:"a\n"},{ecosystem:"__proto__"},{ecosystem:"Debian"},{version:"x".repeat(129)},{version:"1,2"},{version:"1\n2"},{vendor:"a".repeat(101)},{cpe:"cpe:2.3:a:fake"},{source:"unknown"},{confirmed:"true"},{original_text:"x".repeat(1025)}]) await test(()=>assert.throws(()=>S.softwareInput(input(extra)),e=>e.code==="invalid_input"));
for(const [ecosystem,package_name,version] of [["npm","@scope/pkg","1.2.3-beta+build"],["pip","Some_Package","1!2.0rc1+local"],["maven","org.example:artifact","1.0-SNAPSHOT"]]) await test(()=>{assert.equal(S.softwareInput(input({ecosystem,package_name,version})).version,version);if(ecosystem==="pip")assert.equal(new URL(S.urlFor(S.query(input({ecosystem,package_name,version})))).searchParams.get("affects"),`some-package@${version}`);});
await test(()=>assert.throws(()=>S.query(input({confirmed:false})),e=>e.code==="invalid_input"));
for(const id of ["cve-2021-44228","CVE-2021-44228?foo=x"," CVE-2021-44228","CVE-2021-42"]) await test(()=>assert.throws(()=>S.query({...cveInput(),cve_id:id}),e=>e.code==="invalid_input"));
await test(()=>assert.equal(S.query(cveInput()).cve_id,"CVE-2021-44228"));
for(const [version,range,expected] of [["1.0.0",">= 1.0.0, < 2.0.0",true],["2.0.0",">= 1.0.0, < 2.0.0",false],["2.0.0","<= 2.0.0",true],["1.0.0","> 1.0.0",false],["2.10.0","> 2.9.0",true],["2.0.0","= 2.0.0",true],["2.0.1","2.0.0",false],["1.0.0","< 1.0.0 || >= 1.0.0",true],["1.0.0",">= 2.0.0, < 1.0.0",null],["1.0.0","> 1.0.0, <= 1.0.0",null]]) await test(()=>assert.equal(S.rangeMatch(version,range),expected));
for(const [version,range] of [["1.0.0-beta","< 2.0.0"],["1.0.0+build","< 2.0.0"],["01.0.0","< 2.0.0"],["1.0","< 2.0.0"],["1.0.0","^1.0.0"],["1.0.0","~1.0.0"],["1.0.0","*"],["1.0.0","1.0.0 - 2.0.0"],["1.0.0","< 2.0.0 || ^1.0.0"],["1.0.0",null]]) await test(()=>assert.equal(S.rangeMatch(version,range),null));
await test(()=>assert.equal(normal().applicability.status,"affected_version"));
await test(()=>assert.equal(normal(advisory(),S.query(input({version:"4.17.21"}))).applicability.status,"outside_range"));
await test(()=>assert.equal(S.assess(null,[]).status,"unknown"));
await test(()=>assert.equal(S.assess(S.softwareInput(input()),[],true).status,"potential"));
await test(()=>assert.equal(S.assess(S.softwareInput(input()),normal().packages,false).status,"unknown"));
await test(()=>assert.equal(S.assess(S.softwareInput(input({ecosystem:"pip",package_name:"requests"})),[{ecosystem:"pip",name:"Requests",affected_range:"< 9.0.0"}]).status,"unknown"));
await test(()=>{const x=normal();assert.equal(x.kev,null);assert.equal(x.epss,null);assert.equal(x.percentile,null);assert.equal(x.cvss_version,"3.1");assert.ok(x.provenance.retrieved_at);});
await test(()=>assert.equal(normal(advisory({cvss:null})).cvss,null));
await test(()=>assert.equal(normal(advisory({cvss:{score:0,vector_string:"CVSS:3.1/AV:N"}})).cvss,0));
for(const extra of [{ghsa_id:"GHSA-0000-0000-0000"},{cve_id:"CVE-2021-44228\n"},{type:"unreviewed"},{withdrawn_at:"2026-01-01T00:00:00Z"},{withdrawn_at:undefined},{html_url:"https://evil.invalid"},{cvss:{score:99,vector_string:"CVSS:3.1/AV:N"}},{cvss:{score:"7.5",vector_string:"CVSS:3.1/AV:N"}},{summary:"x".repeat(501)},{description:"x".repeat(65537)},{updated_at:"2099-01-01T00:00:00Z"},{published_at:"2021-02-31T00:00:00Z"},{vulnerabilities:[{}]}]) await test(()=>assert.throws(()=>normal(advisory(extra)),e=>e.code==="invalid_response"));
await test(()=>assert.equal(normal(advisory({description:"x".repeat(5000)})).description_truncated,true));
await test(()=>assert.throws(()=>normal(advisory({cve_id:"CVE-2021-9999"}),S.query(cveInput())),e=>e.code==="invalid_response"));
await test(()=>{const q=S.query(input({original_text:"SENSITIVE_LOCAL_ONLY",vendor:"PRIVATE_VENDOR"}));const u=new URL(S.urlFor(q));assert.equal(u.origin,"https://api.github.com");assert.equal(u.searchParams.get("affects"),"lodash@4.17.20");assert.ok(!u.href.includes("PRIVATE")&&!u.href.includes("SENSITIVE"));});
for(const raw of ['{"x":1,"x":2}','{"x":1,"\\u0078":2}','{"nested":{"x":1,"x":2}}','[1,]','{"a":1,}','1e10000',' '.repeat(2)+'{']) await test(()=>assert.throws(()=>S.parseJSON(raw)));
await test(()=>assert.equal(S.parseJSON('{"x":"escaped \\\" text","array":[true,false,null]}').array.length,3));
await test(()=>assert.throws(()=>S.parseJSON('['.repeat(18)+'0'+']'.repeat(18))));
await test(()=>assert.throws(()=>S.parseJSON(JSON.stringify(Array(1001).fill(0)))));
await test(()=>{const q=S.query(cveInput());assert.equal(S.nextCursor(`<${S.urlFor(q,"abc=")}>; rel="next"`,q),"abc=");});
for(const url of ["https://evil.invalid/advisories?after=x","https://api.github.com/other?after=x","https://api.github.com/advisories?after=x&cve_id=CVE-2021-0000","https://user@api.github.com/advisories?after=x"]) await test(()=>assert.throws(()=>S.nextCursor(`<${url}>; rel="next"`,S.query(cveInput()))));
const score=(rows=[{cve:"CVE-2021-44228",epss:"0.1",percentile:"0.9",date:"2026-12-01"}])=>({status:"OK",total:rows.length,data:rows});
await test(()=>assert.equal(S.epssData(score(),["CVE-2021-44228"],NOW).get("CVE-2021-44228").epss,0.1));
for(const extra of [{epss:"NaN"},{epss:"1.01"},{percentile:"-0.1"},{date:"2020-01-01"},{date:"2099-01-01"},{cve:"CVE-2021-9999"}]) await test(()=>assert.throws(()=>S.epssData(score([{...score().data[0],...extra}]),["CVE-2021-44228"],NOW)));
await test(()=>assert.throws(()=>S.epssData(score([score().data[0],score().data[0]]),["CVE-2021-44228","CVE-2021-9999"],NOW)));
await test(()=>{const x=S.epssData(score([{...score().data[0],epss:"0",percentile:"0"}]),["CVE-2021-44228"],NOW);assert.equal(x.get("CVE-2021-44228").epss,0);});
await test(async()=>{const calls=[];const c=new S.Client(async(url,options)=>{calls.push({url,options});return response([advisory()]);},()=>NOW);const result=await c.lookup(cveInput());assert.equal(result.records[0].published.slice(0,4),"2021");assert.equal(result.records[0].kev,null);assert.equal(result.enrichment,"not_requested");assert.equal(calls.length,1);assert.equal(calls[0].options.credentials,"omit");assert.equal(calls[0].options.redirect,"error");assert.equal(calls[0].options.referrerPolicy,"no-referrer");assert.equal(calls[0].options.headers.Authorization,undefined);});
await test(async()=>{let calls=0;const c=new S.Client(async()=>{calls++;return response([]);},()=>NOW);await rejects(c.lookup(input({confirmed:false})),"invalid_input");assert.equal(calls,0);});
await test(async()=>{const c=new S.Client(async()=>response([]),()=>NOW);const result=await c.lookup(input());assert.equal(result.records.length,0);assert.match(result.coverage,/No matches/);await rejects(c.lookup(input()),"rate_limited");});
await test(async()=>{const c=new S.Client(async()=>new Response("",{status:429,headers:{"retry-after":"120"}}),()=>NOW);await rejects(c.lookup(input()),"rate_limited");assert.ok(c.nextAllowed>=NOW+120000);});
await test(async()=>{const c=new S.Client(async()=>new Response("",{status:403,headers:{"x-ratelimit-remaining":"0","x-ratelimit-reset":String((NOW+300000)/1000)}}),()=>NOW);await rejects(c.lookup(input()),"rate_limited");assert.ok(c.nextAllowed>=NOW+300000);});
await test(async()=>{const c=new S.Client(async()=>new Response("",{status:503}),()=>NOW);await rejects(c.lookup(input()),"unavailable");});
for(const bad of ["not JSON",'{"x":0,"x":1}',{},[{}],Array(11).fill(advisory())]) await test(async()=>{const c=new S.Client(async()=>response(bad),()=>NOW);await rejects(c.lookup(input()),"invalid_response");});
await test(async()=>{const c=new S.Client(async()=>response([],{"content-length":"1048577"}),()=>NOW);await rejects(c.lookup(input()),"invalid_response");});
await test(async()=>{const c=new S.Client(async()=>response(" ".repeat(1048577)),()=>NOW);await rejects(c.lookup(input()),"invalid_response");});
await test(async()=>{const c=new S.Client(async()=>response([],{"content-type":"text/html"}),()=>NOW);await rejects(c.lookup(input()),"invalid_response");});
await test(async()=>{const c=new S.Client(async()=>({ok:true,status:200,headers:new Headers({"content-type":"application/json"}),body:null}),()=>NOW);await rejects(c.lookup(input()),"invalid_response");});
await test(async()=>{const c=new S.Client();await rejects(c.read("https://evil.invalid",new AbortController().signal,true),"invalid_response");});
await test(async()=>{let page=0;const q=S.query(input());const c=new S.Client(async()=>response([advisory()],page++===0?{link:`<${S.urlFor(q,"next")}>; rel="next"`}:{}),()=>NOW);const r=await c.lookup(input());assert.equal(r.records.length,1);assert.equal(r.partial,true);assert.equal(r.issue,"invalid_response");});
await test(async()=>{let page=0;const q=S.query(input());const c=new S.Client(async()=>{page++;const id=`GHSA-2345-6789-${["2345","6789","cfgh"][page-1]}`;return response([advisory({ghsa_id:id,html_url:`https://github.com/advisories/${id}`})],{link:`<${S.urlFor(q,"next"+"x".repeat(page))}>; rel="next"`});},()=>NOW);const r=await c.lookup(input());assert.equal(page,3);assert.equal(r.records.length,3);assert.equal(r.partial,true);assert.equal(r.issue,"result_limit");});
await test(async()=>{const calls=[];const c=new S.Client(async url=>{calls.push(url);return response(new URL(url).origin === "https://api.first.org"?score():[advisory()]);},()=>NOW);const r=await c.lookup(input({include_epss:true}));assert.equal(r.enrichment,"available");assert.equal(r.records[0].epss,0.1);assert.equal(r.records[0].epss_provenance.date,"2026-12-01");assert.equal(new URL(calls[1]).searchParams.get("cve"),"CVE-2021-44228");});
await test(async()=>{const c=new S.Client(async url=>response(new URL(url).origin === "https://api.first.org"?score([]):[advisory()]),()=>NOW);const r=await c.lookup(input({include_epss:true}));assert.equal(r.enrichment,"partial");assert.equal(r.records[0].epss,null);assert.equal(r.records[0].kev,null);});
await test(async()=>{const c=new S.Client(async url=>new URL(url).origin === "https://api.first.org"?new Response("",{status:503}):response([advisory()]),()=>NOW);const r=await c.lookup(input({include_epss:true}));assert.equal(r.enrichment,"unavailable");assert.equal(r.records.length,1);assert.equal(r.records[0].epss,null);});
await test(async()=>{let resolve;const c=new S.Client(()=>new Promise(r=>{resolve=r;}),()=>NOW);const pending=c.lookup(input());c.cancel();resolve(response([advisory()]));await rejects(pending,"cancelled");});
await test(async()=>{const old=context.setTimeout;context.setTimeout=(fn,ms)=>setTimeout(fn,ms===10000?0:ms);try{const c=new S.Client((url,options)=>new Promise((resolve,reject)=>options.signal.addEventListener("abort",()=>reject(Error("timeout")))),()=>NOW);await rejects(c.lookup(input()),"unavailable");}finally{context.setTimeout=old;}});
await test(()=>{root.replaceChildren();context.result={records:[normal()],partial:false,enrichment:"not_requested",coverage:"Limited synthetic coverage",retrieved_at:new Date(NOW).toISOString()};run('renderScannerResults(document.getElementById("content"),result)');assert.ok(texts(root).includes("<img src=x onerror=CANARY>"));assert.equal(all(root,n=>n.tag==="img").length,0);assert.ok(texts(root).join(" ").includes("KEV: Unknown"));assert.ok(all(root,n=>n.tag==="a").every(a=>a.href.startsWith("https://")&&a.rel.includes("noopener")));});
await test(()=>{root.replaceChildren();run('renderScanner(document.getElementById("content"))');assert.equal(all(root,n=>n.name==="package_name").length,1);assert.equal(all(root,n=>n.tag==="form").length,1);assert.equal(all(root,n=>n.type==="file").length,0);assert.equal(all(root,n=>n.id==="scanner-privacy")[0].textContent,"Search sends the exact CVE, or package name/ecosystem/version, directly to api.github.com. GitHub sees your IP and request query. Optional EPSS sends returned CVE IDs to api.first.org. Do not enter confidential inventory. Inputs are transient, never sent to AI or saved by this application.");});
await test(async()=>{const form=all(root,n=>n.tag==="form")[0];await form.events.submit({preventDefault(){}});assert.ok(texts(root).join(" ").includes("Invalid input"));});
await test(()=>{const confirm=all(root,n=>n.name==="confirmed")[0];confirm.checked=true;all(root,n=>n.name==="package_name")[0].events.input();assert.equal(confirm.checked,false);});
await test(async()=>{let resolve;context.fetch=()=>new Promise(r=>{resolve=r;});run('scannerClient = new SCANNER.Client(); disposeScanner();');root.replaceChildren();run('renderScanner(document.getElementById("content"))');const fields=Object.fromEntries(all(root,n=>n.name).map(n=>[n.name,n]));fields.package_name.value="lodash";fields.version.value="4.17.20";fields.confirmed.checked=true;const pending=all(root,n=>n.tag==="form")[0].events.submit({preventDefault(){}});assert.ok(texts(root).join(" ").includes("Loading bounded"));all(root,n=>n.textContent==="Cancel lookup")[0].events.click();resolve(response([advisory()]));await pending;assert.ok(texts(root).join(" ").includes("cancelled"));assert.ok(!texts(root).includes("<img src=x onerror=CANARY>"));});
await test(()=>{all(root,n=>n.textContent==="Clear inputs and results")[0].events.click();assert.equal(all(root,n=>n.name==="package_name")[0].value,"");assert.equal(all(root,n=>n.name==="confirmed")[0].checked,false);});
await test(()=>{all(root,n=>n.name==="package_name")[0].value="PRIVATE";run('disposeScanner()');assert.equal(all(root,n=>n.name==="package_name")[0].value,"");});
await test(async()=>{let page=0;const q=S.query(input()),alphabet="23456789cfghjmpqrvwx";const c=new S.Client(async()=>{const rows=Array.from({length:10},(_,n)=>{const i=page*10+n,id=`GHSA-2345-6789-23${alphabet[Math.floor(i/alphabet.length)]}${alphabet[i%alphabet.length]}`;return advisory({ghsa_id:id,html_url:`https://github.com/advisories/${id}`});});page++;return response(rows,{link:`<${S.urlFor(q,"cursor"+"x".repeat(page))}>; rel="next"`});},()=>NOW);const r=await c.lookup(input());assert.equal(page,3);assert.equal(r.records.length,30);assert.equal(r.partial,true);});
await test(()=>{const q=S.query(input());assert.throws(()=>S.nextCursor(`<${S.urlFor(q,"abc")}&after=other>; rel="next"`,q));});
await test(()=>assert.throws(()=>S.nextCursor('<https://api.github.com/advisories>; rel=next',S.query(input()))));
await test(async()=>{let resolve, clock=NOW, calls=0;const c=new S.Client(()=>++calls===1?new Promise(r=>{resolve=r;}):Promise.resolve(response([advisory({summary:"Newest"})])),()=>clock);const old=c.lookup(input());clock+=31000;const latest=await c.lookup(input());resolve(response([advisory({summary:"Old"})]));await rejects(old,"cancelled");assert.equal(latest.records[0].title,"Newest");});
await test(async()=>{const old=context.setTimeout;context.setTimeout=(fn,ms)=>setTimeout(fn,ms===30000?0:ms);try{const c=new S.Client((url,options)=>new Promise((resolve,reject)=>options.signal.addEventListener("abort",()=>reject(Error("timeout")))),()=>NOW);await rejects(c.lookup(input()),"unavailable");}finally{context.setTimeout=old;}});
await test(async()=>{let resolve;context.fetch=()=>new Promise(r=>{resolve=r;});run('scannerClient = new SCANNER.Client(); disposeScanner();');root.replaceChildren();run('renderScanner(document.getElementById("content"))');const fields=Object.fromEntries(all(root,n=>n.name).map(n=>[n.name,n]));fields.package_name.value="lodash";fields.version.value="4.17.20";fields.confirmed.checked=true;const pending=all(root,n=>n.tag==="form")[0].events.submit({preventDefault(){}});all(root,n=>n.textContent==="Clear inputs and results")[0].events.click();resolve(response([advisory()]));await pending;assert.equal(all(root,n=>n.name==="package_name")[0].value,"");assert.ok(!texts(root).includes("<img src=x onerror=CANARY>"));});
await test(()=>{const code=["scanner","software_candidates","nmap_import","structured_import","nmap_ui","scanner_ui"].map(name=>fs.readFileSync(`assets/js/${name}.js`,"utf8")).join("\n");assert.doesNotMatch(code,/innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|localStorage|sessionStorage|openrouter\.ai|state\.(cves|news|briefing)\s*=/);});
await test(()=>{const html=fs.readFileSync("index.html","utf8");const connect=/connect-src ([^;]+);/.exec(html)[1];assert.equal(connect,"'self' https://api.github.com https://api.first.org");assert.ok(!connect.includes("*"));assert.match(html,/SECURITY TOOLS/);});
console.log(`${cases} frontend scanner cases passed`);
}
main().catch(error=>{console.error(error);process.exitCode=1;});
