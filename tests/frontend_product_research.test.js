"use strict";
// Fixed synthetic NVD pages pass through the real Worker normalizer. No network.
const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
const NOW = Date.parse("2026-12-03T00:00:00Z");
function node(tag) {return {tag,children:[],events:{},value:"",checked:false,style:{},classList:{add(){},toggle(){}},
    append(...items){this.children.push(...items);},replaceChildren(...items){this.children=items;},
    setAttribute(k,v){this[k]=v;},removeAttribute(k){delete this[k];},addEventListener(k,fn){this.events[k]=fn;},focus(){}};}
const all=(n,p)=>[...(p(n)?[n]:[]),...n.children.flatMap(c=>all(c,p))], texts=n=>[n.textContent??"",...n.children.flatMap(texts)];
let count=0;async function test(fn){await fn();count++;}
async function main() {
    const worker = await import("../backend/cloudflare/plans.mjs");
    const cpe=(vendor="synthetic",version="1.2.3")=>`cpe:2.3:a:${vendor}:server:${version}:*:*:*:*:*:*:*`;
    const raw=(vendor="synthetic",id="00000000-0000-0000-0000-000000000001",deprecated=false,version="1.2.3")=>({cpe:{cpeName:cpe(vendor,version),cpeNameId:id,deprecated,created:"2020-01-01T00:00:00Z",lastModified:"2026-01-01T00:00:00Z",titles:[{lang:"en",title:"SYNTHETIC_PRODUCT_CANARY <img src=x onerror=CANARY>"}]}});
    const envelope=(rows=[raw()],total=rows.length)=>({mode:"synthetic-development",page:worker.normalizeNVD(JSON.stringify({resultsPerPage:rows.length,startIndex:0,totalResults:total,format:"NVD_CPE",version:"2.0",timestamp:new Date(NOW).toISOString(),products:rows}),"discover",NOW)});
    const query={vendor:"",product:"Synthetic Server",version:""};
    function world(callback) {
        let calls=0;const root=node("main"),document={createElement:node,getElementById:()=>root,querySelectorAll:()=>[],addEventListener(){}};
        const context=vm.createContext({URL,AbortController,TextDecoder,Uint8Array,setTimeout,clearTimeout,document,window:{addEventListener(){},scrollTo(){}},console,fetch:()=>{calls++;throw Error("Network forbidden");}});
        for(const file of ["references","briefing","scanner","software_candidates","nmap_import","structured_import","nmap_ui","scanner_ui","app"]) {
            let code=fs.readFileSync(`assets/js/${file}.js`,"utf8");if(file==="app")code=code.replace(/initialize\(\);\s*$/,"");vm.runInContext(code,context);
        }
        const run=code=>vm.runInContext(code,context);run(`Date.now=()=>${NOW}`);run("SCANNER_NOTICE.mount=()=>{}");context.fixtureDiscover=callback;
        run('renderProductResearch(document.getElementById("content"),fixtureDiscover)');
        const find=p=>all(root,p),field=name=>find(n=>n.name===`product-${name}`)[0],button=text=>find(n=>n.tag==="button"&&n.textContent===text)[0];
        field("product").value=query.product;
        return {root,run,context,find,field,button,calls:()=>calls,model:run("PRODUCT_RESEARCH"),submit:()=>find(n=>n.tag==="form")[0].events.submit({preventDefault(){}}),text:()=>texts(root).join(" ")};
    }
    const w=world(), P=w.model;
    await test(()=>{const request=P.request(query);worker.validateRequest(request,"discover");assert.equal(request.version,"");assert.equal(request.vendor,"");});
    for(const change of [{product:""},{product:"x".repeat(129)},{product:"bad\nproduct"},{vendor:"vendor?query=x"},{version:" 1.0"},{version:1},{product:"日本語"},{extra:"unexpected"}]) await test(()=>assert.throws(()=>P.request({...query,...change})));
    await test(()=>{const data=P.page(envelope());assert.equal(data.records[0].parsed.vendor,"synthetic");assert.equal(data.records[0].parsed.product,"server");assert.equal(data.records[0].parsed.part,"a");assert.equal(data.records[0].parsed.version,"1.2.3");});
    await test(()=>{const data=P.page(envelope([raw(),raw("other","00000000-0000-0000-0000-000000000002")],3));assert.equal(data.records.length,2);assert.equal(data.coverage,"partial");});
    for(const change of [{provider:"osv"},{identity:"confirmed"},{id:"not-uuid"},{deprecated:"false"},{title:"x".repeat(301)},{title:"bad\u202etitle"},{cpe:"cpe:/a:synthetic:server:1.2.3"},{cpe:cpe().replace("1.2.3","1\\:2")},{retrieved_at:"2099-01-01T00:00:00.000Z"},{modified:"2019-01-01T00:00:00.000Z"},{unexpected:"ignored?"}]) await test(()=>{const e=envelope();Object.assign(e.page.records[0],change);assert.throws(()=>P.page(e));});
    await test(()=>{const e=envelope();e.page.records.push({...e.page.records[0]});assert.throws(()=>P.page(e));});
    await test(()=>{const e=envelope();e.page.records.push({...e.page.records[0],id:"00000000-0000-0000-0000-000000000002"});assert.throws(()=>P.page(e));});
    await test(()=>{const e=envelope();e.page.records=Array(6).fill(e.page.records[0]);assert.throws(()=>P.page(e));});
    for(const mode of ["live","nvd",undefined]) await test(()=>assert.throws(()=>P.page({...envelope(),mode})));
    await test(()=>{const data=P.page(envelope()),r=data.records[0];assert.throws(()=>P.confirm(data,r.id,query,false));assert.throws(()=>P.confirm(data,"unknown",query,true));const local=P.confirm(data,r.id,query,true);assert.equal(local.authorization,"none");assert.equal(local.candidate.user_confirmed,true);assert.equal(local.candidate.identity_uncertain,true);assert.equal(local.candidate.original.cpes[0],r.cpe);assert.equal(local.selection_token,undefined);assert.equal(worker.selectCandidate(envelope().page.records,r.id).cpe,local.cpe);});
    await test(()=>{const data=P.page(envelope()),local=P.confirm(data,data.records[0].id,query,true);assert.throws(()=>worker.validateRequest(local,"cpe"));assert.throws(()=>w.run("SOFTWARE_CANDIDATES").prepare([local.candidate],false),e=>e.code==="unsupported_product");});
    for(const part of ["a","o","h"]) await test(()=>{const e=envelope();e.page.records[0].cpe=e.page.records[0].cpe.replace("cpe:2.3:a:",`cpe:2.3:${part}:`);worker.cpe(e.page.records[0].cpe,true);assert.equal(P.page(e).records[0].parsed.part,part);});
    for(const [deprecated,version] of [[true,"1.2.3"],[false,"*"],[false,"-"]]) await test(()=>{const data=P.page(envelope([raw("synthetic",undefined,deprecated,version)]));assert.throws(()=>P.confirm(data,data.records[0].id,query,true));});
    await test(()=>{const data=P.page(envelope());assert.throws(()=>P.confirm(data,data.records[0].id,{...query,version:"2.0.0"},true));});
    await test(async()=>{const x=world();assert.ok(x.button("Product discovery unavailable").disabled);assert.ok(x.text().includes("no supported live product data source"));await x.submit();assert.ok(x.text().includes("Discovery unavailable"));assert.equal(x.calls(),0);assert.equal(x.find(n=>n.type==="radio").length,0);});
    await test(async()=>{let calls=0;const x=world(async request=>{calls++;worker.validateRequest(request,"discover");return envelope([raw(),raw("other","00000000-0000-0000-0000-000000000002")]);});x.field("product").events.input();assert.equal(calls,0);await x.submit();const radios=x.find(n=>n.type==="radio");assert.equal(radios.length,2);assert.ok(radios.every(n=>!n.checked));assert.ok(x.text().includes("SYNTHETIC DEVELOPMENT DATA"));assert.equal(x.find(n=>n.tag==="img").length,0);assert.ok(x.text().includes("<img src=x onerror=CANARY>"));assert.equal(x.field("confirmed").checked,false);assert.equal(x.button("Confirm selected product locally").disabled,true);radios[0].checked=true;radios[0].events.change();assert.equal(x.field("confirmed").checked,false);x.field("confirmed").checked=true;x.field("confirmed").events.change();assert.equal(x.button("Confirm selected product locally").disabled,false);x.button("Confirm selected product locally").events.click();assert.ok(x.text().includes("SYNTHETIC selection confirmed locally"));assert.ok(x.text().includes("no signed selection evidence or backend authorization"));radios[1].checked=true;radios[1].events.change();assert.equal(x.field("confirmed").checked,false);assert.equal(calls,1);assert.equal(x.calls(),0);});
    await test(async()=>{const x=world(async()=>envelope([raw("synthetic",undefined,true),raw("other","00000000-0000-0000-0000-000000000002",false,"*")]));await x.submit();assert.ok(x.find(n=>n.type==="radio").every(n=>n.disabled));assert.ok(x.text().includes("Deprecated — cannot confirm"));assert.ok(x.text().includes("Unknown — wildcard or unspecified"));});
    await test(async()=>{const x=world(async()=>envelope());x.field("version").value="8.9p1";await x.submit();assert.ok(x.find(n=>n.type==="radio")[0].disabled);assert.ok(x.text().includes("no identity is substituted"));});
    await test(async()=>{const x=world(async()=>{const e=envelope();e.page.records[0].provider="evil";return e;});await x.submit();assert.equal(x.find(n=>n.type==="radio").length,0);assert.ok(x.text().includes("candidate data invalid"));});
    await test(async()=>{const x=world(async()=>{throw Error("UNTRUSTED_ERROR_CANARY");});await x.submit();assert.ok(x.text().includes("Discovery unavailable"));assert.ok(!x.text().includes("UNTRUSTED_ERROR_CANARY"));});
    await test(async()=>{const x=world(async()=>envelope([]));await x.submit();assert.ok(x.text().includes("No synthetic candidates"));assert.equal(x.field("confirmed").disabled,true);});
    await test(async()=>{const x=world(async()=>envelope());await x.submit();const radio=x.find(n=>n.type==="radio")[0];radio.checked=true;radio.events.change();x.field("confirmed").checked=true;x.field("version").events.input();assert.equal(x.field("confirmed").checked,false);assert.equal(x.find(n=>n.type==="radio").length,0);assert.equal(x.button("Confirm selected product locally").disabled,true);});
    for(const action of ["input","clear","dispose"]) await test(async()=>{let resolve;const x=world(()=>new Promise(r=>{resolve=r;})),pending=x.submit();if(action==="input")x.field("product").events.input();if(action==="clear")x.button("Clear product research").events.click();if(action==="dispose")x.run("disposeScanner()");resolve(envelope());await pending;assert.equal(x.find(n=>n.type==="radio").length,0);if(action!=="input")assert.equal(x.field("product").value,"");});
    await test(()=>{const x=world();assert.equal(x.find(n=>n.tag==="fieldset").length,1);assert.equal(x.find(n=>n.role==="status")[0]["aria-live"],"polite");x.button("Manual Input").events.click();assert.equal(x.find(n=>n.name==="package_name").length,1);x.button("General Product Research").events.click();assert.ok(x.button("Product discovery unavailable").disabled);assert.equal(x.calls(),0);});
    await test(()=>{const source=["software_candidates","scanner_ui","nmap_ui"].map(n=>fs.readFileSync(`assets/js/${n}.js`,"utf8")).join("\n");assert.doesNotMatch(source,/SYNTHETIC_PRODUCT_CANARY|innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage/);assert.equal((source.match(/renderProductResearch\(content\)/g)||[]).length,1);const html=fs.readFileSync("index.html","utf8");assert.match(html,/connect-src 'self' https:\/\/api.github.com https:\/\/api.first.org;/);});
    // Optional inert preview uses the same rendering and normalized synthetic fixtures.
    if(process.argv[2]) {
        const x=world(async()=>envelope([raw(),raw("other","00000000-0000-0000-0000-000000000002"),raw("legacy","00000000-0000-0000-0000-000000000003",true)]));await x.submit();
        const escape=s=>String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
        const html=n=>'<'+n.tag+(n.className?' class="'+escape(n.className)+'"':'')+(n.type?' type="'+escape(n.type)+'"':'')+(n.disabled?' disabled':'')+'>'+escape(n.textContent??'')+n.children.map(html).join('')+'</'+n.tag+'>';
        fs.writeFileSync(process.argv[2],'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Synthetic product discovery preview</title><style>'+fs.readFileSync('assets/css/style.css','utf8')+' main {margin:0 auto;padding:20px;max-width:1000px}</style>'+html(x.root)+'</html>');
    }
    console.log(`${count} frontend product research cases passed`);
}
main().catch(error=>{console.error(error);process.exitCode=1;});
