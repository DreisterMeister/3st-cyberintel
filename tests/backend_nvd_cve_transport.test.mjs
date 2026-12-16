// Synthetic keys, native crypto, in-memory SQLite and injected HTTP only.
import {test} from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {DatabaseSync} from "node:sqlite";
import {createHistoricalNvdCve} from "../backend/cloudflare/nvd_cve_transport.mjs";
import {createSelectionEvidence} from "../backend/cloudflare/selection_evidence.mjs";
import {GlobalAdmission} from "../backend/cloudflare/admission.mjs";
import {strictJSON,Failure} from "../backend/cloudflare/validation.mjs";
import {normalizeNVD,assessNvdCve} from "../backend/cloudflare/plans.mjs";
import {evaluateCvePage} from "../backend/cloudflare/partial_cve_validation.mjs";
import worker,{ORIGIN} from "../backend/cloudflare/worker.mjs";

const NOW=Date.parse("2026-12-10T00:00:00Z")+137;let time=NOW;Date.now=()=>time;
let network=0;globalThis.fetch=()=>{network++;throw Error("NETWORK_FORBIDDEN");};
const KEY=new Uint8Array(32).fill(21),CPE="cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*",ID="abcdef01-abcd-abcd-abcd-abcdef012345";
const discovery={schema_version:1,action:"discover",vendor:"openssl",product:"openssl",version:"3.0.0"};
async function mint(cpe=CPE,ttl=600){const env={EMERGENCY_STOP:false,NVD_ENABLED:true,ADMISSION:{idFromName:n=>n,get:()=>({async fetch(req){const op=await req.json(),result=op.op==="begin"?{action:op.id,expires:time+90000}:op.op==="reserve"?{ticket:op.ticket,expires:time+90000}:op.op==="finish"?{released:true}:{cancelled:true};return json({schema_version:1,status:"admission_only",result});}})}};const evidence=await createSelectionEvidence({secret:KEY,clock:()=>time,env,transport:async()=>json({resultsPerPage:1,startIndex:0,totalResults:1,format:"NVD_CPE",version:"2.0",timestamp:new Date(time).toISOString(),products:[{cpe:{cpeName:cpe,cpeNameId:ID,deprecated:false,created:"2020-01-01T00:00:00Z",lastModified:"2026-01-01T00:00:00Z",titles:[{lang:"en",title:"SYNTHETIC discovery"}]}}]})});const d=await evidence.discover(discovery);return evidence.issue(d.context,{candidate_id:ID,acknowledgedCpe:cpe,ttl_seconds:ttl});}
const node=(extra={})=>({operator:"OR",cpeMatch:[{criteria:CPE,vulnerable:true}],...extra});
const cve=(extra={})=>({cve:{id:"CVE-1999-1234",published:"1999-01-01T00:00:00Z",lastModified:"2020-01-01T00:00:00Z",vulnStatus:"Analyzed",descriptions:[{lang:"en",value:"SYNTHETIC_HISTORICAL_CVE <img src=x onerror=CANARY>"}],configurations:[{nodes:[node()]}],...extra}});
const page=(rows=[cve()],total=rows.length)=>({resultsPerPage:rows.length,startIndex:0,totalResults:total,format:"NVD_CVE",version:"2.0",timestamp:new Date(time).toISOString(),vulnerabilities:rows});
function json(value=page(),{status=200,headers={}}={}){return new Response(typeof value==="string"||value instanceof ReadableStream?value:JSON.stringify(value),{status,headers:{"Content-Type":"application/json",...headers}});}
async function fixture(t,http=async()=>json(),{reply,seed,flags={},key=KEY}={}){
    time=NOW;t.after(()=>{time=NOW;});const token=await mint(),db=new DatabaseSync(":memory:");t.after(()=>db.close());
    const storage={sql:{exec(sql,...args){const rows=db.prepare(sql).all(...args);return{toArray:()=>rows};}},transactionSync(fn){db.exec("BEGIN IMMEDIATE");try{const r=fn();db.exec("COMMIT");return r;}catch(e){db.exec("ROLLBACK");throw e;}}};
    const server=new GlobalAdmission({storage},{});assert.equal(server.ready,true);
    if(seed){const s=server.gate.load();seed(s);db.prepare("UPDATE admission_state SET value=? WHERE id=1").run(JSON.stringify(s));}
    const ops=[],calls=[],events=[],names=[];
    const env={EMERGENCY_STOP:false,NVD_ENABLED:true,...flags,ADMISSION:{idFromName(name){names.push(name);assert.equal(name,"global-admission-v1");return 1;},get(id){assert.equal(id,1);return{async fetch(req){const op=await req.clone().json();ops.push(op);events.push(op.op);const serve=()=>server.fetch(req);return reply?reply(op,serve):serve();}};}}};
    const transport=async(url,options)=>{assert.ok(server.gate.load().providers.nvd.active);calls.push({url,options});events.push("HTTP");return http(url,options);};
    const api=await createHistoricalNvdCve({secret:key,env,transport,clock:()=>time}),input={selection_token:token,cpe:CPE,candidate_id:ID};
    return{api,input,ops,calls,events,names,env,transport,state:()=>server.gate.load(),run:(change={},options={})=>api.lookup({...input,...change},options)};
}
const flush=async predicate=>{for(let i=0;i<2000&&!predicate();i++)await new Promise(setImmediate);assert.ok(predicate(),"Synthetic async stage reached");};

test("verified full CPE -> singleton begin/reserve -> one historical GET -> finish/close",async t=>{
    const f=await fixture(t),r=await f.run();assert.equal(r.status,"available");assert.deepEqual(f.events,["begin","reserve","HTTP","finish","cancel"]);assert.equal(f.state().used,1);assert.equal(f.state().leases.length,0);assert.deepEqual(f.names,["global-admission-v1"]);
    const {url,options}=f.calls[0],u=new URL(url);assert.equal(u.origin,"https://services.nvd.nist.gov");assert.equal(u.pathname,"/rest/json/cves/2.0");assert.deepEqual([...u.searchParams],[ ["cpeName",CPE],["resultsPerPage","5"],["startIndex","0"] ]);assert.ok(url.includes("%3A"));assert.ok(!url.includes(f.input.selection_token));assert.equal(options.method,"GET");assert.equal(options.redirect,"error");assert.equal(options.credentials,"omit");assert.deepEqual(options.headers,{Accept:"application/json","Accept-Encoding":"identity"});assert.ok(options.signal.aborted);assert.equal(r.records[0].published,"1999-01-01T00:00:00.000Z");assert.equal(r.records[0].association,"provider_cpe_association");assert.equal(r.records[0].applicability,"source_criterion_match");assert.equal(r.records[0].kev,null);assert.equal(r.records[0].epss,null);assert.equal(r.records[0].cvss,null);assert.deepEqual(r.pagination,{start_index:0,returned:1,total_provider_results:1});
});
for(const change of [{selection_token:"broken"},{cpe:CPE.replace("3.0.0","3.0.1")},{candidate_id:"00000000-0000-0000-0000-000000000002"},{cpe:CPE.replace(":*:*:*:*:*:*:*",":-:*:*:*:*:*:*")},{cpe:CPE.replace(":*:*:*:*:*:*:*",":sp1:enterprise:en:pro:linux:x64:other")}])test("evidence or identity substitution rejects before RPC/HTTP "+JSON.stringify(change),async t=>{const f=await fixture(t),r=await f.run(change);assert.equal(r.error,"invalid_evidence");assert.equal(f.calls.length,0);assert.equal(f.ops.length,0);assert.equal(f.state().used,0);});
test("expired and manipulated authentic evidence cannot call admission or HTTP",async t=>{const f=await fixture(t);time=NOW+601000;assert.equal((await f.run()).error,"invalid_evidence");time=NOW;const parts=f.input.selection_token.split("."),bytes=Buffer.from(parts[2],"base64url");bytes[0]^=1;parts[2]=bytes.toString("base64url");assert.equal((await f.run({selection_token:parts.join(".")})).error,"invalid_evidence");assert.equal(f.ops.length,0);assert.equal(f.calls.length,0);});
for(const extra of [{url:"https://evil.invalid"},{host:"evil.invalid"},{startIndex:10},{resultsPerPage:1},{maxDepth:12},{maxNodes:4096},{pubStartDate:"2026-12-01"},{isVulnerable:true},{verified:true},{claims:{}},{transport:()=>{}},{admission:{}},{EMERGENCY_STOP:false}])test("no request-controlled plans/dependencies "+Object.keys(extra)[0],async t=>{const f=await fixture(t),r=await f.run(extra);assert.equal(r.error,"invalid_request");assert.equal(f.calls.length,0);assert.equal(f.ops.length,0);});
for(const flags of [{EMERGENCY_STOP:true},{EMERGENCY_STOP:undefined},{NVD_ENABLED:false},{NVD_ENABLED:undefined}])test("valid evidence cannot bypass server enablement "+JSON.stringify(flags),async t=>{const f=await fixture(t,undefined,{flags});assert.equal((await f.run()).error,"provider_disabled");assert.equal(f.calls.length,0);assert.equal(f.ops.length,0);});
test("wrong key fails closed; malformed factory wiring is rejected",async t=>{const f=await fixture(t,undefined,{key:new Uint8Array(32).fill(22)});assert.equal((await f.run()).error,"invalid_evidence");for(const options of [{},{secret:KEY,transport:f.transport,env:{}},{secret:KEY,env:f.env,transport:globalThis.fetch,verified:true}])await assert.rejects(createHistoricalNvdCve(options),e=>e.code==="research_config_unavailable"&&!e.cause);assert.equal(f.calls.length,0);});
for(const seed of [s=>{s.used=1000;s.providers.nvd.used=1000;},s=>{s.providers.nvd.until=Number.MAX_SAFE_INTEGER;},s=>{s.providers.nvd.next=NOW+6100;},s=>{s.leases=[{id:"c".repeat(32),expires:NOW+90000,attempts:0,cancelled:false},{id:"d".repeat(32),expires:NOW+90000,attempts:0,cancelled:false}];}])test("existing budget/breaker/pacing/lease limits prevent HTTP "+seed.toString(),async t=>{const f=await fixture(t,undefined,{seed}),r=await f.run();assert.equal(r.error,"admission_unavailable");assert.equal(f.calls.length,0);assert.ok(f.ops.every(op=>op.op!=="finish"));});
test("valid reusable evidence requires independent reservations each time",async t=>{const f=await fixture(t);assert.equal((await f.run()).status,"available");assert.equal((await f.run()).error,"admission_unavailable");assert.equal(f.calls.length,1);time+=6100;assert.equal((await f.run()).status,"available");assert.equal(f.calls.length,2);assert.equal(f.state().used,2);assert.equal(f.ops.filter(op=>op.op==="reserve").length,3);});
for(const stage of ["reserve","finish","cancel"])test("ambiguous RPC "+stage+" suppresses output without retry/refund",async t=>{const f=await fixture(t,undefined,{reply:async(op,serve)=>{const response=await serve();if(op.op===stage)throw Error("PRIVATE_RPC_CANARY");return response;}}),r=await f.run();assert.equal(r.status,"unavailable");assert.deepEqual(r.records,[]);assert.equal(f.calls.length,stage==="reserve"?0:1);assert.equal(f.state().used,1);assert.equal(f.ops.filter(op=>op.op===stage).length,1);assert.equal(r.error,stage==="reserve"?"admission_unavailable":stage==="finish"?"accounting_unavailable":"session_unavailable");assert.ok(!JSON.stringify(r).includes("PRIVATE_RPC_CANARY"));});
test("expiry while reservation is pending prevents dispatch and retains charged budget",async t=>{const f=await fixture(t,undefined,{reply:async(op,serve)=>{const response=await serve();if(op.op==="reserve")time+=1500;return response;}});f.input.selection_token=await mint(CPE,1);const r=await f.run();assert.equal(r.error,"invalid_evidence");assert.equal(f.calls.length,0);assert.equal(f.state().used,1);assert.ok(f.state().providers.nvd.active);assert.deepEqual(f.ops.map(o=>o.op),["begin","reserve","cancel"]);});
test("pre-abort has no RPC or HTTP; cancellation during body closes once without refund",async t=>{const first=await fixture(t),pre=new AbortController();pre.abort();assert.equal((await first.run({}, {signal:pre.signal})).error,"cancelled");assert.equal(first.ops.length,0);const c=new AbortController();let cancelled=false;const f=await fixture(t,async()=>json(new ReadableStream({pull(){c.abort();},cancel(){cancelled=true;}}))),r=await f.run({}, {signal:c.signal});assert.equal(r.error,"cancelled");assert.ok(cancelled);assert.equal(f.state().used,1);assert.ok(f.state().providers.nvd.active);assert.equal(f.ops.filter(o=>o.op==="cancel").length,1);assert.equal(f.ops.filter(o=>o.op==="finish").length,0);});
for(const body of [false,true])test("12-second deadline covers "+(body?"stalled body":"ignoring HTTP"),async t=>{let cancelled=false;const f=await fixture(t,body?async()=>json(new ReadableStream({pull(){},cancel(){cancelled=true;}})):async()=>new Promise(()=>{}));t.mock.timers.enable({apis:["setTimeout"]});const pending=f.run();await flush(()=>f.calls.length===1);t.mock.timers.tick(12000);const r=await pending;assert.equal(r.error,"provider_timeout");assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.ok(f.state().providers.nvd.active);if(body)assert.ok(cancelled);assert.equal(f.ops.filter(o=>o.op==="cancel").length,1);});
test("RPC acquisition deadline produces no HTTP and no retry",async t=>{const f=await fixture(t,undefined,{reply:()=>new Promise(()=>{})});t.mock.timers.enable({apis:["setTimeout"]});const pending=f.run();await flush(()=>f.ops.length===1);t.mock.timers.tick(2000);assert.equal((await pending).error,"admission_unavailable");assert.equal(f.calls.length,0);assert.equal(f.ops.length,1);});
for(const status of [403,429,500,503])test("HTTP "+status+" has controlled outcomes and existing breaker accounting",async t=>{const f=await fixture(t,async()=>json("PRIVATE_PROVIDER_CANARY",{status})),r=await f.run();assert.equal(r.error,status===403?"provider_forbidden":status===429?"provider_throttled":"provider_unavailable");assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.ops.filter(o=>o.op==="finish").length,1);assert.ok(!JSON.stringify(r).includes("PRIVATE_PROVIDER_CANARY"));assert.equal(f.state().providers.nvd.until,status===403?Number.MAX_SAFE_INTEGER:status===429?NOW+900000:NOW+60000);});
test("429 Retry-After uses unchanged bounded recovery value",async t=>{const f=await fixture(t,async()=>json("",{status:429,headers:{"Retry-After":"120"}}));await f.run();assert.equal(f.state().providers.nvd.until,NOW+120000);});
for(const http of [async()=>json("",{status:302}),async()=>({status:200,redirected:true,headers:new Headers()}),async()=>({status:200,url:"https://evil.invalid/",headers:new Headers()})])test("redirect rejected without followup or retry "+http.toString(),async t=>{const f=await fixture(t,http);assert.equal((await f.run()).error,"redirect_rejected");assert.equal(f.calls.length,1);});
for(const headers of [{"Content-Type":"text/html"},{"Content-Encoding":"gzip"},{"Content-Encoding":"br"},{"Content-Length":"262145"},{"Content-Length":"bad"},{"Content-Length":"1"}])test("strict body/header compatibility "+JSON.stringify(headers),async t=>{const f=await fixture(t,async()=>json(page(),{headers})),r=await f.run();assert.equal(r.error,headers["Content-Length"]==="262145"?"response_too_large":"invalid_response");assert.equal(f.calls.length,1);});
test("wire/body exact 256 KiB is accepted; larger stream is cancelled",async t=>{const raw=JSON.stringify(page()),body=raw+" ".repeat(262144-raw.length),f=await fixture(t,async()=>json(body));assert.equal((await f.run()).status,"available");let cancelled=false;const large=await fixture(t,async()=>json(new ReadableStream({start(c){c.enqueue(new Uint8Array(262145));},cancel(){cancelled=true;}})));assert.equal((await large.run()).error,"response_too_large");assert.ok(cancelled);});
test("stream chunk count bound prevents endless empty chunks",async t=>{let cancelled=false;const f=await fixture(t,async()=>json(new ReadableStream({pull(c){c.enqueue(new Uint8Array());},cancel(){cancelled=true;}})));assert.equal((await f.run()).error,"response_too_large");assert.ok(cancelled);});
for(const body of ["not JSON",'{"format":"NVD_CVE","format":"NVD_CVE"}',new Uint8Array([255])])test("malformed JSON/UTF-8 is unavailable, never a negative",async t=>{const f=await fixture(t,async()=>body instanceof Uint8Array?new Response(body,{headers:{"Content-Type":"application/json"}}):json(body));assert.equal((await f.run()).error,"invalid_response");});
test("interrupted body is unavailable and never retried",async t=>{const f=await fixture(t,async()=>json(new ReadableStream({start(c){c.enqueue(new TextEncoder().encode('{"partial":'));c.error(Error("PRIVATE_BODY_CANARY"));}}))),r=await f.run();assert.equal(r.error,"provider_unavailable");assert.equal(r.accounting,"completed");assert.equal(f.calls.length,1);assert.ok(!JSON.stringify(r).includes("PRIVATE_BODY_CANARY"));});
test("empty, partial, empty partial and five-record pages are bounded provider coverage only",async t=>{for(const [rows,total,status]of [[[],0,"empty"],[[cve()],50,"partial"],[[],50,"partial"],[Array.from({length:5},(_,i)=>cve({id:`CVE-1999-${1234+i}`})),5,"available"]]){const f=await fixture(t,async()=>json(page(rows,total),{headers:{Link:'<https://evil.invalid/>; rel="next"'}})),r=await f.run();assert.equal(r.status,status);assert.equal(r.records.length,rows.length);assert.equal(r.pagination.total_provider_results,total);assert.equal(f.calls.length,1);assert.equal(r.applicable_vulnerability_count,undefined);}});
for(const change of [{startIndex:10},{startIndex:-1},{resultsPerPage:2},{totalResults:0},{totalResults:1.5},{format:"NVD_CPE"},{version:"1.0"},{unexpected:true}])test("inconsistent or unsupported pagination "+JSON.stringify(change),async t=>{const f=await fixture(t,async()=>json({...page(),...change}));assert.equal((await f.run()).error,"invalid_response");assert.equal(f.calls.length,1);});
test("duplicate CVEs and more than five records reject",async t=>{for(const rows of [[cve(),cve()],Array.from({length:6},(_,i)=>cve({id:`CVE-1999-${1234+i}`}))]){const f=await fixture(t,async()=>json(page(rows)));assert.equal((await f.run()).error,"invalid_response");}});
test("optional metadata absence remains unknown rather than invalid/safe",async t=>{const minimal=cve();for(const key of ["descriptions","vulnStatus","configurations"])delete minimal.cve[key];const f=await fixture(t,async()=>json(page([minimal]))),r=await f.run();assert.equal(r.status,"available");assert.equal(r.records[0].description,null);assert.equal(r.records[0].status,null);assert.deepEqual(r.records[0].metrics_evidence,{});assert.equal(r.records[0].applicability,"unknown");});
test("metrics, vectors, ranges, references and provenance remain separate untrusted evidence",async t=>{const metrics={cvssMetricV31:[{source:"synthetic@example.invalid",type:"Primary",cvssData:{version:"3.1",baseScore:9.8,vectorString:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},configurations=[{nodes:[node({cpeMatch:[{criteria:CPE,vulnerable:true,versionStartIncluding:"1",versionEndExcluding:"4"}]})]}],references=[{url:"javascript:CANARY",source:"untrusted"},{url:"https://example.invalid/advisory",tags:["Vendor Advisory"]}];const f=await fixture(t,async()=>json(page([cve({metrics,configurations,references})]))),r=(await f.run()).records[0];assert.deepEqual(r.metrics_evidence,metrics);assert.deepEqual(r.configurations,configurations);assert.deepEqual(r.references_evidence,references);assert.deepEqual(r.references,[{url:"https://example.invalid/advisory"}]);assert.ok(r.description.includes("<img"));assert.equal(r.applicability,"unknown");assert.equal(r.cvss,null);assert.equal(r.retrieved_at,new Date(NOW).toISOString());assert.equal(r.source_url,"https://nvd.nist.gov/vuln/detail/CVE-1999-1234");});
for(const configurations of [[{nodes:[node({operator:"AND"})]}],[{operator:"AND",nodes:[node()]}],[{nodes:[node(),node()]}],[{nodes:[node({negate:true})]}],[{nodes:[node({children:[{operator:"OR"}]})]}],[{nodes:[node({cpeMatch:[{criteria:CPE,vulnerable:false}]})]}],[{nodes:[node({cpeMatch:[{criteria:CPE.replace("3.0.0","*"),vulnerable:true,versionStartIncluding:"1"}]})]}]])test("conditional/context/unsupported configurations are never flattened "+JSON.stringify(configurations),async t=>{const f=await fixture(t,async()=>json(page([cve({configurations})]))),r=(await f.run()).records[0];assert.deepEqual(r.configurations,configurations);assert.equal(r.applicability,"unknown");assert.equal(r.association,"provider_cpe_association");});
test("rejected/withdrawn history is retained without positive applicability",async t=>{const f=await fixture(t,async()=>json(page([cve({vulnStatus:"Rejected"})]))),r=(await f.run()).records[0];assert.equal(r.status,"Rejected");assert.equal(r.applicability,"unknown");});
test("valid evidence never activates production routes or upload graph",async t=>{const f=await fixture(t);const r=await worker.fetch(new Request("https://research.example.invalid/v1/vulnerabilities/cpe",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:JSON.stringify({schema_version:1,action:"cpe",confirmed:true,targets:[{cpe:CPE,selection_token:f.input.selection_token}]})}),f.env);assert.equal((await r.json()).status,"unavailable");assert.equal(f.calls.length,0);assert.equal(network,0);for(const name of ["backend/cloudflare/worker.mjs","tools/cloudflare_deployment.py","index.html"])assert.doesNotMatch(fs.readFileSync(name,"utf8"),/nvd_cve_transport|nvd_page_transport|SYNTHETIC_HISTORICAL_CVE/);for(const name of fs.readdirSync("assets/js"))assert.doesNotMatch(fs.readFileSync("assets/js/"+name,"utf8"),/SYNTHETIC_HISTORICAL_CVE|nvd_cve_transport/);});
test("only CVE responses use approved depth 12; other defaults and node ceilings stay fixed",async t=>{const raw=JSON.stringify(page());assert.throws(()=>strictJSON(raw,262144),e=>e.code==="complexity_limit");assert.equal(normalizeNVD(raw,"cve").records.length,1);const f=await fixture(t,async()=>json(page([cve({configurations:[{nodes:[node({children:[node({children:[node()]})]})]}]})])));assert.equal((await f.run()).error,"invalid_response");const excessive=await fixture(t,async()=>json(page([cve({metrics:{opaque:Array.from({length:21},()=>Array(200).fill(0))}})])));assert.equal((await excessive.run()).error,"invalid_response");});
test("full concrete/ANY/NA qualifiers are queried byte-for-byte from authenticated claims",async t=>{const f=await fixture(t),cpe=CPE.replace(":*:*:*:*:*:*:*",":sp1:enterprise:-:pro:linux:x64:*");f.input.cpe=cpe;f.input.selection_token=await mint(cpe);assert.equal((await f.run()).status,"available");assert.equal(new URL(f.calls[0].url).searchParams.get("cpeName"),cpe);});
test("concurrent synthetic lookups spend one active provider reservation",async t=>{let release;const f=await fixture(t,async()=>new Promise(r=>{release=()=>r(json());})),first=f.run();await flush(()=>f.calls.length===1);const second=await f.run();assert.equal(second.error,"admission_unavailable");release();assert.equal((await first).status,"available");assert.equal(f.calls.length,1);assert.equal(f.state().used,1);});
test("malformed reservation acknowledgement suppresses HTTP and retains accounting",async t=>{const f=await fixture(t,undefined,{reply:async(op,serve)=>{const response=await serve();return op.op==="reserve"?json({schema_version:1,status:"admission_only",result:{ticket:"f".repeat(32),expires:NOW+90000}}):response;}});assert.equal((await f.run()).error,"admission_unavailable");assert.equal(f.calls.length,0);assert.equal(f.state().used,1);assert.ok(f.state().providers.nvd.active);});
test("expired closure safely abandons session and suppresses even validated results",async t=>{const f=await fixture(t,undefined,{reply:async(op,serve)=>{const response=await serve();if(op.op==="finish")time+=90000;return response;}}),r=await f.run();assert.equal(r.error,"session_unavailable");assert.deepEqual(r.records,[]);assert.equal(f.ops.filter(op=>op.op==="cancel").length,0);assert.equal(f.state().used,1);});
test("body processing checks the deadline even when a cooperative timer has not fired",async t=>{let elapsed=0;const f=await fixture(t,async()=>json(new ReadableStream({start(c){c.enqueue(new TextEncoder().encode(JSON.stringify(page())));},pull(c){elapsed=12000;c.close();}})));t.mock.method(performance,"now",()=>elapsed);const r=await f.run();assert.equal(r.error,"provider_timeout");assert.equal(f.calls.length,1);assert.equal(f.state().used,1);});
test("known optional CISA metadata does not fabricate independent KEV or scores",async t=>{const f=await fixture(t,async()=>json(page([cve({cisaExploitAdd:"2020-01-01",cisaRequiredAction:"Untrusted source metadata",cisaActionDue:"2020-02-01",cisaVulnerabilityName:"Synthetic",metrics:{cvssMetricV40:[]}})]))),r=await f.run();assert.equal(r.status,"available");assert.equal(r.records[0].kev,null);assert.equal(r.records[0].cvss,null);});

test("strict normalization still rejects both leaf errors, private history releases companions",async t=>{
    for(const invalid of [{affected:[{source:"test",affectedData:[{repo:"not a URI"}]}]},
        {descriptions:[{lang:"en",value:"bad\u202evalue"}]}]){
        const rows=[cve(),cve({id:"CVE-1999-1235",...invalid})];
        const f=await fixture(t,async()=>json(page(rows))),result=await f.run();
        assert.throws(()=>normalizeNVD(JSON.stringify(page(rows)),"cve"));
        assert.equal(result.error,null);assert.equal(result.records.length,1);
        assert.equal(result.record_validation.locally_rejected,1);
        completed(f,"local_rejection");
    }
});

function completed(f,outcome){
    assert.deepEqual(f.events,["begin","reserve","HTTP","finish","cancel"]);
    assert.equal(f.calls.length,1);
    const s=f.state(),p=s.providers.nvd;
    assert.equal(s.used,1);assert.equal(p.used,1);assert.equal(p.next,NOW+6100);
    assert.equal(p.active,null);assert.deepEqual(s.leases,[]);
    const protectedPage=["local_capacity","local_unusable"].includes(outcome);
    assert.equal(p.until,protectedPage?NOW+90000:outcome==="failure"?NOW+60000:0);
    assert.equal(f.ops.find(op=>op.op==="finish").outcome,outcome);
}
function suppressed(r){
    assert.equal(r.status,"unavailable");assert.equal(r.coverage,"unknown");
    assert.deepEqual(r.records,[]);
    for(const key of ["record_validation","pagination","limitations","limit"])assert.ok(!Object.hasOwn(r,key));
    assert.ok(!JSON.stringify(r).includes("SECRET"));
}
const invalidRepo={affected:[{source:"synthetic",affectedData:[{repo:"relative SECRET"},{repo:"relative"}]}]};
const badDescription={descriptions:[{lang:"en",value:"\u202eSECRET"}]};
const mixed=()=>page([cve(),cve({id:"CVE-1999-1235",...invalidRepo})]);
for(const [pattern,total] of [["ggggg",5],["gg",2],["",0],["",1],["grggg",5],["ggdgg",5],
    ["gbggg",5],["grgbd",9],["rrb",3],["db",7]]){
    test("private counters and ordering "+pattern+" total "+total,async t=>{
        const rows=Array.from(pattern,(kind,i)=>cve({id:"CVE-1999-"+(1234+i),
            ...("rb".includes(kind)?invalidRepo:{}),...("db".includes(kind)?badDescription:{})}));
        const f=await fixture(t,async()=>json(page(rows,total))),r=await f.run();
        const accepted=rows.filter((_,i)=>pattern[i]==="g").map(v=>v.cve.id);
        const rejected=rows.length-accepted.length,all=rejected>0&&!accepted.length;
        const limitations=[];
        if(total>rows.length)limitations.push("provider_pagination");
        if(rejected)limitations.push("local_record_validation");
        completed(f,all?"local_unusable":rejected?"local_rejection":"ok");
        assert.equal(r.status,all?"unavailable":limitations.length?"partial":rows.length?"available":"empty");
        assert.equal(r.coverage,all?"unknown":limitations.length?"partial":"bounded_provider_page");
        assert.equal(r.error,all?"no_usable_records":null);
        assert.deepEqual(r.limitations,limitations);
        assert.deepEqual(r.pagination,{start_index:0,returned:rows.length,total_provider_results:total});
        assert.deepEqual(r.record_validation,{accepted:accepted.length,locally_rejected:rejected,reasons:{
            affected_repo_uri_invalid:(pattern.match(/[rb]/g)??[]).length,
            description_unicode_policy:(pattern.match(/[db]/g)??[]).length}});
        assert.deepEqual(r.records.map(x=>x.id),accepted);
        assert.ok(r.records.every(x=>x.applicability==="source_criterion_match"));
        assert.ok(!JSON.stringify(r).includes("SECRET"));
        for(const row of rows)if(!accepted.includes(row.cve.id))assert.ok(!JSON.stringify(r).includes(row.cve.id));
    });
}
for(const [label,edit] of Object.entries({
    duplicate:rows=>{rows[1].cve.id=rows[0].cve.id;},
    attribution:rows=>{rows[1].cve.references=[{source:null}];},
    later:rows=>rows.push(cve({id:"CVE-1999-1240",metrics:{ssvcV203:[{}]}})),
    status:rows=>{
        const groups=Array.from({length:4},()=>({source:"test",affectedData:Array.from({length:250},()=>({repo:"relative"}))}));
        groups.at(-1).affectedData.at(-1).defaultStatus="bad";rows[1].cve.affected=groups;
    }
}))test("fatal precedence in historical transport: "+label,async t=>{
    const rows=mixed().vulnerabilities;edit(rows);
    const f=await fixture(t,async()=>json(page(rows)));
    suppressed(await f.run());completed(f,"failure");
});

const countNodes=v=>1+(v&&typeof v==="object"?Object.values(v).reduce((n,x)=>n+countNodes(x),0):0);
function capacityBody(kind,over){
    const input=page(),c=input.vulnerabilities[0].cve;
    if(kind==="bytes")return JSON.stringify(input).padEnd(262144+over);
    if(kind==="chunks")return new ReadableStream({start(controller){
        controller.enqueue(new TextEncoder().encode(JSON.stringify(input)));
        for(let i=1;i<1024+over;i++)controller.enqueue(new Uint8Array());
        controller.close();
    }});
    if(kind==="nodes"){
        const groups=Array.from({length:16},()=>[]);
        c.metrics={opaque:groups};
        const add=4096+over-countNodes(input);
        for(let i=0;i<add;i++)groups[i%16].push(0);
        assert.equal(countNodes(input),4096+over);
    }
    // Root depth zero, metrics.opaque starts at depth five.
    if(kind==="depth")c.metrics={opaque:Array.from({length:7+over}).reduce(x=>[x],0)};
    if(kind==="container")c.metrics={opaque:Array(256+over).fill(0)};
    if(kind==="string")c.sourceIdentifier="x".repeat(4096+over);
    return JSON.stringify(input);
}
for(const kind of ["bytes","chunks","depth","nodes","container","string"]){
    test("exact and one above historical "+kind+" limit",async t=>{
        for(const over of [0,1]){
            const body=capacityBody(kind,over);
            if(!["bytes","chunks"].includes(kind)){
                assert.equal(evaluateCvePage(body,NOW).limit,over?kind:undefined);
            }
            const f=await fixture(t,async()=>json(body)),r=await f.run();
            completed(f,over?"local_capacity":"ok");
            if(over){suppressed(r);assert.equal(r.accounting,"completed");}
            else assert.equal(r.status,"available");
        }
    });
}

// A projected HTTP URL is serialized twice. One opaque byte adjusts parity.
function outputBoundary(assessed,over){
    const refs=Array.from({length:130},()=>({url:"https://example.invalid/"}));
    const metrics={pad:""},input=page(Array.from({length:5},(_,i)=>({cve:{
        id:"CVE-1999-"+(1234+i),published:"1999-01-01T00:00:00Z",lastModified:"2020-01-01T00:00:00Z",
        references:refs.slice(i*26,i*26+26),...(i===0?{metrics}:{})
    }})));
    const r=evaluateCvePage(JSON.stringify(input),NOW).result;
    if(assessed)for(const row of r.records)Object.assign(row,assessNvdCve(row,CPE));
    let delta=524288+over-Buffer.byteLength(JSON.stringify(r));
    metrics.pad="x".repeat(delta%2);delta-=metrics.pad.length;
    for(const ref of refs){
        const extra=Math.min(2048-ref.url.length,delta/2);
        ref.url+="x".repeat(extra);delta-=2*extra;
    }
    const raw=JSON.stringify(input);
    assert.equal(delta,0);assert.ok(Buffer.byteLength(raw)<=262144);
    return raw;
}
for(const assessed of [false,true])test("512 KiB exact and +1 at "+(assessed?"assessment":"normalization"),async t=>{
    for(const over of [0,1]){
        const raw=outputBoundary(assessed,over),v=evaluateCvePage(raw,NOW);
        if(!assessed&&over)assert.equal(v.limit,"normalized");
        else{
            const r=v.result;
            if(assessed)for(const row of r.records)Object.assign(row,assessNvdCve(row,CPE));
            assert.equal(Buffer.byteLength(JSON.stringify(r)),524288+over);
        }
        const f=await fixture(t,async()=>json(raw)),r=await f.run();
        // A normalized page at the exact ceiling grows during assessment.
        if(assessed&&!over){assert.equal(r.status,"available");completed(f,"ok");}
        else{suppressed(r);completed(f,"local_capacity");}
    }
});
for(const [name,http] of Object.entries({
    malformed:()=>json('{"bad":}'),
    duplicate:()=>json('{"bad":1,"b\\u0061d":2}'),
    surrogate:()=>json(page([cve({sourceIdentifier:"\ud800"})])),
    invalidUTF8:()=>new Response(new Uint8Array([255]),{headers:{"Content-Type":"application/json"}}),
    declared:()=>json(page(),{headers:{"Content-Length":"262145"}}),
    mismatch:()=>json(page(),{headers:{"Content-Length":"9"}}),
    ambiguous:()=>json(page(),{headers:{"Content-Length":"1,2"}}),
    encoding:()=>json(page(),{headers:{"Content-Encoding":"gzip"}}),
    spoofed:()=>json(new ReadableStream({start(c){c.error(new Failure("complexity_limit",413));}})),
    thrown:()=>{throw Object.assign(Error("SECRET"),{code:"local_rejection",limit:"bytes"});}
}))test("not a local capacity signal: "+name,async t=>{
    const f=await fixture(t,http);suppressed(await f.run());completed(f,"failure");
});
for(const mode of ["throw","deadline","cancel"])test("post-assessment guard "+mode,async t=>{
    const ctrl=new AbortController(),f=await fixture(t,async()=>json(mixed()));
    const original=JSON.stringify;let elapsed=0,hit=0;
    t.mock.method(performance,"now",()=>elapsed);
    t.mock.method(JSON,"stringify",function(value,...rest){
        if(value?.record_validation&&value.records[0]?.association){
            hit++;
            if(mode==="throw")throw new Failure("complexity_limit",413);
            if(mode==="deadline")elapsed=12000;
            if(mode==="cancel")ctrl.abort();
        }
        return original(value,...rest);
    });
    const r=await f.run({},{signal:ctrl.signal});suppressed(r);assert.equal(hit,1);
    if(mode==="throw")completed(f,"failure");
    else{
        assert.equal(r.error,mode==="deadline"?"provider_timeout":"cancelled");
        assert.deepEqual(f.events,["begin","reserve","HTTP","cancel"]);
        assert.equal(f.state().used,1);assert.ok(f.state().providers.nvd.active);
        assert.equal(f.state().providers.nvd.until,0);
    }
});
for(const [stage,mode] of [["begin","lost"],["reserve","lost"],["finish","lost"],["finish","malformed"],
    ["finish","unsupported"],["cancel","unsupported"],["cancel","lost"],["cancel","late"]]){
    test("neutral lifecycle "+stage+" "+mode,async t=>{
        let elapsed=0;t.mock.method(performance,"now",()=>elapsed);
        const f=await fixture(t,async()=>json(mixed()),{reply:async(op,serve)=>{
            if(op.op!==stage)return serve();
            if(mode==="unsupported")return json({}, {status:400});
            const receipt=await serve();
            if(mode==="lost")throw Error("SECRET");
            if(mode==="late"){elapsed=2000;return receipt;}
            return json({schema_version:1,status:"admission_only",result:{released:true,extra:1}});
        }});
        const r=await f.run();suppressed(r);
        const dispatched=stage==="finish"||stage==="cancel";
        assert.equal(f.calls.length,+dispatched);
        assert.equal(f.state().used,stage==="begin"?0:1);
        assert.equal(f.state().providers.nvd.until,0);
        assert.equal(f.ops.filter(x=>x.op==="cancel").length,stage==="begin"?0:1);
        assert.equal(f.ops.filter(x=>x.op==="finish").length,+dispatched);
        if(dispatched){
            assert.equal(f.ops.find(x=>x.op==="finish").outcome,"local_rejection");
            assert.equal(r.accounting,"ambiguous");
        }
        assert.equal(!!f.state().providers.nvd.active,stage==="reserve"||stage==="finish"&&mode==="unsupported");
        assert.equal(f.state().leases.length,stage==="begin"||stage==="reserve"||mode==="unsupported"?1:0);
    });
}
for(const late of ["HTTP","finish"])test("late "+late+" cannot release a mixed page",async t=>{
    let release;
    const delayed=value=>new Promise(resolve=>{release=()=>resolve(value);});
    const f=await fixture(t,async()=>late==="HTTP"?delayed(json(mixed())):json(mixed()),{reply:async(op,serve)=>{
        const result=await serve();
        return op.op==="finish"?delayed(result):result;
    }});
    t.mock.timers.enable({apis:["setTimeout"]});
    const pending=f.run();await flush(()=>!!release);
    t.mock.timers.tick(late==="HTTP"?12000:2000);
    const result=await pending;release();await new Promise(setImmediate);suppressed(result);
    assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.until,0);
    assert.equal(f.ops.filter(o=>o.op==="finish").length,late==="HTTP"?0:1);
    assert.equal(f.state().leases.length,late==="HTTP"?1:0);
});

test("client cannot choose a historical outcome or validation mode",async t=>{
    const f=await fixture(t);
    for(const extra of [{outcome:"local_rejection"},{partial:true},{limit:"depth"}]){
        assert.equal((await f.run(extra)).error,"invalid_request");
        assert.equal((await f.run({},extra)).error,"invalid_request");
    }
    assert.deepEqual(f.events,[]);
    const spoof=await fixture(t,async()=>json({...mixed(),outcome:"local_rejection"}));
    suppressed(await spoof.run());completed(spoof,"failure");
});
test("invalid token after a full array is not a 257th entry",async t=>{
    const raw=capacityBody("container",0).replace("0]}","0,]}");
    assert.notEqual(raw,capacityBody("container",0));
    const f=await fixture(t,async()=>json(raw));
    suppressed(await f.run());completed(f,"failure");
});
for(const stage of ["reserve","cancel"])test("cancellation at committed "+stage+" suppresses every field",async t=>{
    const ctrl=new AbortController();
    const f=await fixture(t,async()=>json(mixed()),{reply:async(op,serve)=>{
        const response=await serve();
        if(stage===op.op)ctrl.abort();
        return response;
    }});
    const r=await f.run({},{signal:ctrl.signal});suppressed(r);
    assert.equal(r.error,"cancelled");assert.equal(f.state().used,1);
    if(stage==="reserve"){
        assert.deepEqual(f.events,["begin","reserve","cancel"]);
        assert.ok(f.state().providers.nvd.active);
    }else completed(f,"local_rejection");
});
test("a capacity rejection requires a confirmed protective receipt too",async t=>{
    const f=await fixture(t,async()=>json(capacityBody("nodes",1)),{reply:async(op,serve)=>{
        const response=await serve();
        if(op.op==="finish")throw new Failure("complexity_limit",413);
        return response;
    }});
    const r=await f.run();suppressed(r);completed(f,"local_capacity");
    assert.equal(r.error,"accounting_unavailable");assert.equal(r.accounting,"ambiguous");
});
test("repeated neutral outcomes remain charged and paced",async t=>{
    const f=await fixture(t,async()=>json(mixed()));
    assert.equal((await f.run()).status,"partial");
    suppressed(await f.run());assert.equal(f.calls.length,1);
    time+=6100;
    assert.equal((await f.run()).status,"partial");
    assert.equal(f.calls.length,2);assert.equal(f.state().used,2);
    assert.equal(f.state().providers.nvd.until,0);assert.deepEqual(f.state().leases,[]);
});

for(const outcome of ["local_capacity","local_unusable"]){
    for(const fault of ["legacy","malformed","lost","close"])test(outcome+" suppresses results on "+fault+" RPC",async t=>{
        const raw=outcome==="local_capacity"?capacityBody("nodes",1):page([cve(invalidRepo)]);
        const f=await fixture(t,async()=>json(raw),{reply:async(op,serve)=>{
            // Phase B allowlist refuses either new finish before committing.
            if(fault==="legacy"&&op.op==="finish")return new Response(null,{status:400});
            const receipt=await serve();
            if(op.op==="finish"&&fault==="malformed")return Response.json({released:false});
            if(op.op===(fault==="close"?"cancel":"finish")&&["lost","close"].includes(fault))throw Error("lost");
            return receipt;
        }});
        suppressed(await f.run());
        assert.deepEqual(f.events,["begin","reserve","HTTP","finish","cancel"]);
        assert.equal(f.ops[2].outcome,outcome);assert.equal(f.state().used,1);
        if(fault==="legacy"){
            assert.equal(f.state().providers.nvd.active.id,f.ops[2].ticket);
            assert.equal(f.state().leases[0].cancelled,true);
        }else completed(f,outcome);
    });
}
test("confirmed integrity errors precede capacity, unseen suffixes stay unknown",async t=>{
    const over=capacityBody("container",1);
    for(const [raw,headers,outcome] of [
        ["x".repeat(262145),{"Content-Length":"123"},"failure"],
        ['{"a":1,"a":2,"tail":'+over+'}',{},"failure"],
        ['{"a":"\\ud800","tail":'+over+'}',{},"failure"],
        [over+"invalid suffix",{},"local_capacity"]
    ]){
        const f=await fixture(t,async()=>json(raw,{headers}));
        suppressed(await f.run());completed(f,outcome);
    }
});
test("transport exceptions cannot assert a local capacity event",async t=>{
    const f=await fixture(t,async()=>{throw Object.assign(Error(),{code:"local_capacity",limit:"bytes"});});
    suppressed(await f.run());completed(f,"failure");
});
test("expired 429 fallback needs a fresh authorized session and reservation",async t=>{
    const f=await fixture(t,async()=>json("",{status:429}));
    suppressed(await f.run());assert.equal(f.state().providers.nvd.until,NOW+900000);
    time+=899999;f.input.selection_token=await mint();
    suppressed(await f.run());assert.equal(f.calls.length,1);
    time++;assert.equal(f.state().used,1);
    suppressed(await f.run());assert.equal(f.calls.length,2);assert.equal(f.state().used,2);
    const reservations=f.ops.filter(op=>op.op==="reserve");
    assert.notEqual(reservations[0].action,reservations.at(-1).action);
    assert.notEqual(reservations[0].ticket,reservations.at(-1).ticket);
});
