// Full private flow with real crypto/normalization/transport/Admission logic.
// Only provider HTTP and the DO binding/storage surface are synthetic.
import {test} from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {DatabaseSync} from "node:sqlite";
import {createPrivateResearch} from "../backend/cloudflare/private_research.mjs";
import {createSelectionEvidence} from "../backend/cloudflare/selection_evidence.mjs";
import {GlobalAdmission} from "../backend/cloudflare/admission.mjs";
import {Failure} from "../backend/cloudflare/validation.mjs";
import worker,{ORIGIN} from "../backend/cloudflare/worker.mjs";

const NOW=Date.parse("2026-12-10T00:00:00Z")+137;let time=NOW;Date.now=()=>time;
let network=0;globalThis.fetch=()=>{network++;throw Error("NETWORK_FORBIDDEN");};
const KEY=new Uint8Array(32).fill(25),CPE="cpe:2.3:a:fictional:server:1.0:*:*:*:*:*:*:*",ID="abcdef01-abcd-abcd-abcd-abcdef012345";
const query={schema_version:1,action:"discover",vendor:"fictional",product:"server",version:"1.0"};
const product=(cpe=CPE,id=ID,deprecated=false)=>({cpe:{cpeName:cpe,cpeNameId:id,deprecated,created:"2020-01-01T00:00:00Z",lastModified:"2026-01-01T00:00:00Z",titles:[{lang:"en",title:"SYNTHETIC_PRIVATE_RESEARCH <img src=x onerror=CANARY>"}]}});
const cpes=(rows=[product()],total=rows.length)=>({resultsPerPage:rows.length,startIndex:0,totalResults:total,format:"NVD_CPE",version:"2.0",timestamp:new Date(time).toISOString(),products:rows});
const cves=()=>({resultsPerPage:1,startIndex:0,totalResults:1,format:"NVD_CVE",version:"2.0",timestamp:new Date(time).toISOString(),vulnerabilities:[{cve:{id:"CVE-1999-1234",published:"1999-01-01T00:00:00Z",lastModified:"2020-01-01T00:00:00Z",vulnStatus:"Analyzed",descriptions:[{lang:"en",value:"Synthetic historical CVE"}],configurations:[{operator:"AND",nodes:[{operator:"OR",cpeMatch:[{criteria:CPE,vulnerable:true}]}]}]}}]});
const response=(body,status=200)=>new Response(typeof body==="string"||body instanceof ReadableStream?body:JSON.stringify(body),{status,headers:{"Content-Type":"application/json"}});
async function fixture(t,{http,reply,seed,flags={},rows,total}={}){
    time=NOW;t.after(()=>{time=NOW;});const db=new DatabaseSync(":memory:");t.after(()=>db.close());
    const storage={sql:{exec(sql,...args){const result=db.prepare(sql).all(...args);return{toArray:()=>result};}},transactionSync(fn){db.exec("BEGIN IMMEDIATE");try{const result=fn();db.exec("COMMIT");return result;}catch(e){db.exec("ROLLBACK");throw e;}}};
    const server=new GlobalAdmission({storage},{});assert.equal(server.ready,true);if(seed){const s=server.gate.load();seed(s);db.prepare("UPDATE admission_state SET value=? WHERE id=1").run(JSON.stringify(s));}
    const ops=[],calls=[],events=[],names=[];
    const env={EMERGENCY_STOP:false,NVD_ENABLED:true,...flags,ADMISSION:{idFromName(name){names.push(name);assert.equal(name,"global-admission-v1");return 1;},get(id){assert.equal(id,1);return{async fetch(req){const op=await req.clone().json();ops.push(op);events.push(op.op);return reply?reply(op,()=>server.fetch(req)):server.fetch(req);}};}}};
    const transport=async(url,options)=>{assert.ok(server.gate.load().providers.nvd.active);calls.push({url,options});events.push(new URL(url).pathname.includes("/cpes/")?"CPE":"CVE");return http?http(url,options):response(new URL(url).pathname.includes("/cpes/")?cpes(rows,total):cves());};
    const config={secret:KEY,clock:()=>time,env,transport},api=await createPrivateResearch(config);
    return{api,config,ops,calls,events,names,state:()=>server.gate.load(),discover:(q=query,o={})=>api.discover(q,o),research:(r,o={})=>api.research({cpe:r.cpe,candidate_id:r.id,selection_token:r.selection_token,confirmed:true},o)};
}
const flush=async predicate=>{for(let i=0;i<2000&&!predicate();i++)await new Promise(setImmediate);assert.ok(predicate());};

test("complete stateless flow closes discovery before issuing and uses independent historical session",async t=>{
    const f=await fixture(t),d=await f.discover();assert.equal(d.status,"available");assert.equal(d.records.length,1);assert.equal(f.state().leases.length,0);assert.equal(f.state().used,1);assert.deepEqual(f.events,["begin","reserve","CPE","finish","cancel"]);const r=d.records[0];assert.equal(r.user_confirmed,false);assert.equal(r.evidence_status,"eligible");assert.equal(typeof r.selection_token,"string");assert.equal(d.context,undefined);assert.equal(f.api.issue,undefined);assert.equal(d.evidence_kind,"dictionary_identity_not_user_confirmation");
    const verifier=await createSelectionEvidence({secret:KEY,clock:()=>time}),claims=await verifier.verify(r.selection_token,{cpe:r.cpe,candidate_id:r.id});assert.equal(claims.cpe,CPE);assert.equal(claims.retrieved_at,r.retrieved_at);assert.equal(claims.exp-claims.iat,300);
    time+=6100;const history=await f.research(r);assert.equal(history.status,"available");assert.equal(history.records[0].published,"1999-01-01T00:00:00.000Z");assert.equal(history.records[0].applicability,"unknown");assert.equal(history.records[0].association,"provider_cpe_association");assert.equal(f.state().used,2);assert.equal(f.state().leases.length,0);assert.notEqual(f.ops[0].id,f.ops[4].id);assert.equal(new URL(f.calls[1].url).searchParams.get("cpeName"),CPE);assert.deepEqual(f.events,["begin","reserve","CPE","finish","cancel","begin","reserve","CVE","finish","cancel"]);
});
for(const extra of [{transport:()=>{}},{admission:{}},{env:{}},{validated:true},{accounted:true},{context:{}},{records:[product()]},{url:"https://evil.invalid"}])test("request cannot select dependencies or fabricate discovery "+Object.keys(extra)[0],async t=>{const f=await fixture(t);assert.equal((await f.discover({...query,...extra})).error,"invalid_request");assert.equal(f.ops.length,0);assert.equal(f.calls.length,0);});
test("low-level evidence seam rejects per-invocation dependencies and verifier-only discovery",async t=>{const f=await fixture(t),e=await createSelectionEvidence(f.config);await assert.rejects(e.discover(query,{transport:f.config.transport,admission:{}}),x=>x.code==="invalid_request");const verifyOnly=await createSelectionEvidence({secret:KEY});await assert.rejects(verifyOnly.discover(query),x=>x.code==="discovery_unavailable");assert.equal(f.calls.length,0);assert.equal(f.ops.length,0);});
for(const options of [{transport:()=>{}},{admission:{}},{signal:{}},{closed:true}])test("method options cannot substitute trust "+Object.keys(options)[0],async t=>{const f=await fixture(t);assert.equal((await f.discover(query,options)).error,"invalid_request");assert.equal(f.calls.length,0);assert.equal(f.ops.length,0);});
for(const flags of [{EMERGENCY_STOP:true},{NVD_ENABLED:false},{EMERGENCY_STOP:undefined}])test("construction-time disabled service never admits "+JSON.stringify(flags),async t=>{const f=await fixture(t,{flags});assert.equal((await f.discover()).error,"provider_disabled");assert.equal(f.ops.length,0);});
test("malformed construction fails closed without disclosure",async()=>{for(const c of [{},{secret:KEY,env:{},transport:globalThis.fetch},{secret:KEY,env:{},transport:globalThis.fetch,verify:()=>true}])await assert.rejects(createPrivateResearch(c),e=>e.code==="research_config_unavailable"&&e.message===e.code&&!e.cause);});
test("deprecated/unresolved/mismatched candidates have no evidence; eligible qualifiers retain provenance",async t=>{const qualified=CPE.replace(":*:*:*:*:*:*:*",":sp1:enterprise:-:pro:linux:x64:*"),rows=[product(qualified),product(CPE.replace("fictional","legacy"),"00000000-0000-0000-0000-000000000002",true),product(CPE.replace("1.0","*"),"00000000-0000-0000-0000-000000000003"),product(CPE.replace("1.0","2.0"),"00000000-0000-0000-0000-000000000004")],f=await fixture(t,{rows,total:8}),d=await f.discover();assert.equal(d.status,"partial");assert.equal(d.coverage,"partial");assert.deepEqual(d.records.map(r=>r.evidence_status),["eligible","deprecated","unresolved","version_mismatch"]);assert.ok(d.records.slice(1).every(r=>r.selection_token===null));assert.equal(d.records[0].cpe,qualified);assert.equal(d.records[0].id,ID);assert.equal(d.records[0].created,"2020-01-01T00:00:00.000Z");assert.equal(d.records[0].title,rows[0].cpe.titles[0].title);time+=6100;assert.equal((await f.research(d.records[0])).status,"available");});
test("valid empty and partial empty discovery close sessions without evidence",async t=>{for(const total of [0,10]){const f=await fixture(t,{rows:[],total}),r=await f.discover();assert.equal(r.status,total?"partial":"empty");assert.deepEqual(r.records,[]);assert.equal(f.state().leases.length,0);assert.equal(f.state().used,1);}});
test("research requires literal explicit confirmation and genuine evidence",async t=>{const f=await fixture(t),d=await f.discover(),r=d.records[0];for(const input of [{cpe:r.cpe,candidate_id:r.id,selection_token:r.selection_token,confirmed:false},{cpe:r.cpe,candidate_id:r.id,selection_token:r.selection_token,confirmed:"true"},{candidate:r,confirmed:true},{...r,confirmed:true},{cpe:CPE,candidate_id:ID,selection_token:"acknowledged",confirmed:true}]){const result=await f.api.research(input);assert.equal(result.status,"unavailable");}assert.equal(f.calls.length,1);assert.equal(f.ops.length,4);});
test("cross-context candidate and mutation substitution cannot change authenticated identity",async t=>{const first=await fixture(t),d=await first.discover(),r=d.records[0],second=await fixture(t,{rows:[product(CPE.replace("fictional","other"),"00000000-0000-0000-0000-000000000002")]}),other=(await second.discover()).records[0];time+=6100;assert.equal((await first.research({...other,selection_token:r.selection_token})).error,"invalid_evidence");assert.equal((await first.research({...r,cpe:CPE.replace("1.0","9")})).error,"invalid_evidence");assert.equal(first.calls.length,1);assert.equal(second.calls.length,1);assert.equal((await first.research(r)).status,"available");});
for(const stage of ["begin","reserve","finish","cancel"])for(const afterExecution of [false,true])test(`discovery ${stage} failure ambiguous=${afterExecution} never exposes candidates/evidence`,async t=>{const f=await fixture(t,{reply:async(op,serve)=>{if(op.op!==stage)return serve();if(afterExecution)await serve();throw Error("PRIVATE_RPC_CANARY");}}),r=await f.discover();assert.equal(r.status,"unavailable");assert.deepEqual(r.records,[]);assert.equal(r.context,undefined);assert.equal(f.calls.length,["finish","cancel"].includes(stage)?1:0);assert.equal(f.ops.filter(o=>o.op===stage).length,1);assert.equal(f.state().used,stage==="begin"||stage==="reserve"&&!afterExecution?0:1);assert.ok(!JSON.stringify(r).includes("PRIVATE_RPC_CANARY"));});
test("no context or native signing exists while required close is unresolved",async t=>{let release;const f=await fixture(t,{reply:async(op,serve)=>op.op==="cancel"?new Promise(resolve=>{release=async()=>resolve(await serve());}):serve()});let signs=0;const original=crypto.subtle.sign.bind(crypto.subtle);t.mock.method(crypto.subtle,"sign",(...args)=>{signs++;return original(...args);});let exposed=false;const pending=f.discover().then(r=>{exposed=true;return r;});await flush(()=>!!release);assert.equal(signs,0);assert.equal(exposed,false);await release();const d=await pending;assert.equal(d.status,"available");assert.equal(signs,1);assert.equal(f.state().leases.length,0);});
for(const body of ["invalid",{...cpes(),products:[product(),product()]}])test("invalid provider response suppresses discovery after accounting "+typeof body,async t=>{const f=await fixture(t,{http:async()=>response(body)}),r=await f.discover();assert.equal(r.error,"invalid_response");assert.deepEqual(r.records,[]);assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.until,NOW+60000);assert.equal(f.ops.filter(o=>o.op==="cancel").length,1);});
test("provider failure has controlled outcome and unchanged breaker",async t=>{const f=await fixture(t,{http:async()=>response("PRIVATE_PROVIDER_CANARY",503)}),r=await f.discover();assert.equal(r.error,"provider_unavailable");assert.deepEqual(r.records,[]);assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.until,NOW+60000);});
test("malformed provenance cannot create context even after successful HTTP accounting",async t=>{const row=product();row.cpe.created="2026-03-01T00:00:00Z";const f=await fixture(t,{rows:[row]}),r=await f.discover();assert.equal(r.error,"discovery_unavailable");assert.deepEqual(r.records,[]);assert.equal(f.ops.filter(o=>o.op==="cancel").length,1);assert.equal(f.state().used,1);});
test("cancellation during body cancels once and retains charged uncertain ticket",async t=>{const c=new AbortController();let cancelled=false;const f=await fixture(t,{http:async()=>response(new ReadableStream({pull(){c.abort();},cancel(){cancelled=true;}}))}),r=await f.discover(query,{signal:c.signal});assert.equal(r.error,"cancelled");assert.deepEqual(r.records,[]);assert.ok(cancelled);assert.equal(f.state().used,1);assert.ok(f.state().providers.nvd.active);assert.equal(f.ops.filter(o=>o.op==="cancel").length,1);assert.equal(f.ops.filter(o=>o.op==="finish").length,0);});
test("late provider response after cancellation cannot expose a context",async t=>{let resolve;const c=new AbortController(),f=await fixture(t,{http:async()=>new Promise(r=>{resolve=r;})}),pending=f.discover(query,{signal:c.signal});await flush(()=>!!resolve);c.abort();assert.equal((await pending).error,"cancelled");resolve(response(cpes()));await new Promise(setImmediate);assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.ops.filter(o=>o.op==="cancel").length,1);});
test("pre-abort performs no RPC; expired lease suppresses validated candidates",async t=>{const f=await fixture(t),c=new AbortController();c.abort();assert.equal((await f.discover(query,{signal:c.signal})).error,"cancelled");assert.equal(f.ops.length,0);const expired=await fixture(t,{reply:async(op,serve)=>{const r=await serve();if(op.op==="finish")time+=90000;return r;}});assert.equal((await expired.discover()).error,"session_unavailable");assert.equal(expired.state().used,1);assert.equal(expired.ops.filter(o=>o.op==="cancel").length,0);});
test("enablement snapshots and shared budgets/pacing apply across independent phases",async t=>{const f=await fixture(t),r=(await f.discover()).records[0];f.config.env.NVD_ENABLED=false;assert.equal((await f.research(r)).error,"admission_unavailable");assert.equal(f.state().leases.length,0);time+=6100;assert.equal((await f.research(r)).status,"available");assert.equal(f.state().used,2);time+=6100;assert.equal((await f.research(r)).status,"available");assert.equal(f.state().used,3);assert.equal(f.calls.length,3);});
for(const seed of [s=>{s.used=1000;s.providers.nvd.used=1000;},s=>{s.providers.nvd.until=Number.MAX_SAFE_INTEGER;}])test("shared quota/breaker blocks discovery before HTTP",async t=>{const f=await fixture(t,{seed});assert.equal((await f.discover()).error,"admission_unavailable");assert.equal(f.calls.length,0);});
test("synthetic concurrent discovery permits one active provider request",async t=>{let release;const f=await fixture(t,{http:async()=>new Promise(r=>{release=()=>r(response(cpes()));})}),a=f.discover();await flush(()=>!!release);assert.equal((await f.discover()).error,"admission_unavailable");release();assert.equal((await a).status,"available");assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.state().leases.length,0);});
test("expired evidence before historical dispatch creates no new session",async t=>{const f=await fixture(t),r=(await f.discover()).records[0];time+=301000;assert.equal((await f.research(r)).error,"invalid_evidence");assert.equal(f.calls.length,1);assert.equal(f.ops.length,4);});
test("signing failure after close suppresses all discovery data and does not reopen admission",async t=>{const f=await fixture(t);t.mock.method(crypto.subtle,"sign",()=>{throw Error("PRIVATE_KEY_CANARY");});const r=await f.discover();assert.equal(r.error,"selection_evidence_unavailable");assert.deepEqual(r.records,[]);assert.equal(f.state().leases.length,0);assert.equal(f.ops.length,4);assert.ok(!JSON.stringify(r).includes("PRIVATE_KEY_CANARY"));});
test("cancellation while signing suppresses late evidence without an open lease",async t=>{const f=await fixture(t),c=new AbortController(),original=crypto.subtle.sign.bind(crypto.subtle);t.mock.method(crypto.subtle,"sign",async(...args)=>{assert.equal(f.state().leases.length,0);c.abort();return original(...args);});assert.equal((await f.discover(query,{signal:c.signal})).error,"cancelled");assert.equal(f.state().leases.length,0);assert.equal(f.ops.length,4);});
test("production remains disconnected and synthetic intelligence is confined to tests",async t=>{const f=await fixture(t),r=await worker.fetch(new Request("https://research.example.invalid/v1/products/discover",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:JSON.stringify(query)}),f.config.env);assert.equal((await r.json()).status,"unavailable");assert.equal(f.calls.length,0);assert.equal(network,0);for(const name of ["backend/cloudflare/worker.mjs","tools/cloudflare_deployment.py","index.html"])assert.doesNotMatch(fs.readFileSync(name,"utf8"),/private_research|SYNTHETIC_PRIVATE_RESEARCH/);for(const name of fs.readdirSync("assets/js"))assert.doesNotMatch(fs.readFileSync("assets/js/"+name,"utf8"),/private_research|SYNTHETIC_PRIVATE_RESEARCH/);});
test("construction snapshots key and flags consistently across asynchronous component imports",async t=>{const f=await fixture(t),config={...f.config,secret:Buffer.from(KEY),env:{...f.config.env}},original=crypto.subtle.importKey.bind(crypto.subtle);let release,seen=false;t.mock.method(crypto.subtle,"importKey",async(...args)=>{if(!seen){seen=true;await new Promise(r=>{release=r;});}return original(...args);});const pending=createPrivateResearch(config);await flush(()=>!!release);config.secret.fill(99);config.env.NVD_ENABLED=false;release();const api=await pending,d=await api.discover(query);assert.equal(d.status,"available");time+=6100;assert.equal((await api.research({cpe:d.records[0].cpe,candidate_id:d.records[0].id,selection_token:d.records[0].selection_token,confirmed:true})).status,"available");});
test("request/options mutation cannot replace captured query or cancellation",async t=>{const f=await fixture(t),c=new AbortController(),options={signal:c.signal},input={...query},original=crypto.subtle.sign.bind(crypto.subtle);t.mock.method(crypto.subtle,"sign",async(...args)=>{c.abort();options.signal=new AbortController().signal;return original(...args);});const pending=f.discover(input,options);input.product="different";assert.equal((await pending).error,"cancelled");assert.equal(new URL(f.calls[0].url).searchParams.get("keywordSearch"),"fictional server 1.0");});
for(const stage of ["begin","HTTP","cancel"])test("bounded lifecycle timeout at "+stage+" never yields evidence",async t=>{const f=await fixture(t,{http:stage==="HTTP"?async()=>new Promise(()=>{}):undefined,reply:stage!=="HTTP"?async(op,serve)=>op.op===stage?new Promise(()=>{}):serve():undefined});t.mock.timers.enable({apis:["setTimeout"]});const pending=f.discover();await flush(()=>stage==="HTTP"?f.calls.length===1:f.ops.some(op=>op.op===stage));t.mock.timers.tick(stage==="HTTP"?12000:2000);const r=await pending;assert.equal(r.error,stage==="begin"?"admission_unavailable":stage==="HTTP"?"provider_timeout":"session_unavailable");assert.deepEqual(r.records,[]);assert.equal(f.calls.length,stage==="begin"?0:1);assert.equal(f.ops.filter(o=>o.op===stage).length,stage==="HTTP"?0:1);});
test("a new service instance researches evidence without any stored discovery context",async t=>{const f=await fixture(t),r=(await f.discover()).records[0],newInstance=await createPrivateResearch(f.config);assert.equal(f.state().leases.length,0);time+=6100;assert.equal((await newInstance.research({cpe:r.cpe,candidate_id:r.id,selection_token:r.selection_token,confirmed:true})).status,"available");assert.equal(f.state().used,2);});
test("historical expiry during reservation cannot dispatch or refund through the service",async t=>{let phase=0;const f=await fixture(t,{reply:async(op,serve)=>{if(op.op==="begin")phase++;const r=await serve();if(phase===2&&op.op==="reserve")time+=2000;return r;}}),r=(await f.discover()).records[0];time+=299000;assert.equal((await f.research(r)).error,"invalid_evidence");assert.equal(f.calls.length,1);assert.equal(f.state().used,2);assert.ok(f.state().providers.nvd.active);assert.equal(f.ops.filter(o=>o.op==="finish").length,1);});
test("historical ambiguous close is not hidden or retried by service composition",async t=>{let phase=0;const f=await fixture(t,{reply:async(op,serve)=>{if(op.op==="begin")phase++;const r=await serve();if(phase===2&&op.op==="cancel")throw Error("PRIVATE_CLOSE");return r;}}),r=(await f.discover()).records[0];time+=6100;const history=await f.research(r);assert.equal(history.error,"session_unavailable");assert.deepEqual(history.records,[]);assert.equal(f.state().used,2);assert.equal(f.ops.filter(o=>o.op==="cancel").length,2);});
test("five-candidate ceiling rejects; maximum CPE stays visible without evidence",async t=>{const f=await fixture(t,{rows:Array.from({length:6},(_,i)=>product(CPE.replace("fictional","vendor"+i),`00000000-0000-0000-0000-00000000000${i}`))});assert.equal((await f.discover()).error,"invalid_response");const large=`cpe:2.3:a:${"v".repeat(216)}:${"p".repeat(200)}:${"1".repeat(50)}:${"u".repeat(20)}:e:en:s:t:h:o`;assert.equal(large.length,512);const big=await fixture(t,{rows:[product(large)]}),r=await big.discover({...query,version:""});assert.equal(r.error,null);assert.equal(r.records.length,1);assert.equal(r.records[0].cpe,large);assert.equal(r.records[0].selection_token,null);assert.equal(r.records[0].evidence_status,"payload_size_unavailable");assert.equal(big.state().used,1);assert.equal(big.state().leases.length,0);});

const longCpe=(size=509,tag="v")=>`cpe:2.3:a:${tag.repeat(size-296)}:${"p".repeat(200)}:${"1".repeat(50)}:${"u".repeat(20)}:e:en:s:t:h:o`;
const secondId="00000000-0000-0000-0000-000000000002";
for(const reverse of [false,true])test("509-character mixed page preserves usable evidence independent of order "+reverse,async t=>{
    const long=longCpe();assert.equal(long.length,509);const rows=[product(),product(long,secondId)];if(reverse)rows.reverse();
    const f=await fixture(t,{rows}),d=await f.discover({...query,version:""});assert.equal(d.status,"available");assert.equal(d.error,null);assert.deepEqual(d.evidence_limitations,["candidate_payload_size_unavailable"]);
    const ordinary=d.records.find(r=>r.id===ID),large=d.records.find(r=>r.id===secondId);
    assert.equal(large.cpe,long);assert.equal(large.title,rows.find(r=>r.cpe.cpeNameId===secondId).cpe.titles[0].title);assert.equal(large.created,"2020-01-01T00:00:00.000Z");assert.equal(large.modified,"2026-01-01T00:00:00.000Z");assert.equal(large.retrieved_at,new Date(time).toISOString());assert.equal(large.user_confirmed,false);assert.equal(large.selection_token,null);assert.equal(large.evidence_status,"payload_size_unavailable");
    assert.equal(ordinary.evidence_status,"eligible");assert.equal(typeof ordinary.selection_token,"string");
    const verifier=await createSelectionEvidence({secret:KEY,clock:()=>time}),claims=await verifier.verify(ordinary.selection_token,{cpe:CPE,candidate_id:ID});assert.equal(claims.exp-claims.iat,300);
    assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.state().leases.length,0);assert.deepEqual(f.events,["begin","reserve","CPE","finish","cancel"]);
    assert.equal((await f.research(large)).error,"invalid_evidence");assert.equal(f.calls.length,1);assert.equal(f.state().used,1);
    time+=6100;assert.equal((await f.research(ordinary)).status,"available");assert.equal(f.state().used,2);
});
for(const withNormal of [false,true])test("multiple oversized candidates remain visible "+withNormal,async t=>{
    const rows=[product(longCpe(),secondId),product(longCpe(512,"w"),"00000000-0000-0000-0000-000000000003")];if(withNormal)rows.push(product());
    const f=await fixture(t,{rows}),d=await f.discover({...query,version:""});assert.equal(d.error,null);assert.equal(d.records.length,rows.length);assert.equal(d.records.filter(r=>r.selection_token===null).length,2);assert.ok(d.records.slice(0,2).every(r=>r.evidence_status==="payload_size_unavailable"));assert.equal(f.state().used,1);assert.equal(f.state().leases.length,0);assert.equal(f.calls.length,1);
});
for(const forged of [false,true])test("unexpected signing failure never becomes candidate size unavailability "+forged,async t=>{
    const f=await fixture(t,{rows:[product(longCpe(),secondId),product()]});t.mock.method(crypto.subtle,"sign",()=>{throw forged?new Failure("selection_evidence_size_unavailable",422):Error("PRIVATE_CANARY");});
    const d=await f.discover({...query,version:""});assert.equal(d.error,"selection_evidence_unavailable");assert.deepEqual(d.records,[]);assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.state().leases.length,0);
});
test("missing signing configuration cannot degrade to visible unsigned candidates",async t=>{const f=await fixture(t);await assert.rejects(createPrivateResearch({...f.config,secret:new Uint8Array(31)}),e=>e.code==="research_config_unavailable");assert.equal(f.calls.length,0);assert.equal(f.state().used,0);});
for(const stage of ["finish","cancel"])test("oversized candidate cannot hide ambiguous accounting/closure "+stage,async t=>{
    const f=await fixture(t,{rows:[product(longCpe(),secondId),product()],reply:async(op,serve)=>{const response=await serve();if(op.op===stage)throw Error("AMBIGUOUS_SYNTHETIC");return response;}});
    let signed=0;t.mock.method(crypto.subtle,"sign",()=>{signed++;throw Error("SHOULD_NOT_SIGN");});
    const d=await f.discover({...query,version:""});assert.equal(d.error,stage==="finish"?"accounting_unavailable":"session_unavailable");assert.deepEqual(d.records,[]);assert.equal(signed,0);assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.ops.filter(op=>op.op===stage).length,1);
});

for(const oversized of [false,true])test("five-record historical session and resource accounting, oversized="+oversized,async t=>{
    const historical=cves();
    historical.vulnerabilities=Array.from({length:5},(_,i)=>({cve:{...historical.vulnerabilities[0].cve,id:"CVE-1999-"+(1234+i)}}));
    historical.resultsPerPage=5;
    historical.totalResults=8;
    if(oversized)historical.vulnerabilities[4].cve.metrics={opaque:Array.from({length:17},()=>Array(250).fill(0))};
    const f=await fixture(t,{http:async url=>response(new URL(url).pathname.includes("/cpes/")?cpes():historical)});
    const discovery=await f.discover();
    time+=6100;
    const result=await f.research(discovery.records[0]);
    assert.equal(result.records.length,oversized?0:5);
    if(oversized){
        assert.equal(result.error,"invalid_response");
        assert.equal(f.state().providers.nvd.until,time+90000);
        assert.equal(f.ops.filter(op=>op.op==="finish")[1].outcome,"local_capacity");
        assert.equal(result.record_validation,undefined);
    }else{
        assert.equal(result.status,"partial");
        assert.equal(result.pagination.total_provider_results,8);
    }
    assert.equal(f.state().used,2);
    assert.equal(f.state().leases.length,0);
    assert.deepEqual(f.events,["begin","reserve","CPE","finish","cancel","begin","reserve","CVE","finish","cancel"]);
});

for(const all of [false,true])test("private research exposes validated exclusions only after closure, all="+all,async t=>{
    const historical=cves(),bad=structuredClone(historical.vulnerabilities[0]);
    bad.cve.id="CVE-1999-5678";bad.cve.affected=[{source:"test",affectedData:[{repo:"invalid"}]}];
    if(all)historical.vulnerabilities=[];
    historical.resultsPerPage=historical.vulnerabilities.push(bad);
    historical.totalResults=7;
    let close,settled=false;
    const f=await fixture(t,{http:async url=>response(url.includes("/cpes/")?cpes():historical),
        reply:async(op,serve)=>{
            const reply=await serve();
            if(op.op==="cancel"&&time>NOW)return new Promise(resolve=>{close=()=>resolve(reply);});
            return reply;
        }});
    const discovery=await f.discover();time+=6100;
    const pending=f.research(discovery.records[0]).then(r=>{settled=true;return r;});
    await flush(()=>!!close);assert.equal(settled,false);close();
    const result=await pending;
    assert.equal(result.status,all?"unavailable":"partial");
    assert.equal(result.error,all?"no_usable_records":null);
    assert.equal(result.record_validation.locally_rejected,1);
    assert.equal(result.records.length,all?0:1);
    assert.deepEqual(result.limitations,["provider_pagination","local_record_validation"]);
    assert.deepEqual(f.ops.filter(o=>o.op==="finish").map(o=>o.outcome),["ok",all?"local_unusable":"local_rejection"]);
    assert.equal(f.state().used,2);assert.equal(f.state().providers.nvd.until,all?time+90000:0);
    assert.equal(f.calls.length,2);assert.deepEqual(f.state().leases,[]);
});
for(const body of ["x".repeat(262145),JSON.stringify({x:Array(257).fill(0)}),JSON.stringify({x:"a".repeat(4097)})]){
    test("Discovery capacity failures retain ordinary failure accounting "+body.length,async t=>{
        const f=await fixture(t,{http:async()=>response(body)});
        const result=await f.discover();
        assert.equal(result.status,"unavailable");assert.equal(result.record_validation,undefined);
        assert.equal(f.ops.find(o=>o.op==="finish").outcome,"failure");
        assert.equal(f.state().providers.nvd.until,NOW+60000);
        assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.deepEqual(f.state().leases,[]);
    });
}
