// Native in-memory SQLite + mocked DO binding only; no managed-runtime evidence.
import {test} from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import fs from "node:fs";
import {openNvdAdmission} from "../backend/cloudflare/admission_rpc.mjs";
import {GlobalAdmission} from "../backend/cloudflare/admission.mjs";
import {discoverNvdCpe} from "../backend/cloudflare/nvd_cpe_transport.mjs";
import worker,{ORIGIN} from "../backend/cloudflare/worker.mjs";

let network=0;globalThis.fetch=()=>{network++;throw Error("LIVE_NETWORK_FORBIDDEN");};
const query={schema_version:1,action:"discover",vendor:"Synthetic",product:"Server",version:"1.0"};
const product={cpe:{cpeName:"cpe:2.3:a:synthetic:server:1.0:*:*:*:*:*:*:*",cpeNameId:"11111111-1111-4111-8111-111111111111",deprecated:false,created:"2020-01-01T00:00:00",lastModified:"2021-01-01T00:00:00",titles:[{lang:"en",title:"Synthetic RPC integration"}]}};
const provider=()=>new Response(JSON.stringify({resultsPerPage:1,startIndex:0,totalResults:1,format:"NVD_CPE",version:"2.0",timestamp:"2026-01-01T00:00:00",products:[product]}),{headers:{"Content-Type":"application/json"}});
const unavailable=promise=>assert.rejects(promise,e=>e.code==="admission_unavailable"&&e.message==="admission_unavailable");
const flush=async()=>{for(let i=0;i<100;i++)await Promise.resolve();};
function fixture(t,reply=null){
    const db=new DatabaseSync(":memory:");t.after(()=>db.close());
    // Same storage API shim as existing Worker fixtures; no admission rules copied.
    const storage={sql:{exec(sql,...args){const rows=db.prepare(sql).all(...args);return{toArray:()=>rows};}},transactionSync(fn){db.exec("BEGIN IMMEDIATE");try{const r=fn();db.exec("COMMIT");return r;}catch(e){db.exec("ROLLBACK");throw e;}}};
    const server=new GlobalAdmission({storage},{}),names=[],ids=[],ops=[],requests=[];
    const id=Object.freeze({opaque:"synthetic-singleton"});
    const stub={async fetch(request){
        requests.push({url:request.url,method:request.method,headers:[...request.headers]});
        const raw=await request.text(),op=JSON.parse(raw);ops.push(op);
        const serve=()=>server.fetch(new Request(request.url,{method:request.method,headers:request.headers,body:raw,signal:request.signal}));
        return reply?reply(op,serve):serve();
    }};
    const binding={idFromName(name){names.push(name);assert.equal(name,"global-admission-v1");return id;},get(value){ids.push(value);assert.equal(value,id);return stub;}};
    return {server,db,ops,names,ids,requests,binding,open:options=>openNvdAdmission({ADMISSION:binding},options),state:()=>server.gate.load(),seed(fn){const s=server.gate.load();fn(s);db.prepare("UPDATE admission_state SET value=? WHERE id=1").run(JSON.stringify(s));}};
}
const reserve=s=>s.admission.apply({op:"reserve",action:s.action,provider:"nvd",ticket:s.ticket});
const finish=(s,outcome="ok",extra={})=>s.admission.apply({op:"finish",action:s.action,provider:"nvd",ticket:s.ticket,outcome,...extra});

test("fixed singleton, generated IDs and exact internal request protocol",async t=>{
    const f=fixture(t),s=await f.open();assert.deepEqual(f.names,["global-admission-v1"]);assert.equal(f.ids.length,1);assert.match(s.action,/^[a-f0-9]{32}$/);assert.match(s.ticket,/^[a-f0-9]{32}$/);assert.notEqual(s.action,s.ticket);assert.ok(Object.isFrozen(s));assert.ok(Object.isFrozen(s.admission));assert.deepEqual(f.ops,[{op:"begin",id:s.action}]);
    assert.deepEqual(f.requests[0],{url:"https://admission.internal/v1/admission",method:"POST",headers:[["content-type","application/json"]]});assert.equal(f.state().used,0);await s.cancel();
});
for(const env of [undefined,{}, {ADMISSION:{}},{ADMISSION:{idFromName:true,get(){}}},{ADMISSION:{idFromName(){return {};},get:true}},{ADMISSION:{idFromName(){throw Error("PRIVATE_ERROR");},get(){}}},{ADMISSION:{idFromName(){return {};},get(){throw Error("PRIVATE_ERROR");}}},{ADMISSION:{idFromName(){return {};},get(){return {};}}}])test("missing/invalid binding fails closed "+JSON.stringify(env),async()=>{await unavailable(openNvdAdmission(env));assert.equal(network,0);});
for(const options of [{objectName:"other"},{namespace:"other"},{method:"reset"},{action:"a".repeat(32)},{ticket:"b".repeat(32)},{operation:{op:"begin"}},{signal:{aborted:false}}])test("no caller-selected identity/method/options: "+Object.keys(options)[0],async t=>{const f=fixture(t);await unavailable(f.open(options));assert.equal(f.names.length,0);assert.equal(f.requests.length,0);});
test("begin rejection uses existing two-action ceiling without fallback",async t=>{const f=fixture(t),a=await f.open(),b=await f.open();await unavailable(f.open());assert.equal(f.state().leases.length,2);assert.equal(f.state().used,0);assert.equal(f.ops.filter(o=>o.op==="begin").length,3);await a.cancel();await b.cancel();});
test("synthetic full sequence uses actual GlobalAdmission HTTP/SQLite contracts",async t=>{
    const f=fixture(t),s=await f.open();let calls=0;
    const result=await discoverNvdCpe(query,{...s,transport:async()=>{calls++;assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active.id,s.ticket);return provider();}});
    assert.equal(result.status,"available");assert.equal(calls,1);assert.equal(f.state().providers.nvd.active,null);assert.equal(f.state().leases[0].attempts,1);await s.cancel();assert.deepEqual(f.ops.map(o=>o.op),["begin","reserve","finish","cancel"]);assert.equal(f.state().used,1);assert.equal(f.state().leases.length,0);assert.equal(network,0);
});
test("budget exhausted: no provider call, no refund or reserve retry",async t=>{const f=fixture(t),s=await f.open();f.seed(state=>{state.used=state.providers.nvd.used=1000;});let calls=0;const r=await discoverNvdCpe(query,{...s,transport:async()=>{calls++;return provider();}});assert.equal(r.error,"admission_unavailable");assert.equal(calls,0);await unavailable(reserve(s));assert.equal(f.ops.filter(o=>o.op==="reserve").length,1);await s.cancel();assert.equal(f.state().used,1000);});
test("synthetic concurrent reservations have one SQLite winner, not a distributed proof",async t=>{const f=fixture(t),a=await f.open(),b=await f.open(),results=await Promise.allSettled([reserve(a),reserve(b)]);assert.equal(results.filter(r=>r.status==="fulfilled").length,1);assert.equal(f.state().used,1);await a.cancel();await b.cancel();assert.equal(f.state().used,1);assert.equal(f.state().leases.length,1);assert.equal(f.state().leases[0].cancelled,true);});
test("duplicate concurrent local reserve/finish never repeats RPC",async t=>{const f=fixture(t),s=await f.open();let result=await Promise.allSettled([reserve(s),reserve(s)]);assert.equal(result.filter(r=>r.status==="fulfilled").length,1);result=await Promise.allSettled([finish(s),finish(s)]);assert.equal(result.filter(r=>r.status==="fulfilled").length,1);assert.equal(f.ops.filter(o=>o.op==="reserve").length,1);assert.equal(f.ops.filter(o=>o.op==="finish").length,1);await s.cancel();await unavailable(s.cancel());assert.equal(f.ops.filter(o=>o.op==="cancel").length,1);});
test("expired action is abandoned locally without RPC, reset or provider work",async t=>{t.mock.timers.enable({apis:["Date"],now:Date.now()});const f=fixture(t),s=await f.open();t.mock.timers.tick(90001);await unavailable(reserve(s));await unavailable(s.cancel());assert.deepEqual(f.ops.map(o=>o.op),["begin"]);assert.equal(f.state().used,0);});
test("cancellation preserves inflight accounting and blocks future local operations",async t=>{const f=fixture(t),s=await f.open();await reserve(s);await s.cancel();assert.equal(s.signal.aborted,true);assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active.id,s.ticket);assert.equal(f.state().leases[0].cancelled,true);await unavailable(reserve(s));await unavailable(finish(s));assert.deepEqual(f.ops.map(o=>o.op),["begin","reserve","cancel"]);});
for(const operation of [{op:"reset"},{op:"begin",id:"x"},{op:"cancel",action:"x"},{op:"reserve",provider:"github"},{op:"reserve",extra:"client"},{op:"finish",outcome:"reset"}])test("no arbitrary op or malformed operation: "+JSON.stringify(operation),async t=>{const f=fixture(t),s=await f.open();await unavailable(s.admission.apply(operation));assert.equal(f.ops.length,1);await s.cancel();});
test("wrong action/ticket/provider cannot reserve or finish another action",async t=>{const f=fixture(t),s=await f.open(),a="a".repeat(32);for(const changes of [{action:a},{ticket:a},{provider:"osv"},{method:"reset"}])await unavailable(s.admission.apply({op:"reserve",action:s.action,provider:"nvd",ticket:s.ticket,...changes}));assert.equal(f.ops.length,1);await unavailable(finish(s));await reserve(s);for(const changes of [{action:a},{ticket:a},{provider:"osv"},{retry_after:-1},{retry_after:86401},{retry_after:NaN}])await unavailable(finish(s,"quota",changes));assert.equal(f.ops.filter(o=>o.op==="finish").length,0);await finish(s);await s.cancel();});

const reply=value=>new Response(typeof value==="string"?value:JSON.stringify(value),{headers:{"Content-Type":"application/json"}});
for(const bad of ["not JSON",'{"schema_version":1,"schema_version":1}',{schema_version:2,status:"admission_only",result:{}},{schema_version:1,status:"admission_only",result:{action:"other",expires:9999999999999}},{schema_version:1,status:"admission_only",result:{action:"other",expires:0}},{schema_version:1,status:"admission_only",result:{},unexpected:true}])test("malformed begin response prevents session: "+JSON.stringify(bad),async t=>{const f=fixture(t,()=>reply(bad));await unavailable(f.open());assert.deepEqual(f.ops.map(o=>o.op),["begin"]);});
for(const phase of ["begin","reserve","finish","cancel"])test("RPC exception after commit is never retried: "+phase,async t=>{
    const f=fixture(t,async(op,serve)=>{const r=await serve();if(op.op===phase)throw Error("PRIVATE_EXCEPTION");return r;});
    if(phase==="begin"){await unavailable(f.open());assert.equal(f.state().leases.length,1);assert.equal(f.ops.length,1);return;}
    const s=await f.open();if(phase==="reserve"){await unavailable(reserve(s));await unavailable(reserve(s));assert.equal(f.state().used,1);await s.cancel();assert.equal(f.state().providers.nvd.active.id,s.ticket);}
    else{await reserve(s);if(phase==="finish"){await unavailable(finish(s));await unavailable(finish(s));assert.equal(f.state().providers.nvd.active,null);assert.equal(f.state().used,1);await s.cancel();}else{await unavailable(s.cancel());await unavailable(s.cancel());assert.equal(f.state().used,1);}}
    assert.equal(f.ops.filter(o=>o.op===phase).length,1);
});
for(const mutate of [r=>({...r,ticket:"bad"}),r=>({...r,expires:r.expires+1}),r=>({...r,expires:0}),r=>({...r,extra:true})])test("invalid reservation response suppresses provider and duplicate reserve: "+mutate.toString(),async t=>{const f=fixture(t,async(op,serve)=>{const r=await serve();if(op.op!=="reserve")return r;const value=await r.json();return reply({...value,result:mutate(value.result)});}),s=await f.open();let calls=0;const r=await discoverNvdCpe(query,{...s,transport:async()=>{calls++;return provider();}});assert.equal(r.error,"admission_unavailable");assert.equal(calls,0);await unavailable(reserve(s));assert.equal(f.state().used,1);await s.cancel();assert.equal(f.ops.filter(o=>o.op==="reserve").length,1);});
for(const phase of ["finish","cancel"])test("malformed completion/cancel acknowledgments fail closed once: "+phase,async t=>{const f=fixture(t,async(op,serve)=>op.op===phase?reply({schema_version:1,status:"admission_only",result:{released:false,cancelled:false}}):serve()),s=await f.open();await reserve(s);if(phase==="finish"){await unavailable(finish(s));await unavailable(finish(s));await s.cancel();}else{await unavailable(s.cancel());await unavailable(s.cancel());}assert.equal(f.ops.filter(o=>o.op===phase).length,1);assert.equal(f.state().used,1);});
for(const mode of ["status","encoding","type","oversize","redirect","url"])test("invalid RPC representation is bounded: "+mode,async t=>{let canceled=false;const f=fixture(t,()=>{if(mode==="status")return new Response("PRIVATE_ERROR",{status:503});if(mode==="redirect")return new Response("",{status:302,headers:{Location:"https://evil.invalid"}});if(mode==="url")return{status:200,url:"https://evil.invalid",headers:new Headers()};return{status:200,headers:new Headers({"Content-Type":mode==="type"?"text/html":"application/json",...(mode==="encoding"?{"Content-Encoding":"gzip"}:{}),...(mode==="oversize"?{"Content-Length":"8193"}:{})}),body:{cancel:async()=>{canceled=true;},getReader(){throw Error("PRIVATE_BODY");}}};});await unavailable(f.open());assert.equal(f.ops.length,1);if(["type","encoding","oversize"].includes(mode))assert.equal(canceled,true);});
test("pre-aborted open never selects a singleton or sends a request",async t=>{const f=fixture(t),c=new AbortController();c.abort();await unavailable(f.open({signal:c.signal}));assert.equal(f.names.length,0);assert.equal(f.ops.length,0);});
test("abort before queued reserve spends nothing and cannot later dispatch",async t=>{const f=fixture(t),c=new AbortController(),s=await f.open({signal:c.signal}),pending=reserve(s);c.abort();await unavailable(pending);assert.equal(f.ops.filter(o=>o.op==="reserve").length,0);assert.equal(f.state().used,0);await s.cancel();});
for(const phase of ["begin","reserve","finish","cancel"])test("stalled RPC deadline has no retry: "+phase,async t=>{
    t.mock.timers.enable({apis:["setTimeout"]});let resolve,canceled=false;
    const f=fixture(t,async(op,serve)=>{const response=await serve();if(op.op!==phase)return response;return new Promise(r=>{resolve=()=>r({body:{cancel:async()=>{canceled=true;}}});});});
    let s,pending;if(phase==="begin")pending=f.open();else{s=await f.open();if(phase!=="reserve")await reserve(s);pending=phase==="reserve"?reserve(s):phase==="finish"?finish(s):s.cancel();}
    await flush();t.mock.timers.tick(2000);await unavailable(pending);assert.equal(f.ops.filter(o=>o.op===phase).length,1);resolve();await flush();assert.equal(canceled,true);
    if(s){assert.equal(f.state().used,1);if(phase==="reserve")await unavailable(reserve(s));if(phase==="finish")await unavailable(finish(s));if(phase!=="cancel")await s.cancel();}
});
test("stalled RPC body has bounded cancellation and no leaked raw content",async t=>{t.mock.timers.enable({apis:["setTimeout"]});let canceled=false;const f=fixture(t,()=>new Response(new ReadableStream({pull(){},cancel(){canceled=true;}}),{headers:{"Content-Type":"application/json"}}));const pending=f.open();await flush();t.mock.timers.tick(2000);await unavailable(pending);await flush();assert.equal(canceled,true);assert.equal(f.ops.length,1);});
test("CPE provider timeout then explicit cancel keeps inflight and consumed units",async t=>{t.mock.timers.enable({apis:["setTimeout"]});const f=fixture(t),s=await f.open();let calls=0;const pending=discoverNvdCpe(query,{...s,transport:()=>{calls++;return new Promise(()=>{});}});await flush();t.mock.timers.tick(12000);const result=await pending;assert.equal(result.error,"provider_timeout");assert.equal(calls,1);await s.cancel();assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active.id,s.ticket);assert.equal(f.state().leases[0].cancelled,true);assert.deepEqual(f.ops.map(o=>o.op),["begin","reserve","cancel"]);});
test("ambiguous finish suppresses even valid CPE records with no duplicate completion",async t=>{const f=fixture(t,async(op,serve)=>{const r=await serve();if(op.op==="finish")throw Error("PRIVATE_FINISH");return r;}),s=await f.open();const r=await discoverNvdCpe(query,{...s,transport:async()=>provider()});assert.equal(r.error,"admission_unavailable");assert.deepEqual(r.records,[]);assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active,null);await unavailable(finish(s));await s.cancel();assert.equal(f.ops.filter(o=>o.op==="finish").length,1);});
test("existing indefinite breaker policy is preserved, not recovered or bypassed",async t=>{const f=fixture(t),s=await f.open();const r=await discoverNvdCpe(query,{...s,transport:async()=>new Response("PRIVATE_DENIAL",{status:403})});assert.equal(r.error,"provider_forbidden");await s.cancel();assert.equal(f.state().providers.nvd.until,Number.MAX_SAFE_INTEGER);const next=await f.open();let calls=0;const blocked=await discoverNvdCpe(query,{...next,transport:async()=>{calls++;return provider();}});assert.equal(blocked.error,"admission_unavailable");assert.equal(calls,0);await next.cancel();assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.until,Number.MAX_SAFE_INTEGER);});
test("streamed oversize and interrupted RPC bodies reject without another operation",async t=>{for(const mode of ["oversize","interrupted"]){const f=fixture(t,()=>new Response(new ReadableStream({start(c){if(mode==="oversize"){c.enqueue(new Uint8Array(8193));c.close();}else c.error(Error("PRIVATE_BODY_ERROR"));}}),{headers:{"Content-Type":"application/json"}}));await unavailable(f.open());assert.deepEqual(f.ops.map(o=>o.op),["begin"]);}});
test("cancellation while reserve response is pending never starts provider",async t=>{let release;const f=fixture(t,async(op,serve)=>{const response=await serve();return op.op==="reserve"?new Promise(r=>{release=()=>r(response);}):response;}),s=await f.open();let calls=0;const pending=discoverNvdCpe(query,{...s,transport:async()=>{calls++;return provider();}});await flush();await s.cancel();release();const r=await pending;assert.ok(["cancelled","admission_unavailable"].includes(r.error));assert.equal(calls,0);assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active.id,s.ticket);});
test("production Worker and upload graph remain disconnected, all flags ineffective",async()=>{const r=await worker.fetch(new Request("https://fixture.invalid/v1/products/discover",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:JSON.stringify(query)}),{EMERGENCY_STOP:false,API_ENABLED:true,NVD_ENABLED:true});assert.equal(r.status,503);assert.equal((await r.json()).error,"provider_adapters_disabled");assert.equal(network,0);for(const path of ["backend/cloudflare/worker.mjs","tools/cloudflare_deployment.py"])assert.doesNotMatch(fs.readFileSync(path,"utf8"),/admission_rpc/);assert.doesNotMatch(fs.readFileSync("backend/cloudflare/admission_rpc.mjs","utf8"),/globalThis\.fetch|await fetch|idFromString|\.delete\(|\.reset\(/);});

test("ordinary NVD session cannot send historical local outcomes",async t=>{
    const f=fixture(t),s=await f.open();await reserve(s);
    for(const outcome of ["local_rejection","local_capacity","local_unusable"])await unavailable(finish(s,outcome));
    assert.deepEqual(f.ops.map(x=>x.op),["begin","reserve"]);
    await s.cancel();assert.equal(f.state().used,1);assert.ok(f.state().providers.nvd.active);
});
test("historical RPC rejects invalid operations and consumes a lost finish attempt once",async t=>{
    const {openHistoricalAdmission}=await import("../backend/cloudflare/admission_rpc.mjs");
    const f=fixture(t,async(op,serve)=>{
        const response=await serve();
        if(op.op==="finish")throw Error("lost receipt");
        return response;
    });
    const s=await openHistoricalAdmission({ADMISSION:f.binding});await reserve(s);
    for(const extra of [{ticket:"bad"},{action:"bad"},{provider:"first"},{retry_after:0},{outcome:"unknown"}]){
        for(const outcome of ["local_rejection","local_capacity","local_unusable"])await unavailable(finish(s,outcome,extra));
    }
    for(const outcome of ["local_rejection","ok","failure","local_rejection"])await unavailable(finish(s,outcome));
    await s.cancel();
    assert.deepEqual(f.ops.map(x=>x.op),["begin","reserve","finish","cancel"]);
    assert.equal(f.ops[2].outcome,"local_rejection");
    assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active,null);
    assert.deepEqual(f.state().leases,[]);
});
