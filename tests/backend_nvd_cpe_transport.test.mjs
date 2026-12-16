// Deterministic injected HTTP only. Never contact NVD, Cloudflare or another host.
import {test} from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {discoverNvdCpe} from "../backend/cloudflare/nvd_cpe_transport.mjs";
import {initialState,transition} from "../backend/cloudflare/admission.mjs";
import {plans} from "../backend/cloudflare/plans.mjs";
import worker,{ORIGIN} from "../backend/cloudflare/worker.mjs";

let globalCalls=0;globalThis.fetch=()=>{globalCalls++;throw Error("REAL_NETWORK_FORBIDDEN");};
const A="a".repeat(32),T="1".repeat(32);
const query={schema_version:1,action:"discover",vendor:"Synthetic",product:"Server",version:"1.2.3"};
const CPE="cpe:2.3:a:synthetic:server:1.2.3:update1:edition1:en:sw_edition:linux:x86:other";
const product=(id="11111111-1111-4111-8111-111111111111",cpe=CPE,deprecated=false)=>({cpe:{cpeName:cpe,cpeNameId:id,deprecated,created:"2020-01-01T00:00:00",lastModified:"2021-01-01T00:00:00",titles:[{lang:"en",title:"Synthetic Server"}]}});
const page=(products=[product()],total=products.length)=>({resultsPerPage:products.length,startIndex:0,totalResults:total,format:"NVD_CPE",version:"2.0",timestamp:"2026-01-01T00:00:00",products});
const response=(body=page(),{status=200,headers={}}={})=>new Response(typeof body==="string"||body instanceof ReadableStream?body:JSON.stringify(body),{status,headers:{"Content-Type":"application/json",...headers}});
function fixture(http=async()=>response()){
    let state=initialState(Date.now()),calls=[],ops=[];
    const admission={apply(op){ops.push({...op});const next=transition(state,op,Date.now());state=next.state;return next.result;}};
    admission.apply({op:"begin",id:A});
    const transport=async(url,options)=>{assert.equal(state.used,1);assert.equal(state.leases[0].attempts,1);assert.equal(state.providers.nvd.active.id,T);calls.push({url,options});return http(url,options);};
    return {admission,transport,calls,ops,state:()=>state,run:(request=query,extra={})=>discoverNvdCpe(request,{transport,admission,action:A,ticket:T,...extra})};
}
const flush=async()=>{for(let i=0;i<30;i++)await Promise.resolve();};

test("valid response uses generated fixed plan and accepted reservation before HTTP",async()=>{
    const f=fixture(),r=await f.run();assert.equal(r.status,"available");assert.equal(r.records[0].cpe,CPE);assert.equal(r.records[0].identity,"possible_identity");assert.equal(r.coverage,"bounded_provider_page");assert.deepEqual(r.enrichment,{epss:null,kev:null});assert.equal(r.error,null);
    assert.equal(f.calls.length,1);const {url,options}=f.calls[0];assert.equal(url,plans(query)[0].url);assert.equal(options.method,"GET");assert.equal(options.redirect,"error");assert.equal(options.credentials,"omit");assert.equal(options.cache,"no-store");assert.deepEqual(options.headers,{Accept:"application/json","Accept-Encoding":"identity"});assert.equal(options.signal.aborted,true);assert.equal(f.ops.at(-1).outcome,"ok");assert.equal(f.state().used,1);
});
test("empty is valid dictionary coverage, never a vulnerability/safety assertion",async()=>{const f=fixture(async()=>response(page([]))),r=await f.run();assert.equal(r.status,"empty");assert.deepEqual(r.records,[]);assert.equal(r.error,null);assert.equal(f.calls.length,1);});
test("partial and ambiguous identities remain separate without pagination",async()=>{const f=fixture(async()=>response(page([product(),product("22222222-2222-4222-8222-222222222222",CPE.replace(":synthetic:",":other:"))],99),{headers:{Link:'<https://evil.invalid/>; rel="next"'}})),r=await f.run();assert.equal(r.status,"partial");assert.equal(r.records.length,2);assert.equal(f.calls.length,1);assert.ok(r.records.every(c=>c.identity==="possible_identity"));});
test("an empty incomplete page is partial, not an empty complete dictionary",async()=>{const r=await fixture(async()=>response(page([],7))).run();assert.equal(r.status,"partial");assert.equal(r.coverage,"partial");});
test("qualifiers remain literal and distinct, no version equivalence",async()=>{const alternatives=[CPE,CPE.replace(":update1:",":update2:"),CPE.replace(":edition1:",":edition2:"),CPE.replace(":en:",":de:"),CPE.replace(":linux:",":windows:")];const rows=alternatives.map((c,i)=>product(`${i+1}1111111-1111-4111-8111-111111111111`,c));const r=await fixture(async()=>response(page(rows))).run();assert.deepEqual(r.records.map(c=>c.cpe),alternatives);assert.equal(r.records.length,5);assert.ok(r.records.every(c=>c.selection_token===undefined));});
test("every CPE qualifier survives without identity projection",async()=>{for(const component of ["update1","edition1","en","sw_edition","linux","x86","other"]){const second=CPE.replace(':'+component,':different_'+component);const r=await fixture(async()=>response(page([product(),product("22222222-2222-4222-8222-222222222222",second)]))).run();assert.deepEqual(r.records.map(c=>c.cpe),[CPE,second]);}});
test("deprecated and unresolved candidates are retained, never replaced or selected",async()=>{const r=await fixture(async()=>response(page([product(undefined,CPE,true),product("22222222-2222-4222-8222-222222222222",CPE.replace(":1.2.3:",":*:"))]))).run();assert.equal(r.records[0].deprecated,true);assert.ok(r.records[1].cpe.includes(":*:"));assert.equal(r.records[0].identity,"possible_identity");});
test("encoding is generated only from validated query text",async()=>{const f=fixture();await f.run({...query,vendor:"Example Inc",product:"C++ Server",version:"1.0+build"});const u=new URL(f.calls[0].url);assert.equal(u.origin,"https://services.nvd.nist.gov");assert.equal(u.pathname,"/rest/json/cpes/2.0");assert.equal(u.searchParams.get("keywordSearch"),"Example Inc C++ Server 1.0+build");assert.ok(u.href.includes("%2B%2B"));assert.deepEqual([...u.searchParams.keys()],["keywordSearch","resultsPerPage","startIndex"]);assert.equal(u.searchParams.get("resultsPerPage"),"5");assert.equal(u.searchParams.get("startIndex"),"0");});
test("CPE filter preserves encoded full identity",async()=>{const f=fixture();await f.run({schema_version:1,action:"discover",cpe:CPE});assert.equal(new URL(f.calls[0].url).searchParams.get("cpeMatchString"),CPE);});
for(const extra of [{url:"https://evil.invalid"},{host:"evil.invalid"},{headers:{apiKey:"SECRET"}},{apiKey:"SECRET"},{startIndex:10},{resultsPerPage:10000},{action:"cve"},{product:"Server&apiKey=SECRET"}])test("request field/parameter allowlist: "+Object.keys(extra)[0],async()=>{const f=fixture(),r=await f.run({...query,...extra});assert.equal(r.error,"invalid_request");assert.equal(f.calls.length,0);assert.equal(f.state().used,0);});
for(const alter of [p=>({...p,startIndex:10}),p=>({...p,startIndex:5}),p=>({...p,resultsPerPage:6}),p=>({...p,totalResults:0}),p=>({...p,version:"1.0"}),p=>({...p,format:"NVD_CVE"}),p=>({...p,products:[{}]}),p=>({...p,products:[product(),product()]}),p=>({...p,unexpected:true})])test("malformed/boundary page rejects "+alter.toString(),async()=>{const f=fixture(async()=>response(alter(page()))),r=await f.run();assert.equal(r.error,"invalid_response");assert.deepEqual(r.records,[]);assert.equal(f.calls.length,1);assert.equal(f.state().used,1);assert.equal(f.ops.at(-1).outcome,"failure");});
test("duplicate JSON keys, invalid UTF-8, nonfinite values and malformed JSON reject",async()=>{for(const body of ['{"x":1,"x":2}','{"x":1e999}',"not JSON",new ReadableStream({start(c){c.enqueue(new Uint8Array([0xff]));c.close();}})]){const f=fixture(async()=>response(body));assert.equal((await f.run()).error,"invalid_response");assert.equal(f.calls.length,1);}});
test("untrusted title is inert; controls and overlong values fail existing validation",async()=>{const row=product();row.cpe.titles[0].title='<img src=x onerror="CANARY">';const r=await fixture(async()=>response(page([row]))).run();assert.equal(r.records[0].title,row.cpe.titles[0].title);for(const title of ["x".repeat(301),"bad\u202etitle"]){row.cpe.titles[0].title=title;assert.equal((await fixture(async()=>response(page([row]))).run()).error,"invalid_response");}});
for(const status of [301,302,307,308])test("redirect status rejected without follow or retry "+status,async()=>{const f=fixture(async()=>response("PRIVATE_ERROR",{status,headers:{Location:"https://evil.invalid"}}));assert.equal((await f.run()).error,"redirect_rejected");assert.equal(f.calls.length,1);});
test("redirected or different final URL response is rejected",async()=>{for(const value of [{redirected:true},{url:"https://evil.invalid/"}]){const f=fixture(async()=>({status:200,headers:new Headers(),body:null,...value}));assert.equal((await f.run()).error,"redirect_rejected");assert.equal(f.calls.length,1);}});
test("403 is distinct and fails closed without guessing quota reset",async()=>{const f=fixture(async()=>response("PRIVATE_ERROR",{status:403})),r=await f.run();assert.equal(r.error,"provider_forbidden");assert.equal(f.state().providers.nvd.until,Number.MAX_SAFE_INTEGER);assert.ok(!JSON.stringify(r).includes("PRIVATE_ERROR"));});
test("429 honors full bounded numeric Retry-After via existing quota transition",async()=>{const f=fixture(async()=>response("PRIVATE_ERROR",{status:429,headers:{"Retry-After":"120"}}));assert.equal((await f.run()).error,"provider_throttled");assert.equal(f.ops.at(-1).retry_after,120);assert.ok(f.state().providers.nvd.until>=Date.now()+119000);assert.equal(f.calls.length,1);});
for(const value of ["86401","999999999"])test("excessive Retry-After never becomes an early retry: "+value,async()=>{const f=fixture(async()=>response("",{status:429,headers:value===undefined?{}:{"Retry-After":value}}));assert.equal((await f.run()).error,"provider_throttled");assert.equal(f.state().providers.nvd.until,Number.MAX_SAFE_INTEGER);assert.equal(f.calls.length,1);});
for(const status of [500,502,503,504])test("provider unavailable without raw messages or retries "+status,async()=>{const f=fixture(async()=>response("PRIVATE_ERROR",{status})),r=await f.run();assert.equal(r.error,"provider_unavailable");assert.ok(!JSON.stringify(r).includes("PRIVATE_ERROR"));assert.equal(f.ops.at(-1).outcome,"failure");assert.equal(f.calls.length,1);});
for(const headers of [{"Content-Type":"text/html"},{"Content-Encoding":"gzip"},{"Content-Length":"-1"},{"Content-Length":"999"}])test("invalid representation/length rejects "+JSON.stringify(headers),async()=>{assert.equal((await fixture(async()=>response(page(),{headers})).run()).error,"invalid_response");});
test("declared oversize is rejected and body canceled without reading",async()=>{let canceled=false;const f=fixture(async()=>({status:200,headers:new Headers({"Content-Type":"application/json","Content-Length":"262145"}),body:{cancel:async()=>{canceled=true;},getReader(){throw Error("MUST_NOT_READ");}}}));assert.equal((await f.run()).error,"response_too_large");assert.equal(canceled,true);});
test("streamed oversize, chunk count, interrupted and truncated bodies are bounded",async()=>{
    for(const mode of ["oversize","chunks","interrupt","truncated"]){let pulls=0,canceled=false;
        const body=new ReadableStream({pull(c){pulls++;if(mode==="interrupt")c.error(Error("PRIVATE_ERROR"));else if(mode==="oversize")c.enqueue(new Uint8Array(262145));else if(mode==="chunks")c.enqueue(new Uint8Array());else{c.enqueue(new TextEncoder().encode('{"products":['));c.close();}},cancel(){canceled=true;}});
        const f=fixture(async()=>response(body)),r=await f.run();assert.equal(r.error,["oversize","chunks"].includes(mode)?"response_too_large":mode==="interrupt"?"provider_unavailable":"invalid_response");assert.equal(f.calls.length,1);assert.ok(pulls<=1026);if(mode==="oversize"||mode==="chunks")assert.equal(canceled,true);
    }
});
test("exact byte limit accepted with multi-byte UTF-8 title",async()=>{const row=product();row.cpe.titles[0].title="Synthetic é";const raw=JSON.stringify(page([row])),bytes=new TextEncoder().encode(raw).byteLength;const f=fixture(async()=>response(raw+" ".repeat(262144-bytes),{headers:{"Content-Length":"262144"}}));assert.equal((await f.run()).status,"available");});
test("missing body and empty HTTP body are invalid, not empty results",async()=>{for(const http of [async()=>({status:200,headers:new Headers({"Content-Type":"application/json"}),body:null}),async()=>response("")])assert.equal((await fixture(http).run()).error,"invalid_response");});
test("mandatory metering and injected HTTP have no default network path",async()=>{for(const dependencies of [{},{transport:async()=>response()},{admission:{apply(){return {};}}}])assert.equal((await discoverNvdCpe(query,dependencies)).error,"admission_unavailable");assert.equal(globalCalls,0);});
test("existing pacing and quota gates block a second dispatch with no refund",async()=>{const f=fixture();assert.equal((await f.run()).status,"available");assert.equal((await f.run()).error,"admission_unavailable");assert.equal(f.calls.length,1);assert.equal(f.state().used,1);const quota=fixture();quota.state().used=quota.state().providers.nvd.used=1000;assert.equal((await quota.run()).error,"admission_unavailable");assert.equal(quota.calls.length,0);});
test("admission denial, corrupt receipt and persistence failure suppress dispatch/output",async()=>{
    const denied=fixture();denied.admission.apply=()=>{throw Error("PRIVATE_ERROR");};assert.equal((await denied.run()).error,"admission_unavailable");assert.equal(denied.calls.length,0);
    for(const receipt of [{ticket:T,expires:0},{ticket:"bad",expires:Date.now()+90000},{ticket:T,expires:Date.now()+999999}]){const f=fixture();f.admission.apply=()=>receipt;assert.equal((await f.run()).error,"admission_unavailable");assert.equal(f.calls.length,0);}
    const f=fixture(),apply=f.admission.apply;f.admission.apply=op=>op.op==="finish"?{released:false}:apply(op);const r=await f.run();assert.equal(r.error,"admission_unavailable");assert.deepEqual(r.records,[]);assert.equal(f.state().used,1);
});
test("already aborted request spends no units and makes no HTTP call",async()=>{const f=fixture(),c=new AbortController();c.abort();assert.equal((await f.run(query,{signal:c.signal})).error,"cancelled");assert.equal(f.state().used,0);assert.equal(f.calls.length,0);});
test("abort before queued reserve prevents spending or dispatch",async()=>{const f=fixture(),c=new AbortController(),pending=f.run(query,{signal:c.signal});c.abort();assert.equal((await pending).error,"cancelled");assert.equal(f.state().used,0);assert.equal(f.calls.length,0);});
test("cancellation during headers retains spent/inflight ticket and cleans late body",async()=>{let resolve,canceled=false;const f=fixture(()=>new Promise(r=>{resolve=r;})),c=new AbortController(),pending=f.run(query,{signal:c.signal});await flush();c.abort();assert.equal((await pending).error,"cancelled");assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active.id,T);resolve({body:{cancel:async()=>{canceled=true;}}});await flush();assert.equal(canceled,true);assert.equal(f.calls.length,1);});
for(const phase of ["reserve","headers","body","finish"])test("single deadline includes stalled "+phase,async t=>{
    t.mock.timers.enable({apis:["setTimeout"]});let canceled=false;
    const f=fixture(phase==="headers"?()=>new Promise(()=>{}):phase==="body"?async()=>response(new ReadableStream({pull(){},cancel(){canceled=true;}})):async()=>response());
    if(phase==="reserve")f.admission.apply=()=>new Promise(()=>{});
    if(phase==="finish"){const apply=f.admission.apply;f.admission.apply=op=>op.op==="finish"?new Promise(()=>{}):apply(op);}
    const pending=f.run();await flush();t.mock.timers.tick(12000);assert.equal((await pending).error,"provider_timeout");assert.equal(f.calls.length,phase==="reserve"?0:1);if(phase==="body")assert.equal(canceled,true);if(phase!=="reserve")assert.equal(f.state().used,1);
});
test("late reservation never starts HTTP after deadline",async t=>{t.mock.timers.enable({apis:["setTimeout"]});let resolve;const f=fixture(),apply=f.admission.apply;f.admission.apply=op=>new Promise(r=>{resolve=()=>r(apply(op));});const pending=f.run();await flush();t.mock.timers.tick(12000);assert.equal((await pending).error,"provider_timeout");resolve();await flush();assert.equal(f.calls.length,0);});
test("body cancellation is bounded and never leaks raw exceptions",async()=>{const c=new AbortController();const f=fixture(async()=>response(new ReadableStream({pull(){c.abort();},cancel(){throw Error("PRIVATE_ERROR");}})));const r=await f.run(query,{signal:c.signal});assert.equal(r.error,"cancelled");assert.ok(!JSON.stringify(r).includes("PRIVATE_ERROR"));});
test("no public Worker flags can connect this component or call transport",async()=>{const r=await worker.fetch(new Request("https://fixture.invalid/v1/products/discover",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:JSON.stringify(query)}),{EMERGENCY_STOP:false,API_ENABLED:true,NVD_ENABLED:true});assert.equal(r.status,503);assert.equal((await r.json()).error,"provider_adapters_disabled");assert.equal(globalCalls,0);assert.doesNotMatch(fs.readFileSync("backend/cloudflare/worker.mjs","utf8"),/nvd_cpe_transport/);assert.doesNotMatch(fs.readFileSync("tools/cloudflare_deployment.py","utf8"),/nvd_cpe_transport/);});

// Fixed UTC wall clock with a fractional second, independent of the CI date.
const clock429=Date.UTC(2026,11,9,14,58,0,137);
const retryCases=[
    [undefined,900],["tomorrow",900],["Wed, 09 Dec 2026 15:00:00 GMT",120],
    ["",900],["-1",900],["+120",900],["1.5",900],["1e6",900],
    ["0",60],["000000",60],["001",60],["00000000061",61],["60",60],["59",60],
    ["00086400",86400],["00086401",undefined],["9007199254740993",undefined],
    ["Wednesday, 09-Dec-26 15:00:00 GMT",120],["Wed Dec  9 15:00:00 2026",120],
    ["Wed Dec 09 15:00:00 2026",120],["Wed, 09 Dec 2026 14:58:01 GMT",60],
    ["Wed, 09 Dec 2026 14:58:00 GMT",900],["Tue, 08 Dec 2026 15:00:00 GMT",900],
    ["Thu, 10 Dec 2026 14:58:00 GMT",86400],["Thu, 10 Dec 2026 14:58:01 GMT",undefined],
    ["Thu, 09 Dec 2026 15:00:00 GMT",900],["Wed, 09 Dec 2026 15:00:00 UTC",900],
    ["Wed, 09 Dec 2026 15:00:00 +0000",900],["Wed, 09 Dec 2026 24:00:00 GMT",900],
    ["Wed, 09 Dec 2026 15:60:00 GMT",900],["Wed, 09 Dec 2026 15:00:60 GMT",900],
    ["Wed, 09 dec 2026 15:00:00 GMT",900],["Wed, 9 Dec 2026 15:00:00 GMT",900],
    ["Wed, 09 Dec 2026 15:00:00 GMT junk",900],["2026-12-09T15:00:00Z",900],
    ["Wed, 00 Dec 2026 15:00:00 GMT",900],["Mon, 31 Feb 2027 15:00:00 GMT",900],
    ["120, 3600",undefined],["60, 60",undefined],["120,garbage",undefined],
    ["Wed, 09 Dec 2026 15:00:00 GMT, 60",undefined],
    ["Wed, 09 Dec 2026 15:00:00 GMT, Wed, 09 Dec 2026 15:00:00 GMT",undefined],
    ["Wed Dec  9 15:00:00 2026, 60",undefined]
];
for(const [value,wait] of retryCases)test("429 single admission: "+value,async t=>{
    t.mock.method(Date,"now",()=>clock429);
    const f=fixture(async()=>response("",{status:429,headers:value===undefined?{}:{"Retry-After":value}}));
    const result=await f.run();
    assert.equal(result.error,"provider_throttled");assert.equal(f.calls.length,1);
    assert.equal(f.state().used,1);assert.equal(f.state().providers.nvd.active,null);
    assert.equal(f.ops.at(-1).outcome,"quota");
    assert.equal(f.ops.at(-1).retry_after,wait);
    assert.equal(f.state().providers.nvd.until,wait===undefined?Number.MAX_SAFE_INTEGER:clock429+wait*1000);
});
test("overflow, arbitrarily padded delta and duplicate header lines",async()=>{
    for(const [value,expected] of [["9".repeat(8192),undefined],["0".repeat(8192)+"123",123],["0".repeat(8192)+"86401",undefined],[null,undefined]]){
        const headers=new Headers();
        if(value===null){headers.append("Retry-After","120");headers.append("Retry-After","240");}
        else headers.set("Retry-After",value);
        const f=fixture(async()=>new Response("",{status:429,headers}));
        assert.equal((await f.run()).error,"provider_throttled");
        assert.equal(f.ops.at(-1).retry_after,expected);
        if(expected===undefined)assert.equal(f.state().providers.nvd.until,Number.MAX_SAFE_INTEGER);
    }
});
test("403 disregards all forms of Retry-After",async()=>{
    for(const value of ["0","120","tomorrow","Wed, 09 Dec 2026 15:00:00 GMT","60,120"]){
        const f=fixture(async()=>response("",{status:403,headers:{"Retry-After":value}}));
        assert.equal((await f.run()).error,"provider_forbidden");
        assert.equal(f.state().providers.nvd.until,Number.MAX_SAFE_INTEGER);
        assert.equal(f.calls.length,1);assert.equal(f.state().used,1);
    }
});
test("strict leap years, century rollover and RFC 850 timestamp pivot",async()=>{
    const {nvdRetryAfter:wait}=await import("../backend/cloudflare/nvd_retry_after.mjs");
    assert.equal(wait("Tue, 29 Feb 2028 00:01:00 GMT",Date.UTC(2028,1,28,23,59)),120);
    assert.equal(wait("Mon, 29 Feb 2100 00:01:00 GMT",Date.UTC(2100,1,28,23,59)),900);
    assert.equal(wait("Friday, 01-Jan-00 00:01:00 GMT",Date.UTC(2099,11,31,23,59)),120);
    const pivot=Date.UTC(2026,0,1);
    assert.equal(wait("Wednesday, 01-Jan-76 00:00:00 GMT",pivot),undefined);
    assert.equal(wait("Thursday, 01-Jan-76 00:00:01 GMT",pivot),900);
    assert.equal(wait("Wed, 09 Dec 2026 15:00:00 GMT",NaN),undefined);
});

test("a confirmed 429 with unreadable header metadata remains restricted",async()=>{
    const f=fixture(async()=>({status:429,headers:{get(){throw Error("unreadable");}}}));
    assert.equal((await f.run()).error,"provider_throttled");
    assert.equal(f.ops.at(-1).outcome,"quota");
    assert.equal(f.state().providers.nvd.until,Number.MAX_SAFE_INTEGER);
});
