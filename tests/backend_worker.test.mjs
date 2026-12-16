// Native Node HTTP/SQLite offline fixtures; NOT Cloudflare/workerd/distributed tests.
import {test} from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import fs from "node:fs";
import worker,{ORIGIN,GlobalAdmission} from "../backend/cloudflare/worker.mjs";
import {strictJSON,Failure} from "../backend/cloudflare/validation.mjs";
import {plans,validateRequest,normalizeNVD,applicability,selectCandidate,normalizeEnrichment} from "../backend/cloudflare/plans.mjs";
import {SQLiteAdmission,initialState,transition,admissionStub} from "../backend/cloudflare/admission.mjs";
const NOW=Date.parse("2026-12-03T00:00:00Z"),A="a".repeat(32),B="b".repeat(32),T="1".repeat(32),U="2".repeat(32);
const CPE="cpe:2.3:a:synthetic:product:1.0:*:*:*:*:*:*:*";
const body={schema_version:1,action:"discover",vendor:"Synthetic",product:"Product",version:"1.0"};
let network=0;globalThis.fetch=async()=>{network++;throw Error("No external transport permitted");};
const req=(value=body,{path="/v1/products/discover",method="POST",headers={},raw=null,signal}={})=>new Request("https://research.example.invalid"+path,{method,headers:{Origin:ORIGIN,"Content-Type":"application/json",...headers},...(method==='GET'||method==='OPTIONS'?{}:{body:raw??JSON.stringify(value)}),signal});
const code=(fn,expected)=>assert.throws(fn,e=>e instanceof Failure&&e.code===expected);
function gateFixture(){
    const db=new DatabaseSync(":memory:");let now=NOW,broken=false;
    const storage={sql:{exec(sql,...args){if(broken&&sql.startsWith("UPDATE"))throw Error("SYNTHETIC_PRIVATE_STORAGE_ERROR");const rows=db.prepare(sql).all(...args);return{toArray:()=>rows};}},transactionSync(fn){db.exec("BEGIN IMMEDIATE");try{const result=fn();db.exec("COMMIT");return result;}catch(error){db.exec("ROLLBACK");throw error;}}};
    const gate=new SQLiteAdmission(storage,()=>now);gate.initialize();
    return{db,gate,storage,clock:()=>now,time:v=>now=v,broken:v=>broken=v,begin:(id=A)=>gate.apply({op:"begin",id}),reserve:(provider="nvd",ticket=T,action=A)=>gate.apply({op:"reserve",action,provider,ticket}),finish:(outcome="ok",retry_after)=>gate.apply({op:"finish",action:A,provider:"nvd",ticket:T,outcome,...(retry_after===undefined?{}:{retry_after})})};
}
test("valid request has no fake provider success",async()=>{const r=await worker.fetch(req());assert.equal(r.status,503);assert.equal((await r.json()).error,"foundation_disabled");assert.equal(network,0);});
test("all feature flags cannot enable absent adapters",async()=>{const r=await worker.fetch(req(),{EMERGENCY_STOP:false,API_ENABLED:true,NVD_ENABLED:true});assert.equal((await r.json()).error,"provider_adapters_disabled");assert.equal(network,0);});
for(const [name,options,status] of [
    ["unknown route",{path:"/v2/products/discover"},404],["package unavailable",{path:"/v1/vulnerabilities/package"},404],["no GET",{method:"GET"},405],["no PUT",{method:"PUT"},405],
    ["wrong origin",{headers:{Origin:"https://evil.invalid"}},403],["suffix origin",{headers:{Origin:ORIGIN+".evil.invalid"}},403],["null origin",{headers:{Origin:"null"}},403],
    ["query inventory rejected",{path:"/v1/products/discover?inventory=PRIVATE"},400],["wrong type",{headers:{"Content-Type":"text/plain"}},415],["media parameters",{headers:{"Content-Type":"application/json; profile=unsafe"}},415],
    ["compression rejected",{headers:{"Content-Encoding":"gzip"}},415],["caller auth rejected",{headers:{Authorization:"PRIVATE"}},403],["caller cookies rejected",{headers:{Cookie:"PRIVATE"}},403],
    ["malformed JSON",{raw:"{"},400],["duplicate keys",{raw:'{"schema_version":1,"schema_version":1}'},400],["escaped duplicate keys",{raw:'{"action":"x","\\u0061ction":"y"}'},400],
    ["prototype field",{raw:'{"__proto__":{}}'},400],["nonfinite JSON",{raw:'{"x":1e999}'},400],["depth",{raw:'['.repeat(10)+'0'+']'.repeat(10)},413],
    ["oversized",{raw:" ".repeat(8193)},413],["large declared size",{headers:{"Content-Length":"8193"}},413],["wrong declared size",{headers:{"Content-Length":"1"}},400]
])test(name,async()=>assert.equal((await worker.fetch(req(body,options))).status,status));
test("preflight exact origin/method/header",async()=>{const r=await worker.fetch(req(body,{method:"OPTIONS",headers:{"Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"content-type"}}));assert.equal(r.status,204);assert.equal(r.headers.get("Access-Control-Allow-Origin"),ORIGIN);assert.equal(r.headers.get("Access-Control-Allow-Credentials"),null);});
test("preflight cannot add caller headers",async()=>assert.equal((await worker.fetch(req(body,{method:"OPTIONS",headers:{"Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"content-type, authorization"}}))).status,403));
test("no CORS reflection on denied origin",async()=>assert.equal((await worker.fetch(req(body,{headers:{Origin:"https://evil.invalid"}}))).headers.get("Access-Control-Allow-Origin"),null));
test("no-store safe errors never echo inventory/exception",async()=>{const r=await worker.fetch(req({...body,url:"SYNTHETIC_PRIVATE"}));const value=await r.text();assert.equal(r.status,400);assert.equal(r.headers.get("Cache-Control"),"no-store");assert.equal(r.headers.get("Vary"),"Origin");assert.ok(!value.includes("SYNTHETIC_PRIVATE"));});
test("aborted request rejects without work",async()=>{const c=new AbortController();c.abort();assert.equal((await worker.fetch(req(body,{signal:c.signal}))).status,408);});
for(const value of [{...body,schema_version:true},{...body,unknown:"private"},{...body,product:"https://evil.invalid"},{...body,action:"cve"}])test("strict unknown/type/action request fields "+JSON.stringify(value),async()=>assert.equal((await worker.fetch(req(value))).status,400));
test("fixed product plan with encoded terms",()=>{const p=plans(body)[0],url=new URL(p.url);assert.equal(url.origin,"https://services.nvd.nist.gov");assert.equal(url.pathname,"/rest/json/cpes/2.0");assert.equal(url.searchParams.get("resultsPerPage"),"5");assert.equal(p.redirect,"error");assert.equal(p.timeout_ms,12000);assert.equal(p.max_bytes,262144);});
test("CPE dictionary and explicit historical plans",()=>{const d=plans({schema_version:1,action:"discover",cpe:CPE})[0];assert.equal(new URL(d.url).searchParams.get("cpeMatchString"),CPE);const p=plans({schema_version:1,action:"cpe",targets:[{cpe:CPE,selection_token:"opaque-unverified-token"}],confirmed:true})[0];assert.equal(new URL(p.url).searchParams.get("cpeName"),CPE);assert.equal(new URL(p.url).searchParams.get("startIndex"),"0");assert.equal(new URL(p.url).searchParams.has("pubStartDate"),false);});
test("CVE and independently dated enrichment plans",()=>{const p=plans({schema_version:1,action:"cve",cve_id:"CVE-1999-1234",confirmed:true})[0];assert.equal(new URL(p.url).searchParams.get("cveIds"),"CVE-1999-1234");const e=plans({schema_version:1,action:"enrich",cve_ids:["CVE-1999-1234"],confirmed:true,as_of:"2020-01-01"})[0];assert.equal(new URL(e.url).origin,"https://api.first.org");assert.equal(new URL(e.url).searchParams.get("date"),"2020-01-01");});
test("no invented/wildcard CPE lookup or provider page URL",()=>{code(()=>plans({schema_version:1,action:"cpe",targets:[{cpe:CPE.replace(":1.0:",":*:"),selection_token:"opaque"}],confirmed:true}),"unresolved_identity");code(()=>plans(body,20),"unsupported_page");assert.throws(()=>validateRequest({...body,url:"https://evil.invalid"},"discover"));});
test("duplicate targets and CVE refs reject",()=>{const t={cpe:CPE,selection_token:"opaque"};assert.throws(()=>plans({schema_version:1,action:"cpe",confirmed:true,targets:[t,t]}));assert.throws(()=>plans({schema_version:1,action:"enrich",confirmed:true,cve_ids:["CVE-1999-1234","CVE-1999-1234"]}));});
test("missing confirmation and malformed date reject",()=>{assert.throws(()=>plans({schema_version:1,action:"cve",cve_id:"CVE-1999-1234",confirmed:false}));assert.throws(()=>plans({schema_version:1,action:"enrich",cve_ids:["CVE-1999-1234"],confirmed:true,as_of:"2023-02-29"}));});
test("unknown metrics/configuration remain unknown",()=>{const c={id:"CVE-1999-1234",published:"1999-01-01T00:00:00",lastModified:"2020-01-01T00:00:00",vulnStatus:"Analyzed",descriptions:[{lang:"en",value:"Synthetic description"}],configurations:[{operator:"AND"}]};const result=normalizeNVD(JSON.stringify({resultsPerPage:1,startIndex:0,totalResults:2,format:"NVD_CVE",version:"2.0",timestamp:"2026-12-02T00:00:00",vulnerabilities:[{cve:c}]}),"cve",NOW);assert.equal(result.coverage,"partial");assert.equal(result.records[0].epss,null);assert.equal(result.records[0].kev,null);assert.equal(result.records[0].applicability,"unknown");assert.deepEqual(result.records[0].configurations,c.configurations);});
test("dictionary fixture is possible identity only",()=>{const c={cpeName:CPE,cpeNameId:"11111111-1111-4111-8111-111111111111",deprecated:false,created:"2020-01-01T00:00:00",lastModified:"2020-01-01T00:00:00",titles:[{lang:"en",title:"Synthetic product"}]};const r=normalizeNVD(JSON.stringify({resultsPerPage:1,startIndex:0,totalResults:1,format:"NVD_CPE",version:"2.0",timestamp:"2026-12-02T00:00:00",products:[{cpe:c}]}),"discover",NOW);assert.equal(r.records[0].cpe,CPE);assert.equal(r.records[0].identity,"possible_identity");});
test("normalizer invalid and oversized provider pages reject",()=>{assert.throws(()=>normalizeNVD("x".repeat(262145),"cve",NOW));assert.throws(()=>normalizeNVD('{"format":"NVD_CVE","format":"NVD_CVE"}',"cve",NOW));});
test("conservative applicability never infers AND/ranges/negative safety",()=>{const literal={operator:"OR",cpeMatch:[{criteria:CPE,vulnerable:true}]};assert.equal(applicability(literal,CPE),"source_criterion_match");for(const n of [{...literal,operator:"AND"},{...literal,negate:true},{operator:"OR",cpeMatch:[{criteria:CPE,vulnerable:false}]},{operator:"OR",cpeMatch:[{criteria:CPE,vulnerable:true,versionStartIncluding:"1"}]}])assert.equal(applicability(n,CPE),"unknown");});
test("SQLite reserve commits before successful admission",()=>{const f=gateFixture();f.begin();f.reserve();assert.equal(f.gate.load().used,1);assert.equal(f.gate.load().leases[0].attempts,1);f.db.close();});
test("provider pacing/inflight and two-action limit",()=>{const f=gateFixture();f.begin();f.begin(B);code(()=>f.begin("c".repeat(32)),"action_limit");f.reserve();code(()=>f.reserve("nvd",U,B),"provider_busy");f.finish();code(()=>f.reserve("nvd",U,B),"provider_pacing");f.time(NOW+6101);f.reserve("nvd",U,B);assert.equal(f.gate.load().used,2);f.db.close();});
test("five total attempts per action",()=>{const f=gateFixture();f.begin();for(let i=0;i<5;i++){f.time(NOW+i*6101);f.reserve();f.finish();}f.time(NOW+5*6101);code(()=>f.reserve(),"action_budget");assert.equal(f.gate.load().used,5);f.db.close();});
test("daily global quota and UTC rollover",()=>{const f=gateFixture();const s=f.gate.load();s.used=s.providers.nvd.used=999;f.storage.sql.exec("UPDATE admission_state SET value=? WHERE id=1",JSON.stringify(s)).toArray();f.begin();f.reserve();f.finish();f.gate.apply({op:"cancel",action:A});code(()=>f.begin(B),"global_quota");f.time(NOW+86400000);f.begin(B);f.reserve("nvd",U,B);assert.equal(f.gate.load().used,1);f.db.close();});
test("clock rollback/nonfinite fail closed",()=>{const f=gateFixture();f.time(NOW-1);code(()=>f.begin(),"clock_rollback");f.time(NaN);code(()=>f.begin(),"clock_unavailable");assert.equal(f.gate.load().used,0);f.db.close();});
test("expired leases release concurrency but never refund",()=>{const f=gateFixture();f.begin();f.reserve();f.time(NOW+90001);f.begin(B);assert.equal(f.gate.load().used,1);assert.equal(f.gate.load().leases.length,1);code(()=>f.reserve(),"lease_unavailable");f.db.close();});
test("cancel charges remain and stale completion cannot release new work",()=>{const f=gateFixture();f.begin();f.reserve();f.gate.apply({op:"cancel",action:A});assert.equal(f.gate.load().used,1);f.time(NOW+6101);f.begin(B);code(()=>f.reserve("nvd",U,B),"provider_busy");f.finish();f.reserve("nvd",U,B);code(()=>f.finish(),"stale_completion");assert.equal(f.gate.load().providers.nvd.active.id,U);f.db.close();});
test("persistent breaker after provider failure",()=>{const f=gateFixture();f.begin();f.reserve();f.finish("failure");const restarted=new SQLiteAdmission(f.storage,f.clock);restarted.initialize();code(()=>restarted.apply({op:"reserve",action:A,provider:"nvd",ticket:U}),"circuit_open");f.time(NOW+60001);restarted.apply({op:"reserve",action:A,provider:"nvd",ticket:U});assert.equal(restarted.load().used,2);f.db.close();});
test("invalid/long Retry-After fails closed without early retry",()=>{const f=gateFixture();f.begin();f.reserve();f.finish("quota",86401);assert.equal(f.gate.load().providers.nvd.until,Number.MAX_SAFE_INTEGER);f.db.close();});
test("valid Retry-After honors complete delay",()=>{const f=gateFixture();f.begin();f.reserve();f.finish("quota",120);assert.equal(f.gate.load().providers.nvd.until,NOW+120000);f.db.close();});
test("SQLite write failure rolls back reservation",()=>{const f=gateFixture();f.begin();f.broken(true);code(()=>f.reserve(),"storage_unavailable");f.broken(false);assert.equal(f.gate.load().used,0);assert.equal(f.gate.load().providers.nvd.active,null);f.db.close();});
test("restart cannot reset committed quota",()=>{const f=gateFixture();f.begin();f.reserve();const other=new SQLiteAdmission(f.storage,f.clock);other.initialize();assert.equal(other.load().used,1);f.db.close();});
test("missing and corrupt rows never bootstrap quota again",()=>{for(const corrupt of [false,true]){const f=gateFixture();if(corrupt)f.db.exec("UPDATE admission_state SET value='not-json'");else f.db.exec("DELETE FROM admission_state");const other=new SQLiteAdmission(f.storage,f.clock);code(()=>other.initialize(),"storage_unavailable");f.db.close();}});
test("inconsistent persisted counters fail closed",()=>{const f=gateFixture();const s=f.gate.load();s.used=1;f.db.prepare("UPDATE admission_state SET value=?").run(JSON.stringify(s));code(()=>f.begin(),"storage_unavailable");f.db.close();});
test("concurrent Node requests reserve one provider attempt",async()=>{const f=gateFixture();f.begin();const results=await Promise.allSettled(Array.from({length:10},(_,i)=>Promise.resolve().then(()=>f.reserve("nvd",String(i).repeat(32)))));assert.equal(results.filter(r=>r.status==="fulfilled").length,1);assert.equal(f.gate.load().used,1);f.db.close();});
test("singleton binding never derives names from user data",()=>{const names=[];const stub={};assert.equal(admissionStub({ADMISSION:{idFromName:n=>{names.push(n);return 1;},get:()=>stub}}),stub);assert.deepEqual(names,["global-admission-v1"]);code(()=>admissionStub({}),"storage_unavailable");});
test("strict operation types/unknown fields",()=>{for(const op of [{op:"begin",id:[A]},{op:"begin",id:A,extra:1},{op:"reserve",action:A,provider:["nvd"],ticket:T}])assert.throws(()=>transition(initialState(NOW),op,NOW));});
test("DO storage errors redact original exceptions",async()=>{const o=new GlobalAdmission({storage:{transactionSync(){throw Error("PRIVATE_SECRET");}}},{});const r=await o.fetch(req({}, {path:"/v1/admission"}));assert.equal(r.status,503);assert.ok(!(await r.text()).includes("PRIVATE_SECRET"));});
test("backend/config excluded from Pages staging and no frontend activation",()=>{const workflow=fs.readFileSync('.github/workflows/update-intel.yml','utf8');assert.deepEqual((workflow.match(/^\s*cp .+$/gm)||[]).map(line=>line.trim()),['cp index.html _site/','cp -r assets _site/','cp -r data _site/']);assert.match(workflow,/--directory "_site"/);const html=fs.readFileSync('index.html','utf8');assert.doesNotMatch(html,/workers\.dev|backend\/cloudflare/);const config=JSON.parse(fs.readFileSync('backend/cloudflare/wrangler.jsonc','utf8').replace(/^\s*\/\/.*$/gm,''));assert.equal(config.workers_dev,false);assert.equal(config.observability.enabled,false);assert.equal(config.vars.EMERGENCY_STOP,true);assert.equal(config.vars.NVD_ENABLED,false);assert.deepEqual(config.migrations[0].new_sqlite_classes,["GlobalAdmission"]);});
test("no provider fetch/AI/logging/dependencies are wired",()=>{assert.equal(network,0);for(const name of ['worker','plans','admission','validation']){const source=fs.readFileSync(`backend/cloudflare/${name}.mjs`,'utf8');assert.doesNotMatch(source,/console\.|waitUntil|OPENROUTER|globalThis\.fetch|await fetch/);}assert.ok(!fs.existsSync('backend/cloudflare/node_modules'));});
test("explicit selection never guesses identity or chooses deprecated entries",()=>{const candidate={id:"11111111-1111-4111-8111-111111111111",provider:"nvd",cpe:CPE.replaceAll("*","-"),deprecated:false};assert.equal(selectCandidate([candidate],candidate.id,candidate.cpe).cpe,candidate.cpe);assert.throws(()=>selectCandidate([candidate],"unknown"));assert.throws(()=>selectCandidate([{...candidate,deprecated:true}],candidate.id));assert.throws(()=>selectCandidate([candidate,candidate],candidate.id));});
test("independent EPSS known zero/missing/history stay distinct",()=>{const r=normalizeEnrichment(JSON.stringify({status:"OK",data:[{cve:"CVE-1999-1234",epss:"0.0",percentile:"0.1",date:"2020-01-01"}]}),["CVE-1999-1234","CVE-1999-1235"],"2020-01-01",NOW);assert.equal(r[0].epss,0);assert.equal(r[0].kev,null);assert.equal(r[1].epss,null);assert.equal(r[1].epss_date,null);});
test("enrichment invented/duplicate/mismatched dates reject",()=>{const row={cve:"CVE-1999-1234",epss:"0.2",date:"2020-01-01"};for(const rows of [[row,row],[{...row,cve:"CVE-1999-9999"}],[{...row,date:"2020-01-02"}],[{...row,epss:true}],[{...row,epss:"NaN"}]])assert.throws(()=>normalizeEnrichment(JSON.stringify({status:"OK",data:rows}),[row.cve],"2020-01-01",NOW));});
test("excessive streamed chunks are bounded even with empty data",async()=>{let cancelled=false;const stream=new ReadableStream({pull(c){c.enqueue(new Uint8Array());},cancel(){cancelled=true;}});const request=new Request("https://research.example.invalid/v1/products/discover",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:stream,duplex:"half"});assert.equal((await worker.fetch(request)).status,413);assert.equal(cancelled,true);});
test("stalled request body receives bounded timeout and cancellation",async()=>{let cancelled=false;const stream=new ReadableStream({pull(){},cancel(){cancelled=true;}});const request=new Request("https://research.example.invalid/v1/products/discover",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:stream,duplex:"half"});const r=await worker.fetch(request);assert.equal(r.status,408);assert.equal((await r.json()).error,"body_timeout");assert.equal(cancelled,true);});

for(const until of [0,NOW+60000,NOW+600000,Number.MAX_SAFE_INTEGER]){
    test("neutral NVD finish preserves entire charged state except active ticket: "+until,t=>{
        const f=gateFixture();t.after(()=>f.db.close());
        f.begin();f.reserve();
        // Model a restriction already present at completion, never bypass reserve.
        const expected=f.gate.load();
        expected.providers.nvd.until=until;
        f.db.prepare("UPDATE admission_state SET value=? WHERE id=1").run(JSON.stringify(expected));
        assert.deepEqual(f.finish("local_rejection"),{released:true});
        expected.providers.nvd.active=null;
        assert.deepEqual(f.gate.load(),expected);
        code(()=>f.finish("local_rejection"),"stale_completion");
        code(()=>f.reserve("nvd",U),until?"circuit_open":"provider_pacing");
        f.begin(B);code(()=>f.begin("c".repeat(32)),"action_limit");
        assert.equal(f.gate.load().used,1);
    });
}
test("neutral release rejects mismatches, retries, wrong providers and stale tickets",t=>{
    const f=gateFixture();t.after(()=>f.db.close());f.begin();f.reserve();f.reserve("first",U);
    const s=f.gate.load();
    for(const edit of [{action:B},{ticket:U},{ticket:"bad"},{provider:"first",ticket:U},{retry_after:5},{outcome:"other"}]){
        assert.throws(()=>f.gate.apply({op:"finish",action:A,ticket:T,provider:"nvd",outcome:"local_rejection",...edit}));
        assert.deepEqual(f.gate.load(),s);
    }
    f.time(NOW+90000);code(()=>f.finish("local_rejection"),"stale_completion");
    assert.equal(f.gate.load().used,2);
});
test("public discovery cannot request neutral accounting or partial mode",async()=>{
    for(const extra of [{outcome:"local_rejection"},{partial:true},{op:"finish"}]){
        const response=await worker.fetch(req({...body,...extra}),{API_ENABLED:true,EMERGENCY_STOP:false});
        assert.equal(response.status,400);
    }
});

const forever=Number.MAX_SAFE_INTEGER;
for(const [outcome,wait,delay] of [
    ["ok",undefined,0],["local_rejection",undefined,0],["failure",undefined,60000],
    ["local_capacity",undefined,90000],["local_unusable",undefined,90000],
    ["quota",120,120000],["quota",undefined,forever]
])test("older completion cannot shorten a restriction: "+outcome+" "+wait,t=>{
    const f=gateFixture();t.after(()=>f.db.close());f.begin();f.reserve();
    for(const until of [0,NOW+10000,NOW+3600000,forever]){
        const expected=f.gate.load();
        expected.providers.nvd.until=until;
        const before=JSON.stringify(expected);
        f.db.prepare("UPDATE admission_state SET value=? WHERE id=1").run(before);
        f.time(NOW+1234);f.finish(outcome,wait);
        expected.last=NOW+1234;
        expected.providers.nvd.active=null;
        expected.providers.nvd.until=Math.max(until,delay===forever?forever:delay?expected.last+delay:0);
        assert.deepEqual(f.gate.load(),expected);
        code(()=>f.finish(outcome,wait),"stale_completion");
        f.db.prepare("UPDATE admission_state SET value=? WHERE id=1").run(before);
    }
});
for(const outcome of ["local_capacity","local_unusable"]){
    test(outcome+" preserves ticket checks and rejects Discovery injection",async t=>{
        const f=gateFixture();t.after(()=>f.db.close());f.begin();f.reserve();f.reserve("first",U);
        const before=f.gate.load();
        for(const extra of [{action:B},{ticket:U},{provider:"first",ticket:U},{retry_after:5}]){
            assert.throws(()=>f.gate.apply({op:"finish",action:A,provider:"nvd",ticket:T,outcome,...extra}));
            assert.deepEqual(f.gate.load(),before);
        }
        f.time(NOW+90000);code(()=>f.finish(outcome),"stale_completion");
        assert.equal(f.gate.load().used,2);
        assert.equal((await worker.fetch(req({...body,outcome}),{API_ENABLED:true,EMERGENCY_STOP:false})).status,400);
    });
    test(outcome+" survives restart, UTC reset and rollback",t=>{
        const f=gateFixture();t.after(()=>f.db.close());
        const midnight=NOW+86400000;
        f.time(midnight-1000);f.begin();f.reserve();f.finish(outcome);
        const gate=new SQLiteAdmission(f.storage,f.clock);gate.initialize();
        assert.equal(gate.load().used,1);
        f.time(midnight);gate.apply({op:"begin",id:B});
        assert.equal(gate.load().used,0);assert.equal(gate.load().providers.nvd.until,midnight+89000);
        const reserve=()=>gate.apply({op:"reserve",action:B,ticket:U,provider:"nvd"});
        f.time(midnight-1);code(reserve,"clock_rollback");
        f.time(midnight+88999);code(reserve,"circuit_open");
        f.time(midnight+89000);reserve();assert.equal(gate.load().used,1);
    });
}

// Half-open UTC day. Each operation is instantaneous, each action fresh.
// Advance only to the deadlines actually returned by admission.
for(const [sequence,hour,day] of [
    [["ok"],591,1000],[["local_rejection"],591,1000],[["failure"],60,1000],
    [["local_capacity"],40,960],[["local_unusable"],40,960],
    [["quota"],4,96],[["indefinite"],1,1],
    [["ok","local_capacity"],76,1000],[[...Array(9).fill("ok"),"failure"],317,1000]
])test("admission simulation: "+sequence.join("/"),()=>{
    let state=initialState(NOW),at=NOW,firstHour=0;
    const apply=op=>{state=transition(state,op,at).state;};
    while(at<NOW+86400000&&state.used<1000){
        const outcome=sequence[state.used%sequence.length];
        const action=String(state.used).padStart(32,"a"),ticket=String(state.used).padStart(32,"b");
        apply({op:"begin",id:action});
        const identity={action,ticket,provider:"nvd"};
        apply({op:"reserve",...identity});
        if(at<NOW+3600000)firstHour++;
        apply({op:"finish",...identity,outcome:outcome==="indefinite"?"quota":outcome,...(outcome==="quota"?{retry_after:900}:{})});
        apply({op:"cancel",action});
        const p=state.providers.nvd;
        at=Math.max(p.until,p.next);
    }
    assert.equal(firstHour,hour);assert.equal(state.used,day);assert.equal(state.providers.nvd.used,day);
    if(day===1000)code(()=>apply({op:"begin",id:A}),"global_quota");
    if(sequence[0]==="indefinite")assert.equal(at,forever);
});
