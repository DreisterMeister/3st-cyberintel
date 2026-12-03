// Native Node SQLite/auth fixtures, NOT actual workerd/Cloudflare acceptance.
import {test} from "node:test";
import assert from "node:assert/strict";
import {timingSafeEqual} from "node:crypto";
import {DatabaseSync} from "node:sqlite";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import harness,{authenticate,GlobalAdmission} from "../backend/cloudflare/fixtures/harness.mjs";
import {FIXTURE_IDS} from "../backend/cloudflare/fixtures/scenarios.mjs";
Object.defineProperty(crypto.subtle,"timingSafeEqual",{value:timingSafeEqual,configurable:true});
const SECRET="a".repeat(64),flags={FIXTURE_AUTH:SECRET,EMERGENCY_STOP:true,API_ENABLED:false,NVD_ENABLED:false,FIRST_ENABLED:false,GITHUB_ENABLED:false,OSV_ENABLED:false};
let network=0;globalThis.fetch=async()=>{network++;throw Error("External network forbidden");};
const req=(body={fixture_id:"admission"},options={})=>new Request("https://fixture.invalid"+(options.path??"/_fixtures"),{method:options.method??"POST",headers:{Authorization:"Bearer "+SECRET,"Content-Type":"application/json",...options.headers},...(options.method==='GET'?{}:{body:options.raw??JSON.stringify(body)}),signal:options.signal});
function storageFixture(filename=":memory:"){
    const db=new DatabaseSync(filename);let broken=false;
    const audit={statements:0,returnedRows:0};
    const storage={sql:{exec(sql,...args){if(broken)throw Error("PRIVATE_STORAGE_CANARY");const rows=db.prepare(sql).all(...args);audit.statements++;audit.returnedRows+=rows.length;return{toArray:()=>rows};}},transactionSync(fn){db.exec("BEGIN IMMEDIATE");try{const out=fn();db.exec("COMMIT");return out;}catch(e){db.exec("ROLLBACK");throw e;}}};
    const object=new GlobalAdmission({storage},{});let calls=0;
    const env={...flags,ADMISSION:{idFromName(name){assert.equal(name,"global-admission-v1");return name;},get(){return{fetch(r){calls++;return object.fetch(r);}};}}};
    return{db,storage,object,env,audit,calls:()=>calls,broken:v=>broken=v,close:()=>db.close()};
}
const internal=id=>new Request("https://fixture.invalid/internal-fixture",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({fixture_id:id})});

test("missing secret fails before body/DO and never reflects token",async()=>{const r=await harness.fetch(req(),{});assert.equal(r.status,503);assert.equal((await r.json()).error,"fixture_secret_missing");});
test("native timing-safe primitive required",()=>assert.throws(()=>authenticate(req(),flags,{}),e=>e.code==="fixture_auth_unavailable"));
test("auth uses actual Node native timingSafeEqual with fixed bytes",()=>assert.doesNotThrow(()=>authenticate(req(),flags,{timingSafeEqual})));
for(const token of ["", "Bearer "+"b".repeat(64), "Bearer "+"a".repeat(63), "Bearer "+"a".repeat(65), "Basic "+SECRET, "Bearer "+"A".repeat(64)])test("reject malformed/wrong auth "+token.length,async()=>{
    const f=storageFixture();try{const r=await harness.fetch(req({}, {headers:{Authorization:token}}),f.env);assert.equal(r.status,401);assert.equal(f.calls(),0);assert.ok(!(await r.text()).includes(SECRET));}finally{f.close();}
});
test("auth rejection never reads a hostile request body",async()=>{
    let read=false;const request={headers:new Headers(),get body(){read=true;throw Error();}};
    const r=await harness.fetch(request,flags);assert.equal(r.status,401);assert.equal(read,false);
});
for(const key of ["API_ENABLED","NVD_ENABLED","FIRST_ENABLED","GITHUB_ENABLED","OSV_ENABLED","EMERGENCY_STOP"])test("flag boundary "+key,async()=>{
    const f=storageFixture();try{const r=await harness.fetch(req(),{...f.env,[key]:!f.env[key]});assert.equal(r.status,503);assert.equal(f.calls(),0);}finally{f.close();}
});
for(const [name,body,options,status] of [
    ["unknown fixture",{fixture_id:"arbitrary-sql"},{},400],
    ["extra SQL field",{fixture_id:"admission",sql:"DELETE FROM admission_state"},{},400],
    ["caller clock",{fixture_id:"admission",now:0},{},400],
    ["duplicate field",{}, {raw:'{"fixture_id":"admission","fixture_id":"clock"}'},400],
    ["malformed",{}, {raw:"{"},400],
    ["oversize",{}, {raw:" ".repeat(129)},413],
    ["media",{}, {headers:{"Content-Type":"text/plain"}},415],
    ["compressed",{}, {headers:{"Content-Encoding":"gzip"}},415],
    ["wrong route",{}, {path:"/v1/admission"},400],
    ["query",{}, {path:"/_fixtures?token=PRIVATE"},400],
    ["GET",{}, {method:"GET"},400],
    ["cookie",{}, {headers:{Cookie:"PRIVATE"}},400]
])test(name,async()=>{const f=storageFixture();try{const r=await harness.fetch(req(body,options),f.env);assert.equal(r.status,status);assert.equal(f.calls(),0);}finally{f.close();}});
for(const id of FIXTURE_IDS)test("fixed synthetic SQL/runtime-shim scenario "+id,async()=>{
    const f=storageFixture();try{
        if(id==="state-read")assert.equal((await harness.fetch(req({fixture_id:"state-write"}),f.env)).status,200);
        const r=await harness.fetch(req({fixture_id:id}),f.env);assert.equal(r.status,200,await r.clone().text());assert.deepEqual(await r.json(),{schema_version:1,fixture_id:id,passed:true});
        const state=JSON.parse(f.db.prepare("SELECT value FROM admission_state WHERE id=1").get().value);assert.equal(state.used,0);assert.equal(state.leases.length,0);
        assert.equal(r.headers.get("Access-Control-Allow-Origin"),null);assert.equal(r.headers.get("Cache-Control"),"no-store");
    }finally{f.close();}
});
test("persisted invocation meter rejects cap and restart cannot reset it",async()=>{
    const f=storageFixture();try{f.db.prepare("UPDATE fixture_meter SET calls=200 WHERE id=1").run();let r=await f.object.fetch(internal("clock"));assert.equal(r.status,429);const restarted=new GlobalAdmission({storage:f.storage},{});r=await restarted.fetch(internal("clock"));assert.equal(r.status,429);assert.equal(f.db.prepare("SELECT calls FROM fixture_meter").get().calls,200);}finally{f.close();}
});
test("last admitted call consumes slot even when fixture fails",async()=>{
    const f=storageFixture();try{f.db.prepare("UPDATE fixture_meter SET calls=199 WHERE id=1").run();const r=await f.object.fetch(internal("state-read"));assert.equal(r.status,503);assert.equal(f.db.prepare("SELECT calls FROM fixture_meter").get().calls,200);}finally{f.close();}
});
test("expired window and clock rollback fail closed",async()=>{
    for(const mutate of ["UPDATE fixture_meter SET started=started-1800001,last=last-1800001", "UPDATE fixture_meter SET last=last+60000"]){const f=storageFixture();try{f.db.exec(mutate);assert.equal((await f.object.fetch(internal("clock"))).status,429);}finally{f.close();}}
});
test("missing/corrupt meter does not reinitialize",async()=>{
    for(const sql of ["DELETE FROM fixture_meter", "UPDATE fixture_meter SET calls=-1"]){const f=storageFixture();try{f.db.exec(sql);const restarted=new GlobalAdmission({storage:f.storage},{});assert.notEqual((await restarted.fetch(internal("clock"))).status,200);}finally{f.close();}}
});
test("storage failure is safe and does not return private exception",async()=>{
    const f=storageFixture();try{f.broken(true);const r=await harness.fetch(req(),f.env);assert.equal(r.status,503);assert.ok(!(await r.text()).includes("PRIVATE_STORAGE_CANARY"));}finally{f.close();}
});
test("cancelled request cannot invoke DO",async()=>{
    const f=storageFixture();try{const c=new AbortController();c.abort();assert.equal((await harness.fetch(req({}, {signal:c.signal}),f.env)).status,408);assert.equal(f.calls(),0);}finally{f.close();}
});
test("busy singleton cannot interleave scratch writes",async()=>{
    const f=storageFixture();try{f.object.running=true;assert.equal((await f.object.fetch(internal("admission"))).status,409);assert.equal(f.db.prepare("SELECT calls FROM fixture_meter").get().calls,0);}finally{f.close();}
});
test("unexpected internal result is not reflected",async()=>{
    const env={...flags,ADMISSION:{idFromName:()=>"fixed",get:()=>({fetch:async()=>new Response(JSON.stringify({schema_version:1,fixture_id:"admission",passed:true,private:"PRIVATE_RESULT_CANARY"}))})}};
    const r=await harness.fetch(req(),env);assert.equal(r.status,503);assert.ok(!(await r.text()).includes("PRIVATE_RESULT_CANARY"));
});
test("file-backed SQLite restart preserves synthetic marker and meter",async()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"cyberintel-fixture-")),file=path.join(dir,"state.sqlite");
    try{let f=storageFixture(file);try{assert.equal((await harness.fetch(req({fixture_id:"state-write"}),f.env)).status,200);}finally{f.close();}f=storageFixture(file);try{assert.equal((await harness.fetch(req({fixture_id:"state-read"}),f.env)).status,200);assert.equal(f.db.prepare("SELECT calls FROM fixture_meter").get().calls,2);}finally{f.close();}}finally{
        const resolved=fs.realpathSync(dir);assert.equal(path.dirname(resolved),fs.realpathSync(os.tmpdir()));assert.ok(path.basename(resolved).startsWith("cyberintel-fixture-"));fs.rmSync(resolved,{recursive:true,force:true,maxRetries:3,retryDelay:20});
    }
});
test("no scenario uses external transport",()=>assert.equal(network,0));
test("minimal smoke source bounds use only two fixed singleton tables",async()=>{
    const f=storageFixture();try{
        assert.equal((await harness.fetch(req({}, {headers:{Authorization:""}}),f.env)).status,401);
        assert.equal(f.calls(),0);
        for(const id of ["http-disabled","http-boundary","normalization"])assert.equal((await harness.fetch(req({fixture_id:id}),f.env)).status,200);
        assert.equal(f.calls(),3);assert.ok(f.audit.statements<40);assert.ok(f.audit.returnedRows<100);
        assert.deepEqual(f.db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").all().map(r=>r.name),["admission_state","fixture_meter"]);
        assert.equal(JSON.parse(f.db.prepare("SELECT value FROM admission_state WHERE id=1").get().value).used,0);
        assert.equal(f.db.prepare("SELECT calls FROM fixture_meter WHERE id=1").get().calls,3);
        const pages=f.db.prepare('PRAGMA page_count').get().page_count,size=f.db.prepare('PRAGMA page_size').get().page_size;
        assert.ok(pages*size<1048576);
        // Native SQLite/source bound evidence, NOT Cloudflare billed rows/CPU.
    }finally{f.close();}
});
