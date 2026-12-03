// Temporary fixture artifact only. Never included in the disabled release graph.
import {Failure,reject,readJSON,keys} from "../validation.mjs";
import {GlobalAdmission as ReleaseAdmission,admissionStub} from "../admission.mjs";
import {FIXTURE_IDS,runScenario} from "./scenarios.mjs";

const TOKEN=/^[a-f0-9]{64}$/,encoder=new TextEncoder();
export function authenticate(request,env,subtle=crypto.subtle){
    if(typeof env.FIXTURE_AUTH!=="string"||!TOKEN.test(env.FIXTURE_AUTH))reject("fixture_secret_missing",503);
    const header=request.headers.get("Authorization");
    if(typeof header!=="string"||!/^Bearer [a-f0-9]{64}$/.test(header))reject("fixture_unauthorized",401);
    if(typeof subtle.timingSafeEqual!=="function")reject("fixture_auth_unavailable",503);
    // Fixed-length bytes; use workerd's native timing-safe primitive, fail closed
    // if unavailable. No JavaScript timing-comparison fallback.
    if(!subtle.timingSafeEqual(encoder.encode(env.FIXTURE_AUTH),encoder.encode(header.slice(7))))reject("fixture_unauthorized",401);
}
function response(status,value){return new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'"}});}
export default {
    async fetch(request,env){
        try{
            authenticate(request,env);
            if(env.EMERGENCY_STOP!==true||env.API_ENABLED!==false||['NVD','FIRST','GITHUB','OSV'].some(p=>env[p+'_ENABLED']!==false))reject("fixture_flags_invalid",503);
            const url=new URL(request.url);
            if(request.method!=="POST"||url.pathname!=="/_fixtures"||url.search||request.headers.has("Cookie"))reject();
            if(request.headers.get("Content-Type")!=="application/json"||request.headers.has("Content-Encoding"))reject("unsupported_media_type",415);
            const input=await readJSON(request,128);keys(input,["fixture_id"]);
            if(!FIXTURE_IDS.includes(input.fixture_id))reject("unknown_fixture",400);
            if(request.signal.aborted)reject("cancelled",408);
            const result=await admissionStub(env).fetch(new Request("https://fixture.invalid/internal-fixture",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(input)}));
            // Only a bounded allowlisted result is returned; never reflect DO text/errors.
            const value=await result.json();
            if(result.status!==200||value?.schema_version!==1||value.fixture_id!==input.fixture_id||value.passed!==true||Object.keys(value).some(k=>!['schema_version','fixture_id','passed'].includes(k)))reject("fixture_failed",503);
            return response(200,value);
        }catch(error){return response(error instanceof Failure?error.status:503,{schema_version:1,status:"unavailable",error:error instanceof Failure?error.code:"fixture_failed"});}
    }
};

export class GlobalAdmission extends ReleaseAdmission {
    constructor(ctx,env){
        super(ctx,env);this.storage=ctx.storage;
        try{this.storage.transactionSync(()=>{
            const tables=this.storage.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='fixture_meter'").toArray();
            if(!tables.length){
                const now=Date.now();if(!Number.isSafeInteger(now)||now<0)reject();
                this.storage.sql.exec("CREATE TABLE fixture_meter (id INTEGER PRIMARY KEY CHECK(id=1), started INTEGER NOT NULL, last INTEGER NOT NULL, calls INTEGER NOT NULL)");
                this.storage.sql.exec("INSERT INTO fixture_meter (id,started,last,calls) VALUES (1,?,?,0)",now,now);
            }
        });}catch{this.ready=false;}
    }
    async fetch(request){
        if(this.running)return response(409,{schema_version:1,status:"unavailable",error:"fixture_busy"});
        this.running=true;
        try{
            if(!this.ready||request.method!=="POST"||new URL(request.url).pathname!=="/internal-fixture"||request.headers.get("Content-Type")!=="application/json")reject("fixture_failed",503);
            const input=await readJSON(request,128);keys(input,["fixture_id"]);
            if(!FIXTURE_IDS.includes(input.fixture_id))reject("unknown_fixture",400);
            // One persisted meter on the same singleton, never per-isolate limits.
            // A restart or secret rotation does NOT reset the 200-call/30-minute cap.
            this.storage.transactionSync(()=>{
                const rows=this.storage.sql.exec("SELECT started,last,calls FROM fixture_meter WHERE id=1").toArray(),now=Date.now();
                if(!Number.isSafeInteger(now)||now<0)reject("fixture_window_closed",503);
                if(rows.length===0){
                    reject("fixture_meter_missing",503);
                }
                if(rows.length!==1)reject("fixture_failed",503);
                const m=rows[0];
                if(!Number.isSafeInteger(m.started)||!Number.isSafeInteger(m.last)||!Number.isSafeInteger(m.calls)||m.started<0||m.last<m.started||m.calls<0||m.calls>=200||now<m.last||now-m.started>=1800000)reject("fixture_window_closed",429);
                this.storage.sql.exec("UPDATE fixture_meter SET last=?,calls=? WHERE id=1",now,m.calls+1);
            });
            await runScenario(input.fixture_id,this.storage);
            return response(200,{schema_version:1,fixture_id:input.fixture_id,passed:true});
        }catch(error){return response(error instanceof Failure?error.status:503,{schema_version:1,status:"unavailable",error:error instanceof Failure?error.code:"fixture_failed"});}
        finally{this.running=false;}
    }
}
