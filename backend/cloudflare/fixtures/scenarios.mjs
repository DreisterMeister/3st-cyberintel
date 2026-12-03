// Fixed synthetic cases. No external requests, arbitrary SQL/clock/state input,
// production admission resets or new namespace. Scratch rows contain fixtures only.
import {SQLiteAdmission,initialState} from "../admission.mjs";
import {Failure} from "../validation.mjs";
import {normalizeEnrichment} from "../plans.mjs";
import {ORIGIN} from "../worker.mjs";
import {default as release} from "../worker.mjs";

export const FIXTURE_IDS=Object.freeze(["http-disabled","http-boundary","normalization","sql-atomicity","state-write","state-read","admission","concurrency","global-quota","leases","breakers","clock","storage","utc"]);
const NOW=Date.parse("2026-12-03T00:00:00Z"),A="a".repeat(32),B="b".repeat(32),T="1".repeat(32);
function check(value){if(!value)throw Error("fixture_failed");}
function fails(fn,code){let observed=false;try{fn();}catch(e){observed=e instanceof Failure&&e.code===code;}check(observed);}

export async function runScenario(id,storage){
    if(!FIXTURE_IDS.includes(id))throw Error("unknown_fixture");
    if(id==="http-disabled"){
        const r=await release.fetch(new Request("https://fixture.invalid/v1/products/discover",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:JSON.stringify({schema_version:1,action:"discover",vendor:"Synthetic",product:"Product",version:"1.0"})}));
        check(r.status===503&&(await r.json()).error==="foundation_disabled");return;
    }
    if(id==="normalization"){
        const r=normalizeEnrichment(JSON.stringify({status:"OK",data:[]}),["CVE-1999-1234"],null,NOW);check(r.length===1&&r[0].epss===null&&r[0].kev===null);return;
    }
    if(id==="http-boundary"){
        const body=JSON.stringify({schema_version:1,action:"discover",vendor:"Synthetic",product:"Product",version:"1.0"});
        for(const [bytes,status] of [[8192,503],[8193,413]]){
            const r=await release.fetch(new Request("https://fixture.invalid/v1/products/discover",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json"},body:body+" ".repeat(bytes-body.length)}));check(r.status===status);
        }return;
    }
    storage.sql.exec("CREATE TABLE IF NOT EXISTS fixture_probe (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)");
    if(id==="state-write"){
        storage.transactionSync(()=>storage.sql.exec("INSERT INTO fixture_probe (id,value) VALUES (1,1) ON CONFLICT(id) DO UPDATE SET value=value+1"));return;
    }
    if(id==="state-read"){
        const rows=storage.sql.exec("SELECT value FROM fixture_probe WHERE id=1").toArray();check(rows.length===1&&rows[0].value>=1);return;
    }
    if(id==="sql-atomicity"){
        storage.sql.exec("DELETE FROM fixture_probe WHERE id=2");
        try{storage.transactionSync(()=>{storage.sql.exec("INSERT INTO fixture_probe (id,value) VALUES (2,1)");throw Error("fixed_rollback");});}catch{/* Verify actual persisted rollback below. */}
        check(storage.sql.exec("SELECT value FROM fixture_probe WHERE id=2").toArray().length===0);return;
    }
    // Reinitialize a fixed synthetic scratch table only. Never touch admission_state
    // or fixture_meter. Limits below exercise production SQLiteAdmission transitions.
    let now=NOW,broken=false;
    storage.transactionSync(()=>{
        storage.sql.exec("CREATE TABLE IF NOT EXISTS fixture_scenario_state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)");
        const state=initialState(now);
        if(id==="global-quota"){state.used=1000;state.providers.nvd.used=1000;}
        storage.sql.exec("INSERT INTO fixture_scenario_state (id,value) VALUES (1,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value",JSON.stringify(state));
    });
    const shim={transactionSync:fn=>storage.transactionSync(fn),sql:{exec(sql,...args){
        if(broken&&sql.startsWith("UPDATE"))throw Error("fixed_storage_fault");
        return storage.sql.exec(sql.replace(/\badmission_state\b/g,"fixture_scenario_state"),...args);
    }}};
    const gate=new SQLiteAdmission(shim,()=>now);
    const begin=(id=A)=>gate.apply({op:"begin",id});
    const reserve=()=>gate.apply({op:"reserve",action:A,provider:"nvd",ticket:T});
    const finish=()=>gate.apply({op:"finish",action:A,provider:"nvd",ticket:T,outcome:"ok"});
    if(id==="global-quota"){fails(()=>begin(),"global_quota");return;}
    if(id==="clock"){now--;fails(()=>begin(),"clock_rollback");return;}
    if(id==="storage"){broken=true;fails(()=>begin(),"storage_unavailable");check(gate.load().leases.length===0);return;}
    begin();
    if(id==="admission"){reserve();finish();check(gate.load().used===1);fails(reserve,"provider_pacing");return;}
    if(id==="concurrency"){
        // Concurrent API submissions share one real DO. Each SQL transition is
        // synchronous/atomic. This bounded batch is not a distributed guarantee.
        const results=await Promise.allSettled([B,"c".repeat(32),"d".repeat(32)].map(key=>Promise.resolve().then(()=>begin(key))));
        check(results.filter(r=>r.status==="fulfilled").length===1);check(gate.load().leases.length===2);return;
    }
    if(id==="leases"){reserve();gate.apply({op:"cancel",action:A});check(gate.load().providers.nvd.active!==null);now+=90001;begin(B);check(gate.load().providers.nvd.active===null&&gate.load().used===1);return;}
    if(id==="breakers"){reserve();gate.apply({op:"finish",action:A,provider:"nvd",ticket:T,outcome:"quota",retry_after:120});now+=6100;fails(reserve,"circuit_open");check(gate.load().providers.nvd.until===NOW+120000);return;}
    if(id==="utc"){reserve();finish();now+=86400000;begin(B);check(gate.load().used===0&&gate.load().day===Math.floor(now/86400000));return;}
    throw Error("fixture_failed");
}
