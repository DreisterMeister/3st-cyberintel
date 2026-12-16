import {Failure,keys,reject,strictJSON,readJSON} from "./validation.mjs";
// Conservative planning ceilings, not permission from an upstream provider.
export const PROVIDERS=Object.freeze({nvd:6100,first:1000,github:61000,osv:1000});
const ID=/^[a-f0-9]{32}$/,DAY=86400000,LEASE=90000;
const validID=value=>typeof value==="string"&&ID.test(value);
const integer=(v,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(v)&&v>=0&&v<=max;
function clock(now){if(!integer(now))reject("clock_unavailable",503);}
export function initialState(now){clock(now);return{version:1,day:Math.floor(now/DAY),last:now,used:0,leases:[],providers:Object.fromEntries(Object.keys(PROVIDERS).map(p=>[p,{next:0,until:0,used:0,active:null}]))};}
export function validateState(state){
    try{
        keys(state,["version","day","last","used","leases","providers"]);if(state.version!==1||!integer(state.last)||state.day!==Math.floor(state.last/DAY)||!integer(state.used,1000)||!Array.isArray(state.leases)||state.leases.length>2)throw Error();
        const ids=new Set();for(const lease of state.leases){keys(lease,["id","expires","attempts","cancelled"]);if(!validID(lease.id)||ids.has(lease.id)||typeof lease.cancelled!=="boolean"||!integer(lease.expires)||lease.expires<=state.last||lease.expires>state.last+LEASE||!integer(lease.attempts,5))throw Error();ids.add(lease.id);}
        keys(state.providers,Object.keys(PROVIDERS));let used=0;const tickets=new Set();
        for(const provider of Object.keys(PROVIDERS)){
            const p=state.providers[provider];keys(p,["next","until","used","active"]);if(!integer(p.next)||!integer(p.until)||!integer(p.used,provider==="github"?40:1000))throw Error();used+=p.used;
            if(p.active!==null){keys(p.active,["id","action","expires"]);const lease=state.leases.find(l=>l.id===p.active.action);if(!validID(p.active.id)||tickets.has(p.active.id)||!lease||p.active.expires!==lease.expires||lease.attempts<1)throw Error();tickets.add(p.active.id);}
        }
        if(used!==state.used)throw Error();return state;
    }catch{reject("storage_unavailable",503);}
}
export function transition(previous,op,now){
    clock(now);validateState(previous);if(now<previous.last)reject("clock_rollback",503);
    const state=structuredClone(previous);state.last=now;
    if(Math.floor(now/DAY)!==state.day){state.day=Math.floor(now/DAY);state.used=0;for(const p of Object.values(state.providers))p.used=0;}
    state.leases=state.leases.filter(l=>l.expires>now);for(const p of Object.values(state.providers))if(p.active?.expires<=now)p.active=null;
    if(!op||typeof op.op!=="string")reject();let result;
    if(op.op==="begin"){
        keys(op,["op","id"]);if(!validID(op.id))reject();if(state.used>=1000)reject("global_quota",429);if(state.leases.length>=2)reject("action_limit",429);if(state.leases.some(l=>l.id===op.id))reject();
        const lease={id:op.id,expires:now+LEASE,attempts:0,cancelled:false};state.leases.push(lease);result={action:lease.id,expires:lease.expires};
    }else if(op.op==="reserve"){
        keys(op,["op","action","provider","ticket"]);if(!validID(op.action)||!validID(op.ticket)||typeof op.provider!=="string"||!Object.hasOwn(PROVIDERS,op.provider))reject();
        const lease=state.leases.find(l=>l.id===op.action);if(!lease||lease.cancelled)reject("lease_unavailable",409);
        const p=state.providers[op.provider];if(now<p.until)reject("circuit_open",503);if(p.active)reject("provider_busy",429);if(now<p.next)reject("provider_pacing",429);
        if(lease.attempts>=5)reject("action_budget",429);if(state.used>=1000||p.used>=(op.provider==="github"?40:1000))reject("global_quota",429);
        if(Object.values(state.providers).some(v=>v.active?.id===op.ticket))reject();
        // Charge before any possible future upstream dispatch. Never refund.
        state.used++;p.used++;lease.attempts++;p.next=now+PROVIDERS[op.provider];p.active={id:op.ticket,action:op.action,expires:lease.expires};result={ticket:op.ticket,expires:lease.expires};
    }else if(op.op==="finish"){
        keys(op,["op","action","provider","ticket","outcome"],["retry_after"]);
        if(typeof op.provider!=="string"||!Object.hasOwn(PROVIDERS,op.provider))reject();
        // Tickets identify a provider, not a query type. The private caller
        // restricts local outcomes to historical CVE processing.
        if(["local_rejection","local_capacity","local_unusable"].includes(op.outcome)){
            if(op.provider!=="nvd"||Object.hasOwn(op,"retry_after"))reject();
        }else if(!['ok','failure','quota'].includes(op.outcome))reject();
        const p=state.providers[op.provider];if(!p.active||p.active.action!==op.action||p.active.id!==op.ticket)reject("stale_completion",409);
        p.active=null;
        // Completion cannot revoke a longer restriction, including a legacy
        // indefinite one. Pacing and spent reservations remain independent.
        let deadline=0;
        if(op.outcome==="failure")deadline=now+60000;
        if(op.outcome==="local_capacity"||op.outcome==="local_unusable")deadline=now+90000;
        if(op.outcome==="quota")deadline=integer(op.retry_after,86400)?now+Math.max(60000,op.retry_after*1000):Number.MAX_SAFE_INTEGER;
        p.until=Math.max(p.until,deadline);
        state.leases=state.leases.filter(l=>!l.cancelled||Object.values(state.providers).some(v=>v.active?.action===l.id));
        result={released:true};
    }else if(op.op==="cancel"){
        keys(op,["op","action"]);if(!validID(op.action)||!state.leases.some(l=>l.id===op.action))reject("lease_unavailable",409);
        // Cancellation is not proof that a future transport stopped. Keep its
        // in-flight slot until matching completion or lease expiry; never refund.
        state.leases.find(l=>l.id===op.action).cancelled=true;
        state.leases=state.leases.filter(l=>l.id!==op.action||Object.values(state.providers).some(v=>v.active?.action===l.id));result={cancelled:true};
    }else reject();
    validateState(state);return{state,result};
}
// One singleton SQLite DO authority: no in-memory fallback and no await in a transaction.
export class SQLiteAdmission {
    constructor(storage,clockSource=Date.now){this.storage=storage;this.clock=clockSource;}
    initialize(){return this.storage.transactionSync(()=>{
        const tables=this.storage.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='admission_state'").toArray();
        if(!tables.length){this.storage.sql.exec("CREATE TABLE admission_state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)");this.storage.sql.exec("INSERT INTO admission_state (id,value) VALUES (1,?)",JSON.stringify(initialState(this.clock())));}
        // Existing schema with a missing/corrupt row must never reset quota.
        this.load();
    });}
    load(){try{const rows=this.storage.sql.exec("SELECT value FROM admission_state WHERE id=1").toArray();if(rows.length!==1||typeof rows[0].value!=="string"||rows[0].value.length>8192)reject();return validateState(strictJSON(rows[0].value));}catch{reject("storage_unavailable",503);}}
    apply(op){try{return this.storage.transactionSync(()=>{const next=transition(this.load(),op,this.clock());this.storage.sql.exec("UPDATE admission_state SET value=? WHERE id=1",JSON.stringify(next.state));return next.result;});}catch(error){if(error instanceof Failure)throw error;reject("storage_unavailable",503);}}
}
export function admissionStub(env){if(!env.ADMISSION?.idFromName||!env.ADMISSION?.get)reject("storage_unavailable",503);return env.ADMISSION.get(env.ADMISSION.idFromName("global-admission-v1"));}
export class GlobalAdmission {
    constructor(ctx,env){this.gate=new SQLiteAdmission(ctx.storage);try{this.gate.initialize();this.ready=true;}catch{this.ready=false;}}
    async fetch(request){
        const headers={"Content-Type":"application/json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"};
        try{
            if(!this.ready)reject("storage_unavailable",503);
            if(request.method!=="POST"||new URL(request.url).pathname!=="/v1/admission"||request.headers.get("Content-Type")!=="application/json"||request.headers.has("Content-Encoding"))reject();
            const result=this.gate.apply(await readJSON(request));return new Response(JSON.stringify({schema_version:1,status:"admission_only",result}),{headers});
        }catch(error){return new Response(JSON.stringify({schema_version:1,status:"unavailable",error:error instanceof Failure?error.code:"storage_unavailable"}),{status:error instanceof Failure?error.status:503,headers});}
    }
}
