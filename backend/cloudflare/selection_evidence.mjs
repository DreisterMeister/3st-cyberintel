// Isolated server-side component. No Worker import, default HTTP or secret lookup.
import {Failure,keys,strictJSON} from "./validation.mjs";
import {cpeIdentity,selectCandidate,validateRequest} from "./plans.mjs";
import {discoverNvdCpe} from "./nvd_cpe_transport.mjs";
import {openNvdAdmission} from "./admission_rpc.mjs";

const ISSUER="3st-cyberintel",PURPOSE="historical-nvd-cpe-research";
const PREFIX="spe1",DOMAIN="3st-cyberintel/selection-evidence/v1\0";
const MAX_TOKEN=2048,MAX_PAYLOAD=1480,MAX_AGE=600;
const FIELDS=["v","issuer","purpose","provider","cpe","identity_key","candidate_id","created","modified","retrieved_at","deprecated","iat","exp"];
const encoder=new TextEncoder();
const fail=code=>{throw new Failure(code,code==="selection_config_unavailable"?503:422);};
const encode=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
function decode(value,max){
    if(typeof value!=="string"||!value||value.length>Math.ceil(max*4/3)||!/^[A-Za-z0-9_-]+$/.test(value))fail("invalid_selection_evidence");
    const bytes=Uint8Array.from(atob(value.replaceAll("-","+").replaceAll("_","/")+"=".repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));
    if(bytes.length>max||encode(bytes)!==value)fail("invalid_selection_evidence");return bytes;
}
function timestamp(value){
    if(typeof value!=="string"||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value)||!Number.isFinite(Date.parse(value))||new Date(value).toISOString()!==value)fail("invalid_selection_evidence");
    return Date.parse(value);
}
function validate(payload,now){
    keys(payload,FIELDS);
    if(payload.v!==1||payload.issuer!==ISSUER||payload.purpose!==PURPOSE||payload.provider!=="nvd"||payload.deprecated!==false)fail("invalid_selection_evidence");
    if(typeof payload.candidate_id!=="string"||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(payload.candidate_id))fail("invalid_selection_evidence");
    const identity=cpeIdentity(payload.cpe);
    if(!identity.confirmable||payload.identity_key!==identity.key)fail("invalid_selection_evidence");
    const created=timestamp(payload.created),modified=timestamp(payload.modified),retrieved=timestamp(payload.retrieved_at);
    if(created>modified||modified>retrieved||retrieved>= (payload.iat+1)*1000||retrieved>now)fail("invalid_selection_evidence");
    if(!Number.isSafeInteger(payload.iat)||!Number.isSafeInteger(payload.exp)||payload.iat<0||payload.exp<=payload.iat||payload.exp-payload.iat>MAX_AGE||payload.iat>Math.floor(now/1000))fail("invalid_selection_evidence");
    if(payload.exp<=Math.floor(now/1000))fail("expired_selection_evidence");
    return payload;
}
const serialize=p=>JSON.stringify(Object.fromEntries(FIELDS.map(k=>[k,p[k]])));
const authenticated=bytes=>{const domain=encoder.encode(DOMAIN),result=new Uint8Array(domain.length+bytes.length);result.set(domain);result.set(bytes,domain.length);return result;};

// Optional discovery wiring is bound once at construction, never per invocation.
// Without it this instance can verify evidence, but cannot discover/issue contexts.
export async function createSelectionEvidence(options){
    let key,clock,env,transport;
    try{
        keys(options,["secret"],["clock","env","transport"]);
        if(Object.hasOwn(options,"env")||Object.hasOwn(options,"transport")){
            if(typeof options.transport!=="function"||typeof options.env?.ADMISSION?.idFromName!=="function"||typeof options.env?.ADMISSION?.get!=="function")fail("selection_config_unavailable");
            env=Object.freeze({ADMISSION:options.env.ADMISSION,EMERGENCY_STOP:options.env.EMERGENCY_STOP,NVD_ENABLED:options.env.NVD_ENABLED});transport=options.transport;
        }
        if(!(options.secret instanceof Uint8Array)||options.secret.length!==32||options.clock!==undefined&&typeof options.clock!=="function")fail("selection_config_unavailable");
        clock=options.clock??(()=>Date.now());
        key=await crypto.subtle.importKey("raw",options.secret.slice(),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
    }catch{fail("selection_config_unavailable");}
    const now=()=>{const value=clock();if(!Number.isSafeInteger(value)||value<0)fail("selection_config_unavailable");return value;};
    const contexts=new WeakMap();
    return Object.freeze({
        async discover(request,options={}){
            let query,signal;
            try{keys(options,[],["signal"]);signal=options.signal;if(signal!==undefined&&!(signal instanceof AbortSignal))throw Error();validateRequest(request,"discover");query=structuredClone(request);}
            catch{fail("invalid_request");}
            if(!env)fail("discovery_unavailable");
            if(env.EMERGENCY_STOP!==false||env.NVD_ENABLED!==true)fail("provider_disabled");
            if(signal?.aborted)fail("cancelled");
            let session;
            try{session=await openNvdAdmission(env,{signal});}catch{fail("admission_unavailable");}
            let result,records,retrieved;
            try{
                result=await discoverNvdCpe(query,{transport,admission:session.admission,action:session.action,ticket:session.ticket,signal:session.signal});
                if(result.accounting==="ambiguous")result={status:"unavailable",error:"accounting_unavailable"};
                if(["available","partial","empty"].includes(result.status)&&result.error===null){
                    records=structuredClone(result.records);retrieved=now();
                    for(const r of records){if(timestamp(r.created)>timestamp(r.modified)||timestamp(r.modified)>timestamp(r.retrieved_at)||timestamp(r.retrieved_at)>retrieved)throw Error();}
                }
            }catch{result={status:"unavailable",error:"discovery_unavailable"};}
            finally{try{await session.cancel();}catch{result={status:"unavailable",error:"session_unavailable"};}}
            if(signal?.aborted)fail("cancelled");
            const allowed=["admission_unavailable","accounting_unavailable","invalid_response","provider_throttled","provider_forbidden","provider_unavailable","redirect_rejected","provider_timeout","cancelled","response_too_large","discovery_unavailable","session_unavailable"];
            if(!records||result.status==="unavailable")fail(allowed.includes(result.error)?result.error:"discovery_unavailable");
            // Only a successfully accounted AND closed session creates a context.
            const context=Object.freeze({});contexts.set(context,{records,expires:retrieved+MAX_AGE*1000});
            return Object.freeze({context,records:structuredClone(records),coverage:result.coverage,status:result.status});
        },
        async issue(context,selection){
            let sizeFailure;
            try{
                keys(selection,["candidate_id","acknowledgedCpe"],["ttl_seconds"]);
                const discovery=contexts.get(context),time=now(),ttl=Object.hasOwn(selection,"ttl_seconds")?selection.ttl_seconds:300;
                if(!discovery||time>=discovery.expires||!Number.isSafeInteger(ttl)||ttl<1||ttl>MAX_AGE)fail("invalid_selection");
                const r=selectCandidate(discovery.records,selection.candidate_id,selection.acknowledgedCpe);
                const iat=Math.floor(time/1000); // Claims use epoch seconds, provenance retains milliseconds.
                const p={v:1,issuer:ISSUER,purpose:PURPOSE,provider:r.provider,cpe:r.cpe,identity_key:cpeIdentity(r.cpe).key,candidate_id:r.id,created:r.created,modified:r.modified,retrieved_at:r.retrieved_at,deprecated:r.deprecated,iat,exp:iat+ttl};
                validate(p,time);
                const bytes=encoder.encode(serialize(p));
                // Deterministic candidate capacity only; all identity/provenance
                // validation precedes this classification and no HMAC ran yet.
                if(bytes.length>MAX_PAYLOAD){sizeFailure=new Failure("selection_evidence_size_unavailable",422);throw sizeFailure;}
                const mac=new Uint8Array(await crypto.subtle.sign("HMAC",key,authenticated(bytes)));
                const token=PREFIX+"."+encode(bytes)+"."+encode(mac);if(token.length>MAX_TOKEN)fail("invalid_selection");return token;
            }catch(error){if(sizeFailure&&error===sizeFailure)throw error;fail("invalid_selection");}
        },
        async verify(token,expected){
            try{
                keys(expected,["cpe","candidate_id"]);
                if(typeof token!=="string"||token.length>MAX_TOKEN)fail("invalid_selection_evidence");
                const parts=token.split(".");if(parts.length!==3||parts[0]!==PREFIX)fail("invalid_selection_evidence");
                const bytes=decode(parts[1],MAX_PAYLOAD),mac=decode(parts[2],32);if(mac.length!==32)fail("invalid_selection_evidence");
                // Authenticate bounded bytes before parsing or trusting any claims.
                if(!await crypto.subtle.verify("HMAC",key,mac,authenticated(bytes)))fail("invalid_selection_evidence");
                const raw=new TextDecoder("utf-8",{fatal:true}).decode(bytes),payload=strictJSON(raw,MAX_PAYLOAD);
                validate(payload,now());if(serialize(payload)!==raw||payload.cpe!==expected.cpe||payload.candidate_id!==expected.candidate_id)fail("invalid_selection_evidence");
                return Object.freeze({...payload}); // No renewal, provider call or admission authority.
            }catch(error){if(error instanceof Failure&&error.code==="expired_selection_evidence")fail(error.code);fail("invalid_selection_evidence");}
        }
    });
}
