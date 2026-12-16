// Private singleton protocol adapter, deliberately absent from Worker/upload graphs.
import {admissionStub} from "./admission.mjs";
import {Failure,keys,readJSON} from "./validation.mjs";

const RPC_URL="https://admission.internal/v1/admission";
const unavailable=()=>{throw new Failure("admission_unavailable",503);};
const cancelBody=response=>{try{void response?.body?.cancel().catch(()=>{});}catch{}};
const fresh=expires=>Number.isSafeInteger(expires)&&expires>Date.now()&&expires<=Date.now()+90000;

// env/options are private server wiring, never fields from a public request.
// One action and one NVD attempt. apply is only the existing CPE transport seam.
export function openNvdAdmission(env,options={}){
    return openSession(env,options,false);
}
export function openHistoricalAdmission(env,options={}){
    return openSession(env,options,true);
}
async function openSession(env,options,historical){
    let stub;
    try{
        keys(options,[],["signal"]);
        if(options.signal!==undefined&&!(options.signal instanceof AbortSignal))unavailable();
        if(typeof env?.ADMISSION?.idFromName!=="function"||typeof env?.ADMISSION?.get!=="function")unavailable();
        if(options.signal?.aborted)unavailable();
        stub=admissionStub(env);
        if(typeof stub?.fetch!=="function")unavailable();
    }catch{unavailable();}

    let action,ticket;
    try{
        action=crypto.randomUUID().replaceAll("-","");ticket=crypto.randomUUID().replaceAll("-","");
        if(!/^[a-f0-9]{32}$/.test(action)||!/^[a-f0-9]{32}$/.test(ticket)||action===ticket)unavailable();
    }catch{unavailable();}
    const lifetime=new AbortController();
    const abort=()=>lifetime.abort();options.signal?.addEventListener("abort",abort,{once:true});
    if(options.signal?.aborted)abort();
    const detach=()=>options.signal?.removeEventListener("abort",abort);
    let expires,reserveAttempted=false,reservationValid=false,finishAttempted=false,cancelAttempted=false,closed=false;

    async function rpc(operation,honorCancellation=true){
        const controller=new AbortController(),started=performance.now();let response,timer,rejectStop;
        const stopped=new Promise((_,reject)=>{rejectStop=reject;});void stopped.catch(()=>{});
        const stop=()=>{controller.abort();rejectStop(new Failure("admission_unavailable",503));};
        const check=()=>{if(controller.signal.aborted||performance.now()-started>=2000)unavailable();};
        const bounded=promise=>Promise.race([promise,stopped]);
        try{
            timer=setTimeout(stop,2000);
            if(honorCancellation){lifetime.signal.addEventListener("abort",stop,{once:true});if(lifetime.signal.aborted)stop();}
            check();
            const request=new Request(RPC_URL,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(operation),redirect:"error",signal:controller.signal});
            response=await bounded(Promise.resolve().then(()=>{check();return stub.fetch(request);}).then(value=>{if(controller.signal.aborted){cancelBody(value);unavailable();}return value;}));
            check();
            if(!response||response.status!==200||response.redirected===true||response.url&&response.url!==RPC_URL||response.headers?.get("Content-Type")!=="application/json"||response.headers.has("Content-Encoding"))unavailable();
            const value=await bounded(readJSON({headers:response.headers,body:response.body,signal:controller.signal}));
            check();keys(value,["schema_version","status","result"]);
            if(value.schema_version!==1||value.status!=="admission_only")unavailable();
            const result=value.result;
            if(operation.op==="begin"){
                keys(result,["action","expires"]);if(result.action!==action||!fresh(result.expires))unavailable();
            }else if(operation.op==="reserve"){
                keys(result,["ticket","expires"]);if(result.ticket!==ticket||result.expires!==expires||!fresh(result.expires))unavailable();
            }else if(operation.op==="finish"){
                keys(result,["released"]);if(result.released!==true)unavailable();
            }else if(operation.op==="cancel"){
                keys(result,["cancelled"]);if(result.cancelled!==true)unavailable();
            }else unavailable();
            return Object.freeze({...result});
        }catch{unavailable();}
        finally{
            clearTimeout(timer);lifetime.signal.removeEventListener("abort",stop);controller.abort();cancelBody(response);
        }
    }

    try{expires=(await rpc({op:"begin",id:action})).expires;}
    catch{closed=true;lifetime.abort();detach();unavailable();}

    const admission=Object.freeze({async apply(operation){
        try{
            if(closed||lifetime.signal.aborted||!fresh(expires))unavailable();
            if(operation?.op==="reserve"){
                keys(operation,["op","action","provider","ticket"]);
                if(operation.action!==action||operation.provider!=="nvd"||operation.ticket!==ticket||reserveAttempted||finishAttempted)unavailable();
                reserveAttempted=true; // Consume the local attempt before async I/O.
                const result=await rpc({op:"reserve",action,provider:"nvd",ticket});
                if(closed||lifetime.signal.aborted)unavailable();reservationValid=true;return result;
            }
            if(operation?.op==="finish"){
                keys(operation,["op","action","provider","ticket","outcome"],["retry_after"]);
                if(operation.action!==action||operation.provider!=="nvd"||operation.ticket!==ticket||!reservationValid||finishAttempted)unavailable();
                const local=["local_rejection","local_capacity","local_unusable"].includes(operation.outcome);
                if(!["ok","failure","quota"].includes(operation.outcome)&&!(historical&&local))unavailable();
                if(Object.hasOwn(operation,"retry_after")&&(operation.outcome!=="quota"||!Number.isSafeInteger(operation.retry_after)||operation.retry_after<0||operation.retry_after>86400))unavailable();
                finishAttempted=true; // Ambiguous completion must never be retried.
                return await rpc({op:"finish",action,provider:"nvd",ticket,outcome:operation.outcome,...(Object.hasOwn(operation,"retry_after")?{retry_after:operation.retry_after}:{})});
            }
            unavailable();
        }catch{unavailable();}
    }});
    const cancel=async()=>{
        if(cancelAttempted||closed)unavailable();
        cancelAttempted=true;closed=true;lifetime.abort();detach();
        if(!fresh(expires))unavailable(); // Expired actions are abandoned, not recreated.
        // A distinct explicit cancel is not a retry of reserve/finish. The existing
        // singleton retains uncertain inflight work and spent counters unchanged.
        return rpc({op:"cancel",action},false);
    };
    return Object.freeze({action,ticket,admission,signal:lifetime.signal,cancel});
}
