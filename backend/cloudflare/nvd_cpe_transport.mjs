// Unconnected server-side component. No default fetch, credentials or public route.
import {plans,validateRequest,normalizeNVD} from "./plans.mjs";

class TransportFailure extends Error {
    constructor(code){super(code);this.code=code;}
}
const fail=code=>{throw new TransportFailure(code);};
const empty=error=>({schema_version:1,status:"unavailable",records:[],coverage:"unknown",enrichment:{epss:null,kev:null},error});
const ID=/^[a-f0-9]{32}$/;
const cancelBody=response=>{try{void response?.body?.cancel().catch(()=>{});}catch{/* Never reflect transport errors. */}};

// Dependencies are trusted server wiring, never request fields. admission.apply
// uses existing reserve/finish operations; injected tests do not authorize live I/O.
export async function discoverNvdCpe(request,{transport,admission,action,ticket,signal}={}){
    let plan;
    try{
        validateRequest(request,"discover");plan=plans(request)[0];
        if(typeof transport!=="function"||typeof admission?.apply!=="function"||!ID.test(action??"")||!ID.test(ticket??"")||typeof action!=="string"||typeof ticket!=="string")return empty("admission_unavailable");
        if(signal!==undefined&&!(signal instanceof AbortSignal))return empty("invalid_request");
    }catch{return empty("invalid_request");}
    // The plan is built here, not accepted from a caller. One discover plan only.
    const expected=new URL("https://services.nvd.nist.gov/rest/json/cpes/2.0");
    const url=new URL(plan.url);
    if(url.origin!==expected.origin||url.pathname!==expected.pathname||url.username||url.password||url.hash||plan.method!=="GET"||plan.max_bytes!==262144||plan.timeout_ms!==12000)return empty("invalid_request");
    const controller=new AbortController(),started=performance.now();let reader=null,response=null,reserved=false,finished=false,timer,abort,stopError=null;
    let rejectStop;
    const stopped=new Promise((_,reject)=>{rejectStop=reject;});
    void stopped.catch(()=>{}); // A pre-aborted request can fail before its first race.
    const stop=code=>{if(stopError)return;stopError=new TransportFailure(code);controller.abort();rejectStop(stopError);};
    const check=()=>{if(!stopError&&performance.now()-started>=plan.timeout_ms)stop("provider_timeout");if(stopError)throw stopError;};
    const bounded=promise=>Promise.race([promise,stopped]);
    const finish=async(outcome,retryAfter)=>{
        try{
            check();
            const result=await bounded(Promise.resolve().then(()=>{check();return admission.apply({op:"finish",action,provider:"nvd",ticket,outcome,...(retryAfter!==undefined?{retry_after:retryAfter}:{})});}));
            check();
            if(!result||result.released!==true||Object.keys(result).length!==1)fail("admission_unavailable");
            finished=true;
        }catch{check();fail("admission_unavailable");}
    };
    try{
        // One deadline covers reservation, response headers, every body read and
        // completion persistence. Timer/abort rejects even an ignoring injected I/O.
        timer=setTimeout(()=>stop("provider_timeout"),plan.timeout_ms);
        abort=()=>stop("cancelled");signal?.addEventListener("abort",abort,{once:true});if(signal?.aborted)abort();
        check();
        let receipt;
        try{receipt=await bounded(Promise.resolve().then(()=>{check();return admission.apply({op:"reserve",action,provider:"nvd",ticket});}));}
        catch{check();fail("admission_unavailable");}
        check();
        if(!receipt||receipt.ticket!==ticket||!Number.isSafeInteger(receipt.expires)||receipt.expires<Date.now()+plan.timeout_ms||receipt.expires>Date.now()+90000)fail("admission_unavailable");
        reserved=true;
        response=await bounded(Promise.resolve().then(()=>{check();return transport(plan.url,{method:plan.method,headers:{...plan.headers},redirect:"error",credentials:"omit",cache:"no-store",referrerPolicy:"no-referrer",signal:controller.signal});}).then(value=>{if(stopError){cancelBody(value);throw stopError;}return value;}));
        check();
        if(!response||!Number.isInteger(response.status)||response.status<200||response.status>599||typeof response.headers?.get!=="function")fail("invalid_response");
        if(response.redirected===true||response.status>=300&&response.status<400||response.url&&response.url!==plan.url)fail("redirect_rejected");
        if(response.status===429){
            const header=response.headers.get("Retry-After");
            const seconds=typeof header==="string"&&/^(?:0|[1-9]\d{0,4})$/.test(header)&&Number(header)<=86400?Number(header):undefined;
            // Missing/unsupported waits retain the existing fail-closed quota breaker.
            await finish("quota",seconds);return empty("provider_throttled");
        }
        if(response.status===403){await finish("quota");return empty("provider_forbidden");}
        if(response.status>=500){await finish("failure");return empty("provider_unavailable");}
        if(response.status!==200)fail("invalid_response");
        if(!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(response.headers.get("Content-Type")??"")||![null,"identity"].includes(response.headers.get("Content-Encoding")))fail("invalid_response");
        const length=response.headers.get("Content-Length");
        if(length!==null){if(!/^(?:0|[1-9]\d{0,9})$/.test(length))fail("invalid_response");if(Number(length)>plan.max_bytes)fail("response_too_large");}
        if(typeof response.body?.getReader!=="function")fail("invalid_response");
        reader=response.body.getReader();const chunks=[];let size=0;
        while(true){
            check();const {done,value}=await bounded(reader.read());check();if(done)break;
            if(!(value instanceof Uint8Array))fail("invalid_response");
            if(chunks.length>=1024||(size+=value.byteLength)>plan.max_bytes)fail("response_too_large");
            chunks.push(value);
        }
        if(!size||length!==null&&Number(length)!==size)fail("invalid_response");
        const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}
        let normalized;
        try{normalized=normalizeNVD(new TextDecoder("utf-8",{fatal:true}).decode(bytes),"discover");}
        catch{fail("invalid_response");}
        check();await finish("ok");check();
        return {schema_version:1,status:normalized.coverage==="partial"?"partial":normalized.records.length?"available":"empty",...normalized,error:null};
    }catch(error){
        const code=stopError?.code??(error instanceof TransportFailure?error.code:"provider_unavailable");
        // Timeout/cancellation cannot prove upstream completion: retain the active
        // ticket until matching completion or lease expiry. Never refund attempts.
        if(reserved&&!finished&&!stopError&&code!=="admission_unavailable"){
            try{await finish("failure");}catch{return empty(stopError?.code??"admission_unavailable");}
        }
        return empty(code);
    }finally{
        clearTimeout(timer);signal?.removeEventListener("abort",abort);controller.abort();
        if(reader){try{void reader.cancel().catch(()=>{});}catch{}try{reader.releaseLock();}catch{}}
        else cancelBody(response);
    }
}
