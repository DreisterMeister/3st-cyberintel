// Private shared NVD page engine only. No arbitrary provider framework, default HTTP
// or public route. Callers must bind trusted dependencies outside request data.
import {plans,validateRequest,normalizeNVD,assessNvdCve} from "./plans.mjs";
import {evaluateCvePage} from "./partial_cve_validation.mjs";
import {nvdRetryAfter} from "./nvd_retry_after.mjs";

class TransportFailure extends Error {
    constructor(code){super(code);this.code=code;}
}
const fail=code=>{throw new TransportFailure(code);};
const empty=error=>({schema_version:1,status:"unavailable",records:[],coverage:"unknown",enrichment:{epss:null,kev:null},error});
const ID=/^[a-f0-9]{32}$/;
const cancelBody=response=>{try{void response?.body?.cancel().catch(()=>{});}catch{/* Never reflect transport errors. */}};

// Dependencies are trusted server wiring, never request fields. admission.apply
// uses existing reserve/finish operations; injected tests do not authorize live I/O.
export async function requestNvdPage(request,kind,{transport,admission,action,ticket,signal,beforeDispatch}={}){
    let plan;
    try{
        if(!["discover","cpe"].includes(kind))return empty("invalid_request");
        validateRequest(request,kind);const generated=plans(request);if(generated.length!==1)return empty("invalid_request");plan=generated[0];
        if(kind==="cpe"&&typeof beforeDispatch!=="function")return empty("invalid_evidence");
        if(typeof transport!=="function"||typeof admission?.apply!=="function"||!ID.test(action??"")||!ID.test(ticket??"")||typeof action!=="string"||typeof ticket!=="string")return empty("admission_unavailable");
        if(signal!==undefined&&!(signal instanceof AbortSignal))return empty("invalid_request");
    }catch{return empty("invalid_request");}
    // The plan is built here, not accepted from a caller. One initial NVD page only.
    const expected=new URL(kind==="discover"?"https://services.nvd.nist.gov/rest/json/cpes/2.0":"https://services.nvd.nist.gov/rest/json/cves/2.0");
    const url=new URL(plan.url);
    if(url.origin!==expected.origin||url.pathname!==expected.pathname||url.username||url.password||url.hash||plan.method!=="GET"||plan.max_bytes!==262144||plan.timeout_ms!==12000)return empty("invalid_request");
    const allowed=kind==="discover"?[request.cpe?"cpeMatchString":"keywordSearch","resultsPerPage","startIndex"]:["cpeName","resultsPerPage","startIndex"];
    if([...url.searchParams.keys()].join(",")!==allowed.join(",")||url.searchParams.get("startIndex")!=="0"||url.searchParams.get("resultsPerPage")!=="5")return empty("invalid_request");
    const controller=new AbortController(),started=performance.now();let reader=null,response=null,reserved=false,finished=false,finishAttempted=false,dispatched=false,timer,abort,stopError=null;
    let rejectStop,localLimit;
    // Only direct enforcement sites set this call-local marker. Never infer
    // capacity from HTTP headers, a stream exception or an error code.
    const exceeded=(limit,code="response_too_large")=>{
        if(kind==="cpe")localLimit=limit;
        fail(code);
    };
    const stopped=new Promise((_,reject)=>{rejectStop=reject;});
    void stopped.catch(()=>{}); // A pre-aborted request can fail before its first race.
    const stop=code=>{if(stopError)return;stopError=new TransportFailure(code);controller.abort();rejectStop(stopError);};
    const check=()=>{if(!stopError&&performance.now()-started>=plan.timeout_ms)stop("provider_timeout");if(stopError)throw stopError;};
    const bounded=promise=>Promise.race([promise,stopped]);
    const finish=async(outcome,retryAfter)=>{
        try{
            check();finishAttempted=true;
            const result=await bounded(Promise.resolve().then(()=>{check();return admission.apply({op:"finish",action,provider:"nvd",ticket,outcome,...(retryAfter!==undefined?{retry_after:retryAfter}:{})});}));
            check();
            if(!result||result.released!==true||Object.keys(result).length!==1)fail(kind==="cpe"?"accounting_unavailable":"admission_unavailable");
            finished=true;
        }catch{check();fail(kind==="cpe"?"accounting_unavailable":"admission_unavailable");}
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
        if(kind==="cpe"){
            try{await bounded(beforeDispatch());check();}catch{check();fail("invalid_evidence");}
        }
        response=await bounded(Promise.resolve().then(()=>{check();dispatched=true;return transport(plan.url,{method:plan.method,headers:{...plan.headers},redirect:"error",credentials:"omit",cache:"no-store",referrerPolicy:"no-referrer",signal:controller.signal});}).then(value=>{if(stopError){cancelBody(value);throw stopError;}return value;}));
        check();
        if(!response||!Number.isInteger(response.status)||response.status<200||response.status>599||typeof response.headers?.get!=="function")fail("invalid_response");
        if(response.redirected===true||response.status>=300&&response.status<400||response.url&&response.url!==plan.url)fail("redirect_rejected");
        if(response.status===429){
            let seconds;
            try{seconds=nvdRetryAfter(response.headers.get("Retry-After"),Date.now());}
            catch{/* Unreadable quota metadata cannot authorize a finite wait. */}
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
            // The bytes already delivered can disprove the declared length
            // even on the chunk that would exceed a capacity limit.
            if(kind==="cpe"&&length!==null&&size+value.byteLength>Number(length))fail("invalid_response");
            if(chunks.length>=1024)exceeded("chunks");
            if((size+=value.byteLength)>plan.max_bytes)exceeded("bytes");
            chunks.push(value);
        }
        if(!size||length!==null&&Number(length)!==size)fail("invalid_response");
        const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}
        let raw;
        try{raw=new TextDecoder("utf-8",{fatal:true}).decode(bytes);}
        catch{fail("invalid_response");}
        if(kind==="cpe"){
            const {result,limit}=evaluateCvePage(raw,Date.now());
            check();
            if(limit)exceeded(limit,"invalid_response");
            if(!result.record_validation)fail("invalid_response");
            result.records=result.records.map(r=>({...r,...assessNvdCve(r,request.targets[0].cpe)}));
            if(new TextEncoder().encode(JSON.stringify(result)).length>524288)exceeded("assessed");
            check();
            const {accepted,locally_rejected}=result.record_validation;
            const outcome=locally_rejected===0?"ok":accepted?"local_rejection":"local_unusable";
            await finish(outcome);
            check();
            return result;
        }
        let normalized;
        try{normalized=normalizeNVD(raw,"discover",Date.now(),0);}
        catch{fail("invalid_response");}
        const result={schema_version:1,status:normalized.coverage==="partial"?"partial":normalized.records.length?"available":"empty",...normalized,error:null};
        if(new TextEncoder().encode(JSON.stringify(result)).length>524288)fail("response_too_large");
        check();await finish("ok");check();return result;
    }catch(error){
        const code=stopError?.code??(error instanceof TransportFailure?error.code:"provider_unavailable");
        // Timeout/cancellation cannot prove upstream completion: retain the active
        // ticket until matching completion or lease expiry. Never refund attempts.
        if(reserved&&dispatched&&!finished&&!finishAttempted&&!stopError&&code!=="admission_unavailable"&&code!=="accounting_unavailable"){
            try{await finish(localLimit?"local_capacity":"failure");}
            catch{return {...empty(stopError?.code??(kind==="cpe"?"accounting_unavailable":"admission_unavailable")),accounting:finishAttempted?"ambiguous":"reservation_retained"};}
        }
        return {...empty(code),accounting:finished?"completed":finishAttempted?"ambiguous":reserved?"reservation_retained":"not_confirmed"};
    }finally{
        clearTimeout(timer);signal?.removeEventListener("abort",abort);controller.abort();
        if(reader){try{void reader.cancel().catch(()=>{});}catch{}try{reader.releaseLock();}catch{}}
        else cancelBody(response);
    }
}
