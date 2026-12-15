// Dependency-free strict JSON preflight. No imports from the public application.
export class Failure extends Error {
    constructor(code="invalid_request",status=400){super(code);this.code=code;this.status=status;}
}
export function reject(code,status){throw new Failure(code,status);}
export function keys(value,required,optional=[]) {
    if(!value||typeof value!=="object"||Array.isArray(value)||required.some(k=>!Object.hasOwn(value,k))||Object.keys(value).some(k=>!required.includes(k)&&!optional.includes(k)))reject();
}
export function text(value,max=128,empty=false) {
    if(typeof value!=="string"||value.length>max||(!empty&&!value)||value!==value.trim()||/[\p{C}]/u.test(value))reject();return value;
}
export function strictJSON(raw,max=8192) {
    return parseBoundedJSON(raw,max,8,2048);
}

// Fixed profile used only for NVD CVE provider response bodies.
const cveLimits=new WeakMap();
export function cveParserLimit(error){return cveLimits.get(error);}
export function parseNvdCveResponse(raw) {
    return parseBoundedJSON(raw,262144,12,4096,true);
}

function parseBoundedJSON(raw,max,maxDepth,maxNodes,cve=false) {
    // Keep the public Failure contract. Only the exact parser error instance
    // can identify a CVE limit, never a caller-supplied code or message.
    function limit(kind){
        const error=new Failure("complexity_limit",413);
        if(cve)cveLimits.set(error,kind);
        throw error;
    }
    if(typeof raw!=="string"||new TextEncoder().encode(raw).length>max)reject("size_limit",413);
    let at=0,nodes=0;const ws=()=>{while(/[ \t\r\n]/.test(raw[at]??"x"))at++;};
    // An attempted read at EOF, a trailing comma or an invalid token is not
    // evidence of another JSON value. Do not descend into an excess subtree.
    const scalar=/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/;
    function overflow(kind,key=false){
        if(cve&&raw[at]!=='"'&&(key||raw[at]!=="{"&&raw[at]!=="["&&!scalar.test(raw.slice(at)))){
            reject("complexity_limit",413);
        }
        limit(kind);
    }
    function string(){
        const start=at++;
        while(at<raw.length){
            if(raw[at]==="\\"){at+=2;continue;}
            if(raw[at++]==='"'){
                const s=JSON.parse(raw.slice(start,at));
                if(/[\p{Cs}]/u.test(s))reject("complexity_limit",413);
                if(s.length>4096)limit("string");
                return s;
            }
        }
        reject();
    }
    function value(depth){
        ws();
        if(++nodes>maxNodes||depth>maxDepth)overflow(nodes>maxNodes?"nodes":"depth");
        if(raw[at]==='"'){string();return;}
        if(raw[at]==="{"||raw[at]==="["){
            const object=raw[at++]==="{",end=object?"}":"]",seen=new Set();let count=0;ws();if(raw[at]===end){at++;return;}
            while(at<raw.length){
                ws();
                if(++count>256)overflow("container",object);
                if(object){
                    if(raw[at]!=='"')reject();
                    const k=string();
                    if(seen.has(k)||["__proto__","prototype","constructor"].includes(k))reject("ambiguous_json");
                    seen.add(k);ws();if(raw[at++]!==":")reject();
                }
                value(depth+1);ws();if(raw[at]===end){at++;return;}if(raw[at++]!==",")reject();
            }
            reject();
        }
        const token=scalar.exec(raw.slice(at));
        if(!token)reject();const n=JSON.parse(token[0]);if(typeof n==="number"&&(!Number.isFinite(n)||Number.isInteger(n)&&!Number.isSafeInteger(n)))reject();at+=token[0].length;
    }
    try{value(0);ws();if(at!==raw.length)reject();return JSON.parse(raw);}catch(error){if(error instanceof Failure)throw error;reject();}
}
export async function readJSON(request,max=8192) {
    const length=request.headers.get("Content-Length");
    if(length!==null&&(!/^(?:0|[1-9]\d{0,9})$/.test(length)||Number(length)>max))reject("size_limit",413);
    if(!request.body)reject();const reader=request.body.getReader();let timer,abort,complete=false;
    const consume=async()=>{const chunks=[];let size=0;while(true){if(request.signal?.aborted)reject("cancelled",408);const {done,value}=await reader.read();if(done)break;if(!(value instanceof Uint8Array)||(size+=value.length)>max||chunks.length>=1024)reject("size_limit",413);chunks.push(value);}if(!size||length!==null&&Number(length)!==size)reject();const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}return strictJSON(new TextDecoder("utf-8",{fatal:true}).decode(bytes),max);};
    try{
        const timeout=new Promise((_,fail)=>{timer=setTimeout(()=>fail(new Failure("body_timeout",408)),2000);});
        const cancelled=new Promise((_,fail)=>{abort=()=>fail(new Failure("cancelled",408));request.signal?.addEventListener("abort",abort,{once:true});if(request.signal?.aborted)abort();});
        const result=await Promise.race([consume(),timeout,cancelled]);complete=true;return result;
    }catch(error){if(error instanceof Failure)throw error;reject();}
    finally{clearTimeout(timer);request.signal?.removeEventListener("abort",abort);if(!complete)void reader.cancel().catch(()=>{});try{reader.releaseLock();}catch{/* Pending cancelled read: no further processing. */}}
}
