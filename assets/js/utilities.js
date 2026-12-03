"use strict";
// Pure local transformations/format recognition. No password or token verification.
const LOCAL_TOOLS = (() => {
    const LIMITS = Object.freeze({text:262144, output:1048576, file:33554432, jwt:65536, nodes:2048, depth:16, field:8192});
    const ALGORITHMS = Object.freeze({"SHA-256":64,"SHA-384":96,"SHA-512":128,"SHA-1":40});
    function fail(message) {throw new Error(message);}
    function utf8(value, limit=LIMITS.text) {
        if (typeof value !== "string" || value.length > limit) fail("Input exceeds the supported byte limit.");
        for (let i=0;i<value.length;i++) {
            const c=value.charCodeAt(i);
            if(c>=0xd800&&c<=0xdbff) {const next=value.charCodeAt(++i);if(!(next>=0xdc00&&next<=0xdfff)) fail("Invalid Unicode: unpaired surrogate.");}
            else if(c>=0xdc00&&c<=0xdfff) fail("Invalid Unicode: unpaired surrogate.");
        }
        const bytes=new TextEncoder().encode(value);
        if(bytes.byteLength>limit) fail("Input exceeds the supported byte limit.");
        return bytes;
    }
    const output = value => {utf8(value,LIMITS.output);return value;};
    const text = bytes => new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes);
    function base64(bytes, url=false) {
        let binary="";for(let i=0;i<bytes.length;i+=8192) binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
        const result=btoa(binary);return url?result.replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,""):result;
    }
    function unbase64(value,url=false) {
        if(typeof value!=="string" || value.length>LIMITS.output) fail("Invalid Base64 size.");
        if(url ? !/^[A-Za-z0-9_-]*$/.test(value)||value.length%4===1 : !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) fail("Malformed Base64 or Base64URL.");
        const normalized=url?value.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-value.length%4)%4):value;
        const bytes=Uint8Array.from(atob(normalized),c=>c.charCodeAt(0));
        if(base64(bytes,url)!==value) fail("Non-canonical Base64 padding or pad bits.");
        return bytes;
    }
    function hex(bytes) {return Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");}
    function fromHex(value) {
        if(!/^(?:[A-Fa-f0-9]{2})*$/.test(value)) fail("Hexadecimal must contain complete byte pairs without separators.");
        return Uint8Array.from(value.match(/../g)||[],v=>parseInt(v,16));
    }
    function transform(kind,direction,value) {
        const bytes=utf8(value);if(!["encode","decode"].includes(direction)) fail("Unsupported direction.");
        const encode=direction==="encode";let result;
        switch(kind) {
            case "base64":result=encode?base64(bytes):text(unbase64(value));break;
            case "base64url":result=encode?base64(bytes,true):text(unbase64(value,true));break;
            case "hex":result=encode?hex(bytes):text(fromHex(value));break;
            case "binary":
                if(encode) {
                    if(bytes.length*9-(bytes.length?1:0)>LIMITS.output) fail("Binary output exceeds the output byte limit.");
                    result=Array.from(bytes,b=>b.toString(2).padStart(8,"0")).join(" ");
                } else {
                    if(value!==""&&!/^[01]{8}(?: [01]{8})*$/.test(value)) fail("Binary requires eight-bit bytes separated by one space.");
                    result=text(Uint8Array.from(value?value.split(" "):[],v=>parseInt(v,2)));
                }break;
            case "utf8":
                if(encode) result=JSON.stringify(Array.from(bytes));
                else {
                    const list=JSON.parse(value);if(!Array.isArray(list)||list.some(n=>!Number.isInteger(n)||n<0||n>255)) fail("UTF-8 bytes require a JSON array of decimal bytes.");
                    result=text(Uint8Array.from(list));
                }break;
            case "url":result=encode?encodeURIComponent(value):decodeURIComponent(value);break;
            case "timestamp":
                if(encode) {
                    if(!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) fail("Use an explicit UTC date: YYYY-MM-DDTHH:mm:ss[.sss]Z.");
                    const date=new Date(value);if(!Number.isFinite(date.getTime())||date.toISOString()!==(value.includes(".")?value:value.replace(/Z$/,".000Z"))) fail("Invalid UTC calendar date.");
                    result=String(date.getTime()/1000);
                } else {
                    if(!/^-?(?:0|[1-9]\d{0,12})(?:\.\d{1,3})?$/.test(value)) fail("Use Unix seconds with up to three decimal places.");
                    const ms=Number(value)*1000;if(!Number.isSafeInteger(Math.round(ms))||Math.abs(ms)>8640000000000000) fail("Timestamp outside the supported date range.");
                    result=new Date(Math.round(ms)).toISOString();
                }break;
            default:fail("Unsupported transformation.");
        }
        return output(result);
    }
    function analyze(value) {
        utf8(value);value=value.trim();const matches=[];
        const add=(name,details,structured=true)=>matches.push({name,details,label:structured?"Recognised structured format":"Possible format match"});
        if(/^[a-fA-F0-9]+$/.test(value)&&value.length%2===0&&value.length<=128) {
            const candidates={32:["MD4","MD5","NTLM"],40:["SHA-1","RIPEMD-160"],56:["SHA-224","SHA3-224"],64:["SHA-256","SHA3-256"],96:["SHA-384","SHA3-384"],128:["SHA-512","SHA3-512"]};
            for(const name of candidates[value.length]||[]) add(name,"Digest length and hexadecimal syntax only; other algorithms may share this representation.",false);
            if(value.length<=64) add("BLAKE2s","Possible variable-length digest; length does not identify the algorithm.",false);
            add("BLAKE2b","Possible variable-length digest; keyed/truncated/other digest formats remain indistinguishable.",false);
        }
        let m=/^\$2([aby])\$(\d{2})\$([./A-Za-z0-9]{53})$/.exec(value);
        if(m&&Number(m[2])>=4&&Number(m[2])<=31&&/[.Oeu]/.test(m[3][21])&&/[.CGKOSWaeimquy26]/.test(m[3][52])) add("bcrypt",`Variant 2${m[1]}, cost ${m[2]}; 16-byte salt / 23-byte checksum syntax. No password is checked.`);
        m=/^\$argon2(id|i|d)\$v=19\$m=([1-9]\d{0,9}),t=([1-9]\d{0,9}),p=([1-9]\d{0,7})\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/.exec(value);
        if(m) try {
            const memory=Number(m[2]),time=Number(m[3]),parallel=Number(m[4]);
            const decode=s=>unbase64(s+"=".repeat((4-s.length%4)%4));
            const salt=decode(m[5]),digest=decode(m[6]);
            if(memory<=4294967295&&time<=4294967295&&parallel<=16777215&&memory>=8*parallel&&salt.length>=8&&salt.length<=64&&digest.length>=4&&digest.length<=64) add(`Argon2${m[1]}`,`PHC v=19, memory ${memory} KiB, iterations ${time}, parallelism ${parallel}; salt ${salt.length} bytes / digest ${digest.length} bytes. Parameters are not executed.`);
        } catch { /* Unsupported or noncanonical encoding. */ }
        m=/^(pbkdf2_sha256|pbkdf2_sha1)\$([1-9]\d{0,9})\$([A-Za-z0-9]{1,128})\$([A-Za-z0-9+/]+=*)$/.exec(value);
        if(m) try {const digest=unbase64(m[4]);if(Number(m[2])<=2147483647&&digest.length===(m[1]==="pbkdf2_sha256"?32:20)) add(`PBKDF2 (${m[1]}, Django subset)`,`${m[2]} iterations; salt ${m[3].length} characters / digest ${digest.length} bytes. No derivation is performed.`);} catch { /* Unknown format. */ }
        m=/^\$([156])\$(?:rounds=([1-9]\d{0,8})\$)?([./A-Za-z0-9]{1,16})\$([./A-Za-z0-9]+)$/.exec(value);
        if(m&&m[4].length===({1:22,5:43,6:86})[m[1]]&&(m[1]!=="1"||!m[2]&&m[3].length<=8)&&(!m[2]||Number(m[2])>=1000)) add(({1:"MD5 crypt (legacy)",5:"SHA-256 crypt",6:"SHA-512 crypt"})[m[1]],"Supported Unix crypt syntax/length subset; no digest, strength or password verification.");
        m=/^\$7\$([./0-9A-Za-z]{12,97})\$([./0-9A-Za-z]{43})$/.exec(value);
        if(m) {
            const alphabet="./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
            const number=s=>Array.from(s).reduce((n,c,i)=>n+alphabet.indexOf(c)*64**i,0);
            const logN=number(m[1][0]),r=number(m[1].slice(1,6)),p=number(m[1].slice(6,11));
            if(logN>=1&&logN<=63&&r>0&&p>0&&r*p<1073741824) add("scrypt (Unix $7$)",`Encoded log2(N) ${logN}, r ${r}, p ${p}; crypt-base64 salt/checksum syntax only. No work is performed.`);
        }
        if(/^[./0-9A-Za-z]{13}$/.test(value)) add("Traditional DES crypt (legacy)","Thirteen crypt-base64 characters can fit DES crypt; many unrelated strings also fit.",false);
        return {label:matches.some(m=>m.label==="Recognised structured format")?"Recognised structured format":matches.length?"Possible format match":"Unsupported or unknown format",characters:Array.from(value).length,bytes:utf8(value).length,representation:/^[a-fA-F0-9]+$/.test(value)?"Hexadecimal characters":"Structured or other characters",matches};
    }
    function fileSize(file) {
        if(!file||!Number.isSafeInteger(file.size)||file.size<0||file.size>LIMITS.file) fail("Select one local file of at most 32 MiB.");
    }
    async function checksum(bytes,algorithm) {
        if(!Object.hasOwn(ALGORITHMS,algorithm)||!(bytes instanceof Uint8Array)||bytes.length>LIMITS.file) fail("Unsupported checksum input or algorithm.");
        if(!globalThis.crypto?.subtle?.digest) fail("Web Crypto is unavailable; a supported secure browser context is required.");
        return hex(new Uint8Array(await globalThis.crypto.subtle.digest(algorithm,bytes)));
    }
    function compare(actual,expected,algorithm) {
        const length=ALGORITHMS[algorithm];
        if(!length||typeof actual!=="string"||!new RegExp(`^[a-f0-9]{${length}}$`).test(actual)||typeof expected!=="string"||!new RegExp(`^[A-Fa-f0-9]{${length}}$`).test(expected.trim())) fail("Expected checksum must be exact-length hexadecimal for the selected algorithm.");
        return actual===expected.trim().toLowerCase();
    }
    function jwt(value,now=Date.now()) {
        utf8(value,LIMITS.jwt);const parts=value.split(".");
        if(parts.length===5) fail("Encrypted JWE is unsupported; this tool does not decrypt tokens.");
        if(parts.length!==3||!parts[0]||!parts[1]) fail("Expected three compact JWT segments.");
        const decode=segment=>{
            const result=SCANNER.parseJSON(text(unbase64(segment,true)));
            if(!result||typeof result!=="object"||Array.isArray(result)) fail("JWT header and payload must be JSON objects.");
            const stack=[[result,0]];let nodes=0;
            while(stack.length) {
                const [item,depth]=stack.pop();if(++nodes>LIMITS.nodes||depth>LIMITS.depth) fail("JWT JSON complexity exceeds the supported limit.");
                if(typeof item==="string") utf8(item,LIMITS.field);
                else if(typeof item==="number"&&(!Number.isFinite(item)||Number.isInteger(item)&&!Number.isSafeInteger(item))) fail("JWT number cannot be represented without ambiguity.");
                else if(item&&typeof item==="object") for(const [key,child] of Object.entries(item)) {
                    utf8(key,256);if(["__proto__","prototype","constructor"].includes(key)) fail("Unsupported JWT property name.");
                    stack.push([child,depth+1]);
                }
            }
            return result;
        };
        const header=decode(parts[0]),payload=decode(parts[1]),signature=unbase64(parts[2],true);
        if(typeof header.alg!=="string"||!header.alg||header.alg.length>128||Object.hasOwn(header,"crit")||Object.hasOwn(header,"b64")) fail("Missing algorithm or unsupported critical/unencoded-payload extension.");
        if(header.alg==="none"?signature.length!==0:signature.length===0) fail("Signature segment does not fit the algorithm declaration.");
        const timestamps=[];
        for(const name of ["iat","nbf","exp"]) if(Object.hasOwn(payload,name)) {
            const n=payload[name],valid=typeof n==="number"&&Number.isFinite(n)&&Math.abs(n*1000)<=8640000000000000;
            timestamps.push({claim:name,date:valid?new Date(n*1000).toISOString():null,observation:!valid?"Invalid NumericDate":name==="exp"?(now>=n*1000?"Declared expired":"Declared not expired"):name==="nbf"?(now<n*1000?"Declared not yet valid":"Declared not-before reached"):"Declared issued-at"});
        }
        return {header,payload,algorithm:header.alg,signature_bytes:signature.length,signature_characters:parts[2].length,unsecured:header.alg==="none",timestamps};
    }
    return Object.freeze({LIMITS,ALGORITHMS,utf8,output,text,base64,unbase64,hex,transform,analyze,fileSize,checksum,compare,jwt});
})();
