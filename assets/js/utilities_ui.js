"use strict";
// Transient tool views. Explicit actions only; shared native-work admission.
const UTILITY_UI = (() => {
    let cleanup=null, checksumBusy=false;
    function dispose() {cleanup?.();cleanup=null;}
    function render(content,kind) {
        dispose();const area=panel(({hash:"Hash Analyzer",checksum:"Checksum Calculator",encoding:"Encoder / Decoder",jwt:"JWT Decoder"})[kind]);
        area.classList.add("utility-panel");content.append(area);
        area.append(el("p","Local browser processing only. Nothing entered here is sent to a provider or AI. Reset or leaving this tool releases local references; secure memory erasure is not guaranteed.","muted"));
        if(typeof TextEncoder!=="function"||typeof TextDecoder!=="function"||typeof LOCAL_TOOLS==="undefined") {area.append(el("p","This browser lacks required local encoding support.","warning"));return;}
        let serial=0,disposed=false,file=null,resultAlgorithm=null;
        const controls=[];
        function field(name,label,tag="textarea",options=null) {
            const wrapper=el("label",label),control=el(tag);control.id=`utility-${name}`;control.name=name;
            wrapper.setAttribute("for",control.id);control.autocomplete="off";control.spellcheck=false;control.setAttribute("autocapitalize","off");
            if(tag==="textarea") {control.rows=6;control.maxLength=kind==="jwt"?LOCAL_TOOLS.LIMITS.jwt:LOCAL_TOOLS.LIMITS.text;}
            if(options) {for(const [value,title] of options){const option=el("option",title);option.value=value;control.append(option);}control.value=options[0][0];}
            wrapper.append(control);area.append(wrapper);controls.push(control);return control;
        }
        const status=el("p","Ready. Explicit local actions only.","muted");status.setAttribute("role","status");status.setAttribute("aria-live","polite");
        const actions=el("div","","utility-actions"),output=el("textarea");output.id="utility-output";output.readOnly=true;output.rows=10;output.setAttribute("aria-label","Local utility output");
        const write=value=>{output.value=LOCAL_TOOLS.output(value);};
        const tell=value=>{if(!disposed)status.textContent=value;};
        const clearResult=()=>{serial++;output.value="";resultAlgorithm=null;tell("Input changed; calculate or decode again.");};
        const run=fn=>{try{fn();}catch(error){output.value="";const detail=error.message==="invalid_response"?"Malformed, duplicate or overly complex JSON.":String(error.message||"Check the documented format and byte limits.").slice(0,200);tell("Invalid or unsupported input. "+detail);}};
        let input,algorithm,expected,source,fileControl,fileInfo,format;
        if(kind==="checksum") {
            source=field("source","Input source","select",[["text","UTF-8 text"],["file","Local file (maximum 32 MiB)"]]);
            input=field("input","Text to hash (maximum 256 KiB UTF-8)");
            fileControl=field("file","Select one local file","input");fileControl.type="file";
            fileInfo=el("p","No file selected. Drop one file here or use the file picker.","utility-drop");fileInfo.setAttribute("tabindex","0");area.append(fileInfo);
            algorithm=field("algorithm","Checksum algorithm","select",Object.keys(LOCAL_TOOLS.ALGORITHMS).map(a=>[a,a==="SHA-1"?"SHA-1 (legacy; no modern collision resistance)":a]));
            expected=field("expected","Expected checksum (optional, exact hexadecimal)","input");expected.type="text";expected.maxLength=128;
            function selectFile(files) {
                clearResult();file=null;fileControl.value="";
                try {if(files.length!==1) throw Error();LOCAL_TOOLS.fileSize(files[0]);file=files[0];source.value="file";fileInfo.textContent=`Selected local file: ${file.name} (${file.size} bytes). Calculate to read it.`;}
                catch {fileInfo.textContent="No file selected.";tell("Select exactly one local file of at most 32 MiB.");}
            }
            fileControl.addEventListener("change",()=>selectFile(Array.from(fileControl.files||[])));
            fileInfo.addEventListener("dragover",event=>{event.preventDefault();});
            fileInfo.addEventListener("drop",event=>{event.preventDefault();selectFile(Array.from(event.dataTransfer?.files||[]));});
            const calculate=button("Calculate",async()=>{
                if(checksumBusy){tell("A previous local checksum operation is still finishing. Please wait.");return;}
                const token=++serial;resultAlgorithm=null;output.value="";const selected=algorithm.value;
                checksumBusy=true;calculate.disabled=true;tell("Calculating locally…");
                try {
                    let bytes;
                    if(source.value==="file") {LOCAL_TOOLS.fileSize(file);const chosen=file;bytes=new Uint8Array(await chosen.arrayBuffer());if(bytes.byteLength!==chosen.size) throw Error("Incomplete file read");}
                    else bytes=LOCAL_TOOLS.utf8(input.value);
                    if(disposed||token!==serial)return;
                    const digest=await LOCAL_TOOLS.checksum(bytes,selected);
                    if(disposed||token!==serial)return;
                    write(digest);resultAlgorithm=selected;
                    tell(expected.value.trim()?(LOCAL_TOOLS.compare(digest,expected.value,selected)?"Checksum matches. Equality does not establish authenticity or verify a signature.":"Checksum does not match."):"Checksum calculated. Equality alone cannot establish authenticity or verify a signature.");
                } catch {if(!disposed&&token===serial){output.value="";tell("Checksum unavailable or invalid input. Check Web Crypto support, file/text limits and expected hexadecimal length.");}}
                finally {checksumBusy=false;calculate.disabled=false;}
            });
            actions.append(calculate,button("Compare checksum",()=>run(()=>{if(!resultAlgorithm)throw Error();tell(LOCAL_TOOLS.compare(output.value,expected.value,resultAlgorithm)?"Checksum matches. Equality does not establish authenticity or verify a signature.":"Checksum does not match.");})));
            area.append(el("p","Web Crypto reads the entire bounded file into memory. Clear/navigation suppresses late results; it cannot necessarily stop a native digest or an ongoing file read. One checksum operation is admitted across tool revisits. SHA-1 is legacy. MD5 and additional algorithms are deferred.","muted"));
        } else {
            input=field("input",kind==="jwt"?"Compact JWT (maximum 64 KiB)":kind==="hash"?"Hash representation (maximum 256 KiB UTF-8)":"Input (maximum 256 KiB UTF-8)");
            if(kind==="hash") {
                actions.append(button("Analyze hash",()=>run(()=>{write(JSON.stringify(LOCAL_TOOLS.analyze(input.value),null,2));tell("Format candidates only. No match proves the algorithm or recovers a password.");})));
                area.append(el("p","Possible format match means syntax and length only. Recognised structured format is not password verification. Empty matches mean unsupported or unknown format. MD4/MD5/NTLM/SHA-1/DES are legacy; no cracking, recovery or reputation lookup is provided.","muted"));
            } else if(kind==="jwt") {
                area.append(el("p","Decoded only — signature not verified.","warning"));
                actions.append(button("Decode JWT",()=>run(()=>{const decoded=LOCAL_TOOLS.jwt(input.value);write(JSON.stringify(decoded,null,2));tell("Decoded only — signature not verified. Header, payload, algorithm and dates are untrusted assertions; observations use the local clock.");})));
                area.append(el("p","No key/JWKS/issuer/claim URL is fetched. No signature verification, signing, forgery or authorization decision. Encrypted JWE and critical/unencoded-payload extensions are unsupported.","muted"));
            } else {
                format=field("format","Transformation","select",[["base64","Base64 (canonical padded)"],["base64url","Base64URL (canonical unpadded)"],["hex","Hexadecimal byte pairs"],["url","URL component percent encoding"],["binary","Binary UTF-8 bytes"],["utf8","UTF-8 decimal byte array"],["timestamp","UTC / Unix seconds"]]);
                const convert=direction=>run(()=>{write(LOCAL_TOOLS.transform(format.value,direction,input.value));tell("Local transformation complete. Encoding is not encryption or hashing. Decoded content is inert text.");});
                actions.append(button("Encode",()=>convert("encode")),button("Decode",()=>convert("decode")),button("Swap input/output",()=>run(()=>{LOCAL_TOOLS.utf8(output.value);const previous=input.value;input.value=output.value;write(previous);serial++;tell("Input and output swapped; choose Encode or Decode explicitly.");})));
                area.append(el("p","Decoding requires valid UTF-8. Base64 rejects whitespace/noncanonical pad bits; Base64URL is unpadded. Binary uses eight-bit groups separated by one space. URL mode transforms components only; + is literal. UTF-8 mode uses decimal JSON byte arrays. Timestamp Encode: explicit YYYY-MM-DDTHH:mm:ss[.sss]Z to seconds; Decode: Unix seconds (up to millisecond precision) to UTC. No decoded URL is opened.","muted"));
            }
        }
        // Editing expected checksum keeps the computed digest for explicit comparison.
        for(const control of controls) if(control!==expected&&control!==fileControl) control.addEventListener("input",clearResult);
        actions.append(button("Copy output",async()=>{
            const token=serial;
            try {if(!output.value||!navigator.clipboard?.writeText)throw Error();await navigator.clipboard.writeText(output.value);if(token===serial)tell("Output copied by explicit request.");}
            catch {if(token===serial)tell("Clipboard copy unavailable. Select and copy the output manually.");}
        }),button("Clear / reset",reset));
        function reset() {
            serial++;file=null;resultAlgorithm=null;output.value="";
            for(const control of controls) {if(control.tagName==="SELECT")control.selectedIndex=0;else control.value="";}
            if(fileInfo)fileInfo.textContent="No file selected. Drop one file here or use the file picker.";
            tell("Cleared. Native work may still finish; its result will be discarded.");
        }
        area.append(actions,status,output);
        cleanup=()=>{reset();disposed=true;for(const control of controls)control.value="";};
    }
    return {render,dispose};
})();
