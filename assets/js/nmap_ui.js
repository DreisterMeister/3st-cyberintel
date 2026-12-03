"use strict";
// Local import/review UI. Raw reports and host context never enter lookup raws.
function renderNmapImport(content) {
    if(typeof TextEncoder!=="function"||typeof TextDecoder!=="function"||typeof AbortController!=="function") {
        const unavailable=panel("Nmap Import unavailable");unavailable.append(el("p","This browser lacks required UTF-8/cancellation support. No file or report will be processed."));content.append(unavailable);return;
    }
    scannerClient ??= new SCANNER.Client();
    let candidates=[],file=null,generation=0,disposed=false,batch=null;
    const intro=panel("Vulnerability Scanner — Nmap Import");
    intro.append(button("Manual Input",()=>{disposeScanner();content.replaceChildren();renderScanner(content);}),
        el("p","Import existing normal text or XML locally. No scan, file upload or automatic lookup occurs. Banners and explicit CPEs are unverified observations; OCR is not implemented.","muted"),
        el("p","Limits: 2 MiB file / 256 KiB paste; 100 hosts, 2,000 ports, 100 candidates. Review at most 10 selected candidates / 2 unique package targets per lookup. General product/CPE lookup remains unsupported.","muted"));
    const label=el("label","Paste normal Nmap output or XML"),paste=el("textarea");paste.name="nmap-text";paste.maxLength=NMAP_IMPORT.LIMITS.paste;paste.rows=8;paste.spellcheck=false;paste.autocomplete="off";label.append(paste);
    const fileLabel=el("label","Or select one local .txt, .nmap or .xml file"),picker=el("input");picker.type="file";picker.accept=".txt,.nmap,.xml";picker.autocomplete="off";fileLabel.append(picker);
    const drop=el("div","Drop one local Nmap report here","nmap-drop");drop.setAttribute("aria-label","Nmap file drop zone");
    const status=el("p","No imported data. Select a file or paste output, then Parse Report.","muted");status.setAttribute("role","status");status.setAttribute("aria-live","polite");
    const review=el("div","","nmap-review"),results=el("div","","scanner-results");
    const consentLabel=el("label","I reviewed the selected package identities/versions and approve the disclosed external lookup"),consent=el("input");consent.type="checkbox";consent.name="nmap-consent";consentLabel.append(consent);
    const epssLabel=el("label","Also retrieve FIRST daily EPSS for returned CVE IDs"),epss=el("input");epss.type="checkbox";epss.name="nmap-epss";epssLabel.append(epss);
    const disclosure=el("p","Lookup sends only confirmed package/ecosystem/version to api.github.com; optional returned CVE IDs go to api.first.org. Providers see your IP/query. Host addresses, names, CPEs, topology and raw report are kept local. No AI or application storage. Up to two targets are processed sequentially with 30-second client pacing, one GitHub page each and at most four provider requests; quotas are shared by IP.","muted");
    function resetConsent(){consent.checked=false;results.replaceChildren();}
    function cancelWork(){generation++;batch?.abort();batch=null;scannerClient.cancel();parseButton.disabled=false;lookup.disabled=false;}
    const parseButton=button("Parse Report",async()=>{
        cancelWork();const token=generation;resetConsent();review.replaceChildren();candidates=[];parseButton.disabled=true;status.textContent="Parsing the local report; no upload or external lookup occurs.";
        try {
            const parsed=file?await NMAP_IMPORT.readFile(file):NMAP_IMPORT.parse(paste.value);
            if(disposed||token!==generation)return;
            candidates=parsed.candidates;
            status.textContent=`${parsed.format}: ${parsed.hosts} hosts, ${parsed.ports} ports, ${candidates.length} candidates; ${parsed.ignored} ignored script/unsupported-state records. ${parsed.partial?"Partial parse: "+parsed.warnings.join(" "):"Supported service fields parsed."} ${parsed.scope}`;
            draw();
            for(const info of parsed.host_info)review.append(el("p",`Local host-level service information (${info.host}): ${info.text}. Not assigned to a service/package.`,"muted"));
        } catch(error) {if(!disposed&&token===generation)status.textContent=messages(error.code);}
        finally {if(!disposed&&token===generation)parseButton.disabled=false;}
    });
    const cancel=button("Cancel pending lookup",()=>{cancelWork();status.textContent="Lookup cancelled; late responses will not be displayed.";lookup.disabled=false;});
    const clear=button("Clear imported data",()=>{disposeScanner();content.replaceChildren();renderNmapImport(content);});
    const lookup=button("Lookup selected software",async()=>{
        if(!consent.checked){status.textContent="Review, select and confirm candidates and provider disclosure before lookup.";return;}
        cancelWork();const token=generation;batch=new AbortController();lookup.disabled=true;results.replaceChildren();
        status.textContent="Looking up confirmed package targets; additional targets wait for client pacing. You can cancel or clear.";
        try {
            const response=await SOFTWARE_CANDIDATES.lookupSelected(scannerClient,candidates,epss.checked,{signal:batch.signal});
            if(disposed||token!==generation)return;
            status.textContent=`${response.groups.length} target groups processed; ${response.pending} not requested. ${response.issue?"Partial batch: "+response.issue:"Coverage remains provider-limited."}`;
            for(const group of response.groups){
                const section=panel("Selected local software group");
                section.append(el("p",candidates.filter(c=>group.candidate_ids.includes(c.id)).map(c=>`${c.id}: ${c.context.host||"manual"} ${c.context.port??""}/${c.context.protocol}`).join("; "),"muted"));
                if(group.result)renderScannerResults(section,group.result);else section.append(el("p",messages(group.error),"warning"));results.append(section);
            }
        }catch(error){if(!disposed&&token===generation)status.textContent=messages(error.code);}
        finally{if(!disposed&&token===generation){lookup.disabled=false;batch=null;}}
    });
    function messages(code){return ({resource_limit:"Report exceeds documented resource limits; no truncated success is shown.",unsupported_file:"Choose one nonempty .txt, .nmap or .xml file within 2 MiB.",invalid_encoding:"Only valid UTF-8 reports are supported.",
        malformed_xml:"Malformed or unsupported XML; nothing was imported.",unsafe_xml:"Unsafe or unsupported XML declaration/entity/stylesheet/namespace rejected.",unsupported_format:"Unsupported report format; use normal Nmap service output or supported XML.",
        invalid_field:"A report field is invalid or oversized.",parse_timeout:"Parsing exceeded the cooperative time budget.",invalid_input:"Review bounded inputs, select candidates and confirm exact package identities/versions.",
        unsupported_product:"Selected product lookup is unsupported. Supply a real supported package identity/version or use official external research.",target_limit:"Select no more than two unique package/version targets (ten candidates maximum).",rate_limited:"Provider quota or client cooldown reached; remaining targets were not requested.",cancelled:"Lookup cancelled; no late results accepted."})[code]??"Import or provider lookup unavailable; coverage is unknown.";}
    function invalidateImport(){cancelWork();resetConsent();candidates=[];review.replaceChildren();}
    function setFile(files){invalidateImport();if(files?.length!==1){file=null;status.textContent=messages("unsupported_file");return;}file=files[0];paste.value="";status.textContent="Local file selected; Parse Report is required. No upload occurs.";}
    picker.addEventListener("change",()=>setFile(picker.files));
    paste.addEventListener("input",()=>{invalidateImport();file=null;picker.value="";status.textContent="Input changed; Parse Report is required. No lookup is pending.";});
    drop.addEventListener("dragover",event=>event.preventDefault());
    drop.addEventListener("drop",event=>{event.preventDefault();setFile(event.dataTransfer?.files);});
    function draw(){
        review.replaceChildren();
        for(const initial of candidates){let c=initial;
            const card=panel(c.id),original=el("p",`Host: ${c.context.host||"Unknown"} | Port: ${c.context.port??"Unknown"}/${c.context.protocol||"Unknown"} | State: ${c.context.state} | Service: ${c.context.service||"Unknown"}. Detected product: ${c.original.product||"Unknown"}; version: ${c.original.version||"Unknown"}; extra: ${c.original.extra||"Unknown"}; CPE: ${c.original.cpes.join(", ")||"Unknown"}. Original banner: ${c.original.banner||"Unavailable"}. Source: ${c.source}. Identity/applicability unverified.`,"muted");card.append(original);
            const selectedLabel=el("label","Select this candidate"),selected=el("input");selected.type="checkbox";selected.name=`select-${c.id}`;selected.checked=c.selected;selectedLabel.append(selected);card.append(selectedLabel);
            const confirmedLabel=el("label","I reviewed and corrected this package identity/version"),confirmed=el("input");confirmed.type="checkbox";confirmed.name=`confirm-${c.id}`;confirmed.checked=c.user_confirmed;confirmedLabel.append(confirmed);
            function store(next){cancelWork();c=next;candidates=candidates.map(old=>old.id===c.id?c:old);resetConsent();status.textContent="Selection changed; pending work cancelled. Review and confirm updated values before lookup.";}
            selected.addEventListener("change",()=>{store({...c,selected:selected.checked,user_confirmed:false});confirmed.checked=false;});
            for(const [key,title,max] of [["vendor","Vendor (local)",100],["product","Product (local)",256],["version","Confirmed package version",128],["ecosystem","Package ecosystem",20],["package_name","Exact package name",214]]){
                const wrapper=el("label",title),input=el(key==="ecosystem"?"select":"input");input.name=`${key}-${c.id}`;input.maxLength=max;input.autocomplete="off";input.spellcheck=false;
                if(key==="ecosystem")for(const [value,label] of [["","Unsupported/unmapped"],["npm","npm"],["pip","PyPI"],["maven","Maven"]]){const option=el("option",label);option.value=value;input.append(option);}
                input.value=c.corrected[key];const update=()=>{try{store(SOFTWARE_CANDIDATES.edit(c,{[key]:input.value}));confirmed.checked=false;}catch{confirmed.checked=false;store({...c,user_confirmed:false});input.value=c.corrected[key];status.textContent=messages("invalid_input");}};
                input.addEventListener("input",update);input.addEventListener("change",update);wrapper.append(input);card.append(wrapper);
            }
            confirmed.addEventListener("change",()=>store({...c,user_confirmed:confirmed.checked}));
            card.append(confirmedLabel,el("p","Infrastructure product/CPE lookup is unsupported. A real npm/PyPI/Maven mapping must be entered and confirmed; names and CPEs are not interchangeable.","warning"),
                link("Official NVD CPE research (external, not a lookup result)","https://nvd.nist.gov/products/cpe/search"),
                button("Remove candidate",()=>{cancelWork();candidates=candidates.filter(old=>old.id!==c.id);resetConsent();draw();}));review.append(card);
        }
        if(!candidates.length)review.append(el("p","No supported software candidates to review; no lookup will run.","muted"));
    }
    const actions=el("div","","scanner-actions");actions.append(parseButton,clear,cancel);
    intro.append(label,fileLabel,drop,actions,status,review,disclosure,epssLabel,consentLabel,lookup);content.append(intro,results);
    scannerDispose=()=>{disposed=true;cancelWork();candidates=[];file=null;paste.value="";picker.value="";review.replaceChildren();results.replaceChildren();};
}
