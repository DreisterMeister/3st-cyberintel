"use strict";
// Local review model shared by manual/import inputs and future OCR. No I/O.
const SOFTWARE_CANDIDATES = (() => {
    let serial = 0;
    const invalid = code => {throw new SCANNER.LookupError(code);};
    function field(value, max, nullable = false) {
        if (nullable && value == null) return null;
        if (typeof value !== "string" || value.length > max || /[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(value)) invalid("invalid_input");
        return value;
    }
    function cpe(value) {
        if (value == null || value === "") return null;
        field(value,512);
        if (!/^cpe:(?:\/[aho](?::[A-Za-z0-9._~%*?\\-]*){2,6}|2\.3:[aho](?::[A-Za-z0-9._~%*?\\-]+){10})$/.test(value)) invalid("invalid_input");
        return value; // Syntax only: no verified identity or inferred CPE mapping.
    }
    function create(detected = {}, source = "manual", context = {}) {
        if (!["manual","nmap","ocr","pasted-text","dependency","sbom"].includes(source)) invalid("invalid_input");
        if (!Array.isArray(detected.cpes ?? []) || (detected.cpes ?? []).length > 8) invalid("invalid_input");
        const original = Object.freeze({vendor:field(detected.vendor ?? "",100), product:field(detected.product ?? "",256),
            version:field(detected.version ?? "",128), extra:field(detected.extra ?? "",512),
            banner:field(detected.banner ?? "",1024), cpes:Object.freeze((detected.cpes ?? []).map(value=>{const parsed=cpe(value);if(!parsed)invalid("invalid_input");return parsed;})),
            ecosystem:field(detected.ecosystem ?? "",20),package_name:field(detected.package_name ?? "",214)});
        const local = Object.freeze({host:field(context.host ?? "",255), port:context.port ?? null,
            protocol:field(context.protocol ?? "",8), state:field(context.state ?? "",20), service:field(context.service ?? "",64)});
        if (local.port !== null && (!Number.isInteger(local.port) || local.port < 0 || local.port > 65535)) invalid("invalid_input");
        return {schema_version:1,id:`candidate-${++serial}`,source,original,context:local,
            corrected:{vendor:original.vendor,product:original.product,version:original.version,ecosystem:original.ecosystem,package_name:original.package_name},
            selected:false,user_confirmed:false,identity_uncertain:true,version_uncertain:source!=="manual"||!original.version};
    }
    function edit(candidate, changes) {
        for (const key of Object.keys(changes)) {
            if (!["vendor","product","version","ecosystem","package_name"].includes(key)) invalid("invalid_input");
            field(changes[key],({vendor:100,product:256,version:128,ecosystem:20,package_name:214})[key]);
        }
        return {...candidate,corrected:{...candidate.corrected,...changes},user_confirmed:false,identity_uncertain:true,version_uncertain:true};
    }
    function prepare(candidates, includeEpss) {
        const selected=candidates.filter(c=>c.selected===true);
        if (!selected.length || selected.length > 10 || typeof includeEpss !== "boolean") invalid("invalid_input");
        const targets=new Map();
        for (const c of selected) {
            if (c.user_confirmed!==true) invalid("invalid_input");
            if (!c.corrected.ecosystem || !c.corrected.package_name) invalid("unsupported_product");
            const raw={mode:"package",ecosystem:c.corrected.ecosystem,package_name:c.corrected.package_name,
                version:c.corrected.version,vendor:"",source:c.source,confirmed:true,include_epss:includeEpss,candidate_id:c.id};
            const q=SCANNER.query(raw),key=SCANNER.urlFor(q);
            if (!targets.has(key)) targets.set(key,{raw,candidate_ids:[]});
            targets.get(key).candidate_ids.push(c.id);
        }
        if (targets.size > 2) invalid("target_limit");
        return [...targets.values()];
    }
    function pause(ms,signal) {
        return new Promise((resolve,reject)=>{
            const abort=()=>{clearTimeout(timer);reject(new SCANNER.LookupError("cancelled"));};
            const timer=setTimeout(()=>{signal.removeEventListener("abort",abort);resolve();},ms);
            signal.addEventListener("abort",abort,{once:true}); if(signal.aborted) abort();
        });
    }
    async function lookupSelected(client,candidates,includeEpss,{signal,wait=pause}={}) {
        const targets=prepare(candidates,includeEpss),controller=new AbortController();
        const abort=()=>{controller.abort();client.cancel();};
        signal?.addEventListener("abort",abort,{once:true});
        const timer=setTimeout(abort,90000),groups=[];let issue=null;
        try {
            if(signal?.aborted) abort();
            for (const target of targets) {
                if(controller.signal.aborted) throw new SCANNER.LookupError("cancelled");
                if(groups.length) {
                    const delay=Math.max(0,client.nextAllowed-client.clock());
                    if(delay>30000) {issue="rate_limited";break;}
                    await wait(delay,controller.signal);
                }
                try {
                    const result=await client.lookup(target.raw,{maxPages:1});
                    if(controller.signal.aborted) throw new SCANNER.LookupError("cancelled");
                    groups.push({candidate_ids:target.candidate_ids,result});
                    if(result.issue==="rate_limited" || result.enrichment==="rate_limited") {issue="rate_limited";break;}
                } catch(error) {
                    if(controller.signal.aborted || error.code==="cancelled") throw new SCANNER.LookupError("cancelled");
                    issue=error.code ?? "unavailable";groups.push({candidate_ids:target.candidate_ids,error:issue});break;
                }
            }
            return {groups,issue,pending:targets.length-groups.length};
        } finally {clearTimeout(timer);signal?.removeEventListener("abort",abort);controller.abort();}
    }
    return {create,edit,cpe,prepare,lookupSelected};
})();

// Narrow projection of the existing Worker discovery contract. No transport or tokens.
const PRODUCT_RESEARCH = (() => {
    const fail = () => {throw new SCANNER.LookupError("invalid_product_data");};
    function keys(value, names) {
        if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== names.length || names.some(k => !Object.hasOwn(value,k))) fail();
    }
    function text(value, max, empty = false) {
        if (typeof value !== "string" || value.length > max || (!empty && !value) || value !== value.trim() || /[\p{C}]/u.test(value)) fail();
        return value;
    }
    function request(raw) {
        keys(raw,["vendor","product","version"]);
        const result = {schema_version:1, action:"discover"};
        for (const k of ["vendor","product","version"]) {
            result[k] = text(raw[k],128,k !== "product");
            if (!/^[A-Za-z0-9 ._+()!~-]*$/.test(result[k])) fail();
        }
        return result;
    }
    function identity(value) {
        try {SOFTWARE_CANDIDATES.cpe(value);} catch {fail();}
        // Match the Worker's deliberately restricted formatted-string subset.
        const parts = text(value,512).split(":");
        if (parts.length !== 13 || parts[0] !== "cpe" || parts[1] !== "2.3" || !["a","o","h"].includes(parts[2]) || parts.slice(3).some(p => !/^(?:[A-Za-z0-9._-]+|\*)$/.test(p))) fail();
        // Same NIST restricted-subset identity projection as plans.cpeIdentity;
        // parity fixtures cover every attribute. Do not fold arbitrary CPE encodings.
        const names=["part","vendor","product","version","update","edition","language","sw_edition","target_sw","target_hw","other"],values=parts.slice(2);
        const attributes=Object.fromEntries(names.map((name,i)=>[name,{kind:values[i]==="*"?"any":values[i]==="-"?"na":"value",value:values[i]}]));
        const key=JSON.stringify(names.map(name=>{const a=attributes[name];return[a.kind,a.kind==="value"?a.value.toLowerCase():null];}));
        // Dictionary selection permits qualifier ANY/NA (NISTIR 7697 §6.1).
        // specified describes information completeness, not selection eligibility.
        const concrete=["part","vendor","product","version"].every(name=>attributes[name].kind==="value"),specified=names.every(name=>attributes[name].kind!=="any");
        return {part:parts[2],vendor:parts[3],product:parts[4],version:["*","-"].includes(parts[5]) ? null : parts[5],attributes,key,concrete,specified,confirmable:concrete};
    }
    function page(envelope, now = Date.now()) {
        keys(envelope,["mode","page"]);
        // Only a separately supplied development fixture can enter this path.
        // No runtime/query-string flag or production fixture dataset exists.
        if (envelope.mode !== "synthetic-development") fail();
        const p = envelope.page; keys(p,["records","coverage","enrichment"]);
        keys(p.enrichment,["epss","kev"]);
        if (p.enrichment.epss !== null || p.enrichment.kev !== null || !["partial","bounded_provider_page"].includes(p.coverage) || !Array.isArray(p.records) || p.records.length > 5) fail();
        const ids = new Set(), cpes = new Set();
        const date = value => {text(value,40);if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value || Date.parse(value) > now) fail();return value;};
        return {mode:envelope.mode,coverage:p.coverage,records:p.records.map(r => {
            keys(r,["provider","id","cpe","title","deprecated","created","modified","retrieved_at","identity"]);
            if (r.provider !== "nvd" || r.identity !== "possible_identity" || typeof r.deprecated !== "boolean" || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(text(r.id,36)) || ids.has(r.id.toLowerCase())) fail();
            text(r.title,300);const parsed = identity(r.cpe);
            if(cpes.has(parsed.key))fail();
            date(r.created);date(r.modified);date(r.retrieved_at);
            if (r.created > r.modified || r.modified > r.retrieved_at) fail();
            ids.add(r.id.toLowerCase());cpes.add(parsed.key);
            return {...r,parsed};
        })};
    }
    function confirm(discovery, id, researched, accepted, acknowledgedCpe) {
        const query = request(researched);
        // Revalidate the closed envelope; no caller-provided parsed identity is trusted.
        const validated = page({mode:discovery.mode,page:{records:discovery.records.map(({parsed,...r})=>r),coverage:discovery.coverage,enrichment:{epss:null,kev:null}}});
        const matches = validated.records.filter(r => r.id === id);
        if (accepted !== true || matches.length !== 1) fail();
        const r = matches[0];
        if (r.deprecated || !r.parsed.confirmable || query.version && query.version !== r.parsed.version || typeof acknowledgedCpe!=="string" || identity(acknowledgedCpe).key!==r.parsed.key) fail();
        const candidate = SOFTWARE_CANDIDATES.create({vendor:r.parsed.vendor,product:r.parsed.product,version:r.parsed.version,cpes:[r.cpe]},"manual");
        candidate.selected = true;candidate.user_confirmed = true;candidate.version_uncertain = true;
        // Confirmation records user intent only; identity/applicability stay unverified.
        const {parsed,...source}=r;
        return {mode:"synthetic-development",candidate,cpe:r.cpe,source_id:r.id,source,identity_attributes:identity(r.cpe).attributes,version_origin:"cpe_candidate",researched_version:query.version||null,authorization:"none"};
    }
    return {request,identity,page,confirm};
})();
