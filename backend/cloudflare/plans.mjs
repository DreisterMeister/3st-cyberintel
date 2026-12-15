import {Failure,keys,text,reject,strictJSON,parseNvdCveResponse} from "./validation.mjs";
export const PATHS=Object.freeze({"/v1/products/discover":"discover","/v1/vulnerabilities/cpe":"cpe","/v1/vulnerabilities/cve":"cve","/v1/enrichment":"enrich"});
const CVE=/^CVE-[0-9]{4}-[0-9]{4,19}$/;
export function cpe(value,concrete=false){text(value,512);const p=value.split(":");if(p.length!==13||p[0]!=="cpe"||p[1]!=="2.3"||!['a','o','h'].includes(p[2])||p.slice(3).some(v=>!/^(?:[A-Za-z0-9._-]+|\*)$/.test(v)))reject("unsupported_cpe",422);if(concrete&&p.slice(3,6).some(v=>['*','-'].includes(v)))reject("unresolved_identity",422);return value;}
// NISTIR 7695 §6.2 / 7696 §6.1: identity equality for this validated,
// escape-free subset only. This is neither wildcard matching nor applicability.
export function cpeIdentity(value){
    cpe(value);const values=value.split(":").slice(2),names=["part","vendor","product","version","update","edition","language","sw_edition","target_sw","target_hw","other"];
    const attributes=Object.fromEntries(names.map((name,i)=>[name,{kind:values[i]==="*"?"any":values[i]==="-"?"na":"value",value:values[i]}]));
    const key=JSON.stringify(names.map(name=>{const a=attributes[name];return[a.kind,a.kind==="value"?a.value.toLowerCase():null];}));
    // NISTIR 7697 §6.1: qualifier ANY/NA is allowed; specified is descriptive only.
    // Exact-version research additionally excludes version NA. No asset verification.
    const concrete=["part","vendor","product","version"].every(name=>attributes[name].kind==="value"),specified=names.every(name=>attributes[name].kind!=="any");
    return{attributes,key,concrete,specified,confirmable:concrete};
}
export function validateRequest(value,action){
    if(!value||value.schema_version!==1||value.action!==action)reject();
    const base=["schema_version","action"];
    if(action==="discover"){
        if(Object.hasOwn(value,"cpe")){keys(value,[...base,"cpe"]);cpe(value.cpe);}
        else{keys(value,[...base,"vendor","product","version"]);for(const k of ['vendor','product','version'])if(!/^[A-Za-z0-9 ._+()!~-]*$/.test(text(value[k],128,k!=="product")))reject();}
    }else if(action==="cpe"){
        keys(value,[...base,"targets","confirmed"]);if(value.confirmed!==true||!Array.isArray(value.targets)||!value.targets.length||value.targets.length>2)reject();
        const seen=new Set();for(const target of value.targets){keys(target,["cpe","selection_token"]);cpe(target.cpe,true);text(target.selection_token,2048);if(seen.has(target.cpe))reject();seen.add(target.cpe);}
    }else if(action==="cve"){
        keys(value,[...base,"cve_id","confirmed"]);if(value.confirmed!==true||!CVE.test(text(value.cve_id,32)))reject();
    }else if(action==="enrich"){
        keys(value,[...base,"cve_ids","confirmed"],["as_of"]);if(value.confirmed!==true||!Array.isArray(value.cve_ids)||!value.cve_ids.length||value.cve_ids.length>20||value.cve_ids.some(id=>!CVE.test(text(id,32)))||new Set(value.cve_ids).size!==value.cve_ids.length)reject();
        if(value.as_of!==undefined){text(value.as_of,10);if(!/^\d{4}-\d{2}-\d{2}$/.test(value.as_of)||!Number.isFinite(Date.parse(value.as_of))||new Date(value.as_of).toISOString().slice(0,10)!==value.as_of)reject();}
    }else reject("unsupported_action",422);return value;
}
export function plans(request,offset=0){
    validateRequest(request,request.action);if(offset!==0)reject("unsupported_page",422);
    const make=(provider,url)=>Object.freeze({provider,method:"GET",url:url.href,headers:Object.freeze({Accept:"application/json","Accept-Encoding":"identity"}),redirect:"error",timeout_ms:12000,max_bytes:262144});
    const nvd=(endpoint,params)=>{const u=new URL(`https://services.nvd.nist.gov/rest/json/${endpoint}/2.0`);for(const[k,v]of Object.entries(params))u.searchParams.set(k,String(v));return make("nvd",u);};
    switch(request.action){
        case "discover":return[nvd("cpes",{...(request.cpe?{cpeMatchString:request.cpe}:{keywordSearch:[request.vendor,request.product,request.version].filter(Boolean).join(" ")}),resultsPerPage:5,startIndex:0})];
        case "cpe":return request.targets.map(t=>nvd("cves",{cpeName:t.cpe,resultsPerPage:5,startIndex:0}));
        case "cve":return[nvd("cves",{cveIds:request.cve_id,resultsPerPage:10,startIndex:0})];
        case "enrich":{const u=new URL("https://api.first.org/data/v1/epss");u.searchParams.set("cve",request.cve_ids.join(","));if(request.as_of)u.searchParams.set("date",request.as_of);return[make("first",u)];}
        default:reject("unsupported_action",422);
    }
}
const date=(v,now)=>{text(v,40);if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z?$/.test(v))reject("invalid_upstream",502);const d=new Date(v.endsWith("Z")?v:v+"Z");if(!Number.isFinite(d.getTime())||d.getTime()>now||d.toISOString().slice(0,10)!==v.slice(0,10))reject("invalid_upstream",502);return d.toISOString();};
// NVD CVE API 2.2.4 affected wrapper / cve_affected_1.0.json.
// Called only AFTER the existing bounded strictJSON preflight. No remote schemas,
// reference resolution, version ordering or identity authorization.

const invalid=()=>reject("invalid_affected",502);
function string(value,min=0,max=4096,multiline=false,descriptionReasons=null){
    // UTF-16 lengths preserve the project's existing field/resource ceilings,
    // including the stricter 4,000-unit description bound.
    if(typeof value!=="string"||value.length<min||value.length>max)invalid();
    // Preserve the previous text() category-C prohibition. Only descriptions
    // permit HT/CR/LF; identifiers and other structured evidence do not inherit
    // that exception (including Unicode line/paragraph separators). No trimming,
    // stripping or evidence rewriting.
    const prohibited=multiline?/[^\P{C}\t\r\n]/u:/[\p{C}\u2028\u2029]/u;
    if(prohibited.test(value)){
        if(multiline && descriptionReasons)descriptionReasons.add("description_unicode_policy");
        else reject("invalid_source_string",502);
    }
}
function array(value,visit,min=0,unique=false){
    if(!Array.isArray(value)||value.length<min||value.length>256)invalid();
    const seen=new Set();for(const item of value){visit(item);if(unique){const key=canonical(item);if(seen.has(key))invalid();seen.add(key);}}
}
// All objects have already passed explicit field allowlists before uniqueness.
const canonical=value=>JSON.stringify(value,(_key,item)=>item&&typeof item==="object"&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(k=>[k,item[k]])):item);
const status=value=>{if(!["affected","unaffected","unknown"].includes(value))invalid();};
function uri(value,repoReasons){
    string(value,1,2048);
    // Only candidate repo evidence uses the no-base syntax predicate. No URL
    // object is needed here. Missing or throwing runtime support is fatal.
    if(repoReasons){
        const parsed=URL.canParse(value);
        if(parsed===false)repoReasons.add("affected_repo_uri_invalid");
        else if(parsed!==true)invalid();
        return;
    }
    try{
        new URL(value);
    }catch(error){
        if(!(error instanceof TypeError))throw error;
        invalid();
    }
}
function affectedCpe(value){
    string(value,1,512);
    // The official affected schema also permits CPE 2.2 source strings. Retain
    // this bounded simple binding as INERT evidence; cpe()/trusted selection
    // remain 2.3-only and no conversion or matching is performed.
    if(/^c[pP][eE]:\/[AHOaho]?(?::[A-Za-z0-9._~%\-]*){0,6}$/.test(value))return;
    cpe(value);
}
const version=value=>string(value,1,1024);
function versionEntry(value){
    keys(value,["version","status"],["versionType","lessThan","lessThanOrEqual","changes"]);
    version(value.version);status(value.status);
    const has=key=>Object.hasOwn(value,key),range=has("lessThan")||has("lessThanOrEqual");
    if(has("lessThan")&&has("lessThanOrEqual")||range&&!has("versionType")||has("changes")&&!range)invalid();
    if(has("versionType"))string(value.versionType,1,128);
    for(const key of ["lessThan","lessThanOrEqual"])if(has(key))version(value[key]);
    if(has("changes"))array(value.changes,change=>{keys(change,["at","status"]);version(change.at);status(change.status);},1,true);
}
function product(value,reasons){
    keys(value,[],["vendor","product","collectionURL","packageName","cpes","modules","programFiles","programRoutines","platforms","repo","defaultStatus","versions","packageURL"]);
    for(const [key,min,max]of [["vendor",1,512],["product",1,2048],["packageName",1,2048]])if(Object.hasOwn(value,key))string(value[key],min,max);
    for(const key of ["collectionURL","repo","packageURL"])if(Object.hasOwn(value,key))uri(value[key],key==="repo"?reasons:null);
    // Escaped 2.3 forms remain unsupported; never convert or silently drop them.
    if(Object.hasOwn(value,"cpes"))array(value.cpes,affectedCpe,0,true);
    for(const [key,min,max,count]of [["modules",1,4096,0],["programFiles",1,1024,0],["platforms",0,1024,1]])if(Object.hasOwn(value,key))array(value[key],item=>string(item,min,max),count,true);
    if(Object.hasOwn(value,"programRoutines"))array(value.programRoutines,item=>{keys(item,["name"]);string(item.name,1,4096);},0,true);
    if(Object.hasOwn(value,"defaultStatus"))status(value.defaultStatus);
    if(Object.hasOwn(value,"versions"))array(value.versions,versionEntry,1,true);
    // The published schema has no required root fields. Missing status evidence
    // stays missing; do not manufacture a default or an unaffected conclusion.
}
function validateAffected(value,reasons){
    array(value,item=>{keys(item,["source","affectedData"]);string(item.source);array(item.affectedData,p=>product(p,reasons),1);});
    return value; // Source grouping, original spelling and order remain intact.
}

export function readCveIdentity(item,seen,now){
    keys(item,["cve"]);
    const c=item.cve;
    keys(c,["id","published","lastModified"],[
        "vulnStatus","descriptions","sourceIdentifier","metrics","configurations","references",
        "weaknesses","cveTags","evaluatorComment","evaluatorImpact","evaluatorSolution",
        "vendorComments","cisaExploitAdd","cisaActionDue","cisaRequiredAction","cisaVulnerabilityName","affected"
    ]);
    if(!CVE.test(text(c.id,32))||seen.has(c.id))reject("invalid_upstream",502);
    seen.add(c.id);
    const published=date(c.published,now),modified=date(c.lastModified,now);
    if(published>modified)reject("invalid_upstream",502);
    return {c,published,modified};
}

function attributionObject(value){
    if(!value||typeof value!=="object"||Array.isArray(value))invalid();
}
function attributionList(parent,key,field,required=false){
    if(!Object.hasOwn(parent,key))return;
    array(parent[key],entry=>{
        attributionObject(entry);
        if(Object.hasOwn(entry,field))string(entry[field]);
        else if(required)invalid();
    });
}

// Candidate preflight only. Inspect named attribution paths, never inner
// metric payloads or arbitrary properties with a similar name.
export function validateCveAttribution(c){
    if(Object.hasOwn(c,"sourceIdentifier"))string(c.sourceIdentifier);
    if(c.affected!==undefined)array(c.affected,group=>{
        keys(group,["source","affectedData"]);
        string(group.source);
    });
    attributionList(c,"cveTags","sourceIdentifier");
    attributionList(c,"references","source");
    if(Object.hasOwn(c,"metrics")){
        attributionObject(c.metrics);
        for(const key of ["cvssMetricV2","cvssMetricV30","cvssMetricV31","cvssMetricV40","ssvcV203"]){
            attributionList(c.metrics,key,"source",true);
        }
    }
}

export function normalizeCveRecord({c,published,modified},now,reasons=null){
    for(const field of ["descriptions","configurations","references"]){
        if(c[field]!==undefined&&!Array.isArray(c[field]))reject("invalid_upstream",502);
    }
    if(c.metrics!==undefined&&(!c.metrics||typeof c.metrics!=="object"||Array.isArray(c.metrics)))reject("invalid_upstream",502);
    if(c.affected!==undefined)validateAffected(c.affected,reasons);
    // Official lang_string permits multiline source text. Keep the existing
    // 4,000-character field ceiling; this does not relax request text rules.
    const description=(c.descriptions??[]).find(d=>d&&d.lang==="en");
    if(description)string(description.value,1,4000,true,reasons);
    if(c.vulnStatus!==undefined)text(c.vulnStatus,64);
    // Source evidence is untrusted data, not a validated score or executable link.
    const references=[];
    for(const ref of c.references??[]){
        const value=ref?.url;
        try{text(value,2048);}catch(error){if(error instanceof Failure)continue;throw error;}
        let u;
        try{u=new URL(value);}catch(error){
            if(error instanceof TypeError && (!reasons || !URL.canParse(value)))continue;
            throw error;
        }
        if(["https:","http:"].includes(u.protocol)&&!u.username&&!u.password)references.push({url:value});
    }
    // Finish every check before discarding a marked record.
    if(reasons?.size)return null;
    return {
        provider:"nvd",id:c.id,description:description?.value??null,status:c.vulnStatus??null,
        published,modified,retrieved_at:new Date(now).toISOString(),
        source_url:`https://nvd.nist.gov/vuln/detail/${c.id}`,cvss:null,epss:null,kev:null,
        metrics_evidence:c.metrics??{},configurations:c.configurations??[],
        references,references_evidence:c.references??[],
        ...(c.affected!==undefined?{affected_evidence:c.affected,affected_evidence_kind:"provider_reported_not_asset_applicability"}:{}),
        applicability:"unknown"
    };
}

// Shared strict normalization; the release Worker does not wire provider transport.
export function readNvdPage(raw,kind,now,expectedStartIndex){
    const page=kind==="cve"?parseNvdCveResponse(raw):strictJSON(raw,262144);keys(page,["resultsPerPage","startIndex","totalResults","format","version","timestamp",kind==="discover"?"products":"vulnerabilities"]);
    if(!['discover','cve'].includes(kind)||page.version!=="2.0"||page.format!==(kind==="discover"?"NVD_CPE":"NVD_CVE")||page.startIndex!==0||![page.resultsPerPage,page.totalResults].every(n=>Number.isSafeInteger(n)&&n>=0))reject("invalid_upstream",502);
    if(expectedStartIndex!==null&&page.startIndex!==expectedStartIndex)reject("invalid_upstream",502);
    date(page.timestamp,now);const source=kind==="discover"?page.products:page.vulnerabilities,cap=5;
    if(!Array.isArray(source)||source.length>cap||page.resultsPerPage>cap||source.length!==page.resultsPerPage||page.totalResults<page.startIndex+source.length)reject("invalid_upstream",502);
    return page;
}

export function normalizeNVD(raw,kind,now=Date.now(),expectedStartIndex=null){
    const page=readNvdPage(raw,kind,now,expectedStartIndex);
    const source=kind==="discover"?page.products:page.vulnerabilities;
    const seen=new Set(),identities=new Set();const records=source.map(item=>{
        if(kind==="discover"){
            keys(item,["cpe"]);const p=item.cpe;keys(p,["cpeName","cpeNameId","deprecated","created","lastModified","titles"],["refs","deprecatedBy","deprecates"]);cpe(p.cpeName);
            const identity=cpeIdentity(p.cpeName);
            if(typeof p.deprecated!=="boolean"||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(text(p.cpeNameId,36))||seen.has(p.cpeNameId.toLowerCase())||identities.has(identity.key)||!Array.isArray(p.titles)||p.titles.length>20)reject("invalid_upstream",502);seen.add(p.cpeNameId.toLowerCase());identities.add(identity.key);
            const title=p.titles.find(t=>t&&t.lang==="en");if(!title)reject("invalid_upstream",502);text(title.title,300);
            return{provider:"nvd",id:p.cpeNameId,cpe:p.cpeName,title:title.title,deprecated:p.deprecated,created:date(p.created,now),modified:date(p.lastModified,now),retrieved_at:new Date(now).toISOString(),identity:"possible_identity"};
        }
        return normalizeCveRecord(readCveIdentity(item,seen,now),now);
    });
    const result={records,coverage:page.startIndex+source.length<page.totalResults?"partial":"bounded_provider_page",enrichment:{epss:null,kev:null}};
    if(kind==="cve")result.pagination={start_index:page.startIndex,returned:source.length,total_provider_results:page.totalResults};
    if(new TextEncoder().encode(JSON.stringify(result)).length>524288)reject("response_limit",502);return result;
}
export function applicability(node,target){
    cpe(target,true);if(!node||node.negate===true||node.operator!=="OR"||!Array.isArray(node.cpeMatch)||node.cpeMatch.length>20||node.nodes||node.children)return"unknown";
    // No generic version comparator, AND/environment inference or negative verdict.
    return node.cpeMatch.some(m=>m&&m.vulnerable===true&&m.criteria===target&&!Object.keys(m).some(k=>k.startsWith("version")))?"source_criterion_match":"unknown";
}
export function assessNvdCve(record,target){
    const result={association:"provider_cpe_association",applicability:"unknown",applicability_limitations:["configuration_context_unresolved"]};
    if(record.affected_evidence?.length)return{...result,applicability_limitations:["provider_affected_evidence_not_evaluated","configuration_context_unresolved"]};
    if(typeof record.status!=="string"||/reject|withdraw/i.test(record.status)||record.configurations.length!==1)return result;
    const config=record.configurations[0];if(!config||Object.keys(config).some(k=>!["nodes","operator","negate"].includes(k))||config.operator!==undefined&&config.operator!=="OR"||config.negate!==undefined&&config.negate!==false||!Array.isArray(config.nodes)||config.nodes.length!==1)return result;
    const node=config.nodes[0];if(!node||Object.keys(node).some(k=>!["operator","negate","cpeMatch"].includes(k))||node.negate!==undefined&&node.negate!==false||!Array.isArray(node.cpeMatch)||node.cpeMatch.some(m=>!m||typeof m!=="object"||Object.keys(m).some(k=>!["criteria","vulnerable","matchCriteriaId","versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding"].includes(k))))return result;
    if(applicability(node,target)==="source_criterion_match")return{...result,applicability:"source_criterion_match",applicability_limitations:["source_criterion_only_not_asset_exploitability"]};
    return result;
}
export function selectCandidate(candidates,id,acknowledgedCpe){
    text(id,36);if(!Array.isArray(candidates)||candidates.length>5)reject();
    const identities=new Set(),ids=new Set();
    for(const candidate of candidates){
        if(!candidate||candidate.provider!=="nvd"||typeof candidate.deprecated!=="boolean"||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(text(candidate.id,36)))reject("unresolved_identity",422);
        const identity=cpeIdentity(candidate.cpe),uuid=candidate.id.toLowerCase();
        if(identities.has(identity.key)||ids.has(uuid))reject("unresolved_identity",422);identities.add(identity.key);ids.add(uuid);
    }
    const matches=candidates.filter(c=>c&&c.id===id);if(matches.length!==1||matches[0].provider!=="nvd"||matches[0].deprecated!==false)reject("unresolved_identity",422);
    const identity=cpeIdentity(matches[0].cpe);
    if(!identity.confirmable||typeof acknowledgedCpe!=="string"||cpeIdentity(acknowledgedCpe).key!==identity.key)reject("unresolved_identity",422);
    return structuredClone(matches[0]); // Explicit dictionary-name review, never asset verification or authorization.
}
export function normalizeEnrichment(raw,ids,asOf=null,now=Date.now()){
    validateRequest({schema_version:1,action:"enrich",cve_ids:ids,confirmed:true,...(asOf!==null?{as_of:asOf}:{})},"enrich");
    const page=strictJSON(raw,262144);keys(page,["status","data"],["status-code","version","access","total","offset","limit"]);
    if(page.status!=="OK"||page['status-code']!==undefined&&page['status-code']!==200||!Array.isArray(page.data)||page.data.length>20)reject("invalid_upstream",502);
    const scores=new Map();const score=value=>{if(typeof value==='string'&&!/^(?:0(?:\.\d{1,12})?|1(?:\.0{1,12})?)$/.test(value)||!['string','number'].includes(typeof value)||!Number.isFinite(Number(value))||Number(value)<0||Number(value)>1)reject("invalid_upstream",502);return Number(value);};
    for(const row of page.data){keys(row,["cve","epss","date"],["percentile"]);if(!ids.includes(row.cve)||scores.has(row.cve)||!/^\d{4}-\d\d-\d\d$/.test(text(row.date,10))||!Number.isFinite(Date.parse(row.date))||new Date(row.date).toISOString().slice(0,10)!==row.date||Date.parse(row.date)>now||asOf&&row.date!==asOf)reject("invalid_upstream",502);
        scores.set(row.cve,{id:row.cve,epss:score(row.epss),epss_date:row.date,percentile:row.percentile===undefined?null:score(row.percentile),kev:null,source:"first",retrieved_at:new Date(now).toISOString()});}
    return ids.map(id=>scores.get(id)??{id,epss:null,epss_date:null,percentile:null,kev:null,source:"unavailable",retrieved_at:new Date(now).toISOString()});
}
