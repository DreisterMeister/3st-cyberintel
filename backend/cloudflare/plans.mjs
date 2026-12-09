import {keys,text,reject,strictJSON} from "./validation.mjs";
export const PATHS=Object.freeze({"/v1/products/discover":"discover","/v1/vulnerabilities/cpe":"cpe","/v1/vulnerabilities/cve":"cve","/v1/enrichment":"enrich"});
const CVE=/^CVE-[0-9]{4}-[0-9]{4,19}$/;
export function cpe(value,concrete=false){text(value,512);const p=value.split(":");if(p.length!==13||p[0]!=="cpe"||p[1]!=="2.3"||!['a','o','h'].includes(p[2])||p.slice(3).some(v=>!/^(?:[A-Za-z0-9._-]+|\*)$/.test(v)))reject("unsupported_cpe",422);if(concrete&&p.slice(3,6).some(v=>['*','-'].includes(v)))reject("unresolved_identity",422);return value;}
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
    validateRequest(request,request.action);if(![0,10].includes(offset))reject("unsupported_page",422);
    const make=(provider,url)=>Object.freeze({provider,method:"GET",url:url.href,headers:Object.freeze({Accept:"application/json","Accept-Encoding":"identity"}),redirect:"error",timeout_ms:12000,max_bytes:262144});
    const nvd=(endpoint,params)=>{const u=new URL(`https://services.nvd.nist.gov/rest/json/${endpoint}/2.0`);for(const[k,v]of Object.entries(params))u.searchParams.set(k,String(v));return make("nvd",u);};
    switch(request.action){
        case "discover":return[nvd("cpes",{...(request.cpe?{cpeMatchString:request.cpe}:{keywordSearch:[request.vendor,request.product,request.version].filter(Boolean).join(" ")}),resultsPerPage:5,startIndex:0})];
        case "cpe":return request.targets.map(t=>nvd("cves",{cpeName:t.cpe,resultsPerPage:10,startIndex:offset}));
        case "cve":return[nvd("cves",{cveIds:request.cve_id,resultsPerPage:10,startIndex:0})];
        case "enrich":{const u=new URL("https://api.first.org/data/v1/epss");u.searchParams.set("cve",request.cve_ids.join(","));if(request.as_of)u.searchParams.set("date",request.as_of);return[make("first",u)];}
        default:reject("unsupported_action",422);
    }
}
const date=(v,now)=>{text(v,40);if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z?$/.test(v))reject("invalid_upstream",502);const d=new Date(v.endsWith("Z")?v:v+"Z");if(!Number.isFinite(d.getTime())||d.getTime()>now||d.toISOString().slice(0,10)!==v.slice(0,10))reject("invalid_upstream",502);return d.toISOString();};
// Shared strict normalization; the release Worker does not wire provider transport.
export function normalizeNVD(raw,kind,now=Date.now()){
    const page=strictJSON(raw,262144);keys(page,["resultsPerPage","startIndex","totalResults","format","version","timestamp",kind==="discover"?"products":"vulnerabilities"]);
    if(!['discover','cve'].includes(kind)||page.version!=="2.0"||page.format!==(kind==="discover"?"NVD_CPE":"NVD_CVE")||![0,10].includes(page.startIndex)||kind==="discover"&&page.startIndex!==0||![page.resultsPerPage,page.totalResults].every(n=>Number.isSafeInteger(n)&&n>=0))reject("invalid_upstream",502);
    date(page.timestamp,now);const source=kind==="discover"?page.products:page.vulnerabilities,cap=kind==="discover"?5:10;
    if(!Array.isArray(source)||source.length>cap||page.resultsPerPage>cap||source.length!==page.resultsPerPage||page.totalResults<page.startIndex+source.length)reject("invalid_upstream",502);
    const seen=new Set();const records=source.map(item=>{
        if(kind==="discover"){
            keys(item,["cpe"]);const p=item.cpe;keys(p,["cpeName","cpeNameId","deprecated","created","lastModified","titles"],["refs","deprecatedBy","deprecates"]);cpe(p.cpeName);
            if(typeof p.deprecated!=="boolean"||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(text(p.cpeNameId,36))||seen.has(p.cpeNameId)||!Array.isArray(p.titles)||p.titles.length>20)reject("invalid_upstream",502);seen.add(p.cpeNameId);
            const title=p.titles.find(t=>t&&t.lang==="en");if(!title)reject("invalid_upstream",502);text(title.title,300);
            return{provider:"nvd",id:p.cpeNameId,cpe:p.cpeName,title:title.title,deprecated:p.deprecated,created:date(p.created,now),modified:date(p.lastModified,now),retrieved_at:new Date(now).toISOString(),identity:"possible_identity"};
        }
        keys(item,["cve"]);const c=item.cve;keys(c,["id","published","lastModified","vulnStatus","descriptions"],["sourceIdentifier","metrics","configurations","references","weaknesses","cveTags","evaluatorComment","evaluatorImpact","evaluatorSolution","vendorComments"]);
        if(!CVE.test(text(c.id,32))||seen.has(c.id)||!Array.isArray(c.descriptions))reject("invalid_upstream",502);seen.add(c.id);const description=c.descriptions.find(d=>d&&d.lang==="en");if(!description)reject("invalid_upstream",502);text(description.value,4000);text(c.vulnStatus,64);
        return{provider:"nvd",id:c.id,description:description.value,status:c.vulnStatus,published:date(c.published,now),modified:date(c.lastModified,now),retrieved_at:new Date(now).toISOString(),source_url:`https://nvd.nist.gov/vuln/detail/${c.id}`,cvss:null,epss:null,kev:null,metrics_evidence:c.metrics??{},configurations:c.configurations??[],applicability:"unknown"};
    });
    const result={records,coverage:page.startIndex+source.length<page.totalResults?"partial":"bounded_provider_page",enrichment:{epss:null,kev:null}};
    if(new TextEncoder().encode(JSON.stringify(result)).length>524288)reject("response_limit",502);return result;
}
export function applicability(node,target){
    cpe(target,true);if(!node||node.negate===true||node.operator!=="OR"||!Array.isArray(node.cpeMatch)||node.cpeMatch.length>20||node.nodes||node.children)return"unknown";
    // No generic version comparator, AND/environment inference or negative verdict.
    return node.cpeMatch.some(m=>m&&m.vulnerable===true&&m.criteria===target&&!Object.keys(m).some(k=>k.startsWith("version")))?"source_criterion_match":"unknown";
}
export function selectCandidate(candidates,id){
    text(id,36);if(!Array.isArray(candidates)||candidates.length>5)reject();
    const matches=candidates.filter(c=>c&&c.id===id);if(matches.length!==1||matches[0].provider!=="nvd"||matches[0].deprecated!==false)reject("unresolved_identity",422);
    cpe(matches[0].cpe,true);return structuredClone(matches[0]); // No signing or asset verification claim.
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
