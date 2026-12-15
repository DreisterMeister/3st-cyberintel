import {test} from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {createHash} from "node:crypto";
import {normalizeNVD,assessNvdCve,cpe} from "../backend/cloudflare/plans.mjs";
import {strictJSON,text} from "../backend/cloudflare/validation.mjs";
import {validatePartialCvePage} from "../backend/cloudflare/partial_cve_validation.mjs";

globalThis.fetch=()=>{throw Error("NETWORK_FORBIDDEN");};
const NOW=Date.parse("2026-12-11T13:00:00Z"),CPE="cpe:2.3:a:fictional:server:1.0:*:*:*:*:*:*:*";
const source=()=>[{source:"synthetic@example.invalid",affectedData:[{vendor:"Fictional",product:"Server",versions:[{version:"1.0",status:"affected"}]}]}];
const record=()=>({cve:{id:"CVE-2025-12345",published:"2025-01-01T00:00:00Z",lastModified:"2026-01-01T00:00:00Z",vulnStatus:"Analyzed",affected:source()}});
const page=rows=>({resultsPerPage:rows.length,startIndex:0,totalResults:rows.length,format:"NVD_CVE",version:"2.0",timestamp:new Date(NOW).toISOString(),vulnerabilities:rows});
const normalize=r=>normalizeNVD(JSON.stringify(page([r])),"cve",NOW,0).records[0];
const invalid=edit=>{const r=record();edit(r.cve.affected,r.cve);assert.throws(()=>normalize(r));};

test("source grouping and exact provider product/version evidence survive without computed claims",()=>{
    const r=record(),p=r.cve.affected[0].affectedData[0];
    p.defaultStatus="unknown";p.cpes=[CPE];p.modules=["<img src=x onerror=CANARY>"];p.programFiles=["src/server.c"];p.programRoutines=[{name:"run"}];p.platforms=["Linux"];p.repo="https://example.invalid/repo";p.collectionURL="https://example.invalid/packages";p.packageName="server";p.packageURL="pkg:generic/server";
    p.versions.push({version:"2.0",versionType:"custom",lessThan:"3.*",status:"unaffected"});
    r.cve.affected.push({source:"second@example.invalid",affectedData:[{defaultStatus:"affected",versions:[{version:"2.0",status:"affected"}]}]});
    const n=normalize(r);assert.deepEqual(n.affected_evidence,r.cve.affected);assert.equal(n.affected_evidence_kind,"provider_reported_not_asset_applicability");assert.equal(n.applicability,"unknown");assert.equal(n.cvss,null);assert.equal(n.kev,null);assert.equal(n.epss,null);assert.equal(n.first_patched_version,undefined);
    n.configurations=[{nodes:[{operator:"OR",cpeMatch:[{criteria:CPE,vulnerable:true}]}]}];
    assert.equal(assessNvdCve(n,CPE).applicability,"unknown");assert.ok(assessNvdCve(n,CPE).applicability_limitations.includes("provider_affected_evidence_not_evaluated"));
});
for(const status of ["affected","unaffected","unknown"])test("official status preserved, not evaluated: "+status,()=>{const r=record();r.cve.affected[0].affectedData[0].versions[0].status=status;assert.equal(normalize(r).affected_evidence[0].affectedData[0].versions[0].status,status);assert.equal(normalize(r).applicability,"unknown");});
test("missing optional product metadata and schema-permitted empty products remain unresolved",()=>{const r=record();r.cve.affected=[{source:"",affectedData:[{}]}];assert.deepEqual(normalize(r).affected_evidence,r.cve.affected);delete r.cve.affected;assert.equal(normalize(r).affected_evidence,undefined);r.cve.affected=[];assert.deepEqual(normalize(r).affected_evidence,[]);});
test("documented custom version ranges retained without ordering or patched-version inference",()=>{const r=record();r.cve.affected[0].affectedData[0].versions=[{version:"branch-A",status:"unaffected",versionType:"custom",lessThanOrEqual:"branch-Z"}];assert.equal(normalize(r).applicability,"unknown");assert.equal(normalize(r).affected_evidence[0].affectedData[0].versions[0].lessThanOrEqual,"branch-Z");});
test("official CPE 2.2 source evidence is retained without extending trusted identity grammar",()=>{const r=record(),value="cpe:/a:redhat:service_mesh:2";r.cve.affected[0].affectedData[0].cpes=[value];assert.equal(normalize(r).affected_evidence[0].affectedData[0].cpes[0],value);assert.throws(()=>cpe(value));assert.equal(normalize(r).applicability,"unknown");});
test("URI evidence is inert even for non-HTTP schemes",()=>{const r=record();r.cve.affected[0].affectedData[0].repo="javascript:CANARY";assert.equal(normalize(r).affected_evidence[0].affectedData[0].repo,"javascript:CANARY");assert.equal(normalize(r).references.length,0);});
test("status changes survive validation at depth 12",()=>{const r=record();r.cve.affected[0].affectedData[0].versions=[{version:"1",status:"affected",versionType:"semver",lessThan:"3",changes:[{at:"2",status:"unaffected"}]}];assert.deepEqual(normalize(r).affected_evidence,r.cve.affected);});
test("multiline source descriptions remain exact inert strings; request text rules untouched",()=>{const r=record();r.cve.descriptions=[{lang:"en",value:"  <script>CANARY</script>\n\tsecond line  "}];assert.equal(normalize(r).description,r.cve.descriptions[0].value);for(const value of ["x".repeat(4001),"😀".repeat(2001)]){r.cve.descriptions[0].value=value;assert.throws(()=>normalize(r));}});
const edits=[
    (_a,c)=>{c.affected={};},(_a,c)=>{c.affected=null;},a=>{a[0].source=3;},a=>{a[0].extension={};},a=>{a[0].affectedData=[];},a=>{a[0].affectedData={};},a=>{a[0].affectedData[0].extra={};},
    a=>{a[0].affectedData[0].vendor="";},a=>{a[0].affectedData[0].product=7;},a=>{a[0].affectedData[0].versions=[];},a=>{a[0].affectedData[0].defaultStatus="fixed";},a=>{a[0].affectedData[0].versions[0].status="fixed";},
    a=>{a[0].affectedData[0].versions[0].extra="unknown";},a=>{a[0].affectedData[0].versions[0].lessThan="2";},a=>{Object.assign(a[0].affectedData[0].versions[0],{versionType:"custom",lessThan:"2",lessThanOrEqual:"3"});},
    a=>{a[0].affectedData[0].versions[0].versionType="";},a=>{a[0].affectedData[0].platforms=[];},a=>{a[0].affectedData[0].modules=["same","same"];},a=>{a[0].affectedData[0].programRoutines=[{name:"run",extra:true}];},
    a=>{a[0].affectedData[0].repo="not a URI";},a=>{a[0].affectedData[0].vendor="v".repeat(513);},a=>{a[0].affectedData[0].versions[0].version="v".repeat(1025);},a=>{a[0].affectedData[0].cpes=["not-cpe"];},
    a=>{a[0].affectedData[0].versions.push({status:"affected",version:"1.0"});}
];
for(const [i,edit]of edits.entries())test("explicit affected field/type/uniqueness rejection "+i,()=>invalid(edit));
test("unknown top-level fields still reject",()=>invalid((_a,c)=>{c.futureExtension={};}));
test("duplicate keys, container, node, string and body protections remain active",()=>{
    const raw=JSON.stringify(page([record()]));assert.throws(()=>normalizeNVD(raw.replace('"source":','"source":"duplicate","source":'),"cve",NOW));
    for(const value of ["x".repeat(4097),Array(257).fill(0),Array.from({length:256},()=>Array(8).fill(1))])assert.throws(()=>strictJSON(JSON.stringify(value),262144));
    assert.throws(()=>normalizeNVD(" ".repeat(262145),"cve",NOW));assert.throws(()=>cpe(CPE+"x".repeat(512)));
});
const genuine=JSON.parse(fs.readFileSync(new URL("./fixtures/nvd/affected-genuine.json",import.meta.url)));
test("genuine fixture members match their documented compact UTF-8 hashes",()=>{
    for(const r of genuine.records)assert.equal(createHash("sha256").update(JSON.stringify(r)).digest("hex"),genuine.provenance.fixture_member_sha256[r.cve.id]);
});
for(const r of genuine.records)test("whole genuine record fixture "+r.cve.id,()=>{
    const n=normalize(r);assert.equal(n.id,r.cve.id);assert.equal(n.status,r.cve.vulnStatus);if(r.cve.affected)assert.deepEqual(n.affected_evidence,r.cve.affected);assert.equal(n.applicability,"unknown");assert.equal(n.cvss,null);
});

// Adversarial strings are labelled with code points, never raw controls in TAP.
const label=cp=>"U+"+cp.toString(16).toUpperCase().padStart(4,"0");
const controls=[...Array.from({length:32},(_,i)=>i),...Array.from({length:33},(_,i)=>127+i)];
const bidi=[0x061c,0x200e,0x200f,...Array.from({length:5},(_,i)=>0x202a+i),...Array.from({length:4},(_,i)=>0x2066+i)];
const formats=[0x200b,0x00ad,0x200c,0x200d,0xfeff];
const otherCategoryC=[0xe000,0x0378]; // Private-use / unassigned: previous text() protections.
const prohibited=[...controls.filter(cp=>![9,10,13].includes(cp)),...bidi,...formats,...otherCategoryC];
for(const cp of prohibited)test("description rejects prohibited "+label(cp),()=>{
    const r=record();r.cve.descriptions=[{lang:"en",value:"before"+String.fromCodePoint(cp)+"after"}];
    assert.throws(()=>normalize(r),e=>e.code==="invalid_source_string");
});
for(const [name,value]of [["ASCII","Ordinary description"],["international","Grüezi — 中文 العربية हिन्दी 😀"],["LF","first\nsecond"],["CRLF","first\r\nsecond"],["CR","first\rsecond"],["HT","first\tsecond"],["surrounding whitespace"," \t\r\nfirst\nsecond\r\n\t "]])test("description preserves exact allowed text: "+name,()=>{
    const r=record();r.cve.descriptions=[{lang:"en",value}];assert.equal(normalize(r).description,value);
});
test("description UTF-16 boundary remains exactly 4000 and parser boundary 4096",()=>{
    const r=record();for(const value of ["x".repeat(4000),"😀".repeat(2000),"\n"+"x".repeat(3998)+"\t"]){r.cve.descriptions=[{lang:"en",value}];assert.equal(normalize(r).description,value);}
    for(const size of [4001,4096]){r.cve.descriptions=[{lang:"en",value:"x".repeat(size)}];assert.throws(()=>normalize(r),e=>e.code==="invalid_affected");}
    r.cve.descriptions=[{lang:"en",value:"x".repeat(4097)}];assert.throws(()=>normalize(r),e=>e.code==="complexity_limit");
});
const structured=[
    ["source",(a,p,v)=>{a.source=v;}],
    ...["vendor","product","packageName"].map(k=>[k,(a,p,v)=>{p[k]=v;}]),
    ...["modules","platforms","programFiles"].map(k=>[k,(a,p,v)=>{p[k]=[v];}]),
    ["programRoutines.name",(a,p,v)=>{p.programRoutines=[{name:v}];}],
    ["versions.version",(a,p,v)=>{p.versions[0].version=v;}],
    ["versions.versionType",(a,p,v)=>{p.versions[0].versionType=v;}],
    ...["lessThan","lessThanOrEqual"].map(k=>["versions."+k,(a,p,v)=>{Object.assign(p.versions[0],{versionType:"custom",[k]:v});}]),
    ...["repo","collectionURL","packageURL"].map(k=>[k,(a,p,v)=>{p[k]="https://example.invalid/"+v;}]),
    ["cpes",(a,p,v)=>{p.cpes=[CPE+v];}]
];
for(const [path,set]of structured)test("structured affected strings independently reject controls/format/multiline: "+path,()=>{
    for(const cp of [...controls,...bidi,...formats,...otherCategoryC,0x2028,0x2029]){
        const r=record();set(r.cve.affected[0],r.cve.affected[0].affectedData[0],String.fromCodePoint(cp));
        assert.throws(()=>normalize(r),e=>e.code==="invalid_source_string",path+" "+label(cp));
    }
});
test("structured international text remains exact without multiline permissions",()=>{
    const value="Grüezi 中文 العربية हिन्दी";
    for(const [path,set]of structured.filter(([path])=>!["cpes","repo","collectionURL","packageURL"].includes(path))){const r=record();set(r.cve.affected[0],r.cve.affected[0].affectedData[0],value);assert.deepEqual(normalize(r).affected_evidence,r.cve.affected);}
});
for(const cp of [0xd800,0xdc00])test("unpaired surrogate rejected by existing preflight: "+label(cp),()=>{
    const value=String.fromCharCode(cp),r=record();r.cve.descriptions=[{lang:"en",value:"before"+value+"after"}];assert.throws(()=>normalize(r),e=>e.code==="complexity_limit");
    for(const [,set]of structured){const item=record();set(item.cve.affected[0],item.cve.affected[0].affectedData[0],value);assert.throws(()=>normalize(item),e=>e.code==="complexity_limit");}
});
test("enum statuses and change positions cannot smuggle controls",()=>{
    for(const cp of [0,0x1b,0x202e,9,10,13]){
        for(const key of ["defaultStatus","status"]){const r=record(),p=r.cve.affected[0].affectedData[0];if(key==="defaultStatus")p.defaultStatus="affected"+String.fromCodePoint(cp);else p.versions[0].status="affected"+String.fromCodePoint(cp);assert.throws(()=>normalize(r));}
        const r=record();Object.assign(r.cve.affected[0].affectedData[0].versions[0],{versionType:"custom",lessThan:"2",changes:[{at:"1"+String.fromCodePoint(cp),status:"unaffected"}]});assert.throws(()=>normalize(r),e=>e.code==="invalid_source_string");
    }
});
test("shared text validator and input protections are unchanged",()=>{
    for(const value of [" leading","trailing ","line\nline","x\u200bx"]){assert.throws(()=>text(value));}
    const r=record();r.cve.affected[0].affectedData[0].repo="git://git@gitlab.com:gitlab-org/gitlab.git";assert.throws(()=>normalize(r),e=>e.code==="invalid_affected");
});

test("CVE node boundary counts the entire envelope; ordinary JSON keeps its lower ceiling",()=>{
    const input=page([record()]);
    const groups=Array.from({length:16},()=>[]);
    input.vulnerabilities[0].cve.metrics={opaque:groups};
    const count=value=>1+(value && typeof value==="object"?Object.values(value).reduce((n,v)=>n+count(v),0):0);
    const remaining=4096-count(input);
    for(let i=0;i<remaining;i++)groups[i%groups.length].push(0);
    assert.equal(count(input),4096);
    const raw=JSON.stringify(input);
    assert.equal(normalizeNVD(raw,"cve",NOW).records.length,1);
    assert.throws(()=>normalizeNVD(raw,"discover",NOW),e=>e.code==="complexity_limit");
    const shallow=JSON.stringify(groups);
    assert.throws(()=>strictJSON(shallow,262144,12,4096),e=>e.code==="complexity_limit");
    groups[0].push(0);
    assert.throws(()=>normalizeNVD(JSON.stringify(input),"cve",NOW),e=>e.code==="complexity_limit");
});

test("nested change positions retain semantic validation and duplicate-key protection",()=>{
    const r=record(),v=r.cve.affected[0].affectedData[0].versions[0];
    Object.assign(v,{versionType:"custom",lessThan:"3",changes:[{at:"2",status:"unknown"}]});
    const raw=JSON.stringify(page([r]));
    assert.throws(()=>normalizeNVD(raw.replace('"at":"2"','"at":"1","at":"2"'),"cve",NOW),e=>e.code==="ambiguous_json");
    for(const change of [{at:"2",status:"fixed"},{at:2,status:"unknown"},{at:"2",status:"unknown",extra:true}]){
        v.changes=[change];
        assert.throws(()=>normalize(r));
    }
    v.changes=[{at:["2"],status:"unknown"}];
    assert.throws(()=>normalize(r),e=>e.code==="complexity_limit");
    v.changes=[{at:String.fromCharCode(0xd800),status:"unknown"}];
    assert.throws(()=>normalize(r),e=>e.code==="complexity_limit");
});

const five=()=>Array.from({length:5},(_,i)=>{
    const row=record();
    row.cve.id="CVE-2025-"+(12340+i);
    return row;
});
const repoError=c=>{c.affected[0].affectedData[0].repo="not a valid URI";};
const descriptionError=c=>{c.descriptions=[{lang:"en",value:"bad\u202evalue"}];};
const candidate=(rows,total=rows.length)=>validatePartialCvePage(JSON.stringify({...page(rows),totalResults:total}),NOW);
function fatal(result){
    assert.equal(result.status,"unavailable");
    assert.equal(result.error,"invalid_response");
    assert.deepEqual(result.records,[]);
    assert.equal(result.pagination,undefined);
    assert.equal(result.record_validation,undefined);
}
for(const [reason,mark] of [["affected_repo_uri_invalid",repoError],["description_unicode_policy",descriptionError]]){
    for(const index of [0,2,4])test("isolated leaf "+reason+" at "+index,()=>{
        const rows=five();
        mark(rows[index].cve);
        const v=candidate(rows,8);
        assert.deepEqual(v.records,rows.filter((_,i)=>i!==index).map(normalize));
        assert.deepEqual(v.limitations,["provider_pagination","local_record_validation"]);
        assert.equal(v.status,"partial");
        assert.equal(v.coverage,"partial");
        assert.equal(v.pagination.returned,5);
        assert.equal(v.record_validation.accepted,4);
        assert.equal(v.record_validation.locally_rejected,1);
        assert.equal(v.record_validation.reasons[reason],1);
        assert.throws(()=>normalizeNVD(JSON.stringify(page(rows)),"cve",NOW));
    });
}
test("record counts and overlapping reason counts stay distinct",()=>{
    const rows=five().slice(0,2);
    for(const {cve} of rows){repoError(cve);descriptionError(cve);}
    rows[0].cve.affected.push(...structuredClone(rows[0].cve.affected));
    const v=candidate(rows);
    assert.equal(v.error,"no_usable_records");
    assert.equal(v.status,"unavailable");assert.equal(v.coverage,"unknown");
    assert.deepEqual(v.records,[]);
    assert.deepEqual(v.record_validation,{accepted:0,locally_rejected:2,reasons:{affected_repo_uri_invalid:2,description_unicode_policy:2}});
    assert.deepEqual(v.limitations,["local_record_validation"]);
});
test("complete, short, genuinely empty and provider-limited pages",()=>{
    for(const [rows,total,status] of [[five(),5,"available"],[[record()],1,"available"],[[],0,"empty"],[[],2,"partial"],[[record()],2,"partial"]]){
        const v=candidate(rows,total);assert.equal(v.status,status);
        assert.deepEqual(v.records,rows.map(normalize));assert.equal(v.pagination.returned,rows.length);
        assert.deepEqual(v.limitations,status==="partial"?["provider_pagination"]:[]);
    }
});
const fatalEdits={
    id:c=>{c.id="bad";},
    identifier:c=>{c.sourceIdentifier=123;},
    attribution:c=>{c.affected[0].source="a\u202eb";},
    date:c=>{c.lastModified="bad";},
    ordering:c=>{c.lastModified="2000-01-01T00:00:00Z";},
    nested:c=>{c.affected[0].affectedData[0].extra=true;},
    cpe:c=>{c.affected[0].affectedData[0].cpes=["bad"];},
    range:c=>{c.affected[0].affectedData[0].versions[0].lessThan="3";},
    status:c=>{c.affected[0].affectedData[0].versions[0].status="fixed";},
    vendor:c=>{c.affected[0].affectedData[0].vendor="v\u202e";},
    otherUri:c=>{c.affected[0].affectedData[0].packageURL="not a URI";},
    repoType:c=>{c.affected[0].affectedData[0].repo=3;},
    repoLength:c=>{c.affected[0].affectedData[0].repo="x".repeat(2049);},
    repoUnicode:c=>{c.affected[0].affectedData[0].repo="bad\u202e";},
    descriptionType:c=>{c.descriptions=[{lang:"en",value:3}];},
    descriptionLength:c=>{c.descriptions=[{lang:"en",value:"x".repeat(4001)}];}
};
for(const [name,edit] of Object.entries(fatalEdits))test("fatal "+name+" on marked or later record",()=>{
    for(const i of [0,4]){
        const rows=five();repoError(rows[0].cve);descriptionError(rows[0].cve);
        edit(rows[i].cve);fatal(candidate(rows));
    }
});
test("duplicates cannot hide behind rejected records",()=>{
    for(const positions of [[0,4],[3,4]]){
        const rows=five();repoError(rows[0].cve);descriptionError(rows[4].cve);
        rows[positions[1]].cve.id=rows[positions[0]].cve.id;fatal(candidate(rows));
    }
});
test("internal exception after both leaf markers suppresses everything",t=>{
    const rows=five();repoError(rows[0].cve);descriptionError(rows[0].cve);
    rows[0].cve.references=[{url:"invalid reference"}];
    const check=URL.canParse.bind(URL);
    const probe=t.mock.method(URL,"canParse",value=>{
        if(value==="invalid reference")throw Error("SECRET");
        return check(value);
    });
    const v=candidate(rows);fatal(v);assert.ok(!JSON.stringify(v).includes("SECRET"));
    assert.equal(probe.mock.callCount(),2);
    const bulk=bulkRows();
    bulk[3].cve.affected[0].affectedData[0].repo="invalid reference";
    fatal(candidate(bulk));
    assert.equal(probe.mock.callCount(),1003);
});

test("candidate repo syntax matches strict constructor decisions and preserves inert originals",()=>{
    const syntax=[
        "http://example.invalid","HTTPS://EXAMPLE.invalid:443/a/../b","ftp://host/file",
        "pkg:generic/server","git+ssh://user@host/path","javascript:CANARY","urn:test:abc",
        "data:text/plain,test","mailto:a@example.invalid","https://u:p@host:65535/",
        "https://[::1]/","http://[::1","https://host:65536","https://host:-1",
        "https://@/","https://bad host","https://%zz/","https://host/%zz","https://host/%2F",
        "https://münchen.example/東京","  https://example.invalid  "," ","//host","/a","../repo",
        "not a valid URI","1ttps://host","a:".padEnd(2048,"x"),"x".repeat(2048)
    ];
    for(const value of syntax){
        const row=record();row.cve.affected[0].affectedData[0].repo=value;
        const result=candidate([row]);
        if(URL.canParse(value)){
            assert.deepEqual(result.records,[normalize(row)]);
            assert.equal(result.records[0].affected_evidence[0].affectedData[0].repo,value);
        }else{
            assert.throws(()=>normalize(row),e=>e.code==="invalid_affected");
            assert.equal(result.error,"no_usable_records");
            assert.equal(result.record_validation.reasons.affected_repo_uri_invalid,1);
        }
    }
    for(const value of ["",null,1,true,{},[],"a:".padEnd(2049,"x"),"a:\t","a:\u202e","a:\u2028"]){
        const row=record();row.cve.affected[0].affectedData[0].repo=value;
        assert.throws(()=>normalize(row));fatal(candidate([row]));
    }
});
function bulkRows(){
    const rows=five();
    rows[1].cve.affected=Array.from({length:4},()=>({
        source:"first",affectedData:Array.from({length:250},()=>({repo:"relative"}))
    }));
    return rows;
}
test("a thousand repo failures count once per record and retain all companions",()=>{
    const rows=bulkRows();
    descriptionError(rows[1].cve);
    rows[3].cve.affected[0].affectedData=[{repo:"relative"},{repo:"relative"}];
    const result=candidate(rows);
    assert.deepEqual(result.record_validation,{accepted:3,locally_rejected:2,
        reasons:{affected_repo_uri_invalid:2,description_unicode_policy:1}});
    assert.deepEqual(result.records,[rows[0],rows[2],rows[4]].map(normalize));
});
for(const name of ["range","status","cpe","nested","date","attribution","duplicate"]){
    test("fatal "+name+" takes precedence on page with 1000 repo failures",()=>{
        const rows=bulkRows();
        if(name==="duplicate")rows[4].cve.id=rows[1].cve.id;
        else fatalEdits[name](rows[4].cve);
        fatal(candidate(rows));
    });
}
test("last marked product still validates fields after repo syntax failure",()=>{
    const rows=bulkRows();
    rows[1].cve.affected.at(-1).affectedData.at(-1).defaultStatus="invalid";
    fatal(candidate(rows));
});

const metricKeys=["cvssMetricV2","cvssMetricV30","cvssMetricV31","cvssMetricV40","ssvcV203"];
for(const key of ["sourceIdentifier","cveTags","references",...metricKeys]){
    const required=metricKeys.includes(key),top=key==="sourceIdentifier";
    const field=top||key==="cveTags"?"sourceIdentifier":"source";
    function put(c,entries){
        if(required)c.metrics={[key]:entries};
        else c[key]=entries;
    }
    function setSource(c,value){
        if(top){if(value!==undefined)c[field]=value;return;}
        put(c,[{[field]:"independent"},{[field]:value}]);
    }
    test(key+" preserves optionality and raw structured attribution",()=>{
        for(const value of ["","  "," vendor ","Zürich東京","e\u0301","x".repeat(4096),"😀".repeat(2048),undefined]){
            const row=record();setSource(row.cve,value);
            const result=candidate([row]);
            if(required&&value===undefined)fatal(result);
            else assert.deepEqual(result.records,[normalize(row)]);
        }
    });
    function checkFatal(edit){
        for(const mark of [null,repoError,descriptionError]){
            const rows=five();
            if(mark)mark(rows[2].cve);
            edit(rows[2].cve);
            fatal(candidate(rows));
        }
        const rows=bulkRows();edit(rows[4].cve);fatal(candidate(rows));
    }
    test(key+" malformed attribution is page-fatal even for excluded records",()=>{
        for(const value of [null,0,false,{},[],"\t","\n","\0","\u202e","\u200b","\u2028","\u2029",
            "x".repeat(4097),"😀".repeat(2048)+"a"]){
            checkFatal(c=>setSource(c,value));
        }
        if(required)checkFatal(c=>setSource(c,undefined));
        const row=record();setSource(row.cve,"\u202e");
        assert.doesNotThrow(()=>normalize(row));
    });
    if(!top)test(key+" requires arrays of objects only where present",()=>{
        for(const items of [null,{},true,"x",[null],[[]],[1],["x"]])checkFatal(c=>put(c,items));
        const row=record();put(row.cve,[]);
        assert.equal(candidate([row]).status,"available");
    });
}
test("attribution scope excludes unrelated and inner metric fields",()=>{
    const row=record();
    row.cve.metrics={ssvcV203:[{source:"A",ssvcData:{role:null,source:3}}],other:{source:null}};
    row.cve.weaknesses=[{source:1}];row.cve.vendorComments=[{organization:null}];
    assert.deepEqual(candidate([row]).records,[normalize(row)]);
    for(const value of [null,[],1,"metrics"]){
        row.cve.metrics=value;fatal(candidate([row]));
    }
});
test("local-only limitation preserves independent claims, inert evidence and withdrawn history",()=>{
    const rows=five();
    repoError(rows[1].cve);descriptionError(rows[3].cve);
    const first=rows[0].cve;
    first.affected.push({source:"other",affectedData:[{defaultStatus:"unaffected"}]});
    first.references=[{url:"javascript:CANARY"},{url:"https://example.invalid/"}];
    rows[2].cve.vulnStatus="Rejected";
    rows[4].cve.vulnStatus="Withdrawn";
    const result=candidate(rows);
    assert.equal(result.status,"partial");
    assert.deepEqual(result.limitations,["local_record_validation"]);
    assert.deepEqual(result.records,[rows[0],rows[2],rows[4]].map(normalize));
    assert.deepEqual(result.records[0].references,[first.references[1]]);
    assert.equal(result.record_validation.locally_rejected,2);
    for(const row of result.records)assert.equal(assessNvdCve(row,CPE).applicability,"unknown");
    for(const value of [rows[1].cve.id,rows[3].cve.id,"not a valid URI","\u202e"]){
        assert.ok(!JSON.stringify(result).includes(value));
    }
});
test("provenance for every member is checked before any recoverable URI",t=>{
    const rows=five();
    repoError(rows[0].cve);
    const probe=t.mock.method(URL,"canParse");
    for(const value of [null,"bad\u202e","x".repeat(4097)]){
        rows[4].cve.sourceIdentifier=value;
        fatal(candidate(rows));
    }
    assert.equal(probe.mock.callCount(),0);
});
test("candidate preflight and envelope always precede local recovery",()=>{
    const rows=five();repoError(rows[0].cve);
    const raw=JSON.stringify(page(rows));
    for(const bad of ["{",raw.replace('"repo":','"r\\u0065po":0,"repo":'),raw.replace("not a valid URI","\\ud800"),
        JSON.stringify(page([...rows,record()])),JSON.stringify({...page(rows),startIndex:5}),
        JSON.stringify({...page(rows),resultsPerPage:4}),JSON.stringify({...page(rows),totalResults:1}),
        JSON.stringify({...page(rows),format:"NVD_CPE"}),JSON.stringify({...page(rows),timestamp:"bad"}),
        raw.replace('"repo":"not a valid URI"','"repo":'+"[".repeat(13)+"0"+"]".repeat(13)),
        raw.replace('"repo":"not a valid URI"','"repo":'+JSON.stringify(Array.from({length:20},()=>Array(220).fill(1)))),
        raw.replace('"repo":"not a valid URI"','"repo":'+JSON.stringify(Array(257).fill(0))),
        raw.replace("not a valid URI","x".repeat(4097))," ".repeat(262145)])fatal(validatePartialCvePage(bad,NOW));
});
test("candidate-only attribution rule has no effect on strict transport normalization",()=>{
    const row=record();row.cve.sourceIdentifier={};assert.equal(normalize(row).id,row.cve.id);
    fatal(candidate([row]));
    delete row.cve.sourceIdentifier;delete row.cve.affected;assert.equal(candidate([row]).status,"available");
});
test("candidate metadata counts toward the 512 KiB serialization limit",()=>{
    const rows=five();
    for(const {cve} of rows){
        delete cve.affected;
        cve.references=Array.from({length:26},()=>({url:"https://example.invalid/"}));
    }
    const input=page(rows);
    let budget=262144-JSON.stringify(input).length;
    for(const {cve} of rows)for(const ref of cve.references){
        const pad=Math.min(2048-ref.url.length,budget);ref.url+="x".repeat(pad);budget-=pad;
    }
    // Find adjacent accepted/rejected sizes with an ordinary, valid HTTP reference.
    const ref=rows[0].cve.references[0],prefix="https://example.invalid/";
    let lo=prefix.length,hi=2048;
    while(lo+1<hi){
        const mid=Math.floor((lo+hi)/2);ref.url=prefix.padEnd(mid,"x");
        if(candidate(rows).status==="available")lo=mid;else hi=mid;
    }
    ref.url=prefix.padEnd(lo,"x");assert.equal(candidate(rows).status,"available");
    ref.url=prefix.padEnd(hi,"x");fatal(candidate(rows));
    assert.equal(normalizeNVD(JSON.stringify(input),"cve",NOW).records.length,5);
});
