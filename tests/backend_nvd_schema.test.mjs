import {test} from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {createHash} from "node:crypto";
import {normalizeNVD,assessNvdCve,cpe} from "../backend/cloudflare/plans.mjs";
import {strictJSON} from "../backend/cloudflare/validation.mjs";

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
test("official status changes are schema-valid but remain rejected at unchanged depth 10",()=>{const r=record();r.cve.affected[0].affectedData[0].versions=[{version:"1",status:"affected",versionType:"semver",lessThan:"3",changes:[{at:"2",status:"unaffected"}]}];assert.throws(()=>normalize(r),e=>e.code==="complexity_limit");});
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
    for(const value of ["x".repeat(4097),Array(257).fill(0),Array.from({length:256},()=>Array(8).fill(1))])assert.throws(()=>strictJSON(JSON.stringify(value),262144,10));
    assert.throws(()=>normalizeNVD(" ".repeat(262145),"cve",NOW));assert.throws(()=>cpe(CPE+"x".repeat(512)));
});
const genuine=JSON.parse(fs.readFileSync(new URL("./fixtures/nvd/affected-genuine.json",import.meta.url)));
test("genuine fixture members match their documented compact UTF-8 hashes",()=>{
    for(const r of genuine.records)assert.equal(createHash("sha256").update(JSON.stringify(r)).digest("hex"),genuine.provenance.fixture_member_sha256[r.cve.id]);
});
for(const r of genuine.records)test("whole genuine record fixture "+r.cve.id,()=>{
    if(r.cve.id==="CVE-2025-48088")assert.throws(()=>normalize(r),e=>e.code==="complexity_limit");
    else{const n=normalize(r);assert.equal(n.id,r.cve.id);assert.equal(n.status,r.cve.vulnStatus);if(r.cve.affected)assert.deepEqual(n.affected_evidence,r.cve.affected);assert.equal(n.applicability,"unknown");assert.equal(n.cvss,null);}
});
