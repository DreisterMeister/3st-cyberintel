import {test} from "node:test";
import assert from "node:assert/strict";
import {cpeIdentity,normalizeNVD,selectCandidate} from "../backend/cloudflare/plans.mjs";

// Synthetic dictionary entries only. No HTTP or runtime bindings.
const NOW=Date.parse("2026-12-03T00:00:00Z");
const CPE="cpe:2.3:a:Fictional:Server:1.2.3:Update1:Enterprise:EN:Pro:Windows:X64:Retail";
const ID="abcdef01-abcd-abcd-abcd-abcdef012345",OTHER="00000000-0000-0000-0000-000000000002";
const names=["part","vendor","product","version","update","edition","language","sw_edition","target_sw","target_hw","other"];
const row=(cpe=CPE,id=ID)=>({cpe:{cpeName:cpe,cpeNameId:id,deprecated:false,created:"2020-01-01T00:00:00Z",lastModified:"2026-01-01T00:00:00Z",titles:[{lang:"en",title:"SYNTHETIC <img src=x onerror=CANARY>"}]}});
const page=rows=>normalizeNVD(JSON.stringify({resultsPerPage:rows.length,startIndex:0,totalResults:rows.length,format:"NVD_CPE",version:"2.0",timestamp:new Date(NOW).toISOString(),products:rows}),"discover",NOW);
const change=(index,value)=>{const parts=CPE.split(":");parts[index+2]=value;return parts.join(":");};

test("all eleven original attributes and provider provenance survive normalization and selection",()=>{
    const record=page([row()]).records[0],parsed=cpeIdentity(record.cpe);
    assert.deepEqual(Object.keys(parsed.attributes),names);
    names.forEach((name,i)=>assert.deepEqual(parsed.attributes[name],{kind:"value",value:CPE.split(":")[i+2]}));
    assert.equal(record.id,ID);assert.equal(record.title,"SYNTHETIC <img src=x onerror=CANARY>");assert.equal(record.retrieved_at,new Date(NOW).toISOString());
    const selected=selectCandidate([record],ID,CPE);assert.deepEqual(selected,record);selected.title="changed";assert.notEqual(record.title,selected.title);
});
test("case folding applies to parsed literal attributes while preserving original representation",()=>{
    const variant=CPE.replace("Fictional:Server","FICTIONAL:SERVER").replace("Windows:X64","WINDOWS:x64");
    assert.equal(cpeIdentity(CPE).key,cpeIdentity(variant).key);
    assert.equal(page([row(variant)]).records[0].cpe,variant);
});
for(let i=1;i<11;i++)test(`attribute ${names[i]} retains distinct identity and logical kinds`,()=>{
    const base=cpeIdentity(CPE),other=cpeIdentity(change(i,"Different")),any=cpeIdentity(change(i,"*")),na=cpeIdentity(change(i,"-"));
    assert.notEqual(base.key,other.key);assert.notEqual(any.key,na.key);assert.equal(any.attributes[names[i]].kind,"any");assert.equal(na.attributes[names[i]].kind,"na");assert.equal(any.confirmable,i>3);assert.equal(na.confirmable,i>3);
    assert.equal(page([row(),row(change(i,"Different"),OTHER)]).records.length,2);
});
for(const conflict of [false,true])test(`duplicate identity fails closed, conflicting metadata=${conflict}`,()=>{
    const second=row(CPE.replace("Fictional","FICTIONAL"),OTHER);if(conflict){second.cpe.deprecated=true;second.cpe.titles[0].title="conflicting";}
    assert.throws(()=>page([row(),second]));
    const records=[page([row()]).records[0],{...page([second]).records[0]}];assert.throws(()=>selectCandidate(records,ID,CPE));
});
test("UUID case variants reject rather than overwrite provider records",()=>assert.throws(()=>page([row(),row(change(4,"Update2"),ID.toUpperCase())])));
test("case-insensitive UUID duplicates also fail selection",()=>{const r=page([row()]).records[0];assert.throws(()=>selectCandidate([r,{...r,id:ID.toUpperCase(),cpe:change(4,"Update2")}],ID,CPE));});
for(const ack of [undefined,"1.2.3",change(5,"Community")])test(`base version or incomplete acknowledgement cannot select: ${ack}`,()=>assert.throws(()=>selectCandidate(page([row()]).records,ID,ack)));
for(const index of [1,2,3,4,5,6,7,8,9,10])test(`ANY ${names[index]} follows dictionary core requirements`,()=>{const cpe=change(index,"*"),records=page([row(cpe)]).records;if(index<=3)assert.throws(()=>selectCandidate(records,ID,cpe));else assert.equal(selectCandidate(records,ID,cpe).cpe,cpe);});
test("NA qualifiers require full-name review and never imply installed values",()=>{const cpe="cpe:2.3:a:fictional:server:1.2.3:-:-:-:-:-:-:-";assert.equal(cpeIdentity(cpe).specified,true);assert.equal(selectCandidate(page([row(cpe)]).records,ID,cpe).cpe,cpe);});
for(const cpe of ["cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*","cpe:2.3:a:fictional:server:1.2.3:sp1:*:-:enterprise:*:x64:-"])test(`dictionary qualifier regression preserves intent and provenance: ${cpe}`,()=>{const records=page([row(cpe)]).records;assert.equal(cpeIdentity(cpe).confirmable,true);assert.throws(()=>selectCandidate(records,ID));assert.throws(()=>selectCandidate(records,ID,"3.0.0"));assert.deepEqual(selectCandidate(records,ID,cpe),records[0]);});
for(let i=0;i<4;i++)test(`NA core ${names[i]} remains unavailable for exact-version research`,()=>{const cpe=change(i,"-");if(i===0)assert.throws(()=>cpeIdentity(cpe));else assert.throws(()=>selectCandidate(page([row(cpe)]).records,ID,cpe));});
test("ANY part remains outside the supported dictionary grammar",()=>assert.throws(()=>cpeIdentity(change(0,"*"))));
test("deprecated selection remains unavailable with full acknowledgement",()=>{const r=row();r.cpe.deprecated=true;assert.throws(()=>selectCandidate(page([r]).records,ID,CPE));});
for(const invalid of [CPE+":extra",CPE.replace("Server","Serv*"),CPE.replace("Update1","sp\\:1"),CPE.replace("EN","é"),CPE.replace("Server","Serv?"),CPE.replace("1.2.3","")])test(`unsupported binding remains rejected: ${invalid}`,()=>assert.throws(()=>cpeIdentity(invalid)));
test("candidate bound remains five and empty pages remain valid",()=>{assert.equal(page([]).records.length,0);assert.throws(()=>page(Array.from({length:6},()=>row())));assert.throws(()=>selectCandidate(Array.from({length:6},()=>page([row()]).records[0]),ID,CPE));});
