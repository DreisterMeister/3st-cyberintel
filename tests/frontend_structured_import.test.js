"use strict";
// Synthetic local inventory + offline DOM and mocked providers. No real services.
const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm");
function node(tag){return {tag,children:[],events:{},value:"",checked:false,style:{},classList:{add(){},toggle(){}},
    append(...v){this.children.push(...v);},replaceChildren(...v){this.children=v;},setAttribute(k,v){this[k]=v;},removeAttribute(k){delete this[k];},
    addEventListener(k,fn){this.events[k]=fn;},focus(){},contains(n){return n===this||this.children.some(c=>c.contains(n));}};}
const root=node("main"),calls=[],context=vm.createContext({URL,TextEncoder,TextDecoder,Uint8Array,AbortController,setTimeout,clearTimeout,
    console:{error(){},warn(){}},document:{createElement:node,getElementById:()=>root,querySelectorAll:()=>[],addEventListener(){}},window:{addEventListener(){},scrollTo(){}},
    fetch:async(url,options)=>{calls.push({url,options});return new Response("[]",{headers:{"content-type":"application/json"}});}});
for(const name of ["references","briefing","scanner","software_candidates","nmap_import","structured_import","nmap_ui","scanner_ui","app"]){let code=fs.readFileSync(`assets/js/${name}.js`,"utf8");if(name==="app")code=code.replace(/initialize\(\);\s*$/,"");vm.runInContext(code,context);}
const run=code=>vm.runInContext(code,context),I=run("STRUCTURED_IMPORT"),C=run("SOFTWARE_CANDIDATES"),S=run("SCANNER");
const parse=(body,mode="dependency",extra={})=>I.parse(typeof body==="string"?body:JSON.stringify(body),{mode,...extra});
const fail=(fn,code)=>assert.throws(fn,e=>!code||e.code===code);
const lock=(v=3,packages={"node_modules/lodash":{version:"4.17.20"}})=>({lockfileVersion:v,packages:{"":{name:"local-app"},...packages}});
const cdx=(components=[{name:"lodash",version:"4.17.20",purl:"pkg:npm/lodash@4.17.20"}],version="1.6")=>({bomFormat:"CycloneDX",specVersion:version,components});
const spdx=(packages=[{SPDXID:"SPDXRef-lodash",name:"lodash",versionInfo:"4.17.20",externalRefs:[{referenceCategory:"PACKAGE-MANAGER",referenceType:"purl",referenceLocator:"pkg:npm/lodash@4.17.20"}]}])=>({spdxVersion:"SPDX-2.3",packages});
const pom=inside=>`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>${inside}</project>`;
const dep=(version="1.2.3",group="org.example",name="library")=>`<dependency><groupId>${group}</groupId><artifactId>${name}</artifactId>${version===null?"":`<version>${version}</version>`}</dependency>`;
const file=(body,name)=>({name,size:new TextEncoder().encode(body).length,arrayBuffer:async()=>new TextEncoder().encode(body).buffer});
const all=(n,p)=>[...(p(n)?[n]:[]),...n.children.flatMap(c=>all(c,p))],texts=n=>[n.textContent??"",...n.children.flatMap(texts)].join("\n");
const named=name=>all(root,n=>n.name===name)[0],button=title=>all(root,n=>n.tag==="button"&&n.textContent===title)[0];
function render(mode="dependency"){run("disposeScanner(); scannerClient=new SCANNER.Client();");root.replaceChildren();run(`renderSoftwareImport(document.getElementById("content"),"${mode}")`);calls.length=0;}
async function importUI(body,mode="dependency"){render(mode);named("nmap-text").value=body;await button("Parse Report").events.click();}
let count=0;async function test(fn){await fn();count++;}
async function main(){
await test(()=>{const c=parse("nginx 1.24.0","text").candidates[0];assert.equal(c.source,"pasted-text");assert.equal(c.original.product,"nginx");assert.equal(c.original.version,"1.24.0");assert.equal(c.corrected.ecosystem,"");assert.equal(c.user_confirmed,false);});
await test(()=>{const c=parse("Application: Example Editor\nVersion: 1.O.3","text").candidates[0];assert.equal(c.original.product,"Example Editor");assert.equal(c.original.version,"1.O.3");assert.equal(c.corrected.version,"1.O.3");});
await test(()=>{const r=parse("Software: Example\nOther Product\nVersion: ?","text");assert.equal(r.candidates[0].original.version,"");assert.equal(r.partial,true);});
await test(()=>{const r=parse("nginx","text");assert.equal(r.candidates[0].original.product,"nginx");assert.equal(r.candidates[0].original.version,"");assert.equal(r.partial,true);});
await test(()=>{const r=parse("Nmap scan report for private-host\n22/tcp open ssh OpenSSH 8.9p1","text");assert.equal(r.format,"pasted-nmap-text");assert.equal(r.candidates[0].source,"pasted-text");assert.equal(r.candidates[0].original.product,"OpenSSH");assert.equal(r.candidates[0].context.host,"private-host");});
await test(()=>{const r=parse('<nmaprun><host><ports><port portid="80" protocol="tcp"><state state="open"/><service product="nginx" version="1.24.0"/></port></ports></host></nmaprun>',"text");assert.equal(r.format,"pasted-nmap-text");});
await test(()=>{const r=parse("requests==2.34.2\nflask==3.0.0","text");assert.equal(r.format,"pasted-requirements");assert.equal(r.candidates[0].corrected.ecosystem,"pip");assert.equal(r.candidates[0].source,"pasted-text");});
for(const v of [2,3])await test(()=>{const c=parse(lock(v)).candidates[0];assert.equal(c.corrected.package_name,"lodash");assert.equal(c.corrected.version,"4.17.20");assert.equal(c.evidence.version_kind,"resolved");assert.equal(c.evidence.format,`package-lock-${v}`);});
await test(()=>{const c=parse({lockfileVersion:1,dependencies:{"@scope/pkg":{version:"1.2.3",dependencies:{child:{version:"4.0.0"}}}}}).candidates;assert.equal(c.length,2);assert.equal(c[0].original.package_name,"@scope/pkg");});
await test(()=>{const r=parse(lock(3,{"node_modules/a":{version:"1.2.3"},"node_modules/b/node_modules/a":{version:"1.2.3"}}));assert.equal(r.candidates.length,1);assert.equal(r.duplicates,1);});
await test(()=>{const r=parse(lock(3,{"packages/private":{version:"1.0.0"}}));assert.equal(r.candidates.length,0);assert.equal(r.partial,true);assert.equal(r.ignored,1);});
await test(()=>{const c=parse(lock(3,{"node_modules/@scope/pkg":{version:"1.2.3"}})).candidates[0];assert.equal(c.corrected.package_name,"@scope/pkg");});
await test(()=>fail(()=>parse(lock(3,{"node_modules/a":{name:"b",version:"1.0.0"}})),"invalid_identity"));
await test(()=>{const c=parse(lock(3,{"node_modules/a":{version:"file:private/path",link:true}})).candidates[0];assert.equal(c.corrected.version,"");assert.equal(c.evidence.version_kind,"unknown");});
await test(()=>{const c=parse({dependencies:{lodash:"4.17.20"}}).candidates[0];assert.equal(c.evidence.version_kind,"declared-exact");assert.match(c.evidence.installation,/Unverified/);});
for(const version of ["^4.17.0","~4.17.0",">=1.0.0 <2.0.0","*","latest","workspace:*","npm:other@1.0.0","https://private.invalid/archive"])
    await test(()=>{const c=parse({dependencies:{lodash:version}}).candidates[0];assert.equal(c.original.version,version);assert.equal(c.corrected.version,"");assert.equal(c.evidence.version_kind,"declared-range");});
await test(()=>{const r=parse({dependencies:{a:"1.0.0"},devDependencies:{b:"2.0.0"},optionalDependencies:{c:"3.0.0"},peerDependencies:{d:"4.0.0"}});assert.equal(r.candidates.length,4);assert.match(r.candidates[3].evidence.detail,/peerDependencies/);});
for(const v of [0,4,"3",null])await test(()=>fail(()=>parse({lockfileVersion:v,dependencies:{a:{version:"1.0.0"}}}),"unsupported_format"));
await test(()=>{const c=parse('Requests[socks,security]==2.34.2; python_version >= "3.12"').candidates[0];assert.equal(c.corrected.package_name,"Requests");assert.equal(c.corrected.version,"2.34.2");assert.match(c.evidence.detail,/socks,security/);assert.match(c.evidence.detail,/python_version/);assert.match(c.evidence.detail,/not evaluated/);});
for(const v of ["1.0rc1","1!2.0.post1","2.0.dev3","1.0+local.1"])await test(()=>assert.equal(parse(`example==${v}`).candidates[0].evidence.version_kind,"declared-exact"));
for(const declaration of ["requests>=2.0","requests~=2.0","requests==2.*","requests!=1.0","requests"])
    await test(()=>{const c=parse(declaration).candidates[0];assert.equal(c.corrected.version,"");assert.notEqual(c.evidence.version_kind,"declared-exact");});
for(const declaration of ["-r private.txt","--index-url https://private.invalid","-e git+https://private.invalid/repo","thing @ https://private.invalid/a","git+ssh://private.invalid/a","../local-project"])
    await test(()=>{const r=parse(declaration);assert.equal(r.candidates.length,0);assert.equal(r.ignored,1);assert.equal(r.partial,true);assert.ok(!JSON.stringify(r).includes("private.invalid"));});
await test(()=>{const r=parse("# comment\n\nrequests==2.34.2 # supported comment");assert.equal(r.candidates.length,1);});
await test(()=>{const c=parse(pom(`<dependencies>${dep()}</dependencies>`)).candidates[0];assert.equal(c.corrected.package_name,"org.example:library");assert.equal(c.corrected.ecosystem,"maven");assert.equal(c.evidence.version_kind,"declared-exact");});
await test(()=>{const body=pom(`<dependencies>${dep()}</dependencies>`).replace('<project xmlns="http://maven.apache.org/POM/4.0.0">','<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://private.invalid/schema">');assert.equal(parse(body).candidates.length,1);});
for(const v of ["${library.version}","[1.0,2.0)","LATEST",null])await test(()=>{const c=parse(pom(`<parent><groupId>parent</groupId></parent><dependencies>${dep(v)}</dependencies>`)).candidates[0];assert.equal(c.corrected.version,"");assert.equal(c.evidence.version_kind,"unknown");});
await test(()=>{const c=parse(pom(`<dependencies>${dep("1.0.0","${parent.group}")}</dependencies>`)).candidates[0];assert.equal(c.corrected.ecosystem,"");assert.equal(c.original.product,"library");});
await test(()=>{const r=parse(pom(`<dependencyManagement><dependencies>${dep()}</dependencies></dependencyManagement>`));assert.equal(r.candidates.length,0);assert.equal(r.partial,true);});
await test(()=>fail(()=>parse(pom(`<dependencies><dependency><groupId>a</groupId><groupId>b</groupId><artifactId>x</artifactId></dependency></dependencies>`)),"invalid_identity"));
for(const prefix of ['<!DOCTYPE project SYSTEM "https://private.invalid/x">','<!DOCTYPE project [<!ENTITY x "bad">]>','<?xml-stylesheet href="https://private.invalid/x"?>'])
    await test(()=>fail(()=>parse(prefix+pom("")),"unsafe_xml"));
for(const body of [pom("<dependencies>&external;</dependencies>"),'<project xmlns="https://evil.invalid"/>','<project><x xmlns="https://evil.invalid"/></project>','<project><dependencies></project>'])
    await test(()=>fail(()=>parse(body)));
for(const v of ["1.5","1.6"])await test(()=>{const c=parse(cdx(undefined,v),"sbom").candidates[0];assert.equal(c.original.package_name,"lodash");assert.equal(c.evidence.version_kind,"reported-exact");assert.equal(c.evidence.format,`CycloneDX-${v}`);});
await test(()=>{const c=parse(cdx([{name:"library",group:"org.example",version:"1.2.3",purl:"pkg:maven/org.example/library@1.2.3"}]),"sbom").candidates[0];assert.equal(c.corrected.package_name,"org.example:library");assert.equal(c.evidence.namespace,"org.example");});
await test(()=>{const c=parse(cdx([{name:"pkg",group:"@scope",version:"1.2.3",purl:"pkg:npm/%40scope/pkg@1.2.3"}]),"sbom").candidates[0];assert.equal(c.corrected.package_name,"@scope/pkg");});
await test(()=>{const c=parse(cdx([{name:"My_Package",version:"1.0",purl:"pkg:pypi/my-package@1.0"}]),"sbom").candidates[0];assert.equal(c.corrected.ecosystem,"pip");assert.equal(c.corrected.package_name,"my-package");});
await test(()=>{const c=parse(spdx(),"sbom").candidates[0];assert.equal(c.evidence.format,"SPDX-2.3");assert.equal(c.original.package_name,"lodash");});
await test(()=>{const r=parse(cdx([{name:"outer",components:[{name:"inner",version:"1.0.0"}]}]),"sbom");assert.equal(r.candidates.length,2);assert.equal(r.partial,true);assert.equal(r.candidates[1].corrected.ecosystem,"");});
await test(()=>{const c=parse(cdx([{name:"nginx",version:"1.24.0",purl:"pkg:deb/debian/nginx@1.24.0",cpe:"cpe:/a:nginx:nginx:1.24.0"}]),"sbom").candidates[0];assert.equal(c.corrected.ecosystem,"");assert.equal(c.original.cpes.length,1);});
await test(()=>{const c=parse(cdx([{name:"lodash",purl:"pkg:npm/lodash@4.17.20?repository_url=https%3A%2F%2Fprivate.invalid"}]),"sbom").candidates[0];assert.equal(c.corrected.ecosystem,"");assert.equal(c.evidence.qualified_identity,true);});
await test(()=>{const data=spdx();data.packages[0].externalRefs.push({referenceCategory:"SECURITY",referenceType:"cpe23Type",referenceLocator:"cpe:2.3:a:example:thing:1.0:*:*:*:*:*:*:*"});assert.equal(parse(data,"sbom").candidates[0].original.cpes.length,1);});
for(const p of ["https://evil.invalid/pkg","pkg:npm/a@","pkg:npm/a@1.0?x=1&x=2","pkg:npm/%ZZ@1.0.0","pkg:pypi/namespace/a@1.0","pkg:maven/no-group@1.0","pkg:npm/a@1.0#../x","pkg:npm/%2Fbad@1.0","pkg:npm/a@1.0?bad"])
    await test(()=>fail(()=>I.purl(p),"invalid_purl"));
await test(()=>assert.equal(I.purl("pkg:npm/%40scope/pkg").name,"@scope/pkg"));
for(const extra of [{name:"other",version:"4.17.20",purl:"pkg:npm/lodash@4.17.20"},{name:"lodash",version:"3.0.0",purl:"pkg:npm/lodash@4.17.20"},{name:"library",group:"wrong",purl:"pkg:maven/org.example/library@1.0.0"}])
    await test(()=>fail(()=>parse(cdx([extra]),"sbom"),"invalid_identity"));
await test(()=>{const data=spdx();data.packages[0].externalRefs.push({...data.packages[0].externalRefs[0]});fail(()=>parse(data,"sbom"),"invalid_identity");});
await test(()=>fail(()=>parse(cdx([{name:"a","bom-ref":"same"},{name:"b","bom-ref":"same"}]),"sbom"),"invalid_identity"));
await test(()=>{const data=spdx();data.packages.push({...data.packages[0]});fail(()=>parse(data,"sbom"),"invalid_identity");});
for(const body of [cdx([],"1.4"),cdx([],"1.7"),{spdxVersion:"SPDX-3.0",packages:[]},{components:[]}])await test(()=>fail(()=>parse(body,"sbom"),"unsupported_format"));
for(const body of ['{"dependencies":{"a":"1.0.0","a":"2.0.0"}}','{"dependencies":{"a":"1.0.0","\\u0061":"2.0.0"}}','{"bomFormat":"CycloneDX","specVersion":"1.5","specVersion":"1.6"}'])
    await test(()=>fail(()=>parse(body,body.includes("bomFormat")?"sbom":"dependency"),"invalid_json"));
for(const key of ["__proto__","constructor","prototype"])await test(()=>{fail(()=>parse(`{"dependencies":{"a":"1.0.0"},"${key}":{"polluted":true}}`),"unsafe_key");assert.equal(run("({}).polluted"),undefined);});
await test(()=>fail(()=>parse('{"nested":'+"[".repeat(17)+"0"+"]".repeat(17)+"}"),"invalid_json"));
await test(()=>fail(()=>parse(pom("<x>".repeat(33)+"</x>".repeat(33))),"resource_limit"));
await test(()=>fail(()=>parse("x".repeat(262145),"text"),"resource_limit"));
await test(()=>fail(()=>parse("é".repeat(140000),"text"),"resource_limit"));
await test(()=>fail(()=>parse("x".repeat(8193),"text"),"resource_limit"));
await test(()=>fail(()=>parse(Array.from({length:101},(_,i)=>`Product${i} 1.0.0`).join("\n"),"text"),"candidate_limit"));
await test(()=>fail(()=>parse("\n".repeat(20001),"text"),"resource_limit"));
await test(()=>fail(()=>parse(pom("<x/>".repeat(20000))),"resource_limit"));
await test(()=>{let time=0;fail(()=>parse({dependencies:{a:"1.0.0"}},"dependency",{clock:()=>time+=2100}),"parse_timeout");});
await test(()=>fail(()=>parse(JSON.stringify({a:"x".repeat(1048576)}),"dependency",{file:true}),"resource_limit"));
await test(()=>fail(()=>parse(cdx(Array.from({length:1001},()=>({name:"same"}))),"sbom"),"invalid_json"));
for(const [name,body,mode] of [["package.json",JSON.stringify({dependencies:{a:"1.0.0"}}),"dependency"],["package-lock.json",JSON.stringify(lock()),"dependency"],["requirements.txt","a==1.0","dependency"],["requirements-dev.txt","a==1.0","dependency"],["pip-freeze.txt","a==1.0","dependency"],["pom.xml",pom(`<dependencies>${dep()}</dependencies>`),"dependency"],["inventory.json",JSON.stringify(cdx()),"sbom"]])
    await test(async()=>assert.equal((await I.readFile(file(body,name),mode)).candidates.length,1));
for(const name of ["report.zip","image.png","package.json.gz","report.html"])await test(async()=>assert.rejects(I.readFile(file("a==1.0",name),"dependency"),e=>e.code==="unsupported_file"));
await test(async()=>{let read=false;await assert.rejects(I.readFile({name:"package.json",size:2097153,arrayBuffer:()=>{read=true;}},"dependency"));assert.equal(read,false);});
await test(async()=>assert.rejects(I.readFile({name:"requirements.txt",size:1,arrayBuffer:async()=>new Uint8Array([255]).buffer},"dependency"),e=>e.code==="invalid_encoding"));
await test(async()=>assert.rejects(I.readFile({...file("a==1.0","requirements.txt"),size:1},"dependency"),e=>e.code==="resource_limit"));
await test(()=>{const c=parse({dependencies:{a:"1.0.0"}}).candidates[0],changed=C.edit(c,{version:"2.0.0"});assert.equal(changed.id,c.id);assert.equal(changed.original.version,"1.0.0");assert.equal(changed.evidence.version_kind,"declared-exact");assert.equal(changed.user_confirmed,false);assert.ok(Object.isFrozen(c.original));assert.ok(Object.isFrozen(c.evidence));});
await test(()=>{const a=parse("Some_Pkg==1.0").candidates[0],b=parse("some-pkg==1.0").candidates[0];for(const c of [a,b]){c.selected=true;c.user_confirmed=true;}assert.equal(C.prepare([a,b],false).length,1);});
await test(()=>{const c=parse({dependencies:{a:"^1.0.0"}}).candidates[0];c.selected=true;c.user_confirmed=true;fail(()=>C.prepare([c],false),"invalid_input");});
await test(()=>{const cs=parse({dependencies:{a:"1.0.0",b:"1.0.0",c:"1.0.0"}}).candidates;for(const c of cs){c.selected=true;c.user_confirmed=true;}fail(()=>C.prepare(cs,false),"target_limit");});
await test(async()=>{await importUI(JSON.stringify(lock()));assert.equal(calls.length,0);assert.equal(all(root,n=>n.name?.startsWith("select-candidate-")).length,1);assert.ok(texts(root).includes("resolved"));});
await test(async()=>{await importUI(JSON.stringify(cdx()),"sbom");assert.equal(calls.length,0);assert.ok(texts(root).includes("Partial import"));assert.ok(texts(root).includes("not full schema validation"));});
await test(()=>{render("text");assert.equal(all(root,n=>n.type==="file").length,0);assert.ok(texts(root).includes("never reads the clipboard automatically"));assert.ok(texts(root).includes("check whether that tool transmits data"));});
await test(async()=>{await importUI("nginx 1.O.3","text");assert.equal(calls.length,0);assert.ok(texts(root).includes("1.O.3"));});
await test(async()=>{await importUI(JSON.stringify({dependencies:{a:"1.0.0"}}));const chosen=all(root,n=>n.name?.startsWith("select-candidate-"))[0];chosen.checked=true;chosen.events.change();await button("Lookup selected software").events.click();assert.equal(calls.length,0);});
await test(async()=>{await importUI(JSON.stringify({dependencies:{a:"1.0.0"}}));const select=all(root,n=>n.name?.startsWith("select-candidate-"))[0],confirm=all(root,n=>n.name?.startsWith("confirm-candidate-"))[0];select.checked=true;select.events.change();confirm.checked=true;confirm.events.change();named("nmap-consent").checked=true;const version=all(root,n=>n.name?.startsWith("version-candidate-"))[0];version.value="2.0.0";version.events.input();assert.equal(confirm.checked,false);assert.equal(named("nmap-consent").checked,false);});
await test(async()=>{await importUI(JSON.stringify({dependencies:{a:"1.0.0"}}));named("nmap-consent").checked=true;named("nmap-text").events.input();assert.equal(named("nmap-consent").checked,false);assert.equal(all(root,n=>n.name?.startsWith("select-candidate-")).length,0);});
await test(async()=>{render();const picker=all(root,n=>n.type==="file")[0];picker.files=[file(JSON.stringify(lock()),"package-lock.json")];picker.events.change();assert.equal(calls.length,0);assert.equal(all(root,n=>n.name?.startsWith("select-candidate-")).length,0);await button("Parse Report").events.click();assert.equal(all(root,n=>n.name?.startsWith("select-candidate-")).length,1);});
await test(async()=>{render("sbom");const drop=all(root,n=>n.className==="nmap-drop"||n["aria-label"]==="Software import file drop zone")[0];drop.events.drop({preventDefault(){},dataTransfer:{files:[file(JSON.stringify(cdx()),"inventory.json")]}});assert.equal(calls.length,0);await button("Parse Report").events.click();assert.equal(all(root,n=>n.name?.startsWith("select-candidate-")).length,1);});
await test(async()=>{render();const picker=all(root,n=>n.type==="file")[0];let resolve;picker.files=[{name:"package.json",size:2,arrayBuffer:()=>new Promise(r=>{resolve=r;})}];picker.events.change();const pending=button("Parse Report").events.click();button("Clear imported data").events.click();resolve(new TextEncoder().encode("{}").buffer);await pending;assert.equal(all(root,n=>n.name?.startsWith("select-candidate-")).length,0);assert.equal(calls.length,0);});
await test(async()=>{await importUI(JSON.stringify(lock()));button("Manual Input").events.click();assert.ok(texts(root).includes("Manual Input"));button("SBOM Import").events.click();assert.ok(texts(root).includes("SBOM Import"));button("Nmap Import").events.click();assert.ok(texts(root).includes("Paste normal Nmap"));});
await test(async()=>{const data=cdx([{name:"<img src=x onerror=CANARY>",version:"1.0"}]);await importUI(JSON.stringify(data),"sbom");assert.ok(texts(root).includes("<img src=x onerror=CANARY>"));assert.equal(all(root,n=>n.tag==="img").length,0);});
await test(async()=>{const doc=lock();doc.packages["node_modules/lodash"].resolved="https://private.invalid/canary";const c=parse(doc).candidates[0];c.selected=true;c.user_confirmed=true;const requests=[];const client=new S.Client(async(url,options)=>{requests.push({url,options});return new Response("[]",{headers:{"content-type":"application/json"}});});await C.lookupSelected(client,[c],false);assert.equal(requests.length,1);assert.equal(new URL(requests[0].url).searchParams.get("affects"),"lodash@4.17.20");assert.ok(!JSON.stringify(requests).includes("private.invalid"));assert.equal(requests[0].options.body,undefined);});
await test(async()=>{await importUI(JSON.stringify(lock()));const select=all(root,n=>n.name?.startsWith("select-candidate-"))[0],confirm=all(root,n=>n.name?.startsWith("confirm-candidate-"))[0];select.checked=true;select.events.change();confirm.checked=true;confirm.events.change();named("nmap-consent").checked=true;await button("Lookup selected software").events.click();assert.equal(calls.length,1);assert.equal(new URL(calls[0].url).searchParams.get("affects"),"lodash@4.17.20");assert.ok(texts(root).includes("No matching reviewed advisories"));});
await test(()=>{const query=S.query({mode:"package",ecosystem:"pip",package_name:"requests",version:"2.0",source:"dependency",confirmed:true,include_epss:false});assert.equal(S.assess(query.software,[{ecosystem:"pip",name:"requests",affected_range:"<3.0"}]).status,"unknown");});
await test(()=>{const code=fs.readFileSync("assets/js/structured_import.js","utf8");assert.doesNotMatch(code,/\bfetch\s*\(|XMLHttpRequest|DOMParser|innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|navigator\.clipboard|\beval\s*\(|child_process|openrouter/);const html=fs.readFileSync("index.html","utf8");assert.match(html,/script-src 'self';/);assert.match(html,/worker-src 'none';/);assert.doesNotMatch(html,/wasm-unsafe-eval|unsafe-inline/);});
for(const v of ["1.0.0-01","1.0.0-alpha..1","01.0.0","1.0.0+..x"])await test(()=>assert.equal(I.exact("npm",v),false));
await test(()=>assert.equal(I.exact("npm","1.2.3-rc.1+build.7"),true));
await test(()=>fail(()=>parse('{"lockfileVersion":2,"lockfileVersion":3,"packages":{}}'),"invalid_json"));
await test(()=>fail(()=>parse('{"dependencies":{"a":"1.0.0"},"\\u005f_proto__":{"x":1}}'),"unsafe_key"));
await test(()=>{const c=parse("a==1.0; sys_platform == 'win32'").candidates[0];assert.equal(c.corrected.version,"1.0");assert.match(c.evidence.detail,/sys_platform/);});
await test(()=>{const r=parse("Some_Pkg==1.0\nsome-pkg==1.0");assert.equal(r.candidates.length,1);assert.equal(r.duplicates,1);});
await test(()=>{const r=parse("a==1.0; sys_platform == 'win32'\na==1.0; sys_platform == 'linux'");assert.equal(r.candidates.length,2);assert.equal(r.duplicates,0);});
await test(()=>fail(()=>parse(pom(`<dependencies>${dep()}${dep()}</dependencies><dependencies/>`)),"invalid_identity"));
await test(()=>fail(()=>parse(pom(`<dependencies>${dep().replace('</version>','</version><version>2.0</version>')}</dependencies>`)),"invalid_identity"));
await test(()=>assert.equal(parse('<?xml version="1.0" encoding="UTF-8"?>'+pom(`<dependencies>${dep()}</dependencies>`)).candidates.length,1));
await test(()=>fail(()=>parse('<?xml version="1.0" encoding="UTF-16"?>'+pom("")),"unsafe_xml"));
await test(()=>{const data=cdx();data.vulnerabilities=[{ratings:[{score:0}],analysis:{state:"not_affected"}}];data.components[0].externalReferences=[{type:"distribution",url:"https://private.invalid/component"}];const r=parse(data,"sbom");assert.ok(!JSON.stringify(r.candidates).includes("not_affected"));assert.ok(!JSON.stringify(r.candidates).includes("private.invalid"));});
await test(()=>{const c=parse(cdx([{name:"lodash",version:"4.17.20"}]),"sbom").candidates[0];assert.equal(c.corrected.package_name,"");assert.equal(c.corrected.ecosystem,"");});
await test(()=>fail(()=>parse(cdx([{name:"x",cpe:"https://evil.invalid/cpe"}]),"sbom")));
await test(()=>{const data=spdx();data.packages[0].externalRefs[0].referenceCategory="OTHER";fail(()=>parse(data,"sbom"),"invalid_identity");});
await test(()=>{const components=Array.from({length:10},()=>({name:"same",components:Array.from({length:100},()=>({name:"same"}))}));fail(()=>parse(cdx(components),"sbom"),"resource_limit");});
await test(async()=>{await importUI(JSON.stringify(lock()));named("nmap-consent").checked=true;named("nmap-epss").checked=true;named("nmap-epss").events.change();assert.equal(named("nmap-consent").checked,false);assert.equal(calls.length,0);});
await test(async()=>{await importUI(JSON.stringify(lock()));const chosen=all(root,n=>n.name?.startsWith("select-candidate-"))[0],confirmed=all(root,n=>n.name?.startsWith("confirm-candidate-"))[0];chosen.checked=true;chosen.events.change();confirmed.checked=true;confirmed.events.change();named("nmap-consent").checked=true;
    const client=run("scannerClient");let finish;client.lookup=async()=>new Promise(resolve=>{finish=resolve;});const pending=button("Lookup selected software").events.click();button("Clear imported data").events.click();finish({records:[]});await pending;assert.equal(all(root,n=>n.name?.startsWith("select-candidate-")).length,0);assert.ok(!texts(root).includes("target groups processed"));});
await test(async()=>{await importUI(JSON.stringify(lock()));const chosen=all(root,n=>n.name?.startsWith("select-candidate-"))[0],confirmed=all(root,n=>n.name?.startsWith("confirm-candidate-"))[0];chosen.checked=true;chosen.events.change();confirmed.checked=true;confirmed.events.change();named("nmap-consent").checked=true;
    let finish;run("scannerClient").lookup=async()=>new Promise(resolve=>{finish=resolve;});const pending=button("Lookup selected software").events.click();named("nmap-consent").checked=false;named("nmap-consent").events.change();finish({records:[]});await pending;assert.ok(texts(root).includes("Provider consent revoked"));assert.ok(!texts(root).includes("target groups processed"));});
await test(async()=>{render("sbom");const picker=all(root,n=>n.type==="file")[0];picker.files=[file("{}","a.json"),file("{}","b.json")];picker.events.change();assert.equal(calls.length,0);assert.ok(texts(root).includes("choose one nonempty"));});
await test(()=>fail(()=>parse({...cdx(),spdxVersion:"SPDX-2.3",packages:[]},"sbom"),"invalid_identity"));
await test(()=>fail(()=>parse(lock(3,{"node_modules/a":{version:"1.0.0",link:"true"}})),"invalid_identity"));
await test(()=>{const r=parse("Version: 1.2.3","text");assert.equal(r.candidates.length,0);assert.equal(r.partial,true);});
await test(()=>{const r=parse("This is arbitrary prose");assert.equal(r.candidates.length,0);assert.equal(r.ignored,1);});
console.log(`${count} frontend structured import cases passed`);
}
main().catch(error=>{console.error(error);process.exitCode=1;});
