"use strict";
// Offline DOM lifecycle tests. Native modal behavior itself needs browser acceptance.
const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm");
function world({native=true,brokenModal=false,hash=""}={}) {
    let body,document,shown=0;const calls=[],listeners={};
    function node(tag) {
        const n={tag,children:[],events:{},parent:null,value:"",checked:false,hidden:false,open:false,style:{},dataset:{},classList:{add(){},toggle(){}},
            get isConnected(){return this===body||!!this.parent?.isConnected;},
            append(...items){for(const item of items){item.parent=this;this.children.push(item);}},
            replaceChildren(...items){for(const child of this.children)child.parent=null;this.children=[];this.append(...items);},
            remove(){if(this.parent){this.parent.children=this.parent.children.filter(c=>c!==this);this.parent=null;}},
            setAttribute(k,v){this[k]=v;},removeAttribute(k){delete this[k];},addEventListener(k,f){this.events[k]=f;},
            focus(){if(this.isConnected)document.activeElement=this;},contains(other){return other===this||this.children.some(c=>c.contains(other));}};
        if(tag==="dialog"&&native){n.showModal=function(){if(brokenModal)throw Error("unsupported modal");this.open=true;shown++;};n.close=function(){this.open=false;this.events.close?.({});};}
        return n;
    }
    body=node("body");const content=node("main");content.id="content";body.append(content);
    for(const id of ["view-title","last-update","system-status"]){const n=node("div");n.id=id;body.append(n);}
    const nav=node("button");nav.textContent="Open Scanner";body.append(nav);
    const all=(n,p)=>[...(p(n)?[n]:[]),...n.children.flatMap(c=>all(c,p))];
    document={body,activeElement:body,createElement:node,addEventListener(){},querySelectorAll:()=>[],getElementById:id=>all(body,n=>n.id===id)[0]??null};
    const location={hash},history={replaceState(_a,_b,value){location.hash=value;}};
    const fixtures={"data/cves.json":[],"data/news.json":[],"data/metadata.json":{sources:{news:true,nvd:true,kev:true,epss:true}},"data/briefing.json":null};
    const context=vm.createContext({URL,TextEncoder,TextDecoder,Uint8Array,AbortController,setTimeout,clearTimeout,document,location,history,
        window:{addEventListener(name,fn){listeners[name]=fn;},scrollTo(){}},console:{error(){},warn(){}},
        fetch:async(url)=>{calls.push(url);if(Object.hasOwn(fixtures,url))return new Response(JSON.stringify(fixtures[url]),{headers:{"content-type":"application/json"}});throw Error("No live provider allowed");}});
    for(const name of ["references","briefing","scanner","software_candidates","nmap_import","structured_import","nmap_ui","scanner_ui","app"]){let code=fs.readFileSync(`assets/js/${name}.js`,"utf8");if(name==="app")code=code.replace(/initialize\(\);\s*$/,"");vm.runInContext(code,context);}
    const run=code=>vm.runInContext(code,context),find=predicate=>all(content,predicate),button=title=>find(n=>n.tag==="button"&&n.textContent===title)[0];
    return {run,content,document,calls,listeners,nav,button,find,shown:()=>shown,
        notice:()=>find(n=>n.id==="scanner-development-notice")[0],banner:()=>find(n=>n["aria-label"]==="Scanner development status")[0]};
}
const text=n=>[n.textContent??"",...n.children.flatMap(c=>[text(c)])].join("\n");
let count=0;async function test(fn){await fn();count++;}
async function main(){
await test(()=>{const w=world();w.run('navigate("scanner")');assert.equal(w.shown(),1);assert.ok(w.notice());assert.ok(w.banner());assert.equal(w.calls.length,0);});
for(const view of ["overview","news","briefing","cves","kev","epss","sources","home"])
    await test(()=>{const w=world();w.run(`navigate("${view}")`);assert.equal(w.notice(),undefined);assert.equal(w.banner(),undefined);assert.equal(w.shown(),0);assert.equal(w.calls.length,0);});
await test(async()=>{const w=world({hash:"#scanner"});await w.run("initialize()");assert.equal(w.shown(),1);assert.ok(w.notice());assert.equal(w.calls.length,4);assert.ok(w.calls.every(url=>url.startsWith("data/")));});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Continue to Scanner").events.click();assert.equal(w.notice(),undefined);assert.ok(w.banner());assert.equal(w.calls.length,0);});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Close").events.click();assert.equal(w.notice(),undefined);assert.ok(w.banner());});
await test(()=>{const w=world();w.run('navigate("scanner")');let prevented=false;w.notice().events.cancel({preventDefault(){prevented=true;}});assert.equal(prevented,true);assert.equal(w.notice(),undefined);assert.ok(w.banner());});
await test(()=>{const w=world();w.nav.focus();w.run('navigate("scanner")');assert.equal(w.document.activeElement,w.button("Continue to Scanner"));w.button("Close").events.click();assert.equal(w.document.activeElement,w.nav);});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Continue to Scanner").events.click();assert.equal(w.document.activeElement,w.button("View development notice"));});
await test(()=>{const w=world();w.run('navigate("scanner")');const title=w.find(n=>n.id==="scanner-development-title")[0],description=w.find(n=>n.id==="scanner-development-description")[0];assert.equal(title.textContent,"Work in Progress");assert.match(description.textContent,/currently under active development/);assert.equal(w.notice()["aria-labelledby"],title.id);assert.match(w.notice()["aria-describedby"],/scanner-development-limitations/);assert.equal(w.notice()["aria-modal"],"true");assert.equal(w.notice().tabIndex,undefined);assert.equal(w.button("Continue to Scanner").autofocus,true);});
await test(()=>{const w=world();w.run('navigate("scanner")');const copy=text(w.notice());for(const phrase of ["BETA","Manual CVE and package lookup.","Nmap text and XML import.","Pasted software text.","Dependency file import.","CycloneDX and SPDX SBOM import.","Available within documented provider and format limitations","Planned or unavailable","General historical product and CPE lookup.","Extended vulnerability assessment.","Scalable SBOM vulnerability assessment.","Screenshot and photo OCR.","Missing results do not mean that software is free of vulnerabilities."])assert.ok(copy.includes(phrase),phrase);});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Continue to Scanner").events.click();w.run('navigate("news");navigate("scanner")');assert.equal(w.shown(),1);assert.equal(w.notice(),undefined);assert.ok(w.banner());});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Continue to Scanner").events.click();for(const name of ["Nmap Import","Paste Software Text","Dependency Import","SBOM Import","Manual Input"]){w.button(name).events.click();assert.equal(w.shown(),1);assert.equal(w.notice(),undefined);assert.equal(w.find(n=>n["aria-label"]==="Scanner development status").length,1);}assert.equal(w.calls.length,0);});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Close").events.click();const reopen=w.button("View development notice");reopen.focus();reopen.events.click();assert.equal(w.shown(),2);w.button("Close").events.click();assert.equal(w.document.activeElement,reopen);assert.equal(w.calls.length,0);});
await test(()=>{const first=world();first.run('navigate("scanner")');first.button("Close").events.click();const refreshed=world();refreshed.run('navigate("scanner")');assert.equal(refreshed.shown(),1);});
await test(()=>{const w=world();w.run('navigate("scanner")');const fields=w.find(n=>n.name);const confirmed=fields.find(n=>n.name==="confirmed");assert.equal(confirmed.checked,false);w.button("Continue to Scanner").events.click();assert.equal(confirmed.checked,false);confirmed.checked=true;w.button("View development notice").events.click();w.button("Close").events.click();assert.equal(confirmed.checked,true);assert.equal(w.calls.length,0);});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Close").events.click();w.button("SBOM Import").events.click();const consent=w.find(n=>n.name==="nmap-consent")[0];consent.checked=true;w.button("View development notice").events.click();w.button("Continue to Scanner").events.click();assert.equal(consent.checked,true);assert.equal(w.calls.length,0);});
await test(()=>{const w=world();w.run('navigate("scanner")');const old=w.notice();w.run('navigate("overview")');assert.equal(old.open,false);assert.equal(old.isConnected,false);assert.equal(w.notice(),undefined);assert.equal(w.banner(),undefined);assert.equal(w.calls.length,0);});
await test(()=>{const w=world();w.run('navigate("scanner")');const old=w.notice();w.run('navigate("sources");navigate("scanner")');w.button("View development notice").events.click();const current=w.notice();old.events.close({});assert.equal(w.notice(),current);assert.equal(current.open,true);});
await test(()=>{const w=world({native:false});w.run('navigate("scanner")');assert.equal(w.shown(),0);assert.equal(w.notice().tag,"section");assert.equal(w.notice().role,"region");assert.equal(w.notice()["aria-modal"],undefined);w.notice().events.keydown({key:"Escape",preventDefault(){}});assert.equal(w.notice(),undefined);assert.ok(w.banner());});
await test(()=>{const w=world({brokenModal:true});w.run('navigate("scanner")');assert.equal(w.notice().role,"region");assert.equal(w.notice()["aria-modal"],undefined);w.button("Continue to Scanner").events.click();assert.equal(w.notice(),undefined);});
await test(()=>{const w=world();w.run('renderNmapImport(document.getElementById("content"))');assert.equal(w.shown(),1);assert.ok(w.banner());assert.equal(w.calls.length,0);});
await test(()=>{const w=world();w.run('renderSoftwareImport(document.getElementById("content"),"dependency")');assert.equal(w.shown(),1);assert.ok(w.banner());});
await test(()=>{const w=world();w.run('navigate("scanner")');w.notice().open=false;w.notice().events.close({});assert.equal(w.notice(),undefined);assert.ok(w.banner());});
await test(()=>{const w=world();w.run('navigate("scanner")');w.button("Close").events.click();w.button("View development notice").events.click();w.button("View development notice").events.click();assert.equal(w.find(n=>n.id==="scanner-development-notice").length,1);assert.equal(w.shown(),2);});
await test(()=>{const code=fs.readFileSync("assets/js/scanner_ui.js","utf8").split("// Transient form")[0];assert.doesNotMatch(code,/\bfetch\s*\(|XMLHttpRequest|localStorage|sessionStorage|document\.cookie|innerHTML|outerHTML|insertAdjacentHTML|\.lookup\s*\(|\.confirmed\s*=|\.checked\s*=/);const css=fs.readFileSync("assets/css/style.css","utf8");assert.match(css,/scanner-development-dialog::backdrop/);assert.match(css,/100dvh/);assert.match(css,/scanner-development-banner button:focus-visible/);});
await test(()=>{const html=fs.readFileSync("index.html","utf8");assert.equal((html.match(/<script src=/g)||[]).length,11);assert.match(html,/script-src 'self';/);assert.match(html,/worker-src 'none';/);assert.doesNotMatch(html,/scanner_notice\.js|unsafe-inline|wasm-unsafe-eval/);});
console.log(`${count} frontend scanner notice cases passed`);
}
main().catch(error=>{console.error(error);process.exitCode=1;});
