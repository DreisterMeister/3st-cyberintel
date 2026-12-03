"use strict";
// Pure bounded local extraction. No network, storage, package manager or AI.
const STRUCTURED_IMPORT = (() => {
    const LIMITS=Object.freeze({file:2097152,paste:262144,json:1048576,records:1000,candidates:100,lines:20000,line:8192,ms:2000});
    const fail=code=>{throw new NMAP_IMPORT.ImportError(code);};
    const object=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
    function field(v,max=256){if(typeof v!=="string"||v.length>max||/[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(v))fail("invalid_field");return v;}
    const optional=(v,max)=>v==null?"":field(v,max);
    const canonical=(eco,name)=>eco==="pip"?name.toLowerCase().replace(/[-_.]+/g,"-"):name;
    function packageName(eco,name){
        field(name,214);
        const patterns={npm:/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/,pip:/^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/,maven:/^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/};
        return Object.hasOwn(patterns,eco)&&patterns[eco].test(name);
    }
    function exact(eco,v){
        if(!v||v.length>128)return false;
        if(eco==="npm"){
            const m=/^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.exec(v);
            return !!m&&!m[1]?.split(".").some(p=>/^[0-9]+$/.test(p)&&p.length>1&&p.startsWith("0"));
        }
        if(eco==="pip")return /^(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?(?:\+[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*)?$/.test(v);
        return eco==="maven"&&/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(v)&&!["LATEST","RELEASE"].includes(v);
    }
    function purl(raw){
        field(raw,512);
        // Narrow PURL subset: qualifiers/subpaths are retained locally, never queried.
        if(!raw.startsWith("pkg:")||/[\s\\]/.test(raw))fail("invalid_purl");
        const m=/^pkg:([a-z][a-z0-9.+-]*)\/([^?#]+)(?:\?([^#]+))?(?:#(.+))?$/.exec(raw);
        if(!m)fail("invalid_purl");
        const decode=v=>{try{return field(decodeURIComponent(v),512);}catch{fail("invalid_purl");}};
        if(m[3]){const keys=new Set();for(const part of m[3].split("&")){const q=/^([a-z][a-z0-9._-]*)=(.+)$/.exec(part);if(!q||keys.has(q[1]))fail("invalid_purl");keys.add(q[1]);decode(q[2]);}}
        if(m[4])for(const part of m[4].split("/")){const value=decode(part);if(!value||[".",".."].includes(value)||value.includes("/"))fail("invalid_purl");}
        const lastAt=m[2].lastIndexOf("@"),at=lastAt>m[2].lastIndexOf("/")?lastAt:-1,path=at<0?m[2]:m[2].slice(0,at),version=at<0?"":decode(m[2].slice(at+1));
        if(at>=0&&!version)fail("invalid_purl");
        const parts=path.split("/").map(decode);
        if(parts.some(p=>!p||p==="."||p===".."||/[/:?#]/.test(p)))fail("invalid_purl");
        const type=m[1],ecosystems={npm:"npm",pypi:"pip",maven:"maven"},eco=Object.hasOwn(ecosystems,type)?ecosystems[type]:"";
        let name=parts.at(-1),namespace=parts.slice(0,-1).join("/");
        if(type==="npm"){
            if(parts.length>2||parts.length===2&&!/^@[a-z0-9][a-z0-9._-]*$/.test(parts[0]))fail("invalid_purl");
            name=parts.join("/");
        }else if(type==="maven"){
            if(parts.length!==2)fail("invalid_purl");name=parts.join(":");
        }else if(type==="pypi"&&parts.length!==1)fail("invalid_purl");
        if(eco&&!packageName(eco,name))fail("invalid_purl");
        return {raw,type,ecosystem:eco,name,namespace,version,qualified:!!(m[3]||m[4])};
    }
    function parse(text,{mode="text",format="auto",file=false,clock=()=>Date.now()}={}){
        if(!["text","dependency","sbom"].includes(mode)||typeof text!=="string")fail("unsupported_format");
        if(text.length>(file?LIMITS.file:LIMITS.paste)||new TextEncoder().encode(text).length>(file?LIMITS.file:LIMITS.paste))fail("resource_limit");
        text=text.replace(/^\uFEFF/,"");if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text))fail("invalid_input");
        const start=clock(),check=()=>{if(clock()-start>LIMITS.ms)fail("parse_timeout");};
        let records=0,ignored=0,duplicates=0;const candidates=[],seen=new Map(),warnings=[];
        const warn=s=>{if(!warnings.includes(s))warnings.push(s);};
        const count=()=>{check();if(++records>LIMITS.records)fail("resource_limit");};
        function add({product,name="",eco="",version="",kind="unknown",format:origin,group="",purl:locator="",cpes=[],detail="",qualifiers=false}){
            field(product);field(version,128);field(group);field(detail,512);
            if(eco&&!packageName(eco,name))fail("invalid_identity");
            if(!exact(eco,version)&&eco&&kind!=="declared-range")kind="unknown";
            if(!eco)warn("Some identities have no supported explicit package ecosystem; they remain unmapped.");
            if(kind==="unknown"||kind==="declared-range")warn("Some versions are unresolved or declared ranges; exact lookup requires correction.");
            const key=JSON.stringify([eco,canonical(eco,name||product),version,kind,group,detail,locator,cpes]);
            if(seen.has(key)){duplicates++;return;}
            if(candidates.length>=LIMITS.candidates)fail("candidate_limit");
            const c=SOFTWARE_CANDIDATES.create({product,version,ecosystem:eco,package_name:name,cpes},mode==="text"?"pasted-text":mode);
            c.evidence=Object.freeze({format:field(origin,64),version_kind:kind,namespace:group,purl:locator,detail,
                qualified_identity:qualifiers,installation:"Unverified; source assertion or declaration only"});
            if(kind==="declared-range"||kind==="unknown")c.corrected.version="";
            seen.set(key,c.id);candidates.push(c);
        }
        function json(){
            check();if(text.length>LIMITS.json||new TextEncoder().encode(text).length>LIMITS.json)fail("resource_limit");
            let data;try{data=SCANNER.parseJSON(text);}catch{fail("invalid_json");}
            const stack=[data];while(stack.length){check();const v=stack.pop();if(object(v)||Array.isArray(v)){for(const key of Object.keys(v)){if(["__proto__","constructor","prototype"].includes(key))fail("unsafe_key");stack.push(v[key]);}}}
            if(!object(data))fail("unsupported_format");return data;
        }
        function lines(){const rows=text.split(/\r?\n/);if(rows.length>LIMITS.lines||rows.some(s=>s.length>LIMITS.line))fail("resource_limit");return rows;}
        function python(origin){
            for(let line of lines()){
                check();line=line.trim();if(!line||line.startsWith("#"))continue;count();
                // URL/VCS/options/includes are never retained as package identities or followed.
                if(/^[-./~]|(?:https?|git|file|ssh):|\s@\s|\\$/.test(line)){ignored++;warn("Python options, URLs, VCS, editable/includes and continuations are unsupported and ignored.");continue;}
                const m=/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9_., -]+\])?\s*([^;#]*?)(?:\s*;\s*([^#]+?))?(?:\s+#.*)?$/.exec(line);
                if(!m){ignored++;warn("Unsupported Python declarations were ignored.");continue;}
                const spec=m[3].trim(),pin=/^==\s*([^\s,*]+)$/.exec(spec),version=pin?pin[1]:spec;
                if(spec&&!/^(?:===|==|!=|~=|>=|<=|>|<)/.test(spec)){ignored++;warn("Unsupported Python declarations were ignored.");continue;}
                const kind=pin&&exact("pip",version)?"declared-exact":spec?"declared-range":"unknown";
                add({product:m[1],name:m[1],eco:"pip",version,kind,format:origin,detail:`Extras: ${m[2]||"none"}; marker: ${m[4]?.trim()||"none"}. Marker not evaluated.`});
            }
        }
        function npm(data){
            const lock=Object.hasOwn(data,"lockfileVersion");
            if(lock&&![1,2,3].includes(data.lockfileVersion))fail("unsupported_format");
            if(lock&&data.lockfileVersion>=2){
                if(!object(data.packages))fail("unsupported_format");
                for(const [path,item] of Object.entries(data.packages)){
                    check();if(path==="")continue;count();if(!object(item))fail("invalid_identity");
                    const match=/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path);
                    if(!match||path.split("/").some(p=>p===".."||p===".")){ignored++;warn("Workspace/non-node_modules lock paths were not resolved.");continue;}
                    const name=optional(item.name,214)||match[1];if(name!==match[1])fail("invalid_identity");
                    if(item.link!=null&&typeof item.link!=="boolean")fail("invalid_identity");
                    const version=optional(item.version,128),resolved=exact("npm",version)&&item.link!==true;
                    add({product:name,name,eco:"npm",version,kind:resolved?"resolved":"unknown",format:`package-lock-${data.lockfileVersion}`});
                }
            }else if(lock){
                if(!object(data.dependencies))fail("unsupported_format");
                const stack=[data.dependencies];while(stack.length){check();for(const [name,item] of Object.entries(stack.pop())){
                    count();if(!object(item))fail("invalid_identity");const version=optional(item.version,128);
                    add({product:name,name,eco:"npm",version,kind:exact("npm",version)?"resolved":"unknown",format:"package-lock-1"});
                    if(item.dependencies!=null){if(!object(item.dependencies))fail("invalid_identity");stack.push(item.dependencies);}
                }}
            }else{
                let groups=0;for(const section of ["dependencies","devDependencies","optionalDependencies","peerDependencies"]){
                    if(data[section]==null)continue;groups++;if(!object(data[section]))fail("invalid_identity");
                    for(const [name,spec] of Object.entries(data[section])){count();field(spec,128);add({product:name,name,eco:"npm",version:spec,
                        kind:exact("npm",spec)?"declared-exact":"declared-range",format:"package.json",detail:`Declaration group: ${section}`});}
                }if(!groups)fail("unsupported_format");
            }
        }
        function maven(){
            const root=NMAP_IMPORT.parseDependencyXML(text,check).root,children=(node,name)=>node.children.filter(c=>c.name===name);
            const single=(node,name)=>{const nodes=children(node,name);if(nodes.length>1||nodes[0]?.children.length)fail("invalid_identity");return nodes[0]?field(nodes[0].text.trim(),128):"";};
            const lists=children(root,"dependencies");if(lists.length>1)fail("invalid_identity");
            if(children(root,"dependencyManagement").length||children(root,"profiles").length||children(root,"parent").length)warn("Parent, dependencyManagement and profile resolution are not supported; only direct dependencies are extracted.");
            for(const item of lists[0]?.children??[]){check();if(item.name!=="dependency"){ignored++;continue;}count();
                const group=single(item,"groupId"),name=single(item,"artifactId"),version=single(item,"version"),full=`${group}:${name}`;
                const known=packageName("maven",full)&&!full.includes("$");
                add({product:name||"Unknown dependency",name:known?full:"",eco:known?"maven":"",version,group,
                    kind:exact("maven",version)?"declared-exact":"unknown",format:"pom.xml",detail:`Scope: ${single(item,"scope")||"default"}; type: ${single(item,"type")||"default"}; classifier: ${single(item,"classifier")||"none"}. Declaration, not resolved installation.`});
            }
        }
        function component(item,origin,spdx=false){
            count();if(!object(item))fail("invalid_identity");
            const product=field(item.name),version=optional(spdx?item.versionInfo:item.version,128),group=spdx?"":optional(item.group,256);
            let locator=spdx?"":optional(item.purl,512);const cpes=[];
            if(spdx){if(item.externalRefs!=null&&!Array.isArray(item.externalRefs))fail("invalid_identity");
                for(const ref of item.externalRefs??[]){check();if(!object(ref))fail("invalid_identity");
                    if(ref.referenceType==="purl"){if(locator)fail("invalid_identity");if(ref.referenceCategory!=="PACKAGE-MANAGER")fail("invalid_identity");locator=field(ref.referenceLocator,512);}
                    if(["cpe23Type","cpe22Type"].includes(ref.referenceType)){if(ref.referenceCategory!=="SECURITY")fail("invalid_identity");cpes.push(SOFTWARE_CANDIDATES.cpe(field(ref.referenceLocator,512)));}
                }
            }else if(item.cpe!=null)cpes.push(SOFTWARE_CANDIDATES.cpe(field(item.cpe,512)));
            if(cpes.length>8)fail("resource_limit");
            const identity=locator?purl(locator):null;let v=version||identity?.version||"";
            if(identity){
                if(version&&identity.version&&version!==identity.version)fail("invalid_identity");
                const names=identity.type==="npm"?[identity.name,identity.name.split("/").at(-1)]:[identity.name,identity.name.split(":").at(-1)];
                if(identity.ecosystem&&!names.some(n=>canonical(identity.ecosystem,n)===canonical(identity.ecosystem,product)))fail("invalid_identity");
                if(group&&identity.namespace&&group!==identity.namespace)fail("invalid_identity");
            }
            // Qualified identities can encode a private registry/platform: no automatic mapping.
            const eco=identity&&!identity.qualified?identity.ecosystem:"";
            add({product,name:eco?identity.name:"",eco,version:v,group:group||identity?.namespace||"",kind:eco&&exact(eco,v)?"reported-exact":"unknown",
                format:origin,purl:locator,cpes,qualifiers:identity?.qualified??false,detail:"SBOM assertion; embedded security assessments ignored. Not verified installed software."});
        }
        let parsedFormat;
        if(mode==="sbom"){
            const data=json();
            if(Object.hasOwn(data,"bomFormat")&&Object.hasOwn(data,"spdxVersion"))fail("invalid_identity");
            if(data.bomFormat==="CycloneDX"&&["1.5","1.6"].includes(data.specVersion)){
                parsedFormat=`CycloneDX-${data.specVersion}`;
                if(!Array.isArray(data.components))fail("unsupported_format");
                const stack=[...data.components].reverse(),ids=new Set();
                while(stack.length){check();const item=stack.pop();if(!object(item))fail("invalid_identity");
                    if(item["bom-ref"]!=null){const id=field(item["bom-ref"],512);if(ids.has(id))fail("invalid_identity");ids.add(id);}
                    component(item,parsedFormat);
                    if(item.components!=null){if(!Array.isArray(item.components))fail("invalid_identity");for(let i=item.components.length-1;i>=0;i--)stack.push(item.components[i]);}
                }
                warn("Partial SBOM inventory subset: metadata.component, services, graphs and assessments are not interpreted.");
            }else if(data.spdxVersion==="SPDX-2.3"){
                parsedFormat="SPDX-2.3";if(!Array.isArray(data.packages))fail("unsupported_format");const ids=new Set();
                for(const item of data.packages){check();if(!object(item)||typeof item.SPDXID!=="string"||!/^SPDXRef-[A-Za-z0-9.-]+$/.test(item.SPDXID)||ids.has(item.SPDXID))fail("invalid_identity");ids.add(item.SPDXID);component(item,parsedFormat,true);}
                warn("Partial SBOM inventory subset: files, relationships and assessments are not interpreted.");
            }else fail("unsupported_format");
        }else if(mode==="dependency"){
            if(format==="pom"||format==="auto"&&text.trimStart().startsWith("<")){parsedFormat="pom.xml";maven();}
            else if(["package","lock"].includes(format)||format==="auto"&&text.trimStart().startsWith("{")){
                const data=json();if(format==="lock"&&!Object.hasOwn(data,"lockfileVersion")||format==="package"&&Object.hasOwn(data,"lockfileVersion"))fail("unsupported_format");
                parsedFormat=Object.hasOwn(data,"lockfileVersion")?`package-lock-${data.lockfileVersion}`:"package.json";npm(data);
            }else if(["requirements","auto"].includes(format)){parsedFormat="requirements";python(parsedFormat);}else fail("unsupported_format");
        }else{
            parsedFormat="pasted-software-text";
            if(/^(?:Nmap scan report for |PORT\s+STATE\s+SERVICE|[0-9]{1,5}\/(?:tcp|udp)\s+)/m.test(text)||/^\s*(?:<\?xml[^>]*>\s*)?<nmaprun[\s>]/.test(text)){
                const nmap=NMAP_IMPORT.parse(text,{file,clock});return {...nmap,format:"pasted-nmap-text",candidates:nmap.candidates.map(c=>({...c,source:"pasted-text"})),scope:"Pasted Nmap-shaped text; unverified observations, not verified OCR."};
            }
            if(/^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?==/m.test(text)){parsedFormat="pasted-requirements";python(parsedFormat);}
            else{
                let labelled="";for(let row of lines()){
                    check();row=row.trim();if(!row)continue;count();
                    let m=/^(?:Product|Software|Application|Name)\s*:\s*(.+)$/i.exec(row);
                    if(m){labelled=field(m[1]);continue;}
                    m=/^Version\s*:\s*([^\s]+)$/i.exec(row);
                    if(m&&labelled){add({product:labelled,version:m[1],kind:"observed-version",format:parsedFormat});labelled="";continue;}
                    if(m){ignored++;warn("A version label had no associated software name; no product was invented.");continue;}
                    if(labelled){add({product:labelled,format:parsedFormat});labelled="";}
                    m=/^(.+?)(?:\s*:\s*|\s+)(?:[vV]ersion\s+)?([0-9][A-Za-z0-9._+!~:-]*)$/.exec(row);
                    if(m)add({product:field(m[1].trim()),version:m[2],kind:"observed-version",format:parsedFormat});
                    else if(/^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,255}$/.test(row))add({product:row,format:parsedFormat});
                    else {ignored++;warn("Some ambiguous plain-text lines were ignored; no missing identity/version was invented.");}
                }if(labelled)add({product:labelled,format:parsedFormat});
            }
        }
        check();return {format:parsedFormat,candidates,records,ignored,duplicates,hosts:0,ports:0,host_info:[],partial:warnings.length>0,warnings,
            scope:"Source assertions/declarations only; installation, identity and applicability remain unverified. No external lookup occurred."};
    }
    async function readFile(file,mode){
        if(!file||typeof file.name!=="string"||!Number.isInteger(file.size)||file.size<1||file.size>LIMITS.file||typeof file.arrayBuffer!=="function")fail("unsupported_file");
        let format="auto";
        if(mode==="dependency"){
            if(file.name==="package-lock.json")format="lock";else if(file.name==="package.json")format="package";else if(file.name==="pom.xml")format="pom";
            else if(/^requirements(?:[-_.][A-Za-z0-9_-]+)?\.txt$/i.test(file.name)||/^pip-freeze\.txt$/i.test(file.name))format="requirements";else fail("unsupported_file");
        }else if(mode!=="sbom"||!/\.json$/i.test(file.name))fail("unsupported_file");
        const bytes=await file.arrayBuffer();if(bytes.byteLength>LIMITS.file||bytes.byteLength!==file.size)fail("resource_limit");
        let text;try{text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);}catch{fail("invalid_encoding");}
        return parse(text,{mode,format,file:true});
    }
    return {LIMITS,parse,readFile,purl,exact};
})();
