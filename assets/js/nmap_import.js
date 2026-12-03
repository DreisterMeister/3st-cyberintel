"use strict";
// Restricted local data parser: no DOM/XML engine, DTD, XSL, network or scans.
const NMAP_IMPORT = (() => {
    const LIMITS=Object.freeze({file:2097152,paste:262144,hosts:100,ports:2000,candidates:100,nodes:20000,depth:32,ms:2000});
    class ImportError extends Error {constructor(code){super(code);this.code=code;}}
    const fail=code=>{throw new ImportError(code);};
    const clean=(value,max)=>{
        if(typeof value!=="string" || value.length>max || /[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(value)) fail("invalid_field");
        return value;
    };
    function entities(raw) {
        if(/&(?!amp;|lt;|gt;|quot;|apos;|#[0-9]{1,7};|#x[0-9a-fA-F]{1,6};)/.test(raw)) fail("unsafe_xml");
        return raw.replace(/&(amp|lt|gt|quot|apos|#[0-9]{1,7}|#x[0-9a-fA-F]{1,6});/g,(_,key)=>{
            const basic={amp:"&",lt:"<",gt:">",quot:'"',apos:"'"};
            if(Object.hasOwn(basic,key)) return basic[key];
            const n=key[1]==="x"?parseInt(key.slice(2),16):Number(key.slice(1));
            if(n>0x10ffff || n>=0xd800&&n<=0xdfff || (n&0xffff)>=0xfffe || n<32&&![9,10,13].includes(n)) fail("unsafe_xml");
            return String.fromCodePoint(n);
        });
    }
    function attributes(raw, maven = false) {
        const attrs=Object.create(null);let at=0,count=0;
        const re=maven?/\s+([A-Za-z][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/y:/\s+([A-Za-z][A-Za-z0-9_.-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/y;
        while(at<raw.length) {
            if(/^\s*$/.test(raw.slice(at))) break;
            re.lastIndex=at;const m=re.exec(raw);
            if(!m || ++count>32 || Object.hasOwn(attrs,m[1])) fail("malformed_xml");
            const value=entities(m[2]??m[3]);if(value.length>65536) fail("resource_limit");
            attrs[m[1]]=value;at=re.lastIndex;
        }
        return attrs;
    }
    function xmlTree(text,check,maven=false) {
        const stack=[],roots=[];let at=0,nodes=0,doctype=false,declaration=false,stylesheet=false;
        const retained=new Set(["nmaprun","host","address","hostname","port","state","service"]);
        function count(){if(++nodes>LIMITS.nodes) fail("resource_limit");check();}
        while(at<text.length) {
            check();
            if(text[at]!=="<") {
                count();
                let end=text.indexOf("<",at);if(end<0)end=text.length;
                const data=entities(text.slice(at,end));
                if(data.includes("]]>"))fail("malformed_xml");
                if(!stack.length&&data.trim()) fail("malformed_xml");
                if(stack.length&&(maven||stack.at(-1).name==="cpe")) {stack.at(-1).text+=data;if(stack.at(-1).text.length>(maven?65536:512))fail("resource_limit");}
                at=end;continue;
            }
            count();
            if(text.startsWith("<!--",at)) {
                const end=text.indexOf("-->",at+4);if(end<0 || text.slice(at+4,end).includes("--")) fail("malformed_xml");at=end+3;continue;
            }
            if(text.startsWith("<?",at)) {
                const end=text.indexOf("?>",at+2);if(end<0 || stack.length || roots.length)fail("unsafe_xml");
                const pi=text.slice(at+2,end),match=/^([a-z-]+)([\s\S]*)$/.exec(pi);if(!match)fail("unsafe_xml");
                const a=attributes(match[2]);
                if(match[1]==="xml") {
                    if(declaration || at!==0 || a.version!=="1.0" || a.encoding&&!/^utf-8$/i.test(a.encoding) ||
                        Object.keys(a).some(k=>!["version","encoding","standalone"].includes(k)) || a.standalone&&!['yes','no'].includes(a.standalone)) fail("unsafe_xml");declaration=true;
                } else if(match[1]==="xml-stylesheet"&&!maven) {
                    if(stylesheet || a.type!=="text/xsl" || typeof a.href!=="string" || a.href.length>512 || Object.keys(a).some(k=>!["type","href"].includes(k))) fail("unsafe_xml");
                    let safe=a.href==="nmap.xsl";
                    try {const u=new URL(a.href);safe=safe||u.protocol==="file:"&&!u.host&&u.pathname.endsWith("/nmap.xsl")&&!u.search&&!u.hash || u.origin==="https://nmap.org"&&["/svn/docs/nmap.xsl","/data/nmap.xsl"].includes(u.pathname)&&!u.search&&!u.hash&&!u.username&&!u.password;}catch{}
                    if(!safe)fail("unsafe_xml");stylesheet=true;
                } else fail("unsafe_xml");
                at=end+2;continue;
            }
            if(text.startsWith("<!DOCTYPE",at)) {
                if(maven)fail("unsafe_xml");
                const match=/^<!DOCTYPE\s+nmaprun\s*>/.exec(text.slice(at));
                if(!match || doctype || stack.length || roots.length) fail("unsafe_xml");doctype=true;at+=match[0].length;continue;
            }
            if(text.startsWith("<!",at)) fail("unsafe_xml");
            let end=at+1,quote=null;
            for(;end<text.length;end++) {const c=text[end];if(quote){if(c===quote)quote=null;}else if(c==='"'||c==="'")quote=c;else if(c===">")break;}
            if(end>=text.length) fail("malformed_xml");
            const tag=text.slice(at+1,end);at=end+1;
            if(tag.startsWith("/")) {
                const m=/^\/([A-Za-z][A-Za-z0-9_.-]*)\s*$/.exec(tag);
                if(!m || !stack.length || stack.at(-1).name!==m[1])fail("malformed_xml");stack.pop();continue;
            }
            const m=/^([A-Za-z][A-Za-z0-9_.-]*)([\s\S]*?)(\/?)$/.exec(tag);if(!m)fail("malformed_xml");
            const a=attributes(m[2],maven);
            if(maven) {
                for(const key of Object.keys(a)) {
                    if(key==="xmlns"||key.includes(":")) {
                        if(stack.length||roots.length||m[1]!=="project" ||
                            !(key==="xmlns"&&a[key]==="http://maven.apache.org/POM/4.0.0" ||
                              key==="xmlns:xsi"&&a[key]==="http://www.w3.org/2001/XMLSchema-instance" ||
                              key==="xsi:schemaLocation"&&a["xmlns:xsi"]==="http://www.w3.org/2001/XMLSchema-instance"))fail("unsafe_xml");
                    }
                }
            } else if(Object.hasOwn(a,"xmlns"))fail("unsafe_xml");
            if(stack.length+1>LIMITS.depth)fail("resource_limit");
            const node={name:m[1],attrs:maven||retained.has(m[1])?a:{},children:[],text:""};
            if(stack.length)stack.at(-1).children.push(node);else roots.push(node);
            if(!m[3]){stack.push(node);if(stack.length>LIMITS.depth)fail("resource_limit");}
        }
        if(stack.length || roots.length!==1 || roots[0].name!==(maven?"project":"nmaprun") || !maven&&roots[0].attrs.scanner&&roots[0].attrs.scanner!=="nmap")fail("malformed_xml");
        return {root:roots[0],nodes};
    }
    const children=(node,name)=>node.children.filter(c=>c.name===name);
    function versionBanner(banner) {
        const prefixes=["Apache Tomcat/Coyote JSP engine","Microsoft HTTPAPI httpd","Microsoft IIS httpd","PostgreSQL DB","Apache httpd","OpenSSH","nginx","MySQL","Samba smbd","vsftpd","ProFTPD","ISC BIND"];
        const product=prefixes.find(p=>banner===p||banner.startsWith(p+" "));
        if(!product)return {product:"",version:"",extra:"",banner};
        const rest=banner.slice(product.length).trim(),m=/^([0-9][^\s]*)(?:\s+(.*))?$/.exec(rest);
        return {product,version:m?m[1]:"",extra:m?m[2]??"":rest,banner};
    }
    function parse(text,{file=false,clock=()=>Date.now()}={}) {
        if(typeof text!=="string" || text.length>(file?LIMITS.file:LIMITS.paste))fail("resource_limit");
        if(new TextEncoder().encode(text).byteLength>(file?LIMITS.file:LIMITS.paste))fail("resource_limit");
        text=text.replace(/^\uFEFF/,"");if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text))fail("invalid_input");
        const start=clock(),check=()=>{if(clock()-start>LIMITS.ms)fail("parse_timeout");};
        const hosts=[],ports=[],warnings=[],hostInfo=[];let nodes=0,ignored=0;
        const warn=message=>{if(!warnings.includes(message))warnings.push(message);};
        function host(label){if(hosts.length>=LIMITS.hosts)fail("resource_limit");const h={label:clean(label,255)};hosts.push(h);return h;}
        function port(h,p){if(ports.length>=LIMITS.ports)fail("resource_limit");if(!Number.isInteger(p.port)||p.port<0||p.port>65535)fail("invalid_field");ports.push({...p,host:h.label});}
        const xml=text.trimStart().startsWith("<");
        if(xml) {
            const tree=xmlTree(text,check);nodes=tree.nodes;
            for(const h of children(tree.root,"host")) {
                check();const addresses=children(h,"address").filter(a=>["ipv4","ipv6"].includes(a.attrs.addrtype));
                const names=children(h,"hostnames").flatMap(n=>children(n,"hostname"));
                const label=addresses[0]?.attrs.addr??names[0]?.attrs.name??"Host unavailable",local=host(label);
                for(const group of children(h,"ports"))for(const p of children(group,"port")) {
                    check();if(!/^[0-9]{1,5}$/.test(p.attrs.portid??""))fail("invalid_field");
                    const states=children(p,"state"),services=children(p,"service");
                    if(states.length>1 || services.length>1)fail("malformed_xml");
                    const s=services[0],a=s?.attrs??{},protocol=clean(p.attrs.protocol??"",8);
                    const cpes=[];for(const c of s?children(s,"cpe"):[])try{const value=SOFTWARE_CANDIDATES.cpe(c.text.trim());if(!value||c.children.length)throw Error();cpes.push(value);}catch{warn("Some explicit CPE values were invalid and were not retained.");}
                    port(local,{port:Number(p.attrs.portid),protocol,state:clean(states[0]?.attrs.state??"unknown",20),service:clean(a.name??"",64),
                        product:clean(a.product??"",256),version:clean(a.version??"",128),extra:clean(a.extrainfo??"",512),banner:"",cpes});
                }
            }
            const scripts=(node)=>{let count=node.name==="script"?1:0;for(const child of node.children)count+=scripts(child);return count;};ignored=scripts(tree.root);
        } else {
            const lines=text.split(/\r?\n/);if(lines.length>20000)fail("resource_limit");let current=null,previous=null;
            for(const line of lines) {
                check();if(line.length>8192)fail("resource_limit");
                const boundary=/^Nmap scan report for (.+)$/.exec(line);
                if(boundary){current=host(boundary[1]);previous=null;continue;}
                const row=/^([0-9]{1,5})\/(tcp|udp|sctp|ip)\s+([a-z|]+)\s+(\S+)(?:\s+(.*))?$/.exec(line);
                if(row){if(!current){current=host("Host unavailable");warn("Host boundary was missing; local host identity is unknown.");}const banner=clean(row[5]??"",1024);
                    const p={port:Number(row[1]),protocol:row[2],state:clean(row[3],20),service:clean(row[4],64),...versionBanner(banner),cpes:[]};
                    if(banner&&!p.product)warn("Some VERSION columns were ambiguous; raw banners were retained with unknown product/version.");
                    port(current,p);previous=ports.at(-1);continue;}
                const explicit=/^\s*CPE:\s*(cpe:[^\s]+)\s*$/.exec(line);
                if(explicit&&previous){try{previous.cpes.push(SOFTWARE_CANDIDATES.cpe(explicit[1]));}catch{warn("Some explicit CPE values were invalid and were not retained.");}continue;}
                if(line.startsWith("Service Info:")){if(hostInfo.length>=100)fail("resource_limit");hostInfo.push({host:current?.label??"Host unavailable",text:clean(line.slice(13).trim(),512)});}
                if(/^\s*[0-9]+\//.test(line))warn("Some port-like text records were unsupported or malformed and were skipped.");
                if(/^\|/.test(line))ignored++;
                previous=null;
            }
            if(!hosts.length&&!ports.length)fail("unsupported_format");
        }
        const candidates=[];
        for(const p of ports) {
            check();if(!["tcp","udp"].includes(p.protocol)){warn("Non-TCP/UDP records were counted but not imported.");continue;}
            if(!["open","open|filtered"].includes(p.state)&&!p.product&&!p.version&&!p.cpes.length){ignored++;continue;}
            if(candidates.length>=LIMITS.candidates)fail("resource_limit");
            candidates.push(SOFTWARE_CANDIDATES.create(p,"nmap",p));
        }
        return {format:xml?"xml":"normal-text",candidates,hosts:hosts.length,ports:ports.length,nodes,ignored,host_info:hostInfo,
            partial:warnings.length>0,warnings,scope:"Only supported service evidence was imported; banners/CPE syntax do not verify software identity or applicability."};
    }
    async function readFile(file) {
        if(!file || !Number.isInteger(file.size) || file.size<1 || file.size>LIMITS.file || typeof file.arrayBuffer!=="function" || typeof file.name!=="string" || !/\.(?:txt|nmap|xml)$/i.test(file.name))fail("unsupported_file");
        const bytes=await file.arrayBuffer();if(bytes.byteLength>LIMITS.file)fail("resource_limit");
        let text;try{text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);}catch{fail("invalid_encoding");}
        if(/\.xml$/i.test(file.name)&&!text.trimStart().startsWith("<"))fail("unsupported_format");
        return parse(text,{file:true});
    }
    return {LIMITS,parse,readFile,ImportError,parseDependencyXML:(text,check)=>xmlTree(text,check,true)};
})();
