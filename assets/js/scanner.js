"use strict";
// Interactive research only. No dashboard, persistence, AI or collector inputs.
const SCANNER = (() => {
    const CVE = /^CVE-[0-9]{4}-[0-9]{4,19}$/;
    const GHSA = /^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/;
    const PAGE_SIZE = 10, MAX_PAGES = 3, MAX_BYTES = 1048576;
    const PACKAGES = {
        npm: /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/,
        pip: /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/,
        maven: /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/
    };
    let inputSerial = 0;
    class LookupError extends Error {
        constructor(code) { super(code); this.code = code; }
    }
    const fail = () => { throw new LookupError("invalid_response"); };
    const object = v => v !== null && typeof v === "object" && !Array.isArray(v);
    function text(v, max, empty = false) {
        return typeof v === "string" && v.length <= max && (empty || v.trim().length > 0) &&
            !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(v);
    }
    function inputText(v, max, empty = false) {
        if (!text(v, max, empty) || v !== v.trim() || /[\r\n\t]/.test(v)) throw new LookupError("invalid_input");
        return v;
    }
    function softwareInput(raw) {
        if (!object(raw) || !Object.hasOwn(PACKAGES, raw.ecosystem)) throw new LookupError("invalid_input");
        const name = inputText(raw.package_name, 214), version = inputText(raw.version, 128);
        if (!PACKAGES[raw.ecosystem].test(name) || !/^[A-Za-z0-9][A-Za-z0-9._+~:!/-]*$/.test(version)) throw new LookupError("invalid_input");
        const vendor = inputText(raw.vendor ?? "", 100, true);
        const source = raw.source ?? "manual";
        if (!["manual", "nmap", "ocr", "user-corrected", "pasted-text", "dependency", "sbom"].includes(source) || typeof raw.confirmed !== "boolean" || raw.cpe != null) throw new LookupError("invalid_input");
        const original = raw.original_text ?? [vendor, name, version].filter(Boolean).join(" ");
        if (!text(original, 1024)) throw new LookupError("invalid_input");
        if (raw.candidate_id != null && (typeof raw.candidate_id !== "string" || !/^candidate-[1-9][0-9]{0,8}$/.test(raw.candidate_id))) throw new LookupError("invalid_input");
        return Object.freeze({schema_version: 1, id: raw.candidate_id ?? `input-${++inputSerial}`, vendor, product: name,
            package_name: name, ecosystem: raw.ecosystem, version, source, original_text: original,
            confidence: raw.confirmed ? "user-confirmed" : "unverified", user_confirmed: raw.confirmed, cpe: null});
    }
    function query(raw) {
        if (!object(raw) || raw.confirmed !== true || typeof raw.include_epss !== "boolean") throw new LookupError("invalid_input");
        if (raw.mode === "cve") {
            if (!CVE.test(inputText(raw.cve_id, 32))) throw new LookupError("invalid_input");
            return {mode: "cve", cve_id: raw.cve_id, software: null, include_epss: raw.include_epss};
        }
        if (raw.mode !== "package") throw new LookupError("invalid_input");
        return {mode: "package", software: softwareInput(raw), cve_id: null, include_epss: raw.include_epss};
    }
    const canonicalName = (ecosystem, name) => ecosystem === "pip" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name;
    const samePackage = (a, b) => a.ecosystem === b.ecosystem && canonicalName(a.ecosystem, a.name) === canonicalName(b.ecosystem, b.package_name);
    function stableVersion(v) {
        return typeof v === "string" && /^(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})$/.test(v) ? v.split(".").map(Number) : null;
    }
    function compare(a, b) {
        for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
        return 0;
    }
    function rangeMatch(version, range) {
        const v = stableVersion(version);
        if (!v || !text(range, 1000)) return null;
        const alternatives = range.split("||");
        if (alternatives.length > 4) return null;
        const results = [];
        for (const alternative of alternatives) {
            const clauses = alternative.trim().split(",");
            if (clauses.length > 4) return null;
            let matches = true, lower = null, upper = null;
            for (const clause of clauses) {
                const m = /^(>=|<=|>|<|=)?\s*((?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8}))$/.exec(clause.trim());
                if (!m) return null; // Never ignore unsupported parts of a range.
                const bound = stableVersion(m[2]), operator = m[1] || "=";
                const c = compare(v, bound);
                if ([">",">=","="].includes(operator)) {
                    const inclusive = operator !== ">", order = lower ? compare(bound,lower.value) : 1;
                    if (order > 0 || order === 0 && !inclusive) lower = {value:bound,inclusive};
                }
                if (["<","<=","="].includes(operator)) {
                    const inclusive = operator !== "<", order = upper ? compare(bound,upper.value) : -1;
                    if (order < 0 || order === 0 && !inclusive) upper = {value:bound,inclusive};
                }
                matches = matches && ({">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "=": c === 0})[m[1] || "="];
            }
            if (lower && upper && (compare(lower.value,upper.value) > 0 || compare(lower.value,upper.value) === 0 && (!lower.inclusive || !upper.inclusive))) return null;
            results.push(matches);
        }
        return results.some(Boolean);
    }
    function assess(software, packages, conditionsResolved = true) {
        if (!software || !conditionsResolved) return {status: "unknown", rationale: "Software identity or configuration conditions have not been resolved."};
        const matching = packages.filter(p => samePackage(p, software));
        if (!matching.length) return {status: "potential", rationale: "No exact ecosystem/package identity association was established."};
        if (software.ecosystem !== "npm") return {status: "unknown", rationale: "Provider returned this package/version; this ecosystem's range rules are not evaluated locally."};
        const matches = matching.map(p => rangeMatch(software.version, p.affected_range));
        if (matches.some(m => m === null)) return {status: "unknown", rationale: "At least one source range or input version uses unsupported syntax; no definitive comparison."};
        return matches.some(Boolean) ? {status: "affected_version", rationale: "Exact package and version match a supported source range. Asset applicability, patches and configuration are unverified."} :
            {status: "outside_range", rationale: "Version is outside these complete supported source ranges only; this does not establish asset safety."};
    }
    function timestamp(value, now) {
        if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value) || !Number.isFinite(Date.parse(value)) || Date.parse(value) > now || new Date(value).toISOString().slice(0,10) !== value.slice(0,10)) fail();
        return value;
    }
    function advisory(raw, q, now) {
        if (!object(raw) || typeof raw.ghsa_id !== "string" || raw.ghsa_id !== raw.ghsa_id.trim() || !GHSA.test(raw.ghsa_id) || raw.type !== "reviewed" || raw.withdrawn_at !== null ||
            raw.html_url !== `https://github.com/advisories/${raw.ghsa_id}` || raw.cve_id !== null && (typeof raw.cve_id !== "string" || raw.cve_id !== raw.cve_id.trim() || !CVE.test(raw.cve_id)) ||
            !text(raw.summary, 500) || !text(raw.description, 65536, true) || !Array.isArray(raw.vulnerabilities) || raw.vulnerabilities.length > 40) fail();
        if (q.mode === "cve" && raw.cve_id !== q.cve_id) fail();
        const published = timestamp(raw.published_at, now), modified = timestamp(raw.updated_at, now);
        timestamp(raw.github_reviewed_at, now);
        if (Date.parse(published) > Date.parse(modified)) fail();
        const packages = raw.vulnerabilities.map(p => {
            if (!object(p) || !object(p.package) || !text(p.package.ecosystem, 30) || !text(p.package.name, 255) ||
                p.vulnerable_version_range !== null && !text(p.vulnerable_version_range, 1000) ||
                p.first_patched_version !== null && !text(p.first_patched_version, 128)) fail();
            return {ecosystem: p.package.ecosystem, name: p.package.name, affected_range: p.vulnerable_version_range, fixed_version: p.first_patched_version};
        });
        if (q.mode === "package" && !packages.some(p => samePackage(p, q.software))) fail();
        let cvss = null, cvss_version = null;
        if (raw.cvss != null) {
            if (!object(raw.cvss)) fail();
            if (raw.cvss.score !== null) {
                if (typeof raw.cvss.score !== "number" || !Number.isFinite(raw.cvss.score) || raw.cvss.score < 0 || raw.cvss.score > 10 ||
                    typeof raw.cvss.vector_string !== "string" || raw.cvss.vector_string.length > 256 || !/^CVSS:(3\.0|3\.1|4\.0)\//.test(raw.cvss.vector_string)) fail();
                cvss = raw.cvss.score; cvss_version = raw.cvss.vector_string.split(":")[1].split("/")[0];
            }
        }
        return {cve_id: raw.cve_id, provider_id: raw.ghsa_id, title: raw.summary, description: raw.description.slice(0, 4000),
            description_truncated: raw.description.length > 4000, published, modified, cvss, cvss_version, epss: null, percentile: null, kev: null,
            researched_package: q.software ? {ecosystem:q.software.ecosystem, package_name:q.software.package_name, version:q.software.version} : null,
            packages, applicability: assess(q.software, packages), provenance: {provider: "GitHub Advisory Database", url: raw.html_url,
                license: "CC-BY-4.0", normalized: true, retrieved_at: new Date(now).toISOString()}, epss_provenance: null};
    }
    function boundedShape(value) {
        const stack = [[value, 0]]; let nodes = 0;
        while (stack.length) {
            const [item, depth] = stack.pop();
            if (++nodes > 20000 || depth > 16) fail();
            if (object(item) || Array.isArray(item)) {
                const values = Object.values(item);
                if (values.length > (Array.isArray(item) ? 1000 : 256)) fail();
                for (const child of values) stack.push([child, depth + 1]);
            }
        }
        return value;
    }
    function parseJSON(raw) {
        // Preflight syntax/duplicate decoded keys before JSON.parse allocates the
        // result. Reject ambiguous authority fields, excessive depth and arrays.
        if (typeof raw !== "string" || raw.length > MAX_BYTES) fail();
        let at = 0, nodes = 0;
        const whitespace = () => {while (/[\x20\t\r\n]/.test(raw[at] ?? "x")) at++;};
        function string() {
            const start = at++;
            while (at < raw.length) {
                if (raw[at] === "\\") {at += 2; continue;}
                if (raw[at++] === '"') {
                    const decoded = JSON.parse(raw.slice(start,at));
                    if (decoded.length > 65536) fail(); return decoded;
                }
            }
            fail();
        }
        function value(depth) {
            if (++nodes > 20000 || depth > 16) fail(); whitespace();
            if (raw[at] === '"') {string(); return;}
            if (raw[at] === "{" || raw[at] === "[") {
                const isObject = raw[at++] === "{", end = isObject ? "}" : "]", keys = new Set(); let size = 0;
                whitespace(); if (raw[at] === end) {at++; return;}
                while (at < raw.length) {
                    if (++size > (isObject ? 256 : 1000)) fail(); whitespace();
                    if (isObject) {
                        if (raw[at] !== '"') fail(); const key = string();
                        if (keys.has(key)) fail(); keys.add(key); whitespace(); if (raw[at++] !== ":") fail();
                    }
                    value(depth+1); whitespace();
                    if (raw[at] === end) {at++; return;}
                    if (raw[at++] !== ",") fail();
                }
                fail();
            }
            const token = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(raw.slice(at));
            if (!token || typeof JSON.parse(token[0]) === "number" && !Number.isFinite(JSON.parse(token[0]))) fail();
            at += token[0].length;
        }
        value(0); whitespace(); if (at !== raw.length) fail();
        return boundedShape(JSON.parse(raw));
    }
    function urlFor(q, cursor = null) {
        const u = new URL("https://api.github.com/advisories");
        u.searchParams.set("type", "reviewed"); u.searchParams.set("is_withdrawn", "false"); u.searchParams.set("per_page", String(PAGE_SIZE));
        if (q.mode === "cve") u.searchParams.set("cve_id", q.cve_id);
        else {u.searchParams.set("ecosystem", q.software.ecosystem); u.searchParams.set("affects", `${canonicalName(q.software.ecosystem,q.software.package_name)}@${q.software.version}`);}
        if (cursor) u.searchParams.set("after", cursor);
        return u.href;
    }
    function nextCursor(header, q) {
        if (header === null || header === "") return null;
        if (typeof header !== "string" || header.length > 8192) fail();
        const parts = header.split(",");
        if (parts.length > 4 || parts.some(p => !/^\s*<[^<>]+>;\s*rel="(?:first|prev|next|last)"\s*$/.test(p))) fail();
        const next = parts.filter(p => /;\s*rel="next"\s*$/.test(p));
        if (!next.length) return null;
        if (next.length !== 1) fail();
        const match = /^\s*<([^<>]+)>;\s*rel="next"\s*$/.exec(next[0]);
        if (!match) fail();
        const candidate = new URL(match[1]), expected = new URL(urlFor(q));
        const cursor = candidate.searchParams.get("after");
        if (candidate.origin !== expected.origin || candidate.pathname !== expected.pathname || candidate.username || candidate.password || candidate.hash ||
            candidate.searchParams.getAll("after").length !== 1 || !cursor || !/^[A-Za-z0-9_+/=-]{1,512}$/.test(cursor)) fail();
        candidate.searchParams.delete("after");
        if ([...candidate.searchParams].length !== [...expected.searchParams].length || [...expected.searchParams].some(([k,v]) => candidate.searchParams.getAll(k).length !== 1 || candidate.searchParams.get(k) !== v)) fail();
        return cursor;
    }
    function epssData(raw, ids, now) {
        if (!object(raw) || raw.status !== "OK" || !Array.isArray(raw.data) || raw.data.length > ids.length || !Number.isInteger(raw.total) || raw.total !== raw.data.length) fail();
        const seen = new Set(), map = new Map();
        for (const row of raw.data) {
            if (!object(row) || !ids.includes(row.cve) || seen.has(row.cve) || !/^\d{4}-\d{2}-\d{2}$/.test(row.date)) fail();
            const date = Date.parse(row.date + "T00:00:00Z");
            if (!Number.isFinite(date) || new Date(date).toISOString().slice(0,10) !== row.date || date > now || now-date > 72*3600000) fail();
            const score = v => typeof v === "string" && /^(?:0(?:\.\d{1,12})?|1(?:\.0{1,12})?)$/.test(v) ? Number(v) : fail();
            seen.add(row.cve); map.set(row.cve, {epss: score(row.epss), percentile: score(row.percentile), date: row.date});
        }
        return map;
    }
    class Client {
        constructor(transport = (...args) => fetch(...args), clock = () => Date.now()) {
            this.transport = transport; this.clock = clock; this.serial = 0; this.controller = null; this.nextAllowed = 0;
        }
        cancel() {this.serial++; this.controller?.abort(); this.controller = null;}
        async read(url, signal, github) {
            const destination = new URL(url);
            if (destination.username || destination.password || destination.hash || url.length > 2048 ||
                (github ? destination.origin !== "https://api.github.com" || destination.pathname !== "/advisories" :
                    destination.origin !== "https://api.first.org" || destination.pathname !== "/data/v1/epss")) fail();
            const controller = new AbortController(), abort = () => controller.abort();
            signal.addEventListener("abort", abort, {once:true});
            const timer = setTimeout(abort, 10000); let reader;
            try {
                if (signal.aborted) throw new LookupError("cancelled");
                const headers = {Accept: "application/json"};
                if (github) headers["X-GitHub-Api-Version"] = "2022-11-28";
                const r = await this.transport(url, {method:"GET", headers, signal:controller.signal, credentials:"omit", cache:"no-store", redirect:"error", referrerPolicy:"no-referrer", mode:"cors"});
                if (r.status === 429 || r.status === 403 && r.headers.get("x-ratelimit-remaining") === "0") {
                    const reset = Number(r.headers.get("x-ratelimit-reset")), retry = Number(r.headers.get("retry-after"));
                    this.nextAllowed = Math.max(this.nextAllowed, this.clock()+60000,
                        Number.isFinite(reset) ? Math.min(reset*1000, this.clock()+3600000) : 0,
                        Number.isFinite(retry) ? this.clock()+Math.min(Math.max(0,retry),3600)*1000 : 0);
                    throw new LookupError("rate_limited");
                }
                if (!r.ok) throw new LookupError("unavailable");
                if (!/^application\/json(?:\s*;|$)/i.test(r.headers.get("content-type") ?? "") || !r.body?.getReader) fail();
                const declared = r.headers.get("content-length");
                if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > MAX_BYTES)) fail();
                reader = r.body.getReader(); const chunks = []; let size = 0;
                while (true) {
                    const {done, value} = await reader.read();
                    if (signal.aborted) throw new LookupError("cancelled");
                    if (controller.signal.aborted) throw new LookupError("unavailable");
                    if (done) break;
                    size += value.byteLength; if (size > MAX_BYTES) fail(); chunks.push(value);
                }
                const bytes = new Uint8Array(size); let offset = 0;
                for (const chunk of chunks) {bytes.set(chunk,offset); offset += chunk.byteLength;}
                let json;
                try {json = parseJSON(new TextDecoder("utf-8", {fatal:true}).decode(bytes));} catch {fail();}
                return {json, link:r.headers.get("link")};
            } finally {
                clearTimeout(timer); signal.removeEventListener("abort", abort);
                if (reader) void reader.cancel().catch(() => {});
                controller.abort();
            }
        }
        async lookup(raw, {maxPages = MAX_PAGES} = {}) {
            if (!Number.isInteger(maxPages) || maxPages < 1 || maxPages > MAX_PAGES) throw new LookupError("invalid_input");
            const q = query(raw);
            if (this.clock() < this.nextAllowed) throw new LookupError("rate_limited");
            this.cancel(); const serial = this.serial, controller = new AbortController(); this.controller = controller;
            this.nextAllowed = this.clock()+30000;
            const timer = setTimeout(() => controller.abort(),30000);
            const records = [], seen = new Set(), cursors = new Set(); let cursor = null, partial = false, issue = null;
            try {
                for (let page = 0; page < maxPages; page++) {
                    try {
                        const response = await this.read(urlFor(q,cursor),controller.signal,true);
                        if (!Array.isArray(response.json) || response.json.length > PAGE_SIZE) fail();
                        const normalized = response.json.map(r => advisory(r,q,this.clock()));
                        for (const record of normalized) {if (seen.has(record.provider_id)) fail(); seen.add(record.provider_id);}
                        records.push(...normalized);
                        cursor = nextCursor(response.link,q);
                        if (!cursor) break;
                        if (cursors.has(cursor)) fail(); cursors.add(cursor);
                        if (page === maxPages-1) {partial = true; issue = "result_limit";}
                    } catch (error) {
                        if (controller.signal.aborted || serial !== this.serial) throw error;
                        if (!records.length) throw error;
                        partial = true; issue = error.code ?? "unavailable"; break;
                    }
                }
                let enrichment = q.include_epss ? "no_cve_ids" : "not_requested";
                if (q.include_epss) {
                    const ids = [...new Set(records.map(r => r.cve_id).filter(Boolean))];
                    if (ids.length) try {
                        const url = new URL("https://api.first.org/data/v1/epss"); url.searchParams.set("cve",ids.join(",")); url.searchParams.set("limit",String(ids.length));
                        const {json} = await this.read(url.href,controller.signal,false), map = epssData(json,ids,this.clock());
                        for (const record of records) if (map.has(record.cve_id)) {
                            const score = map.get(record.cve_id); record.epss = score.epss; record.percentile = score.percentile;
                            record.epss_provenance = {provider:"FIRST EPSS", date:score.date, retrieved_at:new Date(this.clock()).toISOString()};
                        }
                        enrichment = map.size === ids.length ? "available" : "partial";
                    } catch (error) {
                        if (controller.signal.aborted || serial !== this.serial) throw error;
                        enrichment = error.code ?? "unavailable";
                    }
                }
                if (controller.signal.aborted || serial !== this.serial) throw new LookupError("cancelled");
                return {records, partial, issue, enrichment, result_limit:maxPages*PAGE_SIZE, retrieved_at:new Date(this.clock()).toISOString(),
                    coverage:`GitHub-reviewed, non-withdrawn advisories only; at most ${maxPages*PAGE_SIZE} records. No matches do not establish absence of vulnerabilities.`};
            } catch (error) {
                if (serial !== this.serial) throw new LookupError("cancelled");
                if (controller.signal.aborted) throw new LookupError("unavailable");
                throw error instanceof LookupError ? error : new LookupError("unavailable");
            } finally {clearTimeout(timer); if (serial === this.serial) this.controller = null; controller.abort();}
        }
    }
    return {softwareInput, query, rangeMatch, assess, samePackage, advisory, nextCursor, epssData, parseJSON, urlFor, Client, LookupError};
})();
