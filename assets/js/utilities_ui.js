"use strict";
// Transient local views; presentation never changes recognition/crypto authority.
const UTILITY_UI = (() => {
    let cleanup = null, checksumBusy = false;
    const FIXED = new Set(["MD4","MD5","NTLM","SHA-1","RIPEMD-160","SHA-224","SHA3-224","SHA-256","SHA3-256","SHA-384","SHA3-384","SHA-512","SHA3-512"]);
    const legacy = name => /MD4|MD5|NTLM|SHA-1|sha1|DES crypt/.test(name);
    function dispose() { cleanup?.(); cleanup = null; }
    function erase(node) {
        for (const child of Array.from(node.children)) erase(child);
        if ("value" in node) node.value = "";
        node.textContent = "";
        node.replaceChildren();
    }
    function metrics(entries) {
        const list = el("dl", "", "utility-metrics");
        for (const [label, value] of entries) list.append(el("dt", label), el("dd", String(value)));
        return list;
    }
    function section(title) {
        const card = el("section", "", "utility-result-card");
        card.append(el("h4", title));
        return card;
    }
    function hashView(data) {
        const raw = data.matches.length > 0 && data.characters <= 128 &&
            data.representation === "Hexadecimal characters" && data.characters % 2 === 0;
        const sizes = [["Input characters (trimmed)", data.characters], ["Input UTF-8 bytes (trimmed)", data.bytes],
            ["Detected representation", data.representation], ["Possible matches", data.matches.length]];
        if (raw) sizes.push(["Decoded digest bytes", data.characters / 2], ["Digest bit length", data.characters * 4]);
        const groups = [
            ["Recognised structured formats", data.matches.filter(m => m.label === "Recognised structured format")],
            ["Other compatible structured formats", data.matches.filter(m => m.label !== "Recognised structured format" && !FIXED.has(m.name) && !/^BLAKE2[bs]$/.test(m.name))],
            ["Common fixed-length matches", data.matches.filter(m => FIXED.has(m.name))],
            ["Other compatible variable-length formats", data.matches.filter(m => /^BLAKE2[bs]$/.test(m.name))]
        ];
        return {raw, sizes, groups};
    }
    function render(content, kind) {
        dispose();
        const area = panel(({hash:"Hash Analyzer",checksum:"Checksum Calculator",encoding:"Encoder / Decoder",jwt:"JWT Decoder"})[kind]);
        area.classList.add("utility-panel"); content.append(area);
        area.append(el("p", "Local browser processing only. Nothing entered here is sent to a provider or AI. Reset or leaving this tool releases local references; secure memory erasure is not guaranteed.", "muted"));
        if (typeof TextEncoder !== "function" || typeof TextDecoder !== "function" || typeof LOCAL_TOOLS === "undefined") {
            area.append(el("p", "This browser lacks required local encoding support.", "warning")); return;
        }
        let serial = 0, disposed = false, file = null, resultAlgorithm = null, checksumMeta = null, readable = "";
        const controls = [];
        function field(name, label, tag = "textarea", options = null) {
            const wrapper = el("label", label), control = el(tag);
            control.id = `utility-${name}`; control.name = name;
            wrapper.setAttribute("for", control.id); control.autocomplete = "off"; control.spellcheck = false;
            control.setAttribute("autocapitalize", "off");
            if (tag === "textarea") { control.rows = 5; control.maxLength = kind === "jwt" ? LOCAL_TOOLS.LIMITS.jwt : LOCAL_TOOLS.LIMITS.text; }
            if (options) {
                for (const [value, title] of options) { const option = el("option", title); option.value = value; control.append(option); }
                control.value = options[0][0];
            }
            wrapper.append(control); area.append(wrapper); controls.push(control); return control;
        }
        const status = el("p", "Ready. Explicit local actions only.", "muted");
        status.setAttribute("role", "status"); status.setAttribute("aria-live", "polite"); status.setAttribute("aria-atomic", "true");
        const actions = el("div", "", "utility-actions"), result = el("div", "", "utility-results");
        result.setAttribute("role", "region"); result.setAttribute("aria-label", "Local utility results");
        const output = el("textarea"); output.id = "utility-output"; output.readOnly = true; output.rows = kind === "checksum" ? 3 : 6;
        output.autocomplete = "off"; output.spellcheck = false;
        const outputLabel = kind === "hash" || kind === "jwt" ? "Raw JSON output" : kind === "checksum" ? "Calculated digest" : "Output";
        output.setAttribute("aria-label", outputLabel);
        const outputWrapper = el("label", outputLabel); outputWrapper.setAttribute("for", output.id); outputWrapper.append(output);
        let rawDetails = null;
        if (kind === "hash" || kind === "jwt") {
            rawDetails = el("details", "", "utility-raw"); rawDetails.open = false;
            rawDetails.append(el("summary", "View raw JSON"), outputWrapper);
        }
        const empty = () => {
            erase(result);
            result.append(el("p", kind === "hash" ? "Enter a hash representation, then choose Analyze hash." :
                kind === "checksum" ? "Choose an input and algorithm, then Calculate." :
                kind === "jwt" ? "Enter a compact token, then choose Decode JWT." : "Choose a transformation and Encode or Decode.", "muted"));
        };
        const tell = value => { if (!disposed) status.textContent = value; };
        function clearOutput() {
            output.value = ""; readable = ""; resultAlgorithm = null; checksumMeta = null;
            if (rawDetails) rawDetails.open = false;
            empty();
        }
        function clearResult() {
            if (disposed) return;
            serial++; clearOutput(); tell("Input changed; calculate or decode again.");
        }
        function run(fn) {
            if (disposed) return;
            try { fn(); }
            catch (error) {
                serial++; clearOutput();
                const detail = error.message === "invalid_response" ? "Malformed, duplicate or overly complex JSON." :
                    String(error.message || "Check the documented format and byte limits.").slice(0, 200);
                tell("Invalid or unsupported input. " + detail);
            }
        }
        const write = value => { output.value = LOCAL_TOOLS.output(value); };
        function showHash(data) {
            const model = hashView(data); erase(result);
            result.append(metrics(model.sizes));
            const lines = ["Hash analysis", data.label, ...model.sizes.map(([k,v]) => `${k}: ${v}`)];
            const ambiguity = "Syntax and length identify compatible formats only. Group order is not likelihood; no candidate proves the algorithm, verifies a password or establishes security.";
            result.append(el("p", ambiguity, "utility-notice")); lines.push("", ambiguity);
            if (!data.matches.length) result.append(el("p", "No supported format matches. Check for missing characters or separators; an unrecognised or malformed format cannot be identified by this tool.", "muted"));
            for (const [title, matches] of model.groups) {
                if (!matches.length) continue;
                const group = section(title); const grid = el("div", "", "utility-candidates");
                lines.push("", title);
                for (const match of matches) {
                    const card = el("article", "", "utility-candidate");
                    const basis = FIXED.has(match.name) ? "Hexadecimal syntax and fixed digest length" :
                        /^BLAKE2[bs]$/.test(match.name) ? "Hexadecimal syntax and compatible variable output length" : match.details;
                    const size = model.raw ? `${data.characters / 2} bytes / ${data.characters * 4} bits` : "Structured representation; not a raw digest";
                    const security = legacy(match.name) ? "Legacy — not recommended for new security designs" : "Recognition is not a security assessment";
                    card.append(el("h5", match.name), el("p", size, "utility-technical"), el("p", match.label, "muted"),
                        el("p", basis), el("p", security, legacy(match.name) ? "utility-notice" : "muted"));
                    grid.append(card); lines.push(`- ${match.name} | ${size} | ${match.label} | ${basis} | ${security}`);
                }
                group.append(grid); result.append(group);
            }
            readable = LOCAL_TOOLS.output(lines.join("\n"));
        }
        let input, algorithm, expected, source, fileControl, fileInfo, format, comparison;
        function compareResult() {
            if (!resultAlgorithm) { tell("Invalid comparison: calculate a checksum first."); return; }
            let message, style = "utility-notice";
            if (!expected.value.trim()) { message = "— No expected checksum provided."; style = "muted"; }
            else try {
                const equal = LOCAL_TOOLS.compare(output.value, expected.value, resultAlgorithm);
                message = equal ? "✓ Match. Checksum matches." : "✕ Mismatch. Checksum does not match.";
                style = equal ? "utility-match" : "utility-notice";
            } catch { message = "! Invalid expected checksum. Use exact-length hexadecimal for the calculated algorithm."; }
            comparison.textContent = message; comparison.className = style;
            tell(message + " Equality does not establish authenticity or verify a signature.");
        }
        function showChecksum(meta) {
            erase(result);
            result.append(metrics([["Selected algorithm", meta.algorithm], ["Input type", meta.inputType], ["Input bytes", meta.bytes]]));
            if (meta.algorithm === "SHA-1") result.append(el("p", "Legacy SHA-1 — no modern collision-resistance guarantee.", "utility-notice"));
            comparison = el("p"); comparison.id = "utility-comparison"; result.append(comparison);
            result.append(el("p", "Checksum equality does not prove authenticity or verify a signature.", "utility-notice"));
            compareResult();
        }
        function showEncoding() {
            erase(result);
            result.append(metrics([["Transformation", Array.from(format.children).find(option => option.value === format.value)?.textContent || format.value],
                ["Input characters", Array.from(input.value).length], ["Input UTF-8 bytes", LOCAL_TOOLS.utf8(input.value).length],
                ["Output characters", Array.from(output.value).length], ["Output UTF-8 bytes", LOCAL_TOOLS.utf8(output.value, LOCAL_TOOLS.LIMITS.output).length]]));
        }
        function showJWT(decoded) {
            erase(result);
            for (const [title, value] of [["Header", decoded.header], ["Payload", decoded.payload]]) {
                const card = section(title);
                card.append(el("p", "Untrusted decoded assertions.", "muted"), el("pre", JSON.stringify(value, null, 2), "utility-json"));
                result.append(card);
            }
            const signature = section("Signature information");
            signature.append(metrics([["Declared algorithm (untrusted)", decoded.algorithm], ["Encoded signature characters", decoded.signature_characters],
                ["Decoded signature bytes", decoded.signature_bytes], ["Signature status", decoded.unsecured ? "Unsecured declaration (alg: none); not authenticated" : "Not verified"]]));
            result.append(signature);
            const times = section("Time-related claims");
            times.append(el("p", "Unverified declarations interpreted using the local clock. Dates do not authenticate or authorise a token.", "utility-notice"));
            for (const time of decoded.timestamps) times.append(el("p", `${time.claim}: ${time.date ?? "Unknown / invalid date"} — ${time.observation}`, "utility-technical"));
            if (!decoded.timestamps.length) times.append(el("p", "No supported time claims (iat, nbf, exp) were supplied.", "muted"));
            result.append(times);
        }
        if (kind === "checksum") {
            source = field("source", "Input source", "select", [["text","UTF-8 text"],["file","Local file (maximum 32 MiB)"]]);
            input = field("input", "Text to hash (maximum 256 KiB UTF-8)");
            fileControl = field("file", "Select one local file", "input"); fileControl.type = "file";
            fileInfo = el("p", "No file selected. Drop one file here or use the file picker.", "utility-drop");
            fileInfo.setAttribute("tabindex", "0"); area.append(fileInfo);
            algorithm = field("algorithm", "Checksum algorithm", "select", Object.keys(LOCAL_TOOLS.ALGORITHMS).map(a => [a, a === "SHA-1" ? "SHA-1 (legacy; no modern collision resistance)" : a]));
            expected = field("expected", "Expected checksum (optional, exact hexadecimal)", "input"); expected.type = "text"; expected.maxLength = 128;
            function selectFile(files) {
                if (disposed) return;
                clearResult(); file = null; fileControl.value = "";
                try {
                    if (files.length !== 1) throw Error();
                    LOCAL_TOOLS.fileSize(files[0]); file = files[0]; source.value = "file";
                    fileInfo.textContent = `Selected local file: ${file.name} (${file.size} bytes). Calculate to read it.`;
                } catch { fileInfo.textContent = "No file selected."; tell("Select exactly one local file of at most 32 MiB."); }
            }
            fileControl.addEventListener("change", () => selectFile(Array.from(fileControl.files || [])));
            fileInfo.addEventListener("dragover", event => { event.preventDefault(); });
            fileInfo.addEventListener("drop", event => { event.preventDefault(); selectFile(Array.from(event.dataTransfer?.files || [])); });
            const calculate = button("Calculate", async () => {
                if (disposed) return;
                if (checksumBusy) { tell("A previous local checksum operation is still finishing. Please wait."); return; }
                const token = ++serial, selected = algorithm.value, inputType = source.value === "file" ? "Local file" : "UTF-8 text";
                clearOutput(); checksumBusy = true; calculate.disabled = true; tell("Calculating locally…");
                try {
                    let bytes;
                    if (source.value === "file") {
                        LOCAL_TOOLS.fileSize(file); const chosen = file;
                        bytes = new Uint8Array(await chosen.arrayBuffer());
                        if (bytes.byteLength !== chosen.size) throw Error("Incomplete file read");
                    } else bytes = LOCAL_TOOLS.utf8(input.value);
                    if (disposed || token !== serial) return;
                    const digest = await LOCAL_TOOLS.checksum(bytes, selected);
                    if (disposed || token !== serial) return;
                    write(digest); resultAlgorithm = selected; checksumMeta = {algorithm:selected, inputType, bytes:bytes.length};
                    showChecksum(checksumMeta);
                } catch {
                    if (!disposed && token === serial) { clearOutput(); tell("Checksum unavailable or invalid input. Check Web Crypto support and file/text limits."); }
                } finally { checksumBusy = false; calculate.disabled = false; }
            });
            actions.append(calculate, button("Compare checksum", () => { if (!disposed) compareResult(); }));
            expected.addEventListener("input", () => { if (!disposed && resultAlgorithm) compareResult(); });
            area.append(el("p", "Web Crypto reads the entire bounded file into memory. One checksum operation is admitted across tool revisits. Reset/navigation suppresses late results; it cannot necessarily stop native work. SHA-1 is legacy; no additional algorithms are calculated.", "utility-notice"));
        } else {
            input = field("input", kind === "jwt" ? "Compact JWT (maximum 64 KiB)" : kind === "hash" ? "Hash representation (maximum 256 KiB UTF-8)" : "Input (maximum 256 KiB UTF-8)");
            if (kind === "hash") {
                actions.append(button("Analyze hash", () => run(() => {
                    clearResult(); const data = LOCAL_TOOLS.analyze(input.value);
                    write(JSON.stringify(data, null, 2)); showHash(data);
                    tell(data.matches.length ? `${data.matches.length} compatible format matches. No match proves the algorithm or recovers a password.` : "Unsupported or unknown format. No supported candidates.");
                })));
                area.append(el("p", "Recognition is not password verification or algorithm certainty. Legacy labels describe algorithms, not a danger in inspecting their format. No cracking, recovery or reputation lookup.", "utility-notice"));
            } else if (kind === "jwt") {
                area.append(el("p", "Decoded only — signature not verified.", "utility-notice"));
                actions.append(button("Decode JWT", () => run(() => {
                    clearResult(); const decoded = LOCAL_TOOLS.jwt(input.value);
                    write(JSON.stringify(decoded, null, 2)); showJWT(decoded);
                    tell("Decoded only — signature not verified. Header, payload, algorithm and dates are untrusted assertions; observations use the local clock.");
                })));
                area.append(el("p", "No key/JWKS/issuer/claim URL is fetched. No signature verification, signing or authorisation decision. Encrypted JWE and critical/unencoded-payload extensions are unsupported.", "muted"));
            } else {
                format = field("format", "Transformation", "select", [["base64","Base64 (canonical padded)"],["base64url","Base64URL (canonical unpadded)"],["hex","Hexadecimal byte pairs"],["url","URL component percent encoding"],["binary","Binary UTF-8 bytes"],["utf8","UTF-8 decimal byte array"],["timestamp","UTC / Unix seconds"]]);
                const convert = direction => run(() => {
                    clearResult(); write(LOCAL_TOOLS.transform(format.value, direction, input.value)); showEncoding();
                    tell("Local transformation complete. Encoding is not encryption or hashing. Decoded content is inert text.");
                });
                actions.append(button("Encode", () => convert("encode")), button("Decode", () => convert("decode")),
                    button("Swap input/output", () => run(() => {
                        LOCAL_TOOLS.utf8(output.value); const previous = input.value, swapped = output.value;
                        LOCAL_TOOLS.output(previous);
                        serial++; input.value = swapped; write(previous); showEncoding();
                        tell("Input and output swapped; choose Encode or Decode explicitly.");
                    })));
                area.append(el("p", "Decoding requires valid UTF-8. Choose the exact representation; malformed or noncanonical encodings reject. URL mode transforms components, never opens a URL; + is literal. Timestamp Encode expects explicit UTC YYYY-MM-DDTHH:mm:ss[.sss]Z; Decode expects Unix seconds, not milliseconds.", "muted"));
            }
        }
        for (const control of controls) if (control !== expected && control !== fileControl) {
            control.addEventListener("input", clearResult);
            if (control.tagName === "SELECT") control.addEventListener("change", clearResult);
        }
        function copy(title, value) {
            return button(title, async () => {
                if (disposed) return;
                const token = serial, content = value();
                try {
                    if (!content || !navigator.clipboard?.writeText) throw Error();
                    await navigator.clipboard.writeText(content);
                    if (!disposed && token === serial) tell("Output copied by explicit request.");
                } catch { if (!disposed && token === serial) tell("Clipboard copy unavailable. Select and copy the output manually."); }
            });
        }
        if (kind === "hash") actions.append(copy("Copy analysis", () => readable), copy("Copy raw JSON", () => output.value));
        else actions.append(copy(kind === "jwt" ? "Copy raw JSON" : "Copy output", () => output.value));
        actions.append(button("Clear / reset", reset));
        function reset() {
            serial++; file = null; clearOutput();
            for (const control of controls) { if (control.tagName === "SELECT") control.selectedIndex = 0; else control.value = ""; }
            if (fileInfo) fileInfo.textContent = "No file selected. Drop one file here or use the file picker.";
            tell("Cleared. Native work may still finish; its result will be discarded.");
        }
        empty(); area.append(actions, status, result, rawDetails || outputWrapper);
        cleanup = () => { reset(); disposed = true; for (const control of controls) control.value = ""; };
    }
    return {render, dispose};
})();
