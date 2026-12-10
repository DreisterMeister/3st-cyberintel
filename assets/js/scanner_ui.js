"use strict";
// Informational scanner UI only. No persistence, provider consent or I/O.
const SCANNER_NOTICE = (() => {
    let seen = false, active = null;

    function dismiss(restoreFocus = true) {
        const current = active;
        if (!current) return;
        active = null; // Ignore late close events after navigation or another notice.
        if (current.native && current.dialog.open) current.dialog.close();
        current.dialog.hidden = true;
        current.dialog.remove?.();
        if (restoreFocus) {
            const target = current.previous?.isConnected && current.previous !== document.body
                ? current.previous : current.reopen;
            if (target?.isConnected) target.focus();
        }
    }

    function open(content, reopen) {
        if (active) return;
        let dialog = el("dialog", "", "scanner-development-dialog");
        const native = typeof dialog.showModal === "function" && typeof dialog.close === "function";
        if (!native) dialog = el("section", "", "scanner-development-dialog scanner-development-inline");
        dialog.id = "scanner-development-notice";
        dialog.setAttribute("aria-labelledby", "scanner-development-title");
        dialog.setAttribute("aria-describedby", "scanner-development-description scanner-development-limitations");
        dialog.setAttribute("role", native ? "dialog" : "region");
        if (native) dialog.setAttribute("aria-modal", "true");

        const heading = el("div", "", "scanner-development-heading"), title = el("h2", "Work in Progress");
        title.id = "scanner-development-title";
        const badge = el("span", "BETA", "scanner-beta-label");
        const close = button("Close", () => dismiss());
        close.setAttribute("aria-label", "Close development notice");
        heading.append(title, badge, close);
        const description = el("p", "The Vulnerability Scanner is currently under active development. Some features are limited, experimental or not yet available.");
        description.id = "scanner-development-description";
        const available = el("ul"), planned = el("ul");
        for (const text of ["Manual CVE and package lookup.", "Nmap text and XML import.", "Pasted software text.", "Dependency file import.", "CycloneDX and SPDX SBOM import."]) available.append(el("li", text));
        for (const text of ["General historical product and CPE lookup.", "Extended vulnerability assessment.", "Scalable SBOM vulnerability assessment.", "Screenshot and photo OCR."]) planned.append(el("li", text));
        const limitations = el("p", "Results may be incomplete. Missing results do not mean that software is free of vulnerabilities.", "scanner-development-limitation");
        limitations.id = "scanner-development-limitations";
        const proceed = button("Continue to Scanner", () => dismiss());
        proceed.autofocus = true;
        dialog.append(heading, description, el("h3", "Available within documented provider and format limitations"), available,
            el("p", "Supported formats and providers cover a limited subset. Imported identities and applicability remain unverified.", "muted"),
            el("h3", "Planned or unavailable"), planned, limitations,
            el("p", "This is an informational development notice. Continuing does not approve external provider requests.", "muted"), proceed);

        const current = {dialog, native, previous: document.activeElement, reopen};
        active = current;
        dialog.addEventListener("cancel", event => {event.preventDefault(); if (active === current) dismiss();});
        dialog.addEventListener("close", () => {if (active === current) dismiss();});
        // Native modal handles Tab containment/inert background and platform Escape.
        // Non-modal fallback retains ordinary keyboard navigation and explicit dismissal.
        dialog.addEventListener("keydown", event => {
            if (!current.native && event.key === "Escape") {event.preventDefault(); dismiss();}
        });
        content.append(dialog);
        if (native) {
            try {dialog.showModal();}
            catch {
                current.native = false;
                dialog.removeAttribute("aria-modal");
                dialog.setAttribute("role", "region");
                dialog.setAttribute("open", "");
                dialog.classList.add("scanner-development-inline");
            }
        }
        seen = true;
        proceed.focus();
    }

    function mount(content) {
        dismiss(false);
        const banner = el("section", "", "scanner-development-banner");
        banner.setAttribute("role", "note");
        banner.setAttribute("aria-label", "Scanner development status");
        const details = el("div");
        details.append(el("strong", "Work in Progress — Beta"),
            el("p", "This scanner is under active development. Vulnerability coverage is currently limited."));
        const reopen = button("View development notice", () => open(content, reopen));
        banner.append(details, reopen);
        content.append(banner);
        if (!seen) open(content, reopen);
    }
    return {mount, dismiss};
})();

// Transient form and results only; deliberately separate from dashboard/AI state.
let scannerClient = null, scannerDispose = null;
function disposeScanner() {SCANNER_NOTICE.dismiss(false); scannerDispose?.(); scannerDispose = null;}

function renderScanner(content) {
    SCANNER_NOTICE.mount(content);
    const intro = panel("Vulnerability Scanner");
    intro.append(el("h4","Manual Input"));
    appendScannerImportMethods(intro,content);
    intro.append(el("p", "Historical public advisory research, independent of the seven-day dashboard. Search an exact CVE or an exact npm, PyPI or Maven package/version. General vendor/product and CPE matching are not available.", "muted"),
        el("p", "This tool does not inspect your systems or confirm asset vulnerability. No matching reviewed advisories does not mean that software is safe. Nmap import requires local review; screenshot/OCR remains planned.", "warning"));
    content.append(intro);
    if (typeof AbortController === "undefined" || typeof TextDecoder === "undefined" || typeof fetch !== "function") {
        intro.append(el("p", "Interactive lookup is unavailable in this browser. Fetch, cancellation and streamed response support are required.", "warning")); return;
    }
    scannerClient ??= new SCANNER.Client();
    const form = el("form", "", "scanner-form"), fields = {};
    function field(name, title, type = "text", options = null) {
        const wrapper = el("label", title), control = el(options ? "select" : "input");
        control.name = name; control.id = `scanner-${name}`; control.type = type;
        if (type === "text") {control.maxLength = name === "package_name" ? 214 : 128; control.autocomplete = "off"; control.spellcheck = false;}
        if (name === "vendor") control.maxLength = 100;
        if (options) for (const [value, title] of options) {const option = el("option", title); option.value = value; control.append(option);}
        wrapper.append(control); form.append(wrapper); fields[name] = control; return control;
    }
    field("mode", "Lookup method", "text", [["package","Exact package and version"],["cve","Exact historical CVE"]]);
    field("ecosystem", "Package ecosystem", "text", [["npm","npm"],["pip","PyPI"],["maven","Maven"]]);
    field("package_name", "Exact package name (Maven: group:artifact)");
    field("version", "Installed or researched version");
    field("vendor", "Vendor (optional; stays in this form)");
    field("cve_id", "CVE identifier (for example CVE-2021-44228)");
    const privacy = el("p", "Search sends the exact CVE, or package name/ecosystem/version, directly to api.github.com. GitHub sees your IP and request query. Optional EPSS sends returned CVE IDs to api.first.org. Do not enter confidential inventory. Inputs are transient, never sent to AI or saved by this application.", "muted");
    privacy.id = "scanner-privacy"; form.append(privacy); form.setAttribute("aria-describedby", privacy.id);
    field("include_epss", "Also retrieve current daily EPSS from FIRST (optional)", "checkbox");
    field("confirmed", "I reviewed the exact identity/version or CVE and approve the disclosed public lookup", "checkbox");
    const actions = el("div", "", "scanner-actions"), search = el("button", "Search Vulnerabilities", "action-button"); search.type = "submit";
    const cancel = button("Cancel lookup", () => {generation++; scannerClient.cancel(); setBusy(false); status.textContent = "Lookup cancelled. No late response will be displayed.";});
    const clear = button("Clear inputs and results", () => {disposeScanner(); output.replaceChildren(); renderScanner(output);});
    actions.append(search,cancel,clear); form.append(actions); intro.append(form);
    const status = el("p", "Ready. GitHub public coverage is limited; shared-IP quotas can make lookup unavailable.", "muted");
    status.setAttribute("role","status"); status.setAttribute("aria-live","polite"); intro.append(status);
    const results = el("div", "", "scanner-results"); content.append(results);
    const output = content; let generation = 0, disposed = false, manualCandidate = null;
    const inputs = Object.values(fields);
    function setBusy(busy) {search.disabled = busy; cancel.disabled = !busy; for (const input of inputs) input.disabled = busy; if (!busy) updateFields();}
    function updateFields() {
        const isCve = fields.mode.value === "cve";
        for (const name of ["ecosystem","package_name","version","vendor"]) fields[name].disabled = isCve;
        fields.cve_id.disabled = !isCve;
    }
    fields.mode.addEventListener("change", () => {fields.confirmed.checked = false; updateFields();});
    for (const name of ["ecosystem","package_name","version","vendor","cve_id"]) {
        fields[name].addEventListener("input", () => {fields.confirmed.checked = false;});
        fields[name].addEventListener("change", () => {fields.confirmed.checked = false;});
    }
    fields.mode.value = "package"; fields.ecosystem.value = "npm"; setBusy(false);
    form.addEventListener("submit", async event => {
        event.preventDefault();
        const token = ++generation;
        const raw = {mode:fields.mode.value, ecosystem:fields.ecosystem.value, package_name:fields.package_name.value,
            version:fields.version.value, vendor:fields.vendor.value, cve_id:fields.cve_id.value,
            confirmed:fields.confirmed.checked, include_epss:fields.include_epss.checked, source:"manual"};
        results.replaceChildren(); setBusy(true); status.textContent = "Loading bounded public advisory results…";
        try {
            if(raw.mode==="package" && raw.confirmed) {
                manualCandidate ??= SOFTWARE_CANDIDATES.create({vendor:raw.vendor,product:raw.package_name,version:raw.version},"manual");
                manualCandidate=SOFTWARE_CANDIDATES.edit(manualCandidate,{vendor:raw.vendor,product:raw.package_name,version:raw.version,ecosystem:raw.ecosystem,package_name:raw.package_name});
                manualCandidate.selected=true;manualCandidate.user_confirmed=true;
                Object.assign(raw,SOFTWARE_CANDIDATES.prepare([manualCandidate],raw.include_epss)[0].raw);
            }
            const result = await scannerClient.lookup(raw);
            if (disposed || token !== generation) return;
            status.textContent = `${result.records.length} advisory records returned${result.partial ? " — partial coverage" : ""}. EPSS: ${result.enrichment}.`;
            renderScannerResults(results,result);
        } catch (error) {
            if (disposed || token !== generation) return;
            const messages = {invalid_input:"Invalid input. Review the exact package, supported ecosystem/version or CVE, and confirm the provider disclosure.",
                rate_limited:"Lookup is rate limited or cooling down. Wait before trying again; GitHub's public quota is shared by IP. No automatic retry occurs.",
                invalid_response:"Provider data failed validation or exceeded limits. No unvalidated results are displayed.",
                cancelled:"Lookup cancelled. No late response will be displayed.", unavailable:"Provider lookup is unavailable or timed out. Coverage is unknown; try later."};
            status.textContent = messages[error.code] ?? messages.unavailable;
        } finally {if (!disposed && token === generation) setBusy(false);}
    });
    scannerDispose = () => {disposed = true; generation++; scannerClient.cancel(); manualCandidate = null; for (const input of inputs) {input.value = ""; input.checked = false;} results.replaceChildren();};
}

function renderVersionComparison(record) {
    const software = record.researched_package;
    if (!software) return null; // CVE-only research has no confirmed package/version.
    const section = el("section", "", "scanner-comparison");
    section.setAttribute("aria-label", "Package version comparison");
    section.append(el("h4", "Package version comparison"));
    const summary = el("dl", "", "scanner-comparison-grid");
    function field(list, label, value) {const pair = el("div"); pair.append(el("dt", label), el("dd", value)); list.append(pair);}
    field(summary, "Confirmed researched package", `${software.ecosystem}: ${software.package_name}`);
    field(summary, "Researched version", software.version);
    section.append(summary);
    const states = {affected_version:["Affected version match", "severity-high"], outside_range:["Outside reported ranges", "severity-unknown"], potential:["Unknown — identity unresolved", "severity-unknown"], unknown:["Unknown applicability", "severity-unknown"]};
    const [label, style] = states[record.applicability.status] ?? states.unknown;
    section.append(el("p", label, `severity ${style}`), el("p", record.applicability.rationale));
    for (const p of record.packages.filter(p => SCANNER.samePackage(p, software))) {
        const range = el("dl", "", "scanner-comparison-grid scanner-comparison-range");
        field(range, "Advisory package", `${p.ecosystem}: ${p.name}`);
        field(range, "Reported affected range", p.affected_range ?? "Unknown — not provided");
        field(range, "First patched version for this range", p.fixed_version ?? "Unknown — not provided");
        section.append(range);
    }
    section.append(el("p", `Source: ${record.provenance.provider} · ${record.provider_id} · Retrieved: ${formatDate(record.provenance.retrieved_at)}`, "muted"),
        el("p", "This assessment covers only this advisory's matching package ranges. A reported patched version is source metadata, not a universal upgrade recommendation. Unsupported or missing ranges remain unknown; coverage may be incomplete. Installation, backports and configuration are unverified.", "muted"));
    return section;
}

function renderScannerResults(container, result) {
    const context = panel("Lookup coverage and provenance");
    context.append(el("p", result.coverage, "muted"), el("p", `Lookup completed: ${formatDate(result.retrieved_at)}. Optional enrichment is independent of the advisory snapshot.`, "muted"),
        el("p", "Current CISA KEV status is unknown for these historical results. Dashboard absence is never used as a KEV negative. EPSS/CVSS do not establish exploitation or asset applicability.", "warning"),
        el("p", "Advisory data: GitHub Advisory Database, normalized for display; long descriptions are explicitly truncated. No endorsement implied.", "muted"),
        link("GitHub Advisory Database", "https://github.com/github/advisory-database"), link("CC BY 4.0 licence", "https://creativecommons.org/licenses/by/4.0/"));
    if (result.partial) context.append(el("p", `Partial lookup: ${result.issue}. Additional records may be unavailable; the result limit is ${result.result_limit ?? 30} advisories.`, "warning"));
    if (!result.records.length) context.append(el("p", "No matching reviewed advisories were returned by this lookup. This is not proof of no vulnerabilities or complete historical coverage.", "warning"));
    if (result.enrichment !== "not_requested") context.append(link("EPSS data provided by FIRST", "https://www.first.org/epss/"));
    container.append(context);
    const labels = {potential:"Potential software match", affected_version:"Affected version match according to source range", outside_range:"Version outside supported affected range", unknown:"Applicability unknown"};
    for (const r of result.records) {
        const card = panel(r.title);
        card.append(link(r.provider_id,r.provenance.url));
        if (r.cve_id) card.append(sourcePicker({id:r.cve_id}));
        else card.append(el("p", "CVE identifier: unavailable", "muted"));
        const comparison = renderVersionComparison(r);
        if (comparison) card.append(comparison);
        card.append(el("p", r.description, "briefing-text"));
        if (r.description_truncated) card.append(el("p", "Description truncated to 4,000 characters; consult the original advisory.", "muted"));
        card.append(el("p", `Published: ${formatDate(r.published)} | Modified: ${formatDate(r.modified)} | Retrieved: ${formatDate(r.provenance.retrieved_at)}`, "muted"),
            el("p", `GitHub CVSS${r.cvss_version ? " " + r.cvss_version : ""}: ${r.cvss ?? "Unknown"} | FIRST EPSS: ${r.epss === null ? "Unknown" : formatEPSS(r.epss)} | EPSS percentile: ${r.percentile === null ? "Unknown" : formatEPSS(r.percentile)} | KEV: Unknown`, "muted"),
            el("p", "Provider package association and version matches do not confirm an installed asset is vulnerable. Verify vendor patches, distribution backports, platform configuration and mitigations.", "warning"));
        if (!comparison) card.append(el("h4", labels[r.applicability.status]), el("p", r.applicability.rationale));
        if (r.epss_provenance) card.append(el("p", `FIRST daily score date: ${r.epss_provenance.date}; retrieved ${formatDate(r.epss_provenance.retrieved_at)}. This is independent of GitHub publication/modification time.`, "muted"));
        const details = el("details"); details.open = false; details.append(el("summary", `Affected package metadata (${r.packages.length})`));
        for (const p of r.packages) details.append(el("p", `${p.ecosystem}: ${p.name} | Source range: ${p.affected_range ?? "Unknown"} | First patched version: ${p.fixed_version ?? "Unknown"}`));
        card.append(details); container.append(card);
    }
}
window.addEventListener("pagehide", disposeScanner);

// The optional callback is a fixture-only seam used by offline tests/previews.
// Production callers never supply it; there is no network client or live enable flag.
function renderProductResearch(content, fixtureDiscover = null) {
    SCANNER_NOTICE.mount(content);
    const intro = panel("Vulnerability Scanner — General Product Research");
    appendScannerImportMethods(intro,content);
    intro.append(el("p", "CPE product research is separate from npm, PyPI and Maven package research. Keyword matches are possible identities, not verified software or vulnerability findings.", "muted"));
    const synthetic = typeof fixtureDiscover === "function";
    intro.append(el("p", synthetic ? "SYNTHETIC DEVELOPMENT DATA — not live NVD intelligence. Local fixture selection only." : "Discovery unavailable — no supported live product data source is connected. No NVD or Cloudflare request will be sent.", "warning"));
    const form = el("form", "", "scanner-form"), fields = {};
    for (const [name,label] of [["product","Software or infrastructure product"],["vendor","Vendor (optional)"],["version","Exact researched version (optional)"]]) {
        const wrapper = el("label",label), input = el("input");
        input.type = "text";input.name = `product-${name}`;input.maxLength = 128;input.autocomplete = "off";input.spellcheck = false;
        if (name === "product") input.required = true;
        wrapper.append(input);form.append(wrapper);fields[name] = input;
    }
    const discovery = el("button", synthetic ? "Discover synthetic candidates" : "Product discovery unavailable", "action-button");
    discovery.type = "submit";discovery.disabled = !synthetic;
    const status = el("p", synthetic ? "Ready for local synthetic discovery. Nothing is selected or confirmed." : "Live research unavailable. Coverage and applicability are unknown.", "muted");
    status.setAttribute("role","status");status.setAttribute("aria-live","polite");status.setAttribute("aria-atomic","true");
    const choices = el("fieldset", "", "product-candidates"), consentLabel = el("label", "I reviewed this exact CPE identity and version; confirm my local selection only.");
    const consent = el("input");consent.type = "checkbox";consent.name = "product-confirmed";consent.disabled = true;consentLabel.append(consent);
    const identityLabel = el("label","I reviewed all eleven CPE attributes, including update, edition, language and target platforms. NA means not applicable; it is not an installed value."), identityAck = el("input");
    identityAck.type = "checkbox";identityAck.name = "product-identity-ack";identityAck.disabled = true;identityLabel.append(identityAck);
    const confirm = button("Confirm selected product locally", () => {
        try {
            const selection = PRODUCT_RESEARCH.confirm(page,selected,values(),consent.checked,identityAck.checked?selectedCpe:null);
            status.textContent = `SYNTHETIC selection confirmed locally: ${selection.cpe}. Identity and applicability remain unverified. Historical CVE lookup unavailable; no signed selection evidence or backend authorization exists.`;
            confirm.disabled = true;
        } catch {status.textContent = "Select one supported, non-deprecated exact identity and explicitly confirm it. No research request was sent.";}
    });
    confirm.disabled = true;
    const clear = button("Clear product research", () => {invalidate();for (const input of Object.values(fields)) input.value = "";status.textContent = "Product research cleared. No input is saved.";});
    const confirmation = el("section", "", "product-confirmation");
    confirmation.setAttribute("aria-label","Explicit product confirmation");
    confirmation.append(el("h4","Confirm reviewed identity"),identityLabel,consentLabel,confirm);
    const actions = el("div", "", "scanner-actions");actions.append(discovery,clear);
    form.append(actions);intro.append(form,status,choices,confirmation,
        el("p", "Review every candidate independently. CPE versions are identifiers, not universally comparable version numbers. Missing/wildcard versions and unsupported syntax remain unknown. Deprecated entries are never substituted. No vulnerability or safety conclusion follows from selection.", "muted"));
    content.append(intro);
    let page = null, selected = null, selectedCpe = null, generation = 0, disposed = false;
    const attributeNames={part:"Part",vendor:"Vendor",product:"Product",version:"Candidate version",update:"Update",edition:"Edition",language:"Language",sw_edition:"Software edition",target_sw:"Target software",target_hw:"Target hardware",other:"Other"};
    const attributeText=a=>a.kind==="any"?"Insufficient information at dictionary name creation (ANY)":a.kind==="na"?"Not applicable (NA)":a.value;
    const values = () => Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,v.value]));
    function invalidate() {generation++;page = null;selected = null;selectedCpe = null;choices.replaceChildren();consent.checked = false;consent.disabled = true;identityAck.checked = false;identityAck.disabled = true;confirm.disabled = true;discovery.disabled = !synthetic;}
    for (const input of Object.values(fields)) for (const event of ["input","change"]) input.addEventListener(event,() => {invalidate();status.textContent = "Research input changed. Discover and review candidates again; no automatic request occurs.";});
    const updateConfirmation=()=>{confirm.disabled = !selected || !consent.checked || !identityAck.checked;};
    consent.addEventListener("change",updateConfirmation);identityAck.addEventListener("change",updateConfirmation);
    form.addEventListener("submit",async event => {
        event.preventDefault();invalidate();
        if (!synthetic || disposed) {status.textContent = "Discovery unavailable. No supported live data source is connected.";return;}
        const token = generation;
        let request;
        try {request = PRODUCT_RESEARCH.request(values());}
        catch {status.textContent = "Invalid product input. Supply a product name and at most 128 characters per field using the supported Worker ASCII name/version syntax. No request was sent.";return;}
        try {
            discovery.disabled = true;status.textContent = "Loading local synthetic candidates…";
            const response = await fixtureDiscover(request);
            if (disposed || token !== generation) return;
            page = PRODUCT_RESEARCH.page(response);
            choices.append(el("legend", "Synthetic possible product identities — select one explicitly"));
            for (const [index,r] of page.records.entries()) {
                const row = el("div", "", "product-candidate"), label = el("label", "", "product-candidate-select"), radio = el("input");
                radio.type = "radio";radio.name = "product-candidate";radio.value = r.id;
                const mismatch = !!request.version && r.parsed.version !== request.version;
                radio.disabled = r.deprecated || !r.parsed.confirmable || mismatch;
                radio.addEventListener("change",() => {
                    if (radio.disabled || !radio.checked) return;
                    selected = r.id;selectedCpe = r.cpe;consent.checked = false;consent.disabled = false;identityAck.checked = false;identityAck.disabled = false;confirm.disabled = true;
                    status.textContent = "Synthetic candidate selected, not confirmed. Review its identity, provenance and version before confirming.";
                });
                const identity = el("span", "", "product-candidate-identity"), heading = el("span", "", "product-candidate-heading");
                heading.append(el("strong",r.title),el("span",r.deprecated ? "Deprecated — cannot confirm" : "Not deprecated in fixture", "severity severity-unknown"));
                identity.append(heading,el("span",`Vendor: ${attributeText(r.parsed.attributes.vendor)} · Product: ${attributeText(r.parsed.attributes.product)} · Candidate version: ${attributeText(r.parsed.attributes.version)}`, "product-candidate-summary"));
                label.append(radio,identity);row.append(label);
                row.append(el("p",`Researched version (user input): ${request.version||"Not supplied"}. Candidate version is provider-derived, not an installed-version observation.`,"muted"));
                const qualifiers=Object.entries(r.parsed.attributes).slice(4);
                const concreteQualifiers=qualifiers.filter(([,a])=>a.kind==="value").map(([k,a])=>`${attributeNames[k]}: ${a.value}`);
                const anyQualifiers=qualifiers.filter(([,a])=>a.kind==="any").map(([k])=>attributeNames[k]);
                const naQualifiers=qualifiers.filter(([,a])=>a.kind==="na").map(([k])=>attributeNames[k]);
                for(const text of [concreteQualifiers.join(" · "),anyQualifiers.length?`Insufficient information at dictionary name creation (ANY): ${anyQualifiers.join(", ")}`:"",naQualifiers.length?`Not applicable (NA): ${naQualifiers.join(", ")}`:""])if(text)row.append(el("p",text,"product-candidate-summary"));
                const cpe = el("p", "", "product-candidate-cpe");
                cpe.append(el("span","CPE"),el("code",r.cpe));row.append(cpe);
                const details = el("details", "", "product-candidate-details");
                details.open = false;details.append(el("summary","Source and identity details"));
                const metadata = el("dl", "", "scanner-comparison-grid");
                for (const [key,value] of [["CPE identifier",r.cpe],["Deprecation",r.deprecated ? "Deprecated — cannot confirm" : "Not deprecated in fixture"],["Source",`SYNTHETIC fixture using NVD contract · ${r.id}`],["Fixture retrieval time",formatDate(r.retrieved_at)],["Source created / modified",`${formatDate(r.created)} / ${formatDate(r.modified)}`]]) {
                    const pair = el("div");pair.append(el("dt",key),el("dd",value));metadata.append(pair);
                }
                for(const [key,attribute] of Object.entries(r.parsed.attributes)){
                    const pair=el("div");pair.append(el("dt",attributeNames[key]),el("dd",attributeText(attribute)));metadata.append(pair);
                }
                details.append(metadata);row.append(details);
                if (radio.disabled) {
                    const explanation=el("p", r.deprecated?"Deprecated identity — confirmation unavailable.":mismatch?"Researched version differs or is unknown. Revise the research input; no identity is substituted.":"Unresolved core identity: part, vendor, product and version require concrete values. ANY and NA in these fields cannot be confirmed.","warning");
                    explanation.id=`product-candidate-reason-${index}`;radio.setAttribute("aria-describedby",explanation.id);row.append(explanation);
                }
                choices.append(row);
            }
            status.textContent = page.records.length ? `SYNTHETIC: ${page.records.length} possible identities. Coverage: ${page.coverage}; never a complete product inventory. None selected.` : "No synthetic candidates returned. This says nothing about real products or vulnerabilities.";
        } catch {
            if (disposed || token !== generation) return;
            page = null;choices.replaceChildren();status.textContent = "Discovery unavailable or candidate data invalid. No unvalidated candidates are displayed; coverage is unknown.";
        } finally {if (!disposed && token === generation) discovery.disabled = !synthetic;}
    });
    scannerDispose = () => {disposed = true;invalidate();for (const input of Object.values(fields)) input.value = "";status.textContent = "Product research cleared.";};
}
