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
