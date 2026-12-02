"use strict";
// Fixed destinations and validated metadata. No network requests or AI inputs.
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,19}$/;
const GHSA_ID = /^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/;
const OSV_ID = /^(?:CVE-[0-9]{4}-[0-9]{4,19}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|(?:PYSEC|GO|RUSTSEC|OSV)-[0-9]{4}-[0-9]{1,12})$/;
let activeSourceMenu = null;

function closeSourceMenu(restore = false) {
    if (activeSourceMenu) activeSourceMenu.close(restore);
}

function referenceURL(ref) {
    const id = typeof ref?.id === "string" ? ref.id : "";
    if (id !== id.trim()) return null;
    switch (ref?.provider) {
        case "github-advisory": return GHSA_ID.test(id) ? `https://github.com/advisories/${id}` : null;
        case "exploit-db": return /^[1-9][0-9]{0,7}$/.test(id) ? `https://www.exploit-db.com/exploits/${id}` : null;
        case "osv": return OSV_ID.test(id) ? `https://osv.dev/vulnerability/${id}` : null;
        case "vendor-microsoft": return CVE_ID.test(id) ? `https://msrc.microsoft.com/update-guide/vulnerability/${id}` : null;
        case "vendor-redhat": return CVE_ID.test(id) ? `https://access.redhat.com/security/cve/${id}` : null;
        default: return null;
    }
}

function referenceText(value, limit, nullable = false) {
    return nullable && value === null || typeof value === "string" && value.trim().length > 0 &&
        value.length <= limit && !/[\x00-\x1f]/.test(value);
}

function validatedReferences(cve) {
    if (cve?.record_status === "rejected") return [];
    if (typeof cve?.id !== "string" || cve.id !== cve.id.trim() || !CVE_ID.test(cve.id) || !Array.isArray(cve.references)) return [];
    return cve.references.slice(0, 12).filter(r => {
        const destination = referenceURL(r);
        if (!r || typeof r !== "object" || !destination || destination !== r.url || !referenceText(r.title, 300) ||
            !Array.isArray(r.cve_ids) || r.cve_ids.length > 8 || !r.cve_ids.includes(cve.id) ||
            !r.cve_ids.every(id => typeof id === "string" && id === id.trim() && CVE_ID.test(id)) ||
            new Set(r.cve_ids).size !== r.cve_ids.length) return false;
        if (r.provider.startsWith("vendor-") && r.id !== cve.id) return false;
        const expectedType = r.provider === "exploit-db" ? "exploit_reference" : r.provider.startsWith("vendor-") ? "vendor_reference" : "security_advisory";
        if (r.reference_type !== expectedType || !["active", "withdrawn", "unknown"].includes(r.status) ||
            (r.status === "withdrawn") !== (r.withdrawn_at != null) ||
            !Array.isArray(r.packages) || r.packages.length > 20) return false;
        if (!r.packages.every(p => p && typeof p === "object" && referenceText(p.ecosystem, 50) &&
            referenceText(p.name, 255) && referenceText(p.affected_range, 1000, true) && referenceText(p.fixed_version, 255, true))) return false;
        if (r.provider_severity !== null && !["unknown", "low", "medium", "high", "critical"].includes(r.provider_severity)) return false;
        const times = [r.published, r.modified, r.withdrawn_at].map(value => value === null ? null : newsTime(value));
        if (times.some((t, i) => [r.published, r.modified, r.withdrawn_at][i] !== null &&
            (t === null || t > Date.now())) || times[0] !== null && times[1] !== null && times[0] > times[1]) return false;
        const provenance = r.provenance;
        if (!provenance || provenance.normalized !== true) return false;
        if (provenance.source === "nvd-reference") return provenance.license === null &&
            r.status === "unknown" && r.packages.length === 0 && r.provider_severity === null &&
            r.cve_ids.length === 1 && times.every(t => t === null);
        return provenance.source === "https://api.github.com/advisories" && provenance.license === "CC-BY-4.0" &&
            r.provider === "github-advisory" && ["active", "withdrawn"].includes(r.status) && times[0] !== null && times[1] !== null;
    });
}

function cveSourceLinks(cve) {
    if (typeof cve?.id !== "string" || cve.id !== cve.id.trim() || !CVE_ID.test(cve.id)) return [];
    const id = encodeURIComponent(cve.id);
    const links = [
        {label: "NVD record", url: `https://nvd.nist.gov/vuln/detail/${id}`},
        {label: "Exploit-DB CVE search (not a confirmed match)", url: `https://www.exploit-db.com/search?cve=${encodeURIComponent(cve.id.slice(4))}`},
        {label: "CVE.org record", url: `https://www.cve.org/CVERecord?id=${id}`},
        {label: "OSV search (not a confirmed match)", url: `https://osv.dev/list?q=${id}`},
        {label: "GitHub Advisory search (not a confirmed match)", url: `https://github.com/advisories?query=${id}`}
    ];
    for (const ref of validatedReferences(cve)) {
        links.push({label: `${ref.provider} ${ref.id} (${ref.status === "withdrawn" ? "withdrawn; historical" : ref.provenance.source === "nvd-reference" ? "NVD-listed; provider state unknown" : "reviewed metadata"})`, url: ref.url});
    }
    return links;
}

function sourcePicker(cve) {
    const destinations = cveSourceLinks(cve);
    if (!destinations.length) return el("span", "Invalid CVE identifier");
    const wrapper = el("div", "", "source-picker");
    const trigger = button(cve.id, () => toggle());
    trigger.setAttribute("aria-label", `Choose sources for ${cve.id}`);
    trigger.setAttribute("aria-expanded", "false");
    const group = el("div", "", "source-options");
    group.id = `sources-${cve.id}`;
    group.hidden = true;
    group.setAttribute("role", "group");
    group.setAttribute("aria-label", `External sources for ${cve.id}`);
    trigger.setAttribute("aria-controls", group.id);
    const anchors = destinations.map(d => link(d.label, d.url));
    group.append(...anchors);
    const close = restore => {
        group.hidden = true;
        trigger.setAttribute("aria-expanded", "false");
        if (activeSourceMenu?.wrapper === wrapper) activeSourceMenu = null;
        if (restore) trigger.focus();
    };
    const toggle = () => {
        if (!group.hidden) {close(true); return;}
        closeSourceMenu();
        group.hidden = false;
        trigger.setAttribute("aria-expanded", "true");
        activeSourceMenu = {wrapper, close};
        anchors[0].focus();
    };
    trigger.addEventListener("keydown", event => {
        if (event.key === "ArrowDown" && group.hidden) {event.preventDefault(); toggle();}
    });
    group.addEventListener("keydown", event => {
        if (event.key === "Escape") {event.preventDefault(); close(true); return;}
        const current = anchors.indexOf(document.activeElement);
        const next = event.key === "Home" ? 0 : event.key === "End" ? anchors.length - 1 :
            event.key === "ArrowDown" ? (current + 1) % anchors.length :
            event.key === "ArrowUp" ? (current - 1 + anchors.length) % anchors.length : null;
        if (next !== null) {event.preventDefault(); anchors[next].focus();}
    });
    wrapper.addEventListener("focusout", event => {
        if (!wrapper.contains(event.relatedTarget)) close(false);
    });
    wrapper.append(trigger, group);
    return wrapper;
}

document.addEventListener("click", event => {
    if (activeSourceMenu && !activeSourceMenu.wrapper.contains(event.target)) {
        closeSourceMenu(activeSourceMenu.wrapper.contains(document.activeElement));
    }
});
document.addEventListener("keydown", event => {
    if (event.key === "Escape") closeSourceMenu(true);
});

function appendReferenceDetails(container, cve) {
    if (cve.record_status === "rejected") {
        container.append(el("p", "NVD marks this CVE record as rejected. Additional advisory associations are suppressed; consult the official record.", "warning"));
        return;
    }
    const refs = validatedReferences(cve);
    if (!refs.length) {
        if (cve.advisory_coverage === "no_match_in_window") container.append(el("p", "No GitHub advisory matched within the collected modification window. This is not a complete historical search.", "muted"));
        return;
    }
    container.append(el("h4", "Additional references"));
    for (const ref of refs) {
        const row = el("section", "", "reference-detail");
        row.append(link(ref.title, ref.url), el("p", `${ref.provider} | ${ref.id} | ${ref.status === "withdrawn" ? "Withdrawn advisory: historical metadata" : ref.status === "unknown" ? "NVD-listed association; provider status unknown" : "Reviewed advisory metadata"}`, "muted"));
        if (ref.provenance.source === "https://api.github.com/advisories") {
            const meta = state.metadata?.advisory_sources?.["github-advisory"];
            const status = ["fresh", "cached", "unavailable"].includes(meta?.status) ? meta.status : "unknown";
            row.append(el("p", `GitHub Advisory Database | Normalized metadata | ${status} | Last collection: ${formatDate(meta?.last_success)} | Published: ${formatDate(ref.published)} | Modified: ${formatDate(ref.modified)} | Provider severity: ${ref.provider_severity ?? "Unknown"}`, "muted"),
                link("CC BY 4.0", "https://creativecommons.org/licenses/by/4.0/"));
        }
        for (const p of ref.packages) row.append(el("p", `Potential package association: ${p.ecosystem} / ${p.name} | Publisher range: ${p.affected_range ?? "Unknown"} | First patched: ${p.fixed_version ?? "Unknown"}. Applicability to an installation is unverified.`, "muted"));
        if (ref.provider === "exploit-db") row.append(el("p", "A reference does not establish exploitation in the wild or target applicability. CISA KEV is independent.", "muted"));
        container.append(row);
    }
    if (cve.references_truncated === true) container.append(el("p", "Additional references exceed the display limit; use the source searches for broader coverage.", "muted"));
}

function appendAdvisoryStatus(container) {
    const panelNode = panel("Additional vulnerability sources");
    const d = state.metadata?.advisory_sources?.["github-advisory"];
    const status = ["fresh", "cached", "unavailable"].includes(d?.status) ? d.status : "unknown";
    const attempt = ["success", "failed", "not_due", "skipped_budget"].includes(d?.attempt_status) ? d.attempt_status : "unknown";
    const success = newsTime(d?.last_success);
    const age = success != null && success <= Date.now() ? Math.floor((Date.now() - success) / 60000) + " min" : "Unknown";
    const windowDate = v => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : "Unknown";
    panelNode.append(el("p", `GitHub Advisory Database: ${status} | Available: ${d?.available === true ? "yes" : "no / unknown"} | Age: ${age} | Attempt: ${attempt} | Last success: ${formatDate(d?.last_success)} | Modification window: ${windowDate(d?.window_start)} to ${windowDate(d?.window_end)}; not all historical advisories.`, "muted"));
    panelNode.append(el("p", "Exploit-DB and OSV: search destinations and validated NVD-listed links only; provider coverage unknown. CVE.org: official record destination. Vendor references: approved NVD-listed destinations only. Clickable links are not live provider health checks.", "muted"));
    container.append(panelNode);
}
