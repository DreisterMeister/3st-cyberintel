"use strict";
// Presentation v1 is locally constructed; the AI contract still has two fields.
const REPORT_HEADINGS = ["EXECUTIVE SUMMARY", "PRIORITY VULNERABILITIES", "CYBERSECURITY NEWS", "RECOMMENDED ACTIONS", "INTELLIGENCE LIMITATIONS"];
const REPORT_PRIORITIES = {immediate_review: "Immediate review", short_term_remediation: "Short-term remediation", ongoing_monitoring: "Ongoing monitoring", general_security_hygiene: "General security hygiene"};
const REPORT_NEWS = {
    "the-hacker-news": {name: "The Hacker News", host: "thehackernews.com"},
    "bleeping-computer": {name: "BleepingComputer", host: "www.bleepingcomputer.com"},
    "security-week": {name: "SecurityWeek", host: "www.securityweek.com"}
};

function reportSections(content) {
    if (typeof content !== "string" || !content.trim() || content.length > 12000 || content.trim().split(/\s+/).length > 750) return null;
    const sections = {};
    let current = null;
    for (const line of content.split(/\r?\n/)) {
        const heading = line.trim().replace(/^[*# ]+|[*# ]+$/g, "").replace(/:$/, "").toUpperCase();
        if (REPORT_HEADINGS.includes(heading)) {
            if (Object.hasOwn(sections, heading)) return null;
            sections[heading] = [];
            current = heading;
        } else if (current) sections[current].push(line);
        else if (line.trim()) return null;
    }
    if (Object.keys(sections).join("|") !== REPORT_HEADINGS.join("|")) return null;
    return Object.fromEntries(Object.entries(sections).map(([k, lines]) => [k, lines.join("\n").trim()]));
}

function reportCves(data) {
    const raw = data?.priority_vulnerabilities;
    if (!Array.isArray(raw) || raw.length > 10) return null;
    const seen = new Set();
    const records = [];
    for (const c of raw) {
        if (!c || typeof c !== "object" || typeof c.id !== "string" || c.id !== c.id.trim() || !CVE_ID.test(c.id) || seen.has(c.id)) return null;
        seen.add(c.id);
        const score = (v, max) => typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= max ? v : null;
        records.push({id: c.id, cvss: score(c.cvss, 10), epss: score(c.epss, 1), kev: typeof c.kev === "boolean" ? c.kev : null,
            severity: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"].includes(c.severity) ? c.severity : "UNKNOWN"});
    }
    return records;
}

function reportNews(data) {
    const raw = data?.sources?.news;
    if (!Array.isArray(raw) || raw.length > 10) return null;
    const records = [], seen = new Set();
    for (const [index, a] of raw.entries()) {
        if (!a || typeof a !== "object" || typeof a.title !== "string" || !a.title.trim() || a.title.length > 300 || typeof a.url !== "string" || a.url.length > 2048 || /[\x00-\x20\x7f\\]/.test(a.url)) continue;
        try {
            const url = new URL(a.url);
            const explicit = Object.hasOwn(a, "source_id");
            const config = explicit && typeof a.source_id === "string" && Object.hasOwn(REPORT_NEWS, a.source_id) ? REPORT_NEWS[a.source_id] :
                !explicit ? Object.values(REPORT_NEWS).find(c => c.name === a.source && c.host === url.hostname) : null;
            if (!config || a.source !== config.name || url.protocol !== "https:" || url.port || url.username || url.password || url.hostname !== config.host || explicit && a.language !== "en" || seen.has(url.href)) continue;
            seen.add(url.href);
            records.push({id: `news-${index + 1}`, title: a.title, source: config.name, url: url.href, legacy: !explicit});
        } catch { /* Invalid legacy links do not break the report. */ }
    }
    return records;
}

function reportMetrics(cves, news) {
    if (cves === null) return null;
    const epss = cves.filter(c => c.epss !== null).map(c => c.epss);
    return {priority_count: cves.length, kev_count: cves.filter(c => c.kev === true).length,
        critical_count: cves.filter(c => c.severity === "CRITICAL").length, high_count: cves.filter(c => c.severity === "HIGH").length,
        news_count: news === null ? null : news.length, highest_epss: epss.length ? Math.max(...epss) : null,
        missing_cvss: cves.filter(c => c.cvss === null).length, missing_epss: cves.filter(c => c.epss === null).length,
        missing_kev: cves.filter(c => c.kev === null).length, unknown_severity: cves.filter(c => c.severity === "UNKNOWN").length};
}

function reportView(data) {
    if (!data || typeof data !== "object" || Array.isArray(data) || data.schema_version != null && data.schema_version !== 1) return null;
    if (data.presentation != null && (!data.presentation || typeof data.presentation !== "object" || data.presentation.schema_version !== 1)) return null;
    const sections = reportSections(data.content);
    if (!sections) return null;
    const cves = reportCves(data), news = reportNews(data);
    const newsComplete = news !== null && news.length === data.sources.news.length;
    const metrics = reportMetrics(cves, newsComplete ? news : null);
    let actions = null;
    const p = data.presentation;
    const narrative = p?.narrative_sections;
    const candidate = p?.recommended_actions;
    // Added metadata cannot override the independently derived snapshot counts,
    // legacy narrative or locally generated action text.
    const actionText = Array.isArray(candidate) && candidate.length <= 8 ? candidate.map(a => `- ${a?.text}`).join("\n\n") : "";
    const expectedActions = sections["RECOMMENDED ACTIONS"].replace(/^Rule-based recommendations:\s*/, "");
    const consistent = p && metrics && p.summary_metrics && Object.keys(metrics).every(k => p.summary_metrics[k] === metrics[k]) &&
        narrative && Object.keys(narrative).sort().join("|") === "executive_summary|major_developments" &&
        narrative.executive_summary === sections["EXECUTIVE SUMMARY"] && narrative.major_developments === sections["CYBERSECURITY NEWS"] &&
        Array.isArray(candidate) && candidate.length <= 8 && candidate.every(a => a && typeof a.text === "string" && a.text.length <= 600 && Object.hasOwn(REPORT_PRIORITIES, a.priority)) && actionText === expectedActions;
    if (consistent) actions = candidate;
    return {sections, cves, news, newsComplete, metrics, actions, metadataRejected: p != null && !consistent};
}

function reportDisclosure(title) {
    const details = el("details", "", "panel briefing-disclosure");
    details.open = false;
    details.append(el("summary", title));
    return details;
}

function reportProse(title, text, unverified = false) {
    const section = panel(title);
    if (unverified) section.append(el("p", "Unverified AI-generated analysis; references do not prove individual claims.", "warning"));
    section.append(el("div", text.replace(/^Unverified AI-generated analysis:\s*/, ""), "briefing-text"));
    return section;
}

function renderBriefingV2(content) {
    const data = state.briefing, view = reportView(data), mode = briefingMode(data);
    const header = panel("Daily Intelligence Report");
    header.classList.add("briefing-header");
    header.append(briefingBadge(view ? mode : "unavailable"));
    if (!view || mode === "unavailable") {
        header.append(el("p", "No supported, valid briefing is available. Other intelligence views remain available.", "muted"));
        content.append(header);
        return;
    }
    const generated = newsTime(data.generated_at);
    const validDate = generated !== null && generated <= Date.now();
    const age = validDate ? Math.floor((Date.now() - generated) / 3600000) : null;
    const model = mode === "fallback" && data.model === "Deterministic Python Engine" ? data.model :
        typeof data.model === "string" && /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(data.model) && data.model === data.model.trim() && !/sk-or-v1-/i.test(data.model) ? data.model : "Unknown";
    header.append(el("p", `Generated: ${validDate ? formatDate(data.generated_at) : "Unknown"} | Report age: ${age === null ? "Unknown" : age + " h"}`, "muted"),
        el("p", `Model: ${model} | Reported API cost: ${formatBriefingCost(data.cost)}`, "muted"),
        el("p", "Scope: this briefing's selected priority vulnerabilities and referenced news, not global dashboard totals. Report generation time is separate from current dashboard freshness.", "muted"),
        el("p", mode === "fallback" ? "Deterministic fallback: AI analysis was unavailable. Verify source data and vendor guidance." : "AI narrative is unverified. Metrics and recommended actions are derived by application rules.", "warning"));
    if (view.metadataRejected) header.append(el("p", "Presentation metadata was inconsistent; displaying the validated legacy sections and snapshot fields.", "warning"));
    content.append(header);
    const m = view.metrics;
    const cards = el("div", "", "briefing-metrics");
    for (const [label, value] of [["Priority vulnerabilities", m?.priority_count], ["Confirmed KEV-listed priorities", m?.kev_count], ["Known critical priorities", m?.critical_count], ["Referenced news links", view.newsComplete ? view.news.length : null]]) {
        const card = el("div", "", "stat-card");
        card.append(el("h3", label), el("strong", value == null ? "Unknown" : String(value)));
        cards.append(card);
    }
    content.append(cards);
    if (view.sections["EXECUTIVE SUMMARY"]) content.append(reportProse("Executive Summary", view.sections["EXECUTIVE SUMMARY"], mode === "ai"));
    if (view.sections["CYBERSECURITY NEWS"]) content.append(reportProse("Major Cybersecurity Developments", view.sections["CYBERSECURITY NEWS"], mode === "ai"));
    if (m) {
        const analysis = panel("Vulnerability Intelligence Analysis");
        analysis.append(el("p", `Within ${m.priority_count} priority vulnerabilities selected for this report: ${m.kev_count} confirmed KEV-listed, ${m.critical_count} critical and ${m.high_count} high severity.`, "briefing-text"),
            el("p", `Highest known EPSS: ${m.highest_epss === null ? "Unknown" : formatEPSS(m.highest_epss)}. Missing metrics: CVSS ${m.missing_cvss}, EPSS ${m.missing_epss}, KEV ${m.missing_kev}; unknown severity ${m.unknown_severity}.`, "briefing-text"),
            el("p", "Counts describe known values only. Missing values remain unknown. EPSS estimates exploitation probability; CVSS and EPSS alone do not establish exploitation. KEV absence does not prove absence of exploitation. No asset inventory or installation applicability was verified.", "muted"));
        content.append(analysis);
    } else content.append(reportProse("Vulnerability Intelligence Analysis", "Priority snapshot metrics are unavailable or malformed; no quantitative risk conclusions can be drawn."));
    const actions = panel("Recommended Actions");
    actions.append(el("p", "Rule-based recommendations; verify affected versions, asset exposure, vendor-approved remediation and business impact. Test operational changes before deployment.", "muted"));
    if (view.actions) for (const [priority, label] of Object.entries(REPORT_PRIORITIES)) {
        const group = view.actions.filter(action => action.priority === priority);
        if (!group.length) continue;
        actions.append(el("h4", label));
        for (const action of group) actions.append(el("p", action.text, "briefing-text"));
    } else actions.append(el("div", view.sections["RECOMMENDED ACTIONS"], "briefing-text"));
    content.append(actions);
    const vulnerabilities = reportDisclosure(`Priority Vulnerabilities (${m?.priority_count ?? "Unknown"})`);
    for (const cve of view.cves ?? []) {
        const card = el("div", "", "briefing-priority");
        card.append(sourcePicker(cve), severityBadge(cve), el("p", `EPSS: ${formatEPSS(cve.epss)} | KEV: ${cve.kev === true ? "Confirmed catalog membership" : cve.kev === false ? "Not listed" : "Unknown"}`, "muted"));
        vulnerabilities.append(card);
    }
    const original = reportDisclosure("Original published vulnerability details");
    original.append(el("div", view.sections["PRIORITY VULNERABILITIES"], "briefing-text"));
    vulnerabilities.append(original);
    content.append(vulnerabilities);
    const sources = reportDisclosure(`Referenced Sources (${view.newsComplete ? view.news.length : "Unknown"} news links)`);
    if (!view.newsComplete) sources.append(el("p", "Some news references are missing or invalid; coverage and the complete reference count are unknown.", "warning"));
    for (const article of view.news ?? []) sources.append(el("p", `${article.id} | ${article.source}${article.legacy ? " | Legacy reference: source ID unavailable" : ""}`, "muted"), link(article.title, article.url));
    for (const cve of view.cves ?? []) sources.append(link(`${cve.id} — NVD record`, cveURL(cve.id)));
    sources.append(el("p", "Links come from validated report inputs or fixed CVE destinations, never model-generated URLs. A reference list does not establish that an AI claim is supported by a particular article. Rejected or unavailable references are not proof of absence.", "muted"));
    content.append(sources);
    const limitations = panel("Intelligence Limitations and Methodology");
    limitations.append(el("div", view.sections["INTELLIGENCE LIMITATIONS"], "briefing-text"),
        el("p", "AI input is limited to approved-source headlines/names and shortened CVE descriptions. Full articles are not retrieved. The current two-field narrative contract is unchanged; unsupported emerging-threat or infrastructure-impact sections are omitted. AI-001, AI-002 and AI-003 remain open. This report and the current dashboard may represent different snapshots.", "muted"));
    content.append(limitations);
}
