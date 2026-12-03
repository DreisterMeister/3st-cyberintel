
"use strict";

const $ = id => document.getElementById(id);

const state = {
    cves: [],
    news: [],
    metadata: {},
    briefing: null,
    view: "overview",
    page: 1,
    pageSize: 25,
    newsSource: "ALL",
    newsLanguage: "ALL",
    newsCategory: "ALL",
    newsSort: "newest",
    search: "",
    severity: "ALL",
    sort: "newest"
};

const titles = {
    overview: "Threat Overview",
    briefing: "AI Intelligence Briefing",
    news: "Cybersecurity News",
    cves: "CVE Explorer",
    kev: "Known Exploited Vulnerabilities",
    epss: "EPSS Ranking",
    scanner: "Vulnerability Scanner",
    "hash-analyzer": "Hash Analyzer",
    checksum: "Checksum Calculator",
    encoding: "Encoder / Decoder",
    jwt: "JWT Decoder",
    sources: "Intelligence Source Status"
};


// ========================================
// Safe DOM Helpers
// ========================================

function el(tag, text = "", className = "") {
    const node = document.createElement(tag);
    node.textContent = text;

    if (className) {
        node.className = className;
    }

    return node;
}

function link(text, url) {
    try {
        if (typeof url !== "string" || url.length > 2048 || /[\x00-\x20\x7f\\]/.test(url)) throw new Error("Invalid URL");
        const parsed = new URL(url);

        if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
            throw new Error("Invalid URL");
        }

        const node = el("a", text);

        node.href = parsed.href;
        node.target = "_blank";
        node.rel = "noopener noreferrer";

        return node;

    } catch {
        return el("span", "Link unavailable");
    }
}

function button(text, handler) {
    const node = el("button", text, "action-button");

    node.type = "button";
    node.addEventListener("click", handler);

    return node;
}

function panel(title) {
    const node = el("section", "", "panel");

    node.append(el("h3", title));

    return node;
}


// ========================================
// Formatting
// ========================================

function formatDate(value) {
    if (!value) return "Unavailable";

    let dateString = value;

    if (
        /^\d{4}-\d{2}-\d{2}T/.test(value) &&
        !/(Z|[+-]\d{2}:\d{2})$/.test(value)
    ) {
        dateString += "Z";
    }

    const date = new Date(dateString);

    if (Number.isNaN(date.getTime())) {
        return "Unavailable";
    }

    return date.toLocaleString("en-GB", {
        dateStyle: "medium",
        timeStyle: "short"
    });
}

function formatNumber(value) {
    return value == null
        ? "N/A"
        : Number(value).toLocaleString("en-CH");
}

function formatEPSS(value) {
    return value == null
        ? "N/A"
        : `${(value * 100).toFixed(2)}%`;
}

function cveURL(id) {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;
}

function severityBadge(cve) {
    const allowed = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "NONE",
        "UNKNOWN"
    ];

    const severity = allowed.includes(cve.severity)
        ? cve.severity
        : "UNKNOWN";

    return el(
        "span",
        `${cve.cvss ?? "N/A"} | ${severity}`,
        `severity severity-${severity.toLowerCase()}`
    );
}


// ========================================
// Sorting Helpers
// ========================================

function compareNewest(a, b) {
    return (b.published ?? "").localeCompare(
        a.published ?? ""
    );
}

function compareEPSS(a, b) {
    return (
        (b.epss ?? -1) - (a.epss ?? -1) ||
        (b.cvss ?? -1) - (a.cvss ?? -1) ||
        String(a.id).localeCompare(String(b.id))
    );
}

function compareCVSS(a, b) {
    return (
        (b.cvss ?? -1) - (a.cvss ?? -1) ||
        (b.epss ?? -1) - (a.epss ?? -1) ||
        compareNewest(a, b)
    );
}

function comparePriority(a, b) {
    return (
        Number(b.kev === true) -
        Number(a.kev === true) ||
        compareEPSS(a, b)
    );
}


// ========================================
// Fetch Data
// ========================================

async function fetchJSON(path) {
    const response = await fetch(path, {
        cache: "no-cache"
    });

    if (!response.ok) {
        throw new Error(
            `${path}: HTTP ${response.status}`
        );
    }

    return response.json();
}

async function initialize() {
    try {
        const [cves, news, rawMetadata] =
            await Promise.all([
                fetchJSON("data/cves.json"),
                fetchJSON("data/news.json"),
                fetchJSON("data/metadata.json")
            ]);

        const metadata = rawMetadata && typeof rawMetadata === "object" && !Array.isArray(rawMetadata)
            ? rawMetadata : {};
        if (
            !Array.isArray(cves) ||
            !Array.isArray(news)
        ) {
            throw new Error(
                "Invalid intelligence data"
            );
        }

        state.cves = cves;
        state.news = news;
        state.metadata = metadata && typeof metadata === "object" && !Array.isArray(metadata)
            ? metadata : {};

        try {
            state.briefing = await fetchJSON(
                "data/briefing.json"
            );

        } catch (error) {
            console.warn(
                "Briefing unavailable:",
                error
            );
        }

        $("last-update").textContent =
            formatDate(metadata.last_update);

        const sourceFailure = Object.values(
            sourceStates()
        ).some(value => !value.healthy);

        const updated = Date.parse(
            metadata.last_update
        );

        const stale =
            !Number.isFinite(updated) ||
            Date.now() - updated >
            2 * 60 * 60 * 1000;

        $("system-status").textContent =
            metadata.test_mode
                ? "● TEST MODE"
                : stale
                    ? "● Data may be stale"
                    : sourceFailure
                        ? "● Partial data"
                        : "● Data loaded";

        if (sourceFailure || stale) {
            $("system-status").style.color =
                "#fb923c";
        }

        const requested =
            location.hash.slice(1);

        navigate(
            Object.hasOwn(titles, requested)
                ? requested
                : "overview"
        );

    } catch (error) {
        console.error(error);

        $("system-status").textContent =
            "● Data unavailable";

        $("system-status").style.color =
            "#f87171";

        $("content").replaceChildren(
            el(
                "p",
                "Unable to load intelligence data."
            )
        );
    }
}


// ========================================
// Navigation
// ========================================

function navigate(view) {
    if (!Object.hasOwn(titles, view)) {
        view = "overview";
    }

    state.view = view;
    state.page = 1;
    state.search = "";
    state.severity = "ALL";

    state.sort =
        view === "epss"
            ? "epss"
            : "newest";

    $("view-title").textContent =
        titles[view];

    document.querySelectorAll(
        "[data-view]"
    ).forEach(node => {

        const active =
            node.dataset.view === view;

        node.classList.toggle(
            "active",
            active
        );

        if (active) {
            node.setAttribute(
                "aria-current",
                "page"
            );
        } else {
            node.removeAttribute(
                "aria-current"
            );
        }
    });

    history.replaceState(
        null,
        "",
        `#${view}`
    );

    render();

    window.scrollTo(0, 0);
}

function render() {
    closeSourceMenu();
    disposeScanner();
    if (typeof UTILITY_UI !== "undefined") UTILITY_UI.dispose();
    const content = $("content");

    content.replaceChildren();

    switch (state.view) {

        case "overview":
            renderOverview(content);
            break;

        case "briefing":
            renderBriefing(content);
            break;

        case "news":
            renderNews(content);
            break;

        case "cves":
        case "kev":
        case "epss":
            renderCVEView(content);
            break;

        case "scanner":
            renderScanner(content);
            break;

        case "sources":
            renderSources(content);
            break;
        case "hash-analyzer":
            UTILITY_UI.render(content,"hash");break;
        case "checksum":
            UTILITY_UI.render(content,"checksum");break;
        case "encoding":
            UTILITY_UI.render(content,"encoding");break;
        case "jwt":
            UTILITY_UI.render(content,"jwt");break;
    }
}


// ========================================
// Overview
// ========================================

function statCard(
    title,
    value,
    className = ""
) {
    const node = el(
        "article",
        "",
        `stat-card ${className}`
    );

    node.append(
        el("h3", title),
        el("strong", formatNumber(value))
    );

    return node;
}

function priorityCVEs() {
    return [...state.cves].sort(
        comparePriority
    );
}

function renderOverview(content) {
    const critical = state.cves.filter(
        cve => cve.severity === "CRITICAL"
    ).length;

    const stats = el(
        "div",
        "",
        "stats-grid"
    );

    stats.append(
        statCard(
            "New CVEs (7 days)",
            state.cves.length
        ),

        statCard(
            "Critical CVEs",
            critical,
            "critical"
        ),

        statCard(
            "KEV Matches (7-day dataset)",
            state.metadata.kev_count ?? null,
            "exploited"
        ),

        statCard(
            "News Articles",
            state.news.length,
            "blue"
        )
    );

    content.append(stats);

    const briefing = panel(
        "Daily AI Intelligence Briefing"
    );

    const mode = briefingMode(state.briefing);

    briefing.append(
        briefingBadge(mode),

        el(
            "p",
            mode !== "unavailable"
                ? `Generated: ${formatDate(
                    state.briefing.generated_at
                )}`
                : "No briefing available yet.",
            "muted"
        )
    );

    if (mode === "fallback") {
        briefing.append(
            el(
                "p",
                "AI analysis unavailable for this report. Source data and rule-based recommendations remain available.",
                "warning"
            )
        );
    }

    const readBriefing = button(
        "Read full briefing",
        () => navigate("briefing")
    );

    readBriefing.disabled =
        mode === "unavailable";

    briefing.append(readBriefing);

    content.append(briefing);

    const grid = el(
        "div",
        "",
        "dashboard-grid"
    );

    const distribution = panel(
        "Vulnerability Distribution"
    );

    for (const severity of [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "NONE",
        "UNKNOWN"
    ]) {
        const count = state.cves.filter(
            cve => cve.severity === severity
        ).length;

        const row = el(
            "div",
            "",
            "distribution-row"
        );

        const bar =
            document.createElement("progress");

        bar.max = Math.max(
            state.cves.length,
            1
        );

        bar.value = count;

        bar.setAttribute(
            "aria-label",
            severity
        );

        row.append(
            el("span", severity, "muted"),
            bar,
            el("span", formatNumber(count))
        );

        distribution.append(row);
    }

    const priorities = panel(
        "Priority Vulnerabilities"
    );

    for (
        const cve of priorityCVEs().slice(0, 5)
    ) {
        const row = el(
            "div",
            "",
            "source-row"
        );

        row.append(
            link(
                cve.id,
                cveURL(cve.id)
            ),

            severityBadge(cve)
        );

        priorities.append(row);
    }

    priorities.append(
        button(
            "Open CVE Explorer",
            () => navigate("cves")
        )
    );

    grid.append(
        distribution,
        priorities
    );

    content.append(grid);

    const latest = panel(
        "Latest Cybersecurity News"
    );

    for (
        const article of state.news.slice(0, 5)
    ) {
        const row = el(
            "div",
            "",
            "source-row"
        );

        row.append(
            link(
                article.title,
                article.url
            ),

            el(
                "span",
                article.source,
                "muted"
            )
        );

        latest.append(row);
    }

    latest.append(
        button(
            "View all news",
            () => navigate("news")
        )
    );

    content.append(latest);
}


// ========================================
// Pagination
// ========================================

function paginate(items, size) {
    const pages = Math.max(
        1,
        Math.ceil(items.length / size)
    );

    state.page = Math.min(
        Math.max(state.page, 1),
        pages
    );

    const start =
        (state.page - 1) * size;

    return {
        items: items.slice(
            start,
            start + size
        ),
        pages,
        total: items.length,
        start
    };
}

function pagination(
    container,
    result,
    size,
    refresh
) {
    const nav = el(
        "div",
        "",
        "pagination"
    );

    const previous = button(
        "Previous",
        () => {
            state.page--;
            refresh();
        }
    );

    const next = button(
        "Next",
        () => {
            state.page++;
            refresh();
        }
    );

    previous.disabled =
        state.page <= 1;

    next.disabled =
        state.page >= result.pages;

    nav.append(
        previous,

        el(
            "span",
            `Page ${state.page} of ${result.pages} | ` +
            `${formatNumber(result.total)} results`
        ),

        next
    );

    container.append(nav);
}


// ========================================
// CVE Explorer
// ========================================

function filteredCVEs() {
    let items = [...state.cves];

    // Only known exploited vulnerabilities
    if (state.view === "kev") {
        items = items.filter(
            cve => cve.kev === true
        );
    }

    // Only valid EPSS scores
    if (state.view === "epss") {
        items = items.filter(cve =>
            typeof cve.epss === "number" &&
            Number.isFinite(cve.epss) &&
            cve.epss >= 0 &&
            cve.epss <= 1
        );
    }

    const query =
        state.search.toLowerCase().trim();

    // Search and severity filter
    items = items.filter(cve => {

        const searchable = [
            cve.id,
            cve.description,
            cve.vendor,
            cve.product
        ].join(" ").toLowerCase();

        return (
            searchable.includes(query) &&
            (
                state.severity === "ALL" ||
                cve.severity === state.severity
            )
        );
    });

    // Always enforce descending EPSS ranking
    if (state.view === "epss") {
        return items.sort(compareEPSS);
    }

    // Normal CVE Explorer sorting
    switch (state.sort) {

        case "cvss":
            return items.sort(compareCVSS);

        case "epss":
            return items.sort(compareEPSS);

        case "priority":
            return items.sort(comparePriority);

        default:
            return items.sort(compareNewest);
    }
}

function selectControl(
    options,
    value,
    callback,
    label
) {
    const select =
        document.createElement("select");

    select.setAttribute(
        "aria-label",
        label
    );

    for (const [key, text] of options) {
        const option = el(
            "option",
            text
        );

        option.value = key;

        select.append(option);
    }

    select.value = value;

    select.addEventListener(
        "change",
        () => callback(select.value)
    );

    return select;
}

function renderCVEView(content) {
    const scope =
        state.view === "epss"
            ? "EPSS ranking: CVEs published during the last 7 days, sorted by highest exploitation probability."
            : "Scope: CVEs published during the last 7 days. KEV and EPSS views use this same dataset.";

    content.append(
        el("p", scope, "muted")
    );

    const filters = el(
        "div",
        "",
        "filters"
    );

    const results = el("div");

    const refresh = () => {
        renderCVETable(results);
    };

    const search =
        document.createElement("input");

    search.type = "search";

    search.placeholder =
        "Search CVE, vendor, product...";

    search.setAttribute(
        "aria-label",
        "Search vulnerabilities"
    );

    search.value = state.search;

    search.addEventListener(
        "input",
        () => {
            state.search = search.value;
            state.page = 1;

            refresh();
        }
    );

    const severityOptions = [
        ["ALL", "All Severities"],
        ["CRITICAL", "Critical"],
        ["HIGH", "High"],
        ["MEDIUM", "Medium"],
        ["LOW", "Low"],
        ["NONE", "None"],
        ["UNKNOWN", "Unknown"]
    ];

    // EPSS Ranking has a fixed sort order
    const sortOptions =
        state.view === "epss"
            ? [
                ["epss", "Highest EPSS"]
            ]
            : [
                ["newest", "Newest first"],
                ["cvss", "Highest CVSS"],
                ["epss", "Highest EPSS"],
                ["priority", "Threat priority"]
            ];

    const sortControl = selectControl(
        sortOptions,

        state.view === "epss"
            ? "epss"
            : state.sort,

        value => {
            state.sort = value;
            state.page = 1;

            refresh();
        },

        "Sort vulnerabilities"
    );

    if (state.view === "epss") {
        sortControl.disabled = true;
    }

    filters.append(
        search,

        selectControl(
            severityOptions,
            state.severity,

            value => {
                state.severity = value;
                state.page = 1;

                refresh();
            },

            "Severity"
        ),

        sortControl,

        selectControl(
            [
                ["25", "25 per page"],
                ["50", "50 per page"],
                ["100", "100 per page"]
            ],

            String(state.pageSize),

            value => {
                state.pageSize =
                    Number(value);

                state.page = 1;

                refresh();
            },

            "Results per page"
        )
    );

    content.append(
        filters,
        results
    );

    refresh();
}


// ========================================
// CVE Table
// ========================================

function renderCVETable(container) {
    closeSourceMenu();
    container.replaceChildren();

    if (
        state.view === "kev" &&
        state.metadata.sources?.kev !== true
    ) {
        container.append(
            el(
                "p",
                "KEV source unavailable.",
                "warning"
            )
        );

        return;
    }

    if (
        state.view === "epss" &&
        state.metadata.sources?.epss !== true
    ) {
        container.append(
            el(
                "p",
                "EPSS source unavailable.",
                "warning"
            )
        );

        return;
    }

    const result = paginate(
        filteredCVEs(),
        state.pageSize
    );

    if (!result.total) {
        container.append(
            el(
                "p",
                "No matching vulnerabilities.",
                "muted"
            )
        );

        return;
    }

    const wrapper = el(
        "div",
        "",
        "panel table-wrapper"
    );

    const table =
        document.createElement("table");

    const head =
        document.createElement("thead");

    const header =
        document.createElement("tr");

    const body =
        document.createElement("tbody");

    for (const title of [
        "CVE ID",
        "Severity",
        "EPSS",
        "KEV",
        "Published",
        "Details"
    ]) {
        const cell = el("th", title);

        cell.scope = "col";

        header.append(cell);
    }

    head.append(header);

    for (const cve of result.items) {
        const row =
            document.createElement("tr");

        const id =
            document.createElement("td");

        id.append(sourcePicker(cve));

        const severity =
            document.createElement("td");

        severity.append(
            severityBadge(cve)
        );

        const kev =
            document.createElement("td");

        kev.append(
            cve.kev === true

                ? el(
                    "span",
                    "KEV",
                    "kev-badge"
                )

                : el(
                    "span",

                    cve.kev === false
                        ? "Not listed"
                        : "Unknown",

                    "muted"
                )
        );

        const detailCell =
            document.createElement("td");

        const details =
            document.createElement("details");

        details.append(
            el(
                "summary",
                "Show details"
            ),

            el(
                "p",
                cve.description ?? "Unavailable"
            )
        );

        if (cve.vendor || cve.product) {
            details.append(
                el(
                    "p",
                    `${cve.vendor ?? ""} ${cve.product ?? ""}`,
                    "muted"
                )
            );
        }

        if (cve.required_action) {
            details.append(
                el(
                    "p",
                    `CISA action: ${cve.required_action}`
                )
            );
        }

        appendReferenceDetails(details, cve);

        detailCell.append(details);

        row.append(
            id,
            severity,
            el("td", formatEPSS(cve.epss)),
            kev,
            el("td", formatDate(cve.published)),
            detailCell
        );

        body.append(row);
    }

    table.append(
        head,
        body
    );

    wrapper.append(table);

    container.append(wrapper);

    pagination(
        container,
        result,
        state.pageSize,
        () => {
            renderCVETable(container);

            window.scrollTo(0, 0);
        }
    );
}


// ========================================
// Cybersecurity News
// ========================================

const NEWS_SOURCES = Object.freeze({
    "the-hacker-news": ["The Hacker News", "en", "Security News"],
    "bleeping-computer": ["BleepingComputer", "en", "Security News"],
    "security-week": ["SecurityWeek", "en", "Security News"],
    "heise-security": ["heise security", "de", "Security News"],
    "sans-isc": ["SANS Internet Storm Center", "en", "Threat Research"],
    "cisco-talos": ["Cisco Talos Intelligence", "en", "Threat Research"],
    "cisa-advisories": ["CISA Cybersecurity Advisories", "en", "Government Advisories"],
    "cert-bund": ["BSI / CERT-Bund", "de", "Government Advisories"]
});
const NEWS_DEFERRED = Object.freeze({
    "bacs": ["Swiss Federal Office for Cyber Security (BACS)", "de", "Government Advisories", "Written metadata republication permission or an applicable open-interface licence is required."],
    "krebs-on-security": ["Krebs on Security", "en", "Cybercrime", "Public website headline syndication permission has not been established."],
    "microsoft-security": ["Microsoft Security Blog", "en", "Threat Research", "An applicable RSS republication exception or permission is required."],
    "unit42": ["Palo Alto Networks Unit 42", "en", "Threat Research", "An applicable public display/republication exception or permission is required."]
});
const NEWS_CATEGORIES = Object.freeze(["Security News", "Threat Research", "Cybercrime", "Government Advisories"]);

function newsIdentity(article) {
    return typeof article?.source_id === "string" && Object.hasOwn(NEWS_SOURCES, article.source_id)
        ? article.source_id : "legacy";
}

function newsTime(value) {
    return typeof value === "string" && /(?:Z|[+-]\d{2}:\d{2})$/.test(value)
        && Number.isFinite(Date.parse(value)) ? Date.parse(value) : null;
}

function filteredNews() {
    const records = Array.isArray(state.news) ? state.news : [];
    return records.filter(a => a && typeof a === "object" && typeof a.title === "string")
        .filter(a => state.newsSource === "ALL" || newsIdentity(a) === state.newsSource)
        .filter(a => state.newsLanguage === "ALL" ||
            (NEWS_SOURCES[newsIdentity(a)]?.[1] ?? "unknown") === state.newsLanguage)
        .filter(a => state.newsCategory === "ALL" ||
            (NEWS_SOURCES[newsIdentity(a)]?.[2] ?? "unknown") === state.newsCategory)
        .slice().sort((a, b) => {
            const x = newsTime(a.published), y = newsTime(b.published);
            if (x == null || y == null) return x == null && y == null ?
                String(a.url).localeCompare(String(b.url)) : x == null ? 1 : -1;
            return (state.newsSort === "oldest" ? x - y : y - x) ||
                newsIdentity(a).localeCompare(newsIdentity(b)) || String(a.url).localeCompare(String(b.url));
        });
}

function newsFeedStates() {
    const feeds = state.metadata?.source_details?.news?.feeds;
    const active = Object.entries(NEWS_SOURCES).map(([id, [name, language, category]]) => {
        const d = feeds && typeof feeds === "object" && !Array.isArray(feeds) ? feeds[id] : null;
        const valid = d && typeof d === "object" && !Array.isArray(d) && d.source_id === id;
        const status = valid && ["fresh", "cached", "unavailable"].includes(d.status) ? d.status : "unknown";
        const time = newsTime(valid ? d.last_success : null);
        const age = time != null && time <= Date.now() ? (Date.now() - time) / 1000 : null;
        const count = valid && Number.isInteger(d.article_count) && d.article_count >= 0 && d.article_count <= 20 ? d.article_count : null;
        const attempt = valid && ["success", "failed", "skipped_budget", "not_due", "not_modified", "provider_backoff"].includes(d.attempt_status) ? d.attempt_status : "unknown";
        const lastAttempt = valid ? d.last_attempt ?? d.attempted_at : null;
        const attempted = newsTime(lastAttempt);
        const lastResult = valid && ["pending", "success", "not_modified", "failed"].includes(d.last_attempt_status) ? d.last_attempt_status : "unknown";
        return {id, name, language, category, status, age, count, attempt, lastResult, enabled: true,
            cacheUsed: valid && d.cache_used === true,
            lastAttempt: attempted != null && attempted <= Date.now() ? lastAttempt : null,
            lastSuccess: age == null ? null : d.last_success,
            available: valid && d.available === true && age != null && age <= 172800 && ["fresh", "cached"].includes(status)};
    });
    return active.concat(Object.entries(NEWS_DEFERRED).map(([id, [name, language, category, reason]]) =>
        ({id, name, language, category, reason, enabled: false, status: "disabled_policy", available: false,
            age: null, count: 0, attempt: "not_configured", cacheUsed: false, lastSuccess: null, lastAttempt: null})));
}

function appendNewsStatus(container) {
    const details = state.metadata?.source_details?.news;
    const coverage = typeof details?.complete_coverage === "boolean" ?
        details.complete_coverage ? "Complete source coverage" : "Partial source coverage" : "Source coverage unknown (older metadata)";
    container.append(el("p", coverage, "muted"));
    const grid = el("div", "", "news-source-grid");
    for (const f of newsFeedStates()) {
        const card = el("section", "", "news-source-card");
        card.append(el("h3", f.name), el("p", `${f.language.toUpperCase()} | ${f.category}`, "muted"));
        if (!f.enabled) card.append(el("p", "Disabled pending policy review", "warning"), el("p", f.reason, "muted"));
        else card.append(el("p", `${f.status} | Available: ${f.available ? "yes" : "no / unknown"} | Cached: ${f.cacheUsed ? "yes" : "no"}`, f.available && f.status === "fresh" ? "muted" : "warning"),
            el("p", `Age: ${f.age == null ? "Unknown" : Math.floor(f.age / 60) + " min"} | Articles: ${f.count ?? "Unknown"}`, "muted"),
            el("p", `Last success: ${formatDate(f.lastSuccess)}`, "muted"),
            el("p", `Attempt: ${f.attempt} | Last request: ${f.lastResult} | ${formatDate(f.lastAttempt)}`, "muted"));
        grid.append(card);
    }
    container.append(grid);
}

function renderNews(content) {
    content.append(el("p", "Collected cybersecurity headlines. Missing publication dates appear last.", "muted"));
    const filters = el("div", "", "filters");
    const change = key => value => {state[key] = value; state.page = 1; render();};
    filters.append(
        selectControl([["ALL", "All sources"], ...Object.entries(NEWS_SOURCES).map(([id, c]) => [id, c[0]]), ["legacy", "Legacy / unknown source"]], state.newsSource, change("newsSource"), "News source"),
        selectControl([["ALL", "All languages"], ["en", "English"], ["de", "German"]], state.newsLanguage, change("newsLanguage"), "News language"),
        selectControl([["ALL", "All categories"], ...NEWS_CATEGORIES.map(c => [c, c])], state.newsCategory, change("newsCategory"), "News category"),
        selectControl([["newest", "Newest first"], ["oldest", "Oldest first"]], state.newsSort, change("newsSort"), "News chronology")
    );
    content.append(filters);
    const results = filteredNews();
    content.append(el("p", `${results.length} articles matching filters`, "muted"));
    const status = panel("News source availability");
    appendNewsStatus(status);
    content.append(status);
    const result = paginate(results, 12);
    const grid = el("div", "", "news-grid");
    for (const article of result.items) {
        const identity = NEWS_SOURCES[newsIdentity(article)];
        const card = el("article", "", "intel-card");
        card.append(el("p", `${identity?.[0] ?? String(article.source ?? "Unknown source")} | ${identity?.[1]?.toUpperCase() ?? "Language unknown"}`, "muted"),
            el("p", identity?.[2] ?? "Category unknown", "muted"),
            el("h3", newsIdentity(article) === "cert-bund" ? `“${article.title}”` : article.title),
            el("p", newsTime(article.published) == null ? "Publication time unavailable" : formatDate(article.published), "muted"),
            link("Read original article", article.url));
        if (newsIdentity(article) === "sans-isc") card.append(
            el("p", "SANS Technology Institute, Internet Storm Center", "muted"),
            link("isc.sans.edu", "https://isc.sans.edu"), link("CC BY-NC-SA 4.0", "https://creativecommons.org/licenses/by-nc-sa/4.0/"));
        if (newsIdentity(article) === "cisco-talos") card.append(el("p", "Source: Cisco Systems, Inc.", "muted"));
        grid.append(card);
    }
    content.append(grid);
    if (!result.total) content.append(el("p", state.news.length ? "No articles match these filters." : "News unavailable: no usable articles were published.", "muted"));
    pagination(content, result, 12, () => render());
}


// ========================================
// AI Intelligence Briefing
// ========================================

// Determine the generation mode of the
// last published intelligence report.

function briefingMode(data) {
    if (data?.schema_version != null && ![1, 2].includes(data.schema_version) ||
        data?.presentation != null && data.presentation.schema_version !== 1) return "unavailable";
    if (
        !data ||
        typeof data.content !== "string" ||
        !data.content.trim()
    ) {
        return "unavailable";
    }

    if (
        data.generation_mode === "fallback" &&
        data.ai_generated === false
    ) {
        return "fallback";
    }

    // Support older AI reports without
    // the generation_mode property.

    if (
        (
            data.generation_mode === "ai" ||
            data.generation_mode == null
        ) &&
        data.ai_generated === true
    ) {
        return "ai";
    }

    return "unavailable";
}

function briefingBadge(mode) {
    const labels = {
        ai: "AI Mode",
        fallback: "Fallback Mode",
        unavailable: "Briefing unavailable"
    };

    return el(
        "span",
        labels[mode],
        `briefing-mode briefing-mode-${mode}`
    );
}

function formatBriefingCost(cost) {
    return (
        typeof cost === "number" &&
        Number.isFinite(cost) &&
        cost >= 0
    )
        ? `$${cost === 0 ? "0.00" : String(cost)}`
        : "Unknown";
}

function renderBriefing(content) {
    renderBriefingV2(content);
}


// ========================================
// Intelligence Source Status
// ========================================

function renderSources(content) {
    const status = panel(
        "Latest Collection Status"
    );

    const sources = [
        [
            "RSS News Collection",
            state.metadata.sources?.news
        ],

        [
            "NIST NVD",
            state.metadata.sources?.nvd
        ],

        [
            "CISA KEV",
            state.metadata.sources?.kev
        ],

        [
            "FIRST EPSS",
            state.metadata.sources?.epss
        ]
    ];

    const freshness = sourceStates();
    for (const [index, [name]] of sources.entries()) {
        const key = ["news", "nvd", "kev", "epss"][index];
        const value = freshness[key];
        const row = el(
            "div",
            "",
            "source-row"
        );

        row.append(
            el("span", name),

            el(
                "span",

                `${value.status}${value.dailyCache ? " (daily dataset)" : value.refreshFailed ? " (refresh failed)" : ""} | Age: ${value.age == null ? "Unknown" : Math.floor(value.age / 60) + " min"} | Last success: ${formatDate(value.lastSuccess)}${value.datasetDate ? " | Dataset: " + value.datasetDate : ""}`,

                value.healthy
                    ? "online"
                    : value.status === "unavailable"
                        ? "offline"
                        : "warning"
            )
        );

        status.append(row);
        if (key === "news") {
            appendNewsStatus(status);
        }
    }

    status.append(
        el("p", `Collection mode: ${["normal", "degraded"].includes(state.metadata.collection_mode) ? state.metadata.collection_mode : "unknown"}`),
        el(
            "p",
            `Last collection: ${formatDate(
                state.metadata.last_update
            )}`,
            "muted"
        ),

        el(
            "p",
            "Status reflects the last published collection, not a live health check.",
            "muted"
        )
    );

    const ai = panel(
        "AI Briefing Status"
    );

    const mode = briefingMode(
        state.briefing
    );

    ai.append(
        briefingBadge(mode),

        el(
            "p",
            `Last generation: ${formatDate(
                state.briefing?.generated_at
            )}`,
            "muted"
        ),

        el(
            "p",
            mode === "fallback"
                ? "The last published briefing used the deterministic fallback."
                : mode === "ai"
                    ? "The last published briefing contains AI-generated analysis."
                    : "No valid briefing is available.",
            "muted"
        ),

        el(
            "p",
            "AI generation runs separately once daily. This status is not a live API health check.",
            "muted"
        )
    );

    content.append(
        status,
        ai
    );
    appendAdvisoryStatus(content);
}

function sourceStates() {
    const result = {};
    for (const key of ["news", "nvd", "kev", "epss"]) {
        const details = state.metadata.source_details?.[key];
        const validDetails = details && typeof details === "object" && !Array.isArray(details);
        const status = validDetails && ["fresh", "cached", "unavailable", "unknown"].includes(details.status)
            ? details.status : state.metadata.sources?.[key] === false ? "unavailable" : "unknown";
        const timestamp = validDetails && typeof details.last_success === "string" &&
            /^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})$/.test(details.last_success)
            ? Date.parse(details.last_success) : NaN;
        let age = Number.isFinite(timestamp) && timestamp <= Date.now()
            ? (Date.now() - timestamp) / 1000 : null;
        const lastSuccess = age == null ? null : details.last_success;
        let datasetDate = null;
        if (key === "epss" && validDetails && typeof details.dataset_date === "string") {
            const value = details.dataset_date;
            const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(value);
            const dated = dateOnly || /^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})$/.test(value);
            let parsed = dated ? Date.parse(dateOnly ? value + "T00:00:00Z" : value) : NaN;
            if (dateOnly && Number.isFinite(parsed) && new Date(parsed).toISOString().slice(0, 10) !== value) parsed = NaN;
            age = Number.isFinite(parsed) && parsed <= Date.now() ? (Date.now() - parsed) / 1000 : null;
            if (age != null) datasetDate = value;
        }
        const refreshFailed = validDetails && details.refresh_failed === true;
        const dailyCache = key === "epss" && status === "cached" &&
            details?.available === true && details?.cache_used === true &&
            details?.refresh_failed === false && datasetDate != null && lastSuccess != null &&
            Date.now() - timestamp < 21600000 && age <= 172800;
        let healthy = key === "epss" && datasetDate != null
            ? (status === "fresh" || dailyCache) && !refreshFailed && lastSuccess != null &&
                Date.now() - timestamp < 21600000 && age <= 172800
            : status === "fresh" && age != null && age <= 7200;
        if (details?.available === false || (key === "epss" && details?.dataset_date != null && datasetDate == null)) healthy = false;
        if (key === "news" && (details?.complete_coverage === false || details?.fresh_coverage === false)) healthy = false;
        result[key] = { status, age, lastSuccess, datasetDate, dailyCache, refreshFailed, healthy };
    }
    return result;
}


// ========================================
// Event Handlers
// ========================================

document.querySelectorAll(
    "[data-view]"
).forEach(node => {

    node.addEventListener(
        "click",
        () => navigate(node.dataset.view)
    );
});

window.addEventListener(
    "hashchange",
    () => {
        navigate(location.hash.slice(1));
    }
);


// ========================================
// Application Initialization
// ========================================

initialize();
