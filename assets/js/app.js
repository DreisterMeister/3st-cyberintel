
"use strict";

let vulnerabilities = [];
let news = [];

const $ = (id) => document.getElementById(id);

// Load JSON data
async function fetchJSON(path) {
    const response = await fetch(path, {
        cache: "no-cache"
    });

    if (!response.ok) {
        throw new Error(`${path}: HTTP ${response.status}`);
    }

    return response.json();
}

// Create elements safely to prevent XSS
function createElement(tag, text, className = "") {
    const element = document.createElement(tag);
    element.textContent = text;

    if (className) {
        element.className = className;
    }

    return element;
}

// Only allow HTTP(S) links
function createLink(label, url) {
    try {
        const parsed = new URL(url);

        if (!["https:", "http:"].includes(parsed.protocol)) {
            throw new Error("Invalid protocol");
        }

        const link = createElement("a", label);

        link.href = parsed.href;
        link.target = "_blank";
        link.rel = "noopener noreferrer";

        return link;

    } catch {
        return createElement("span", "Link unavailable");
    }
}

// Update dashboard statistics
function updateStatistics() {
    $("cve-count").textContent = vulnerabilities.length;

    $("critical-count").textContent =
        vulnerabilities.filter(
            cve => cve.severity === "CRITICAL"
        ).length;

    $("kev-count").textContent =
    vulnerabilities.some(cve => cve.kev === null)
        ? "N/A"
        : vulnerabilities.filter(
            cve => cve.kev === true
        ).length;

    $("news-count").textContent = news.length;
}

// Render CVE Explorer
function renderCVEs() {
    const container = $("cve-list");
    const search = $("cve-search").value.toLowerCase();
    const severity = $("severity-filter").value;

    container.replaceChildren();

    const filtered = vulnerabilities.filter(cve => {
        const searchable = [
            cve.id,
            cve.description,
            cve.vendor,
            cve.product
        ].join(" ").toLowerCase();

        const matchesSearch = searchable.includes(search);

        const matchesSeverity =
            severity === "ALL" ||
            cve.severity === severity;

        return matchesSearch && matchesSeverity;
    });

    if (filtered.length === 0) {
        container.append(
            createElement(
                "p",
                "No matching vulnerabilities found.",
                "muted"
            )
        );
        return;
    }

    for (const cve of filtered) {
        const card = createElement(
            "article", "", "intel-card"
        );

        const title = createElement("h3", "");

        title.append(
            createLink(
                cve.id,
                `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`
            )
        );

        card.append(title);

        const severityBadge = createElement(
            "span",
            `${cve.cvss ?? "N/A"} | ${cve.severity}`,
            `severity severity-${cve.severity.toLowerCase()}`
        );

        card.append(severityBadge);

        if (cve.kev === true) {
            card.append(
                createElement(
                    "span",
                    "KNOWN EXPLOITED",
                    "kev-badge"
                )
            );
        }

        card.append(
            createElement("p", cve.description)
        );

        const epss = cve.epss != null
            ? `${(cve.epss * 100).toFixed(2)}%`
            : "N/A";

        card.append(
            createElement(
                "p",
                `EPSS: ${epss} | Published: ${cve.published ?? "N/A"}`,
                "muted"
            )
        );

        container.append(card);
    }
}

// Render cybersecurity news
function renderNews() {
    const container = $("news-list");
    container.replaceChildren();

    if (news.length === 0) {
        container.append(
            createElement(
                "p",
                "No news articles available.",
                "muted"
            )
        );
        return;
    }

    for (const article of news) {
        const card = createElement(
            "article", "", "intel-card"
        );

        card.append(
            createElement(
                "p",
                `${article.source} | ${article.published}`,
                "muted"
            ),
            createElement("h3", article.title),
            createElement("p", article.summary ?? ""),
            createLink("Read original article", article.url)
        );

        container.append(card);
    }
}

// Initialize dashboard
async function initialize() {
    $("system-status").textContent = "Loading data...";

    try {
        const [cveData, newsData, metadata] =
            await Promise.all([
                fetchJSON("data/cves.json"),
                fetchJSON("data/news.json"),
                fetchJSON("data/metadata.json")
            ]);

        vulnerabilities = cveData;
        news = newsData;

        updateStatistics();
        renderCVEs();
        renderNews();

        $("last-update").textContent =
            metadata.last_update ?? "Unavailable";

        $("system-status").textContent =
            metadata.test_mode
                ? "● TEST MODE"
                : "● Data loaded";

    } catch (error) {
        console.error("CyberIntel:", error);

        $("system-status").textContent =
            "● Data unavailable";

        $("system-status").style.color = "#fb923c";
    }
}

// Search and filter events
$("cve-search").addEventListener("input", renderCVEs);
$("severity-filter").addEventListener("change", renderCVEs);

initialize();
