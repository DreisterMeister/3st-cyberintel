"use strict";
// Run with the existing Node runtime; no packages or browser automation needed.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const context = vm.createContext({
    console: { error() {}, warn() {} },
    document: {addEventListener() {},
        querySelectorAll: () => [],
        getElementById: () => ({ style: {}, replaceChildren() {} }),
        createElement: () => ({ append() {} })
    },
    window: { addEventListener() {} },
    fetch: async () => { throw new Error("Offline synthetic test"); }
});
vm.runInContext(fs.readFileSync("assets/js/references.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/briefing.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/scanner.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/software_candidates.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/nmap_import.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/structured_import.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/nmap_ui.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/scanner_ui.js", "utf8"), context);
vm.runInContext(fs.readFileSync("assets/js/app.js", "utf8"), context);
function states(metadata) {
    return vm.runInContext(`state.metadata = ${JSON.stringify(metadata)}; sourceStates()`, context);
}
assert.equal(states({}).kev.status, "unknown");
assert.equal(states({sources: {kev: true}}).kev.status, "unknown");
assert.equal(states({sources: {kev: false}}).kev.status, "unavailable");
assert.equal(states({source_details: {kev: {status: "<script>"}}}).kev.status, "unknown");
assert.equal(states({source_details: {kev: {status: "cached", last_success: "invalid"}}}).kev.age, null);
const timestamp = new Date(Date.now() - 3600000).toISOString();
const cached = states({source_details: {kev: {status: "cached", last_success: timestamp}}}).kev;
assert.equal(cached.status, "cached");
assert.ok(cached.age >= 3600 && cached.age < 3605);
// Freeze time for daily source-age and refresh boundaries.
vm.runInContext(`Date.now = () => Date.parse("2026-12-02T12:00:00Z")`, context);
const daily = {status: "cached", last_success: "2026-12-02T11:00:00Z",
    dataset_date: "2026-12-02", available: true, cache_used: true, refresh_failed: false};
function epssState(changes = {}) {
    return states({source_details: {epss: {...daily, ...changes}}}).epss;
}
assert.equal(epssState().healthy, true);
assert.equal(epssState().dailyCache, true);
assert.equal(epssState().age, 43200);
assert.equal(epssState({refresh_failed: true}).healthy, false);
assert.equal(epssState({available: false}).healthy, false);
assert.equal(epssState({dataset_date: "2026-11-30T12:00:00Z"}).healthy, true);
assert.equal(epssState({dataset_date: "2026-11-30T11:59:59Z"}).healthy, false);
assert.equal(epssState({dataset_date: "2026-12-03"}).healthy, false);
assert.equal(epssState({dataset_date: "2026-02-30"}).datasetDate, null);
assert.equal(epssState({last_success: "2026-12-02T06:00:00Z"}).healthy, false);
assert.equal(epssState({status: "fresh", dataset_date: "invalid"}).healthy, false);
assert.equal(epssState({status: "unavailable"}).healthy, false);
assert.equal(epssState({status: "fresh"}).healthy, true);
assert.equal(epssState({refresh_failed: undefined}).dailyCache, false);
console.log("20 frontend freshness cases passed");
