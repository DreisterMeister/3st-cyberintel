"use strict";
// Run with the existing Node runtime; no packages or browser automation needed.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const context = vm.createContext({
    console: { error() {}, warn() {} },
    document: {
        querySelectorAll: () => [],
        getElementById: () => ({ style: {}, replaceChildren() {} }),
        createElement: () => ({ append() {} })
    },
    window: { addEventListener() {} },
    fetch: async () => { throw new Error("Offline synthetic test"); }
});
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
console.log("6 frontend freshness cases passed");
