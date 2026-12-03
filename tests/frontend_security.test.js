"use strict";
// Offline safe-DOM/link audit fixtures; no browser or external requests.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
function node(tag) {
    return {tag, append() {}, replaceChildren() {}, style: {}};
}
const context = vm.createContext({
    URL,
    console: {error() {}, warn() {}},
    document: {addEventListener() {},querySelectorAll: () => [], getElementById: () => node("div"), createElement: node},
    window: {addEventListener() {}},
    fetch: async () => {throw new Error("Offline audit fixture");}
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
let cases = 0;
function test(run) {run(); cases++;}
for (const value of ["javascript:alert('synthetic')", "data:text/html,synthetic",
    "vbscript:synthetic", "/relative-path", "not a URL"]) {
    context.input = value;
    test(() => assert.equal(vm.runInContext("link('Synthetic', input).tag", context), "span"));
}
test(() => {
    const external = vm.runInContext("link('Source', 'https://example.invalid/advisory')", context);
    assert.equal(external.href, "https://example.invalid/advisory");
    assert.equal(external.target, "_blank");
    assert.equal(external.rel, "noopener noreferrer");
});
const markup = "<script>SYNTHETIC_CANARY</script>";
context.markup = markup;
test(() => {
    const rendered = vm.runInContext("el('p', markup)", context);
    assert.equal(rendered.textContent, markup);
    assert.equal(rendered.innerHTML, undefined);
});
const code = fs.readFileSync("assets/js/app.js", "utf8");
test(() => assert.doesNotMatch(code, /innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|new Function\s*\(/));
test(() => assert.doesNotMatch(code, /localStorage|sessionStorage/));
test(() => {
    const url = new URL(vm.runInContext("cveURL('CVE-2099-12345?next=https://example.invalid')", context));
    assert.equal(url.origin, "https://nvd.nist.gov");
    assert.equal(url.search, "");
    assert.ok(url.pathname.includes("%3Fnext%3D"));
});
assert.equal(cases, 10);
console.log(`${cases} frontend security cases passed`);
