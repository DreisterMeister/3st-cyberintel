# Wrangler metadata-only reassessment — 2026-12-09

Scope: targeted refresh of the earlier [Wrangler 4.170.0 review](WRANGLER_4_170_0_SUPPLY_CHAIN_REVIEW.md), using public npm manifest metadata and the vendor ws advisory only. No installation, npm resolution/lock generation, archive/native download, lifecycle execution, CLI execution, credential or Cloudflare request. This is not a full recursive dependency re-audit, archive/provenance verification, installed SBOM or tooling approval. Historical findings/evidence remain unchanged.

Observed registry `latest` on the review date: **wrangler 4.172.1**, Node **>=22.12.0**, declared licence **MIT OR Apache-2.0**. Exact [Wrangler manifest](https://registry.npmjs.org/wrangler/4.172.1) declares Miniflare **5.20261207.1**, workerd **1.20261207.1**, esbuild **0.28.2**, workers-utils **0.63.0**, cloudflare **5.2.0**, undici **7.30.2**, unenv **2.0.0-rc.24**, plus published supporting dependencies and optional fsevents **2.3.3**. The new root also declares workers-types **5.20261207.1**. These exact declared edges are metadata, not proof of a resolved installed graph.

| Targeted path / property | Current observation | Meaning |
| --- | --- | --- |
| [Miniflare 5.20261207.1](https://registry.npmjs.org/miniflare/5.20261207.1) → [ws 8.23.1](https://registry.npmjs.org/ws/8.23.1) | Exact published runtime edge | The former ws 8.21.0 path is no longer this edge. |
| [GHSA-37g9-w4hg-h9qr](https://github.com/websockets/ws/security/advisories/GHSA-37g9-w4hg-h9qr) | Vendor affected 8.x range >=8.0.0 <8.23.0; patched 8.23.0 | 8.23.1 is outside this advisory's affected range. This closes neither a historical repository finding nor every dependency risk. No exploit executed. |
| [workerd 1.20261207.1](https://registry.npmjs.org/workerd/1.20261207.1) | Apache-2.0, postinstall `node install.js`, optional OS/CPU binaries | Native acquisition/lifecycle/provenance/platform approval remains necessary before use. |
| [esbuild 0.28.2](https://registry.npmjs.org/esbuild/0.28.2) | MIT, postinstall `node install.js`, optional platform binaries | Same execution/download boundary; metadata inspection did not run scripts. |
| [sharp 0.35.5](https://registry.npmjs.org/sharp/0.35.5), Miniflare runtime dependency | Native optional sharp/libvips bundles remain declared | Earlier native/licence/redistribution obligations remain, not waived by ws improvement. |

Registry-reported Wrangler SRI: `sha512-SbuDOa55HmlQp1f4WhAMYeswaQUcpdonZ7k1QxduwtP6HV/pve56VqodAiPAkbHEVqV9/ZWZbJI1ZN8CEGdWaQ==`.

Registry-reported ws SRI: `sha512-1rzWDSN0NOi3tpwgHsQExjWRoKUGtjCkJ2gZRaaRtzhYLboMytOI9pj9PU7yCgY37auqdd4OyLofZDbkeuZmPA==`.

Neither SRI was verified against a downloaded archive in this reassessment. No signature/Sigstore/provenance claim is made. Root developer build/test scripts in the manifest were read as inert metadata, not executed; they are not all installation lifecycle scripts. Earlier installed-size estimates and full transitive inventory apply to the historical 4.170.0 review, not automatically to 4.172.1.

Decision: **candidate for a future exact-version tooling review, not approved or needed for the current telemetry-only proposal**. A complete generated lock/peer/optional/platform graph, current advisory/licence audit, archive integrity/provenance, lifecycle/native behavior, supported managed-device environment and explicit installation/execution approval remain before adoption. No Node/Python/system changes, school-policy bypass or new deployment workflow. The supported script-settings PATCH proposal avoids making a general toolchain installation a prerequisite for the present small recovery decision.
