# Wrangler 4.170.0 static dependency review

Review date: **2026-12-03**. Public npm metadata only; **no installation, native archive download or lifecycle execution**. See [decision and approval gates](CLOUDFLARE_RUNTIME_ACCEPTANCE_PLAN.md). This is a review inventory, not an npm lockfile, SBOM of installed software or archive/provenance attestation for these dependencies.

Method: start with the exact published Wrangler runtime and optional dependencies; recursively inspect runtime/optional manifest edges. Exact edges remain exact; caret/tilde/star edges select the highest stable registry version matching that simple range on the review date. There were 141 name/range metadata requests and 137 distinct package versions, excluding Wrangler itself. No build/dev dependencies or absent optional peers were auto-added. npm peer/hoisting/platform resolution has not been executed; an approved generated package-lock.json must be compared with this inventory before installation. Upstream pnpm workspace links and release-version differences prevent treating its source lock as a reproducible npm installation lock.

The metadata graph includes all optional platform branches, not a single platform install. OS/CPU/libc filtering of metadata yields 83 entries / 214,313,434 declared unpacked bytes for Windows x64, and 84 / 257,137,652 for Linux x64 glibc, **excluding the 9,239,777-byte Wrangler root**. These sums are review estimates, not measured disk usage; cache/archive copies, filesystem overhead, hoisting and npm optional resolution differ. No native binary was downloaded to establish these figures.

## Relevant findings

- Confirmed proposed dependency path: wrangler 4.170.0 → miniflare 5.20261129.0-beta → ws 8.21.0. [Vendor GHSA-37g9-w4hg-h9qr](https://github.com/websockets/ws/security/advisories/GHSA-37g9-w4hg-h9qr) covers >=8.0.0 <8.23.0, patched 8.23.0. npm bulk advisory metadata returned this one matching package. This is not an exhaustive vulnerability audit or a deployed application finding. No exploit executed.
- Sharp 0.35.5 and optional libvips/codec binaries introduce additional native and LGPL obligations; licences/notices, corresponding-source/relinking obligations and binary-bound provenance require review before adoption or artifact redistribution. Optional platform bundles also report combined Apache/LGPL/MIT licences.
- esbuild and workerd declare postinstall `node install.js`; fsevents declares install `node-gyp rebuild` (macOS-only, excluded for proposed Windows/Linux). Registry prepare scripts are shown below separately: they are not evidence that npm executes prepare for an ordinary published dependency tarball. No script was executed.
- Absent optional peers: Wrangler workers-types; Miniflare kerberos; workers-utils vitest; ws bufferutil/utf-8-validate; node-fetch encoding. The unenv/workerd peer requirements overlap existing root packages. Do not auto-install optional peers, native Kerberos or WebSocket accelerators.

## Published direct dependencies

| Package | Exact version | Declared licence | Unpacked bytes |
| --- | --- | --- | ---: |
| unenv | 2.0.0-rc.24 | MIT | 625,906 |
| undici | 7.30.2 | MIT | 1,693,130 |
| esbuild | 0.28.2 | MIT | 147,361 |
| workerd | 1.20261129.1 | Apache-2.0 | 5,070,727 |
| miniflare | 5.20261129.0-beta | MIT | 11,906,191 |
| cloudflare | 5.2.0 | Apache-2.0 | 26,387,355 |
| @types/yargs | 17.0.24 | MIT | 59,838 |
| path-to-regexp | 6.3.0 | MIT | 112,042 |
| devtools-protocol | 0.0.1182435 | BSD-3-Clause | 2,665,285 |
| @cloudflare/unenv-preset | 2.16.2 | MIT OR Apache-2.0 | 31,620 |
| @cloudflare/workers-utils | 0.60.0 | MIT OR Apache-2.0 | 1,517,148 |
| @cloudflare/kv-asset-handler | 0.5.1 | MIT OR Apache-2.0 | 168,718 |
| @cspotcode/source-map-support | 0.8.1 | MIT | 102,089 |

Root optional dependency: fsevents 2.3.3. Root optional peer: @cloudflare/workers-types ^5.20261129.1 (not included).

## Runtime/optional metadata inventory

Registry integrity below is a claim to verify against each downloaded archive in a separately approved lock/install review. Only the Wrangler root archive was downloaded and hash-verified in this task. Metadata may change; preserve a reviewed lockfile before future use.

### @cloudflare/kv-asset-handler 0.5.1

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Fkv-asset-handler/0.5.1). Licence: `MIT OR Apache-2.0`; unpacked bytes: 168718. OS/CPU/libc: `{}`.

Integrity: `sha512-48OysfSW3MkQY1XjkhkpPkgrEkOvgfoyHzA2eyX5wpzFpijC02uWigv3hkNdJdT3C7ybW/U17yYHXeR68pLeww==`.

### @cloudflare/unenv-preset 2.16.2

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Funenv-preset/2.16.2). Licence: `MIT OR Apache-2.0`; unpacked bytes: 31620. OS/CPU/libc: `{}`.

Integrity: `sha512-JBP1+Z7ZSNG/d4mRP+y8VC5dka3tZVMLEZRvS+rzQ4DGV1EoxRFQckcJTTkXbHSQiTj0DtNI01Zwb/V2fX0mvQ==`.

peerDependencies: `{"unenv":"2.0.0-rc.24","workerd":">1.20260305.0 <2.0.0-0"}`.

peerDependenciesMeta: `{"workerd":{"optional":true}}`.

### @cloudflare/workerd-darwin-64 1.20261129.1

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Fworkerd-darwin-64/1.20261129.1). Licence: `Apache-2.0`; unpacked bytes: 158817359. OS/CPU/libc: `{"os":["darwin"],"cpu":["x64"]}`.

Integrity: `sha512-3CBFQhU+hPjGUEVuBydhVIlV1vpFG2BR9Xv62LbgIL/DzY8F6oLgA+2iRzN49OZCyUbHFa7WEv766KcL2Amfrg==`.

### @cloudflare/workerd-darwin-arm64 1.20261129.1

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Fworkerd-darwin-arm64/1.20261129.1). Licence: `Apache-2.0`; unpacked bytes: 152414068. OS/CPU/libc: `{"os":["darwin"],"cpu":["arm64"]}`.

Integrity: `sha512-8Jj+pF2yLP9iYEXAtioO6F8S+D9Vn1u/7VDcGxELMxg299cN37xS0JG10mmOTGQbsmabRAV/aKuYwApLufogNA==`.

### @cloudflare/workerd-linux-64 1.20261129.1

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Fworkerd-linux-64/1.20261129.1). Licence: `Apache-2.0`; unpacked bytes: 157243261. OS/CPU/libc: `{"os":["linux"],"cpu":["x64"]}`.

Integrity: `sha512-MDIGDtM+yOV95KNN48GcGbOTl9+ngWVr2J32T09Ou88fdhL4S+vDTAiVMOZsK+ipZWprtBW+crcU7ek2MpXkyQ==`.

### @cloudflare/workerd-linux-arm64 1.20261129.1

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Fworkerd-linux-arm64/1.20261129.1). Licence: `Apache-2.0`; unpacked bytes: 158760210. OS/CPU/libc: `{"os":["linux"],"cpu":["arm64"]}`.

Integrity: `sha512-0U7jPlNHfiAaeD2TROHzzZZUYwSX4SJTu5SA/A89jqlqhBY4raZBlRf1IzQwfYvQwKzmtlvju2ZjguvapwsFqg==`.

### @cloudflare/workerd-windows-64 1.20261129.1

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Fworkerd-windows-64/1.20261129.1). Licence: `Apache-2.0`; unpacked bytes: 113478259. OS/CPU/libc: `{"os":["win32"],"cpu":["x64"]}`.

Integrity: `sha512-Wzli8yhmD7Hj16hCDrwBTfF5L0xt2B/yr09UJFRYs32IVx0gmOYd8d9EhHQ9S4DODAQBKUnMWdZipdqZWK/k0g==`.

### @cloudflare/workers-utils 0.60.0

[Exact registry metadata](https://registry.npmjs.org/@cloudflare%2Fworkers-utils/0.60.0). Licence: `MIT OR Apache-2.0`; unpacked bytes: 1517148. OS/CPU/libc: `{}`.

Integrity: `sha512-E7AmXbkvFNjFiqc/6JctU/Y8pacsAEnc/AzMMWrJfYJz61SGgzp9Q0sk06KGJFrWxifIL5afA0hRnN+1RSNB0Q==`.

dependencies: `{"@cspotcode/source-map-support":"0.8.1","chalk":"5.3.0","dotenv":"16.3.1","undici":"7.30.2"}`.

peerDependencies: `{"vitest":"^4.1.0 || ^5.0.0"}`.

peerDependenciesMeta: `{"vitest":{"optional":true}}`.

### @cspotcode/source-map-support 0.8.1

[Exact registry metadata](https://registry.npmjs.org/@cspotcode%2Fsource-map-support/0.8.1). Licence: `MIT`; unpacked bytes: 102089. OS/CPU/libc: `{}`.

Integrity: `sha512-IchNf6dN4tHoMFIn/7OE8LWZ19Y6q/67Bmf6vnGREv8RSbBVb9LPJxEcnwrcwX6ixSvaiGoomAUvu4YSxXrVgw==`.

dependencies: `{"@jridgewell/trace-mapping":"0.3.9"}`.

### @emnapi/runtime 1.11.3

[Exact registry metadata](https://registry.npmjs.org/@emnapi%2Fruntime/1.11.3). Licence: `MIT`; unpacked bytes: 436901. OS/CPU/libc: `{}`.

Integrity: `sha512-Xz4Tpyki7XyrpbUK1jR1AhdAdaXyhhY4lZ3neLodmhpuWfy2PAQN5B46sAiU4liOXGLkHypn/qU+jvfWSCYYLA==`.

dependencies: `{"tslib":"^2.4.0"}`.

### @esbuild/aix-ppc64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Faix-ppc64/0.28.2). Licence: `MIT`; unpacked bytes: 12618010. OS/CPU/libc: `{"os":["aix"],"cpu":["ppc64"]}`.

Integrity: `sha512-XExcO+dvLKvVtNTibSTBej1NCAbaGhWn9Ww1ZPx80qsahhPFe/8jgWP0IchNe0F3HwkU7n8ejhH8bjonqht8mQ==`.

### @esbuild/android-arm 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fandroid-arm/0.28.2). Licence: `MIT`; unpacked bytes: 14001012. OS/CPU/libc: `{"os":["android"],"cpu":["arm"]}`.

Integrity: `sha512-kXXoiPVVGQcnIYGOeaovwOURpniDBpSq4A03qkQ+BMQqtGG6HYap3xne9C1O1yo4TR3qxlCX5IqqmX6fFo2Lqg==`.

### @esbuild/android-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fandroid-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 11535115. OS/CPU/libc: `{"os":["android"],"cpu":["arm64"]}`.

Integrity: `sha512-5YfKeeI8qWfBZIX+u2xZC3Zlb3Os/gLS2sbEKM+I4ZOcsWmHS2WLysCcQZDAFRslDUU5Oiq44gf6PYN1vGwG5A==`.

### @esbuild/android-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fandroid-x64/0.28.2). Licence: `MIT`; unpacked bytes: 14001012. OS/CPU/libc: `{"os":["android"],"cpu":["x64"]}`.

Integrity: `sha512-O387ite7SzUyCcy3JQX4P4bLtEA7bLLkx+esve5JHnyYfNTxcVpXZo9jhdB0lTKN44gztELTdU7nS8Nr16Fs1Q==`.

### @esbuild/darwin-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fdarwin-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 10591409. OS/CPU/libc: `{"os":["darwin"],"cpu":["arm64"]}`.

Integrity: `sha512-n4KqkOQrraxHJcgjM1RvwbigfQKIKJVpM7xp+KsxiyUSrRdIXnt73VhrPAx0fV44hgfmIVKjxMN9J1t5jySVkw==`.

### @esbuild/darwin-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fdarwin-x64/0.28.2). Licence: `MIT`; unpacked bytes: 11656547. OS/CPU/libc: `{"os":["darwin"],"cpu":["x64"]}`.

Integrity: `sha512-uq6suIWYP37qzGddBKPw5QEQPi6HiLGsO7UmkpfyaYNQ3D+rN6w6WfwH+nuqcGXWvawGwxOEroO4YGnFh95azw==`.

### @esbuild/freebsd-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Ffreebsd-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 10289807. OS/CPU/libc: `{"os":["freebsd"],"cpu":["arm64"]}`.

Integrity: `sha512-n+I0BTSRIoy+d6RPKnEVwql5UwBJolytvY4mAOIEJorKlqgPII8ix6slVVrfZ5Tnj7glIZvloylbB/EJPMWEXw==`.

### @esbuild/freebsd-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Ffreebsd-x64/0.28.2). Licence: `MIT`; unpacked bytes: 11375235. OS/CPU/libc: `{"os":["freebsd"],"cpu":["x64"]}`.

Integrity: `sha512-78XJTJkvPs0kz2w61301PJjXl4g7q3JqiYMZ/M/yVI73EHBrCRTgkhu9oqG7vPqq+a/yadEW8aD+agKlk5xrmg==`.

### @esbuild/linux-arm 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-arm/0.28.2). Licence: `MIT`; unpacked bytes: 10748523. OS/CPU/libc: `{"os":["linux"],"cpu":["arm"]}`.

Integrity: `sha512-XlDnu2q5yoqems+xay6wSAcg9DDD7K9RLKZEBOMZm3ckNpJBvOX20tSfby8KfrrhINDyv9V2YVZKY/SpoGJI8w==`.

### @esbuild/linux-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 10289789. OS/CPU/libc: `{"os":["linux"],"cpu":["arm64"]}`.

Integrity: `sha512-pW4AC0P3it8c7do9MVM4p51FzHzdM/TZrerurgRcHJ2WTa1VQ1CIq18xncfpBJw4ojkiZZrKW2yIBWBP92j6Ug==`.

### @esbuild/linux-ia32 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-ia32/0.28.2). Licence: `MIT`; unpacked bytes: 10769011. OS/CPU/libc: `{"os":["linux"],"cpu":["ia32"]}`.

Integrity: `sha512-CYbnj78HsIeA+DhgUKgFCfvNsTHFhMMrinUrMZpDXJXKN8T3XViTZ/+wtHeVxEWY8ewSzTFN+nRmSwO2tZaLUQ==`.

### @esbuild/linux-loong64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-loong64/0.28.2). Licence: `MIT`; unpacked bytes: 11272845. OS/CPU/libc: `{"os":["linux"],"cpu":["loong64"]}`.

Integrity: `sha512-buwkd8nsph4R+ajRvw0qM5Hja/TXQow3ptzWO2EbG/cqcIkHloRrdlBtQlshyYGTNFvfkfJ5tpPLVkY4DtsPfQ==`.

### @esbuild/linux-mips64el 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-mips64el/0.28.2). Licence: `MIT`; unpacked bytes: 12321441. OS/CPU/libc: `{"os":["linux"],"cpu":["mips64el"]}`.

Integrity: `sha512-ZVykbDyk7519VwiNb9Lcj9m8XM6v5V9uKPvrEMkkEedVewf+0itkhahp4HDpgERXhwLRpWFypsGbG/J8s0QjJA==`.

### @esbuild/linux-ppc64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-ppc64/0.28.2). Licence: `MIT`; unpacked bytes: 11010721. OS/CPU/libc: `{"os":["linux"],"cpu":["ppc64"]}`.

Integrity: `sha512-CAXl+Dtd9UUuJd8pKKdwh6MLm3MUMiqMPmhZ3tTSXPqfyQ3vDl6R5hZdZ/kYojK4ofXtdfSv1tFq8XzWx3heNQ==`.

### @esbuild/linux-riscv64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-riscv64/0.28.2). Licence: `MIT`; unpacked bytes: 10158727. OS/CPU/libc: `{"os":["linux"],"cpu":["riscv64"]}`.

Integrity: `sha512-GeXCej4IQtU1B+QlDV8W/RRvbzI3O/Stss+/bCXv4lZls5WGRtu2a+3JkA3i4qIUlMXpcHebWpF8AkJhATowuA==`.

### @esbuild/linux-s390x 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-s390x/0.28.2). Licence: `MIT`; unpacked bytes: 11534999. OS/CPU/libc: `{"os":["linux"],"cpu":["s390x"]}`.

Integrity: `sha512-3H1weTYZPxt/WOhByszQZybS9w5lKzUn1FDMsgEChbHWQwHYQQRfBxgCcZvPhjHfKyJjIievvMmEUawJrdY9Dg==`.

### @esbuild/linux-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Flinux-x64/0.28.2). Licence: `MIT`; unpacked bytes: 11428465. OS/CPU/libc: `{"os":["linux"],"cpu":["x64"]}`.

Integrity: `sha512-4xTZr1FUmSoQW4XIWmit3tzQrUTZM+N3P0XV8xROKYF50XfI7xeO90+1bZvNwxIufQ9hDQVRJH5YhgPVF8A/HQ==`.

### @esbuild/netbsd-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fnetbsd-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 10290074. OS/CPU/libc: `{"os":["netbsd"],"cpu":["arm64"]}`.

Integrity: `sha512-sSATRjPeDBg3pdgHoQfoYBob11Kk1FGa9lui5RIHZCoCkJa9QKlvl3/vKz2usCmYYjs7ymJR/2Nnsqe+Hjt5nw==`.

### @esbuild/netbsd-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fnetbsd-x64/0.28.2). Licence: `MIT`; unpacked bytes: 11338609. OS/CPU/libc: `{"os":["netbsd"],"cpu":["x64"]}`.

Integrity: `sha512-lqnzCV+mM0gIADaKihiCg6ifgfU2L3h5E33rNQBN1Y4MaVGnzryzmvvf7UHxprpQdE8hpqLolJ9Rl+SkIRDpyw==`.

### @esbuild/openbsd-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fopenbsd-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 10289920. OS/CPU/libc: `{"os":["openbsd"],"cpu":["arm64"]}`.

Integrity: `sha512-AL2qJILH7lNjrDmCQDvdxMfAUIv8KMNZOvrwAQ8i8//ntL9FflhOyMJ8OZSMBb8/AWXe3/5v5S20y3zCoZWKoQ==`.

### @esbuild/openbsd-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fopenbsd-x64/0.28.2). Licence: `MIT`; unpacked bytes: 11375348. OS/CPU/libc: `{"os":["openbsd"],"cpu":["x64"]}`.

Integrity: `sha512-QtiuPytchRyC4rwUKhexJdQKvDuZ6hWloi3igqPQNUJCS1/v9EiO3UTOXR6A3FoMo4fnAKbWJdqaIwhOzh8qEw==`.

### @esbuild/openharmony-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fopenharmony-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 14001036. OS/CPU/libc: `{"os":["openharmony"],"cpu":["arm64"]}`.

Integrity: `sha512-WkhYDmpTjLvGlScA1rwjRUmhl4k8oXR3cIbtqWmELgU/dFeHHlEllxDvdWcNJV9rbzCexB5vz8gtNewWLgCT7Q==`.

### @esbuild/sunos-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fsunos-x64/0.28.2). Licence: `MIT`; unpacked bytes: 11375324. OS/CPU/libc: `{"os":["sunos"],"cpu":["x64"]}`.

Integrity: `sha512-GPMSkTOtMnv2U2F8gxe4Io6qmVs+YKyp832Etqqxr0hFngmXQ3rzwytelm3GIn7T4VviRUlf3sOgBOiTdvaf7g==`.

### @esbuild/win32-arm64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fwin32-arm64/0.28.2). Licence: `MIT`; unpacked bytes: 10425873. OS/CPU/libc: `{"os":["win32"],"cpu":["arm64"]}`.

Integrity: `sha512-PIhhEkE9uPBleRBrQEJpUn7MBnibZzbGzYWPmY3x+YoVg/95zbjB4CxPPOQ8l5tYYM4mMaCthF8/1DIfBQQyWQ==`.

### @esbuild/win32-ia32 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fwin32-ia32/0.28.2). Licence: `MIT`; unpacked bytes: 11052039. OS/CPU/libc: `{"os":["win32"],"cpu":["ia32"]}`.

Integrity: `sha512-YmJbfTlvU7Sdn9BB+4PRES4oB6pxgS37MAONj+hBr/cpXS1aBPKXxNnDbu+QCWPj0o9dgyxeq79g6c5P8KeuYA==`.

### @esbuild/win32-x64 0.28.2

[Exact registry metadata](https://registry.npmjs.org/@esbuild%2Fwin32-x64/0.28.2). Licence: `MIT`; unpacked bytes: 11695109. OS/CPU/libc: `{"os":["win32"],"cpu":["x64"]}`.

Integrity: `sha512-5ebpxr3nWMzrL/rnUI755Jkuee0bHL/Gq0WTF9lvcpv73wAp5eu8MfBUgWK9bhWvZjj7yX8etf/8tI8Ney695g==`.

### @img/colour 1.1.0

[Exact registry metadata](https://registry.npmjs.org/@img%2Fcolour/1.1.0). Licence: `MIT`; unpacked bytes: 73264. OS/CPU/libc: `{}`.

Integrity: `sha512-Td76q7j57o/tLVdgS746cYARfSyxk8iEfRxewL9h4OMzYhbW4TAcppl0mT4eyqXddh6L/jwoM75mo7ixa/pCeQ==`.

### @img/sharp-darwin-arm64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-darwin-arm64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 292231. OS/CPU/libc: `{"os":["darwin"],"cpu":["arm64"]}`.

Integrity: `sha512-QRUlFQ0WxvdWyqqG/WtI3iupfD5rBzmCHXSdPsY91sAtVtTo7Q4cb6zOccZ3gqEqkr0f1As1ehLqmEpDsRf+lg==`.

optionalDependencies: `{"@img/sharp-libvips-darwin-arm64":"1.3.4"}`.

### @img/sharp-darwin-x64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-darwin-x64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 267259. OS/CPU/libc: `{"os":["darwin"],"cpu":["x64"]}`.

Integrity: `sha512-+BR255RhDlpygUpOc/Jdt1nT6DQ3XG/ERo5wbcdOf5Q320dKtPCKPLR1LJs9VGXRaMa8l1uUa0tkCNOXiAxZUw==`.

optionalDependencies: `{"@img/sharp-libvips-darwin-x64":"1.3.4"}`.

### @img/sharp-freebsd-wasm32 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-freebsd-wasm32/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 12416. OS/CPU/libc: `{"os":["freebsd"]}`.

Integrity: `sha512-Y/z91nEZ4uIBX5X3nfTovjU9lHNKFYbL2lpHCLVNmXQK03VIZvXBBt0KxbPGp2SdGSF+2mQU4e+hQaWOt86iAw==`.

dependencies: `{"@img/sharp-wasm32":"0.35.5"}`.

### @img/sharp-libvips-darwin-arm64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-darwin-arm64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 18243502. OS/CPU/libc: `{"os":["darwin"],"cpu":["arm64"]}`.

Integrity: `sha512-5R89nBYiRdUlSWJxPhO+GVtaXzXSxKnRu/xqMn3KTA3L9EB9Oy/P+Nn2f2vlhPuUdy/Zusb2DarbyTpGCfEDuw==`.

### @img/sharp-libvips-darwin-x64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-darwin-x64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 20381445. OS/CPU/libc: `{"os":["darwin"],"cpu":["x64"]}`.

Integrity: `sha512-iR2OKH80yi0U+dUplyh3/xdpFvps6YkCwsXenIJxqxR1v9o+xtKTGbS9H7cps+2Vxjc8B1j96p75NmTGjIhtpQ==`.

### @img/sharp-libvips-linux-arm 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linux-arm/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 15012679. OS/CPU/libc: `{"os":["linux"],"cpu":["arm"],"libc":["glibc"]}`.

Integrity: `sha512-LmRtTsOHuvM2+wlO2Db37dx5MiZhB0FvSunciw48YjdOkZz9KAiRbm8ujeMOA1INqmei5NapFxYEK1D1ZSidmw==`.

### @img/sharp-libvips-linux-arm64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linux-arm64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 18336518. OS/CPU/libc: `{"os":["linux"],"cpu":["arm64"],"libc":["glibc"]}`.

Integrity: `sha512-Y3dgX/6lE2QhQb+Gxy0WZxfg9MEm/JBjamZpS2IklP7xIQoKN4hzAm7KcMVGtaVDt3neE9OKBC7vAfonA/Lr1A==`.

### @img/sharp-libvips-linux-ppc64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linux-ppc64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 19646632. OS/CPU/libc: `{"os":["linux"],"cpu":["ppc64"],"libc":["glibc"]}`.

Integrity: `sha512-Le6boB8Tai0Nis+gIxIpKx68UDVVIqdR8Tin5Yf1z2LJJQLDJvCDRqRu+jC2qCoD+eIomonmOwB4smBRxfVpYQ==`.

### @img/sharp-libvips-linux-riscv64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linux-riscv64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 15148964. OS/CPU/libc: `{"os":["linux"],"cpu":["riscv64"],"libc":["glibc"]}`.

Integrity: `sha512-aHkkIEHPRdQEegJN20MLmGtxYD9R2wQr3Cwpddnu5+YKMt6Uzax7S9h5gpZTo8wyrGuZSlfQ63OevL5mTyOC7Q==`.

### @img/sharp-libvips-linux-s390x 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linux-s390x/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 17356521. OS/CPU/libc: `{"os":["linux"],"cpu":["s390x"],"libc":["glibc"]}`.

Integrity: `sha512-ra/mB6MikESDUO7Yg+Mi95bFBb9GsObURuhnOv3OqknjGe9sZrG8tCe9q0xSIGrtLgvgw0gKnFWcK4blSgQOuQ==`.

### @img/sharp-libvips-linux-x64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linux-x64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 18711101. OS/CPU/libc: `{"os":["linux"],"cpu":["x64"],"libc":["glibc"]}`.

Integrity: `sha512-GJ//SSXbnwSDes02umB3nDJLFcQzw8a18V8fyhqr6tV515tOEMdImjjxj1AoafMRz56F3PHgftnj1QEKSU1zkw==`.

### @img/sharp-libvips-linuxmusl-arm64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linuxmusl-arm64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 18724575. OS/CPU/libc: `{"os":["linux"],"cpu":["arm64"],"libc":["musl"]}`.

Integrity: `sha512-hvulFwtjUcagsis6BBxHwGFwWoNZjgYmULGVrZcyfNbjA8hKILbRxGg15/7w5HDyXHXUos/j6baAWqnCyQ2DWA==`.

### @img/sharp-libvips-linuxmusl-x64 1.3.4

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-libvips-linuxmusl-x64/1.3.4). Licence: `LGPL-3.0-or-later`; unpacked bytes: 18922966. OS/CPU/libc: `{"os":["linux"],"cpu":["x64"],"libc":["musl"]}`.

Integrity: `sha512-6zXKeE/p39I1AmA3cJG35eyBGNqNddLnUXjhwBnsGjFPWqf5VKkDBEqaEkPDoTEtkxwi2vv8Tcr2mDyP4So7Fg==`.

### @img/sharp-linux-arm 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linux-arm/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 219904. OS/CPU/libc: `{"os":["linux"],"cpu":["arm"],"libc":["glibc"]}`.

Integrity: `sha512-LEaXK2WdXVK5ykcw0buWyPMsmLLL2vpHLD6yrNSW+JGEL3BZPA4tpKN6iaMc4AxTTAoaX/sU1rOL51lcIz48ZQ==`.

optionalDependencies: `{"@img/sharp-libvips-linux-arm":"1.3.4"}`.

### @img/sharp-linux-arm64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linux-arm64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 542174. OS/CPU/libc: `{"os":["linux"],"cpu":["arm64"],"libc":["glibc"]}`.

Integrity: `sha512-LYVx5JTsOM2CBzmxreh+nl64/3H6Xb09iSLknqH47z2T2DFFxDeFLP5y4dJwe6H7uGQlHPyEEtIqyo3DYsRwdQ==`.

optionalDependencies: `{"@img/sharp-libvips-linux-arm64":"1.3.4"}`.

### @img/sharp-linux-ppc64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linux-ppc64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 344708. OS/CPU/libc: `{"os":["linux"],"cpu":["ppc64"],"libc":["glibc"]}`.

Integrity: `sha512-QVxAAq8evVRI9ia2vqgwrmWucn5Dfv+JdWzj75pD8omHLPSP7f8p20O8jxzjCcuCEQEOtYOZUmX1hkiZ0kdevA==`.

optionalDependencies: `{"@img/sharp-libvips-linux-ppc64":"1.3.4"}`.

### @img/sharp-linux-riscv64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linux-riscv64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 221634. OS/CPU/libc: `{"os":["linux"],"cpu":["riscv64"],"libc":["glibc"]}`.

Integrity: `sha512-LtdreXguaavKODPIfzJ4kffx7UNt1omwtK0rch4EBbbSTXPnxWmYSayXdLJw0fJzQ97kHt1gL/yh4tvU+nCyRQ==`.

optionalDependencies: `{"@img/sharp-libvips-linux-riscv64":"1.3.4"}`.

### @img/sharp-linux-s390x 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linux-s390x/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 270844. OS/CPU/libc: `{"os":["linux"],"cpu":["s390x"],"libc":["glibc"]}`.

Integrity: `sha512-UZasTOFiYzotTsGOCu42BfUzP6Tu6Do/947iRm1RsLKvlllxwGcn4RN27LibGWceix4Y+Pmw3jsnTcCQIgWjqA==`.

optionalDependencies: `{"@img/sharp-libvips-linux-s390x":"1.3.4"}`.

### @img/sharp-linux-x64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linux-x64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 427138. OS/CPU/libc: `{"os":["linux"],"cpu":["x64"],"libc":["glibc"]}`.

Integrity: `sha512-SxFtLTeJInhAA9Q836kux2vZNeOBQEx658qvbboZScr0wIARym3IcGmW7KpVD5sbVg0Ojy+udFQdayYIZyoNog==`.

optionalDependencies: `{"@img/sharp-libvips-linux-x64":"1.3.4"}`.

### @img/sharp-linuxmusl-arm64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linuxmusl-arm64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 341907. OS/CPU/libc: `{"os":["linux"],"cpu":["arm64"],"libc":["musl"]}`.

Integrity: `sha512-9HbMclmI1zlNkFRs3z9/eBtDjfD0sGlrX1z6b1qwmiFY5ElDLh4BC0LPBdVp7z1DXFiKlIcznf+ZlsuZzLxQqg==`.

optionalDependencies: `{"@img/sharp-libvips-linuxmusl-arm64":"1.3.4"}`.

### @img/sharp-linuxmusl-x64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-linuxmusl-x64/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 313375. OS/CPU/libc: `{"os":["linux"],"cpu":["x64"],"libc":["musl"]}`.

Integrity: `sha512-4KOphqB035HrVdqLZfCgMzzERrQkkzOwRhl4OAkRO1YCldbaFjySXMaK534Mo0V+LndnlJk+sbUyLeU0ULyD1A==`.

optionalDependencies: `{"@img/sharp-libvips-linuxmusl-x64":"1.3.4"}`.

### @img/sharp-wasm32 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-wasm32/0.35.5). Licence: `Apache-2.0 AND LGPL-3.0-or-later AND MIT`; unpacked bytes: 9325870. OS/CPU/libc: `{}`.

Integrity: `sha512-Ptsga1su4tQx+LLF1ECS9U6nz5kmrXKo6XVbtR48Ke3ZRxxgaWBu7IDtEe1quo8hiupwm6WFqxVlXaSf7IINGQ==`.

dependencies: `{"@emnapi/runtime":"^1.11.3"}`.

### @img/sharp-webcontainers-wasm32 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-webcontainers-wasm32/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 12446. OS/CPU/libc: `{"cpu":["wasm32"]}`.

Integrity: `sha512-hfhF/FmoQyTUkA0bIKFOtw536BQSeBMe6BF6QyWlrPxT754+TFLaZ7sKKTfvvM0yJgKgaYTwnFCIZ/GuDw5SUA==`.

dependencies: `{"@img/sharp-wasm32":"0.35.5"}`.

### @img/sharp-win32-arm64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-win32-arm64/0.35.5). Licence: `Apache-2.0 AND LGPL-3.0-or-later`; unpacked bytes: 17022003. OS/CPU/libc: `{"os":["win32"],"cpu":["arm64"]}`.

Integrity: `sha512-X4t7g+7ZA5DKblCBEXGjUqqemj4vczING/5viFwAL8h4N3qYeyjwdCvRLHi4EdOUI+2Z7UFlp1VM+p/AuEtm6Q==`.

### @img/sharp-win32-ia32 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-win32-ia32/0.35.5). Licence: `Apache-2.0 AND LGPL-3.0-or-later`; unpacked bytes: 19132473. OS/CPU/libc: `{"os":["win32"],"cpu":["ia32"]}`.

Integrity: `sha512-5Zm82LoBc43nhwNybZlG7Y1KO//Zhsn306fQl29ZOuStHLGTo3BWL83q3cznX0poxSAMuYL1On/BHBxkBeKr6A==`.

### @img/sharp-win32-x64 0.35.5

[Exact registry metadata](https://registry.npmjs.org/@img%2Fsharp-win32-x64/0.35.5). Licence: `Apache-2.0 AND LGPL-3.0-or-later`; unpacked bytes: 19812379. OS/CPU/libc: `{"os":["win32"],"cpu":["x64"]}`.

Integrity: `sha512-x76eH0vEiHlcMQu8Y8IenntaACtddpT6W0wmXtWrnKcnKI7ME5DdgqhAD6SEWOEl1v2zDvkZDhFA9KnURwpfqg==`.

### @jridgewell/resolve-uri 3.1.3

[Exact registry metadata](https://registry.npmjs.org/@jridgewell%2Fresolve-uri/3.1.3). Licence: `MIT`; unpacked bytes: 53365. OS/CPU/libc: `{}`.

Integrity: `sha512-lhTtjtoEArWBjismtfS761S9Hlyn+nIZqOZVYoZ1Xn82PMNMVnk+jj/NhC4fAXGTs7ydONcJiR5vyQBTMDu27g==`.

### @jridgewell/sourcemap-codec 1.6.0

[Exact registry metadata](https://registry.npmjs.org/@jridgewell%2Fsourcemap-codec/1.6.0). Licence: `MIT`; unpacked bytes: 96626. OS/CPU/libc: `{}`.

Integrity: `sha512-T7jf+5zgsZHwNJ4lvQ7/aezbyk0nNX+zJVWpmHA7VYsEx7a7qr5Rg5IbtJFqkgze5Y2sruq1RUY8Q837Od7iFw==`.

### @jridgewell/trace-mapping 0.3.9

[Exact registry metadata](https://registry.npmjs.org/@jridgewell%2Ftrace-mapping/0.3.9). Licence: `MIT`; unpacked bytes: 92278. OS/CPU/libc: `{}`.

Integrity: `sha512-3Belt6tdc8bPgAtbcmdtNJlirVoTmEb5e2gC94PnkwEW9jI6CAHUeoG85tjWP5WquqfavoMtMwiG4P926ZKKuQ==`.

dependencies: `{"@jridgewell/resolve-uri":"^3.0.3","@jridgewell/sourcemap-codec":"^1.4.10"}`.

### @poppinss/colors 4.1.6

[Exact registry metadata](https://registry.npmjs.org/@poppinss%2Fcolors/4.1.6). Licence: `MIT`; unpacked bytes: 14490. OS/CPU/libc: `{}`.

Integrity: `sha512-H9xkIdFswbS8n1d6vmRd8+c10t2Qe+rZITbbDHHkQixH5+2x1FDGmi/0K+WgWiqQFKPSlIYB7jlH6Kpfn6Fleg==`.

dependencies: `{"kleur":"^4.1.5"}`.

### @poppinss/dumper 0.6.5

[Exact registry metadata](https://registry.npmjs.org/@poppinss%2Fdumper/0.6.5). Licence: `MIT`; unpacked bytes: 104281. OS/CPU/libc: `{}`.

Integrity: `sha512-NBdYIb90J7LfOI32dOewKI1r7wnkiH6m920puQ3qHUeZkxNkQiFnXVWoE6YtFSv6QOiPPf7ys6i+HWWecDz7sw==`.

dependencies: `{"@poppinss/colors":"^4.1.5","@sindresorhus/is":"^7.0.2","supports-color":"^10.0.0"}`.

### @poppinss/exception 1.2.3

[Exact registry metadata](https://registry.npmjs.org/@poppinss%2Fexception/1.2.3). Licence: `MIT`; unpacked bytes: 9835. OS/CPU/libc: `{}`.

Integrity: `sha512-dCED+QRChTVatE9ibtoaxc+WkdzOSjYTKi/+uacHWIsfodVfpsueo3+DKpgU5Px8qXjgmXkSvhXvSCz3fnP9lw==`.

### @sindresorhus/is 7.2.0

[Exact registry metadata](https://registry.npmjs.org/@sindresorhus%2Fis/7.2.0). Licence: `MIT`; unpacked bytes: 106135. OS/CPU/libc: `{}`.

Integrity: `sha512-P1Cz1dWaFfR4IR+U13mqqiGsLFf1KbayybWwdd2vfctdV6hDpUkgCY0nKOLLTMSoRd/jJNjtbqzf13K8DCCXQw==`.

Lifecycle declarations: `{"prepare":"npm run build"}`.

### @speed-highlight/core 1.2.24

[Exact registry metadata](https://registry.npmjs.org/@speed-highlight%2Fcore/1.2.24). Licence: `CC0-1.0`; unpacked bytes: 245751. OS/CPU/libc: `{}`.

Integrity: `sha512-qeW2e1l78afw8VhRPfPQ1Gjj+KU5XFQ/OFV5ti6eTa9bruO7mJyZtA4vw0ofqmA3tKCkROE9xLk3VZoeRc98nw==`.

### @types/node 18.19.130

[Exact registry metadata](https://registry.npmjs.org/@types%2Fnode/18.19.130). Licence: `MIT`; unpacked bytes: 2077996. OS/CPU/libc: `{}`.

Integrity: `sha512-GRaXQx6jGfL8sKfaIDD6OupbIHBr9jv7Jnaml9tB7l4v068PAOXqfcujMMo5PhbIs6ggR1XODELqahT2R8v0fg==`.

dependencies: `{"undici-types":"~5.26.4"}`.

### @types/node 26.6.11

[Exact registry metadata](https://registry.npmjs.org/@types%2Fnode/26.6.11). Licence: `MIT`; unpacked bytes: 2586905. OS/CPU/libc: `{}`.

Integrity: `sha512-uUyQ2XLEz+EXh34lmS3GhKrkqn/8FU7KUiKRpk347At2bmnMVWss45yz8b4FG/tUtmV1tV/+TVkITItPROyeeQ==`.

dependencies: `{"undici-types":"~8.9.0"}`.

### @types/node-fetch 2.6.13

[Exact registry metadata](https://registry.npmjs.org/@types%2Fnode-fetch/2.6.13). Licence: `MIT`; unpacked bytes: 11940. OS/CPU/libc: `{}`.

Integrity: `sha512-QGpRVpzSaUs30JBSGPjOg4Uveu384erbHBoT1zeONvyCfwQxIkUshLAOqN/k9EjGviPRmWTTe6aH2qySWKTVSw==`.

dependencies: `{"@types/node":"*","form-data":"^4.0.4"}`.

### @types/yargs 17.0.24

[Exact registry metadata](https://registry.npmjs.org/@types%2Fyargs/17.0.24). Licence: `MIT`; unpacked bytes: 59838. OS/CPU/libc: `{}`.

Integrity: `sha512-6i0aC7jV6QzQB8ne1joVZ0eSFIstHsCrobmOtghM11yGlH0j43FKL2UhWdELkyps0zuf7qVTUVCCR+tgSlyLLw==`.

dependencies: `{"@types/yargs-parser":"*"}`.

### @types/yargs-parser 21.0.3

[Exact registry metadata](https://registry.npmjs.org/@types%2Fyargs-parser/21.0.3). Licence: `MIT`; unpacked bytes: 8649. OS/CPU/libc: `{}`.

Integrity: `sha512-I4q9QU9MQv4oEOz4tAHJtNz1cwuLxn2F3xcc2iV5WdqLPpUnj30aUuxt1mAxYTG+oe8CZMV/+6rU4S4gRDzqtQ==`.

### abort-controller 3.0.0

[Exact registry metadata](https://registry.npmjs.org/abort-controller/3.0.0). Licence: `MIT`; unpacked bytes: 76297. OS/CPU/libc: `{}`.

Integrity: `sha512-h8lQ8tacZYnR3vNQTgibj+tODHI5/+l06Au2Pcriv/Gmet0eaj4TwWH41sO9wnHDiQsEj19q0drzdWdeAHtweg==`.

dependencies: `{"event-target-shim":"^5.0.0"}`.

### agentkeepalive 4.6.0

[Exact registry metadata](https://registry.npmjs.org/agentkeepalive/4.6.0). Licence: `MIT`; unpacked bytes: 33916. OS/CPU/libc: `{}`.

Integrity: `sha512-kja8j7PjmncONqaTsB8fQ+wE2mSU2DJ9D4XKoJ5PFWIdRMa6SLSN1ff4mOr4jCbfRSsxR4keIiySJU0N9T5hIQ==`.

dependencies: `{"humanize-ms":"^1.2.1"}`.

### async-function 1.0.0

[Exact registry metadata](https://registry.npmjs.org/async-function/1.0.0). Licence: `MIT`; unpacked bytes: 9635. OS/CPU/libc: `{}`.

Integrity: `sha512-hsU18Ae8CDTR6Kgu9DYf0EbCr/a5iGL0rytQDobUcdpYOKokk8LEjVphnXkDkgpi0wYVsqrXuP0bZxJaTqdgoA==`.

### async-generator-function 1.0.0

[Exact registry metadata](https://registry.npmjs.org/async-generator-function/1.0.0). Licence: `MIT`; unpacked bytes: 10554. OS/CPU/libc: `{}`.

Integrity: `sha512-+NAXNqgCrB95ya4Sr66i1CL2hqLVckAk7xwRYWdcm39/ELQ6YNn1aw5r0bdQtqNZgQpEWzc5yc/igXc7aL5SLA==`.

### asynckit 0.4.0

[Exact registry metadata](https://registry.npmjs.org/asynckit/0.4.0). Licence: `MIT`; unpacked bytes: unknown. OS/CPU/libc: `{}`.

Integrity: `sha512-Oei9OH4tRh0YqU3GxhX79dM/mwVgvbZJaSNaRk+bshkj0S5cfHcgYakreBjrHwatXKbz+IoIdYLxrKim2MjW0Q==`.

### call-bind-apply-helpers 1.0.2

[Exact registry metadata](https://registry.npmjs.org/call-bind-apply-helpers/1.0.2). Licence: `MIT`; unpacked bytes: 15952. OS/CPU/libc: `{}`.

Integrity: `sha512-Sp1ablJ0ivDkSzjcaJdxEunN5/XvksFJ2sMBFfq6x0ryhQV/2b/KwFe21cMpmHtPOSij8K99/wSfoEuTObmuMQ==`.

dependencies: `{"es-errors":"^1.3.0","function-bind":"^1.1.2"}`.

### chalk 5.3.0

[Exact registry metadata](https://registry.npmjs.org/chalk/5.3.0). Licence: `MIT`; unpacked bytes: 43736. OS/CPU/libc: `{}`.

Integrity: `sha512-dLitG79d+GV1Nb/VYcCDFivJeK1hiukt9QjRNVOsUtTy1rR1YJsmpGGTZ3qJos+uw7WmWF4wUwBd9jxjocFC2w==`.

### cloudflare 5.2.0

[Exact registry metadata](https://registry.npmjs.org/cloudflare/5.2.0). Licence: `Apache-2.0`; unpacked bytes: 26387355. OS/CPU/libc: `{}`.

Integrity: `sha512-dVzqDpPFYR9ApEC9e+JJshFJZXcw4HzM8W+3DHzO5oy9+8rLC53G7x6fEf9A7/gSuSCxuvndzui5qJKftfIM9A==`.

dependencies: `{"@types/node":"^18.11.18","@types/node-fetch":"^2.6.4","abort-controller":"^3.0.0","agentkeepalive":"^4.2.1","form-data-encoder":"1.7.2","formdata-node":"^4.3.2","node-fetch":"^2.6.7"}`.

### combined-stream 1.0.8

[Exact registry metadata](https://registry.npmjs.org/combined-stream/1.0.8). Licence: `MIT`; unpacked bytes: 11514. OS/CPU/libc: `{}`.

Integrity: `sha512-FQN4MRfuJeHf7cBbBMJFXhKSDq+2kAArBlmRBvcvFE5BB1HZKXtSFASDhdlz9zOYwxh8lDdnvmMOe/+5cdoEdg==`.

dependencies: `{"delayed-stream":"~1.0.0"}`.

### cookie 1.1.1

[Exact registry metadata](https://registry.npmjs.org/cookie/1.1.1). Licence: `MIT`; unpacked bytes: 60539. OS/CPU/libc: `{}`.

Integrity: `sha512-ei8Aos7ja0weRpFzJnEA9UHJ/7XQmqglbRwnf2ATjcB9Wq874VKH9kfjjirM6UhU2/E5fFYadylyhFldcqSidQ==`.

Lifecycle declarations: `{"prepare":"ts-scripts install"}`.

### delayed-stream 1.0.0

[Exact registry metadata](https://registry.npmjs.org/delayed-stream/1.0.0). Licence: `MIT`; unpacked bytes: unknown. OS/CPU/libc: `{}`.

Integrity: `sha512-ZySD7Nf91aLB0RxL4KGrKHBXl7Eds1DAmEdcoVawXnLD7SDhpNgtuII2aAkg7a7QS41jxPSZ17p4VdGnMHk3MQ==`.

### detect-libc 2.1.2

[Exact registry metadata](https://registry.npmjs.org/detect-libc/2.1.2). Licence: `Apache-2.0`; unpacked bytes: 26437. OS/CPU/libc: `{}`.

Integrity: `sha512-Btj2BOOO83o3WyH59e8MgXsxEQVcarkUOpEYrubB0urwnN10yQ364rsiByU11nZlqWYZm05i/of7io4mzihBtQ==`.

### devtools-protocol 0.0.1182435

[Exact registry metadata](https://registry.npmjs.org/devtools-protocol/0.0.1182435). Licence: `BSD-3-Clause`; unpacked bytes: 2665285. OS/CPU/libc: `{}`.

Integrity: `sha512-EmlkWb62wSbQNE1gRZZsi4KZYRaF5Skpp183LhRU7+sadKR06O1dHCjZmFSEG6Kv7P6S/UYLxcY3NlYwqKM99w==`.

### dotenv 16.3.1

[Exact registry metadata](https://registry.npmjs.org/dotenv/16.3.1). Licence: `BSD-2-Clause`; unpacked bytes: 71560. OS/CPU/libc: `{}`.

Integrity: `sha512-IPzF4w4/Rd94bA9imS68tZBaYyBWSCE47V1RGuMrB94iyTOIEwRmVL2x/4An+6mETpLrKJ5hQkB8W4kFAadeIQ==`.

### dunder-proto 1.0.1

[Exact registry metadata](https://registry.npmjs.org/dunder-proto/1.0.1). Licence: `MIT`; unpacked bytes: 13003. OS/CPU/libc: `{}`.

Integrity: `sha512-KIN/nDJBQRcXw0MLVhZE9iQHmG68qAVIBg9CqmUYjmQIhgij9U5MFvrqkUL5FbtyyzZuOeOt0zdeRe4UY7ct+A==`.

dependencies: `{"call-bind-apply-helpers":"^1.0.1","es-errors":"^1.3.0","gopd":"^1.2.0"}`.

### error-stack-parser-es 1.0.5

[Exact registry metadata](https://registry.npmjs.org/error-stack-parser-es/1.0.5). Licence: `MIT`; unpacked bytes: 30049. OS/CPU/libc: `{}`.

Integrity: `sha512-5qucVt2XcuGMcEGgWI7i+yZpmpByQ8J1lHhcL7PwqCwu9FPP3VUXzT4ltHe5i2z9dePwEHcDVOAfSnHsOlCXRA==`.

### es-define-property 1.0.1

[Exact registry metadata](https://registry.npmjs.org/es-define-property/1.0.1). Licence: `MIT`; unpacked bytes: 10217. OS/CPU/libc: `{}`.

Integrity: `sha512-e3nRfgfUZ4rNGL232gUgX06QNyyez04KdjFrF+LTRoOXmrOgFKDg4BCdsjW8EnT69eqdYGmRpJwiPVYNrCaW3g==`.

### es-errors 1.3.0

[Exact registry metadata](https://registry.npmjs.org/es-errors/1.3.0). Licence: `MIT`; unpacked bytes: 12324. OS/CPU/libc: `{}`.

Integrity: `sha512-Zf5H2Kxt2xjTvbJvP2ZWLEICxA6j+hAmMzIlypy4xcBg1vKVnx89Wy0GbS+kf5cwCVFFzdCFh2XSCFNULS6csw==`.

### es-object-atoms 1.1.2

[Exact registry metadata](https://registry.npmjs.org/es-object-atoms/1.1.2). Licence: `MIT`; unpacked bytes: 11967. OS/CPU/libc: `{}`.

Integrity: `sha512-HWcBoN6NileqtSydK2FqHbS/LoDd2pqrnQHLyJzBj4kOp/ky2MWMN694xOfkK8/SnUsW2DH7EfyVlydKCsm1Zw==`.

dependencies: `{"es-errors":"^1.3.0"}`.

### es-set-tostringtag 2.1.0

[Exact registry metadata](https://registry.npmjs.org/es-set-tostringtag/2.1.0). Licence: `MIT`; unpacked bytes: 14544. OS/CPU/libc: `{}`.

Integrity: `sha512-j6vWzfrGVfyXxge+O0x5sh6cvxAog0a/4Rdd2K36zCMV5eJ+/+tOAngRO8cODMNWbVRdVlmGZQL2YS3yR8bIUA==`.

dependencies: `{"es-errors":"^1.3.0","get-intrinsic":"^1.2.6","has-tostringtag":"^1.0.2","hasown":"^2.0.2"}`.

### esbuild 0.28.2

[Exact registry metadata](https://registry.npmjs.org/esbuild/0.28.2). Licence: `MIT`; unpacked bytes: 147361. OS/CPU/libc: `{}`.

Integrity: `sha512-HKVLS8dvII+xoKW9kmqxbRKrnWEXfJJr/FZhhJmiqIB0e053QNYFqOBouTMO/k5sID4MvCiUCvv8b9M4h32wIA==`.

optionalDependencies: `{"@esbuild/aix-ppc64":"0.28.2","@esbuild/android-arm":"0.28.2","@esbuild/android-arm64":"0.28.2","@esbuild/android-x64":"0.28.2","@esbuild/darwin-arm64":"0.28.2","@esbuild/darwin-x64":"0.28.2","@esbuild/freebsd-arm64":"0.28.2","@esbuild/freebsd-x64":"0.28.2","@esbuild/linux-arm":"0.28.2","@esbuild/linux-arm64":"0.28.2","@esbuild/linux-ia32":"0.28.2","@esbuild/linux-loong64":"0.28.2","@esbuild/linux-mips64el":"0.28.2","@esbuild/linux-ppc64":"0.28.2","@esbuild/linux-riscv64":"0.28.2","@esbuild/linux-s390x":"0.28.2","@esbuild/linux-x64":"0.28.2","@esbuild/netbsd-arm64":"0.28.2","@esbuild/netbsd-x64":"0.28.2","@esbuild/openbsd-arm64":"0.28.2","@esbuild/openbsd-x64":"0.28.2","@esbuild/openharmony-arm64":"0.28.2","@esbuild/sunos-x64":"0.28.2","@esbuild/win32-arm64":"0.28.2","@esbuild/win32-ia32":"0.28.2","@esbuild/win32-x64":"0.28.2"}`.

Lifecycle declarations: `{"postinstall":"node install.js"}`.

### event-target-shim 5.0.1

[Exact registry metadata](https://registry.npmjs.org/event-target-shim/5.0.1). Licence: `MIT`; unpacked bytes: 188883. OS/CPU/libc: `{}`.

Integrity: `sha512-i/2XbnSz/uxRCU6+NdVJgKWDTM427+MqYbkQzD321DuCQJUqOuJKIA0IM2+W2xtYHdKOmZ4dR6fExsd4SXL+WQ==`.

### form-data 4.0.6

[Exact registry metadata](https://registry.npmjs.org/form-data/4.0.6). Licence: `MIT`; unpacked bytes: 83901. OS/CPU/libc: `{}`.

Integrity: `sha512-vKatAh4SlVfgbv+YtmhiRjhEMJsYpsG1Y2rMQtR+SVSbytsSD1YGzDIcrAJmdFec88u/+VoGmxnl+80gL1tRCQ==`.

dependencies: `{"asynckit":"^0.4.0","combined-stream":"^1.0.8","es-set-tostringtag":"^2.1.0","hasown":"^2.0.4","mime-types":"^2.1.35"}`.

### form-data-encoder 1.7.2

[Exact registry metadata](https://registry.npmjs.org/form-data-encoder/1.7.2). Licence: `MIT`; unpacked bytes: 47271. OS/CPU/libc: `{}`.

Integrity: `sha512-qfqtYan3rxrnCk1VYaA4H+Ms9xdpPqvLZa6xmMgFvhO32x7/3J/ExcTd6qpxM0vH2GdMI+poehyBZvqfMTto8A==`.

Lifecycle declarations: `{"prepare":"npm run cleanup && npm run build"}`.

### formdata-node 4.4.1

[Exact registry metadata](https://registry.npmjs.org/formdata-node/4.4.1). Licence: `MIT`; unpacked bytes: 87540. OS/CPU/libc: `{}`.

Integrity: `sha512-0iirZp3uVDjVGt9p49aTaqjk84TrglENEDuqfdlZQ1roC9CWlPk6Avf8EEnZNcAqPonwkG35x4n3ww/1THYAeQ==`.

dependencies: `{"node-domexception":"1.0.0","web-streams-polyfill":"4.0.0-beta.3"}`.

Lifecycle declarations: `{"prepare":"npm run cleanup && npm run build"}`.

### fsevents 2.3.3

[Exact registry metadata](https://registry.npmjs.org/fsevents/2.3.3). Licence: `MIT`; unpacked bytes: 173224. OS/CPU/libc: `{"os":["darwin"]}`.

Integrity: `sha512-5xoDfX+fL7faATnagmWPpbFtwh/R77WmMMqqHGS65C3vvB0YHrgF+B1YmZ3441tMj5n63k0212XNoJwzlhffQw==`.

Lifecycle declarations: `{"install":"node-gyp rebuild"}`.

### function-bind 1.1.2

[Exact registry metadata](https://registry.npmjs.org/function-bind/1.1.2). Licence: `MIT`; unpacked bytes: 31427. OS/CPU/libc: `{}`.

Integrity: `sha512-7XHNxH7qX9xG5mIwxkhumTox/MIRNcOgDrxWsMt2pAr23WHp6MrRlN7FBSFpCpr+oVO0F744iUgR82nJMfG2SA==`.

### generator-function 2.0.1

[Exact registry metadata](https://registry.npmjs.org/generator-function/2.0.1). Licence: `MIT`; unpacked bytes: 10078. OS/CPU/libc: `{}`.

Integrity: `sha512-SFdFmIJi+ybC0vjlHN0ZGVGHc3lgE0DxPAT0djjVg+kjOnSqclqmj0KQ7ykTOLP6YxoqOvuAODGdcHJn+43q3g==`.

### get-intrinsic 1.3.1

[Exact registry metadata](https://registry.npmjs.org/get-intrinsic/1.3.1). Licence: `MIT`; unpacked bytes: 47064. OS/CPU/libc: `{}`.

Integrity: `sha512-fk1ZVEeOX9hVZ6QzoBNEC55+Ucqg4sTVwrVuigZhuRPESVFpMyXnd3sbXvPOwp7Y9riVyANiqhEuRF0G1aVSeQ==`.

dependencies: `{"async-function":"^1.0.0","async-generator-function":"^1.0.0","call-bind-apply-helpers":"^1.0.2","es-define-property":"^1.0.1","es-errors":"^1.3.0","es-object-atoms":"^1.1.1","function-bind":"^1.1.2","generator-function":"^2.0.0","get-proto":"^1.0.1","gopd":"^1.2.0","has-symbols":"^1.1.0","hasown":"^2.0.2","math-intrinsics":"^1.1.0"}`.

### get-proto 1.0.1

[Exact registry metadata](https://registry.npmjs.org/get-proto/1.0.1). Licence: `MIT`; unpacked bytes: 10840. OS/CPU/libc: `{}`.

Integrity: `sha512-sTSfBjoXBp89JvIKIefqw7U2CCebsc74kiY6awiGogKtoSGbgjYE/G/+l9sF3MWFPNc9IcoOC4ODfKHfxFmp0g==`.

dependencies: `{"dunder-proto":"^1.0.1","es-object-atoms":"^1.0.0"}`.

### gopd 1.2.0

[Exact registry metadata](https://registry.npmjs.org/gopd/1.2.0). Licence: `MIT`; unpacked bytes: 9869. OS/CPU/libc: `{}`.

Integrity: `sha512-ZUKRh6/kUFoAiTAtTYPZJ3hw9wNxx+BIBOijnlG9PnrJsCcSjs1wyyD6vJpaYtgnzDrKYRSqf3OO6Rfa93xsRg==`.

### has-symbols 1.1.0

[Exact registry metadata](https://registry.npmjs.org/has-symbols/1.1.0). Licence: `MIT`; unpacked bytes: 23409. OS/CPU/libc: `{}`.

Integrity: `sha512-1cDNdwJ2Jaohmb3sg4OmKaMBwuC48sYni5HUw2DvsC8LjGTLK9h+eb1X6RyuOHe4hT0ULCW68iomhjUoKUqlPQ==`.

### has-tostringtag 1.0.2

[Exact registry metadata](https://registry.npmjs.org/has-tostringtag/1.0.2). Licence: `MIT`; unpacked bytes: 17603. OS/CPU/libc: `{}`.

Integrity: `sha512-NqADB8VjPFLM2V0VvHUewwwsw0ZWBaIdgo+ieHtK3hasLz4qeCRjYcqfB6AQrBggRKppKF8L52/VqdVsO47Dlw==`.

dependencies: `{"has-symbols":"^1.0.3"}`.

### hasown 2.0.4

[Exact registry metadata](https://registry.npmjs.org/hasown/2.0.4). Licence: `MIT`; unpacked bytes: 10332. OS/CPU/libc: `{}`.

Integrity: `sha512-T2UbfbBEF32wiepXIsMlTW9+dDYC6wMh/t/vYA4tuOMKqWz/n3vr1NFSxQiyP+zk2mXsoMA/i/7qV6LKut1t1A==`.

dependencies: `{"function-bind":"^1.1.2"}`.

### humanize-ms 1.2.1

[Exact registry metadata](https://registry.npmjs.org/humanize-ms/1.2.1). Licence: `MIT`; unpacked bytes: unknown. OS/CPU/libc: `{}`.

Integrity: `sha512-Fl70vYtsAFb/C06PTS9dZBo7ihau+Tu/DNCk/OyHhea07S+aeMWpFFkUaXRa8fI+ScZbEI8dfSxwY7gxZ9SAVQ==`.

dependencies: `{"ms":"^2.0.0"}`.

### kleur 4.1.5

[Exact registry metadata](https://registry.npmjs.org/kleur/4.1.5). Licence: `MIT`; unpacked bytes: 20250. OS/CPU/libc: `{}`.

Integrity: `sha512-o+NO+8WrRiQEE4/7nwRJhN1HWpVmJm511pBHUxPLtp0BUISzlBplORYSmTclCnJvQq2tKu/sgl3xVpkc7ZWuQQ==`.

### math-intrinsics 1.1.0

[Exact registry metadata](https://registry.npmjs.org/math-intrinsics/1.1.0). Licence: `MIT`; unpacked bytes: 17323. OS/CPU/libc: `{}`.

Integrity: `sha512-/IXtbwEk5HTPyEwyKX6hGkYXxM9nbj64B+ilVJnC/R6B0pH5G4V3b0pVbL7DBj4tkhBAppbQUlf6F6Xl9LHu1g==`.

### mime-db 1.52.0

[Exact registry metadata](https://registry.npmjs.org/mime-db/1.52.0). Licence: `MIT`; unpacked bytes: 205539. OS/CPU/libc: `{}`.

Integrity: `sha512-sPU4uV7dYlvtWJxwwxHD0PuihVNiE7TyAbQ5SWxDCB9mUYvOgroQOwYQQOKPJ8CIbE+1ETVlOoK1UC2nU3gYvg==`.

### mime-types 2.1.35

[Exact registry metadata](https://registry.npmjs.org/mime-types/2.1.35). Licence: `MIT`; unpacked bytes: 18272. OS/CPU/libc: `{}`.

Integrity: `sha512-ZDY+bPm5zTTF+YpCrAU9nK0UgICYPT0QtT1NZWFv4s++TNkcgVaT0g6+4R2uI4MjQjzysHB1zxuWL50hzaeXiw==`.

dependencies: `{"mime-db":"1.52.0"}`.

### miniflare 5.20261129.0-beta

[Exact registry metadata](https://registry.npmjs.org/miniflare/5.20261129.0-beta). Licence: `MIT`; unpacked bytes: 11906191. OS/CPU/libc: `{}`.

Integrity: `sha512-JMvkB+pBXW1pK0FTF4yANLhLfCv0TdwoXeOAkkw/EaQ9+qzJAO5jnEuXFj9lDeBcXXr/5oYkMNHNyOpgxt03Sg==`.

dependencies: `{"@cspotcode/source-map-support":"0.8.1","sharp":"0.35.5","undici":"7.30.2","workerd":"1.20261129.1","ws":"8.21.0","youch":"4.1.0-beta.10"}`.

peerDependencies: `{"kerberos":"^2.0.0"}`.

peerDependenciesMeta: `{"kerberos":{"optional":true}}`.

### ms 2.1.3

[Exact registry metadata](https://registry.npmjs.org/ms/2.1.3). Licence: `MIT`; unpacked bytes: 6721. OS/CPU/libc: `{}`.

Integrity: `sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==`.

### node-domexception 1.0.0

[Exact registry metadata](https://registry.npmjs.org/node-domexception/1.0.0). Licence: `MIT`; unpacked bytes: 29162. OS/CPU/libc: `{}`.

Integrity: `sha512-/jKZoMpw0F8GRwl4/eLROPA3cfcXtLApP0QzLmUT/HuPCZWyB7IY9ZrMeKw2O/nFIqPQB3PVM9aYm0F312AXDQ==`.

### node-fetch 2.7.0

[Exact registry metadata](https://registry.npmjs.org/node-fetch/2.7.0). Licence: `MIT`; unpacked bytes: 162253. OS/CPU/libc: `{}`.

Integrity: `sha512-c4FRfUm/dbcWZ7U+1Wq0AwCyFL+3nt2bEw05wfxSz+DWpWsitgmSgYmy2dQdWyKC1694ELPqMs/YzUSNozLt8A==`.

dependencies: `{"whatwg-url":"^5.0.0"}`.

peerDependencies: `{"encoding":"^0.1.0"}`.

peerDependenciesMeta: `{"encoding":{"optional":true}}`.

Lifecycle declarations: `{"prepare":"npm run build"}`.

### path-to-regexp 6.3.0

[Exact registry metadata](https://registry.npmjs.org/path-to-regexp/6.3.0). Licence: `MIT`; unpacked bytes: 112042. OS/CPU/libc: `{}`.

Integrity: `sha512-Yhpw4T9C6hPpgPeA28us07OJeqZ5EzQTkbfwuhsUg0c237RomFoETJgmp2sa3F/41gfLE6G5cqcYwznmeEeOlQ==`.

Lifecycle declarations: `{"prepare":"ts-scripts install && npm run build"}`.

### pathe 2.0.3

[Exact registry metadata](https://registry.npmjs.org/pathe/2.0.3). Licence: `MIT`; unpacked bytes: 51332. OS/CPU/libc: `{}`.

Integrity: `sha512-WUjGcAqP1gQacoQe+OBJsFA7Ld4DyXuUIjZ5cc75cLHvJ7dtNsTugphxIADwspS+AraAUePCKrSVtPLFj/F88w==`.

### semver 7.8.6

[Exact registry metadata](https://registry.npmjs.org/semver/7.8.6). Licence: `ISC`; unpacked bytes: 118657. OS/CPU/libc: `{}`.

Integrity: `sha512-9lpSSU4Mly3mrtruwLs1eLK6+gzbzqeBFwRNjIjE+9LuDpWdYctrQlQ3ej1Ilgi7gknpsTRnPoLP8DpCHqHIJw==`.

### sharp 0.35.5

[Exact registry metadata](https://registry.npmjs.org/sharp/0.35.5). Licence: `Apache-2.0`; unpacked bytes: 962168. OS/CPU/libc: `{}`.

Integrity: `sha512-Ywn4OnzGukp7CDMrp08RQ50YKmuwG47brZgIVPTvBaaAfQlRlygrRqSrxdCiL9M+LlzLBiJ68IR1QqvzHyjC7g==`.

dependencies: `{"@img/colour":"^1.1.0","detect-libc":"^2.1.2","semver":"^7.8.5"}`.

optionalDependencies: `{"@img/sharp-darwin-arm64":"0.35.5","@img/sharp-darwin-x64":"0.35.5","@img/sharp-freebsd-wasm32":"0.35.5","@img/sharp-libvips-darwin-arm64":"1.3.4","@img/sharp-libvips-darwin-x64":"1.3.4","@img/sharp-libvips-linux-arm":"1.3.4","@img/sharp-libvips-linux-arm64":"1.3.4","@img/sharp-libvips-linux-ppc64":"1.3.4","@img/sharp-libvips-linux-riscv64":"1.3.4","@img/sharp-libvips-linux-s390x":"1.3.4","@img/sharp-libvips-linux-x64":"1.3.4","@img/sharp-libvips-linuxmusl-arm64":"1.3.4","@img/sharp-libvips-linuxmusl-x64":"1.3.4","@img/sharp-linux-arm":"0.35.5","@img/sharp-linux-arm64":"0.35.5","@img/sharp-linux-ppc64":"0.35.5","@img/sharp-linux-riscv64":"0.35.5","@img/sharp-linux-s390x":"0.35.5","@img/sharp-linux-x64":"0.35.5","@img/sharp-linuxmusl-arm64":"0.35.5","@img/sharp-linuxmusl-x64":"0.35.5","@img/sharp-webcontainers-wasm32":"0.35.5","@img/sharp-win32-arm64":"0.35.5","@img/sharp-win32-ia32":"0.35.5","@img/sharp-win32-x64":"0.35.5"}`.

peerDependenciesMeta: `{"@types/node":{"optional":true}}`.

### supports-color 10.2.2

[Exact registry metadata](https://registry.npmjs.org/supports-color/10.2.2). Licence: `MIT`; unpacked bytes: 10717. OS/CPU/libc: `{}`.

Integrity: `sha512-SS+jx45GF1QjgEXQx4NJZV9ImqmO2NPz5FNsIHrsDjh2YsHnawpan7SNQ1o8NuhrbHZy9AZhIoCUiCeaW/C80g==`.

### tr46 0.0.3

[Exact registry metadata](https://registry.npmjs.org/tr46/0.0.3). Licence: `MIT`; unpacked bytes: unknown. OS/CPU/libc: `{}`.

Integrity: `sha512-N3WMsuqV66lT30CrXNbEjx4GEwlow3v6rr4mCcv6prnfwhS01rkgyFdjPNBYd9br7LpXV1+Emh01fHnq2Gdgrw==`.

### tslib 2.9.1

[Exact registry metadata](https://registry.npmjs.org/tslib/2.9.1). Licence: `0BSD`; unpacked bytes: 92088. OS/CPU/libc: `{}`.

Integrity: `sha512-a4Ux9VKuIMHsOS7ENbEq6hK2ZGYIT27Rtl0E4eD9KqwxhKiQeMZE/9xb3IdYwWaSOyIBQLExhQgXDTYoiCxnWA==`.

### undici 7.30.2

[Exact registry metadata](https://registry.npmjs.org/undici/7.30.2). Licence: `MIT`; unpacked bytes: 1693130. OS/CPU/libc: `{}`.

Integrity: `sha512-mLyPQnHwUxaM/rideoK/+KL8DaAJLRl4aBCfmX444aCSLnIaomqPLtNRe2jdCYcsk5wZzXrDIQC8ZeYNRAYyIA==`.

Lifecycle declarations: `{"prepare":"husky && node ./scripts/platform-shell.js"}`.

### undici-types 5.26.5

[Exact registry metadata](https://registry.npmjs.org/undici-types/5.26.5). Licence: `MIT`; unpacked bytes: 73053. OS/CPU/libc: `{}`.

Integrity: `sha512-JlCMO+ehdEIKqlFxk6IfVoAUVmgz7cU7zD/h9XZ0qzeosSHmUJVOzSQvvYSYWXkFXC+IfLKSIffhv0sVZup6pA==`.

### undici-types 8.9.0

[Exact registry metadata](https://registry.npmjs.org/undici-types/8.9.0). Licence: `MIT`; unpacked bytes: 120779. OS/CPU/libc: `{}`.

Integrity: `sha512-KTDyRTYX8sWmKXAikPHHSyc63CRPETMctyjKFupcC6OBLXT3xsN0e9aF7m+mIXutFWpUXuedtowG7iLOzp0kQg==`.

### unenv 2.0.0-rc.24

[Exact registry metadata](https://registry.npmjs.org/unenv/2.0.0-rc.24). Licence: `MIT`; unpacked bytes: 625906. OS/CPU/libc: `{}`.

Integrity: `sha512-i7qRCmY42zmCwnYlh9H2SvLEypEFGye5iRmEMKjcGi7zk9UquigRjFtTLz0TYqr0ZGLZhaMHl/foy1bZR+Cwlw==`.

dependencies: `{"pathe":"^2.0.3"}`.

### web-streams-polyfill 4.0.0-beta.3

[Exact registry metadata](https://registry.npmjs.org/web-streams-polyfill/4.0.0-beta.3). Licence: `MIT`; unpacked bytes: 422901. OS/CPU/libc: `{}`.

Integrity: `sha512-QW95TCTaHmsYfHDybGMwO5IJIM93I/6vTRk+daHTWFPhwh+C8Cg7j7XyKrwrj8Ib6vYXe0ocYNrmzY4xAAN6ug==`.

Lifecycle declarations: `{"prepare":"npm run build"}`.

### webidl-conversions 3.0.1

[Exact registry metadata](https://registry.npmjs.org/webidl-conversions/3.0.1). Licence: `BSD-2-Clause`; unpacked bytes: unknown. OS/CPU/libc: `{}`.

Integrity: `sha512-2JAn3z8AR6rjK8Sm8orRC0h/bcl/DqL7tRPdGZ4I1CjdF+EaMLmYxBHyXuKL849eucPFhvBoxMsflfOb8kxaeQ==`.

### whatwg-url 5.0.0

[Exact registry metadata](https://registry.npmjs.org/whatwg-url/5.0.0). Licence: `MIT`; unpacked bytes: unknown. OS/CPU/libc: `{}`.

Integrity: `sha512-saE57nupxk6v3HY35+jzBwYa0rKSy0XR8JSxZPwgLr7ys0IBzhGviA1/TUGJLmSVqs8pb9AnvICXEuOHLprYTw==`.

dependencies: `{"tr46":"~0.0.3","webidl-conversions":"^3.0.0"}`.

### workerd 1.20261129.1

[Exact registry metadata](https://registry.npmjs.org/workerd/1.20261129.1). Licence: `Apache-2.0`; unpacked bytes: 5070727. OS/CPU/libc: `{}`.

Integrity: `sha512-ASqCkTnd53qhWVKaqkPHOS/KbzaO8ps58nMuvRxfKsQOaXvzf0ncoyCdODEW+ond8tUHArF8Y9h2zfYqXcm8jw==`.

optionalDependencies: `{"@cloudflare/workerd-darwin-64":"1.20261129.1","@cloudflare/workerd-darwin-arm64":"1.20261129.1","@cloudflare/workerd-linux-64":"1.20261129.1","@cloudflare/workerd-linux-arm64":"1.20261129.1","@cloudflare/workerd-windows-64":"1.20261129.1"}`.

Lifecycle declarations: `{"postinstall":"node install.js"}`.

### ws 8.21.0

[Exact registry metadata](https://registry.npmjs.org/ws/8.21.0). Licence: `MIT`; unpacked bytes: 151087. OS/CPU/libc: `{}`.

Integrity: `sha512-Vsp28b7DRcimFQvrqu2Wek3z1iYxDCWqHYB8Qsnk/S4RfaCQzPGPyBNuVjJV3cd6UiKtUtp6sNM77gWvzcCH+g==`.

peerDependencies: `{"bufferutil":"^4.0.1","utf-8-validate":">=5.0.2"}`.

peerDependenciesMeta: `{"bufferutil":{"optional":true},"utf-8-validate":{"optional":true}}`.

### youch 4.1.0-beta.10

[Exact registry metadata](https://registry.npmjs.org/youch/4.1.0-beta.10). Licence: `MIT`; unpacked bytes: 90774. OS/CPU/libc: `{}`.

Integrity: `sha512-rLfVLB4FgQneDr0dv1oddCVZmKjcJ6yX6mS4pU82Mq/Dt9a3cLZQ62pDBL4AUO+uVrCvtWz3ZFUL2HFAFJ/BXQ==`.

dependencies: `{"@poppinss/colors":"^4.1.5","@poppinss/dumper":"^0.6.4","@speed-highlight/core":"^1.2.7","cookie":"^1.0.2","youch-core":"^0.3.3"}`.

### youch-core 0.3.3

[Exact registry metadata](https://registry.npmjs.org/youch-core/0.3.3). Licence: `MIT`; unpacked bytes: 22454. OS/CPU/libc: `{}`.

Integrity: `sha512-ho7XuGjLaJ2hWHoK8yFnsUGy2Y5uDpqSTq1FkHLK4/oqKtyUU1AFbOOxY4IpC9f0fTLjwYbslUz0Po5BpD1wrA==`.

dependencies: `{"@poppinss/exception":"^1.2.2","error-stack-parser-es":"^1.0.5"}`.
