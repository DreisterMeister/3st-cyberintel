# Optional native-runtime proposal, not parsed/executed with a downloaded binary.
# Use only in an approved disposable Linux runner. No npm/esbuild or external
# network service. One loopback listener; fixture secret comes from process env.
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "fixture", worker = (
      compatibilityDate = "2026-12-03",
      modules = [
        (name = "fixtures/harness.mjs", esModule = embed "harness.mjs"),
        (name = "fixtures/scenarios.mjs", esModule = embed "scenarios.mjs"),
        (name = "worker.mjs", esModule = embed "../worker.mjs"),
        (name = "admission.mjs", esModule = embed "../admission.mjs"),
        (name = "plans.mjs", esModule = embed "../plans.mjs"),
        (name = "validation.mjs", esModule = embed "../validation.mjs")
      ],
      bindings = [
        (name = "ADMISSION", durableObjectNamespace = "GlobalAdmission"),
        (name = "FIXTURE_AUTH", fromEnvironment = "CYBERINTEL_FIXTURE_AUTH"),
        (name = "EMERGENCY_STOP", json = "true"),
        (name = "API_ENABLED", json = "false"),
        (name = "NVD_ENABLED", json = "false"),
        (name = "FIRST_ENABLED", json = "false"),
        (name = "GITHUB_ENABLED", json = "false"),
        (name = "OSV_ENABLED", json = "false")
      ],
      durableObjectNamespaces = [(className = "GlobalAdmission", uniqueKey = "cyberintel-fixture-v1", enableSql = true)],
      durableObjectStorage = (localDisk = "fixture-state"),
      globalOutbound = "internet"
    )),
    (name = "fixture-state", disk = (path = "./backend/cloudflare/.worker-build/native-fixture-state", writable = true)),
    (name = "internet", network = (allow = [], deny = ["0.0.0.0/0", "::/0"]))
  ],
  sockets = [(name = "http", address = "127.0.0.1:8787", http = (), service = "fixture")]
);
