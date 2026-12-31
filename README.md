# agent-ward

[![CI](https://github.com/andrewjerry/agent-ward/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/agent-ward/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40ajerry%2Fagent-ward)](https://www.npmjs.com/package/@ajerry/agent-ward)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

Ed25519-signed capability policy engine, monotonic override merger, and runaway-loop guard for AI agents. Only runtime dependency is `zod`.

## Quickstart

```bash
npm install @ajerry/agent-ward
```

```js
import { generateKeyPairSync } from "node:crypto";
import { WardSchema, enforceWard, signWard, verifyWard } from "@ajerry/agent-ward";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const priv = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
const pub = publicKey.export({ type: "spki", format: "der" }).toString("base64");

const ward = WardSchema.parse({
  version: "1",
  capabilities: [{ service: "github", actions: ["list_repos", "get_pr"], constraints: { allowedRepos: ["example-org/docs"] } }],
  shell: { enabled: false },
  filesystem: { root: "/workspace", readOnly: true },
  approvalTriggers: [],
  network: { allowedDomains: ["api.github.com"], denyAll: true },
  budget: { maxMinutes: 15, alertAtPercent: 80 },
  durability: { checkpointIntervalMinutes: 5, recoveryStrategy: "resume", maxRetries: 2 },
});

const sig = await signWard("wrd_quickstart", ward, priv);
console.log("signature valid:", await verifyWard("wrd_quickstart", ward, sig, pub));
console.log("github_get_pr:", enforceWard(ward, "github_get_pr", { owner: "example-org", repo: "docs" }).action);
console.log("shell:", enforceWard(ward, "shell", { command: "curl https://example.com" }).action);
```

Run the full example (`npm run quickstart`):

```text
signature valid: true
github_get_pr: allow
shell: deny - Shell access is disabled by ward policy
loop-guard call 1: allow
loop-guard call 2: allow
loop-guard call 3: block
```

Optional AI SDK adapter (structural typing, no runtime dependency on `ai`):

```js
import { stripExecute, createGuardedTools } from "@ajerry/agent-ward/ai-sdk";
```

CLI:

```bash
agent-ward keygen [--out-dir <dir>]
agent-ward sign <ward-id> <spec.json> --key <key-file-or-base64> [--prefix <domainPrefix>]
agent-ward verify <ward-id> <spec.json> --sig <hex> --pub <key-file-or-base64> [--prev-pub <key-file-or-base64>] [--prefix <domainPrefix>]
agent-ward validate <ward.json>
agent-ward diff <old-spec.json> <new-spec.json> [--json] [--no-color]
agent-ward check <ward.json> <tool> '<argsJson>' [--json]
```

`check` evaluates a tool call against `<ward.json>`, prints `allow`, `deny: <reason>`, or `require_approval: <reason>` (or the structured decision object with `--json`), and exits `0` for `allow`, `1` for `deny`, or `2` for `require_approval`.

## Scope

What it handles:
- Declarative capability policies (`WardSchema`, `WardSpecSchema`) with closed-world constraint checks across shell, filesystem, network, and GitHub tools.
- Ed25519 signing and verification (`node:crypto`) with configurable domain separation (`domainPrefix`, default `"agent-ward-v1"`) and dual-key rotation.
- Monotonic override merging (`mergeWardOverrides`), policy diffing/impact analysis, runaway-loop circuit breaking (`LoopGuard`), a structural `./ai-sdk` adapter, and a local CLI.

Out of scope:
- OS-level sandboxing, symlink resolution (`realpathSync`), and container isolation. Callers still need to resolve real paths and isolate execution at the runtime boundary.
- Egress proxying, TLS interception, and DNS-based SSRF filtering. Network checks validate tool arguments only.
- Key storage, KMS integration, approval UIs, and persistence for checkpoints or `LoopGuardState`.

## Design Notes

- **Domain separation and fail-closed verification:** Signing material uses `{domainPrefix}:{wardId}:{stableStringify(spec)}`. `domainPrefix` rejects empty strings and colons, and `verifyWard` returns `false` cleanly for malformed signatures or corrupted public keys instead of throwing.
- **Closed-world constraints:** If a capability declares non-empty `constraints` without a registered validator, `validateConstraints` denies the call rather than silently ignoring it.
- **Shell, path, and network hardening:** Multiline shell commands are checked line by line and control/chaining operators (`;`, `&&`, `||`, `|`, backticks, `$(`, `<`, `>`, `&`) are rejected under `allowedCommands` unless `allowChaining: true` is set. Filesystem paths are normalized with `path.posix.normalize()` before checking `blockedPaths`. Loopback (`localhost`, `127.0.0.1`) requires explicit `allowLocalhost: true` under `denyAll: true`.
- **Finite numeric bounds and monotonic overrides:** `mergeWardOverrides`, `enforceWard`, and `LoopGuard` fail closed on `NaN`/`Infinity` and reject overrides that widen any capability, domain, shell flag, write permission, or limit.

## Companion Stack

`agent-ward` is the policy plane of a 3-layer agent runtime stack:

```mermaid
flowchart LR
  A["1. Policy Plane: agent-ward"] --> B["2. Egress Plane: agent-egress-proxy"]
  B --> C["3. Runtime Verification: agent-sandbox-verify"]
```

- [`agent-ward`](https://github.com/andrewjerry/agent-ward) (`@ajerry/agent-ward`): Ed25519-signed capability policies, monotonic overrides, and `LoopGuard`.
- [`agent-egress-proxy`](https://github.com/andrewjerry/agent-egress-proxy): UID-scoped IPv4/IPv6 `iptables`, DNS-pinned egress allowlists, and late-bound `/_proxy/` credential injection.
- [`agent-sandbox-verify`](https://github.com/andrewjerry/agent-sandbox-verify): In-container runtime checks for filesystem confinement, env scrubbing, egress policy, and SARIF reporting.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
