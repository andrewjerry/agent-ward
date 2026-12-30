# agent-ward

[![CI](https://github.com/andrewjerry/agent-ward/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/agent-ward/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/agent-ward)](https://www.npmjs.com/package/agent-ward)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)

Ed25519-signed capability policy engine, monotonic override merger, and runaway-loop guard for autonomous AI agents, with `zod` as its sole runtime dependency.

## Quickstart

```bash
npm install agent-ward
```

```js
import { generateKeyPairSync } from "node:crypto";
import { LoopGuard, WardSchema, enforceWard, signWard, verifyWard } from "agent-ward";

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

Optional AI SDK adapter (structural typing, zero runtime dependency on `ai`):

```js
import { stripExecute, createGuardedTools } from "agent-ward/ai-sdk";
```

CLI:

```bash
agent-ward keygen [--out-dir <dir>]
agent-ward sign <ward-id> <spec.json> --key <key-file-or-base64> [--prefix <domainPrefix>]
agent-ward verify <ward-id> <spec.json> --sig <hex> --pub <key-file-or-base64> [--prev-pub <key-file-or-base64>] [--prefix <domainPrefix>]
agent-ward validate <ward.json>
agent-ward diff <old-spec.json> <new-spec.json> [--json] [--no-color]
```

## Scope & Non-Goals

**Does:**
- Validates declarative capability policies (`WardSchema`, `WardSpecSchema`) with closed-world constraint checks across shell, filesystem, network, and GitHub tools.
- Signs and verifies canonical JSON policies using Ed25519 (`node:crypto`) with configurable domain separation (`domainPrefix`, default `"agent-ward-v1"`) and dual-key rotation.
- Enforces monotonic override merging (`mergeWardOverrides`), policy diffing/impact analysis, runaway-loop circuit breaking (`LoopGuard`), a structural `./ai-sdk` adapter, and a local CLI.

**Does not:**
- Provide OS-level sandboxing, symlink resolution (`realpathSync`), or container isolation — callers must resolve real paths and enforce isolation at the runtime boundary.
- Act as an egress proxy, TLS interceptor, or DNS-based SSRF firewall — network checks validate tool arguments only.
- Manage key storage, KMS integration, approval UIs, or persistence for checkpoints and `LoopGuardState`.

## Design Notes

- **Domain separation & fail-closed verification:** Signing material is formatted as `{domainPrefix}:{wardId}:{stableStringify(spec)}`. `domainPrefix` rejects empty strings and colons, and `verifyWard` strictly validates `/^[0-9a-fA-F]{128}$/` so malformed signatures return `false` without throwing.
- **Closed-world constraints:** If a capability declares non-empty `constraints` without a registered validator, `validateConstraints` denies the call rather than silently ignoring the constraint.
- **Per-line shell validation & monotonic overrides:** Multiline shell commands are split and validated line-by-line to prevent newline injection bypasses. `mergeWardOverrides` throws `WardOverrideViolation` if an override attempts to widen any capability, domain, shell flag, write permission, or limit.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
