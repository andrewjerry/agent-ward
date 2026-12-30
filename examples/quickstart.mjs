import { generateKeyPairSync } from "node:crypto";
import {
  LoopGuard,
  WardSchema,
  enforceWard,
  signWard,
  verifyWard,
} from "../dist/index.js";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const privateKeyBase64 = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
const publicKeyBase64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");

const ward = WardSchema.parse({
  version: "1",
  capabilities: [
    {
      service: "github",
      actions: ["list_repos", "get_pr"],
      constraints: { allowedRepos: ["example-org/docs"] },
    },
  ],
  shell: { enabled: false },
  filesystem: { root: "/workspace", readOnly: true },
  approvalTriggers: [],
  network: { allowedDomains: ["api.github.com"], denyAll: true },
  budget: { maxMinutes: 15, alertAtPercent: 80 },
  durability: { checkpointIntervalMinutes: 5, recoveryStrategy: "resume", maxRetries: 2 },
});

const signature = await signWard("wrd_quickstart", ward, privateKeyBase64);
const valid = await verifyWard("wrd_quickstart", ward, signature, publicKeyBase64);
console.log("signature valid:", valid);

const allowed = enforceWard(ward, "github_get_pr", { owner: "example-org", repo: "docs" });
const denied = enforceWard(ward, "shell", { command: "curl https://example.com" });
console.log("github_get_pr:", allowed.action);
console.log("shell:", denied.action, "-", denied.reason);

const guard = new LoopGuard({ maxIdenticalCalls: 3, maxTotalCalls: 10, maxDenials: 5 });
for (let i = 1; i <= 3; i++) {
  const res = guard.check("github_list_repos", { owner: "example-org" });
  if (res.action === "allow" || res.action === "warn") {
    guard.record("github_list_repos", { owner: "example-org" });
  }
  console.log(`loop-guard call ${i}:`, res.action);
}
