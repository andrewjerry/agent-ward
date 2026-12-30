import { describe, it, expect } from "vitest";
import { diffWardSpecs, formatWardDiff } from "../diff.js";
import type { WardSpec } from "../schema.js";

// Minimal spec helper
function makeSpec(overrides: Partial<WardSpec> = {}): WardSpec {
  return {
    version: "1",
    capabilities: [],
    shell: { enabled: false },
    filesystem: { root: "/workspace", readOnly: false, blockedPaths: [] },
    approvalTriggers: [],
    network: { allowedDomains: [], denyAll: true },
    budget: { alertAtPercent: 80 },
    durability: { checkpointIntervalMinutes: 15, recoveryStrategy: "resume", maxRetries: 3 },
    scheduling: { enabled: false, maxFollowUps: 10, maxDelayMinutes: 1440, minDelayMinutes: 5, allowAbsoluteTime: false },
    ...overrides,
  } as WardSpec;
}

describe("diffWardSpecs", () => {
  it("returns isEmpty=true for identical specs", () => {
    const spec = makeSpec();
    const diff = diffWardSpecs(spec, spec);
    expect(diff.isEmpty).toBe(true);
  });

  it("detects added capability", () => {
    const a = makeSpec({ capabilities: [] });
    const b = makeSpec({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const diff = diffWardSpecs(a, b);
    expect(diff.isEmpty).toBe(false);
    expect(diff.capabilities.added).toHaveLength(1);
    expect(diff.capabilities.added[0]!.service).toBe("github");
  });

  it("detects removed capability", () => {
    const a = makeSpec({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const b = makeSpec({ capabilities: [] });
    const diff = diffWardSpecs(a, b);
    expect(diff.capabilities.removed).toHaveLength(1);
    expect(diff.capabilities.removed[0]!.service).toBe("github");
  });

  it("detects changed actions on existing capability", () => {
    const a = makeSpec({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const b = makeSpec({ capabilities: [{ service: "github", actions: ["list_repos", "create_pr"] }] });
    const diff = diffWardSpecs(a, b);
    expect(diff.capabilities.added).toHaveLength(0);
    expect(diff.capabilities.removed).toHaveLength(0);
    expect(diff.capabilities.changed).toHaveLength(1);
    expect(diff.capabilities.changed[0]!.service).toBe("github");
    expect(diff.capabilities.changed[0]!.addedActions).toContain("create_pr");
    expect(diff.capabilities.changed[0]!.removedActions).toHaveLength(0);
  });

  it("detects budget change", () => {
    const a = makeSpec({ budget: { alertAtPercent: 80, maxMinutes: 30 } });
    const b = makeSpec({ budget: { alertAtPercent: 80, maxMinutes: 60 } });
    const diff = diffWardSpecs(a, b);
    expect(diff.budget.changed).toContainEqual({ field: "maxMinutes", from: 30, to: 60 });
  });

  it("detects network domain changes", () => {
    const a = makeSpec({ network: { allowedDomains: ["api.github.com"], denyAll: true } });
    const b = makeSpec({ network: { allowedDomains: ["api.github.com", "api.slack.com"], denyAll: true } });
    const diff = diffWardSpecs(a, b);
    expect(diff.network.addedDomains).toContain("api.slack.com");
    expect(diff.network.removedDomains).toHaveLength(0);
  });

  it("detects denyAll change", () => {
    const a = makeSpec({ network: { allowedDomains: [], denyAll: false } });
    const b = makeSpec({ network: { allowedDomains: [], denyAll: true } });
    const diff = diffWardSpecs(a, b);
    expect(diff.network.denyAllChanged).toEqual({ from: false, to: true });
  });

  it("detects added approval trigger", () => {
    const a = makeSpec({ approvalTriggers: [] });
    const b = makeSpec({ approvalTriggers: [{ pattern: "*.delete", requireApproval: true }] });
    const diff = diffWardSpecs(a, b);
    expect(diff.approvalTriggers.added).toHaveLength(1);
  });

  it("detects shell enablement change", () => {
    const a = makeSpec({ shell: { enabled: false } });
    const b = makeSpec({ shell: { enabled: true, allowedCommands: ["git"] } });
    const diff = diffWardSpecs(a, b);
    expect(diff.shell.changed.some((c) => c.field === "enabled")).toBe(true);
  });

  it("detects permissionGroups changes", () => {
    const a = makeSpec({ permissionGroups: ["code-review"] });
    const b = makeSpec({ permissionGroups: ["code-review", "slack-read"] });
    const diff = diffWardSpecs(a, b);
    expect(diff.permissionGroups.added).toContain("slack-read");
    expect(diff.permissionGroups.removed).toHaveLength(0);
  });

  it("detects removed approval trigger", () => {
    const a = makeSpec({ approvalTriggers: [{ pattern: "*.delete", requireApproval: true }] });
    const b = makeSpec({ approvalTriggers: [] });
    const diff = diffWardSpecs(a, b);
    expect(diff.approvalTriggers.removed).toHaveLength(1);
  });

  it("detects changed approval trigger", () => {
    const a = makeSpec({ approvalTriggers: [{ pattern: "*.delete", requireApproval: true }] });
    const b = makeSpec({ approvalTriggers: [{ pattern: "*.delete", requireApproval: false }] });
    const diff = diffWardSpecs(a, b);
    expect(diff.approvalTriggers.changed).toHaveLength(1);
    expect(diff.approvalTriggers.changed[0]!.from.requireApproval).toBe(true);
    expect(diff.approvalTriggers.changed[0]!.to.requireApproval).toBe(false);
  });

  it("detects constraint changes on existing capability", () => {
    const a = makeSpec({ capabilities: [{
      service: "github", actions: ["list_repos"],
      constraints: { org: "acme" },
    }] });
    const b = makeSpec({ capabilities: [{
      service: "github", actions: ["list_repos"],
      constraints: { org: "globex" },
    }] });
    const diff = diffWardSpecs(a, b);
    expect(diff.capabilities.changed).toHaveLength(1);
    expect(diff.capabilities.changed[0]!.constraintsChanged).toBe(true);
  });
});

describe("formatWardDiff", () => {
  it("returns empty string for empty diff", () => {
    const spec = makeSpec();
    const diff = diffWardSpecs(spec, spec);
    const output = formatWardDiff(diff, { color: false });
    expect(output).toBe("");
  });

  it("formats added capability with + prefix", () => {
    const a = makeSpec({ capabilities: [] });
    const b = makeSpec({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const diff = diffWardSpecs(a, b);
    const output = formatWardDiff(diff, { color: false });
    expect(output).toContain("+ github");
    expect(output).toContain("capabilities");
  });

  it("formats budget change with ~ prefix", () => {
    const a = makeSpec({ budget: { alertAtPercent: 80, maxMinutes: 30 } });
    const b = makeSpec({ budget: { alertAtPercent: 80, maxMinutes: 60 } });
    const diff = diffWardSpecs(a, b);
    const output = formatWardDiff(diff, { color: false });
    expect(output).toContain("~");
    expect(output).toContain("maxMinutes");
    expect(output).toContain("30");
    expect(output).toContain("60");
  });

  it("returns JSON when json option is set", () => {
    const a = makeSpec({ capabilities: [] });
    const b = makeSpec({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const diff = diffWardSpecs(a, b);
    const output = formatWardDiff(diff, { json: true });
    expect(() => JSON.parse(output)).not.toThrow();
    const parsed = JSON.parse(output);
    expect(parsed.capabilities).toBeDefined();
  });

  it("includes ANSI escape codes with color enabled (default)", () => {
    const a = makeSpec({ capabilities: [] });
    const b = makeSpec({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const diff = diffWardSpecs(a, b);
    const output = formatWardDiff(diff); // default options, color on
    expect(output).toContain("\x1b[32m"); // green for additions
  });
});
