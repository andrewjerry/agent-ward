import { describe, it, expect } from "vitest";
import { computeImpact } from "../impact.js";
import type { Ward } from "../schema.js";

function makeWard(overrides: Partial<Ward> = {}): Ward {
  return {
    version: "1",
    workerId: "wkr_test",
    createdAt: new Date().toISOString(),
    createdBy: "user_test",
    capabilities: [],
    shell: { enabled: false },
    filesystem: { root: "/workspace", readOnly: false, blockedPaths: [] },
    approvalTriggers: [],
    network: { allowedDomains: [], denyAll: true },
    budget: { alertAtPercent: 80 },
    durability: { checkpointIntervalMinutes: 15, recoveryStrategy: "resume", maxRetries: 3 },
    scheduling: { enabled: false, maxFollowUps: 10, maxDelayMinutes: 1440, minDelayMinutes: 5, allowAbsoluteTime: false },
    ...overrides,
  };
}

describe("computeImpact", () => {
  it("returns empty array when no agents reference the ward", () => {
    const ward = makeWard();
    const result = computeImpact(ward, { ...ward, capabilities: [{ service: "github", actions: ["list_repos"] }] }, []);
    expect(result).toEqual([]);
  });

  it("marks agent as isNoChange when proposed ward is identical", () => {
    const ward = makeWard({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const agents = [{ id: "agt_1", name: "my-agent", wardOverrides: null }];
    const result = computeImpact(ward, ward, agents);
    expect(result).toHaveLength(1);
    expect(result[0]!.isNoChange).toBe(true);
  });

  it("detects added capability for agent without overrides", () => {
    const current = makeWard({ capabilities: [] });
    const proposed = makeWard({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const agents = [{ id: "agt_1", name: "my-agent", wardOverrides: null }];
    const result = computeImpact(current, proposed, agents);
    expect(result[0]!.permissionChanges.addedCapabilities).toHaveLength(1);
    expect(result[0]!.permissionChanges.addedCapabilities[0]!.service).toBe("github");
    expect(result[0]!.isNoChange).toBe(false);
  });

  it("detects removed capability for agent without overrides", () => {
    const current = makeWard({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const proposed = makeWard({ capabilities: [] });
    const agents = [{ id: "agt_1", name: "my-agent", wardOverrides: null }];
    const result = computeImpact(current, proposed, agents);
    expect(result[0]!.permissionChanges.removedCapabilities).toHaveLength(1);
    expect(result[0]!.isNoChange).toBe(false);
  });

  it("computes effective ward for agent with overrides before diffing", () => {
    // Agent has override that restricts github to only list_repos
    const current = makeWard({
      capabilities: [{ service: "github", actions: ["list_repos", "create_pr"] }],
    });
    const proposed = makeWard({
      capabilities: [{ service: "github", actions: ["list_repos"] }],
    });
    const agents = [
      {
        id: "agt_1",
        name: "restricted-agent",
        wardOverrides: {
          capabilities: [{ service: "github", actions: ["list_repos"] }],
        },
      },
    ];
    // Agent's effective current ward already only has list_repos (due to override)
    // Proposed also only has list_repos → no change for this agent
    const result = computeImpact(current, proposed, agents);
    expect(result[0]!.isNoChange).toBe(true);
  });

  it("reports overrideConflict when proposed ward removes a capability that an agent override references", () => {
    const current = makeWard({
      capabilities: [{ service: "github", actions: ["list_repos"] }],
    });
    // Proposed removes github entirely
    const proposed = makeWard({ capabilities: [] });
    const agents = [
      {
        id: "agt_1",
        name: "agent-with-conflict",
        // Override references github which no longer exists in proposed
        wardOverrides: { capabilities: [{ service: "github", actions: ["list_repos"] }] },
      },
    ];
    const result = computeImpact(current, proposed, agents);
    expect(result[0]!.overrideConflict).toBe(true);
    expect(result[0]!.isNoChange).toBe(false);
  });

  it("handles multiple agents with mixed overrides", () => {
    const current = makeWard({ capabilities: [{ service: "github", actions: ["list_repos", "create_pr"] }] });
    const proposed = makeWard({ capabilities: [{ service: "github", actions: ["list_repos"] }] });
    const agents = [
      { id: "agt_1", name: "unrestricted", wardOverrides: null },
      { id: "agt_2", name: "restricted", wardOverrides: { capabilities: [{ service: "github", actions: ["list_repos"] }] } },
    ];
    const result = computeImpact(current, proposed, agents);
    expect(result).toHaveLength(2);
    // agt_1 loses create_pr
    expect(result.find((r) => r.agentId === "agt_1")!.permissionChanges.changedCapabilities).toHaveLength(1);
    // agt_2 was already restricted to list_repos → no change
    expect(result.find((r) => r.agentId === "agt_2")!.isNoChange).toBe(true);
  });
});
