import { describe, it, expect, vi } from "vitest";
import {
  stripExecute,
  createGuardedTools,
  WardDeniedError,
  WardApprovalRequiredError,
} from "../ai-sdk.js";
import { LoopGuard } from "../loop-guard.js";
import type { Ward } from "../schema.js";

function makeTestWard(overrides: Partial<Ward> = {}): Ward {
  return {
    version: "1",
    capabilities: [
      {
        service: "github",
        actions: ["list_repos", "create_pr"],
      },
    ],
    shell: { enabled: false },
    filesystem: {
      root: "/workspace",
      readOnly: true,
      blockedPaths: [".env*", "*.pem"],
    },
    approvalTriggers: [{ pattern: "github_create_pr", requireApproval: true }],
    network: { allowedDomains: ["api.github.com"], denyAll: true },
    budget: { maxMinutes: 30, alertAtPercent: 80 },
    durability: { checkpointIntervalMinutes: 15, recoveryStrategy: "resume", maxRetries: 3 },
    scheduling: {
      enabled: false,
      maxFollowUps: 5,
      maxDelayMinutes: 60,
      minDelayMinutes: 5,
      allowAbsoluteTime: false,
    },
    ...overrides,
  };
}

describe("stripExecute", () => {
  it("removes execute handlers while preserving metadata", () => {
    const tools = {
      github_list_repos: {
        description: "List repos",
        inputSchema: { type: "object" },
        execute: async () => ["repo-a"],
      },
      descriptor_only: {
        description: "No execute handler",
      },
    };

    const stripped = stripExecute(tools);
    expect("execute" in stripped.github_list_repos).toBe(false);
    expect(stripped.github_list_repos.description).toBe("List repos");
    expect(stripped.github_list_repos.inputSchema).toEqual({ type: "object" });
    expect("execute" in stripped.descriptor_only).toBe(false);
    // Original object must not be mutated
    expect(typeof tools.github_list_repos.execute).toBe("function");
  });
});

describe("createGuardedTools", () => {
  it("executes allowed tools and invokes onDecision", async () => {
    const execute = vi.fn(async (args: Record<string, unknown>) => ({ ok: true, args }));
    const onDecision = vi.fn();
    const guarded = createGuardedTools(
      { github_list_repos: { description: "List repos", execute } },
      makeTestWard(),
      { onDecision },
    );

    const result = await guarded.github_list_repos.execute!({ owner: "acme" });
    expect(result).toEqual({ ok: true, args: { owner: "acme" } });
    expect(execute).toHaveBeenCalledOnce();
    expect(onDecision).toHaveBeenCalledWith(
      "github_list_repos",
      { owner: "acme" },
      expect.objectContaining({ action: "allow" }),
    );
  });

  it("throws WardDeniedError by default when policy denies call", async () => {
    const execute = vi.fn(async (_args: Record<string, unknown>) => "should-not-run");
    const loopGuard = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 10, maxDenials: 3 });
    const guarded = createGuardedTools(
      { shell: { execute } },
      makeTestWard(),
      { getContext: () => ({ loopGuard }) },
    );

    await expect(guarded.shell.execute!({ command: "ls" })).rejects.toBeInstanceOf(WardDeniedError);
    expect(execute).not.toHaveBeenCalled();
    expect(loopGuard.totalDenialCount).toBe(1);
  });

  it("uses custom onDeny handler when provided", async () => {
    const execute = vi.fn(async (_args: Record<string, unknown>) => "should-not-run");
    const guarded = createGuardedTools(
      { shell: { execute } },
      makeTestWard(),
      { onDeny: (_name, _args, decision) => ({ blocked: true, rule: decision.violation.rule }) },
    );

    const result = await guarded.shell.execute!({ command: "id" });
    expect(result).toEqual({ blocked: true, rule: "shell" });
    expect(execute).not.toHaveBeenCalled();
  });

  it("throws WardApprovalRequiredError by default when approval is triggered", async () => {
    const execute = vi.fn(async (_args: Record<string, unknown>) => "should-not-run");
    const guarded = createGuardedTools({ github_create_pr: { execute } }, makeTestWard());

    await expect(guarded.github_create_pr.execute!({ title: "fix" })).rejects.toBeInstanceOf(
      WardApprovalRequiredError,
    );
    expect(execute).not.toHaveBeenCalled();
  });

  it("uses custom onApprovalRequired handler when provided", async () => {
    const execute = vi.fn(async (_args: Record<string, unknown>) => "should-not-run");
    const guarded = createGuardedTools(
      { github_create_pr: { execute } },
      makeTestWard(),
      {
        onApprovalRequired: (_name, _args, decision) => ({
          pending: true,
          trigger: decision.details.trigger,
        }),
      },
    );

    const result = await guarded.github_create_pr.execute!({ title: "fix" });
    expect(result).toEqual({ pending: true, trigger: "github_create_pr" });
    expect(execute).not.toHaveBeenCalled();
  });

  it("passes through tools without an execute function", () => {
    const tools = {
      schema_only: { description: "No execute" },
    };
    const guarded = createGuardedTools(tools, makeTestWard());
    expect(guarded.schema_only.description).toBe("No execute");
    expect("execute" in guarded.schema_only).toBe(false);
  });
});
