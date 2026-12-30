import { describe, it, expect } from "vitest";
import {
  mergeWardOverrides,
  validateWardOverrides,
  WardOverrideViolation,
  type WardOverrides,
} from "../merge.js";
import type { WardSpec } from "../schema.js";

function makeBaseWard(): WardSpec {
  return {
    version: "1",
    capabilities: [
      { service: "github", actions: ["list_repos", "create_pr"] },
      { service: "slack", actions: ["send_message", "read_channel"] },
    ],
    shell: { enabled: true },
    filesystem: {
      root: "/workspace",
      readOnly: false,
      blockedPaths: [".env*", "*.pem"],
    },
    approvalTriggers: [{ pattern: "delete_*", requireApproval: true }],
    network: {
      allowedDomains: ["api.github.com", "slack.com"],
      denyAll: false,
    },
    budget: {
      maxMinutes: 60,
      alertAtPercent: 80,
    },
    durability: {
      checkpointIntervalMinutes: 15,
      recoveryStrategy: "resume",
      maxRetries: 3,
    },
    scheduling: {
      enabled: true,
      maxFollowUps: 10,
      maxDelayMinutes: 1440,
      minDelayMinutes: 5,
      allowAbsoluteTime: false,
    },
    limits: {
      maxIdenticalCalls: 5,
      maxTotalCalls: 30,
      maxDenials: 10,
    },
  };
}

// ─── Empty / partial overrides ────────────────────────────────────────────────

describe("mergeWardOverrides — empty overrides", () => {
  it("returns base ward unchanged when overrides is empty", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, {});
    expect(result).toEqual(base);
  });


});

// ─── capabilities ─────────────────────────────────────────────────────────────

describe("mergeWardOverrides — capabilities", () => {
  it("removes an action from a capability", () => {
    const base = makeBaseWard();
    const overrides: WardOverrides = {
      capabilities: [{ service: "github", actions: ["list_repos"] }],
    };
    const result = mergeWardOverrides(base, overrides);
    const githubCap = result.capabilities.find((c) => c.service === "github");
    expect(githubCap?.actions).toEqual(["list_repos"]);
    // slack remains untouched
    const slackCap = result.capabilities.find((c) => c.service === "slack");
    expect(slackCap?.actions).toEqual(["send_message", "read_channel"]);
  });

  it("removes an entire service capability by providing empty actions", () => {
    const base = makeBaseWard();
    const overrides: WardOverrides = {
      capabilities: [{ service: "github", actions: [] }],
    };
    const result = mergeWardOverrides(base, overrides);
    const githubCap = result.capabilities.find((c) => c.service === "github");
    // empty actions = service effectively removed
    expect(githubCap?.actions).toEqual([]);
  });

  it("throws WardOverrideViolation when override adds a new service", () => {
    const base = makeBaseWard();
    const overrides: WardOverrides = {
      capabilities: [{ service: "jira", actions: ["create_issue"] }],
    };
    expect(() => mergeWardOverrides(base, overrides)).toThrow(WardOverrideViolation);
    expect(() => mergeWardOverrides(base, overrides)).toThrow(/capabilities.*jira/i);
  });

  it("throws WardOverrideViolation when override adds actions not in base", () => {
    const base = makeBaseWard();
    const overrides: WardOverrides = {
      capabilities: [{ service: "github", actions: ["list_repos", "delete_repo"] }],
    };
    expect(() => mergeWardOverrides(base, overrides)).toThrow(WardOverrideViolation);
    expect(() => mergeWardOverrides(base, overrides)).toThrow(/delete_repo/i);
  });
});

// ─── shell ────────────────────────────────────────────────────────────────────

describe("mergeWardOverrides — shell", () => {
  it("allows disabling shell when base has it enabled", () => {
    const base = makeBaseWard(); // shell.enabled = true
    const result = mergeWardOverrides(base, { shell: { enabled: false } });
    expect(result.shell.enabled).toBe(false);
  });

  it("throws WardOverrideViolation when override tries to enable shell that base disables", () => {
    const base = { ...makeBaseWard(), shell: { enabled: false } };
    // WardOverrides only allows { enabled?: false }, so we test by constructing a bad override object
    const overrides = { shell: { enabled: true } } as unknown as WardOverrides;
    expect(() => mergeWardOverrides(base, overrides)).toThrow(WardOverrideViolation);
    expect(() => mergeWardOverrides(base, overrides)).toThrow(/shell\.enabled/i);
  });

  it("leaves shell unchanged when override does not specify it", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, { budget: { max_minutes: 30 } });
    expect(result.shell).toEqual(base.shell);
  });
});

// ─── filesystem ───────────────────────────────────────────────────────────────

describe("mergeWardOverrides — filesystem", () => {
  it("allows making filesystem read-only when base is writable", () => {
    const base = makeBaseWard(); // readOnly = false
    const result = mergeWardOverrides(base, { filesystem: { read_only: true } });
    expect(result.filesystem.readOnly).toBe(true);
  });

  it("throws WardOverrideViolation when override tries to make filesystem writable", () => {
    const base = {
      ...makeBaseWard(),
      filesystem: { ...makeBaseWard().filesystem, readOnly: true },
    };
    const overrides = { filesystem: { read_only: false } } as unknown as WardOverrides;
    expect(() => mergeWardOverrides(base, overrides)).toThrow(WardOverrideViolation);
    expect(() => mergeWardOverrides(base, overrides)).toThrow(/filesystem\.read_only/i);
  });

  it("allows adding paths to blockedPaths", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, {
      filesystem: { blocked_paths: ["*.secret"] },
    });
    expect(result.filesystem.blockedPaths).toContain(".env*");
    expect(result.filesystem.blockedPaths).toContain("*.pem");
    expect(result.filesystem.blockedPaths).toContain("*.secret");
  });

  it("does not remove base blocked paths", () => {
    const base = makeBaseWard();
    // Override that only specifies a subset — base paths must remain
    const result = mergeWardOverrides(base, {
      filesystem: { blocked_paths: ["*.secret"] },
    });
    expect(result.filesystem.blockedPaths).toContain(".env*");
  });
});

// ─── network ──────────────────────────────────────────────────────────────────

describe("mergeWardOverrides — network", () => {
  it("allows removing domains from allowedDomains", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, {
      network: { allowed_domains: ["api.github.com"] },
    });
    expect(result.network.allowedDomains).toEqual(["api.github.com"]);
    expect(result.network.allowedDomains).not.toContain("slack.com");
  });

  it("throws WardOverrideViolation when override adds a domain not in base", () => {
    const base = makeBaseWard();
    const overrides: WardOverrides = {
      network: { allowed_domains: ["api.github.com", "evil.com"] },
    };
    expect(() => mergeWardOverrides(base, overrides)).toThrow(WardOverrideViolation);
    expect(() => mergeWardOverrides(base, overrides)).toThrow(/evil\.com/i);
  });

  it("allows setting deny_all to true when base has it false", () => {
    const base = makeBaseWard(); // denyAll = false
    const result = mergeWardOverrides(base, { network: { deny_all: true } });
    expect(result.network.denyAll).toBe(true);
  });

  it("throws WardOverrideViolation when override tries to unset deny_all", () => {
    const base = { ...makeBaseWard(), network: { allowedDomains: [], denyAll: true } };
    const overrides = { network: { deny_all: false } } as unknown as WardOverrides;
    expect(() => mergeWardOverrides(base, overrides)).toThrow(WardOverrideViolation);
    expect(() => mergeWardOverrides(base, overrides)).toThrow(/network\.deny_all/i);
  });
});

// ─── budget ───────────────────────────────────────────────────────────────────

describe("mergeWardOverrides — budget", () => {
  it("allows lowering max_minutes", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, { budget: { max_minutes: 30 } });
    expect(result.budget.maxMinutes).toBe(30);
  });

  it("throws WardOverrideViolation when override increases max_minutes", () => {
    const base = makeBaseWard();
    expect(() => mergeWardOverrides(base, { budget: { max_minutes: 120 } })).toThrow(
      WardOverrideViolation,
    );
    expect(() => mergeWardOverrides(base, { budget: { max_minutes: 120 } })).toThrow(
      /budget\.max_minutes/i,
    );
  });
});

// ─── scheduling ───────────────────────────────────────────────────────────────

describe("mergeWardOverrides — scheduling", () => {
  it("allows lowering max_follow_ups", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, { scheduling: { max_follow_ups: 3 } });
    expect(result.scheduling.maxFollowUps).toBe(3);
  });

  it("throws WardOverrideViolation when override increases max_follow_ups", () => {
    const base = makeBaseWard();
    expect(() => mergeWardOverrides(base, { scheduling: { max_follow_ups: 20 } })).toThrow(
      WardOverrideViolation,
    );
    expect(() => mergeWardOverrides(base, { scheduling: { max_follow_ups: 20 } })).toThrow(
      /scheduling\.max_follow_ups/i,
    );
  });

  it("allows lowering max_delay_minutes", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, { scheduling: { max_delay_minutes: 60 } });
    expect(result.scheduling.maxDelayMinutes).toBe(60);
  });

  it("throws WardOverrideViolation when override increases max_delay_minutes", () => {
    const base = makeBaseWard();
    expect(() => mergeWardOverrides(base, { scheduling: { max_delay_minutes: 2000 } })).toThrow(
      WardOverrideViolation,
    );
    expect(() => mergeWardOverrides(base, { scheduling: { max_delay_minutes: 2000 } })).toThrow(
      /scheduling\.max_delay_minutes/i,
    );
  });
});

// ─── limits ───────────────────────────────────────────────────────────────────

describe("mergeWardOverrides — limits", () => {
  it("allows lowering max_identical_calls", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, { limits: { max_identical_calls: 2 } });
    expect(result.limits?.maxIdenticalCalls).toBe(2);
  });

  it("throws WardOverrideViolation when override increases max_identical_calls", () => {
    const base = makeBaseWard();
    expect(() => mergeWardOverrides(base, { limits: { max_identical_calls: 10 } })).toThrow(
      WardOverrideViolation,
    );
    expect(() => mergeWardOverrides(base, { limits: { max_identical_calls: 10 } })).toThrow(
      /limits\.max_identical_calls/i,
    );
  });

  it("allows lowering max_total_calls", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, { limits: { max_total_calls: 10 } });
    expect(result.limits?.maxTotalCalls).toBe(10);
  });

  it("throws WardOverrideViolation when override increases max_total_calls", () => {
    const base = makeBaseWard();
    expect(() => mergeWardOverrides(base, { limits: { max_total_calls: 50 } })).toThrow(
      WardOverrideViolation,
    );
    expect(() => mergeWardOverrides(base, { limits: { max_total_calls: 50 } })).toThrow(
      /limits\.max_total_calls/i,
    );
  });

  it("allows setting limits when base has no limits defined", () => {
    const base = makeBaseWard();
    base.limits = undefined;
    const result = mergeWardOverrides(base, {
      limits: { max_identical_calls: 3, max_total_calls: 20 },
    });
    expect(result.limits?.maxIdenticalCalls).toBe(3);
    expect(result.limits?.maxTotalCalls).toBe(20);
  });
});

// ─── approval_triggers ────────────────────────────────────────────────────────

describe("mergeWardOverrides — approval_triggers", () => {
  it("allows adding new approval triggers", () => {
    const base = makeBaseWard();
    const result = mergeWardOverrides(base, {
      approval_triggers: [{ pattern: "push_*", requireApproval: true }],
    });
    expect(result.approvalTriggers).toHaveLength(2);
    expect(result.approvalTriggers.some((t) => t.pattern === "push_*")).toBe(true);
    expect(result.approvalTriggers.some((t) => t.pattern === "delete_*")).toBe(true);
  });

  it("does not remove base approval triggers", () => {
    const base = makeBaseWard();
    // Providing triggers in override merges on top of base triggers
    const result = mergeWardOverrides(base, {
      approval_triggers: [{ pattern: "push_*", requireApproval: true }],
    });
    expect(result.approvalTriggers.some((t) => t.pattern === "delete_*")).toBe(true);
  });
});

// ─── validateWardOverrides ────────────────────────────────────────────────────

describe("validateWardOverrides", () => {
  it("returns valid=true and empty violations for valid overrides", () => {
    const base = makeBaseWard();
    const result = validateWardOverrides(base, { budget: { max_minutes: 30 } });
    expect(result.valid).toBe(true);
    expect(result.violations).toHaveLength(0);
  });

  it("returns valid=false with violations for escalation attempt", () => {
    const base = makeBaseWard();
    const result = validateWardOverrides(base, { budget: { max_minutes: 120 } });
    expect(result.valid).toBe(false);
    expect(result.violations.length).toBeGreaterThan(0);
    expect(result.violations[0]).toMatch(/budget\.max_minutes/i);
  });

  it("returns valid=true for empty overrides", () => {
    const base = makeBaseWard();
    const result = validateWardOverrides(base, {});
    expect(result.valid).toBe(true);
    expect(result.violations).toHaveLength(0);
  });

  it("catches capability escalation violations", () => {
    const base = makeBaseWard();
    const result = validateWardOverrides(base, {
      capabilities: [{ service: "jira", actions: ["create_issue"] }],
    });
    expect(result.valid).toBe(false);
    expect(result.violations.some((v) => /jira/i.test(v))).toBe(true);
  });

  it("rejects NaN and Infinity in numeric override bounds", () => {
    const base = makeBaseWard();
    expect(validateWardOverrides(base, { budget: { max_minutes: Number.NaN } }).valid).toBe(false);
    expect(
      validateWardOverrides(base, { budget: { max_minutes: Number.POSITIVE_INFINITY } }).valid,
    ).toBe(false);
    expect(
      validateWardOverrides(base, { scheduling: { max_follow_ups: Number.NaN } }).valid,
    ).toBe(false);
    expect(
      validateWardOverrides(base, { limits: { max_total_calls: Number.POSITIVE_INFINITY } }).valid,
    ).toBe(false);
  });
});
