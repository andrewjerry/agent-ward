import { describe, it, expect, beforeEach } from "vitest";
import { LoopGuard } from "../loop-guard.js";
import { enforceWard } from "../enforce.js";
import type { Ward } from "../schema.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeWard(overrides: Partial<Ward> = {}): Ward {
  return {
    version: "1",
    workerId: "worker-loop-test",
    capabilities: [
      {
        service: "github",
        actions: ["list_repos", "get_file", "create_pr"],
      },
    ],
    shell: { enabled: false },
    filesystem: {
      root: "/workspace",
      readOnly: false,
      blockedPaths: [".env*"],
    },
    approvalTriggers: [],
    network: { allowedDomains: ["api.github.com"], denyAll: true },
    budget: { alertAtPercent: 80 },
    durability: { checkpointIntervalMinutes: 15, recoveryStrategy: "resume", maxRetries: 3 },
    scheduling: {
      enabled: false,
      maxFollowUps: 10,
      maxDelayMinutes: 1440,
      minDelayMinutes: 5,
      allowAbsoluteTime: false,
    },
    limits: { maxIdenticalCalls: 5, maxTotalCalls: 30, maxDenials: 10 },
    createdAt: "2026-02-26T00:00:00.000Z",
    createdBy: "test",
    ...overrides,
  };
}

const TOOL = "github_list_repos";
const ARGS = { org: "myorg" };

// ---------------------------------------------------------------------------
// LoopGuard unit tests
// ---------------------------------------------------------------------------

describe("LoopGuard", () => {
  let guard: LoopGuard;

  beforeEach(() => {
    guard = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 });
  });

  it("allows the first two identical calls without warning", () => {
    for (let i = 0; i < 2; i++) {
      const result = guard.check(TOOL, ARGS);
      expect(result.action).toBe("allow");
      guard.record(TOOL, ARGS);
    }
  });

  it("warns on the 3rd identical call", () => {
    for (let i = 0; i < 2; i++) {
      guard.record(TOOL, ARGS);
    }
    const result = guard.check(TOOL, ARGS);
    expect(result.action).toBe("warn");
    if (result.action === "warn") {
      expect(result.count).toBe(3);
      expect(result.message).toContain(TOOL);
      expect(result.message).toContain("3");
    }
  });

  it("warns on the 4th identical call", () => {
    for (let i = 0; i < 3; i++) {
      guard.record(TOOL, ARGS);
    }
    const result = guard.check(TOOL, ARGS);
    expect(result.action).toBe("warn");
  });

  it("blocks on the 5th identical call (maxIdenticalCalls)", () => {
    for (let i = 0; i < 4; i++) {
      guard.record(TOOL, ARGS);
    }
    const result = guard.check(TOOL, ARGS);
    expect(result.action).toBe("block");
    if (result.action === "block") {
      expect(result.count).toBe(5);
      expect(result.message).toContain(TOOL);
      expect(result.message).toContain("5");
    }
  });

  it("blocks on all subsequent calls once threshold is hit", () => {
    for (let i = 0; i < 4; i++) {
      guard.record(TOOL, ARGS);
    }
    // 5th, 6th, 7th...
    for (let i = 5; i <= 7; i++) {
      expect(guard.check(TOOL, ARGS).action).toBe("block");
    }
  });

  it("treats different args to the same tool as distinct", () => {
    for (let i = 0; i < 4; i++) {
      guard.record(TOOL, ARGS);
    }
    // Same tool, different args — should be fresh
    const result = guard.check(TOOL, { org: "other-org" });
    expect(result.action).toBe("allow");
  });

  it("treats different tools with same args as distinct", () => {
    for (let i = 0; i < 4; i++) {
      guard.record(TOOL, ARGS);
    }
    const result = guard.check("github_get_file", ARGS);
    expect(result.action).toBe("allow");
  });

  it("circuit-breaks when total call count reaches maxTotalCalls", () => {
    const limitedGuard = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 5 });

    // Fill up with varied calls (so identical threshold is never hit)
    for (let i = 0; i < 5; i++) {
      limitedGuard.record(TOOL, { seq: i });
    }

    const result = limitedGuard.check(TOOL, { seq: 99 });
    expect(result.action).toBe("circuit_break");
    if (result.action === "circuit_break") {
      expect(result.message).toContain("5");
    }
  });

  it("circuit-break takes priority over identical-call block", () => {
    const limitedGuard = new LoopGuard({ maxIdenticalCalls: 2, maxTotalCalls: 3 });

    // 3 total calls recorded
    for (let i = 0; i < 3; i++) {
      limitedGuard.record(TOOL, ARGS);
    }

    // 4th call — total limit hit AND identical limit hit; circuit_break wins
    const result = limitedGuard.check(TOOL, ARGS);
    expect(result.action).toBe("circuit_break");
  });

  it("tracks totalCallCount correctly", () => {
    expect(guard.totalCallCount).toBe(0);
    guard.record(TOOL, ARGS);
    guard.record(TOOL, { other: true });
    expect(guard.totalCallCount).toBe(2);
  });

  it("getState() returns current call counts and total", () => {
    guard.record(TOOL, ARGS);
    guard.record(TOOL, ARGS);
    guard.record(TOOL, { other: true });
    const state = guard.getState();
    expect(state.totalCalls).toBe(3);
    expect(Object.values(state.callCounts)).toContain(2); // ARGS seen twice
    expect(Object.values(state.callCounts)).toContain(1); // {other:true} seen once
  });

  it("getState() returns empty state for a fresh guard", () => {
    const state = guard.getState();
    expect(state.totalCalls).toBe(0);
    expect(Object.keys(state.callCounts)).toHaveLength(0);
  });

  it("seeds from initial state so prior-chain calls count toward limits", () => {
    // Simulate: previous execution made 4 identical calls (one shy of block threshold of 5)
    const prior = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 });
    for (let i = 0; i < 4; i++) prior.record(TOOL, ARGS);
    const state = prior.getState();

    // New execution seeded from prior state
    const seeded = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 }, state);

    // The very first identical call in the new execution should trigger a block
    expect(seeded.check(TOOL, ARGS).action).toBe("block");
  });

  it("seeded total calls count toward the circuit breaker", () => {
    // Previous execution used ALL 30 total calls — circuit breaker is immediately tripped
    const prior = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 });
    for (let i = 0; i < 30; i++) prior.record(TOOL, { seq: i });
    const state = prior.getState();

    const seeded = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 }, state);
    expect(seeded.check(TOOL, { seq: 999 }).action).toBe("circuit_break");
  });

  it("seeded guard treats new distinct calls as fresh for identical-call counting", () => {
    const prior = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 });
    for (let i = 0; i < 2; i++) prior.record(TOOL, ARGS);
    const state = prior.getState();

    const seeded = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 }, state);
    // Different args — fresh count, should allow
    expect(seeded.check(TOOL, { newArg: true }).action).toBe("allow");
  });

  it("uses default thresholds when no config is provided", () => {
    const defaultGuard = new LoopGuard();

    for (let i = 0; i < 4; i++) {
      defaultGuard.record(TOOL, ARGS);
    }
    expect(defaultGuard.check(TOOL, ARGS).action).toBe("block"); // 5th = block

    const totalGuard = new LoopGuard();
    for (let i = 0; i < 30; i++) {
      totalGuard.record(TOOL, { seq: i });
    }
    expect(totalGuard.check(TOOL, { seq: 999 }).action).toBe("circuit_break");
  });
});

// ---------------------------------------------------------------------------
// enforceWard integration tests
// ---------------------------------------------------------------------------

describe("enforceWard — loop guard integration", () => {
  it("allows calls when no loop guard is provided", () => {
    const ward = makeWard();
    const result = enforceWard(ward, TOOL, ARGS);
    expect(result.action).toBe("allow");
    if (result.action === "allow") {
      expect(result.warning).toBeUndefined();
    }
  });

  it("allows the first calls with no warning", () => {
    const ward = makeWard();
    const guard = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 });

    for (let i = 0; i < 2; i++) {
      const result = enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
      expect(result.action).toBe("allow");
      if (result.action === "allow") {
        expect(result.warning).toBeUndefined();
      }
    }
  });

  it("attaches a warning on the 3rd identical call", () => {
    const ward = makeWard();
    const guard = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 });

    // First two succeed (no warning)
    enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    enforceWard(ward, TOOL, ARGS, { loopGuard: guard });

    // Third call — warn
    const result = enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    expect(result.action).toBe("allow");
    if (result.action === "allow") {
      expect(result.warning).toBeDefined();
      expect(result.warning).toContain(TOOL);
    }
  });

  it("denies the 5th identical call", () => {
    const ward = makeWard();
    const guard = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 30 });

    // Make 4 calls go through
    for (let i = 0; i < 4; i++) {
      enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    }

    // 5th call → block
    const result = enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    expect(result.action).toBe("deny");
    if (result.action === "deny") {
      expect(result.violation.rule).toBe("loop_guard.identical_calls");
    }
  });

  it("circuit-breaks when total call limit is reached", () => {
    const ward = makeWard();
    const guard = new LoopGuard({ maxIdenticalCalls: 5, maxTotalCalls: 5 });

    // Exhaust total calls with varied args
    for (let i = 0; i < 5; i++) {
      enforceWard(ward, TOOL, { seq: i }, { loopGuard: guard });
    }

    // 6th call → circuit break
    const result = enforceWard(ward, TOOL, { seq: 99 }, { loopGuard: guard });
    expect(result.action).toBe("deny");
    if (result.action === "deny") {
      expect(result.violation.rule).toBe("loop_guard.circuit_break");
    }
  });

  it("does not count blocked calls against the total", () => {
    // When block fires, record() is NOT called, so totalCalls stays put
    const ward = makeWard();
    const guard = new LoopGuard({ maxIdenticalCalls: 3, maxTotalCalls: 30 });

    // 2 successful calls
    enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    expect(guard.totalCallCount).toBe(2);

    // 3rd call → block (not recorded)
    const blocked = enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    expect(blocked.action).toBe("deny");
    expect(guard.totalCallCount).toBe(2); // unchanged
  });

  it("respects ward.limits config for thresholds", () => {
    const ward = makeWard({ limits: { maxIdenticalCalls: 2, maxTotalCalls: 10, maxDenials: 10 } });
    const guard = new LoopGuard({
      maxIdenticalCalls: ward.limits?.maxIdenticalCalls,
      maxTotalCalls: ward.limits?.maxTotalCalls,
    });

    // 1st call — allow
    enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    // 2nd call — block (maxIdenticalCalls=2)
    const result = enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    expect(result.action).toBe("deny");
    if (result.action === "deny") {
      expect(result.violation.rule).toBe("loop_guard.identical_calls");
    }
  });

  it("loop guard deny is independent of budget / other checks", () => {
    const ward = makeWard({
      limits: { maxIdenticalCalls: 2, maxTotalCalls: 10, maxDenials: 10 },
      budget: { alertAtPercent: 80 }, // no budget limit
    });
    const guard = new LoopGuard({ maxIdenticalCalls: 2, maxTotalCalls: 10 });

    enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    const result = enforceWard(ward, TOOL, ARGS, { loopGuard: guard });
    expect(result.action).toBe("deny");
    if (result.action === "deny") {
      expect(result.violation.rule).toBe("loop_guard.identical_calls");
    }
  });
});
