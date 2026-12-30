import { describe, it, expect } from "vitest";
import { WardSchema } from "../schema.js";

function makeValidWard(overrides: Record<string, unknown> = {}) {
  return {
    version: "1",
    workerId: "worker-123",
    capabilities: [
      {
        service: "github",
        actions: ["list_repos", "get_file"],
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
    durability: {
      checkpointIntervalMinutes: 15,
      recoveryStrategy: "resume",
      maxRetries: 3,
    },
    createdAt: "2026-02-16T00:00:00.000Z",
    createdBy: "user-456",
    ...overrides,
  };
}

describe("WardSchema", () => {
  it("parses a valid ward", () => {
    const result = WardSchema.safeParse(makeValidWard());
    expect(result.success).toBe(true);
  });

  it("rejects invalid version", () => {
    const result = WardSchema.safeParse(makeValidWard({ version: "2" }));
    expect(result.success).toBe(false);
  });

  it("accepts missing workerId (optional field)", () => {
    const ward = makeValidWard();
    delete (ward as Record<string, unknown>).workerId;
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
  });

  it("applies default blockedPaths when not provided", () => {
    const ward = makeValidWard({
      filesystem: { root: "/workspace", readOnly: false },
    });
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.filesystem.blockedPaths).toEqual([
        ".env*",
        "*.pem",
        "*.key",
        ".git/config",
        ".git/hooks/**",
        ".gitconfig",
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".npmrc",
        ".yarnrc",
        ".npmrc.yml",
      ]);
    }
  });

  it("applies default budget alertAtPercent", () => {
    const ward = makeValidWard({ budget: { maxMinutes: 10 } });
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.budget.alertAtPercent).toBe(80);
    }
  });

  it("applies default durability values", () => {
    const ward = makeValidWard({ durability: {} });
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.durability.checkpointIntervalMinutes).toBe(15);
      expect(result.data.durability.recoveryStrategy).toBe("resume");
      expect(result.data.durability.maxRetries).toBe(3);
    }
  });

  it("applies default network denyAll", () => {
    const ward = makeValidWard({
      network: { allowedDomains: ["example.com"] },
    });
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.network.denyAll).toBe(true);
    }
  });

  it("allows capabilities with constraints", () => {
    const ward = makeValidWard({
      capabilities: [
        {
          service: "github",
          actions: ["create_pr"],
          constraints: { allowedRepos: ["org/repo"], branchPattern: "^ai/.*" },
        },
      ],
    });
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
  });

  it("rejects invalid createdAt format", () => {
    const result = WardSchema.safeParse(makeValidWard({ createdAt: "not-a-date" }));
    expect(result.success).toBe(false);
  });

  it("allows shell with allowedCommands and blockedCommands", () => {
    const ward = makeValidWard({
      shell: {
        enabled: true,
        allowedCommands: ["^npm test"],
        blockedCommands: ["rm -rf"],
      },
    });
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
  });

  describe("scheduling", () => {
    it("accepts a valid scheduling config", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 10,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
            requireApprovalAfterN: 5,
          },
        }),
      );
      expect(result.success).toBe(true);
    });

    it("defaults scheduling to disabled when omitted", () => {
      const result = WardSchema.safeParse(makeValidWard({}));
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.scheduling.enabled).toBe(false);
        expect(result.data.scheduling.maxFollowUps).toBe(10);
        expect(result.data.scheduling.maxDelayMinutes).toBe(1440);
        expect(result.data.scheduling.minDelayMinutes).toBe(5);
        expect(result.data.scheduling.allowAbsoluteTime).toBe(false);
      }
    });

    it("accepts requireApprovalAfterN as optional positive integer", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 10,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
            requireApprovalAfterN: 3,
          },
        }),
      );
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.scheduling.requireApprovalAfterN).toBe(3);
      }
    });

    it("rejects requireApprovalAfterN < 1", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
            requireApprovalAfterN: 0,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("rejects requireApprovalAfterN as negative number", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
            requireApprovalAfterN: -1,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("rejects requireApprovalAfterN as non-integer", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
            requireApprovalAfterN: 2.5,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("accepts scheduling without requireApprovalAfterN (optional field)", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 10,
            maxDelayMinutes: 120,
            minDelayMinutes: 5,
            allowAbsoluteTime: false,
          },
        }),
      );
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.scheduling.requireApprovalAfterN).toBeUndefined();
      }
    });

    it("rejects minDelayMinutes < 1", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 0,
            allowAbsoluteTime: true,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("rejects maxFollowUps < 1", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 0,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("rejects maxDelayMinutes > 1440", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 1441,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("rejects maxFollowUps > 100", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 101,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: true,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("defaults contextHandoffThreshold to undefined when omitted (optional)", () => {
      const result = WardSchema.safeParse(makeValidWard({}));
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.scheduling.contextHandoffThreshold).toBeUndefined();
      }
    });

    it("accepts contextHandoffThreshold: 0 (disabled)", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: false,
            contextHandoffThreshold: 0,
          },
        }),
      );
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.scheduling.contextHandoffThreshold).toBe(0);
      }
    });

    it("accepts contextHandoffThreshold: 0.8", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: false,
            contextHandoffThreshold: 0.8,
          },
        }),
      );
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.scheduling.contextHandoffThreshold).toBe(0.8);
      }
    });

    it("rejects contextHandoffThreshold > 1", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: false,
            contextHandoffThreshold: 1.1,
          },
        }),
      );
      expect(result.success).toBe(false);
    });

    it("rejects contextHandoffThreshold < 0", () => {
      const result = WardSchema.safeParse(
        makeValidWard({
          scheduling: {
            enabled: true,
            maxFollowUps: 5,
            maxDelayMinutes: 60,
            minDelayMinutes: 5,
            allowAbsoluteTime: false,
            contextHandoffThreshold: -0.1,
          },
        }),
      );
      expect(result.success).toBe(false);
    });
  });
});
