import { describe, it, expect } from "vitest";
import { validateWard, validatePermissionGroupConsistency, validateRollback } from "../validate.js";
import type { Ward } from "../schema.js";

function makeValidInput() {
  return {
    version: "1",
    workerId: "worker-123",
    capabilities: [{ service: "github", actions: ["list_repos"] }],
    shell: { enabled: false },
    filesystem: { root: "/workspace" },
    approvalTriggers: [],
    network: { allowedDomains: ["api.github.com"] },
    budget: {},
    durability: {},
    createdAt: "2026-02-16T00:00:00.000Z",
    createdBy: "user-456",
  };
}

describe("validateWard", () => {
  it("returns success for valid input", () => {
    const result = validateWard(makeValidInput());
    expect(result.success).toBe(true);
    expect(result.data).toBeDefined();
    expect(result.errors).toBeUndefined();
  });

  it("returns errors for invalid input", () => {
    const result = validateWard({ version: "99" });
    expect(result.success).toBe(false);
    expect(result.errors).toBeDefined();
    expect(result.errors!.length).toBeGreaterThan(0);
  });

  it("returns field-level paths in errors", () => {
    const input = makeValidInput();
    (input as Record<string, unknown>).version = "99";
    const result = validateWard(input);
    expect(result.success).toBe(false);
    const versionError = result.errors!.find((e) => e.path === "version");
    expect(versionError).toBeDefined();
  });

  it("returns errors for missing required fields", () => {
    const result = validateWard({});
    expect(result.success).toBe(false);
    expect(result.errors!.length).toBeGreaterThan(0);
  });

  it("applies defaults and returns data", () => {
    const result = validateWard(makeValidInput());
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data!.budget.alertAtPercent).toBe(80);
      expect(result.data!.network.denyAll).toBe(true);
    }
  });

  it("accepts ward with matching permissionGroups and capabilities", () => {
    const input = {
      ...makeValidInput(),
      capabilities: [
        { service: "github", actions: ["list_repos", "get_file", "get_pr", "add_comment"] },
      ],
      permissionGroups: ["code-review"],
    };
    const result = validateWard(input);
    expect(result.success).toBe(true);
  });

  it("rejects ward where permissionGroups require actions not in capabilities", () => {
    const input = {
      ...makeValidInput(),
      capabilities: [{ service: "github", actions: ["list_repos"] }],
      permissionGroups: ["code-review"],
    };
    const result = validateWard(input);
    expect(result.success).toBe(false);
    expect(result.errors).toBeDefined();
    expect(result.errors![0].message).toContain("get_file");
  });

  it("rejects ward where permissionGroups require a service not in capabilities", () => {
    const input = {
      ...makeValidInput(),
      capabilities: [{ service: "github", actions: ["list_repos"] }],
      permissionGroups: ["slack-read"],
    };
    const result = validateWard(input);
    expect(result.success).toBe(false);
    expect(result.errors![0].message).toContain("slack");
  });

  it("passes validation when permissionGroups is empty", () => {
    const input = {
      ...makeValidInput(),
      permissionGroups: [],
    };
    const result = validateWard(input);
    expect(result.success).toBe(true);
  });

  it("passes validation when permissionGroups is undefined", () => {
    const result = validateWard(makeValidInput());
    expect(result.success).toBe(true);
  });
});

describe("validatePermissionGroupConsistency", () => {
  function makeWard(overrides: Partial<Ward> = {}): Ward {
    return {
      version: "1",
      workerId: "w-1",
      capabilities: [
        { service: "github", actions: ["list_repos", "get_file", "get_pr", "add_comment"] },
      ],
      shell: { enabled: false },
      filesystem: { root: "/workspace", readOnly: false, blockedPaths: [".env*"] },
      approvalTriggers: [],
      network: { allowedDomains: ["api.github.com"], denyAll: true },
      budget: { alertAtPercent: 80 },
      durability: {
        checkpointIntervalMinutes: 15,
        recoveryStrategy: "resume",
        maxRetries: 3,
      },
      scheduling: {
        enabled: false,
        maxFollowUps: 10,
        maxDelayMinutes: 1440,
        minDelayMinutes: 5,
        allowAbsoluteTime: false,
      },
      createdAt: "2026-02-22T00:00:00.000Z",
      createdBy: "user-1",
      ...overrides,
    };
  }

  it("returns no errors when no permissionGroups are set", () => {
    const errors = validatePermissionGroupConsistency(makeWard());
    expect(errors).toEqual([]);
  });

  it("returns no errors when capabilities match permission groups", () => {
    const ward = makeWard({
      capabilities: [
        { service: "github", actions: ["list_repos", "get_file", "get_pr", "add_comment"] },
      ],
      permissionGroups: ["code-review"],
    });
    const errors = validatePermissionGroupConsistency(ward);
    expect(errors).toEqual([]);
  });

  it("allows capabilities to have extra actions beyond what groups require", () => {
    const ward = makeWard({
      capabilities: [
        {
          service: "github",
          actions: ["list_repos", "get_file", "get_pr", "add_comment", "create_pr", "merge_pr"],
        },
      ],
      permissionGroups: ["code-review"],
    });
    const errors = validatePermissionGroupConsistency(ward);
    expect(errors).toEqual([]);
  });

  it("returns errors when capabilities are missing required actions", () => {
    const ward = makeWard({
      capabilities: [{ service: "github", actions: ["list_repos"] }],
      permissionGroups: ["code-review"],
    });
    const errors = validatePermissionGroupConsistency(ward);
    expect(errors.length).toBeGreaterThan(0);
    expect(errors[0].path).toBe("capabilities");
  });

  it("returns errors when a required service is missing entirely", () => {
    const ward = makeWard({
      capabilities: [{ service: "github", actions: ["list_repos"] }],
      permissionGroups: ["slack-read"],
    });
    const errors = validatePermissionGroupConsistency(ward);
    expect(errors.length).toBe(1);
    expect(errors[0].message).toContain("slack");
  });

  it("validates multiple permission groups", () => {
    const ward = makeWard({
      capabilities: [
        { service: "github", actions: ["list_repos", "get_file", "get_pr", "add_comment"] },
        { service: "slack", actions: ["list_channels", "read_channel", "search"] },
      ],
      permissionGroups: ["code-review", "slack-read"],
    });
    const errors = validatePermissionGroupConsistency(ward);
    expect(errors).toEqual([]);
  });

  it("ignores unknown permission group slugs", () => {
    const ward = makeWard({
      permissionGroups: ["nonexistent-group"],
    });
    const errors = validatePermissionGroupConsistency(ward);
    expect(errors).toEqual([]);
  });
});

describe("validateRollback", () => {
  it("returns valid for a target version in the list", () => {
    const result = validateRollback(3, [1, 2, 3, 4]);
    expect(result.valid).toBe(true);
    expect(result.error).toBeUndefined();
  });

  it("returns invalid for a non-integer target", () => {
    const result = validateRollback(1.5, [1, 2]);
    expect(result.valid).toBe(false);
    expect(result.error).toContain("positive integer");
  });

  it("returns invalid for zero", () => {
    const result = validateRollback(0, [1, 2]);
    expect(result.valid).toBe(false);
  });

  it("returns invalid for a negative number", () => {
    const result = validateRollback(-1, [1, 2]);
    expect(result.valid).toBe(false);
  });

  it("returns invalid when target version does not exist", () => {
    const result = validateRollback(99, [1, 2, 3]);
    expect(result.valid).toBe(false);
    expect(result.error).toContain("99");
  });

  it("returns invalid when available versions list is empty", () => {
    const result = validateRollback(1, []);
    expect(result.valid).toBe(false);
  });
});
