import { describe, it, expect } from "vitest";
import { enforceWard, canPerform, getApprovalPolicy } from "../enforce.js";
import type { Ward } from "../schema.js";

function createDefaultPermissiveWard(workerId: string, createdBy: string): Ward {
  return {
    version: "1",
    workerId,
    createdBy,
    isDefault: true,
    capabilities: [],
    shell: { enabled: true },
    filesystem: {
      root: "/workspace",
      readOnly: false,
      blockedPaths: [".env*", "*.pem", "*.key", ".git/config"],
    },
    approvalTriggers: [],
    network: { allowedDomains: [], denyAll: false },
    budget: { maxMinutes: 60, alertAtPercent: 80 },
    durability: { checkpointIntervalMinutes: 15, recoveryStrategy: "resume", maxRetries: 3 },
    scheduling: {
      enabled: false,
      maxFollowUps: 10,
      maxDelayMinutes: 1440,
      minDelayMinutes: 5,
      allowAbsoluteTime: false,
    },
  };
}

function makeWard(overrides: Partial<Ward> = {}): Ward {
  return {
    version: "1",
    workerId: "worker-123",
    capabilities: [
      {
        service: "github",
        actions: ["list_repos", "get_file", "create_pr", "add_comment"],
        constraints: {
          allowedRepos: ["myorg/api", "myorg/frontend"],
          branchPattern: "^ai/.*",
          readOnlyRepos: ["myorg/infrastructure"],
        },
      },
    ],
    shell: {
      enabled: true,
      allowedCommands: ["^npm (test|run lint)", "^git (log|diff|status)"],
      blockedCommands: ["rm\\s+-rf", "sudo"],
    },
    filesystem: {
      root: "/workspace",
      readOnly: false,
      blockedPaths: [".env*", "*.pem", "*.key", ".git/config"],
    },
    approvalTriggers: [
      { pattern: "github_create_pr", requireApproval: true },
      { pattern: "*_delete_*", requireApproval: true },
    ],
    network: { allowedDomains: ["api.github.com"], denyAll: true },
    budget: { maxMinutes: 60, alertAtPercent: 80 },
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
    createdAt: "2026-02-16T00:00:00.000Z",
    createdBy: "user-456",
    ...overrides,
  };
}

describe("enforceWard", () => {
  describe("budget enforcement", () => {
    it("denies when time budget is exceeded", () => {
      const ward = makeWard();
      const result = enforceWard(
        ward,
        "github_list_repos",
        {},
        {
          currentMinutes: 61,
        },
      );
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("Time budget exceeded");
    });

    it("allows when within budget", () => {
      const ward = makeWard();
      const result = enforceWard(
        ward,
        "github_list_repos",
        {},
        {
          currentMinutes: 30,
        },
      );
      expect(result.action).toBe("allow");
    });

    it("returns budget warning for time threshold", () => {
      const ward = makeWard({
        budget: { maxMinutes: 60, alertAtPercent: 80 },
      });
      const result = enforceWard(
        ward,
        "github_list_repos",
        {},
        {
          currentMinutes: 50,
        },
      );
      expect(result.action).toBe("allow");
      expect(result.action === "allow" && result.warning).toContain("Budget alert");
      expect(result.action === "allow" && result.warning).toContain("time used");
    });

    it("does not return warning when below alertAtPercent", () => {
      const ward = makeWard({ budget: { maxMinutes: 60, alertAtPercent: 80 } });
      const result = enforceWard(
        ward,
        "github_list_repos",
        {},
        {
          currentMinutes: 20,
        },
      );
      expect(result.action).toBe("allow");
      expect(result.action === "allow" && result.warning).toBeUndefined();
    });
  });

  describe("shell enforcement", () => {
    it("denies shell when disabled", () => {
      const ward = makeWard({ shell: { enabled: false } });
      const result = enforceWard(ward, "shell_exec", { command: "ls" });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("Shell access is disabled");
    });

    it("denies blocked shell commands", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "shell_exec", {
        command: "rm -rf /workspace",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("blocked pattern");
    });

    it("denies commands not in allowedCommands", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "shell_exec", {
        command: "curl https://evil.com",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("does not match any allowed pattern");
    });

    it("allows commands matching allowedCommands", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "shell_exec", {
        command: "npm test",
      });
      expect(result.action).toBe("allow");
    });

    it("allows git log through allowedCommands", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "shell_exec", {
        command: "git diff HEAD~1",
      });
      expect(result.action).toBe("allow");
    });
  });

  describe("filesystem enforcement", () => {
    it("denies paths outside root", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "file_read", {
        path: "/etc/passwd",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("outside the allowed root");
    });

    it("denies path traversal", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "file_read", {
        path: "/workspace/../etc/passwd",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("path traversal");
    });

    it("denies write on read-only filesystem", () => {
      const ward = makeWard({
        filesystem: {
          root: "/workspace",
          readOnly: true,
          blockedPaths: [],
        },
      });
      const result = enforceWard(ward, "file_write", {
        path: "/workspace/foo.txt",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("read-only");
    });

    it("denies access to blocked paths", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "file_read", {
        path: "/workspace/.env.local",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("blocked pattern");
    });

    it("allows reads within root", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "file_read", {
        path: "/workspace/src/index.ts",
      });
      expect(result.action).toBe("allow");
    });

    it("allows writes on non-read-only filesystem", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "file_write", {
        path: "/workspace/src/output.txt",
      });
      expect(result.action).toBe("allow");
    });
  });

  describe("tool name mapping (camelCase built-in tools)", () => {
    it("routes readFile to file service read action", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "readFile", {
        path: "/workspace/src/index.ts",
      });
      expect(result.action).toBe("allow");
    });

    it("routes writeFile to file service write action", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "writeFile", {
        path: "/workspace/src/output.txt",
      });
      expect(result.action).toBe("allow");
    });

    it("routes listFiles to file service list action", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "listFiles", {
        path: "/workspace/src",
      });
      expect(result.action).toBe("allow");
    });

    it("readFile enforces filesystem policy - denies outside root", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "readFile", {
        path: "/etc/passwd",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("outside the allowed root");
    });

    it("writeFile enforces read-only filesystem", () => {
      const ward = makeWard({
        filesystem: {
          root: "/workspace",
          readOnly: true,
          blockedPaths: [],
        },
      });
      const result = enforceWard(ward, "writeFile", {
        path: "/workspace/foo.txt",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("read-only");
    });

    it("readFile enforces blocked paths", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "readFile", {
        path: "/workspace/.env.local",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("blocked pattern");
    });

    it("bare shell tool name routes to shell service", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "shell", {
        command: "npm test",
      });
      expect(result.action).toBe("allow");
    });

    it("bare shell tool name enforces shell policy", () => {
      const ward = makeWard({ shell: { enabled: false } });
      const result = enforceWard(ward, "shell", { command: "ls" });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("Shell access is disabled");
    });
  });

  describe("connector capability enforcement", () => {
    it("denies actions for unknown services", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "slack_post_message", {});
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("No capability configured");
    });

    it("denies unallowed actions", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "github_delete_branch", {});
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("not permitted");
    });

    it("allows listed actions", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "github_list_repos", {});
      expect(result.action).toBe("allow");
    });
  });

  describe("GitHub constraint enforcement", () => {
    it("denies access to repos not in allowedRepos", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "github_get_file", {
        owner: "evil",
        repo: "hack",
        path: "README.md",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("not in the allowed list");
    });

    it("allows access to repos in allowedRepos", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "github_get_file", {
        owner: "myorg",
        repo: "api",
        path: "README.md",
      });
      expect(result.action).toBe("allow");
    });

    it("denies write actions on readOnlyRepos", () => {
      const ward = makeWard({
        capabilities: [
          {
            service: "github",
            actions: ["list_repos", "get_file", "create_pr"],
            constraints: {
              allowedRepos: ["myorg/infrastructure"],
              readOnlyRepos: ["myorg/infrastructure"],
            },
          },
        ],
      });
      const result = enforceWard(ward, "github_create_pr", {
        owner: "myorg",
        repo: "infrastructure",
      });
      expect(result.action).toBe("deny");
      expect(result.reason).toContain("read-only");
    });
  });

  describe("approval trigger enforcement", () => {
    it("requires approval for matching triggers", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "github_create_pr", {
        owner: "myorg",
        repo: "api",
        title: "My PR",
        head: "ai/feature",
        base: "main",
      });
      expect(result.action).toBe("require_approval");
      expect(result.reason).toContain("github_create_pr");
    });

    it("requires approval for wildcard triggers", () => {
      const ward = makeWard({
        capabilities: [
          {
            service: "github",
            actions: ["delete_branch"],
          },
        ],
      });
      const result = enforceWard(ward, "github_delete_branch", {});
      expect(result.action).toBe("require_approval");
      expect(result.reason).toContain("*_delete_*");
    });

    it("allows actions without matching triggers", () => {
      const ward = makeWard();
      const result = enforceWard(ward, "github_get_file", {
        owner: "myorg",
        repo: "api",
        path: "README.md",
      });
      expect(result.action).toBe("allow");
    });
  });
});

describe("canPerform", () => {
  it("returns true for allowed service+action", () => {
    const ward = makeWard();
    expect(canPerform(ward, "github", "list_repos")).toBe(true);
  });

  it("returns false for unknown service", () => {
    const ward = makeWard();
    expect(canPerform(ward, "slack", "post_message")).toBe(false);
  });

  it("returns false for unallowed action", () => {
    const ward = makeWard();
    expect(canPerform(ward, "github", "delete_repo")).toBe(false);
  });

  it("returns false when constraint fails", () => {
    const ward = makeWard();
    expect(
      canPerform(ward, "github", "get_file", {
        owner: "evil",
        repo: "hack",
        path: "x",
      }),
    ).toBe(false);
  });

  it("returns true when constraint passes", () => {
    const ward = makeWard();
    expect(
      canPerform(ward, "github", "get_file", {
        owner: "myorg",
        repo: "api",
        path: "README.md",
      }),
    ).toBe(true);
  });
});

describe("schedule_followup enforcement", () => {
  it("denies schedule_followup when scheduling is disabled", () => {
    const ward = makeWard({
      scheduling: {
        enabled: false,
        maxFollowUps: 5,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    const result = enforceWard(ward, "schedule_followup", {
      delayMinutes: 15,
      reason: "test",
      journal: {},
    });
    expect(result.action).toBe("deny");
  });

  it("allows schedule_followup when scheduling is enabled and delay is valid", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    const result = enforceWard(ward, "schedule_followup", {
      delayMinutes: 15,
      reason: "test",
      journal: { goal: "test", lastAction: "test", currentState: "test", nextStep: "test" },
    });
    expect(result.action).toBe("allow");
  });

  it("denies when delayMinutes < minDelayMinutes", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    const result = enforceWard(ward, "schedule_followup", {
      delayMinutes: 2,
      reason: "test",
      journal: { goal: "test", lastAction: "test", currentState: "test", nextStep: "test" },
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.reason).toContain("minimum");
  });

  it("denies when delayMinutes > maxDelayMinutes", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    const result = enforceWard(ward, "schedule_followup", {
      delayMinutes: 120,
      reason: "test",
      journal: { goal: "test", lastAction: "test", currentState: "test", nextStep: "test" },
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.reason).toContain("maximum");
  });

  it("denies absolute time when allowAbsoluteTime is false", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: false,
      },
    });
    const result = enforceWard(ward, "schedule_followup", {
      scheduledAt: "2026-02-22T09:00:00Z",
      reason: "test",
      journal: { goal: "test", lastAction: "test", currentState: "test", nextStep: "test" },
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.reason).toContain("Absolute time");
  });

  it("validates absolute time is within delay bounds", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    // scheduledAt 2 hours from now exceeds maxDelayMinutes=60
    const twoHoursFromNow = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
    const result = enforceWard(ward, "schedule_followup", {
      scheduledAt: twoHoursFromNow,
      reason: "test",
      journal: { goal: "test", lastAction: "test", currentState: "test", nextStep: "test" },
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.reason).toContain("maximum");
  });

  it("denies when journal is missing required fields", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    const result = enforceWard(ward, "schedule_followup", {
      delayMinutes: 15,
      reason: "test",
      journal: { goal: "test" },
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.reason).toContain("journal");
  });

  it("allows absolute time when within bounds and allowAbsoluteTime is true", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    const thirtyMinsFromNow = new Date(Date.now() + 30 * 60 * 1000).toISOString();
    const result = enforceWard(ward, "schedule_followup", {
      scheduledAt: thirtyMinsFromNow,
      reason: "test",
      journal: { goal: "test", lastAction: "test", currentState: "test", nextStep: "test" },
    });
    expect(result.action).toBe("allow");
  });

  it("denies absolute time that is too soon (below minDelayMinutes)", () => {
    const ward = makeWard({
      scheduling: {
        enabled: true,
        maxFollowUps: 10,
        maxDelayMinutes: 60,
        minDelayMinutes: 5,
        allowAbsoluteTime: true,
      },
    });
    const oneMinFromNow = new Date(Date.now() + 1 * 60 * 1000).toISOString();
    const result = enforceWard(ward, "schedule_followup", {
      scheduledAt: oneMinFromNow,
      reason: "test",
      journal: { goal: "test", lastAction: "test", currentState: "test", nextStep: "test" },
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.reason).toContain("minimum");
  });
});

describe("wildcard and tool name parsing edge cases", () => {
  // matchWildcard edge cases (tested indirectly through enforceWard approval triggers)
  it("escapes regex metacharacters in patterns (dots are literal)", () => {
    // A trigger pattern with a dot should match literally, not treat . as regex wildcard.
    // "my.service_action" should NOT match "myXservice_action".
    const ward = makeWard({
      capabilities: [
        { service: "my.service", actions: ["action"] },
        { service: "myXservice", actions: ["action"] },
      ],
      approvalTriggers: [{ pattern: "my.service_action", requireApproval: true }],
    });

    // Exact match with dot — should trigger approval
    const exact = enforceWard(ward, "my.service_action", {});
    expect(exact.action).toBe("require_approval");

    // "myXservice_action" should NOT match the pattern "my.service_action"
    // because . is escaped and treated literally
    const mismatch = enforceWard(ward, "myXservice_action", {});
    expect(mismatch.action).toBe("allow");
  });

  it("handles pattern with only wildcards (*)", () => {
    // Pattern "*" should match any tool name
    const ward = makeWard({
      approvalTriggers: [{ pattern: "*", requireApproval: true }],
    });
    const result = enforceWard(ward, "github_list_repos", {});
    expect(result.action).toBe("require_approval");
    expect(result.reason).toContain("*");
  });

  it("handles double wildcard pattern (*_*)", () => {
    // Pattern "*_*" should match any tool with an underscore
    const ward = makeWard({
      approvalTriggers: [{ pattern: "*_*", requireApproval: true }],
    });
    const matchResult = enforceWard(ward, "github_list_repos", {});
    expect(matchResult.action).toBe("require_approval");
  });

  // parseToolName edge cases (tested through enforceWard)
  it("handles tool name with multiple underscores (first _ splits service from action)", () => {
    // "github_create_pr" should parse as service: "github", action: "create_pr"
    // Verified by having a capability for "github" with action "create_pr"
    const ward = makeWard({
      capabilities: [{ service: "github", actions: ["create_pr"] }],
      approvalTriggers: [],
    });
    const result = enforceWard(ward, "github_create_pr", {});
    expect(result.action).toBe("allow");
  });

  it('allows any action when capability uses wildcard "*"', () => {
    const ward = makeWard({
      capabilities: [{ service: "github", actions: ["*"] }],
      approvalTriggers: [],
    });
    // list_pr_files, get_pr, etc. should all be allowed
    for (const action of ["list_pr_files", "get_pr", "add_comment", "submit_review"]) {
      const result = enforceWard(ward, `github_${action}`, {});
      expect(result.action).toBe("allow");
    }
  });

  it("handles tool name with no underscore (service equals action)", () => {
    // "unknown" has no underscore → parseToolName returns { service: "unknown", action: "unknown" }
    // Since there's no capability for "unknown", it should be denied
    const ward = makeWard();
    const result = enforceWard(ward, "unknown", {});
    expect(result.action).toBe("deny");
    expect(result.reason).toContain('No capability configured for service "unknown"');
  });

  it("handles tool name with no underscore that matches a capability", () => {
    // If a capability uses service name equal to action name, it should work
    const ward = makeWard({
      capabilities: [{ service: "myservice", actions: ["myservice"] }],
      approvalTriggers: [],
    });
    const result = enforceWard(ward, "myservice", {});
    expect(result.action).toBe("allow");
  });

  it("handles empty string tool name", () => {
    // Empty string has no underscore → parseToolName returns { service: "", action: "" }
    // No capability matches, so it should deny
    const ward = makeWard();
    const result = enforceWard(ward, "", {});
    expect(result.action).toBe("deny");
    expect(result.reason).toContain("No capability configured");
  });

  it("handles shell command patterns in approval triggers (shell: prefix)", () => {
    // Trigger pattern "shell:rm *" should match shell commands starting with "rm "
    const ward = makeWard({
      shell: {
        enabled: true,
        allowedCommands: ["^rm"],
      },
      approvalTriggers: [{ pattern: "shell:rm *", requireApproval: true }],
    });
    const result = enforceWard(ward, "shell_exec", { command: "rm file.txt" });
    expect(result.action).toBe("require_approval");

    // Non-matching shell command should be allowed
    const allowed = enforceWard(ward, "shell_exec", { command: "rm" });
    // "rm" does not match "rm *" (which requires "rm " followed by something)
    // Actually "rm *" → regex "^rm .*$" — "rm" has no space so should NOT match
    expect(allowed.action).toBe("allow");
  });

  it("handles regex metacharacters in tool names (e.g., parentheses)", () => {
    // Pattern with parentheses like "(foo)" should be escaped properly
    const ward = makeWard({
      capabilities: [{ service: "svc", actions: ["act"] }],
      approvalTriggers: [{ pattern: "svc(test)_act", requireApproval: true }],
    });
    // Should NOT match "svctest_act" since parens are escaped to literal
    const result = enforceWard(ward, "svctest_act", {});
    // svctest_act: service=svctest, no capability → denied before approval check
    expect(result.action).toBe("deny");
  });
});

describe("getApprovalPolicy", () => {
  it("returns auto_approve for allowed actions", () => {
    const ward = makeWard();
    expect(getApprovalPolicy(ward, "github_list_repos", {})).toBe("auto_approve");
  });

  it("returns require_approval for triggered actions", () => {
    const ward = makeWard();
    expect(
      getApprovalPolicy(ward, "github_create_pr", {
        owner: "myorg",
        repo: "api",
        title: "x",
        head: "ai/x",
        base: "main",
      }),
    ).toBe("require_approval");
  });

  it("returns deny for unauthorized actions", () => {
    const ward = makeWard();
    expect(getApprovalPolicy(ward, "slack_post_message", {})).toBe("deny");
  });
});

describe("network domain enforcement (defense-in-depth)", () => {
  it("denies tool call with url arg pointing to disallowed domain", () => {
    const ward = makeWard({
      network: { allowedDomains: ["api.github.com"], denyAll: true },
      capabilities: [{ service: "web_search", actions: ["search", "fetch"] }],
    });
    const result = enforceWard(ward, "web_search_fetch", {
      url: "https://evil.example.com/data",
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.violation.rule).toBe("network.allowedDomains");
  });

  it("allows tool call with url arg pointing to allowed domain", () => {
    const ward = makeWard({
      network: { allowedDomains: ["api.github.com"], denyAll: true },
    });
    const result = enforceWard(ward, "github_list_repos", {
      url: "https://api.github.com/repos",
    });
    expect(result.action).not.toBe("deny");
  });

  it("denies tool call with domain arg pointing to disallowed domain", () => {
    const ward = makeWard({
      network: { allowedDomains: ["api.github.com"], denyAll: true },
      capabilities: [{ service: "dns", actions: ["lookup"] }],
    });
    const result = enforceWard(ward, "dns_lookup", {
      domain: "evil.example.com",
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.violation.rule).toBe("network.allowedDomains");
  });

  it("skips network check when denyAll is false", () => {
    const ward = makeWard({
      network: { allowedDomains: [], denyAll: false },
    });
    const result = enforceWard(ward, "github_list_repos", {
      url: "https://anything.example.com/data",
    });
    // Should not be denied by network policy (may be denied by capability check instead)
    if (result.action === "deny") {
      expect(result.violation.rule).not.toBe("network.allowedDomains");
    }
  });

  it("skips network check when no URL/domain args present", () => {
    const ward = makeWard({
      network: { allowedDomains: ["api.github.com"], denyAll: true },
    });
    const result = enforceWard(ward, "github_list_repos", {
      owner: "myorg",
    });
    // Should proceed to capability check, not fail on network
    expect(result.action).toBe("allow");
  });

  it("denies tool with endpoint arg pointing to disallowed domain", () => {
    const ward = makeWard({
      network: { allowedDomains: ["api.github.com"], denyAll: true },
      capabilities: [{ service: "http", actions: ["request"] }],
    });
    const result = enforceWard(ward, "http_request", {
      endpoint: "https://unauthorized.example.com/api",
    });
    expect(result.action).toBe("deny");
    expect(result.action === "deny" && result.violation.rule).toBe("network.allowedDomains");
  });
});

describe("permissive ward enforcement", () => {
  it("allows any connector tool call when capabilities is empty", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "github_get_pr", {});
    expect(result.action).toBe("allow");
  });

  it("allows multiple different services when capabilities is empty", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    for (const tool of [
      "github_list_repos",
      "slack_post_message",
      "gmail_send",
      "linear_get_issue",
    ]) {
      const result = enforceWard(ward, tool, {});
      expect(result.action).toBe("allow");
    }
  });

  it("allows shell commands (shell is enabled, no restrictions)", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "shell", { command: "npm test" });
    expect(result.action).toBe("allow");
  });

  it("allows shell commands that would be blocked by a restrictive ward", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "shell", { command: "curl https://example.com" });
    expect(result.action).toBe("allow");
  });

  it("allows any domain when denyAll is false (no network denial)", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "github_list_repos", {
      url: "https://anything.example.com/data",
    });
    expect(result.action).toBe("allow");
  });

  it("still enforces time budget limits on permissive ward", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    expect(ward.budget.maxMinutes).toBe(60);

    const result = enforceWard(ward, "github_list_repos", {}, { currentMinutes: 61 });
    expect(result.action).toBe("deny");
    expect(result.reason).toContain("Time budget exceeded");
  });

  it("still enforces filesystem blocked paths on permissive ward", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "readFile", { path: "/workspace/.env.local" });
    expect(result.action).toBe("deny");
    expect(result.reason).toContain("blocked pattern");
  });

  it("still enforces filesystem root on permissive ward", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "readFile", { path: "/etc/passwd" });
    expect(result.action).toBe("deny");
    expect(result.reason).toContain("outside the allowed root");
  });

  it("allows file reads within workspace on permissive ward", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "readFile", { path: "/workspace/src/index.ts" });
    expect(result.action).toBe("allow");
  });

  it("allows file writes within workspace on permissive ward", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    const result = enforceWard(ward, "writeFile", { path: "/workspace/output.txt" });
    expect(result.action).toBe("allow");
  });

  it("matches multiline shell commands against shell approval triggers", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    ward.approvalTriggers = [{ pattern: "shell:rm *", requireApproval: true }];

    const single = enforceWard(ward, "shell", { command: "rm temp.txt\necho done" });
    expect(single.action).toBe("require_approval");

    const secondLine = enforceWard(ward, "shell", { command: "echo start\nrm -f temp.txt" });
    expect(secondLine.action).toBe("require_approval");
  });

  it("fails closed on NaN and Infinity budget and scheduling bounds", () => {
    const ward = createDefaultPermissiveWard("w1", "user");
    expect(enforceWard(ward, "github_list_repos", {}, { currentMinutes: Number.NaN }).action).toBe(
      "deny",
    );
    expect(
      enforceWard(ward, "github_list_repos", {}, { currentMinutes: Number.POSITIVE_INFINITY })
        .action,
    ).toBe("deny");

    ward.scheduling = {
      enabled: true,
      maxFollowUps: 10,
      maxDelayMinutes: 60,
      minDelayMinutes: 5,
      allowAbsoluteTime: false,
    };
    expect(
      enforceWard(ward, "schedule_followup", {
        delayMinutes: Number.NaN,
        journal: { goal: "g", lastAction: "a", currentState: "s", nextStep: "n" },
      }).action,
    ).toBe("deny");
    expect(
      enforceWard(ward, "schedule_followup", {
        delayMinutes: Number.POSITIVE_INFINITY,
        journal: { goal: "g", lastAction: "a", currentState: "s", nextStep: "n" },
      }).action,
    ).toBe("deny");
  });
});
