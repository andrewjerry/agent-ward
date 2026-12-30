import { describe, it, expect } from "vitest";
import { PERMISSION_GROUPS, resolvePermissionGroups } from "../permission-groups.js";
import { WardSchema } from "../schema.js";

function makeValidWard(overrides: Record<string, unknown> = {}) {
  return {
    version: "1",
    workerId: "worker-123",
    capabilities: [{ service: "github", actions: ["list_repos", "get_file"] }],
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
    createdAt: "2026-02-22T00:00:00.000Z",
    createdBy: "user-456",
    ...overrides,
  };
}

describe("PERMISSION_GROUPS", () => {
  it("defines exactly 12 permission groups", () => {
    expect(PERMISSION_GROUPS).toHaveLength(12);
  });

  const expectedSlugs = [
    "code-review",
    "code-write",
    "code-admin",
    "web-search",
    "slack-read",
    "slack-write",
    "email-read",
    "email-send",
    "linear-read",
    "linear-write",
    "file-edit",
    "shell",
  ];

  it.each(expectedSlugs)("contains the '%s' group", (slug) => {
    const group = PERMISSION_GROUPS.find((g) => g.slug === slug);
    expect(group).toBeDefined();
  });

  it("each group has all required fields", () => {
    for (const group of PERMISSION_GROUPS) {
      expect(group.name).toBeTypeOf("string");
      expect(group.name.length).toBeGreaterThan(0);
      expect(group.slug).toBeTypeOf("string");
      expect(group.slug.length).toBeGreaterThan(0);
      expect(group.description).toBeTypeOf("string");
      expect(group.description.length).toBeGreaterThan(0);
      expect(Array.isArray(group.actions)).toBe(true);
      expect(group.actions.length).toBeGreaterThan(0);
      expect(Array.isArray(group.networkDomains)).toBe(true);
      expect(["safe", "moderate", "dangerous"]).toContain(group.riskLevel);
      expect(group.runeIndex).toBeTypeOf("number");
    }
  });

  it("has unique slugs", () => {
    const slugs = PERMISSION_GROUPS.map((g) => g.slug);
    expect(new Set(slugs).size).toBe(slugs.length);
  });

  it("has unique runeIndex values", () => {
    const indices = PERMISSION_GROUPS.map((g) => g.runeIndex);
    expect(new Set(indices).size).toBe(indices.length);
  });

  it("assigns correct connector to github groups", () => {
    for (const slug of ["code-review", "code-write", "code-admin"]) {
      const group = PERMISSION_GROUPS.find((g) => g.slug === slug);
      expect(group?.connector).toBe("github");
    }
  });

  it("assigns correct connector to slack groups", () => {
    for (const slug of ["slack-read", "slack-write"]) {
      const group = PERMISSION_GROUPS.find((g) => g.slug === slug);
      expect(group?.connector).toBe("slack");
    }
  });

  it("assigns correct connector to gmail groups", () => {
    for (const slug of ["email-read", "email-send"]) {
      const group = PERMISSION_GROUPS.find((g) => g.slug === slug);
      expect(group?.connector).toBe("gmail");
    }
  });

  it("assigns correct connector to linear groups", () => {
    for (const slug of ["linear-read", "linear-write"]) {
      const group = PERMISSION_GROUPS.find((g) => g.slug === slug);
      expect(group?.connector).toBe("linear");
    }
  });

  it("groups without connectors have no connector field", () => {
    for (const slug of ["web-search", "file-edit", "shell"]) {
      const group = PERMISSION_GROUPS.find((g) => g.slug === slug);
      expect(group?.connector).toBeUndefined();
    }
  });

  it("file-edit and shell have no network domains", () => {
    for (const slug of ["file-edit", "shell"]) {
      const group = PERMISSION_GROUPS.find((g) => g.slug === slug);
      expect(group?.networkDomains).toEqual([]);
    }
  });
});

describe("resolvePermissionGroups", () => {
  it("returns empty capabilities and domains for empty array", () => {
    const result = resolvePermissionGroups([]);
    expect(result.capabilities).toEqual([]);
    expect(result.network.allowedDomains).toEqual([]);
  });

  it("resolves a single group", () => {
    const result = resolvePermissionGroups(["code-review"]);
    expect(result.capabilities).toHaveLength(1);
    expect(result.capabilities[0].service).toBe("github");
    expect(result.capabilities[0].actions).toEqual([
      "list_repos",
      "get_file",
      "get_pr",
      "add_comment",
    ]);
    expect(result.network.allowedDomains).toContain("api.github.com");
    expect(result.network.allowedDomains).toContain("github.com");
  });

  it("merges actions for same connector", () => {
    const result = resolvePermissionGroups(["code-review", "code-write"]);
    expect(result.capabilities).toHaveLength(1);
    const github = result.capabilities.find((c) => c.service === "github");
    expect(github).toBeDefined();
    expect(github!.actions).toContain("list_repos");
    expect(github!.actions).toContain("get_file");
    expect(github!.actions).toContain("get_pr");
    expect(github!.actions).toContain("add_comment");
    expect(github!.actions).toContain("create_branch");
    expect(github!.actions).toContain("create_pr");
    expect(github!.actions).toContain("push");
  });

  it("merges all three github groups", () => {
    const result = resolvePermissionGroups(["code-review", "code-write", "code-admin"]);
    expect(result.capabilities).toHaveLength(1);
    const github = result.capabilities[0];
    expect(github.service).toBe("github");
    expect(github.actions).toContain("merge_pr");
    expect(github.actions).toContain("delete_branch");
    expect(github.actions).toContain("create_issue");
  });

  it("keeps different services separate", () => {
    const result = resolvePermissionGroups(["code-review", "slack-read"]);
    expect(result.capabilities).toHaveLength(2);
    const services = result.capabilities.map((c) => c.service).sort();
    expect(services).toEqual(["github", "slack"]);
  });

  it("deduplicates network domains", () => {
    const result = resolvePermissionGroups(["slack-read", "slack-write"]);
    const domains = result.network.allowedDomains;
    expect(new Set(domains).size).toBe(domains.length);
    expect(domains).toContain("api.slack.com");
    expect(domains).toContain("hooks.slack.com");
    expect(domains).toContain("slack.com");
  });

  it("ignores unknown slugs gracefully", () => {
    const result = resolvePermissionGroups(["code-review", "nonexistent-group", "also-fake"]);
    expect(result.capabilities).toHaveLength(1);
    expect(result.capabilities[0].service).toBe("github");
  });

  it("returns empty for all unknown slugs", () => {
    const result = resolvePermissionGroups(["fake-1", "fake-2"]);
    expect(result.capabilities).toEqual([]);
    expect(result.network.allowedDomains).toEqual([]);
  });

  it("resolves groups without connectors using slug as service key", () => {
    const result = resolvePermissionGroups(["file-edit"]);
    expect(result.capabilities).toHaveLength(1);
    expect(result.capabilities[0].service).toBe("file-edit");
    expect(result.capabilities[0].actions).toEqual(["read", "write", "list"]);
    expect(result.network.allowedDomains).toEqual([]);
  });

  it("resolves shell group", () => {
    const result = resolvePermissionGroups(["shell"]);
    expect(result.capabilities).toHaveLength(1);
    expect(result.capabilities[0].service).toBe("shell");
    expect(result.capabilities[0].actions).toEqual(["exec"]);
    expect(result.network.allowedDomains).toEqual([]);
  });

  it("resolves web-search group", () => {
    const result = resolvePermissionGroups(["web-search"]);
    expect(result.capabilities).toHaveLength(1);
    expect(result.capabilities[0].service).toBe("web-search");
    expect(result.network.allowedDomains).toContain("google.com");
    expect(result.network.allowedDomains).toContain("api.bing.com");
    expect(result.network.allowedDomains).toContain("html.duckduckgo.com");
    expect(result.network.allowedDomains).toContain("api.tavily.com");
  });

  it("handles duplicate slugs without duplicating actions", () => {
    const result = resolvePermissionGroups(["code-review", "code-review"]);
    expect(result.capabilities).toHaveLength(1);
    const actions = result.capabilities[0].actions;
    expect(new Set(actions).size).toBe(actions.length);
  });

  it("combines many groups correctly", () => {
    const result = resolvePermissionGroups([
      "code-review",
      "slack-read",
      "email-read",
      "file-edit",
      "web-search",
    ]);
    expect(result.capabilities).toHaveLength(5);
    const services = result.capabilities.map((c) => c.service).sort();
    expect(services).toEqual(["file-edit", "github", "gmail", "slack", "web-search"]);
    // Network domains should include domains from all groups that have them
    expect(result.network.allowedDomains).toContain("api.github.com");
    expect(result.network.allowedDomains).toContain("api.slack.com");
    expect(result.network.allowedDomains).toContain("gmail.googleapis.com");
    expect(result.network.allowedDomains).toContain("google.com");
  });
});

describe("WardSchema with permissionGroups", () => {
  it("accepts a ward with permissionGroups", () => {
    const result = WardSchema.safeParse(
      makeValidWard({
        permissionGroups: ["code-review", "slack-read"],
      }),
    );
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.permissionGroups).toEqual(["code-review", "slack-read"]);
    }
  });

  it("accepts a ward without permissionGroups (backward compatible)", () => {
    const ward = makeValidWard();
    delete (ward as Record<string, unknown>).permissionGroups;
    const result = WardSchema.safeParse(ward);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.permissionGroups).toBeUndefined();
    }
  });

  it("accepts empty permissionGroups array", () => {
    const result = WardSchema.safeParse(makeValidWard({ permissionGroups: [] }));
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.permissionGroups).toEqual([]);
    }
  });

  it("rejects non-array permissionGroups", () => {
    const result = WardSchema.safeParse(makeValidWard({ permissionGroups: "code-review" }));
    expect(result.success).toBe(false);
  });

  it("rejects non-string items in permissionGroups", () => {
    const result = WardSchema.safeParse(makeValidWard({ permissionGroups: [123, true] }));
    expect(result.success).toBe(false);
  });
});

describe("permission group actions match real tool actions", () => {
  /**
   * Exhaustive registry of actual tool action names, extracted from:
   * - apps/worker/src/tools/github.ts (github_* tools)
   * - packages/connectors/src/slack/index.ts (slack connector)
   * - packages/connectors/src/gmail/index.ts (gmail connector)
   * - packages/connectors/src/linear/index.ts (linear connector)
   * - packages/wards/src/enforce.ts TOOL_NAME_MAP (file/shell built-ins)
   * - apps/worker/src/tools/filesystem.ts (web_fetch, web_search)
   *
   * If a new tool action is added to a connector, add it here to keep this
   * test as the single source of truth for action name validity.
   */
  const KNOWN_TOOL_ACTIONS: Record<string, string[]> = {
    github: [
      "list_repos",
      "get_file",
      "list_branches",
      "create_branch",
      "create_pr",
      "add_comment",
      "get_pr",
      "list_pr_files",
      "merge_pr",
      "submit_review",
      "approve_pr",
      "delete_branch",
      "create_issue",
      "push",
    ],
    slack: ["list_channels", "read_channel", "post_message", "search"],
    gmail: ["read_email", "send_email", "search", "list_labels"],
    linear: [
      "list_issues",
      "get_issue",
      "list_projects",
      "list_comments",
      "get_user",
      "create_issue",
      "update_issue",
      "create_comment",
      "create_sub_issue",
      "move_issue",
      "assign_issue",
      "add_label",
      "link_pr",
    ],
    file: ["read", "write", "list"],
    shell: ["exec"],
    // web-search uses the Tavily connector (service: "web_search", action: "search")
    "web-search": ["search"],
  };

  /**
   * Map permission group service keys to the KNOWN_TOOL_ACTIONS key.
   * Groups with a `connector` field use the connector name directly.
   * Groups without a connector use their slug, which may differ from the
   * internal service key (e.g., "file-edit" slug → "file" service).
   */
  const SLUG_TO_SERVICE: Record<string, string> = {
    "code-review": "github",
    "code-write": "github",
    "code-admin": "github",
    "slack-read": "slack",
    "slack-write": "slack",
    "email-read": "gmail",
    "email-send": "gmail",
    "linear-read": "linear",
    "linear-write": "linear",
    "file-edit": "file",
    shell: "shell",
    "web-search": "web-search",
  };

  it.each(PERMISSION_GROUPS.map((g) => g.slug))(
    "all actions in '%s' group exist as real tool actions",
    (slug) => {
      const group = PERMISSION_GROUPS.find((g) => g.slug === slug)!;
      const serviceKey = SLUG_TO_SERVICE[slug];
      expect(serviceKey).toBeDefined();
      const knownActions = KNOWN_TOOL_ACTIONS[serviceKey];
      expect(knownActions).toBeDefined();

      for (const action of group.actions) {
        expect(knownActions).toContain(action);
      }
    },
  );
});
