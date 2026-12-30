export interface PermissionGroup {
  name: string;
  slug: string;
  description: string;
  actions: string[];
  networkDomains: string[];
  connector?: string;
  riskLevel: "safe" | "moderate" | "dangerous";
  runeIndex: number;
}

export const PERMISSION_GROUPS: PermissionGroup[] = [
  {
    name: "Code Review",
    slug: "code-review",
    description: "Read code, PRs, and leave comments",
    actions: ["list_repos", "get_file", "get_pr", "add_comment"],
    networkDomains: ["api.github.com", "github.com"],
    connector: "github",
    riskLevel: "safe",
    runeIndex: 0,
  },
  {
    name: "Code Write",
    slug: "code-write",
    description: "Create branches and pull requests",
    actions: ["create_branch", "create_pr", "push"],
    networkDomains: ["api.github.com"],
    connector: "github",
    riskLevel: "moderate",
    runeIndex: 1,
  },
  {
    name: "Code Admin",
    slug: "code-admin",
    description: "Merge PRs, delete branches, manage issues",
    actions: ["merge_pr", "delete_branch", "create_issue"],
    networkDomains: ["api.github.com"],
    connector: "github",
    riskLevel: "dangerous",
    runeIndex: 2,
  },
  {
    name: "Web Search",
    slug: "web-search",
    description: "Search the web and fetch pages",
    actions: ["search"],
    networkDomains: ["google.com", "api.bing.com", "html.duckduckgo.com", "api.tavily.com"],
    riskLevel: "safe",
    runeIndex: 3,
  },
  {
    name: "Slack Read",
    slug: "slack-read",
    description: "Read Slack channels and search messages",
    actions: ["list_channels", "read_channel", "search"],
    networkDomains: ["api.slack.com", "hooks.slack.com", "slack.com"],
    connector: "slack",
    riskLevel: "safe",
    runeIndex: 4,
  },
  {
    name: "Slack Write",
    slug: "slack-write",
    description: "Post messages to Slack channels",
    actions: ["post_message"],
    networkDomains: ["api.slack.com", "hooks.slack.com"],
    connector: "slack",
    riskLevel: "moderate",
    runeIndex: 5,
  },
  {
    name: "Email Read",
    slug: "email-read",
    description: "Read emails, search inbox, and list labels",
    actions: ["read_email", "search", "list_labels"],
    networkDomains: ["gmail.googleapis.com", "www.googleapis.com"],
    connector: "gmail",
    riskLevel: "safe",
    runeIndex: 6,
  },
  {
    name: "Email Send",
    slug: "email-send",
    description: "Send emails via Gmail",
    actions: ["send_email"],
    networkDomains: ["gmail.googleapis.com"],
    connector: "gmail",
    riskLevel: "moderate",
    runeIndex: 7,
  },
  {
    name: "Linear Read",
    slug: "linear-read",
    description: "Read Linear issues, projects, and comments",
    actions: ["list_issues", "get_issue", "list_projects", "list_comments", "get_user"],
    networkDomains: ["api.linear.app"],
    connector: "linear",
    riskLevel: "safe",
    runeIndex: 8,
  },
  {
    name: "Linear Write",
    slug: "linear-write",
    description: "Create and update issues, comments, and labels",
    actions: [
      "create_issue",
      "update_issue",
      "create_comment",
      "create_sub_issue",
      "move_issue",
      "assign_issue",
      "add_label",
      "link_pr",
    ],
    networkDomains: ["api.linear.app"],
    connector: "linear",
    riskLevel: "moderate",
    runeIndex: 9,
  },
  {
    name: "File Edit",
    slug: "file-edit",
    description: "Read, write, and list files in the workspace",
    actions: ["read", "write", "list"],
    networkDomains: [],
    riskLevel: "moderate",
    runeIndex: 10,
  },
  {
    name: "Shell",
    slug: "shell",
    description: "Execute shell commands in the workspace",
    actions: ["exec"],
    networkDomains: [],
    riskLevel: "dangerous",
    runeIndex: 11,
  },
];

/**
 * Resolve an array of permission group slugs into combined capabilities and network domains.
 * Unknown slugs are silently ignored.
 */
export function resolvePermissionGroups(slugs: string[]): {
  capabilities: Array<{ service: string; actions: string[] }>;
  network: { allowedDomains: string[] };
} {
  const groupsBySlug = new Map(PERMISSION_GROUPS.map((g) => [g.slug, g]));

  // Accumulate actions by service (connector name)
  const serviceActions = new Map<string, Set<string>>();
  const allDomains = new Set<string>();

  for (const slug of slugs) {
    const group = groupsBySlug.get(slug);
    if (!group) continue;

    // Determine the service key — groups with a connector use that name,
    // groups without a connector use their slug as the service key.
    const serviceKey = group.connector ?? group.slug;

    let actions = serviceActions.get(serviceKey);
    if (!actions) {
      actions = new Set();
      serviceActions.set(serviceKey, actions);
    }
    for (const action of group.actions) {
      actions.add(action);
    }

    for (const domain of group.networkDomains) {
      allDomains.add(domain);
    }
  }

  const capabilities = Array.from(serviceActions.entries()).map(([service, actions]) => ({
    service,
    actions: Array.from(actions),
  }));

  return {
    capabilities,
    network: { allowedDomains: Array.from(allDomains) },
  };
}
