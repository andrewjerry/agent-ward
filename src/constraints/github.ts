import type { ConnectorCapability } from "../schema.js";

export interface GitHubConstraints {
  allowedRepos?: string[];
  branchPattern?: string;
  readOnlyRepos?: string[];
  maxFilesChanged?: number;
  prohibitedPaths?: string[];
  allowedActions?: string[];
  blockedActions?: string[];
}

/**
 * Parse GitHub constraints from a capability's generic constraints record.
 */
function parseConstraints(capability: ConnectorCapability): GitHubConstraints {
  return (capability.constraints ?? {}) as GitHubConstraints;
}

/**
 * Build "owner/repo" from tool args.
 */
function repoFromArgs(args: Record<string, unknown>): string | null {
  const owner = args.owner as string | undefined;
  const repo = args.repo as string | undefined;
  if (owner && repo) return `${owner}/${repo}`;
  return null;
}

/**
 * Check if a repo is in the allowed list. Supports exact match and wildcard org match (e.g. "myorg/*").
 */
function isRepoAllowed(repo: string, allowedRepos: string[]): boolean {
  for (const pattern of allowedRepos) {
    if (pattern === repo) return true;
    if (pattern.endsWith("/*")) {
      const org = pattern.slice(0, -2);
      if (repo.startsWith(org + "/")) return true;
    }
  }
  return false;
}

/**
 * Check if a repo is read-only.
 */
function isRepoReadOnly(repo: string, readOnlyRepos: string[]): boolean {
  return isRepoAllowed(repo, readOnlyRepos);
}

const WRITE_ACTIONS = new Set([
  "create_branch",
  "create_pr",
  "add_comment",
  "push",
  "merge_pr",
  "delete_branch",
  "create_issue",
  "update_file",
]);

/**
 * Validate GitHub-specific constraints for a given action and args.
 * Returns null if allowed, or a reason string if denied.
 */
export function validateGitHubConstraints(
  capability: ConnectorCapability,
  action: string,
  args: Record<string, unknown>,
): string | null {
  const c = parseConstraints(capability);

  // Per-action scoping (highest priority)
  if (c.blockedActions?.includes(action)) {
    return `Action "${action}" is blocked by ward`;
  }
  if (c.allowedActions && !c.allowedActions.includes(action)) {
    return `Action "${action}" is not in allowed actions: ${c.allowedActions.join(", ")}`;
  }

  const repo = repoFromArgs(args);

  // Check allowedRepos
  if (c.allowedRepos && repo) {
    if (!isRepoAllowed(repo, c.allowedRepos)) {
      return `Repository "${repo}" is not in the allowed list: [${c.allowedRepos.join(", ")}]`;
    }
  }

  // Check readOnlyRepos — write actions denied
  if (c.readOnlyRepos && repo && WRITE_ACTIONS.has(action)) {
    if (isRepoReadOnly(repo, c.readOnlyRepos)) {
      return `Repository "${repo}" is read-only; action "${action}" is not permitted`;
    }
  }

  // Check branchPattern on branch-creating actions
  if (c.branchPattern && action === "create_branch") {
    const branchName = args.branchName as string | undefined;
    if (branchName) {
      const regex = new RegExp(c.branchPattern);
      if (!regex.test(branchName)) {
        return `Branch name "${branchName}" does not match required pattern: ${c.branchPattern}`;
      }
    }
  }

  // Check prohibitedPaths on file-related actions
  if (c.prohibitedPaths) {
    const filePath = args.path as string | undefined;
    if (filePath) {
      for (const pattern of c.prohibitedPaths) {
        const regex = globToRegex(pattern);
        if (regex.test(filePath)) {
          return `File path "${filePath}" matches prohibited pattern: ${pattern}`;
        }
      }
    }
  }

  // Check maxFilesChanged
  if (c.maxFilesChanged !== undefined) {
    const filesChanged = args.filesChanged as number | undefined;
    if (filesChanged !== undefined && filesChanged > c.maxFilesChanged) {
      return `Files changed (${filesChanged}) exceeds maximum allowed (${c.maxFilesChanged})`;
    }
  }

  return null;
}

/**
 * Convert a simple glob pattern to a RegExp.
 * Supports * (any chars except /) and ** (any chars including /).
 */
function globToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "{{GLOBSTAR}}")
    .replace(/\*/g, "[^/]*")
    .replace(/\{\{GLOBSTAR\}\}/g, ".*");
  return new RegExp(`^${escaped}$`);
}
