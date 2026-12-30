import type {
  WardSpec,
  ConnectorCapability,
  ApprovalTrigger,
  NetworkPolicy,
} from "./schema.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export interface CapabilityDiff {
  added: ConnectorCapability[];
  removed: ConnectorCapability[];
  changed: Array<{
    service: string;
    addedActions: string[];
    removedActions: string[];
    constraintsChanged: boolean;
  }>;
}

export interface FieldChange {
  field: string;
  from: unknown;
  to: unknown;
}

export interface NetworkDiff {
  addedDomains: string[];
  removedDomains: string[];
  denyAllChanged: { from: boolean; to: boolean } | null;
}

export interface ApprovalTriggerDiff {
  added: ApprovalTrigger[];
  removed: ApprovalTrigger[];
  changed: Array<{ pattern: string; from: ApprovalTrigger; to: ApprovalTrigger }>;
}

export interface PermissionGroupDiff {
  added: string[];
  removed: string[];
}

export interface WardDiff {
  isEmpty: boolean;
  capabilities: CapabilityDiff;
  approvalTriggers: ApprovalTriggerDiff;
  budget: { changed: FieldChange[] };
  network: NetworkDiff;
  shell: { changed: FieldChange[] };
  filesystem: { changed: FieldChange[] };
  durability: { changed: FieldChange[] };
  scheduling: { changed: FieldChange[] };
  planning: { changed: FieldChange[] };
  limits: { changed: FieldChange[] };
  permissionGroups: PermissionGroupDiff;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function diffCapabilities(a: ConnectorCapability[], b: ConnectorCapability[]): CapabilityDiff {
  const aMap = new Map(a.map((c) => [c.service, c]));
  const bMap = new Map(b.map((c) => [c.service, c]));

  const added: ConnectorCapability[] = [];
  const removed: ConnectorCapability[] = [];
  const changed: CapabilityDiff["changed"] = [];

  for (const [service, cap] of bMap) {
    if (!aMap.has(service)) {
      added.push(cap);
    } else {
      const aCap = aMap.get(service)!;
      const aActions = new Set(aCap.actions);
      const bActions = new Set(cap.actions);
      const addedActions = cap.actions.filter((x) => !aActions.has(x));
      const removedActions = aCap.actions.filter((x) => !bActions.has(x));
      const constraintsChanged =
        JSON.stringify(aCap.constraints ?? {}) !== JSON.stringify(cap.constraints ?? {});
      if (addedActions.length > 0 || removedActions.length > 0 || constraintsChanged) {
        changed.push({ service, addedActions, removedActions, constraintsChanged });
      }
    }
  }

  for (const [service, cap] of aMap) {
    if (!bMap.has(service)) removed.push(cap);
  }

  return { added, removed, changed };
}

function diffApprovalTriggers(
  a: ApprovalTrigger[],
  b: ApprovalTrigger[],
): ApprovalTriggerDiff {
  const aMap = new Map(a.map((t) => [t.pattern, t]));
  const bMap = new Map(b.map((t) => [t.pattern, t]));
  const added = b.filter((t) => !aMap.has(t.pattern));
  const removed = a.filter((t) => !bMap.has(t.pattern));
  const changed: ApprovalTriggerDiff["changed"] = [];
  for (const [pattern, bTrigger] of bMap) {
    const aTrigger = aMap.get(pattern);
    if (aTrigger && JSON.stringify(aTrigger) !== JSON.stringify(bTrigger)) {
      changed.push({ pattern, from: aTrigger, to: bTrigger });
    }
  }
  return { added, removed, changed };
}

function diffNetwork(a: NetworkPolicy, b: NetworkPolicy): NetworkDiff {
  const aSet = new Set(a.allowedDomains);
  const bSet = new Set(b.allowedDomains);
  const addedDomains = b.allowedDomains.filter((d) => !aSet.has(d));
  const removedDomains = a.allowedDomains.filter((d) => !bSet.has(d));
  const denyAllChanged =
    a.denyAll !== b.denyAll ? { from: a.denyAll, to: b.denyAll } : null;
  return { addedDomains, removedDomains, denyAllChanged };
}

function diffFlatObject(a: Record<string, unknown>, b: Record<string, unknown>): FieldChange[] {
  const changes: FieldChange[] = [];
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const field of keys) {
    if (JSON.stringify(a[field]) !== JSON.stringify(b[field])) {
      changes.push({ field, from: a[field], to: b[field] });
    }
  }
  return changes;
}

function diffPermissionGroups(a: string[] = [], b: string[] = []): PermissionGroupDiff {
  const aSet = new Set(a);
  const bSet = new Set(b);
  return {
    added: b.filter((g) => !aSet.has(g)),
    removed: a.filter((g) => !bSet.has(g)),
  };
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function diffWardSpecs(a: WardSpec, b: WardSpec): WardDiff {
  // Note: `version` and `isDefault` are excluded from diffing — they are
  // metadata fields, not ward policy configuration.
  const capabilities = diffCapabilities(a.capabilities, b.capabilities);
  const approvalTriggers = diffApprovalTriggers(a.approvalTriggers, b.approvalTriggers);
  const network = diffNetwork(a.network, b.network);
  const budget = { changed: diffFlatObject(a.budget as Record<string, unknown>, b.budget as Record<string, unknown>) };
  const shell = { changed: diffFlatObject(a.shell as Record<string, unknown>, b.shell as Record<string, unknown>) };
  const filesystem = { changed: diffFlatObject(a.filesystem as Record<string, unknown>, b.filesystem as Record<string, unknown>) };
  const durability = { changed: diffFlatObject(a.durability as Record<string, unknown>, b.durability as Record<string, unknown>) };
  const scheduling = { changed: diffFlatObject(a.scheduling as Record<string, unknown>, b.scheduling as Record<string, unknown>) };
  const planning = { changed: diffFlatObject((a.planning ?? {}) as Record<string, unknown>, (b.planning ?? {}) as Record<string, unknown>) };
  const limits = { changed: diffFlatObject((a.limits ?? {}) as Record<string, unknown>, (b.limits ?? {}) as Record<string, unknown>) };
  const permissionGroups = diffPermissionGroups(a.permissionGroups, b.permissionGroups);

  const isEmpty =
    capabilities.added.length === 0 &&
    capabilities.removed.length === 0 &&
    capabilities.changed.length === 0 &&
    approvalTriggers.added.length === 0 &&
    approvalTriggers.removed.length === 0 &&
    approvalTriggers.changed.length === 0 &&
    network.addedDomains.length === 0 &&
    network.removedDomains.length === 0 &&
    network.denyAllChanged === null &&
    budget.changed.length === 0 &&
    shell.changed.length === 0 &&
    filesystem.changed.length === 0 &&
    durability.changed.length === 0 &&
    scheduling.changed.length === 0 &&
    planning.changed.length === 0 &&
    limits.changed.length === 0 &&
    permissionGroups.added.length === 0 &&
    permissionGroups.removed.length === 0;

  return {
    isEmpty,
    capabilities,
    approvalTriggers,
    budget,
    network,
    shell,
    filesystem,
    durability,
    scheduling,
    planning,
    limits,
    permissionGroups,
  };
}

export function formatWardDiff(
  diff: WardDiff,
  options: { color?: boolean; json?: boolean } = {},
): string {
  if (options.json) return JSON.stringify(diff, null, 2);
  if (diff.isEmpty) return "";

  const lines: string[] = [];
  const c = options.color !== false;

  function green(s: string) { return c ? `\x1b[32m${s}\x1b[0m` : s; }
  function red(s: string) { return c ? `\x1b[31m${s}\x1b[0m` : s; }
  function yellow(s: string) { return c ? `\x1b[33m${s}\x1b[0m` : s; }
  function dim(s: string) { return c ? `\x1b[2m${s}\x1b[0m` : s; }

  function section(name: string, body: string[]) {
    if (body.length === 0) return;
    lines.push(dim(name + ":"));
    for (const line of body) lines.push("  " + line);
  }

  // capabilities
  const capLines: string[] = [];
  for (const cap of diff.capabilities.added) {
    capLines.push(green(`+ ${cap.service}: [${cap.actions.join(", ")}]`));
  }
  for (const cap of diff.capabilities.removed) {
    capLines.push(red(`- ${cap.service}: [${cap.actions.join(", ")}]`));
  }
  for (const ch of diff.capabilities.changed) {
    if (ch.addedActions.length > 0) {
      capLines.push(green(`+ ${ch.service}: added actions [${ch.addedActions.join(", ")}]`));
    }
    if (ch.removedActions.length > 0) {
      capLines.push(red(`- ${ch.service}: removed actions [${ch.removedActions.join(", ")}]`));
    }
    if (ch.constraintsChanged) {
      capLines.push(yellow(`~ ${ch.service}: constraints changed`));
    }
  }
  section("capabilities", capLines);

  // approvalTriggers
  const atLines: string[] = [];
  for (const t of diff.approvalTriggers.added) {
    atLines.push(green(`+ "${t.pattern}" (requireApproval: ${t.requireApproval})`));
  }
  for (const t of diff.approvalTriggers.removed) {
    atLines.push(red(`- "${t.pattern}"`));
  }
  for (const ch of diff.approvalTriggers.changed) {
    atLines.push(yellow(`~ "${ch.pattern}": changed`));
  }
  section("approvalTriggers", atLines);

  // budget
  section("budget", diff.budget.changed.map((ch) =>
    yellow(`~ ${ch.field}: ${JSON.stringify(ch.from)} → ${JSON.stringify(ch.to)}`)));

  // network
  const netLines: string[] = [
    ...diff.network.addedDomains.map((d) => green(`+ ${d}`)),
    ...diff.network.removedDomains.map((d) => red(`- ${d}`)),
    ...(diff.network.denyAllChanged
      ? [yellow(`~ denyAll: ${diff.network.denyAllChanged.from} → ${diff.network.denyAllChanged.to}`)]
      : []),
  ];
  section("network", netLines);

  // shell
  section("shell", diff.shell.changed.map((ch) =>
    yellow(`~ ${ch.field}: ${JSON.stringify(ch.from)} → ${JSON.stringify(ch.to)}`)));

  // filesystem
  section("filesystem", diff.filesystem.changed.map((ch) =>
    yellow(`~ ${ch.field}: ${JSON.stringify(ch.from)} → ${JSON.stringify(ch.to)}`)));

  // durability
  section("durability", diff.durability.changed.map((ch) =>
    yellow(`~ ${ch.field}: ${JSON.stringify(ch.from)} → ${JSON.stringify(ch.to)}`)));

  // scheduling
  section("scheduling", diff.scheduling.changed.map((ch) =>
    yellow(`~ ${ch.field}: ${JSON.stringify(ch.from)} → ${JSON.stringify(ch.to)}`)));

  // planning
  section("planning", diff.planning.changed.map((ch) =>
    yellow(`~ ${ch.field}: ${JSON.stringify(ch.from)} → ${JSON.stringify(ch.to)}`)));

  // limits
  section("limits", diff.limits.changed.map((ch) =>
    yellow(`~ ${ch.field}: ${JSON.stringify(ch.from)} → ${JSON.stringify(ch.to)}`)));

  // permissionGroups
  const pgLines = [
    ...diff.permissionGroups.added.map((g) => green(`+ ${g}`)),
    ...diff.permissionGroups.removed.map((g) => red(`- ${g}`)),
  ];
  section("permissionGroups", pgLines);

  return lines.join("\n");
}
