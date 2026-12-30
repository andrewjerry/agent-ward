import { resolve } from "path";
import type { Ward, ConnectorCapability } from "./schema.js";
import { validateConstraints } from "./constraints/index.js";
import { validateShellConstraints } from "./constraints/shell.js";
import { validateFilesystemConstraints } from "./constraints/filesystem.js";
import { validateNetworkDomain, extractDomainFromArgs } from "./constraints/network.js";
import type { LoopGuard } from "./loop-guard.js";

export interface WardViolation {
  rule: string;
  detail: string;
}

export interface ApprovalDetails {
  trigger: string;
  toolName: string;
  args: Record<string, unknown>;
}

export type WardDecision =
  | { action: "allow"; reason: string; warning?: string }
  | { action: "deny"; reason: string; violation: WardViolation }
  | { action: "require_approval"; reason: string; details: ApprovalDetails };

/**
 * Explicit mapping for known built-in tool names that don't follow the
 * "{service}_{action}" underscore convention (e.g., camelCase names).
 */
const TOOL_NAME_MAP: Record<string, { service: string; action: string }> = {
  readFile: { service: "file", action: "read" },
  writeFile: { service: "file", action: "write" },
  listFiles: { service: "file", action: "list" },
  shell: { service: "shell", action: "exec" },
};

/**
 * Parse a tool name into service and action parts.
 * Convention: tool names follow "{service}_{action}" pattern (e.g., "github_create_pr").
 *
 * Built-in tools that use camelCase names (readFile, writeFile, listFiles, shell)
 * are mapped explicitly via TOOL_NAME_MAP before falling back to underscore splitting.
 *
 * When known service names are provided (from ward capabilities), we match against
 * them longest-first to handle multi-word service names like "web_search".
 * Without this, "web_search_search" would be naively split as service="web", action="search_search".
 */
function parseToolName(
  toolName: string,
  knownServices?: string[],
): { service: string; action: string } {
  // Check explicit mapping first (handles camelCase built-in tools)
  const mapped = TOOL_NAME_MAP[toolName];
  if (mapped) return mapped;

  // Match against known service names (longest first to avoid partial matches)
  if (knownServices && knownServices.length > 0) {
    const sorted = [...knownServices].sort((a, b) => b.length - a.length);
    for (const service of sorted) {
      const prefix = service + "_";
      if (toolName.startsWith(prefix) && toolName.length > prefix.length) {
        return { service, action: toolName.slice(prefix.length) };
      }
    }
  }

  // Fallback: split at first underscore
  const idx = toolName.indexOf("_");
  if (idx === -1) return { service: toolName, action: toolName };
  return {
    service: toolName.slice(0, idx),
    action: toolName.slice(idx + 1),
  };
}

/**
 * Find a matching capability for a service in the ward.
 */
function findCapability(ward: Ward, service: string): ConnectorCapability | undefined {
  return ward.capabilities.find((cap) => cap.service === service);
}

/**
 * Core ward enforcement function.
 *
 * Checks a tool invocation against the ward's policies and returns
 * an allow, deny, or require_approval decision.
 *
 * Pass a `loopGuard` in context to enable per-execution runaway loop detection.
 * The caller is responsible for creating a single LoopGuard per execution and
 * passing it on every call. If the guard returns a warning, the allow decision
 * will carry a `warning` field that should be appended to the tool result.
 */
export interface EnforceWardContext {
  currentCostUsd?: number;
  currentMinutes?: number;
  chainBudgetUsedUsd?: number;
  loopGuard?: LoopGuard;
}

export function enforceWard(
  ward: Ward,
  toolName: string,
  args: Record<string, unknown>,
  context?: EnforceWardContext,
): WardDecision {
  // 0. Loop guard — detect runaway tool call cycles
  let loopWarning: string | undefined;
  if (context?.loopGuard) {
    const guardResult = context.loopGuard.check(toolName, args);
    if (guardResult.action === "circuit_break") {
      return {
        action: "deny",
        reason: guardResult.message,
        violation: { rule: "loop_guard.circuit_break", detail: guardResult.message },
      };
    }
    if (guardResult.action === "block") {
      return {
        action: "deny",
        reason: guardResult.message,
        violation: { rule: "loop_guard.identical_calls", detail: guardResult.message },
      };
    }
    // Allow or warn — record the call, capture any warning
    context.loopGuard.record(toolName, args);
    if (guardResult.action === "warn") {
      loopWarning = guardResult.message;
    }
  }

  const decision = enforceWardCore(ward, toolName, args, context);

  if (loopWarning && decision.action === "allow") {
    return { ...decision, warning: loopWarning };
  }
  return decision;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function enforceWardCore(
  ward: Ward,
  toolName: string,
  args: Record<string, unknown>,
  context?: EnforceWardContext,
): WardDecision {
  // 1. Check budget limits (time-only)
  let budgetWarning: string | undefined;
  if (context) {
    if (ward.budget.maxMinutes !== undefined && !isFiniteNumber(ward.budget.maxMinutes)) {
      return {
        action: "deny",
        reason: `Invalid time budget limit: ${String(ward.budget.maxMinutes)}`,
        violation: {
          rule: "budget.maxMinutes",
          detail: `Time budget limit must be a finite number`,
        },
      };
    }

    if (context.currentMinutes !== undefined && !isFiniteNumber(context.currentMinutes)) {
      return {
        action: "deny",
        reason: `Invalid currentMinutes value: ${String(context.currentMinutes)}`,
        violation: {
          rule: "budget.maxMinutes",
          detail: `currentMinutes must be a finite number`,
        },
      };
    }

    if (
      ward.budget.maxMinutes !== undefined &&
      context.currentMinutes !== undefined &&
      context.currentMinutes >= ward.budget.maxMinutes
    ) {
      return {
        action: "deny",
        reason: `Time budget exceeded: ${context.currentMinutes}min >= ${ward.budget.maxMinutes}min limit`,
        violation: {
          rule: "budget.maxMinutes",
          detail: `Current runtime ${context.currentMinutes}min exceeds limit ${ward.budget.maxMinutes}min`,
        },
      };
    }

    // alertAtPercent warning — emit when time budget usage crosses threshold
    if (
      ward.budget.maxMinutes !== undefined &&
      ward.budget.maxMinutes > 0 &&
      context.currentMinutes !== undefined
    ) {
      const percentUsed = (context.currentMinutes / ward.budget.maxMinutes) * 100;
      if (percentUsed >= ward.budget.alertAtPercent) {
        budgetWarning = `Budget alert: ${Math.round(percentUsed)}% time used (${Math.round(context.currentMinutes)}min of ${ward.budget.maxMinutes}min)`;
      }
    }
  }

  // 2. Network domain defense-in-depth: check URL/domain args against ward.network
  if (ward.network.denyAll) {
    const domain = extractDomainFromArgs(args);
    if (domain) {
      const networkResult = validateNetworkDomain(ward.network, domain);
      if (networkResult) {
        return {
          action: "deny",
          reason: networkResult,
          violation: { rule: "network.allowedDomains", detail: networkResult },
        };
      }
    }
  }

  const knownServices = ward.capabilities.map((c) => c.service);
  const { service, action } = parseToolName(toolName, knownServices);

  // 3. Handle shell commands
  if (service === "shell") {
    const command = (args.command as string) ?? "";
    const shellResult = validateShellConstraints(ward.shell, command);
    if (shellResult) {
      return {
        action: "deny",
        reason: shellResult,
        violation: { rule: "shell", detail: shellResult },
      };
    }
    // Shell commands pass — check approval triggers before allowing
    return withBudgetWarning(checkApprovalTriggers(ward, toolName, args), budgetWarning);
  }

  // 4. Handle filesystem operations
  if (service === "file") {
    const rawPath = (args.path as string) ?? "";
    // Resolve relative paths against the filesystem root so relative paths like
    // "." or "README.md" are validated correctly instead of being incorrectly denied.
    const filePath = rawPath.startsWith("/") ? rawPath : resolve(ward.filesystem.root, rawPath);
    const isWrite = action === "write" || action === "delete" || action === "move";
    const fsResult = validateFilesystemConstraints(ward.filesystem, filePath, isWrite);
    if (fsResult) {
      return {
        action: "deny",
        reason: fsResult,
        violation: { rule: "filesystem", detail: fsResult },
      };
    }
    return withBudgetWarning(checkApprovalTriggers(ward, toolName, args), budgetWarning);
  }

  // 5. Handle schedule_followup tool
  if (toolName === "schedule_followup") {
    return enforceScheduling(ward, args);
  }

  // 6. Handle connector tools (github_, gmail_, slack_, etc.)
  //    Empty capabilities array means "no restrictions" (permissive ward) — allow all tools.
  if (ward.capabilities.length === 0) {
    return withBudgetWarning(checkApprovalTriggers(ward, toolName, args), budgetWarning);
  }

  const capability = findCapability(ward, service);
  if (!capability) {
    return {
      action: "deny",
      reason: `No capability configured for service "${service}"`,
      violation: {
        rule: "capabilities",
        detail: `Ward does not include a capability for service "${service}"`,
      },
    };
  }

  // Check action is in the allowed list ("*" permits all actions)
  if (!capability.actions.includes("*") && !capability.actions.includes(action)) {
    return {
      action: "deny",
      reason: `Action "${action}" is not permitted for service "${service}". Allowed: [${capability.actions.join(", ")}]`,
      violation: {
        rule: "capabilities.actions",
        detail: `Action "${action}" not in allowed actions for "${service}"`,
      },
    };
  }

  // Check service-specific constraints
  const constraintResult = validateConstraints(capability, action, args);
  if (constraintResult) {
    return {
      action: "deny",
      reason: constraintResult,
      violation: { rule: `constraints.${service}`, detail: constraintResult },
    };
  }

  // 7. Check approval triggers
  return withBudgetWarning(checkApprovalTriggers(ward, toolName, args), budgetWarning);
}

/**
 * Attach a budget warning to an allow decision (no-op for deny/require_approval).
 */
function withBudgetWarning(decision: WardDecision, warning?: string): WardDecision {
  if (warning && decision.action === "allow") {
    return { ...decision, warning: decision.warning ? `${decision.warning}; ${warning}` : warning };
  }
  return decision;
}

/**
 * Enforce scheduling constraints for the schedule_followup tool.
 */
function enforceScheduling(ward: Ward, args: Record<string, unknown>): WardDecision {
  const { scheduling } = ward;

  // Check scheduling is enabled
  if (!scheduling.enabled) {
    return {
      action: "deny",
      reason: "Scheduling is disabled for this worker",
      violation: { rule: "scheduling.enabled", detail: "scheduling.enabled is false" },
    };
  }

  const delayMinutes = args.delayMinutes as number | undefined;
  const scheduledAt = args.scheduledAt as string | undefined;

  // Compute effective delay in minutes
  let effectiveDelay: number;

  if (scheduledAt) {
    // Check absolute time is allowed
    if (!scheduling.allowAbsoluteTime) {
      return {
        action: "deny",
        reason: "Absolute time scheduling is not allowed. Use delayMinutes instead.",
        violation: {
          rule: "scheduling.allowAbsoluteTime",
          detail: "allowAbsoluteTime is false but scheduledAt was provided",
        },
      };
    }
    // Compute delta from now
    const scheduledTime = new Date(scheduledAt).getTime();
    effectiveDelay = (scheduledTime - Date.now()) / (60 * 1000);
  } else if (delayMinutes !== undefined) {
    effectiveDelay = delayMinutes;
  } else {
    return {
      action: "deny",
      reason: "Must provide either delayMinutes or scheduledAt",
      violation: {
        rule: "scheduling",
        detail: "Neither delayMinutes nor scheduledAt was provided",
      },
    };
  }

  // Validate delay is a finite number within bounds (fail closed on NaN/Infinity)
  if (!isFiniteNumber(effectiveDelay)) {
    return {
      action: "deny",
      reason: `Invalid scheduling delay: ${String(effectiveDelay)}`,
      violation: {
        rule: "scheduling.delay",
        detail: `effectiveDelay must be a finite number`,
      },
    };
  }

  if (!isFiniteNumber(scheduling.minDelayMinutes) || effectiveDelay < scheduling.minDelayMinutes) {
    return {
      action: "deny",
      reason: `Delay ${Math.round(effectiveDelay)} minutes is below minimum ${scheduling.minDelayMinutes} minutes`,
      violation: {
        rule: "scheduling.minDelayMinutes",
        detail: `effectiveDelay=${Math.round(effectiveDelay)} < minDelayMinutes=${scheduling.minDelayMinutes}`,
      },
    };
  }

  if (!isFiniteNumber(scheduling.maxDelayMinutes) || effectiveDelay > scheduling.maxDelayMinutes) {
    return {
      action: "deny",
      reason: `Delay ${Math.round(effectiveDelay)} minutes exceeds maximum ${scheduling.maxDelayMinutes} minutes`,
      violation: {
        rule: "scheduling.maxDelayMinutes",
        detail: `effectiveDelay=${Math.round(effectiveDelay)} > maxDelayMinutes=${scheduling.maxDelayMinutes}`,
      },
    };
  }

  // Validate journal has required fields
  const journal = args.journal as Record<string, unknown> | undefined;
  const requiredFields = ["goal", "lastAction", "currentState", "nextStep"];
  const missingFields = requiredFields.filter(
    (f) => !journal || typeof journal[f] !== "string" || (journal[f] as string).length === 0,
  );
  if (missingFields.length > 0) {
    return {
      action: "deny",
      reason: `Missing required journal fields: ${missingFields.join(", ")}`,
      violation: {
        rule: "scheduling.journal",
        detail: `journal is missing required fields: ${missingFields.join(", ")}`,
      },
    };
  }

  return {
    action: "allow",
    reason: "Scheduling constraints satisfied",
  };
}

/**
 * Check whether the ward's approval triggers require approval for this tool call.
 * If no triggers match, the action is allowed.
 */
function checkApprovalTriggers(
  ward: Ward,
  toolName: string,
  args: Record<string, unknown>,
): WardDecision {
  for (const trigger of ward.approvalTriggers) {
    if (matchesTriggerPattern(trigger.pattern, toolName, args)) {
      if (trigger.requireApproval) {
        return {
          action: "require_approval",
          reason: `Approval required: matches trigger pattern "${trigger.pattern}"`,
          details: { trigger: trigger.pattern, toolName, args },
        };
      }
    }
  }

  return {
    action: "allow",
    reason: "Ward policy permits this action",
  };
}

/**
 * Match a trigger pattern against a tool name.
 *
 * Supported patterns:
 * - Exact match: "github_create_pr"
 * - Wildcard prefix: "*_delete_*" (matches any service delete action)
 * - Shell prefix: "shell:rm *" (matches shell commands starting with "rm ")
 */
function matchesTriggerPattern(
  pattern: string,
  toolName: string,
  args: Record<string, unknown>,
): boolean {
  // Shell command patterns: "shell:pattern"
  if (pattern.startsWith("shell:")) {
    if (!toolName.startsWith("shell")) return false;
    const shellPattern = pattern.slice(6);
    const command = (args.command as string) ?? "";
    if (matchWildcard(shellPattern, command)) return true;
    const lines = command.split(/\r?\n|\r/).filter((line) => line.trim().length > 0);
    return lines.some((line) => matchWildcard(shellPattern, line.trim()));
  }

  // Tool name patterns with wildcards
  return matchWildcard(pattern, toolName);
}

/**
 * Simple wildcard matching: * matches any characters (including newlines via /s).
 */
function matchWildcard(pattern: string, value: string): boolean {
  const regex = new RegExp(
    "^" + pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$",
    "s",
  );
  return regex.test(value);
}

/**
 * Convenience function: check if a specific service action is permitted by the ward.
 * Does NOT check approval triggers — just capability + constraints.
 */
export function canPerform(
  ward: Ward,
  service: string,
  action: string,
  constraints?: Record<string, unknown>,
): boolean {
  const capability = findCapability(ward, service);
  if (!capability) return false;
  if (!capability.actions.includes(action)) return false;

  if (constraints) {
    const constraintResult = validateConstraints(capability, action, constraints);
    if (constraintResult) return false;
  }

  return true;
}

/**
 * Get the approval policy for a tool invocation.
 * Returns whether the action should be auto-approved, requires approval, or is denied.
 */
export function getApprovalPolicy(
  ward: Ward,
  toolName: string,
  args: Record<string, unknown>,
): "auto_approve" | "require_approval" | "deny" {
  const decision = enforceWard(ward, toolName, args);
  switch (decision.action) {
    case "allow":
      return "auto_approve";
    case "require_approval":
      return "require_approval";
    case "deny":
      return "deny";
  }
}
