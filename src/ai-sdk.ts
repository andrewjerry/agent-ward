import { enforceWard, type EnforceWardContext, type WardDecision } from "./enforce.js";
import type { Ward } from "./schema.js";

/**
 * Structural tool shape compatible with Vercel AI SDK tool objects
 * without taking a runtime dependency on `ai`.
 */
export interface ExecutableTool<TArgs = Record<string, unknown>, TResult = unknown> {
  execute?: (args: TArgs, options?: unknown) => Promise<TResult> | TResult;
  [key: string]: unknown;
}

export class WardDeniedError extends Error {
  readonly toolName: string;
  readonly decision: Extract<WardDecision, { action: "deny" }>;

  constructor(toolName: string, decision: Extract<WardDecision, { action: "deny" }>) {
    super(`Ward denied "${toolName}": ${decision.reason}`);
    this.name = "WardDeniedError";
    this.toolName = toolName;
    this.decision = decision;
  }
}

export class WardApprovalRequiredError extends Error {
  readonly toolName: string;
  readonly decision: Extract<WardDecision, { action: "require_approval" }>;

  constructor(toolName: string, decision: Extract<WardDecision, { action: "require_approval" }>) {
    super(`Ward requires approval for "${toolName}": ${decision.reason}`);
    this.name = "WardApprovalRequiredError";
    this.toolName = toolName;
    this.decision = decision;
  }
}

export interface GuardedToolsOptions {
  /** Evaluation context (optional LoopGuard, elapsed minutes, etc.). */
  getContext?: (toolName: string, args: Record<string, unknown>) => EnforceWardContext | undefined;
  /** Called on every ward decision for logging or telemetry. */
  onDecision?: (toolName: string, args: Record<string, unknown>, decision: WardDecision) => void;
  /**
   * Custom handler for denied calls.
   * Defaults to throwing `WardDeniedError` (fail-closed).
   */
  onDeny?: (
    toolName: string,
    args: Record<string, unknown>,
    decision: Extract<WardDecision, { action: "deny" }>,
  ) => unknown;
  /**
   * Custom handler for calls requiring human approval.
   * Defaults to throwing `WardApprovalRequiredError` (fail-closed).
   */
  onApprovalRequired?: (
    toolName: string,
    args: Record<string, unknown>,
    decision: Extract<WardDecision, { action: "require_approval" }>,
  ) => unknown;
}

/**
 * Strip `execute` handlers from a tool map so model SDKs return tool calls
 * without auto-executing them. Run `enforceWard` before manually invoking
 * the original `execute` function.
 */
export function stripExecute<T extends Record<string, ExecutableTool>>(
  tools: T,
): Record<string, Omit<ExecutableTool, "execute">> {
  const stripped: Record<string, Omit<ExecutableTool, "execute">> = {};
  for (const [name, tool] of Object.entries(tools)) {
    const { execute: _execute, ...descriptor } = tool;
    void _execute;
    stripped[name] = descriptor;
  }
  return stripped;
}

/**
 * Wrap each tool's `execute` handler so every invocation is checked against
 * `enforceWard` before executing. Tools without an `execute` handler are copied
 * through unchanged.
 */
export function createGuardedTools<T extends Record<string, ExecutableTool>>(
  tools: T,
  ward: Ward,
  options: GuardedToolsOptions = {},
): T {
  const guarded: Record<string, ExecutableTool> = {};

  for (const [toolName, tool] of Object.entries(tools)) {
    if (typeof tool.execute !== "function") {
      guarded[toolName] = { ...tool };
      continue;
    }

    const originalExecute = tool.execute;
    guarded[toolName] = {
      ...tool,
      execute: async (args: Record<string, unknown>, execOptions?: unknown) => {
        const normalizedArgs = args && typeof args === "object" ? args : {};
        const context = options.getContext?.(toolName, normalizedArgs);
        const decision = enforceWard(ward, toolName, normalizedArgs, context);

        options.onDecision?.(toolName, normalizedArgs, decision);

        if (decision.action === "deny") {
          context?.loopGuard?.recordDenial();
          if (options.onDeny) {
            return options.onDeny(toolName, normalizedArgs, decision);
          }
          throw new WardDeniedError(toolName, decision);
        }

        if (decision.action === "require_approval") {
          if (options.onApprovalRequired) {
            return options.onApprovalRequired(toolName, normalizedArgs, decision);
          }
          throw new WardApprovalRequiredError(toolName, decision);
        }

        return originalExecute(args, execOptions);
      },
    };
  }

  return guarded as T;
}
