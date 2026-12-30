import { createHash } from "node:crypto";

/** Number of identical calls before a warning is added to the tool result. */
const WARN_THRESHOLD = 3;

export interface LoopGuardConfig {
  maxIdenticalCalls: number;
  maxTotalCalls: number;
  maxDenials: number;
}

/** Serializable snapshot of LoopGuard call tracking, used to carry state across chain executions. */
export interface LoopGuardState {
  callCounts: Record<string, number>;
  totalCalls: number;
}

export type LoopGuardResult =
  | { action: "allow" }
  | { action: "warn"; count: number; message: string }
  | { action: "block"; count: number; message: string }
  | { action: "circuit_break"; message: string }
  | { action: "denial_circuit_break"; denialCount: number; message: string };

function hashToolCall(toolName: string, args: Record<string, unknown>): string {
  return createHash("sha256")
    .update(toolName + JSON.stringify(args))
    .digest("hex");
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/**
 * Per-execution loop guard that detects and blocks runaway tool call cycles.
 *
 * Graduated response:
 * - 3 identical calls  → warn (allow but attach note to tool result)
 * - maxIdenticalCalls  → block (deny with error message)
 * - maxTotalCalls      → circuit break (abort execution)
 * - maxDenials ward denials → denial circuit break (abort execution)
 */
export class LoopGuard {
  private readonly callCounts = new Map<string, number>();
  private totalCalls = 0;
  private denialCount = 0;
  private readonly maxIdenticalCalls: number;
  private readonly maxTotalCalls: number;
  private readonly maxDenials: number;

  constructor(config?: Partial<LoopGuardConfig>, initialState?: LoopGuardState) {
    this.maxIdenticalCalls = config?.maxIdenticalCalls ?? 5;
    this.maxTotalCalls = config?.maxTotalCalls ?? 30;
    this.maxDenials = config?.maxDenials ?? 10;
    if (initialState) {
      this.totalCalls = initialState.totalCalls;
      for (const [hash, count] of Object.entries(initialState.callCounts)) {
        this.callCounts.set(hash, count);
      }
    }
  }

  /**
   * Check whether this tool call should be allowed, warned, blocked, or circuit-broken.
   * Call this BEFORE executing the tool. If the result is "allow" or "warn", call record().
   */
  check(toolName: string, args: Record<string, unknown>): LoopGuardResult {
    if (!isFiniteNumber(this.maxTotalCalls) || !isFiniteNumber(this.totalCalls) || this.totalCalls >= this.maxTotalCalls) {
      return {
        action: "circuit_break",
        message: `Execution circuit breaker tripped: ${this.totalCalls} total tool calls reached the limit of ${this.maxTotalCalls}. Aborting execution.`,
      };
    }

    const hash = hashToolCall(toolName, args);
    const nextCount = (this.callCounts.get(hash) ?? 0) + 1;

    if (!isFiniteNumber(this.maxIdenticalCalls) || !isFiniteNumber(nextCount) || nextCount >= this.maxIdenticalCalls) {
      return {
        action: "block",
        count: nextCount,
        message: `You have called "${toolName}" with identical arguments ${nextCount} times. Try a different approach.`,
      };
    }

    if (nextCount >= WARN_THRESHOLD) {
      return {
        action: "warn",
        count: nextCount,
        message: `You have called "${toolName}" with identical arguments ${nextCount} times. Consider trying a different approach.`,
      };
    }

    return { action: "allow" };
  }

  /**
   * Record a tool call after it has been allowed (or warned).
   * Must only be called when the call is not blocked or circuit-broken.
   */
  record(toolName: string, args: Record<string, unknown>): void {
    const hash = hashToolCall(toolName, args);
    this.callCounts.set(hash, (this.callCounts.get(hash) ?? 0) + 1);
    this.totalCalls++;
  }

  /**
   * Record a ward denial and check if the denial threshold has been exceeded.
   * Returns a circuit-break result if the threshold is exceeded, or null otherwise.
   */
  recordDenial(): LoopGuardResult | null {
    this.denialCount++;
    if (!isFiniteNumber(this.maxDenials) || !isFiniteNumber(this.denialCount) || this.denialCount >= this.maxDenials) {
      return {
        action: "denial_circuit_break",
        denialCount: this.denialCount,
        message: `Ward denied ${this.denialCount} tool calls (threshold: ${this.maxDenials}). The agent is repeatedly violating policy — aborting execution.`,
      };
    }
    return null;
  }

  /**
   * Returns a serializable snapshot of current call tracking state.
   * Use to persist state across chain follow-up executions.
   */
  getState(): LoopGuardState {
    return {
      callCounts: Object.fromEntries(this.callCounts),
      totalCalls: this.totalCalls,
    };
  }

  get totalCallCount(): number {
    return this.totalCalls;
  }

  get totalDenialCount(): number {
    return this.denialCount;
  }
}
