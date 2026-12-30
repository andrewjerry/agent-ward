import type { WardSpec, ConnectorCapability, ApprovalTrigger } from "./schema.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export interface WardOverrides {
  capabilities?: Partial<ConnectorCapability>[];
  shell?: { enabled?: false };
  filesystem?: { read_only?: true; blocked_paths?: string[] };
  network?: { allowed_domains?: string[]; deny_all?: true };
  budget?: { max_minutes?: number };
  scheduling?: { max_follow_ups?: number; max_delay_minutes?: number };
  limits?: { max_identical_calls?: number; max_total_calls?: number };
  approval_triggers?: ApprovalTrigger[];
}

export interface WardOverrideValidationResult {
  valid: boolean;
  violations: string[];
}

// ─── Error ────────────────────────────────────────────────────────────────────

export class WardOverrideViolation extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WardOverrideViolation";
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function collectViolations(base: WardSpec, overrides: WardOverrides): string[] {
  const violations: string[] = [];

  // capabilities — can only remove services/actions, cannot add new ones
  if (overrides.capabilities !== undefined) {
    const baseCapMap = new Map<string, Set<string>>(
      base.capabilities.map((c) => [c.service, new Set(c.actions)]),
    );
    for (const override of overrides.capabilities) {
      if (!override.service) continue;
      const baseActions = baseCapMap.get(override.service);
      if (baseActions === undefined) {
        violations.push(
          `capabilities: service "${override.service}" is not in the base ward — overrides cannot add new services`,
        );
        continue;
      }
      const overrideActions = override.actions ?? [];
      for (const action of overrideActions) {
        if (!baseActions.has(action)) {
          violations.push(
            `capabilities: action "${action}" for service "${override.service}" is not in the base ward — overrides cannot add new actions`,
          );
        }
      }
    }
  }

  // shell.enabled — can only disable (true→false), not enable (false→true)
  // The WardOverrides type narrows enabled to `false | undefined`, but we cast to `boolean`
  // here to catch invalid runtime input (e.g., from JSON API callers bypassing TS types).
  if (overrides.shell?.enabled !== undefined) {
    if ((overrides.shell.enabled as boolean) === true && base.shell.enabled === false) {
      violations.push(
        `shell.enabled: cannot enable shell in override when base ward has it disabled`,
      );
    }
    // enabled: false when base is already false is a no-op, which is fine
  }

  // filesystem.read_only — can only set to true (writable→read-only)
  // Cast to boolean to catch runtime input where false is passed despite the type saying `true`.
  if (overrides.filesystem?.read_only !== undefined) {
    if (
      (overrides.filesystem.read_only as boolean) === false &&
      base.filesystem.readOnly === true
    ) {
      violations.push(
        `filesystem.read_only: cannot make filesystem writable in override when base ward has it read-only`,
      );
    }
  }

  // network.allowed_domains — can only be a subset of base
  if (overrides.network?.allowed_domains !== undefined) {
    const baseSet = new Set(base.network.allowedDomains);
    for (const domain of overrides.network.allowed_domains) {
      if (!baseSet.has(domain)) {
        violations.push(
          `network.allowed_domains: domain "${domain}" is not in the base ward — overrides cannot add new domains`,
        );
      }
    }
  }

  // network.deny_all — can only set to true
  // Cast to boolean to catch runtime input where false is passed despite the type saying `true`.
  if (overrides.network?.deny_all !== undefined) {
    if ((overrides.network.deny_all as boolean) === false && base.network.denyAll === true) {
      violations.push(
        `network.deny_all: cannot unset deny_all in override when base ward has it enabled`,
      );
    }
  }

  // budget.max_minutes — can only be lower
  if (overrides.budget?.max_minutes !== undefined) {
    const baseLimit = base.budget.maxMinutes;
    if (!isFiniteNumber(overrides.budget.max_minutes)) {
      violations.push(
        `budget.max_minutes: override value ${String(overrides.budget.max_minutes)} must be a finite number`,
      );
    } else if (baseLimit !== undefined && (!isFiniteNumber(baseLimit) || overrides.budget.max_minutes > baseLimit)) {
      violations.push(
        `budget.max_minutes: override value ${overrides.budget.max_minutes} exceeds base limit ${baseLimit} — overrides can only lower the budget`,
      );
    }
  }

  // scheduling.max_follow_ups — can only be lower
  if (overrides.scheduling?.max_follow_ups !== undefined) {
    if (!isFiniteNumber(overrides.scheduling.max_follow_ups)) {
      violations.push(
        `scheduling.max_follow_ups: override value ${String(overrides.scheduling.max_follow_ups)} must be a finite number`,
      );
    } else if (!isFiniteNumber(base.scheduling.maxFollowUps) || overrides.scheduling.max_follow_ups > base.scheduling.maxFollowUps) {
      violations.push(
        `scheduling.max_follow_ups: override value ${overrides.scheduling.max_follow_ups} exceeds base limit ${base.scheduling.maxFollowUps} — overrides can only lower this value`,
      );
    }
  }

  // scheduling.max_delay_minutes — can only be lower
  if (overrides.scheduling?.max_delay_minutes !== undefined) {
    if (!isFiniteNumber(overrides.scheduling.max_delay_minutes)) {
      violations.push(
        `scheduling.max_delay_minutes: override value ${String(overrides.scheduling.max_delay_minutes)} must be a finite number`,
      );
    } else if (!isFiniteNumber(base.scheduling.maxDelayMinutes) || overrides.scheduling.max_delay_minutes > base.scheduling.maxDelayMinutes) {
      violations.push(
        `scheduling.max_delay_minutes: override value ${overrides.scheduling.max_delay_minutes} exceeds base limit ${base.scheduling.maxDelayMinutes} — overrides can only lower this value`,
      );
    }
  }

  // limits.max_identical_calls — can only be lower
  if (overrides.limits?.max_identical_calls !== undefined) {
    const baseLimit = base.limits?.maxIdenticalCalls;
    if (!isFiniteNumber(overrides.limits.max_identical_calls)) {
      violations.push(
        `limits.max_identical_calls: override value ${String(overrides.limits.max_identical_calls)} must be a finite number`,
      );
    } else if (baseLimit !== undefined && (!isFiniteNumber(baseLimit) || overrides.limits.max_identical_calls > baseLimit)) {
      violations.push(
        `limits.max_identical_calls: override value ${overrides.limits.max_identical_calls} exceeds base limit ${baseLimit} — overrides can only lower this value`,
      );
    }
  }

  // limits.max_total_calls — can only be lower
  if (overrides.limits?.max_total_calls !== undefined) {
    const baseLimit = base.limits?.maxTotalCalls;
    if (!isFiniteNumber(overrides.limits.max_total_calls)) {
      violations.push(
        `limits.max_total_calls: override value ${String(overrides.limits.max_total_calls)} must be a finite number`,
      );
    } else if (baseLimit !== undefined && (!isFiniteNumber(baseLimit) || overrides.limits.max_total_calls > baseLimit)) {
      violations.push(
        `limits.max_total_calls: override value ${overrides.limits.max_total_calls} exceeds base limit ${baseLimit} — overrides can only lower this value`,
      );
    }
  }

  return violations;
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Compute an effective ward by applying per-agent overrides to a shared base ward.
 * Overrides can only tighten constraints — never expand capabilities beyond the base.
 *
 * @throws WardOverrideViolation if any override attempts to expand a capability
 */
export function mergeWardOverrides<T extends WardSpec>(base: T, overrides: WardOverrides): T {
  const violations = collectViolations(base, overrides);
  if (violations.length > 0) {
    throw new WardOverrideViolation(violations.join("; "));
  }

  // Deep clone base to avoid mutation — cast via unknown since JSON.parse returns any
  const merged = JSON.parse(JSON.stringify(base)) as unknown as T;

  // capabilities — intersection: keep only services/actions present in override
  if (overrides.capabilities !== undefined) {
    const overrideMap = new Map<string, string[]>(
      (overrides.capabilities as ConnectorCapability[])
        .filter((c) => c.service)
        .map((c) => [c.service, c.actions ?? []]),
    );
    merged.capabilities = base.capabilities.map((baseCap) => {
      const overrideActions = overrideMap.get(baseCap.service);
      if (overrideActions === undefined) {
        // Not in override → kept as-is
        return { ...baseCap };
      }
      return { ...baseCap, actions: overrideActions };
    });
  }

  // shell.enabled — can only disable
  if (overrides.shell?.enabled !== undefined) {
    merged.shell = { ...merged.shell, enabled: overrides.shell.enabled };
  }

  // filesystem
  if (overrides.filesystem !== undefined) {
    if (overrides.filesystem.read_only === true) {
      merged.filesystem = { ...merged.filesystem, readOnly: true };
    }
    if (overrides.filesystem.blocked_paths !== undefined) {
      // Union: base paths + override paths (deduplicated)
      const combined = new Set([
        ...merged.filesystem.blockedPaths,
        ...overrides.filesystem.blocked_paths,
      ]);
      merged.filesystem = { ...merged.filesystem, blockedPaths: Array.from(combined) };
    }
  }

  // network
  if (overrides.network !== undefined) {
    if (overrides.network.allowed_domains !== undefined) {
      merged.network = { ...merged.network, allowedDomains: overrides.network.allowed_domains };
    }
    if (overrides.network.deny_all === true) {
      merged.network = { ...merged.network, denyAll: true };
    }
  }

  // budget
  if (overrides.budget !== undefined) {
    if (overrides.budget.max_minutes !== undefined) {
      merged.budget = { ...merged.budget, maxMinutes: overrides.budget.max_minutes };
    }
  }

  // scheduling
  if (overrides.scheduling !== undefined) {
    if (overrides.scheduling.max_follow_ups !== undefined) {
      merged.scheduling = {
        ...merged.scheduling,
        maxFollowUps: overrides.scheduling.max_follow_ups,
      };
    }
    if (overrides.scheduling.max_delay_minutes !== undefined) {
      merged.scheduling = {
        ...merged.scheduling,
        maxDelayMinutes: overrides.scheduling.max_delay_minutes,
      };
    }
  }

  // limits
  if (overrides.limits !== undefined) {
    const baseLimits = merged.limits ?? { maxIdenticalCalls: 5, maxTotalCalls: 30, maxDenials: 10 };
    merged.limits = {
      ...baseLimits,
      ...(overrides.limits.max_identical_calls !== undefined
        ? { maxIdenticalCalls: overrides.limits.max_identical_calls }
        : {}),
      ...(overrides.limits.max_total_calls !== undefined
        ? { maxTotalCalls: overrides.limits.max_total_calls }
        : {}),
    };
  }

  // approval_triggers — union: base triggers + override triggers
  if (overrides.approval_triggers !== undefined) {
    const existing = new Set(merged.approvalTriggers.map((t) => t.pattern));
    const newTriggers = overrides.approval_triggers.filter((t) => !existing.has(t.pattern));
    merged.approvalTriggers = [...merged.approvalTriggers, ...newTriggers];
  }

  return merged;
}

/**
 * Validate ward overrides without throwing.
 * Returns { valid, violations } — used by the API to return 422 errors.
 */
export function validateWardOverrides(
  base: WardSpec,
  overrides: WardOverrides,
): WardOverrideValidationResult {
  const violations = collectViolations(base, overrides);
  return {
    valid: violations.length === 0,
    violations,
  };
}
