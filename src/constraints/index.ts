import type { ConnectorCapability } from "../schema.js";
import { validateGitHubConstraints } from "./github.js";

/**
 * Constraint validator function signature.
 * Returns null if constraints pass, or a reason string if denied.
 */
export type ConstraintValidator = (
  capability: ConnectorCapability,
  action: string,
  args: Record<string, unknown>,
) => string | null;

/**
 * Registry of constraint validators keyed by service name.
 * Add new connectors here as they are built.
 */
const constraintRegistry = new Map<string, ConstraintValidator>();

// Register built-in validators
constraintRegistry.set("github", validateGitHubConstraints);

/**
 * Register a constraint validator for a service.
 */
export function registerConstraintValidator(service: string, validator: ConstraintValidator): void {
  constraintRegistry.set(service, validator);
}

/**
 * Get the constraint validator for a service.
 */
export function getConstraintValidator(service: string): ConstraintValidator | undefined {
  return constraintRegistry.get(service);
}

/**
 * Validate constraints for a capability, action, and args.
 *
 * Closed-world assumption: if a capability has non-empty constraints but
 * no validator is registered for the service, the action is DENIED.
 * This prevents constraints from being silently ignored when a connector
 * hasn't registered its validator (e.g., at import time).
 *
 * Capabilities with no constraints (empty or undefined) are always allowed
 * through, regardless of whether a validator is registered.
 */
export function validateConstraints(
  capability: ConnectorCapability,
  action: string,
  args: Record<string, unknown>,
): string | null {
  const validator = constraintRegistry.get(capability.service);
  if (validator) {
    return validator(capability, action, args);
  }

  // No validator registered — check if constraints exist
  if (hasNonEmptyConstraints(capability)) {
    return `Constraints defined for service "${capability.service}" but no validator is registered. Denying action "${action}" (closed-world policy).`;
  }

  return null;
}

/**
 * Check if a capability has non-empty constraints.
 */
function hasNonEmptyConstraints(capability: ConnectorCapability): boolean {
  if (!capability.constraints) return false;
  return Object.keys(capability.constraints).length > 0;
}

export { validateGitHubConstraints } from "./github.js";
export { validateShellConstraints } from "./shell.js";
export { validateFilesystemConstraints } from "./filesystem.js";
