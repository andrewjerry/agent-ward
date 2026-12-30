import { WardSchema, type Ward, type WardSpec } from "./schema.js";
import { resolvePermissionGroups } from "./permission-groups.js";

export interface ValidationResult {
  success: boolean;
  data?: Ward;
  errors?: Array<{ path: string; message: string }>;
}

/**
 * Validate a ward configuration object.
 * Used by the UI and API to validate ward configs before saving.
 *
 * Returns a structured result with typed errors for field-level feedback.
 */
export function validateWard(input: unknown): ValidationResult {
  const result = WardSchema.safeParse(input);

  if (!result.success) {
    const errors = result.error.issues.map((issue) => ({
      path: issue.path.join("."),
      message: issue.message,
    }));
    return { success: false, errors };
  }

  // If permissionGroups are specified, validate consistency with capabilities
  const ward = result.data;
  if (ward.permissionGroups && ward.permissionGroups.length > 0) {
    const consistencyErrors = validatePermissionGroupConsistency(ward);
    if (consistencyErrors.length > 0) {
      return { success: false, errors: consistencyErrors };
    }
  }

  return { success: true, data: ward };
}

/**
 * Validate that a ward's capabilities are consistent with its permission groups.
 *
 * For each permission group, every action resolved from that group must appear
 * in the ward's capabilities for the corresponding service. This catches wards
 * where someone sets permissionGroups but then has mismatched capabilities.
 *
 * Returns an empty array if consistent, or an array of error objects if not.
 */
export function validatePermissionGroupConsistency(
  ward: WardSpec,
): Array<{ path: string; message: string }> {
  if (!ward.permissionGroups || ward.permissionGroups.length === 0) {
    return [];
  }

  const resolved = resolvePermissionGroups(ward.permissionGroups);
  const errors: Array<{ path: string; message: string }> = [];

  // Build a map of service → actions from the ward's actual capabilities
  const capabilityMap = new Map<string, Set<string>>();
  for (const cap of ward.capabilities) {
    capabilityMap.set(cap.service, new Set(cap.actions));
  }

  // Check each resolved capability against the ward's actual capabilities
  for (const resolvedCap of resolved.capabilities) {
    const actualActions = capabilityMap.get(resolvedCap.service);

    if (!actualActions) {
      errors.push({
        path: "capabilities",
        message: `Permission group requires service "${resolvedCap.service}" but no capability is configured for it`,
      });
      continue;
    }

    const missingActions = resolvedCap.actions.filter((a) => !actualActions.has(a));
    if (missingActions.length > 0) {
      errors.push({
        path: "capabilities",
        message: `Permission group requires actions [${missingActions.join(", ")}] for service "${resolvedCap.service}" but they are not in the ward's capabilities`,
      });
    }
  }

  return errors;
}

export interface RollbackValidationResult {
  valid: boolean;
  error?: string;
}

/**
 * Validate that a rollback target version exists in the given version list.
 */
// Note: wardId is omitted from this signature. The rollback API endpoint fetches the
// version row directly (returning 404 if not found), making wardId redundant in pure
// validation logic. If Phase B needs it, add wardId as a first parameter at that point.
export function validateRollback(
  targetVersion: number,
  availableVersions: number[],
): RollbackValidationResult {
  if (!Number.isInteger(targetVersion) || targetVersion < 1) {
    return { valid: false, error: "targetVersion must be a positive integer" };
  }
  if (!availableVersions.includes(targetVersion)) {
    return {
      valid: false,
      error: `Version ${targetVersion} does not exist. Available versions: ${availableVersions.join(", ")}`,
    };
  }
  return { valid: true };
}
