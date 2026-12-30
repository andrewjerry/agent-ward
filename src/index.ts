// Schema and types
export {
  WardSchema,
  WardSpecSchema,
  ConnectorCapabilitySchema,
  ApprovalTriggerSchema,
  NetworkPolicySchema,
  BudgetSchema,
  DurabilitySchema,
  ShellPolicySchema,
  FilesystemPolicySchema,
  SchedulingSchema,
  PlanningSchema,
  LimitsSchema,
  type Ward,
  type WardSpec,
  type ConnectorCapability,
  type ApprovalTrigger,
  type NetworkPolicy,
  type Budget,
  type Durability,
  type ShellPolicy,
  type FilesystemPolicy,
  type Scheduling,
  type Planning,
  type Limits,
} from "./schema.js";

// Loop guard
export {
  LoopGuard,
  type LoopGuardConfig,
  type LoopGuardResult,
  type LoopGuardState,
} from "./loop-guard.js";

// Core enforcement
export {
  enforceWard,
  canPerform,
  getApprovalPolicy,
  type EnforceWardContext,
  type WardDecision,
  type WardViolation,
  type ApprovalDetails,
} from "./enforce.js";

// Validation
export {
  validateWard,
  validatePermissionGroupConsistency,
  validateRollback,
  type ValidationResult,
  type RollbackValidationResult,
} from "./validate.js";

// Permission groups
export {
  PERMISSION_GROUPS,
  resolvePermissionGroups,
  type PermissionGroup,
} from "./permission-groups.js";

// Constraint system
export {
  registerConstraintValidator,
  getConstraintValidator,
  validateConstraints,
  type ConstraintValidator,
} from "./constraints/index.js";

export { validateGitHubConstraints } from "./constraints/github.js";
export { validateShellConstraints } from "./constraints/shell.js";
export { validateFilesystemConstraints } from "./constraints/filesystem.js";
export {
  validateNetworkDomain,
  extractDomainFromArgs,
  extractHostFromUrl,
} from "./constraints/network.js";

// Ward override merging
export {
  mergeWardOverrides,
  validateWardOverrides,
  WardOverrideViolation,
  type WardOverrides,
  type WardOverrideValidationResult,
} from "./merge.js";

// Ward signing
export {
  DEFAULT_DOMAIN_PREFIX,
  stableStringify,
  getSigningMaterial,
  signWard,
  verifyWard,
  type SigningOptions,
} from "./signing.js";

// Diff
export {
  diffWardSpecs,
  formatWardDiff,
  type WardDiff,
  type CapabilityDiff,
  type FieldChange,
  type NetworkDiff,
  type ApprovalTriggerDiff,
  type PermissionGroupDiff,
} from "./diff.js";

// Impact
export {
  computeImpact,
  type AgentWithOverrides,
  type AgentImpact,
  type CapabilityChange,
} from "./impact.js";
