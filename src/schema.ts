import { z } from "zod";

export const ConnectorCapabilitySchema = z.object({
  service: z.string(),
  actions: z.array(z.string()),
  constraints: z.record(z.string(), z.unknown()).optional(),
});

export const ApprovalTriggerSchema = z.object({
  pattern: z.string(),
  requireApproval: z.boolean(),
  autoApproveBelow: z.number().optional(),
});

export const NetworkPolicySchema = z.object({
  allowedDomains: z.array(z.string()),
  denyAll: z.boolean().default(true),
  allowLocalhost: z.boolean().optional(),
});

export const BudgetSchema = z.object({
  maxMinutes: z.number().optional(),
  alertAtPercent: z.number().default(80),
}).passthrough(); // Silently accept legacy maxCostUsd from existing configs without enforcement (deprecated)

export const DurabilitySchema = z.object({
  checkpointIntervalMinutes: z.number().default(15),
  recoveryStrategy: z.enum(["retry", "resume", "escalate"]).default("resume"),
  maxRetries: z.number().default(3),
});

export const ShellPolicySchema = z.object({
  enabled: z.boolean(),
  allowedCommands: z.array(z.string()).optional(),
  blockedCommands: z.array(z.string()).optional(),
  allowChaining: z.boolean().optional(),
});

export const FilesystemPolicySchema = z.object({
  root: z.string(),
  readOnly: z.boolean().default(false),
  blockedPaths: z
    .array(z.string())
    .default([
      ".env*",
      "*.pem",
      "*.key",
      ".git/config",
      ".git/hooks/**",
      ".gitconfig",
      ".bashrc",
      ".bash_profile",
      ".profile",
      ".npmrc",
      ".yarnrc",
      ".npmrc.yml",
    ]),
});

export const PlanningSchema = z.object({
  enabled: z.boolean().default(false),
});

export const LimitsSchema = z.object({
  maxIdenticalCalls: z.number().int().min(1).default(5),
  maxTotalCalls: z.number().int().min(1).default(30),
  maxDenials: z.number().int().min(1).default(10),
});

export const SchedulingSchema = z
  .object({
    enabled: z.boolean(),
    maxFollowUps: z.number().int().min(1).max(100),
    maxDelayMinutes: z.number().int().min(1).max(1440),
    minDelayMinutes: z.number().int().min(1).max(1440),
    allowAbsoluteTime: z.boolean(),
    requireApprovalAfterN: z.number().int().min(1).optional(),
    /** Fraction of the model's context window at which the agent should initiate a
     *  session handoff (write a journal and schedule an immediate follow-up in a
     *  fresh context window). Range: 0.0–1.0. 0 disables the feature. Only used
     *  when `enabled: true`. Omit to use the default (0.7 = 70% of context window). */
    contextHandoffThreshold: z.number().min(0).max(1).optional(),
  })
  .default({
    enabled: false,
    maxFollowUps: 10,
    maxDelayMinutes: 1440,
    minDelayMinutes: 5,
    allowAbsoluteTime: false,
  });

export const WardSchema = z.object({
  version: z.literal("1"),
  workerId: z.string().optional(),

  // Security — what the worker can do
  capabilities: z.array(ConnectorCapabilitySchema),
  shell: ShellPolicySchema,
  filesystem: FilesystemPolicySchema,

  // Approval policy
  approvalTriggers: z.array(ApprovalTriggerSchema),

  // Network policy
  network: NetworkPolicySchema,

  // Cost governance
  budget: BudgetSchema,

  // Durability
  durability: DurabilitySchema,

  // Scheduling — execution chain self-scheduling
  scheduling: SchedulingSchema,

  // Planning — structured task management during execution
  planning: PlanningSchema.optional(),

  // Loop guard — runaway tool call detection (optional; LoopGuard uses defaults if absent)
  limits: LimitsSchema.optional(),

  // Permission groups (higher-level abstraction over capabilities)
  permissionGroups: z.array(z.string()).optional(),

  // Whether this is a system-generated default ward
  isDefault: z.boolean().optional(),

  // Metadata (optional — injected at runtime by dispatcher for reference-mode wards)
  createdAt: z.string().datetime().optional(),
  createdBy: z.string().optional(),
});

export type Ward = z.infer<typeof WardSchema>;

/**
 * Schema for the standalone Ward spec (stored in the wards table).
 * Excludes workerId/createdAt/createdBy — those are agent-binding or table-level metadata.
 * version defaults to "1" so callers don't need to specify it.
 */
export const WardSpecSchema = WardSchema.omit({
  workerId: true,
  createdAt: true,
  createdBy: true,
}).extend({
  version: z.literal("1").default("1"),
});

export type WardSpec = z.infer<typeof WardSpecSchema>;

export type ConnectorCapability = z.infer<typeof ConnectorCapabilitySchema>;
export type ApprovalTrigger = z.infer<typeof ApprovalTriggerSchema>;
export type NetworkPolicy = z.infer<typeof NetworkPolicySchema>;
export type Budget = z.infer<typeof BudgetSchema>;
export type Durability = z.infer<typeof DurabilitySchema>;
export type ShellPolicy = z.infer<typeof ShellPolicySchema>;
export type FilesystemPolicy = z.infer<typeof FilesystemPolicySchema>;
export type Scheduling = z.infer<typeof SchedulingSchema>;
export type Planning = z.infer<typeof PlanningSchema>;
export type Limits = z.infer<typeof LimitsSchema>;
