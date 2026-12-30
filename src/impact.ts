import type { Ward, ConnectorCapability } from "./schema.js";
import type { WardOverrides } from "./merge.js";
import { mergeWardOverrides, WardOverrideViolation } from "./merge.js";
import { diffWardSpecs } from "./diff.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export interface AgentWithOverrides {
  id: string;
  name: string;
  wardOverrides: WardOverrides | null;
}

export interface CapabilityChange {
  service: string;
  addedActions: string[];
  removedActions: string[];
  constraintsChanged: boolean;
}

export interface AgentImpact {
  agentId: string;
  agentName: string;
  overrideConflict: boolean;
  permissionChanges: {
    addedCapabilities: ConnectorCapability[];
    removedCapabilities: ConnectorCapability[];
    changedCapabilities: CapabilityChange[];
    budgetChanged: boolean;
    networkChanged: boolean;
    shellChanged: boolean;
    limitsChanged: boolean;
  };
  isNoChange: boolean;
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Compute the permission delta for each agent if the ward changes from `currentWard` to `proposedWard`.
 * Agent-specific overrides are applied before diffing so the result reflects what each agent
 * actually loses or gains.
 *
 * @param currentWard  Full Ward object for the current version
 * @param proposedWard Full Ward object for the proposed version (same wardId, same metadata)
 * @param agents       Agents referencing this ward, each with their ward_overrides
 */
export function computeImpact(
  currentWard: Ward,
  proposedWard: Ward,
  agents: AgentWithOverrides[],
): AgentImpact[] {
  return agents.map((agent) => {
    try {
      // Apply agent overrides to get effective current and proposed wards
      const effectiveCurrent = agent.wardOverrides
        ? mergeWardOverrides(currentWard, agent.wardOverrides)
        : currentWard;
      const effectiveProposed = agent.wardOverrides
        ? mergeWardOverrides(proposedWard, agent.wardOverrides)
        : proposedWard;

      const diff = diffWardSpecs(effectiveCurrent, effectiveProposed);

      return {
        agentId: agent.id,
        agentName: agent.name,
        overrideConflict: false,
        permissionChanges: {
          addedCapabilities: diff.capabilities.added,
          removedCapabilities: diff.capabilities.removed,
          changedCapabilities: diff.capabilities.changed.map((ch) => ({
            service: ch.service,
            addedActions: ch.addedActions,
            removedActions: ch.removedActions,
            constraintsChanged: ch.constraintsChanged,
          })),
          budgetChanged: diff.budget.changed.length > 0,
          networkChanged:
            diff.network.addedDomains.length > 0 ||
            diff.network.removedDomains.length > 0 ||
            diff.network.denyAllChanged !== null,
          shellChanged: diff.shell.changed.length > 0,
          limitsChanged: diff.limits.changed.length > 0,
        },
        isNoChange: diff.isEmpty,
      };
    } catch (err) {
      if (err instanceof WardOverrideViolation) {
        return {
          agentId: agent.id,
          agentName: agent.name,
          overrideConflict: true,
          permissionChanges: {
            addedCapabilities: [],
            removedCapabilities: [],
            changedCapabilities: [],
            budgetChanged: false,
            networkChanged: false,
            shellChanged: false,
            limitsChanged: false,
          },
          isNoChange: false,
        };
      }
      throw err;
    }
  });
}
