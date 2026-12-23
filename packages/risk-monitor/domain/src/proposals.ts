/**
 * Pure Proposal domain helpers: closed category/type mapping, catalog checks,
 * intent comparison, and status-derived operation hints. State transitions live
 * in PROPOSAL_TRANSITIONS.
 */
import {
  PROPOSAL_CATEGORIES,
  PROPOSAL_TYPES_BY_CATEGORY,
  type ProposalCategory,
  type ProposalOperationType,
  type ProposalStatus,
  type ProposalType,
} from './enums.ts'

/** Catalog rule shape needed to decide whether a Proposal is allowed. */
export interface ProposalCatalogRule {
  category: ProposalCategory
  proposalTypes: readonly ProposalType[]
  allowedTargets: readonly string[]
}

/** Intent identity of a Proposal version chain. */
export interface ProposalIntent {
  riskEventId: string
  riskCycleId: string
  category: ProposalCategory
  proposalType: ProposalType
}

const TERMINAL_PROPOSAL_STATUSES: ReadonlySet<ProposalStatus> = new Set(['WITHDRAWN', 'EXPIRED', 'SUPERSEDED'])

/**
 * Resolve the closed category that owns a proposal type (03 §4.10.1).
 * @param proposalType - closed proposal type.
 * @returns the owning category.
 */
export function proposalCategoryOf(proposalType: ProposalType): ProposalCategory {
  for (const category of PROPOSAL_CATEGORIES) {
    if (PROPOSAL_TYPES_BY_CATEGORY[category].includes(proposalType)) return category
  }
  // The closed table covers every ProposalType; an unmapped value is unreachable.
  throw new Error(`Unmapped proposal type: ${proposalType}`)
}

/**
 * Check whether a proposal type is listed under a category.
 * @param category - proposal category.
 * @param proposalType - proposal type.
 * @returns true when the closed table lists the type under the category.
 */
export function isProposalTypeInCategory(category: ProposalCategory, proposalType: ProposalType): boolean {
  return PROPOSAL_TYPES_BY_CATEGORY[category].includes(proposalType)
}

/**
 * Terminal proposal statuses: WITHDRAWN, EXPIRED, SUPERSEDED.
 * @param status - proposal status.
 * @returns true when no transition may leave the status.
 */
export function isProposalTerminal(status: ProposalStatus): boolean {
  return TERMINAL_PROPOSAL_STATUSES.has(status)
}

/**
 * Agent-callable operations legal for a proposal status. EXPIRE is not an
 * agent operation; no APPROVED or REJECTED operation exists.
 * @param status - proposal status.
 * @returns legal agent operation names in display order.
 */
export function proposalNextOperations(status: ProposalStatus): ProposalOperationType[] {
  if (status === 'GENERATED') return ['SUBMIT', 'WITHDRAW', 'APPEND_VERSION']
  if (status === 'SUBMITTED') return ['WITHDRAW', 'APPEND_VERSION']
  return []
}

/**
 * Compare two proposal intents. Same intent means the same risk event, risk
 * cycle, category, and proposal type; only same-intent versions supersede.
 * @param left - one intent.
 * @param right - the other intent.
 * @returns true when both describe the same intent.
 */
export function sameProposalIntent(left: ProposalIntent, right: ProposalIntent): boolean {
  return left.riskEventId === right.riskEventId
    && left.riskCycleId === right.riskCycleId
    && left.category === right.category
    && left.proposalType === right.proposalType
}

/**
 * Find the catalog entry for a category.
 * @param catalog - configured proposal catalog.
 * @param category - proposal category.
 * @returns the matching entry or null.
 */
export function proposalCatalogEntryFor<T extends ProposalCatalogRule>(
  catalog: readonly T[],
  category: ProposalCategory,
): T | null {
  return catalog.find(entry => entry.category === category) ?? null
}

/**
 * Check whether a catalog entry allows a proposal type for a target type.
 * @param entry - catalog entry for the proposal category.
 * @param proposalType - proposal type.
 * @param targetType - applicable target type.
 * @returns true when both the type and the target type are allowed.
 */
export function proposalCatalogAllows(entry: ProposalCatalogRule, proposalType: ProposalType, targetType: string): boolean {
  return entry.proposalTypes.includes(proposalType) && entry.allowedTargets.includes(targetType)
}
