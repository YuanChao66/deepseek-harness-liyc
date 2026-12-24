/**
 * Attack-event association rules: active-link selection, state derivation from
 * linked risk events and cycles, and attack-event reuse for automatic links.
 */
import type { AttackEventStatus, RiskCycleStatus, Severity } from './enums.ts'
import type { AttackEvent, AttackEventLink } from './objects.ts'
import { deriveAttackEventSeverity, deriveAttackEventStatus } from './state-machines.ts'

/** Minimal risk-event fields needed to derive attack-event state. */
export interface AttackEventRiskSnapshot {
  readonly riskEventId: string
  readonly currentSeverity?: Severity | null | undefined
}

/** Minimal risk-cycle fields needed to derive attack-event state. */
export interface AttackEventCycleSnapshot {
  readonly riskEventId: string
  readonly status: RiskCycleStatus
  readonly closedAt?: string | null | undefined
  readonly recoverySatisfied?: boolean | undefined
}

/** Derived fields of an attack event computed from its active links. */
export interface LinkedAttackEventState {
  readonly riskEventIds: readonly string[]
  readonly severity: Severity | null
  readonly status: AttackEventStatus
  readonly closedAt: string | null
}

/**
 * Report whether an attack-event link is still active.
 * @param link Link to inspect.
 * @returns True when the link has not been invalidated.
 */
export function isActiveAttackEventLink(link: Pick<AttackEventLink, 'invalidated'>): boolean {
  return !link.invalidated
}

/**
 * Filter links to the active ones, preserving order.
 * @param links Links to filter.
 * @returns Links whose `invalidated` flag is false.
 */
export function activeAttackEventLinks<T extends Pick<AttackEventLink, 'invalidated'>>(links: readonly T[]): T[] {
  return links.filter(isActiveAttackEventLink)
}

/**
 * Collect unique risk event ids from active links in first-link order.
 * @param links Links to inspect.
 * @returns Unique active risk event ids.
 */
export function linkedRiskEventIds(links: readonly Pick<AttackEventLink, 'riskEventId' | 'invalidated'>[]): string[] {
  const seen = new Set<string>()
  const ids: string[] = []
  for (const link of activeAttackEventLinks(links)) {
    if (seen.has(link.riskEventId)) continue
    seen.add(link.riskEventId)
    ids.push(link.riskEventId)
  }
  return ids
}

function latestClosedAt(cycles: readonly Pick<AttackEventCycleSnapshot, 'status' | 'closedAt' | 'recoverySatisfied'>[]): string | null {
  let latest: string | null = null
  let latestMs = Number.NEGATIVE_INFINITY
  for (const cycle of cycles) {
    if (cycle.status !== 'RECOVERED' || cycle.recoverySatisfied === false || cycle.closedAt === null || cycle.closedAt === undefined) {
      continue
    }
    const ms = Date.parse(cycle.closedAt)
    if (!Number.isFinite(ms)) continue
    if (ms > latestMs) {
      latestMs = ms
      latest = cycle.closedAt
    }
  }
  return latest
}

/**
 * Derive severity, status, closed time, and linked ids for an attack event.
 * Severity is the maximum linked risk-event severity; status follows the
 * frozen attack-event derivation over the linked cycles. Missing risk-event
 * or cycle data contributes an UNKNOWN cycle so the result is UNKNOWN unless
 * another linked cycle is still active.
 * @param links All links of the attack event, including invalidated ones.
 * @param riskEvents Risk events referenced by the active links.
 * @param cycles Risk cycles of the referenced risk events.
 * @returns Derived fields for the attack event.
 */
export function deriveLinkedAttackEventState(
  links: readonly Pick<AttackEventLink, 'riskEventId' | 'invalidated'>[],
  riskEvents: readonly AttackEventRiskSnapshot[],
  cycles: readonly AttackEventCycleSnapshot[],
): LinkedAttackEventState {
  const riskEventIds = linkedRiskEventIds(links)
  if (riskEventIds.length === 0) {
    return { riskEventIds: [], severity: null, status: 'UNKNOWN', closedAt: null }
  }
  const eventsById = new Map(riskEvents.map(event => [event.riskEventId, event]))
  const cyclesById = new Map<string, AttackEventCycleSnapshot[]>()
  for (const cycle of cycles) {
    const list = cyclesById.get(cycle.riskEventId)
    if (list === undefined) cyclesById.set(cycle.riskEventId, [cycle])
    else list.push(cycle)
  }
  const severity = deriveAttackEventSeverity(riskEventIds.map(id => eventsById.get(id)?.currentSeverity))
  const statusCycles: { status: RiskCycleStatus; closedAt?: string | null; recoverySatisfied?: boolean }[] = []
  let missingData = false
  for (const riskEventId of riskEventIds) {
    const linkedCycles = cyclesById.get(riskEventId) ?? []
    if (!eventsById.has(riskEventId) || linkedCycles.length === 0) {
      missingData = true
      continue
    }
    for (const cycle of linkedCycles) {
      statusCycles.push(
        cycle.recoverySatisfied === undefined
          ? { status: cycle.status, closedAt: cycle.closedAt ?? null }
          : { status: cycle.status, closedAt: cycle.closedAt ?? null, recoverySatisfied: cycle.recoverySatisfied },
      )
    }
  }
  const status = missingData
    ? deriveAttackEventStatus([...statusCycles, { status: 'UNKNOWN' }])
    : deriveAttackEventStatus(statusCycles)
  return {
    riskEventIds,
    severity,
    status,
    closedAt: status === 'RESOLVED' ? latestClosedAt(statusCycles) : null,
  }
}

function latestAttackEvent(events: readonly AttackEvent[]): AttackEvent | null {
  let best: AttackEvent | null = null
  let bestMs = Number.NEGATIVE_INFINITY
  for (const event of events) {
    const lastMs = Date.parse(event.lastSeenAt)
    const comparable = Number.isFinite(lastMs) ? lastMs : Number.NEGATIVE_INFINITY
    if (
      best === null ||
      comparable > bestMs ||
      (comparable === bestMs && event.attackEventId > best.attackEventId)
    ) {
      best = event
      bestMs = comparable
    }
  }
  return best
}

/**
 * Select an attack event of the configured type for a new automatic link.
 * An event that already carries an active link to the triggering risk event is
 * reused regardless of its status or age so a reopened risk event does not
 * create a duplicate attack event. Otherwise the most recently seen open event
 * whose last-seen time is within the association window is selected.
 * @param attackEvents Candidate attack events.
 * @param attackType Configured attack type.
 * @param now Current time as an ISO timestamp.
 * @param windowMs Association window in milliseconds.
 * @param linkedAttackEventIds Attack events already actively linked to the triggering risk event.
 * @returns The selected attack event, or null when none qualifies.
 */
export function selectAttackAssociationCandidate(
  attackEvents: readonly AttackEvent[],
  attackType: string,
  now: string,
  windowMs: number,
  linkedAttackEventIds: readonly string[] = [],
): AttackEvent | null {
  const linked = new Set(linkedAttackEventIds)
  const matching = attackEvents.filter(event => event.attackType === attackType)
  const reused = latestAttackEvent(matching.filter(event => linked.has(event.attackEventId)))
  if (reused !== null) return reused
  const nowMs = Date.parse(now)
  const eligible = matching.filter((event) => {
    if (event.status === 'RESOLVED') return false
    const lastMs = Date.parse(event.lastSeenAt)
    return Number.isFinite(lastMs) && nowMs - lastMs <= windowMs
  })
  return latestAttackEvent(eligible)
}
