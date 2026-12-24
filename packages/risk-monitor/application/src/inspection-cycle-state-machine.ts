/** Deterministic inspection-cycle state transitions with persisted status fields. */
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  INSPECTION_CYCLE_TRANSITIONS,
  applyTransition,
  inspectionCycleSchema,
  type InspectionCycle,
  type InspectionCycleEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ConfigStorePort } from './config-store.ts'
import type { ClockPort } from './ports.ts'

/** Dependencies of the inspection-cycle state machine. */
export interface InspectionCycleStateMachineDeps {
  /** Cycle store. */
  readonly store: ConfigStorePort
  /** Clock source for completion and update timestamps. */
  readonly clock: ClockPort
}

/** Optional transition details recorded alongside the status change. */
export interface InspectionCycleTransitionPatch {
  /** Error recorded for FAIL, PARTIAL, or MARK_UNKNOWN. */
  readonly error?: InspectionCycle['error']
  /** Reason recorded for MARK_MISSED. */
  readonly missedReason?: string
}

const COMPLETED_STATUSES: ReadonlySet<InspectionCycle['status']> = new Set([
  'SUCCEEDED',
  'PARTIAL',
  'FAILED',
  'CANCELLED',
  'MISSED',
])

/**
 * Applies the frozen inspection-cycle transition table and persists the updated cycle.
 */
export class InspectionCycleStateMachine {
  private readonly store: ConfigStorePort
  private readonly clock: ClockPort

  /**
   * Create a state machine.
   * @param deps - state machine dependencies.
   */
  constructor(deps: InspectionCycleStateMachineDeps) {
    this.store = deps.store
    this.clock = deps.clock
  }

  /**
   * Apply one transition event to a stored cycle.
   * @param cycleId - cycle identifier.
   * @param event - transition event.
   * @param patch - optional error or missed reason.
   * @returns the persisted cycle after the transition.
   */
  async transition(
    cycleId: string,
    event: InspectionCycleEvent,
    patch: InspectionCycleTransitionPatch = {},
  ): Promise<InspectionCycle> {
    const cycle = await this.store.getInspectionCycle(cycleId)
    if (cycle === null) {
      throw new HarnessError(`Inspection cycle not found: ${cycleId}`, 'NOT_FOUND')
    }
    const result = applyTransition(INSPECTION_CYCLE_TRANSITIONS, cycle.status, event)
    if (!result.ok) {
      throw new HarnessError(result.message, 'ILLEGAL_TRANSITION')
    }
    const at = this.clock.now()
    const status = result.to
    const completedAt = COMPLETED_STATUSES.has(status) ? at : null
    let error: InspectionCycle['error'] = cycle.error ?? null
    if (event === 'START' || event === 'RECOVER' || event === 'RETRY' || event === 'CATCHUP' || event === 'SUCCEED') {
      error = null
    } else if (event === 'FAIL' || event === 'MARK_UNKNOWN' || event === 'PARTIAL') {
      error = patch.error ?? cycle.error ?? null
    }
    const missedReason = event === 'MARK_MISSED'
      ? (patch.missedReason ?? cycle.missedReason ?? 'Inspection window elapsed before the cycle ran')
      : cycle.missedReason
    const catchUp = event === 'CATCHUP' ? true : cycle.catchUp
    const next = inspectionCycleSchema.parse({
      ...cycle,
      updatedAt: at,
      status,
      completedAt,
      error,
      catchUp,
      ...(missedReason === undefined ? {} : { missedReason }),
    })
    return this.store.updateInspectionCycle(next)
  }
}
