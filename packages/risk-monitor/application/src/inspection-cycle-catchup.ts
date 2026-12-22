/** Explicit administrator catch-up for one missed inspection window. */
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  computeIdempotencyKeyHash,
  type InspectionCycle,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ConfigService } from './config-service.ts'
import type { ConfigStorePort } from './config-store.ts'
import { InspectionCycleBindingService } from './inspection-cycle-binding.ts'
import { InspectionCycleStateMachine } from './inspection-cycle-state-machine.ts'
import type { ClockPort, IdGeneratorPort } from './ports.ts'
import { ScheduleWindowCalculator } from './schedule-window.ts'

/** Dependencies of the catch-up service. */
export interface InspectionCycleCatchUpServiceDeps {
  /** Configuration service for the active schedule and snapshot binding. */
  readonly configService: ConfigService
  /** Cycle store. */
  readonly store: ConfigStorePort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
}

/** Request to catch up one explicitly named window. */
export interface InspectionCycleCatchUpRequest {
  /** Schedule identifier. */
  readonly scheduleId: string
  /** Inclusive window start. */
  readonly windowStart: string
  /** Exclusive window end. */
  readonly windowEnd: string
  /** Administrator-supplied reason. */
  readonly reason: string
  /** Administrator identity. */
  readonly operator: string
  /** Administrator command identifier. */
  readonly commandId: string
}

/** Result of a catch-up request. */
export interface InspectionCycleCatchUpResult {
  /** Existing or newly created cycle. */
  readonly cycle: InspectionCycle
  /** Whether this request created the cycle. */
  readonly created: boolean
  /** Whether a MISSED cycle was reused and transitioned to RUNNING. */
  readonly reusedMissed: boolean
}

const ACTIVE_STATUSES: ReadonlySet<InspectionCycle['status']> = new Set(['PENDING', 'RUNNING'])

/**
 * Handles explicit CYCLE_CATCHUP requests at the application layer.
 * Only the named window is touched; the window must be an occurrence of the active schedule.
 */
export class InspectionCycleCatchUpService {
  private readonly configService: ConfigService
  private readonly store: ConfigStorePort
  private readonly binding: InspectionCycleBindingService
  private readonly stateMachine: InspectionCycleStateMachine

  /**
   * Create a catch-up service.
   * @param deps - catch-up service dependencies.
   */
  constructor(deps: InspectionCycleCatchUpServiceDeps) {
    this.configService = deps.configService
    this.store = deps.store
    this.binding = new InspectionCycleBindingService(deps)
    this.stateMachine = new InspectionCycleStateMachine({ store: deps.store, clock: deps.clock })
  }

  /**
   * Catch up one schedule window.
   * @param request - administrator catch-up request.
   * @returns cycle, whether it was created, and whether a MISSED cycle was reused.
   */
  async catchUp(request: InspectionCycleCatchUpRequest): Promise<InspectionCycleCatchUpResult> {
    const { schedule } = (await this.configService.bindNewWork()).config
    if (!schedule.enabled || schedule.scheduleId !== request.scheduleId) {
      throw new HarnessError(`Unknown or disabled schedule: ${request.scheduleId}`, 'CYCLE_WINDOW_INVALID')
    }
    const calculator = new ScheduleWindowCalculator(schedule)
    const startMs = Date.parse(request.windowStart)
    const endMs = Date.parse(request.windowEnd)
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs - startMs !== calculator.windowMs) {
      throw new HarnessError('Catch-up window does not match the schedule window duration', 'CYCLE_WINDOW_INVALID')
    }
    if (!calculator.isOccurrence(startMs)) {
      throw new HarnessError('Catch-up window start is not a schedule occurrence', 'CYCLE_WINDOW_INVALID')
    }
    const windowStart = new Date(startMs).toISOString()
    const windowEnd = new Date(endMs).toISOString()
    const hash = computeIdempotencyKeyHash('inspection_cycle', {
      scheduleId: request.scheduleId,
      windowStart,
      windowEnd,
    })
    const existing = await this.findExisting(request.scheduleId, windowStart, windowEnd, hash)
    if (existing === null) {
      const inserted = await this.binding.bindWindow({
        scheduleId: request.scheduleId,
        windowStart,
        windowEnd,
        triggerType: 'BACKFILL',
        createdBy: 'ADMIN',
        catchUp: true,
      })
      if (inserted.created) return { cycle: inserted.cycle, created: true, reusedMissed: false }
      return this.resolveExisting(inserted.cycle)
    }
    return this.resolveExisting(existing)
  }

  private async findExisting(
    scheduleId: string,
    windowStart: string,
    windowEnd: string,
    hash: string,
  ): Promise<InspectionCycle | null> {
    const byHash = await this.store.getInspectionCycleByIdempotencyKey(hash)
    if (byHash !== null) return byHash
    const start = Date.parse(windowStart)
    const end = Date.parse(windowEnd)
    const cycles = await this.store.listInspectionCyclesBySchedule(scheduleId)
    return cycles.find(cycle => Date.parse(cycle.windowStart) === start && Date.parse(cycle.windowEnd) === end) ?? null
  }

  private async resolveExisting(cycle: InspectionCycle): Promise<InspectionCycleCatchUpResult> {
    if (cycle.status === 'MISSED') {
      try {
        const caughtUp = await this.stateMachine.transition(cycle.cycleId, 'CATCHUP')
        return { cycle: caughtUp, created: false, reusedMissed: true }
      } catch (error) {
        if (!(error instanceof HarnessError) || error.code !== 'ILLEGAL_TRANSITION') throw error
        const reread = await this.store.getInspectionCycle(cycle.cycleId)
        if (reread !== null && reread.status === 'RUNNING') {
          return { cycle: reread, created: false, reusedMissed: false }
        }
        throw new HarnessError(
          `Inspection window ${cycle.windowStart} already has a cycle in status ${reread?.status ?? cycle.status}`,
          'CYCLE_WINDOW_CONFLICT',
        )
      }
    }
    if (ACTIVE_STATUSES.has(cycle.status)) {
      return { cycle, created: false, reusedMissed: false }
    }
    throw new HarnessError(
      `Inspection window ${cycle.windowStart} already has a cycle in status ${cycle.status}`,
      'CYCLE_WINDOW_CONFLICT',
    )
  }
}
