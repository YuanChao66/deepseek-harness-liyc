/** Deterministic inspection scheduler: window recovery, catch-up policy, and single-instance timers. */
import { HarnessError } from '@deepseek-ai/dsh-error'
import type { BusinessConfig, InspectionCycle } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ConfigService } from './config-service.ts'
import type { ConfigStorePort } from './config-store.ts'
import { InspectionCycleBindingService } from './inspection-cycle-binding.ts'
import type { ClockPort, IdGeneratorPort, LoggerPort, SchedulerPort } from './ports.ts'
import { ScheduleWindowCalculator } from './schedule-window.ts'

/** Timer seam used by the scheduler; tests inject a deterministic implementation. */
export interface SchedulerTimers {
  /** Schedule a one-shot callback after a delay. */
  schedule(callback: () => void, delayMs: number): unknown
  /** Cancel a previously scheduled callback. */
  cancel(handle: unknown): void
}

/** Dependencies of the deterministic inspection scheduler. */
export interface InspectionSchedulerDeps {
  /** Configuration service providing the active schedule and snapshot binding. */
  readonly configService: ConfigService
  /** Cycle store. */
  readonly store: ConfigStorePort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger for missed-window warnings and tick failures. */
  readonly logger: LoggerPort
  /** Timer implementation; defaults to host timers. */
  readonly timers?: SchedulerTimers
}

const MAX_TIMER_DELAY_MS = 2_147_483_647
let activeScheduler: object | null = null

const defaultTimers: SchedulerTimers = {
  schedule: (callback, delayMs) => setTimeout(callback, delayMs),
  cancel: (handle) => {
    clearTimeout(handle as ReturnType<typeof setTimeout>)
  },
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/**
 * Host-side deterministic scheduler. It creates inspection cycles from business schedule windows
 * without using tool protocols, LLM calls, agent sessions, or `ctx.schedule`.
 */
export class InspectionScheduler implements SchedulerPort {
  private readonly configService: ConfigService
  private readonly store: ConfigStorePort
  private readonly clock: ClockPort
  private readonly logger: LoggerPort
  private readonly timers: SchedulerTimers
  private readonly binding: InspectionCycleBindingService
  private readonly instanceToken = {}
  private started = false
  private ready = false
  private accepting = false
  private timerHandle: unknown = null
  private inFlight: Promise<void> = Promise.resolve()

  /**
   * Create a scheduler.
   * @param deps - scheduler dependencies.
   */
  constructor(deps: InspectionSchedulerDeps) {
    this.configService = deps.configService
    this.store = deps.store
    this.clock = deps.clock
    this.logger = deps.logger
    this.timers = deps.timers ?? defaultTimers
    this.binding = new InspectionCycleBindingService({
      configService: deps.configService,
      store: deps.store,
      clock: deps.clock,
      idGenerator: deps.idGenerator,
    })
  }

  /**
   * Recover pending windows and start the timer loop.
   * Recovery must finish before any new cycle is created.
   */
  async start(): Promise<void> {
    if (this.started) {
      throw new HarnessError('Risk-monitor scheduler is already started', 'RISK_MONITOR_LIFECYCLE_FAILED')
    }
    if (activeScheduler !== null) {
      throw new HarnessError('Risk-monitor scheduler is already running in this process', 'RISK_MONITOR_LIFECYCLE_FAILED')
    }
    this.started = true
    activeScheduler = this.instanceToken
    this.ready = false
    this.accepting = true
    try {
      const nextOccurrenceMs = await this.reconcile()
      this.ready = true
      if (this.accepting) this.armTimer(nextOccurrenceMs)
    } catch (error) {
      this.release()
      throw error
    }
  }

  /**
   * Stop accepting new scheduled windows and cancel the pending timer.
   */
  async stopAcceptingSchedules(): Promise<void> {
    this.accepting = false
    this.clearTimer()
  }

  /**
   * Stop claiming new tasks. This scheduler creates cycles, so the flag only gates future ticks.
   */
  async stopClaimingTasks(): Promise<void> {
    this.accepting = false
    this.clearTimer()
  }

  /**
   * Wait for in-flight reconciliation to finish, then release the single-instance slot.
   */
  async drainInFlightOrReleaseLeases(): Promise<void> {
    while (true) {
      const current = this.inFlight
      await current
      if (this.inFlight === current) break
    }
    this.clearTimer()
    this.release()
  }

  /**
   * Reconcile missed windows and the current window against the active schedule.
   */
  async tick(): Promise<void> {
    if (!this.ready || !this.accepting) return
    const run = this.inFlight.then(async () => {
      if (!this.ready || !this.accepting) return
      try {
        const nextOccurrenceMs = await this.reconcile()
        if (this.accepting) this.armTimer(nextOccurrenceMs)
      } catch (error) {
        this.logger.error('risk-monitor scheduler tick failed', { error: errorMessage(error) })
      }
    })
    this.inFlight = run.catch(() => {})
    await run
  }

  private release(): void {
    if (activeScheduler === this.instanceToken) activeScheduler = null
    this.started = false
    this.ready = false
    this.accepting = false
  }

  private clearTimer(): void {
    if (this.timerHandle === null) return
    const handle = this.timerHandle
    this.timerHandle = null
    this.timers.cancel(handle)
  }

  private armTimer(nextOccurrenceMs: number | null): void {
    this.clearTimer()
    if (nextOccurrenceMs === null || !this.accepting) return
    const nowMs = Date.parse(this.clock.now())
    const delay = Math.min(MAX_TIMER_DELAY_MS, Math.max(1, nextOccurrenceMs - nowMs))
    let handle: unknown = null
    handle = this.timers.schedule(() => {
      if (this.timerHandle !== handle) return
      this.timerHandle = null
      if (!this.accepting) return
      void this.tick().catch((error: unknown) => {
        this.logger.error('risk-monitor scheduler timer failed', { error: errorMessage(error) })
      })
    }, delay)
    this.timerHandle = handle
  }

  private async reconcile(): Promise<number | null> {
    const { schedule } = (await this.configService.bindNewWork()).config
    if (!schedule.enabled) return null
    const calculator = new ScheduleWindowCalculator(schedule)
    const nowMs = Date.parse(this.clock.now())
    const cycles = await this.store.listInspectionCyclesBySchedule(schedule.scheduleId)
    await this.reconcileWindows(schedule, calculator, cycles, nowMs)
    return calculator.nextOccurrence(nowMs)
  }

  private async reconcileWindows(
    schedule: BusinessConfig['schedule'],
    calculator: ScheduleWindowCalculator,
    cycles: readonly InspectionCycle[],
    nowMs: number,
  ): Promise<void> {
    const nowIso = new Date(nowMs).toISOString()
    const scheduleId = schedule.scheduleId
    if (cycles.length === 0) {
      const latest = calculator.latestOccurrence(nowMs)
      if (latest === null) return
      const window = calculator.windowOf(latest)
      if (Date.parse(window.end) <= nowMs) return
      await this.binding.bindWindow({
        scheduleId,
        windowStart: window.start,
        windowEnd: window.end,
        triggerType: 'SCHEDULE',
        createdBy: 'SCHEDULER',
      })
      return
    }
    let cursor: number | null = null
    for (const cycle of cycles) {
      const start = Date.parse(cycle.windowStart)
      if (start <= nowMs && (cursor === null || start > cursor)) cursor = start
    }
    if (cursor === null) return
    const occurrences = calculator.occurrencesBetween(cursor, nowMs)
    if (occurrences.length === 0) return
    const latest = occurrences.at(-1)
    if (latest === undefined) return
    const earlier = occurrences.slice(0, -1)
    if (schedule.missedWindowPolicy === 'MARK_MISSED') {
      for (const occurrence of earlier) {
        const window = calculator.windowOf(occurrence)
        if (Date.parse(window.end) > nowMs) continue
        const missedReason = `Inspection window ${window.start} was missed while the scheduler was not running`
        await this.binding.bindWindow({
          scheduleId,
          windowStart: window.start,
          windowEnd: window.end,
          triggerType: 'SCHEDULE',
          createdBy: 'RECOVERY',
          catchUp: false,
          status: 'MISSED',
          missedReason,
          completedAt: nowIso,
        })
        this.logger.warn(`risk-monitor inspection window missed: ${window.start}`, {
          scheduleId,
          windowStart: window.start,
          windowEnd: window.end,
        })
      }
    }
    const latestWindow = calculator.windowOf(latest)
    if (Date.parse(latestWindow.end) > nowMs) {
      await this.binding.bindWindow({
        scheduleId,
        windowStart: latestWindow.start,
        windowEnd: latestWindow.end,
        triggerType: 'SCHEDULE',
        createdBy: 'SCHEDULER',
      })
      return
    }
    if (schedule.missedWindowPolicy === 'SKIP') return
    if (schedule.catchUpPolicy === 'LATEST_ONLY') {
      await this.binding.bindWindow({
        scheduleId,
        windowStart: latestWindow.start,
        windowEnd: latestWindow.end,
        triggerType: 'BACKFILL',
        createdBy: 'RECOVERY',
        catchUp: true,
      })
      return
    }
    const missedReason = `Inspection window ${latestWindow.start} was missed while the scheduler was not running`
    await this.binding.bindWindow({
      scheduleId,
      windowStart: latestWindow.start,
      windowEnd: latestWindow.end,
      triggerType: 'SCHEDULE',
      createdBy: 'RECOVERY',
      catchUp: false,
      status: 'MISSED',
      missedReason,
      completedAt: nowIso,
    })
    this.logger.warn(`risk-monitor inspection window missed: ${latestWindow.start}`, {
      scheduleId,
      windowStart: latestWindow.start,
      windowEnd: latestWindow.end,
    })
  }
}
