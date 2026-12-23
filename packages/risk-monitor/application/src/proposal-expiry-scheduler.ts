/** Deterministic proposal-expiry task: sweeps due SUBMITTED proposals on a configured interval. */
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import type { ConfigService } from './config-service.ts'
import { parseDurationMs } from './events.ts'
import type { SchedulerTimers } from './inspection-scheduler.ts'
import type { LoggerPort } from './ports.ts'
import type { ProposalService } from './proposals.ts'

/** Dependencies of the proposal-expiry scheduler. */
export interface ProposalExpirySchedulerDeps {
  /** Configuration service providing the active proposal expiry policy. */
  readonly configService: ConfigService
  /** Resolve the proposal service bound to the open persistence handle. */
  readonly proposals: () => ProposalService
  /** Structured logger for sweep failures. */
  readonly logger: LoggerPort
  /** Timer implementation; defaults to host timers. */
  readonly timers?: SchedulerTimers
}

const defaultTimers: SchedulerTimers = {
  schedule: (callback, delayMs) => setTimeout(callback, delayMs),
  cancel: (handle) => {
    clearTimeout(handle as ReturnType<typeof setTimeout>)
  },
}

/**
 * Runs `ProposalService.expireDueProposals` on the configured sweep interval.
 * The sweep is deterministic: due-ness comes from the injected clock, and the
 * timer only decides when the sweep runs.
 */
export class ProposalExpiryScheduler {
  private readonly deps: ProposalExpirySchedulerDeps
  private readonly timers: SchedulerTimers
  private started = false
  private accepting = false
  private timerHandle: unknown = null
  private inFlight: Promise<void> = Promise.resolve()

  /**
   * Create a proposal-expiry scheduler.
   * @param deps - scheduler dependencies.
   */
  constructor(deps: ProposalExpirySchedulerDeps) {
    this.deps = deps
    this.timers = deps.timers ?? defaultTimers
  }

  /**
   * Run one sweep immediately and arm the next interval.
   * @returns completion after the first sweep attempt and timer arming.
   */
  async start(): Promise<void> {
    if (this.started) {
      throw new HarnessError('Risk-monitor proposal expiry scheduler is already started', 'RISK_MONITOR_LIFECYCLE_FAILED')
    }
    this.started = true
    this.accepting = true
    await this.runOnce()
  }

  /**
   * Stop arming sweeps and wait for an in-flight sweep to finish.
   * @returns completion after the scheduler is quiescent.
   */
  async stop(): Promise<void> {
    this.accepting = false
    this.clearTimer()
    while (true) {
      const current = this.inFlight
      await current
      if (this.inFlight === current) break
    }
    this.started = false
  }

  private async runOnce(): Promise<void> {
    if (!this.accepting) return
    const run = this.inFlight.then(async () => {
      if (!this.accepting) return
      let intervalMs: number
      try {
        const { config } = await this.deps.configService.bindNewWork()
        intervalMs = parseDurationMs(config.proposalExpiry.sweepInterval)
        await this.deps.proposals().expireDueProposals()
      } catch (error) {
        this.deps.logger.error('risk-monitor proposal expiry sweep failed', { error: errorMessage(error) })
        return
      }
      this.armTimer(intervalMs)
    })
    this.inFlight = run.catch(() => {})
    await run
  }

  private clearTimer(): void {
    if (this.timerHandle === null) return
    const handle = this.timerHandle
    this.timerHandle = null
    this.timers.cancel(handle)
  }

  private armTimer(delayMs: number): void {
    this.clearTimer()
    if (!this.accepting) return
    let handle: unknown = null
    handle = this.timers.schedule(() => {
      if (this.timerHandle !== handle) return
      this.timerHandle = null
      if (!this.accepting) return
      void this.runOnce().catch((error: unknown) => {
        this.deps.logger.error('risk-monitor proposal expiry timer failed', { error: errorMessage(error) })
      })
    }, delayMs)
    this.timerHandle = handle
  }
}
