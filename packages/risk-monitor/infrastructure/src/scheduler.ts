import { HarnessError } from '@deepseek-ai/dsh-error'
import type { SchedulerPort } from '@deepseek-ai/dsh-risk-monitor-application'

/**
 * P1 deterministic scheduler lifecycle placeholder. It owns no timers and
 * executes no business schedules; P2 replaces it with the real deterministic
 * scheduler. Its state flags let lifecycle tests observe each shutdown phase.
 */
export class DeterministicSchedulerAdapter implements SchedulerPort {
  private started = false
  private accepting = false
  private claiming = false
  private drained = false

  /** Whether the scheduler has been started. */
  get isStarted(): boolean {
    return this.started
  }

  /** Whether new schedules are accepted. */
  get isAccepting(): boolean {
    return this.accepting
  }

  /** Whether new tasks can be claimed. */
  get isClaiming(): boolean {
    return this.claiming
  }

  /** Whether in-flight work has been drained. */
  get isDrained(): boolean {
    return this.drained
  }

  /** Start the scheduler lifecycle. */
  start(): Promise<void> {
    if (this.started) return Promise.reject(new HarnessError('Risk-monitor scheduler is already started', 'RISK_MONITOR_LIFECYCLE_FAILED'))
    this.started = true
    this.accepting = true
    this.claiming = true
    this.drained = false
    return Promise.resolve()
  }

  /** Stop accepting new schedules. */
  stopAcceptingSchedules(): Promise<void> {
    this.accepting = false
    return Promise.resolve()
  }

  /** Stop claiming new tasks. */
  stopClaimingTasks(): Promise<void> {
    this.claiming = false
    return Promise.resolve()
  }

  /** Mark in-flight work drained or released. */
  drainInFlightOrReleaseLeases(): Promise<void> {
    this.drained = true
    return Promise.resolve()
  }
}
