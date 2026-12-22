import { HarnessError } from '@deepseek-ai/dsh-error'
import type { AdminWatcherPort } from '@deepseek-ai/dsh-risk-monitor-application'

/**
 * P1 administrator watcher placeholder. It watches nothing and registers no
 * Agent tools; P6 replaces it with the authenticated admin command channel.
 */
export class NoopAdminWatcherAdapter implements AdminWatcherPort {
  private started = false

  /** Whether the watcher lifecycle is running. */
  get isStarted(): boolean {
    return this.started
  }

  /** Start the watcher lifecycle. */
  async start(): Promise<void> {
    if (this.started) throw new HarnessError('Risk-monitor admin watcher is already started', 'RISK_MONITOR_LIFECYCLE_FAILED')
    this.started = true
  }

  /** Stop the watcher lifecycle. */
  stop(): Promise<void> {
    this.started = false
    return Promise.resolve()
  }
}
