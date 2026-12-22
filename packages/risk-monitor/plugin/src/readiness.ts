/** Readiness gate consulted by business tool handlers. */
import type { ReadinessPort } from '@deepseek-ai/dsh-risk-monitor-application'

/** Tracks whether startup recovery completed and shutdown has begun. */
export class ReadinessGate implements ReadinessPort {
  private ready = false

  /** Report whether recovery completed and the plugin is ready. */
  isReady(): boolean {
    return this.ready
  }

  /** Mark the plugin ready after every startup step succeeded. */
  markReady(): void {
    this.ready = true
  }

  /** Mark the plugin not ready before shutdown or after failure. */
  markNotReady(): void {
    this.ready = false
  }
}
