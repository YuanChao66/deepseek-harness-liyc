import { randomUUID } from 'node:crypto'
import type { ClockPort, IdGeneratorPort } from '@deepseek-ai/dsh-risk-monitor-application'

/** System UTC clock. */
export class SystemClockAdapter implements ClockPort {
  /** Return the current UTC instant as an ISO-8601 timestamp. */
  now(): string {
    return new Date().toISOString()
  }
}

/** Random UUID identifier generator. */
export class RandomIdGeneratorAdapter implements IdGeneratorPort {
  /**
   * Generate a prefixed random identifier.
   * @param prefix - short identifier prefix.
   * @returns a new identifier.
   */
  nextId(prefix: string): string {
    return `${prefix}_${randomUUID()}`
  }
}
