import type { AuditPort, LoggerPort } from '@deepseek-ai/dsh-risk-monitor-application'
import type { AuditRecord } from '@deepseek-ai/dsh-risk-monitor-contracts'

/**
 * Minimal P1 audit sink that writes structured audit records through the
 * logger. It is not authoritative persistence; P5 replaces it with the
 * SQLite-backed audit implementation.
 */
export class LoggingAuditAdapter implements AuditPort {
  private readonly logger: LoggerPort

  /**
   * Create a logging audit adapter.
   * @param logger - structured logger.
   */
  constructor(logger: LoggerPort) {
    this.logger = logger
  }

  /**
   * Log one audit record.
   * @param record - contract-valid audit record.
   * @returns completion of the write.
   */
  write(record: AuditRecord): Promise<void> {
    this.logger.info('risk-monitor audit', { audit: record })
    return Promise.resolve()
  }
}
