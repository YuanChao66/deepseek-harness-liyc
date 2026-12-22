/** Audit sinks: logging-only P1 adapter, SQLite-backed append-only adapter, and export helpers. */
import { createHash } from 'node:crypto'
import { SQLITE_SCHEMA_VERSION, type AuditRecord } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { AuditPort, LoggerPort } from '@deepseek-ai/dsh-risk-monitor-application'

/** Persistence sink used by the SQLite audit adapter. */
export interface AuditPersistenceSink {
  /** Append one audit record idempotently. */
  appendAuditRecord(record: AuditRecord): Promise<void>
}

/** Options for the SQLite-backed audit adapter. */
export interface SqliteAuditAdapterOptions {
  /** Returns the open persistence sink, or null before storage is open. */
  readonly persistence: () => AuditPersistenceSink | null
  /** Logger that receives every audit record. */
  readonly logger: LoggerPort
}

/** Export format for audit records. */
export type AuditExportFormat = 'json' | 'jsonl'

/** Options for building an audit export. */
export interface AuditExportOptions {
  /** Output format; defaults to JSON. */
  readonly format?: AuditExportFormat
  /** Optional UTC ISO generation timestamp. */
  readonly generatedAt?: string
}

/** Audit export document with deterministic content hash. */
export interface AuditExportDocument {
  /** Contract schema version of exported audit records. */
  readonly schemaVersion: number
  /** UTC ISO generation timestamp. */
  readonly generatedAt: string
  /** Output format. */
  readonly format: AuditExportFormat
  /** SHA-256 hash of the serialized records. */
  readonly hash: string
  /** Exported records in insertion order. */
  readonly records: readonly AuditRecord[]
  /** Serialized JSON or JSONL content. */
  readonly content: string
}

/**
 * Minimal P1 audit sink that writes structured audit records through the
 * logger. Retained for tests and non-authoritative use; the Host runtime uses
 * the SQLite-backed adapter.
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

/**
 * Append-only audit adapter that logs every record and persists it to the
 * SQLite audit_log table once storage is open. Persistence failures propagate
 * to the caller so audit-dependent operations can fail closed.
 */
export class SqliteAuditAdapter implements AuditPort {
  private readonly options: SqliteAuditAdapterOptions

  /**
   * Create a SQLite-backed audit adapter.
   * @param options - persistence provider and logger.
   */
  constructor(options: SqliteAuditAdapterOptions) {
    this.options = options
  }

  /**
   * Log and append one audit record.
   * @param record - contract-valid audit record.
   * @returns completion after the record is persisted.
   */
  async write(record: AuditRecord): Promise<void> {
    this.options.logger.info('risk-monitor audit', { audit: record })
    const persistence = this.options.persistence()
    if (persistence === null) return
    await persistence.appendAuditRecord(record)
  }
}

/**
 * Build a deterministic JSON or JSONL export of audit records.
 * @param records - audit records in insertion order.
 * @param options - format and timestamp options.
 * @returns export document with schema version, hash, and serialized content.
 */
export function exportAuditRecords(records: readonly AuditRecord[], options: AuditExportOptions = {}): AuditExportDocument {
  const format = options.format ?? 'json'
  const generatedAt = options.generatedAt ?? new Date().toISOString()
  const content = format === 'jsonl'
    ? records.map(record => JSON.stringify(record)).join('\n') + (records.length > 0 ? '\n' : '')
    : JSON.stringify({ schemaVersion: SQLITE_SCHEMA_VERSION, generatedAt, records }, null, 2)
  const hash = createHash('sha256').update(JSON.stringify(records)).digest('hex')
  return {
    schemaVersion: SQLITE_SCHEMA_VERSION,
    generatedAt,
    format,
    hash,
    records: [...records],
    content,
  }
}
