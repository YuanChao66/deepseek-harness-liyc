import type { AuditRecord, BusinessConfig, DshRuntimeConfig, Evidence } from '@deepseek-ai/dsh-risk-monitor-contracts'

/** PII protection mode configured for one field. */
export type PiiRedactionMode = 'NONE' | 'MASK' | 'HASH' | 'TOKENIZE'

/** PII classification and protection for one field. */
export interface PiiFieldPolicy {
  /** Configured PII class name. */
  readonly piiClass: string
  /** Protection mode applied to the field. */
  readonly redaction: PiiRedactionMode
  /** Retention period in days, or null when the value does not expire. */
  readonly retentionDays: number | null
}

/** Redaction, masking, hashing, and tokenization of PII and credentials. */
export interface PiiRedactorPort {
  /**
   * Return the configured policy for a field name, if the field is classified as PII.
   * @param field - field name.
   * @returns field policy or null.
   */
  policyFor(field: string): PiiFieldPolicy | null
  /**
   * Recursively redact PII and credentials in a structured value.
   * @param value - value to protect.
   * @returns a redacted copy safe for logs, Evidence, reports, and tool outputs.
   */
  redactValue(value: unknown): unknown
  /**
   * Redact PII and credential patterns in free text.
   * @param text - text to protect.
   * @returns text safe for logs, Evidence, reports, and tool outputs.
   */
  redactText(text: string): string
  /**
   * Mask a sensitive value for display.
   * @param value - sensitive value.
   * @returns masked display value.
   */
  mask(value: string): string
  /**
   * Compute a salted one-way hash for cross-record correlation.
   * @param value - sensitive value.
   * @param piiClass - optional PII class used as hash context.
   * @returns salted hash value.
   */
  hash(value: string, piiClass?: string): string
  /**
   * Tokenize a sensitive value and persist its reversible vault entry.
   * @param value - sensitive value.
   * @param piiClass - PII class controlling retention.
   * @returns opaque token.
   */
  tokenize(value: string, piiClass: string): string
  /**
   * Reject a value that still contains plaintext PII or credentials.
   * @param value - value to inspect.
   * @param context - destination name used in the error message.
   */
  assertSafe(value: unknown, context: string): void
}

/** Reversible token vault with expiry and erasure support. */
export interface PiiVaultPort extends PiiRedactorPort {
  /**
   * Resolve a token back to its plaintext value.
   * @param token - opaque token.
   * @returns plaintext value, or null when the token is unknown or expired.
   */
  resolveToken(token: string): string | null
  /**
   * Delete one token from the vault.
   * @param token - opaque token.
   * @returns true when a vault entry was removed.
   */
  deleteToken(token: string): boolean
  /**
   * List every token whose expiry is at or before the given instant without deleting it.
   * @param now - UTC ISO-8601 instant.
   * @returns expired tokens in sorted order.
   */
  listExpiredTokens(now: string): string[]
}

/** Ordered startup steps required by the risk-monitor lifecycle contract. */
export const LIFECYCLE_START_STEPS = [
  'config.resolve',
  'business-config.validate',
  'lock.acquire',
  'storage.open-and-migrate',
  'storage.restore',
  'storage.rebuild-indexes',
  'storage.coordinate-recovery',
  'scheduler.start',
  'tools.register',
  'admin.start',
  'readiness.mark-ready',
] as const

/** One startup lifecycle step. */
export type LifecycleStartStep = (typeof LIFECYCLE_START_STEPS)[number]

/** Ordered shutdown steps required by the risk-monitor lifecycle contract. */
export const LIFECYCLE_STOP_STEPS = [
  'scheduler.stop-accepting',
  'scheduler.stop-claiming',
  'scheduler.drain-in-flight',
  'storage.flush-outbox',
  'tools.unregister',
  'admin.stop',
  'storage.close',
  'lock.release',
] as const

/** One shutdown lifecycle step. */
export type LifecycleStopStep = (typeof LIFECYCLE_STOP_STEPS)[number]

/** Any recorded lifecycle step. */
export type LifecycleStep = LifecycleStartStep | LifecycleStopStep

/** Clock source used for audit timestamps. */
export interface ClockPort {
  /** Return the current UTC instant as an ISO-8601 timestamp. */
  now(): string
}

/** Structured logging sink. */
export interface LoggerPort {
  /** Log a debug message. */
  debug(message: string, meta?: Readonly<Record<string, unknown>>): void
  /** Log an informational message. */
  info(message: string, meta?: Readonly<Record<string, unknown>>): void
  /** Log a warning. */
  warn(message: string, meta?: Readonly<Record<string, unknown>>): void
  /** Log an error. */
  error(message: string, meta?: Readonly<Record<string, unknown>>): void
}

/** Opaque identifier source. */
export interface IdGeneratorPort {
  /**
   * Generate an identifier with a readable prefix.
   * @param prefix - short identifier prefix.
   * @returns a new identifier.
   */
  nextId(prefix: string): string
}

/** Durable audit sink. */
export interface AuditPort {
  /**
   * Persist one audit record.
   * @param record - contract-valid audit record.
   * @returns completion of the write.
   */
  write(record: AuditRecord): Promise<void>
}

/** Runtime configuration adapter. */
export interface RuntimeConfigPort {
  /**
   * Validate and resolve the raw Host plugin configuration.
   * @param raw - configuration supplied by Cordis.
   * @returns validated DSH runtime configuration.
   */
  resolve(raw: unknown): Promise<DshRuntimeConfig>
}

/** Business configuration loader and validator. */
export interface BusinessConfigPort {
  /**
   * Load the business YAML and validate it against the frozen schema.
   * @returns the validated business configuration.
   */
  loadAndValidate(): Promise<BusinessConfig>
}

/** Single-instance data-directory lock. */
export interface DirectoryLockPort {
  /** Acquire the lock or throw a structured lock-conflict error. */
  acquire(): Promise<void>
  /** Release the lock if this instance holds it. */
  release(): Promise<void>
}

/** Recovery summary produced after storage restore. */
export interface RecoverySummary {
  /** Task ids that were not terminal at startup. */
  pendingTaskIds: readonly string[]
  /** Outbox ids that were not terminal at startup. */
  pendingOutboxIds: readonly string[]
  /** Inbox ids that were not terminal at startup. */
  pendingInboxIds: readonly string[]
  /** Inspection cycle ids that were not terminal at startup. */
  pendingCycleIds: readonly string[]
  /** Running or unknown tasks whose lease had expired at startup. */
  expiredLeaseTaskIds: readonly string[]
}

/** Storage adapter used by lifecycle orchestration. */
export interface StoragePort {
  /** Open the database and apply pending migrations. */
  openAndMigrate(): Promise<void>
  /** Read unfinished work after migration without changing its state. */
  restore(): Promise<RecoverySummary>
  /** Rebuild indexes before interrupted work is coordinated. */
  rebuildIndexes(): Promise<void>
  /** Coordinate interrupted work described by the recovery summary. */
  coordinateRecovery(summary: RecoverySummary): Promise<void>
  /** Flush pending outbox work before closing. */
  flushOutbox(): Promise<void>
  /** Close the database handle. */
  close(): Promise<void>
}

/** Deterministic scheduler adapter. */
export interface SchedulerPort {
  /** Start scheduling after recovery completes. */
  start(): Promise<void>
  /** Stop accepting new schedules. */
  stopAcceptingSchedules(): Promise<void>
  /** Stop claiming new tasks. */
  stopClaimingTasks(): Promise<void>
  /** Wait for in-flight work or release its leases. */
  drainInFlightOrReleaseLeases(): Promise<void>
}

/** Administrator channel watcher adapter. */
export interface AdminWatcherPort {
  /** Start watching for administrator commands. */
  start(): Promise<void>
  /** Stop watching for administrator commands. */
  stop(): Promise<void>
}

/** Business tool registration adapter. */
export interface ToolRegistrarPort {
  /** Register the eleven business tools. */
  registerAll(): Promise<void>
  /** Unregister every tool registered by this instance. */
  unregisterAll(): Promise<void>
}

/** Readiness gate consulted by tool handlers. */
export interface ReadinessPort {
  /** Report whether recovery completed and the plugin is ready. */
  isReady(): boolean
  /** Mark the plugin ready after every startup step succeeded. */
  markReady(): void
  /** Mark the plugin not ready before shutdown or after failure. */
  markNotReady(): void
}

/** Archive result for expired records removed by retention. */
export interface RetentionArchiveResult {
  /** Archive file path. */
  readonly path: string
  /** SHA-256 hash of the archived content. */
  readonly hash: string
  /** Number of archived records. */
  readonly count: number
}

/** Archive sink used before retention deletes expired records. */
export interface EvidenceArchivePort {
  /**
   * Persist a JSONL archive of expired Evidence versions.
   * @param records - expired Evidence versions.
   * @param generatedAt - UTC ISO timestamp used in the archive name and header.
   * @returns archive path, hash, and count.
   */
  archiveEvidence(records: readonly Evidence[], generatedAt: string): Promise<RetentionArchiveResult>
}

/** Summary of one retention run. */
export interface RetentionRunResult {
  /** Number of expired Evidence versions found. */
  readonly expiredEvidence: number
  /** Number of Evidence versions physically deleted with an audit record. */
  readonly deletedEvidence: number
  /** Archive result when any Evidence was archived. */
  readonly archive: RetentionArchiveResult | null
  /** PII vault tokens removed because their retention period elapsed. */
  readonly purgedTokens: readonly string[]
}

/** Retention enforcement port for expired Evidence and PII vault entries. */
export interface RetentionPort {
  /**
   * Archive and delete expired records, recording audit records for each removal.
   * @returns counts and archive details for the run.
   */
  run(): Promise<RetentionRunResult>
}

/** All ports used by lifecycle orchestration. */
export interface LifecyclePorts {
  /** Runtime configuration adapter. */
  readonly config: RuntimeConfigPort
  /** Business configuration adapter. */
  readonly businessConfig: BusinessConfigPort
  /** Single-instance lock adapter. */
  readonly lock: DirectoryLockPort
  /** Storage adapter. */
  readonly storage: StoragePort
  /** Scheduler adapter. */
  readonly scheduler: SchedulerPort
  /** Tool registration adapter. */
  readonly tools: ToolRegistrarPort
  /** Administrator watcher adapter. */
  readonly admin: AdminWatcherPort
  /** Readiness gate. */
  readonly readiness: ReadinessPort
  /** Audit sink. */
  readonly audit: AuditPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Structured logger. */
  readonly logger: LoggerPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
}
