import type { AuditRecord, BusinessConfig, DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'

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
