import { RiskMonitorLockConflictError } from '@deepseek-ai/dsh-risk-monitor-application'
import type {
  AdminWatcherPort,
  AuditPort,
  BusinessConfigPort,
  ClockPort,
  DirectoryLockPort,
  IdGeneratorPort,
  LifecyclePorts,
  LoggerPort,
  ReadinessPort,
  RecoverySummary,
  RuntimeConfigPort,
  SchedulerPort,
  StoragePort,
  ToolRegistrarPort,
  ToolUseCaseContext,
  ToolUseCasePort,
  ToolUseCaseResult,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { AuditRecord, BusinessConfig, DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { businessConfigSchema, dshRuntimeConfigSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { LockOwnerInfo } from '@deepseek-ai/dsh-risk-monitor-application'

/** Empty recovery summary. */
export const EMPTY_RECOVERY_SUMMARY: RecoverySummary = {
  pendingTaskIds: [],
  pendingOutboxIds: [],
  pendingInboxIds: [],
  pendingCycleIds: [],
  expiredLeaseTaskIds: [],
}

/**
 * Valid default DSH runtime configuration for lifecycle tests.
 * @param overrides - fields to replace in the default configuration.
 * @returns a complete runtime configuration with the overrides applied.
 */
export function makeTestRuntimeConfig(overrides: Partial<DshRuntimeConfig> = {}): DshRuntimeConfig {
  const base: DshRuntimeConfig = {
    enabled: true,
    dataDir: '/tmp/risk-monitor-test/data',
    sqlitePath: '/tmp/risk-monitor-test/data/risk-monitor.sqlite',
    businessConfigPath: '/tmp/risk-monitor-test/business-config.yaml',
    scheduler: { enabled: true },
    admin: {
      authMode: 'OS_ACL',
      commandDir: '/tmp/risk-monitor-test/admin',
      acl: '/tmp/risk-monitor-test/admin-acl',
      allowedCommands: ['CONFIG_RELOAD'],
      signingKeyRef: null,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
    logLevel: 'INFO',
    logging: { maxFileBytes: 1048576, maxFiles: 5 },
  }
  return dshRuntimeConfigSchema.parse({ ...base, ...overrides })
}

/**
 * Valid minimal business configuration for configuration and snapshot tests.
 * @returns a schema-valid business configuration with one source, target, metric, and rule.
 */
export function makeTestBusinessConfig(): BusinessConfig {
  return businessConfigSchema.parse({
    schemaVersion: '1.0',
    provenance: 'TEST_FIXTURE',
    schedule: {
      scheduleId: 'sched-5m',
      timezone: 'Asia/Shanghai',
      trigger: { mode: 'rrule', rrule: 'FREQ=MINUTELY;INTERVAL=5' },
      window: '5m',
      missedWindowPolicy: 'MARK_MISSED',
      catchUpPolicy: 'LATEST_ONLY',
      enabled: true,
    },
    sources: [{
      sourceId: 'src-mysql',
      sourceType: 'MYSQL',
      endpointRef: 'endpoint-ref/mysql',
      credentialRef: 'RISK_MONITOR_MYSQL_RO',
      queryTemplateId: 'qtpl-tx',
      mappingId: 'map-tx',
      timeoutMs: 5000,
      maxRows: 1000,
      maxBytes: 1048576,
      readOnly: true,
      fieldWhitelist: [
        'transaction_id', 'customer_id', 'account_id', 'amount', 'currency', 'scale', 'status', 'type', 'created_at', 'updated_at',
      ],
      enabled: true,
      mapping: {
        mappingId: 'map-tx',
        version: '1',
        sourceId: 'src-mysql',
        eventType: 'TRANSACTION',
        table: 'transactions',
        primaryKey: ['transaction_id'],
        eventTimeColumn: 'created_at',
        eventTimeFormat: 'UTC timestamp',
        sourceVersionColumn: 'updated_at',
        watermark: { type: 'TIMESTAMP', column: 'updated_at', initialValue: '2026-01-01T00:00:00Z', overlapMs: 60000 },
        deleteSemantics: 'NONE',
        statusMapping: [
          { sourceValue: 'SUCCESS', normalizedValue: 'SUCCESS' },
          { sourceValue: 'FAILED', normalizedValue: 'FAILED' },
        ],
        fieldMappings: [
          { sourceColumn: 'transaction_id', targetField: 'transactionId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
          { sourceColumn: 'customer_id', targetField: 'customerId', type: 'string', transform: 'tokenize', required: true, piiClass: 'CUSTOMER_ID' },
          { sourceColumn: 'account_id', targetField: 'accountId', type: 'string', transform: 'tokenize', required: true, piiClass: 'CUSTOMER_ID' },
          { sourceColumn: 'amount', targetField: 'amount', type: 'decimal', transform: 'toDecimalString', required: true, piiClass: 'NONE', precision: 18, scale: 2 },
          { sourceColumn: 'currency', targetField: 'currency', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
          { sourceColumn: 'scale', targetField: 'scale', type: 'int', transform: 'none', required: true, piiClass: 'NONE' },
          { sourceColumn: 'status', targetField: 'transactionStatus', type: 'string', transform: 'statusMapping', required: true, piiClass: 'NONE' },
          { sourceColumn: 'type', targetField: 'transactionType', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
          { sourceColumn: 'created_at', targetField: 'transactionTime', type: 'datetime', transform: 'toUtcIso', required: true, piiClass: 'NONE' },
        ],
        piiFields: [
          { field: 'customerId', class: 'CUSTOMER_ID', tokenize: true, retention: '180d' },
          { field: 'accountId', class: 'CUSTOMER_ID', tokenize: true, retention: '180d' },
        ],
        schemaDrift: { mode: 'FAIL', maxUnknownColumns: 0 },
        timezone: 'UTC',
        configSnapshotId: null,
      },
      sourceSchema: {
        table: 'transactions',
        statusValues: ['SUCCESS', 'FAILED'],
        columns: [
          { name: 'transaction_id', type: 'string', nullable: false },
          { name: 'customer_id', type: 'string', nullable: false },
          { name: 'account_id', type: 'string', nullable: false },
          { name: 'amount', type: 'decimal', nullable: false, precision: 18, scale: 2 },
          { name: 'currency', type: 'string', nullable: false },
          { name: 'scale', type: 'int', nullable: false },
          { name: 'status', type: 'string', nullable: false },
          { name: 'type', type: 'string', nullable: false },
          { name: 'created_at', type: 'datetime', nullable: false },
          { name: 'updated_at', type: 'datetime', nullable: false },
        ],
      },
      configSnapshotId: null,
    }],
    targets: [{
      targetId: 'target-app',
      hostRef: 'host-ref/app',
      components: ['JAVA'],
      enabled: true,
      mapping: [{
        mappingId: 'map-java',
        version: '1',
        component: 'JAVA',
        targetId: 'target-app',
        collectionMode: 'SSH',
        endpointRef: 'endpoint-ref/ssh',
        credentialRef: 'RISK_MONITOR_SSH_RO',
        commandTemplateId: 'cmd-java',
        parserId: 'parser-java',
        parserVersion: '1',
        requiredMetrics: [
          { metricKey: 'CPU', unit: 'percent', aggregation: 'AVG', window: '1m', required: true },
          { metricKey: 'Heap', unit: 'bytes', aggregation: 'AVG', window: '1m', required: true },
          { metricKey: 'OldGen', unit: 'bytes', aggregation: 'AVG', window: '1m', required: true },
          { metricKey: 'GC', unit: 'count', aggregation: 'SUM', window: '1m', required: true },
          { metricKey: 'Thread', unit: 'count', aggregation: 'AVG', window: '1m', required: true },
          { metricKey: 'QPS', unit: 'count/s', aggregation: 'AVG', window: '1m', required: true },
          { metricKey: 'Error', unit: 'count', aggregation: 'SUM', window: '1m', required: true },
        ],
        failureMapping: { connectFailed: 'TASK_ERROR', timeout: 'TASK_ERROR', outputLimit: 'DATA_QUALITY', parseFailed: 'DATA_QUALITY' },
        sampleInterval: '60s',
        timeoutMs: 5000,
        maxBytes: 65536,
        sourceReference: 'cmd-java',
        configSnapshotId: null,
      }],
    }],
    metricProfiles: [{
      metricProfileId: 'mp-default',
      metrics: [{
        metricKey: 'transaction.count',
        version: '1',
        type: 'COUNTER',
        unit: 'count',
        precision: 0,
        aggregation: 'COUNT',
        formulaRef: null,
        inputRefs: [],
        validRange: { min: 0 },
        status: 'ACTIVE',
        baseline: {
          type: 'HISTORICAL_MEAN',
          window: '7d',
          minSamples: 10,
          freezePolicy: 'FREEZE_ON_ACTIVE_RISK',
          exclusionPolicy: 'EXCLUDE_FLAGGED_ABNORMAL',
        },
      }],
    }],
    ruleProfiles: [{
      ruleProfileId: 'rp-default',
      version: '1',
      status: 'ACTIVE',
      rules: [{
        ruleId: 'rule-high-tx-count',
        version: '1',
        name: 'High transaction count',
        category: 'BR-001',
        entityType: 'RISK_EVENT',
        when: { kind: 'compare', metric: 'transaction.count', op: 'gt', value: 1000 },
        score: 60,
        priority: 50,
        proposalType: 'ESCALATE',
        enabled: true,
      }],
    }],
    scoring: {
      scoreFormulaVersion: '1',
      multiHitBonus: { byRiskType: {} },
      severityBands: [
        { minScore: 0, severity: 'INFO' },
        { minScore: 20, severity: 'LOW' },
        { minScore: 40, severity: 'MEDIUM' },
        { minScore: 60, severity: 'HIGH' },
        { minScore: 80, severity: 'CRITICAL' },
      ],
    },
    risk: {
      requiredNoHitWindows: 2,
      dataQualityRequired: 'NORMAL',
    },
    proposalCatalog: [{ category: 'GENERAL', proposalTypes: ['ESCALATE', 'NOTIFY', 'SUPPRESS'], allowedTargets: ['SERVICE', 'ACCOUNT', 'API'] }],
    proposalExpiry: { submittedTtl: '7d' },
    concurrency: { global: 8, collection: 3, evaluation: 2, notification: 1, report: 1 },
    notification: {
      types: ['CYCLE_COMPLETED', 'RISK_ALERT', 'COVERAGE_ALERT', 'DELIVERY_FAILURE'],
      webhook: {
        endpointRef: 'endpoint-ref/webhook',
        credentialRef: 'RISK_MONITOR_WEBHOOK',
        enabled: true,
        timeoutMs: 5000,
      },
      retry: { maxAttempts: 3, backoffSeconds: 60 },
      dedupeWindowSeconds: 300,
    },
    retention: { factsDays: 180, evidenceDays: 365, proposalDays: 180, reportDays: 365, auditDays: 730 },
    pii: {
      classes: [{ piiClass: 'CUSTOMER_ID', fields: ['customerId'], redaction: 'TOKENIZE', retentionDays: 180 }],
    },
    queries: {
      templates: [{
        queryTemplateId: 'qtpl-tx',
        sourceId: 'src-mysql',
        template: 'SELECT transaction_id FROM transactions',
        fieldWhitelist: ['transaction_id'],
        timeColumn: 'created_at',
      }, {
        queryTemplateId: 'qtpl-app-log',
        sourceId: 'src-mysql-app-log',
        template: 'SELECT log_id, app_id, logged_at, level, logger, message, trace_id FROM application_logs WHERE logged_at >= ? AND logged_at < ?',
        fieldWhitelist: ['log_id', 'app_id', 'logged_at', 'level', 'logger', 'message', 'trace_id'],
        timeColumn: 'logged_at',
      }],
      limits: {
        risksDefault: 50,
        risksMax: 200,
        logsDefault: 100,
        logsMax: 500,
        logsMaxBytes: 2097152,
        logsMaxRangeSeconds: 86400,
        risksSyncMs: 5000,
        logsSyncMs: 10000,
        otherSyncMs: 5000,
        asyncCreateMs: 5000,
      },
    },
    commandTemplates: [{
      commandTemplateId: 'cmd-java',
      version: '1',
      description: 'Read JVM metrics fixture for the Java component',
      command: ['cat', '/opt/risk-monitor/metrics/java.json'],
      readOnly: true,
      timeoutMs: 5000,
      maxBytes: 65536,
    }, {
      commandTemplateId: 'cmd-app-log',
      version: '1',
      description: 'Read the application log fixture through a fixed grep template',
      command: ['grep', '-F', '-e', '{keyword}', '/var/log/risk-monitor/app.log'],
      params: [{ name: 'keyword', type: 'STRING', required: false, maxLength: 256 }],
      readOnly: true,
      timeoutMs: 5000,
      maxBytes: 262144,
    }],
    ssh: {
      endpoints: [{
        endpointRef: 'endpoint-ref/ssh',
        host: '127.0.0.1',
        port: 22,
        username: 'risk-monitor',
        hostKeyFingerprints: ['SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'],
      }],
    },
    logSources: [{
      logSourceId: 'src-mysql-app-log',
      type: 'MYSQL_LOG_TABLE',
      applicationId: 'app-test',
      enabled: true,
      endpointRef: 'endpoint-ref/mysql',
      credentialRef: 'RISK_MONITOR_MYSQL_RO',
      queryTemplateId: 'qtpl-app-log',
      mappingId: 'map-app-log',
      mapping: {
        mappingId: 'map-app-log',
        version: '1',
        sourceId: 'src-mysql-app-log',
        eventType: 'APPLICATION_LOG',
        table: 'application_logs',
        primaryKey: ['log_id'],
        eventTimeColumn: 'logged_at',
        eventTimeFormat: 'UTC timestamp',
        sourceVersionColumn: null,
        watermark: { type: 'TIMESTAMP', column: 'logged_at', initialValue: '2026-01-01T00:00:00Z', overlapMs: 60000 },
        deleteSemantics: 'NONE',
        statusMapping: [],
        fieldMappings: [
          { sourceColumn: 'app_id', targetField: 'applicationId', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
          { sourceColumn: 'logged_at', targetField: 'timestamp', type: 'datetime', transform: 'toUtcIso', required: true, piiClass: 'NONE' },
          { sourceColumn: 'level', targetField: 'level', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
          { sourceColumn: 'logger', targetField: 'logger', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
          { sourceColumn: 'message', targetField: 'message', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
          { sourceColumn: 'trace_id', targetField: 'traceId', type: 'string', transform: 'trim', required: false, piiClass: 'NONE' },
        ],
        piiFields: [],
        schemaDrift: { mode: 'FAIL', maxUnknownColumns: 0 },
        timezone: 'UTC',
        configSnapshotId: null,
      },
      sourceSchema: {
        table: 'application_logs',
        columns: [
          { name: 'log_id', type: 'string', nullable: false },
          { name: 'app_id', type: 'string', nullable: false },
          { name: 'logged_at', type: 'datetime', nullable: false },
          { name: 'level', type: 'string', nullable: false },
          { name: 'logger', type: 'string', nullable: false },
          { name: 'message', type: 'string', nullable: false },
          { name: 'trace_id', type: 'string', nullable: true },
        ],
      },
      timeoutMs: 5000,
      maxRows: 1000,
      maxBytes: 1048576,
      fieldWhitelist: ['log_id', 'app_id', 'logged_at', 'level', 'logger', 'message', 'trace_id'],
      errorClassMapping: [
        { errorClass: 'DATABASE_TIMEOUT', level: 'ERROR', messageContains: ['SQLTimeoutException'] },
        { errorClass: 'PAYMENT_DECLINED', loggerPrefix: 'com.acme.payments', messageContains: ['declined'] },
      ],
      queryLimits: { maxRangeSeconds: 3600, maxLimit: 200, maxBytes: 1048576, timeoutMs: 5000 },
      retention: { logsDays: 180 },
      pii: {
        classes: [{ piiClass: 'LOG_CUSTOMER_DATA', fields: ['message', 'customerId', 'accountId'], redaction: 'MASK', retentionDays: 180 }],
      },
    }, {
      logSourceId: 'log-ssh-app-1',
      type: 'SSH_FILE',
      applicationId: 'app-test',
      enabled: true,
      endpointRef: 'endpoint-ref/ssh',
      commandTemplateId: 'cmd-app-log',
      credentialRef: 'RISK_MONITOR_SSH_RO',
      fieldWhitelist: ['message'],
      errorClassMapping: [
        { errorClass: 'DATABASE_TIMEOUT', level: 'ERROR', messageContains: ['SQLTimeoutException'] },
        { errorClass: 'PAYMENT_DECLINED', loggerPrefix: 'com.acme.payments', messageContains: ['declined'] },
      ],
      queryLimits: { maxRangeSeconds: 3600, maxLimit: 200, maxBytes: 262144, timeoutMs: 5000 },
      retention: { logsDays: 30 },
      pii: {
        classes: [{ piiClass: 'LOG_CUSTOMER_DATA', fields: ['message', 'customerId', 'accountId'], redaction: 'MASK', retentionDays: 30 }],
      },
    }],
  })
}

/** Readiness test double. */
export class TestReadiness implements ReadinessPort {
  private ready = false

  /** Whether ready has been marked. */
  isReady(): boolean {
    return this.ready
  }

  /** Mark ready. */
  markReady(): void {
    this.ready = true
  }

  /** Mark not ready. */
  markNotReady(): void {
    this.ready = false
  }
}

/** Audit test double that records every written record. */
export class RecordingAuditPort implements AuditPort {
  /** Records written in call order. */
  readonly records: AuditRecord[] = []

  /**
   * Record an audit write.
   * @param record - audit record.
   * @returns completion.
   */
  write(record: AuditRecord): Promise<void> {
    this.records.push(record)
    return Promise.resolve()
  }
}

/** Logger test double that records structured messages. */
export class RecordingLogger implements LoggerPort {
  /** Messages in call order. */
  readonly entries: { level: string; message: string; meta?: Readonly<Record<string, unknown>> }[] = []

  /**
   * Record a debug message.
   * @param message - message text.
   * @param meta - optional structured metadata.
   */
  debug(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.push('debug', message, meta)
  }

  /**
   * Record an informational message.
   * @param message - message text.
   * @param meta - optional structured metadata.
   */
  info(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.push('info', message, meta)
  }

  /**
   * Record a warning message.
   * @param message - message text.
   * @param meta - optional structured metadata.
   */
  warn(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.push('warn', message, meta)
  }

  /**
   * Record an error message.
   * @param message - message text.
   * @param meta - optional structured metadata.
   */
  error(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.push('error', message, meta)
  }

  private push(level: string, message: string, meta?: Readonly<Record<string, unknown>>): void {
    if (meta === undefined) this.entries.push({ level, message })
    else this.entries.push({ level, message, meta })
  }
}

/** Deterministic clock test double. */
export class FixedClock implements ClockPort {
  private readonly value: string

  /**
   * Create a fixed clock.
   * @param value - ISO timestamp returned by now.
   */
  constructor(value = '2026-01-01T00:00:00.000Z') {
    this.value = value
  }

  /** Return the fixed timestamp. */
  now(): string {
    return this.value
  }
}

/** Sequential identifier generator test double. */
export class SequentialIdGenerator implements IdGeneratorPort {
  private counter = 0

  /**
   * Generate the next prefixed identifier.
   * @param prefix - short identifier prefix.
   * @returns a new identifier.
   */
  nextId(prefix: string): string {
    this.counter += 1
    return `${prefix}_${this.counter}`
  }
}

/** Tool use case test double. */
export class RecordingToolUseCases implements ToolUseCasePort {
  /** Invocations in call order. */
  readonly contexts: ToolUseCaseContext[] = []
  /** Optional error to throw instead of returning. */
  error: Error | null = null
  /** Optional result to return. */
  result: ToolUseCaseResult = { output: {}, warnings: [], objectRefs: [] }

  /**
   * Record an invocation and return or throw the configured outcome.
   * @param context - invocation context.
   * @returns configured result.
   */
  execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
    this.contexts.push(context)
    if (this.error !== null) return Promise.reject(this.error)
    return Promise.resolve(this.result)
  }
}

/** Options for recording lifecycle ports. */
export interface RecordingLifecycleOptions {
  /** Runtime configuration returned by the config port. */
  runtimeConfig?: DshRuntimeConfig
  /** Recovery summary returned by storage restore. */
  recovery?: RecoverySummary
  /** When set, lock acquisition throws a lock conflict with this owner. */
  lockConflictOwner?: LockOwnerInfo | null
  /** Whether a lock conflict is configured. */
  lockConflict?: boolean
}

/**
 * Lifecycle port test double that records every port method in call order.
 */
export class RecordingLifecyclePorts implements LifecyclePorts {
  /** Port method calls in call order. */
  readonly calls: string[] = []
  /** Audit sink. */
  readonly audit = new RecordingAuditPort()
  /** Logger. */
  readonly logger = new RecordingLogger()
  /** Readiness gate. */
  readonly readiness = new TestReadiness()
  /** Fixed clock. */
  readonly clock = new FixedClock()
  /** Sequential identifiers. */
  readonly idGenerator = new SequentialIdGenerator()
  /** Recovery summary returned by restore. */
  recovery: RecoverySummary
  /** Whether lock acquire should conflict. */
  lockConflict: boolean
  /** Owner metadata used for a configured lock conflict. */
  lockConflictOwner: LockOwnerInfo | null
  private readonly runtimeConfig: DshRuntimeConfig
  private lockAcquired = false

  /**
   * Create recording lifecycle ports.
   * @param options - optional config, recovery, and conflict settings.
   */
  constructor(options: RecordingLifecycleOptions = {}) {
    this.runtimeConfig = options.runtimeConfig ?? makeTestRuntimeConfig()
    this.recovery = options.recovery ?? EMPTY_RECOVERY_SUMMARY
    this.lockConflict = options.lockConflict ?? false
    this.lockConflictOwner = options.lockConflictOwner ?? null
  }

  /** Runtime configuration port. */
  readonly config: RuntimeConfigPort = {
    resolve: (raw: unknown): Promise<DshRuntimeConfig> => {
      this.calls.push('config.resolve')
      if (raw === undefined || raw === null) return Promise.resolve(this.runtimeConfig)
      return Promise.resolve().then(() => dshRuntimeConfigSchema.parse(raw))
    },
  }

  /** Business configuration port. */
  readonly businessConfig: BusinessConfigPort = {
    loadAndValidate: (): Promise<BusinessConfig> => {
      this.calls.push('businessConfig.loadAndValidate')
      return Promise.resolve(makeTestBusinessConfig())
    },
  }

  /** Directory lock port. */
  readonly lock: DirectoryLockPort = {
    acquire: (): Promise<void> => {
      this.calls.push('lock.acquire')
      if (this.lockConflict) {
        return Promise.reject(new RiskMonitorLockConflictError('/tmp/risk-monitor-test/data/.risk-monitor.lock', this.lockConflictOwner))
      }
      this.lockAcquired = true
      return Promise.resolve()
    },
    release: (): Promise<void> => {
      this.calls.push('lock.release')
      this.lockAcquired = false
      return Promise.resolve()
    },
  }

  /** Storage port. */
  readonly storage: StoragePort = {
    openAndMigrate: (): Promise<void> => {
      this.calls.push('storage.openAndMigrate')
      return Promise.resolve()
    },
    restore: (): Promise<RecoverySummary> => {
      this.calls.push('storage.restore')
      return Promise.resolve(this.recovery)
    },
    rebuildIndexes: (): Promise<void> => {
      this.calls.push('storage.rebuildIndexes')
      return Promise.resolve()
    },
    coordinateRecovery: (): Promise<void> => {
      this.calls.push('storage.coordinateRecovery')
      return Promise.resolve()
    },
    flushOutbox: (): Promise<void> => {
      this.calls.push('storage.flushOutbox')
      return Promise.resolve()
    },
    close: (): Promise<void> => {
      this.calls.push('storage.close')
      return Promise.resolve()
    },
  }

  /** Scheduler port. */
  readonly scheduler: SchedulerPort = {
    start: (): Promise<void> => {
      this.calls.push('scheduler.start')
      return Promise.resolve()
    },
    stopAcceptingSchedules: (): Promise<void> => {
      this.calls.push('scheduler.stopAcceptingSchedules')
      return Promise.resolve()
    },
    stopClaimingTasks: (): Promise<void> => {
      this.calls.push('scheduler.stopClaimingTasks')
      return Promise.resolve()
    },
    drainInFlightOrReleaseLeases: (): Promise<void> => {
      this.calls.push('scheduler.drainInFlightOrReleaseLeases')
      return Promise.resolve()
    },
  }

  /** Tool registrar port. */
  readonly tools: ToolRegistrarPort = {
    registerAll: (): Promise<void> => {
      this.calls.push('tools.registerAll')
      return Promise.resolve()
    },
    unregisterAll: (): Promise<void> => {
      this.calls.push('tools.unregisterAll')
      return Promise.resolve()
    },
  }

  /** Administrator watcher port. */
  readonly admin: AdminWatcherPort = {
    start: (): Promise<void> => {
      this.calls.push('admin.start')
      return Promise.resolve()
    },
    stop: (): Promise<void> => {
      this.calls.push('admin.stop')
      return Promise.resolve()
    },
  }

  /** Whether the lock is currently held by this double. */
  get isLockHeld(): boolean {
    return this.lockAcquired
  }
}
