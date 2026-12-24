/** Runtime wiring of the Host plugin around explicit lifecycle ports. */
import { join } from 'node:path'
import type { Context } from '@deepseek-ai/cordis'
import { errorMessage, HarnessError } from '@deepseek-ai/dsh-error'
import type { ConfigSnapshot, DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  AdminCommandService,
  ApplicationLogQueryService,
  AttackEventService,
  CalculateMetricsUseCase,
  CollectApplicationLogsUseCase,
  ConfigService,
  CredentialAdapter,
  InMemoryConfigSnapshotContentPort,
  RetentionService,
  InMemoryConfigStore,
  InspectionCycleCatchUpService,
  InspectionScheduler,
  LifecycleOrchestrator,
  PersistenceTransactionCoordinator,
  ProposalService,
  ProposalExpiryScheduler,
  QueryApplicationLogsUseCase,
  RiskQueryService,
  QueryTaskStatusService,
  QueryTaskStatusUseCase,
  RiskMonitorConfigError,
  RiskLifecycleService,
  ToolService,
  type AdminProposalReviewHandler,
  type AdminRiskLifecycleHandler,
  type AdminWatcherPort,
  type AuditPort,
  type BusinessConfigPort,
  type ClockPort,
  type ConfigSnapshotContentPort,
  type ConfigStorePort,
  type CredentialProviderPort,
  type DirectoryLockPort,
  type IdGeneratorPort,
  type LifecycleState,
  type LifecycleStep,
  type LateDataAlertSink,
  type LoggerPort,
  type MySqlSourceClientFactory,
  type PersistencePort,
  type PiiVaultPort,
  type RetentionPort,
  type ReadinessPort,
  type RuntimeConfigPort,
  type SchedulerPort,
  type SchedulerTimers,
  type SshSourceClientFactory,
  type StoragePort,
  type ToolRegistrarPort,
  type ToolUseCasePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  AdminCommandAdapter,
  FileConfigSnapshotContentAdapter,
  DeterministicSchedulerAdapter,
  DirectoryLockAdapter,
  EvidenceArchiveAdapter,
  MySql2SourceClientFactory,
  PiiVaultAdapter,
  SqliteAuditAdapter,
  SqlitePersistenceAdapter,
  RandomIdGeneratorAdapter,
  RuntimeConfigAdapter,
  Ssh2SourceClientFactory,
  StructuredJsonlLoggerAdapter,
  SystemClockAdapter,
  UnavailableToolUseCaseAdapter,
  YamlBusinessConfigAdapter,
  type AdminAclPort,
  type AdminIdentityPort,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { CordisLoggerAdapter } from './logger.ts'
import { createCredentialProviderResolver } from './credentials.ts'
import { ReadinessGate } from './readiness.ts'
import { createRiskMonitorToolDefinitions } from './tool-definitions.ts'
import { ToolRegistrar } from './tool-registrar.ts'

/** Ports that a later ticket or a test may inject instead of the P1 defaults. */
export interface RiskMonitorRuntimeOverrides {
  /** Runtime configuration adapter. */
  readonly config?: RuntimeConfigPort
  /** Business configuration adapter. */
  readonly businessConfig?: BusinessConfigPort
  /** Single-instance directory lock. */
  readonly lock?: DirectoryLockPort
  /** SQLite storage adapter. */
  readonly storage?: StoragePort
  /** Authoritative persistence adapter exposed through the runtime handle. */
  readonly persistence?: PersistencePort
  /** Deterministic scheduler adapter. */
  readonly scheduler?: SchedulerPort
  /** Timer implementation injected into the default inspection scheduler. */
  readonly schedulerTimers?: SchedulerTimers
  /** Administrator watcher adapter. */
  readonly admin?: AdminWatcherPort
  /** Tool registrar; defaults to ctx.tools through ToolRegistrar. */
  readonly tools?: ToolRegistrarPort
  /** Audit sink. */
  readonly audit?: AuditPort
  /** Clock source. */
  readonly clock?: ClockPort
  /** Identifier source. */
  readonly idGenerator?: IdGeneratorPort
  /** Structured logger. */
  readonly logger?: LoggerPort
  /** PII redaction and vault adapter. */
  readonly vault?: PiiVaultPort
  /** Retention enforcement port. */
  readonly retention?: RetentionPort
  /** Business tool use cases. */
  readonly toolUseCases?: ToolUseCasePort
  /** Readiness gate. */
  readonly readiness?: ReadinessPort
  /** Credential provider override; null simulates an unavailable credentials service. */
  readonly credentialProvider?: CredentialProviderPort | null
  /** Administrator directory ACL validation override; defaults to the platform ACL adapter. */
  readonly adminAcl?: AdminAclPort
  /** OS identity override for OS_ACL administrator commands; defaults to the current OS account. */
  readonly adminIdentity?: AdminIdentityPort
  /** Administrator command polling cadence override in milliseconds; defaults to ADMIN_POLL_INTERVAL_MS. */
  readonly adminPollIntervalMs?: number
  /** MySQL source client factory override for application log collection and query. */
  readonly mysqlClientFactory?: MySqlSourceClientFactory
  /** SSH source client factory override for application log queries. */
  readonly sshClientFactory?: SshSourceClientFactory
}

/** Runtime construction options. */
export interface RiskMonitorRuntimeOptions {
  /** Optional observer invoked for every lifecycle step. */
  readonly onStep?: (step: LifecycleStep) => void
}

/** Live Host plugin runtime with its readiness gate and tool invocation service. */
export class RiskMonitorRuntime {
  /** Readiness gate consulted by every business tool invocation. */
  readonly readiness: ReadinessPort
  /** Tool invocation service enforcing readiness, validation, and audit. */
  readonly toolService: ToolService
  /** Lifecycle orchestrator driving ordered startup and shutdown. */
  readonly orchestrator: LifecycleOrchestrator
  /** Configuration service owning snapshots, reload, rollback, and work bindings. */
  readonly configService: ConfigService
  /** Administrator command handler for configuration, catch-up, risk-lifecycle, and proposal-review operations. */
  readonly adminCommands: AdminCommandService
  /** Credential adapter used for reference validation, resolution, and rotation audit. */
  readonly credentialAdapter: CredentialAdapter
  /** PII vault used for redaction, hashing, masking, and tokenization. */
  readonly vault: PiiVaultPort | null
  /** Retention enforcement port for Evidence archive/deletion and PII token purge. */
  readonly retention: RetentionPort | null
  /** Deterministic scheduler driving inspection-cycle creation. */
  readonly scheduler: SchedulerPort
  /** Application-layer handler for explicit CYCLE_CATCHUP requests, when wired. */
  readonly cycleCatchUp: InspectionCycleCatchUpService | null
  /** Default inspection scheduler when the runtime was not given a scheduler override. */
  readonly inspectionScheduler: InspectionScheduler | null
  private readonly persistenceHandle: { current: PersistencePort | null }
  private readonly credentialUpdateDisposer: (() => void) | null
  private credentialUpdatesDisposed = false

  /**
   * Create a runtime from constructed parts.
   * @param readiness - readiness gate.
   * @param toolService - tool invocation service.
   * @param orchestrator - lifecycle orchestrator.
   * @param persistenceHandle - mutable holder for the lazily constructed persistence adapter.
   * @param configService - configuration service bound to the runtime.
   * @param adminCommands - administrator command handler bound to the runtime.
   * @param credentialAdapter - credential adapter bound to the runtime.
   * @param credentialUpdateDisposer - disposer for the reference-updated subscription.
   * @param vault - PII vault used for redaction and retention purge.
   * @param retention - retention enforcement port.
   * @param scheduler - scheduler port used by the lifecycle orchestrator.
   * @param cycleCatchUp - catch-up service used by the administrator handler.
   * @param inspectionScheduler - default scheduler instance, or null when overridden.
   */
  constructor(
    readiness: ReadinessPort,
    toolService: ToolService,
    orchestrator: LifecycleOrchestrator,
    persistenceHandle: { current: PersistencePort | null } = { current: null },
    configService: ConfigService,
    adminCommands: AdminCommandService,
    credentialAdapter: CredentialAdapter,
    credentialUpdateDisposer: (() => void) | null = null,
    vault: PiiVaultPort | null = null,
    retention: RetentionPort | null = null,
    scheduler: SchedulerPort = new DeterministicSchedulerAdapter(),
    cycleCatchUp: InspectionCycleCatchUpService | null = null,
    inspectionScheduler: InspectionScheduler | null = null,
  ) {
    this.readiness = readiness
    this.toolService = toolService
    this.orchestrator = orchestrator
    this.persistenceHandle = persistenceHandle
    this.configService = configService
    this.adminCommands = adminCommands
    this.credentialAdapter = credentialAdapter
    this.credentialUpdateDisposer = credentialUpdateDisposer
    this.vault = vault
    this.retention = retention
    this.scheduler = scheduler
    this.cycleCatchUp = cycleCatchUp
    this.inspectionScheduler = inspectionScheduler
  }

  /** Current lifecycle state. */
  get state(): LifecycleState {
    return this.orchestrator.state
  }

  /** Resolved runtime configuration after configuration validation. */
  get config(): DshRuntimeConfig | null {
    return this.orchestrator.config
  }

  /** Authoritative persistence adapter after storage initialization, if available. */
  get persistence(): PersistencePort | null {
    return this.persistenceHandle.current
  }

  /** Transaction coordinator bound to the live persistence adapter, if available. */
  get transactions(): PersistenceTransactionCoordinator | null {
    const persistence = this.persistence
    return persistence === null ? null : new PersistenceTransactionCoordinator(persistence)
  }

  /**
   * Read the currently active configuration snapshot.
   * @returns the active configuration snapshot, or null before activation.
   */
  async getActiveSnapshot(): Promise<ConfigSnapshot | null> {
    return this.configService.getActiveSnapshot()
  }

  /**
   * Start the runtime in contract order.
   * @param rawConfig - raw Host plugin configuration.
   * @returns completion when the plugin is ready or disabled.
   */
  async start(rawConfig: unknown): Promise<void> {
    await this.orchestrator.start(rawConfig)
  }

  /**
   * Stop the runtime in contract order. Idempotent.
   * @returns completion when shutdown steps finish.
   */
  async stop(): Promise<void> {
    try {
      await this.orchestrator.stop()
    } finally {
      if (!this.credentialUpdatesDisposed) {
        this.credentialUpdatesDisposed = true
        this.credentialUpdateDisposer?.()
      }
    }
  }
}

/**
 * Construct a Host runtime with P1 adapters or injected overrides.
 * @param ctx - plugin context providing Cordis logger and tools.
 * @param overrides - optional port replacements for tests or later tickets.
 * @param options - optional lifecycle observer.
 * @returns a runtime ready to start.
 */
export function createRiskMonitorRuntime(
  ctx: Context,
  overrides: RiskMonitorRuntimeOverrides = {},
  options: RiskMonitorRuntimeOptions = {},
): RiskMonitorRuntime {
  let resolvedConfig: DshRuntimeConfig | null = null
  const requireConfig = (): DshRuntimeConfig => {
    if (resolvedConfig === null) {
      throw new RiskMonitorConfigError(['Runtime configuration is not resolved'])
    }
    return resolvedConfig
  }

  const clock: ClockPort = overrides.clock ?? new SystemClockAdapter()
  const idGenerator: IdGeneratorPort = overrides.idGenerator ?? new RandomIdGeneratorAdapter()
  let configService: ConfigService | null = null
  const persistenceHandle: { current: PersistencePort | null } = { current: overrides.persistence ?? null }
  const queryTaskStatus = new QueryTaskStatusService({ getStore: () => persistenceHandle.current })
  const vault: PiiVaultPort = overrides.vault ?? new PiiVaultAdapter({
    dataDir: () => requireConfig().dataDir,
    config: () => configService?.getActiveBusinessConfig() ?? null,
    clock,
  })
  const baseLogger = new CordisLoggerAdapter(ctx, () => resolvedConfig?.logLevel ?? 'INFO')
  const logger: LoggerPort = overrides.logger ?? new StructuredJsonlLoggerAdapter({
    filePath: () => resolvedConfig === null ? null : join(resolvedConfig.dataDir, 'logs', 'risk-monitor.jsonl'),
    level: () => resolvedConfig?.logLevel ?? 'INFO',
    rotation: () => resolvedConfig?.logging ?? null,
    redactor: () => vault,
    mirror: baseLogger,
  })
  const readiness: ReadinessPort = overrides.readiness ?? new ReadinessGate()
  const audit: AuditPort = overrides.audit ?? new SqliteAuditAdapter({
    persistence: () => persistenceHandle.current,
    logger,
  })
  const defaultCredentialResolver = createCredentialProviderResolver(ctx)
  const credentialProviderOverride = overrides.credentialProvider
  const credentialAdapter = new CredentialAdapter({
    provider: () => credentialProviderOverride === undefined ? defaultCredentialResolver() : credentialProviderOverride,
    audit,
    clock,
    idGenerator,
    logger,
    configSnapshotIdProvider: () => configService?.getActiveSnapshotId() ?? null,
  })
  const configPort: RuntimeConfigPort = {
    async resolve(raw: unknown): Promise<DshRuntimeConfig> {
      const adapter = overrides.config ?? new RuntimeConfigAdapter()
      const resolved = await adapter.resolve(raw)
      resolvedConfig = resolved
      return resolved
    },
  }

  let lockAdapter: DirectoryLockPort | null = overrides.lock ?? null
  const instanceId = idGenerator.nextId('instance')
  const lockPort: DirectoryLockPort = {
    async acquire() {
      if (lockAdapter === null) {
        lockAdapter = new DirectoryLockAdapter(requireConfig().dataDir, instanceId)
      }
      await lockAdapter.acquire()
    },
    async release() {
      if (lockAdapter === null) return
      await lockAdapter.release()
    },
  }

  let storageAdapter: StoragePort | null = overrides.storage ?? overrides.persistence ?? null
  if (persistenceHandle.current === null && storageAdapter instanceof SqlitePersistenceAdapter) {
    persistenceHandle.current = storageAdapter
  }
  const memoryStore = new InMemoryConfigStore()
  const resolveStore = (): ConfigStorePort => {
    const current = persistenceHandle.current
    return current instanceof SqlitePersistenceAdapter ? current : memoryStore
  }
  const dynamicStore: ConfigStorePort = {
    listConfigSnapshots: () => resolveStore().listConfigSnapshots(),
    getConfigSnapshot: configSnapshotId => resolveStore().getConfigSnapshot(configSnapshotId),
    getConfigSnapshotByVersion: version => resolveStore().getConfigSnapshotByVersion(version),
    getActiveConfigSnapshot: () => resolveStore().getActiveConfigSnapshot(),
    commitConfigSnapshot: commit => resolveStore().commitConfigSnapshot(commit),
    recordConfigAudit: record => resolveStore().recordConfigAudit(record),
    findAuditRefByRequestId: requestId => resolveStore().findAuditRefByRequestId(requestId),
    findAuditRefByRequestIdPrefix: async prefix => (await resolveStore().findAuditRefByRequestIdPrefix?.(prefix)) ?? null,
    getAdminCommand: commandId => resolveStore().getAdminCommand(commandId),
    getAdminNonce: (operator, nonce) => resolveStore().getAdminNonce(operator, nonce),
    saveAdminCommand: command => resolveStore().saveAdminCommand(command),
    recordRejectedAdminCommand: (command, audit) => resolveStore().recordRejectedAdminCommand(command, audit),
    recoverAdminCommand: (update, audit) => resolveStore().recoverAdminCommand(update, audit),
    claimAdminCommand: (command, nonce) => resolveStore().claimAdminCommand(command, nonce),
    finalizeAdminCommand: update => resolveStore().finalizeAdminCommand(update),
    getInspectionCycleByIdempotencyKey: hash => resolveStore().getInspectionCycleByIdempotencyKey(hash),
    createInspectionCycleIfAbsent: cycle => resolveStore().createInspectionCycleIfAbsent(cycle),
    listAdminCommands: () => resolveStore().listAdminCommands(),
    getInspectionCycle: cycleId => resolveStore().getInspectionCycle(cycleId),
    listInspectionCyclesBySchedule: scheduleId => resolveStore().listInspectionCyclesBySchedule(scheduleId),
    updateInspectionCycle: cycle => resolveStore().updateInspectionCycle(cycle),
  }
  const memoryContent = new InMemoryConfigSnapshotContentPort()
  let fileContent: FileConfigSnapshotContentAdapter | null = null
  const usesFileContent = (): boolean => persistenceHandle.current instanceof SqlitePersistenceAdapter
    || (overrides.storage === undefined && overrides.persistence === undefined)
  const resolveContent = (): ConfigSnapshotContentPort => {
    if (!usesFileContent()) return memoryContent
    if (fileContent === null) fileContent = new FileConfigSnapshotContentAdapter(requireConfig().dataDir)
    return fileContent
  }
  const dynamicContent: ConfigSnapshotContentPort = {
    write: (configSnapshotId, config) => resolveContent().write(configSnapshotId, config),
    read: configSnapshotId => resolveContent().read(configSnapshotId),
  }
  const loader: BusinessConfigPort = overrides.businessConfig ?? {
    async loadAndValidate() {
      return new YamlBusinessConfigAdapter(requireConfig().businessConfigPath).loadAndValidate()
    },
  }
  const service = new ConfigService({
    loader,
    content: dynamicContent,
    runtimeConfig: () => resolvedConfig,
    store: dynamicStore,
    audit,
    clock,
    idGenerator,
    logger,
    credentialReferences: credentialAdapter,
  })
  configService = service
  const disposeCredentialUpdates = ctx.on('credentials/reference-updated', (ref) => {
    void credentialAdapter.handleReferenceUpdated(ref).catch((error: unknown) => {
      logger.error('risk-monitor credential rotation audit failed', {
        credentialRef: ref,
        error: errorMessage(error),
      })
    })
  })
  const businessConfigPort: BusinessConfigPort = {
    loadAndValidate: () => service.loadAndValidate(),
  }
  const mysqlClientFactory: MySqlSourceClientFactory = overrides.mysqlClientFactory
    ?? new MySql2SourceClientFactory({ resolveProfile: () => undefined })
  const sshClientFactory: SshSourceClientFactory = overrides.sshClientFactory ?? new Ssh2SourceClientFactory()
  const collectLogsUseCase = new CollectApplicationLogsUseCase({
    getPersistence: () => persistenceHandle.current,
    loadConfig: () => businessConfigPort.loadAndValidate(),
    getConfigSnapshotId: () => configService.getActiveSnapshotId() ?? null,
    clock,
    idGenerator,
    fallback: new UnavailableToolUseCaseAdapter(),
  })
  const queryLogsUseCase = new QueryApplicationLogsUseCase({
    getService: () => {
      const persistence = persistenceHandle.current
      if (persistence === null) return null
      return new ApplicationLogQueryService({
        persistence,
        businessConfig: businessConfigPort,
        credentials: credentialAdapter,
        mysqlClientFactory,
        sshClientFactory,
        clock,
        idGenerator,
        logger,
      })
    },
    fallback: collectLogsUseCase,
  })
  const metricAlertSink: LateDataAlertSink = {
    alert: (alert) => {
      logger.warn('risk-monitor late data alert', { ...alert })
    },
  }
  let adminRiskServices: {
    persistence: PersistencePort
    lifecycle: RiskLifecycleService
    proposals: ProposalService
  } | null = null
  const resolveAdminRiskServices = () => {
    const persistence = persistenceHandle.current
    if (persistence === null) {
      throw new HarnessError('Risk-monitor persistence is not open for administrator risk commands', 'PERSISTENCE_ERROR')
    }
    if (adminRiskServices?.persistence !== persistence) {
      const transactions = new PersistenceTransactionCoordinator(persistence)
      const proposals = new ProposalService({
        persistence: transactions,
        clock,
        idGenerator,
        audit,
        config: service,
        logger,
      })
      const attackEvents = new AttackEventService({
        persistence: transactions,
        clock,
        idGenerator,
        audit,
        logger,
      })
      const lifecycle = new RiskLifecycleService({
        persistence: transactions,
        clock,
        idGenerator,
        audit,
        config: service,
        proposals,
        attackEvents,
        logger,
      })
      adminRiskServices = { persistence, lifecycle, proposals }
    }
    return adminRiskServices
  }
  const queryTaskStatusUseCase = new QueryTaskStatusUseCase(queryTaskStatus, {
    async execute(context) {
      if (context.toolName === 'manage_action_proposals') {
        const result = await resolveAdminRiskServices().proposals.manageProposalTool(context.input, {
          actorType: 'AGENT',
          actorId: context.sessionId,
        })
        return {
          output: { ...result.output },
          objectRefs: [{ type: 'Proposal', id: result.output.proposalId, version: result.output.version }],
          idempotencyKeyHash: result.idempotencyKeyHash,
          reused: result.reused,
        }
      }
      if (context.toolName !== 'query_risks') return queryLogsUseCase.execute(context)
      const persistence = persistenceHandle.current
      if (persistence === null) {
        throw new HarnessError('Risk-monitor persistence is not open for risk queries', 'PERSISTENCE_ERROR')
      }
      const service = new RiskQueryService({
        persistence,
        businessConfig: businessConfigPort,
        clock,
        idGenerator,
        logger,
      })
      const output = await service.query(context.input, {
        sessionId: context.sessionId,
        requestId: context.requestId,
        traceId: context.requestId,
      })
      return { output: { ...output } }
    },
  })
  const useCases: ToolUseCasePort = overrides.toolUseCases
    ?? new CalculateMetricsUseCase({
      getPersistence: () => persistenceHandle.current,
      loadConfig: () => businessConfigPort.loadAndValidate(),
      getConfigSnapshotId: () => configService.getActiveSnapshotId() ?? null,
      clock,
      fallback: queryTaskStatusUseCase,
      alertSink: metricAlertSink,
    })
  const toolService = new ToolService({
    readiness,
    useCases,
    audit,
    clock,
    idGenerator,
    logger,
    configSnapshotIdProvider: () => configService.getActiveSnapshotId() ?? null,
    redactor: vault,
  })
  const cycleCatchUp = new InspectionCycleCatchUpService({
    configService: service,
    store: dynamicStore,
    clock,
    idGenerator,
  })
  const riskLifecycleHandler: AdminRiskLifecycleHandler = {
    closeRiskCycle: input => resolveAdminRiskServices().lifecycle.closeRiskCycle(input),
    reopenRiskCycle: input => resolveAdminRiskServices().lifecycle.reopenRiskCycle(input),
    observeRiskEvent: input => resolveAdminRiskServices().lifecycle.observeRiskEvent(input),
    resolveUnknown: input => resolveAdminRiskServices().lifecycle.resolveUnknown(input),
  }
  const proposalReviewHandler: AdminProposalReviewHandler = {
    recordReview: (input, actor) => resolveAdminRiskServices().proposals.recordReview(input, actor),
  }
  const proposalExpiry = new ProposalExpiryScheduler({
    configService: service,
    proposals: () => resolveAdminRiskServices().proposals,
    logger,
    ...(overrides.schedulerTimers === undefined ? {} : { timers: overrides.schedulerTimers }),
  })
  const adminCommands = new AdminCommandService({
    configService: service,
    store: dynamicStore,
    audit,
    clock,
    idGenerator,
    logger,
    runtimeConfig: () => resolvedConfig,
    persistence: () => persistenceHandle.current,
    cycleCatchUp,
    riskLifecycle: riskLifecycleHandler,
    proposalReviews: proposalReviewHandler,
  })
  const retention: RetentionPort = overrides.retention ?? new RetentionService({
    persistence: {
      listEvidenceOlderThan: async (cutoff, limit) => {
        const current = persistenceHandle.current
        if (current === null) throw new RiskMonitorConfigError(['Storage was not opened before retention'])
        return current.listEvidenceOlderThan(cutoff, limit)
      },
      deleteEvidenceWithAudit: async (evidenceId, version, auditRecord) => {
        const current = persistenceHandle.current
        if (current === null) throw new RiskMonitorConfigError(['Storage was not opened before retention'])
        return current.deleteEvidenceWithAudit(evidenceId, version, auditRecord)
      },
    },
    audit,
    clock,
    idGenerator,
    logger,
    archive: new EvidenceArchiveAdapter({ dataDir: () => requireConfig().dataDir }),
    businessConfig: () => service.getActiveBusinessConfig(),
    vault,
  })
  const storagePort: StoragePort = {
    async openAndMigrate() {
      if (storageAdapter === null) {
        const adapter = new SqlitePersistenceAdapter(requireConfig().sqlitePath, () => clock.now())
        storageAdapter = adapter
        persistenceHandle.current = adapter
      }
      await storageAdapter.openAndMigrate()
      await service.activateInitialSnapshot()
    },
    async restore() {
      if (storageAdapter === null) {
        throw new RiskMonitorConfigError(['Storage was not opened before restore'])
      }
      return storageAdapter.restore()
    },
    async rebuildIndexes() {
      if (storageAdapter === null) {
        throw new RiskMonitorConfigError(['Storage was not opened before index rebuild'])
      }
      await storageAdapter.rebuildIndexes()
    },
    async coordinateRecovery(summary) {
      if (storageAdapter === null) {
        throw new RiskMonitorConfigError(['Storage was not opened before recovery coordination'])
      }
      await storageAdapter.coordinateRecovery(summary)
    },
    async flushOutbox() {
      if (storageAdapter === null) return
      await storageAdapter.flushOutbox()
    },
    async close() {
      if (storageAdapter === null) return
      await storageAdapter.close()
    },
  }

  let defaultScheduler: InspectionScheduler | null = null
  if (overrides.scheduler === undefined) {
    const timers = overrides.schedulerTimers
    defaultScheduler = new InspectionScheduler({
      configService: service,
      store: dynamicStore,
      clock,
      idGenerator,
      logger,
      ...(timers === undefined ? {} : { timers }),
    })
  }
  const baseScheduler: SchedulerPort = overrides.scheduler ?? defaultScheduler ?? new DeterministicSchedulerAdapter()
  const schedulerEnabled = (): boolean => resolvedConfig?.scheduler.enabled !== false
  const scheduler: SchedulerPort = {
    async start() {
      if (!schedulerEnabled()) return
      await baseScheduler.start()
      await proposalExpiry.start()
    },
    stopAcceptingSchedules() {
      void proposalExpiry.stop()
      return schedulerEnabled() ? baseScheduler.stopAcceptingSchedules() : Promise.resolve()
    },
    stopClaimingTasks() {
      return schedulerEnabled() ? baseScheduler.stopClaimingTasks() : Promise.resolve()
    },
    drainInFlightOrReleaseLeases() {
      const expiryStop = proposalExpiry.stop()
      const baseStop = schedulerEnabled() ? baseScheduler.drainInFlightOrReleaseLeases() : Promise.resolve()
      return Promise.all([expiryStop, baseStop]).then(() => undefined)
    },
  }
  const admin: AdminWatcherPort = overrides.admin ?? new AdminCommandAdapter({
    adminCommands,
    store: dynamicStore,
    verifier: credentialAdapter,
    audit,
    clock,
    idGenerator,
    logger,
    runtimeConfig: () => resolvedConfig,
    ...(overrides.adminAcl === undefined ? {} : { acl: overrides.adminAcl }),
    ...(overrides.adminIdentity === undefined ? {} : { identity: overrides.adminIdentity }),
    ...(overrides.adminPollIntervalMs === undefined ? {} : { pollIntervalMs: overrides.adminPollIntervalMs }),
  })

  let toolRegistrar: ToolRegistrarPort | null = overrides.tools ?? null
  const toolsPort: ToolRegistrarPort = {
    async registerAll() {
      if (toolRegistrar === null) {
        const definitions = createRiskMonitorToolDefinitions(toolService)
        toolRegistrar = new ToolRegistrar(ctx.tools, definitions, logger)
      }
      await toolRegistrar.registerAll()
    },
    async unregisterAll() {
      if (toolRegistrar === null) return
      await toolRegistrar.unregisterAll()
    },
  }

  const orchestrator = new LifecycleOrchestrator({
    config: configPort,
    businessConfig: businessConfigPort,
    lock: lockPort,
    storage: storagePort,
    scheduler,
    tools: toolsPort,
    admin,
    readiness,
    audit,
    clock,
    logger,
    idGenerator,
  }, options.onStep === undefined ? {} : { onStep: options.onStep })

  return new RiskMonitorRuntime(
    readiness,
    toolService,
    orchestrator,
    persistenceHandle,
    service,
    adminCommands,
    credentialAdapter,
    disposeCredentialUpdates,
    vault,
    retention,
    scheduler,
    cycleCatchUp,
    defaultScheduler,
  )
}

/**
 * Log a shutdown failure at error level.
 * @param ctx - plugin context used for logging.
 * @param error - failure raised while stopping the runtime.
 */
export function logShutdownFailure(ctx: Context, error: unknown): void {
  ctx.logger.error('risk-monitor shutdown failed', { error: errorMessage(error) })
}
