/** Runtime wiring of the Host plugin around explicit lifecycle ports. */
import type { Context } from '@deepseek-ai/cordis'
import { errorMessage } from '@deepseek-ai/dsh-error'
import type { DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  LifecycleOrchestrator,
  PersistenceTransactionCoordinator,
  QueryTaskStatusService,
  QueryTaskStatusUseCase,
  RiskMonitorConfigError,
  ToolService,
  type AdminWatcherPort,
  type AuditPort,
  type BusinessConfigPort,
  type ClockPort,
  type DirectoryLockPort,
  type IdGeneratorPort,
  type LifecycleState,
  type LifecycleStep,
  type LoggerPort,
  type PersistencePort,
  type ReadinessPort,
  type RuntimeConfigPort,
  type SchedulerPort,
  type StoragePort,
  type ToolRegistrarPort,
  type ToolUseCasePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  DeterministicSchedulerAdapter,
  DirectoryLockAdapter,
  LoggingAuditAdapter,
  NoopAdminWatcherAdapter,
  SqlitePersistenceAdapter,
  RandomIdGeneratorAdapter,
  RuntimeConfigAdapter,
  SystemClockAdapter,
  UnavailableToolUseCaseAdapter,
  YamlBusinessConfigAdapter,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { CordisLoggerAdapter } from './logger.ts'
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
  /** Business tool use cases. */
  readonly toolUseCases?: ToolUseCasePort
  /** Readiness gate. */
  readonly readiness?: ReadinessPort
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
  private readonly persistenceHandle: { current: PersistencePort | null }

  /**
   * Create a runtime from constructed parts.
   * @param readiness - readiness gate.
   * @param toolService - tool invocation service.
   * @param orchestrator - lifecycle orchestrator.
   * @param persistenceHandle - mutable holder for the lazily constructed persistence adapter.
   */
  constructor(
    readiness: ReadinessPort,
    toolService: ToolService,
    orchestrator: LifecycleOrchestrator,
    persistenceHandle: { current: PersistencePort | null } = { current: null },
  ) {
    this.readiness = readiness
    this.toolService = toolService
    this.orchestrator = orchestrator
    this.persistenceHandle = persistenceHandle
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
    await this.orchestrator.stop()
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
  const logger: LoggerPort = overrides.logger
    ?? new CordisLoggerAdapter(ctx, () => resolvedConfig?.logLevel ?? 'INFO')
  const readiness: ReadinessPort = overrides.readiness ?? new ReadinessGate()
  const audit: AuditPort = overrides.audit ?? new LoggingAuditAdapter(logger)
  let storageAdapter: StoragePort | null = overrides.storage ?? overrides.persistence ?? null
  const persistenceHandle: { current: PersistencePort | null } = {
    current: overrides.persistence ?? (storageAdapter instanceof SqlitePersistenceAdapter ? storageAdapter : null),
  }
  const queryTaskStatus = new QueryTaskStatusService({ getStore: () => persistenceHandle.current })
  const useCases: ToolUseCasePort = overrides.toolUseCases
    ?? new QueryTaskStatusUseCase(queryTaskStatus, new UnavailableToolUseCaseAdapter())
  const toolService = new ToolService({ readiness, useCases, audit, clock, idGenerator, logger })

  const configPort: RuntimeConfigPort = {
    async resolve(raw: unknown): Promise<DshRuntimeConfig> {
      const adapter = overrides.config ?? new RuntimeConfigAdapter()
      const resolved = await adapter.resolve(raw)
      resolvedConfig = resolved
      return resolved
    },
  }

  let businessConfigAdapter: BusinessConfigPort | null = overrides.businessConfig ?? null
  const businessConfigPort: BusinessConfigPort = {
    async loadAndValidate() {
      if (businessConfigAdapter === null) {
        businessConfigAdapter = new YamlBusinessConfigAdapter(requireConfig().businessConfigPath)
      }
      return businessConfigAdapter.loadAndValidate()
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

  const storagePort: StoragePort = {
    async openAndMigrate() {
      if (storageAdapter === null) {
        const adapter = new SqlitePersistenceAdapter(requireConfig().sqlitePath, () => clock.now())
        storageAdapter = adapter
        persistenceHandle.current = adapter
      }
      await storageAdapter.openAndMigrate()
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

  const baseScheduler: SchedulerPort = overrides.scheduler ?? new DeterministicSchedulerAdapter()
  const schedulerEnabled = (): boolean => resolvedConfig?.scheduler.enabled !== false
  const scheduler: SchedulerPort = {
    start: () => schedulerEnabled() ? baseScheduler.start() : Promise.resolve(),
    stopAcceptingSchedules: () => schedulerEnabled() ? baseScheduler.stopAcceptingSchedules() : Promise.resolve(),
    stopClaimingTasks: () => schedulerEnabled() ? baseScheduler.stopClaimingTasks() : Promise.resolve(),
    drainInFlightOrReleaseLeases: () => schedulerEnabled() ? baseScheduler.drainInFlightOrReleaseLeases() : Promise.resolve(),
  }
  const admin: AdminWatcherPort = overrides.admin ?? new NoopAdminWatcherAdapter()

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

  return new RiskMonitorRuntime(readiness, toolService, orchestrator, persistenceHandle)
}

/**
 * Log a shutdown failure at error level.
 * @param ctx - plugin context used for logging.
 * @param error - failure raised while stopping the runtime.
 */
export function logShutdownFailure(ctx: Context, error: unknown): void {
  ctx.logger.error('risk-monitor shutdown failed', { error: errorMessage(error) })
}
