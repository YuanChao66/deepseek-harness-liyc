import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import type { DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import {
  RiskMonitorLifecycleError,
  RiskMonitorLockConflictError,
  type LifecycleFailure,
  type RiskMonitorLockConflictError as LockConflictType,
} from './errors.ts'
import type { LifecyclePorts, LifecycleStep, RecoverySummary } from './ports.ts'

/** Lifecycle states. */
export type LifecycleState = 'idle' | 'starting' | 'ready' | 'stopping' | 'stopped' | 'failed'

/** Options for lifecycle orchestration. */
export interface LifecycleOptions {
  /** Optional observer invoked for every lifecycle step in execution order. */
  readonly onStep?: (step: LifecycleStep) => void
}

/** Coordinates ordered startup, shutdown, and failure cleanup. */
export class LifecycleOrchestrator {
  private readonly ports: LifecyclePorts
  private readonly options: LifecycleOptions
  private stateValue: LifecycleState = 'idle'
  private resolvedConfig: DshRuntimeConfig | null = null
  private stopPromise: Promise<void> | null = null

  /**
   * Create a lifecycle orchestrator.
   * @param ports - lifecycle ports.
   * @param options - optional lifecycle observer.
   */
  constructor(ports: LifecyclePorts, options: LifecycleOptions = {}) {
    this.ports = ports
    this.options = options
  }

  /** Current lifecycle state. */
  get state(): LifecycleState {
    return this.stateValue
  }

  /** Resolved runtime configuration after startup succeeds. */
  get config(): DshRuntimeConfig | null {
    return this.resolvedConfig
  }

  /**
   * Start the plugin in the contract-defined order.
   * @param rawConfig - raw Host plugin configuration.
   * @returns completion when the plugin is ready.
   */
  async start(rawConfig: unknown): Promise<void> {
    if (this.stateValue !== 'idle') {
      throw new RiskMonitorLifecycleError(
        `Risk-monitor lifecycle cannot start from state ${this.stateValue}`,
        'RISK_MONITOR_LIFECYCLE_FAILED',
        'config.resolve',
      )
    }
    this.stateValue = 'starting'
    let currentStep: LifecycleStep = 'config.resolve'
    let lockAcquired = false
    let storageOpened = false
    let schedulerStarted = false
    let toolsRegistered = false
    let adminStarted = false

    try {
      currentStep = 'config.resolve'
      this.record(currentStep)
      this.resolvedConfig = await this.ports.config.resolve(rawConfig)
      if (!this.resolvedConfig.enabled) {
        this.stateValue = 'stopped'
        return
      }

      currentStep = 'business-config.validate'
      this.record(currentStep)
      await this.ports.businessConfig.loadAndValidate()

      currentStep = 'lock.acquire'
      this.record(currentStep)
      try {
        await this.ports.lock.acquire()
        lockAcquired = true
      } catch (error) {
        if (error instanceof RiskMonitorLockConflictError) {
          await this.writeLockConflictAudit(error)
        }
        throw error
      }

      currentStep = 'storage.open-and-migrate'
      this.record(currentStep)
      await this.ports.storage.openAndMigrate()
      storageOpened = true

      currentStep = 'storage.restore'
      this.record(currentStep)
      const summary = await this.ports.storage.restore()
      this.logRecoverySummary(summary)

      currentStep = 'storage.rebuild-indexes'
      this.record(currentStep)
      await this.ports.storage.rebuildIndexes()

      currentStep = 'storage.coordinate-recovery'
      this.record(currentStep)
      await this.ports.storage.coordinateRecovery(summary)

      currentStep = 'scheduler.start'
      this.record(currentStep)
      await this.ports.scheduler.start()
      schedulerStarted = true

      currentStep = 'tools.register'
      this.record(currentStep)
      await this.ports.tools.registerAll()
      toolsRegistered = true

      currentStep = 'admin.start'
      this.record(currentStep)
      await this.ports.admin.start()
      adminStarted = true

      currentStep = 'readiness.mark-ready'
      this.record(currentStep)
      this.ports.readiness.markReady()
      this.stateValue = 'ready'
    } catch (error) {
      this.stateValue = 'failed'
      await this.cleanupAfterStartFailure({
        lockAcquired, storageOpened, schedulerStarted, toolsRegistered, adminStarted,
      })
      if (error instanceof HarnessError) throw error
      throw new RiskMonitorLifecycleError(
        `Risk-monitor startup failed at ${currentStep}: ${errorMessage(error)}`,
        'RISK_MONITOR_LIFECYCLE_FAILED',
        currentStep,
        [{ step: currentStep, message: errorMessage(error) }],
        { cause: error },
      )
    }
  }

  /**
   * Stop the plugin in the contract-defined order. Idempotent.
   * @returns completion when all shutdown steps have been attempted.
   */
  stop(): Promise<void> {
    if (this.stopPromise !== null) return this.stopPromise
    if (this.stateValue === 'idle' || this.stateValue === 'stopped' || this.stateValue === 'failed') return Promise.resolve()
    const promise = this.performStop()
    this.stopPromise = promise
    void promise.then(
      () => { if (this.stopPromise === promise) this.stopPromise = null },
      () => { if (this.stopPromise === promise) this.stopPromise = null },
    )
    return promise
  }

  private async performStop(): Promise<void> {
    this.stateValue = 'stopping'
    this.ports.readiness.markNotReady()
    const failures: LifecycleFailure[] = []

    const run = async (step: LifecycleStep, action: () => Promise<void>): Promise<void> => {
      this.record(step)
      try {
        await action()
      } catch (error) {
        const message = errorMessage(error)
        failures.push({ step, message })
        this.ports.logger.error('risk-monitor shutdown step failed', { step, error: message })
      }
    }

    await run('scheduler.stop-accepting', () => this.ports.scheduler.stopAcceptingSchedules())
    await run('scheduler.stop-claiming', () => this.ports.scheduler.stopClaimingTasks())
    await run('scheduler.drain-in-flight', () => this.ports.scheduler.drainInFlightOrReleaseLeases())
    await run('storage.flush-outbox', () => this.ports.storage.flushOutbox())
    await run('tools.unregister', () => this.ports.tools.unregisterAll())
    await run('admin.stop', () => this.ports.admin.stop())
    await run('storage.close', () => this.ports.storage.close())
    await run('lock.release', () => this.ports.lock.release())

    this.stateValue = 'stopped'
    if (failures.length > 0) {
      const first = failures[0]
      const step = first === undefined ? 'lock.release' : first.step
      throw new RiskMonitorLifecycleError(
        `Risk-monitor shutdown completed with ${failures.length} failure(s); first at ${step}`,
        'RISK_MONITOR_STOP_FAILED',
        step,
        failures,
      )
    }
  }

  private async cleanupAfterStartFailure(flags: {
    lockAcquired: boolean
    storageOpened: boolean
    schedulerStarted: boolean
    toolsRegistered: boolean
    adminStarted: boolean
  }): Promise<void> {
    this.ports.readiness.markNotReady()
    const safe = async (label: string, action: () => Promise<void>): Promise<void> => {
      try {
        await action()
      } catch (error) {
        this.ports.logger.warn('risk-monitor startup cleanup step failed', { label, error: errorMessage(error) })
      }
    }
    if (flags.adminStarted) await safe('admin.stop', () => this.ports.admin.stop())
    if (flags.toolsRegistered) await safe('tools.unregister', () => this.ports.tools.unregisterAll())
    if (flags.schedulerStarted) {
      await safe('scheduler.stop-accepting', () => this.ports.scheduler.stopAcceptingSchedules())
      await safe('scheduler.stop-claiming', () => this.ports.scheduler.stopClaimingTasks())
      await safe('scheduler.drain-in-flight', () => this.ports.scheduler.drainInFlightOrReleaseLeases())
    }
    if (flags.storageOpened) {
      await safe('storage.flush-outbox', () => this.ports.storage.flushOutbox())
      await safe('storage.close', () => this.ports.storage.close())
    }
    if (flags.lockAcquired) await safe('lock.release', () => this.ports.lock.release())
  }

  private record(step: LifecycleStep): void {
    this.options.onStep?.(step)
    this.ports.logger.debug('risk-monitor lifecycle step', { step })
  }

  private logRecoverySummary(summary: RecoverySummary): void {
    this.ports.logger.info('risk-monitor recovery completed', {
      pendingTaskIds: summary.pendingTaskIds,
      pendingOutboxIds: summary.pendingOutboxIds,
      pendingInboxIds: summary.pendingInboxIds,
      pendingCycleIds: summary.pendingCycleIds,
      expiredLeaseTaskIds: summary.expiredLeaseTaskIds,
    })
  }

  private async writeLockConflictAudit(error: LockConflictType): Promise<void> {
    const at = this.ports.clock.now()
    const id = this.ports.idGenerator.nextId('audit')
    try {
      const record = buildAuditRecord({
        auditId: id,
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-host',
        action: 'plugin.lock_conflict',
        objectRefs: [{ type: 'directory_lock', id: error.lockPath }],
        paramsHash: createHash('sha256').update(error.lockPath, 'utf8').digest('hex'),
        resultStatus: 'REJECTED',
        at,
        traceId: id,
        requestId: id,
        configSnapshotId: null,
      })
      await this.ports.audit.write(record)
    } catch (auditError) {
      this.ports.logger.error('risk-monitor lock-conflict audit failed', {
        lockPath: error.lockPath,
        error: errorMessage(auditError),
      })
    }
  }
}
