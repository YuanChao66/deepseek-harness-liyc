import { describe, expect, it } from 'vitest'
import {
  LIFECYCLE_START_STEPS,
  LIFECYCLE_STOP_STEPS,
  LifecycleOrchestrator,
  RiskMonitorLifecycleError,
  RiskMonitorLockConflictError,
  type AdminWatcherPort,
  type AuditPort,
  type BusinessConfigPort,
  type ClockPort,
  type DirectoryLockPort,
  type IdGeneratorPort,
  type LifecyclePorts,
  type LifecycleStep,
  type LoggerPort,
  type ReadinessPort,
  type RecoverySummary,
  type RuntimeConfigPort,
  type SchedulerPort,
  type StoragePort,
  type ToolRegistrarPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { AuditRecord, BusinessConfig, DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { dshRuntimeConfigSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'

const runtimeConfig: DshRuntimeConfig = dshRuntimeConfigSchema.parse({
  enabled: true,
  dataDir: '/tmp/risk-monitor-application-test/data',
  sqlitePath: '/tmp/risk-monitor-application-test/data/risk-monitor.sqlite',
  businessConfigPath: '/tmp/risk-monitor-application-test/business-config.yaml',
  scheduler: { enabled: true },
  admin: {
    authMode: 'OS_ACL',
    commandDir: '/tmp/risk-monitor-application-test/admin',
    acl: '/tmp/risk-monitor-application-test/admin-acl',
    allowedCommands: ['CONFIG_RELOAD'],
    signingKeyRef: null,
    clockSkewSeconds: 300,
    nonceTtlSeconds: 600,
  },
  notification: { agentTarget: { sessionId: 'session-1' } },
  logLevel: 'INFO',
  logging: { maxFileBytes: 1048576, maxFiles: 5 },
})

class TestReadiness implements ReadinessPort {
  ready = false
  isReady(): boolean { return this.ready }
  markReady(): void { this.ready = true }
  markNotReady(): void { this.ready = false }
}

class TestAudit implements AuditPort {
  readonly records: AuditRecord[] = []
  async write(record: AuditRecord): Promise<void> { this.records.push(record) }
}

class TestLogger implements LoggerPort {
  readonly entries: { level: string; message: string; meta?: Readonly<Record<string, unknown>> }[] = []
  debug(message: string, meta?: Readonly<Record<string, unknown>>): void { this.push('debug', message, meta) }
  info(message: string, meta?: Readonly<Record<string, unknown>>): void { this.push('info', message, meta) }
  warn(message: string, meta?: Readonly<Record<string, unknown>>): void { this.push('warn', message, meta) }
  error(message: string, meta?: Readonly<Record<string, unknown>>): void { this.push('error', message, meta) }
  private push(level: string, message: string, meta?: Readonly<Record<string, unknown>>): void {
    if (meta === undefined) this.entries.push({ level, message })
    else this.entries.push({ level, message, meta })
  }
}

class RecordingPorts implements LifecyclePorts {
  readonly calls: string[] = []
  readonly readiness = new TestReadiness()
  readonly audit = new TestAudit()
  readonly logger = new TestLogger()
  readonly clock: ClockPort = { now: () => '2026-01-01T00:00:00.000Z' }
  readonly idGenerator: IdGeneratorPort = { nextId: prefix => `${prefix}_1` }
  recovery: RecoverySummary = {
    pendingTaskIds: [], pendingOutboxIds: [], pendingInboxIds: [], pendingCycleIds: [], expiredLeaseTaskIds: [],
  }
  lockConflict = false
  lockHeld = false
  readonly config: RuntimeConfigPort = {
    resolve: async (raw: unknown): Promise<DshRuntimeConfig> => {
      this.calls.push('config.resolve')
      if (raw === undefined || raw === null) return runtimeConfig
      return dshRuntimeConfigSchema.parse(raw)
    },
  }
  readonly businessConfig: BusinessConfigPort = {
    loadAndValidate: async (): Promise<BusinessConfig> => {
      this.calls.push('businessConfig.loadAndValidate')
      return { schemaVersion: '1.0' } as BusinessConfig
    },
  }
  readonly lock: DirectoryLockPort = {
    acquire: async (): Promise<void> => {
      this.calls.push('lock.acquire')
      if (this.lockConflict) {
        throw new RiskMonitorLockConflictError('/tmp/risk-monitor-application-test/data/.risk-monitor.lock', {
          pid: 4242,
          instanceId: 'instance_other',
          acquiredAt: '2026-01-01T00:00:00.000Z',
          heartbeatAt: '2026-01-01T00:00:00.000Z',
          leaseExpiresAt: '2026-01-01T00:00:30.000Z',
        })
      }
      this.lockHeld = true
    },
    release: async (): Promise<void> => {
      this.calls.push('lock.release')
      this.lockHeld = false
    },
  }
  readonly storage: StoragePort = {
    openAndMigrate: async (): Promise<void> => { this.calls.push('storage.openAndMigrate') },
    restore: async (): Promise<RecoverySummary> => { this.calls.push('storage.restore'); return this.recovery },
    rebuildIndexes: async (): Promise<void> => { this.calls.push('storage.rebuildIndexes') },
    coordinateRecovery: async (): Promise<void> => { this.calls.push('storage.coordinateRecovery') },
    flushOutbox: async (): Promise<void> => { this.calls.push('storage.flushOutbox') },
    close: async (): Promise<void> => { this.calls.push('storage.close') },
  }
  readonly scheduler: SchedulerPort = {
    start: async (): Promise<void> => { this.calls.push('scheduler.start') },
    stopAcceptingSchedules: async (): Promise<void> => { this.calls.push('scheduler.stopAcceptingSchedules') },
    stopClaimingTasks: async (): Promise<void> => { this.calls.push('scheduler.stopClaimingTasks') },
    drainInFlightOrReleaseLeases: async (): Promise<void> => { this.calls.push('scheduler.drainInFlightOrReleaseLeases') },
  }
  readonly tools: ToolRegistrarPort = {
    registerAll: async (): Promise<void> => { this.calls.push('tools.registerAll') },
    unregisterAll: async (): Promise<void> => { this.calls.push('tools.unregisterAll') },
  }
  readonly admin: AdminWatcherPort = {
    start: async (): Promise<void> => { this.calls.push('admin.start') },
    stop: async (): Promise<void> => { this.calls.push('admin.stop') },
  }
}

describe('LifecycleOrchestrator', () => {
  it('starts in the contract order and becomes ready only after registration', async () => {
    const ports = new RecordingPorts()
    const observed: { step: LifecycleStep; ready: boolean }[] = []
    const orchestrator = new LifecycleOrchestrator(ports, {
      onStep: step => observed.push({ step, ready: ports.readiness.isReady() }),
    })
    await orchestrator.start(runtimeConfig)
    expect(ports.calls).toEqual([
      'config.resolve',
      'businessConfig.loadAndValidate',
      'lock.acquire',
      'storage.openAndMigrate',
      'storage.restore',
      'storage.rebuildIndexes',
      'storage.coordinateRecovery',
      'scheduler.start',
      'tools.registerAll',
      'admin.start',
    ])
    expect(observed.map(entry => entry.step)).toEqual([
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
    ])
    expect(observed.slice(0, -1).every(entry => !entry.ready)).toBe(true)
    expect(orchestrator.state).toBe('ready')
    expect(ports.readiness.isReady()).toBe(true)
    expect(ports.lockHeld).toBe(true)
    expect(orchestrator.config?.sqlitePath).toBe(runtimeConfig.sqlitePath)
  })

  it('stops in the contract order and releases the lock', async () => {
    const ports = new RecordingPorts()
    const orchestrator = new LifecycleOrchestrator(ports)
    await orchestrator.start(runtimeConfig)
    ports.calls.length = 0
    await orchestrator.stop()
    expect(ports.calls).toEqual([
      'scheduler.stopAcceptingSchedules',
      'scheduler.stopClaimingTasks',
      'scheduler.drainInFlightOrReleaseLeases',
      'storage.flushOutbox',
      'tools.unregisterAll',
      'admin.stop',
      'storage.close',
      'lock.release',
    ])
    expect(orchestrator.state).toBe('stopped')
    expect(ports.readiness.isReady()).toBe(false)
    expect(ports.lockHeld).toBe(false)
    ports.calls.length = 0
    await orchestrator.stop()
    expect(ports.calls).toEqual([])
  })

  it('rejects a second instance with a structured lock conflict and writes a SYSTEM audit record', async () => {
    const ports = new RecordingPorts()
    ports.lockConflict = true
    const orchestrator = new LifecycleOrchestrator(ports)
    await expect(orchestrator.start(runtimeConfig)).rejects.toMatchObject({
      code: 'RISK_MONITOR_LOCK_CONFLICT',
      lockPath: '/tmp/risk-monitor-application-test/data/.risk-monitor.lock',
      owner: { pid: 4242, instanceId: 'instance_other' },
    })
    expect(orchestrator.state).toBe('failed')
    expect(ports.calls).toEqual(['config.resolve', 'businessConfig.loadAndValidate', 'lock.acquire'])
    expect(ports.audit.records).toHaveLength(1)
    expect(ports.audit.records[0]).toMatchObject({
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-host',
      action: 'plugin.lock_conflict',
      resultStatus: 'REJECTED',
      objectRefs: [{ type: 'directory_lock', id: '/tmp/risk-monitor-application-test/data/.risk-monitor.lock' }],
    })
    expect(ports.readiness.isReady()).toBe(false)
    expect(ports.lockHeld).toBe(false)
  })

  it('does not touch storage, scheduler, tools, or admin when the lock conflicts', async () => {
    const ports = new RecordingPorts()
    ports.lockConflict = true
    const orchestrator = new LifecycleOrchestrator(ports)
    await expect(orchestrator.start(runtimeConfig)).rejects.toBeInstanceOf(RiskMonitorLockConflictError)
    expect(ports.calls).not.toContain('storage.openAndMigrate')
    expect(ports.calls).not.toContain('storage.restore')
    expect(ports.calls).not.toContain('scheduler.start')
    expect(ports.calls).not.toContain('tools.registerAll')
    expect(ports.calls).not.toContain('admin.start')
  })

  it('stops immediately when disabled without touching other ports', async () => {
    const ports = new RecordingPorts()
    const orchestrator = new LifecycleOrchestrator(ports)
    await orchestrator.start({ ...runtimeConfig, enabled: false })
    expect(ports.calls).toEqual(['config.resolve'])
    expect(orchestrator.state).toBe('stopped')
    expect(orchestrator.config?.enabled).toBe(false)
    expect(ports.readiness.isReady()).toBe(false)
    await orchestrator.stop()
    expect(ports.calls).toEqual(['config.resolve'])
  })

  it('cleans up already-started resources in reverse order when startup fails', async () => {
    const ports = new RecordingPorts()
    ports.admin.start = async (): Promise<void> => {
      ports.calls.push('admin.start')
      throw new Error('admin watcher failed')
    }
    const orchestrator = new LifecycleOrchestrator(ports)
    await expect(orchestrator.start(runtimeConfig)).rejects.toMatchObject({
      code: 'RISK_MONITOR_LIFECYCLE_FAILED',
      step: 'admin.start',
    })
    expect(ports.calls).toEqual([
      'config.resolve',
      'businessConfig.loadAndValidate',
      'lock.acquire',
      'storage.openAndMigrate',
      'storage.restore',
      'storage.rebuildIndexes',
      'storage.coordinateRecovery',
      'scheduler.start',
      'tools.registerAll',
      'admin.start',
      'tools.unregisterAll',
      'scheduler.stopAcceptingSchedules',
      'scheduler.stopClaimingTasks',
      'scheduler.drainInFlightOrReleaseLeases',
      'storage.flushOutbox',
      'storage.close',
      'lock.release',
    ])
    expect(orchestrator.state).toBe('failed')
    expect(ports.lockHeld).toBe(false)
    expect(ports.readiness.isReady()).toBe(false)
  })

  it('continues shutdown after a step failure and reports every failed step', async () => {
    const ports = new RecordingPorts()
    const orchestrator = new LifecycleOrchestrator(ports)
    await orchestrator.start(runtimeConfig)
    ports.calls.length = 0
    ports.scheduler.stopAcceptingSchedules = async (): Promise<void> => {
      ports.calls.push('scheduler.stopAcceptingSchedules')
      throw new Error('stop accepting failed')
    }
    ports.admin.stop = async (): Promise<void> => {
      ports.calls.push('admin.stop')
      throw new Error('admin stop failed')
    }
    await expect(orchestrator.stop()).rejects.toMatchObject({
      code: 'RISK_MONITOR_STOP_FAILED',
      failures: [
        { step: 'scheduler.stop-accepting', message: 'stop accepting failed' },
        { step: 'admin.stop', message: 'admin stop failed' },
      ],
    })
    expect(ports.calls).toEqual([
      'scheduler.stopAcceptingSchedules',
      'scheduler.stopClaimingTasks',
      'scheduler.drainInFlightOrReleaseLeases',
      'storage.flushOutbox',
      'tools.unregisterAll',
      'admin.stop',
      'storage.close',
      'lock.release',
    ])
    expect(orchestrator.state).toBe('stopped')
    expect(ports.lockHeld).toBe(false)
    await expect(orchestrator.stop()).resolves.toBeUndefined()
  })

  it('does not coordinate recovery or start the scheduler when index rebuild fails', async () => {
    const ports = new RecordingPorts()
    ports.storage.rebuildIndexes = async (): Promise<void> => {
      ports.calls.push('storage.rebuildIndexes')
      throw new Error('reindex failed')
    }
    const orchestrator = new LifecycleOrchestrator(ports)
    await expect(orchestrator.start(runtimeConfig)).rejects.toMatchObject({
      code: 'RISK_MONITOR_LIFECYCLE_FAILED',
      step: 'storage.rebuild-indexes',
    })
    expect(ports.calls).toEqual([
      'config.resolve',
      'businessConfig.loadAndValidate',
      'lock.acquire',
      'storage.openAndMigrate',
      'storage.restore',
      'storage.rebuildIndexes',
      'storage.flushOutbox',
      'storage.close',
      'lock.release',
    ])
    expect(orchestrator.state).toBe('failed')
    expect(ports.lockHeld).toBe(false)
    expect(ports.readiness.isReady()).toBe(false)
  })

  it('keeps the frozen step lists in execution order', () => {
    expect(LIFECYCLE_START_STEPS).toEqual([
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
    ])
    expect(LIFECYCLE_STOP_STEPS).toEqual([
      'scheduler.stop-accepting',
      'scheduler.stop-claiming',
      'scheduler.drain-in-flight',
      'storage.flush-outbox',
      'tools.unregister',
      'admin.stop',
      'storage.close',
      'lock.release',
    ])
    expect(RiskMonitorLifecycleError.name).toBe('RiskMonitorLifecycleError')
  })
})
