import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import {
  LIFECYCLE_START_STEPS,
  LIFECYCLE_STOP_STEPS,
  RiskMonitorConfigError,
  RiskMonitorLifecycleError,
  RiskMonitorLockConflictError,
  type SchedulerPort,
  type StoragePort,
  type ToolRegistrarPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { TOOL_NAMES, toolEnvelopeSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  RecordingAuditPort,
  RecordingLifecyclePorts,
  RecordingLogger,
  RecordingToolUseCases,
  TestReadiness,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryCredentials } from '../../../credentials/credentials/tests/memory.ts'
import { createRiskMonitorRuntime } from '../src/runtime.ts'

const SAMPLE_BUSINESS_CONFIG = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const HEALTH_OUTPUT = {
  health: 'HEALTHY',
  plugin: { status: 'HEALTHY', version: '0.3.0-rc.3', schedulerStatus: 'RUNNING', recoveryStatus: 'COMPLETE' },
  dataSources: [],
  coverage: { status: 'NORMAL', components: [], sources: [], ruleProfiles: [] },
  generatedAt: '2026-01-01T00:00:00.000Z',
  reasons: [],
}

const tempDirs: string[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-plugin-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function realConfig(dir: string, businessConfigPath = SAMPLE_BUSINESS_CONFIG) {
  return makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    businessConfigPath,
    admin: {
      authMode: 'OS_ACL',
      commandDir: join(dir, 'admin'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: ['CONFIG_RELOAD'],
      signingKeyRef: null,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
  })
}

async function createCtx(): Promise<Context> {
  const ctx = new Context()
  await ctx.plugin(MemoryCredentials, {
    RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
    RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
  })
  return ctx
}

function recordingRegistrar(registrarCalls: string[]): ToolRegistrarPort {
  return {
    registerAll: async () => { registrarCalls.push('tools.registerAll') },
    unregisterAll: async () => { registrarCalls.push('tools.unregisterAll') },
  }
}

describe('risk-monitor runtime lifecycle', () => {
  it('runs the start and stop ports in the contract order and gates readiness', async () => {
    const ports = new RecordingLifecyclePorts()
    const useCases = new RecordingToolUseCases()
    useCases.result = { output: HEALTH_OUTPUT, warnings: [], objectRefs: [] }
    const steps: string[] = []
    const readinessAtStep: boolean[] = []
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      config: ports.config,
      businessConfig: ports.businessConfig,
      lock: ports.lock,
      storage: ports.storage,
      scheduler: ports.scheduler,
      admin: ports.admin,
      tools: ports.tools,
      audit: ports.audit,
      clock: ports.clock,
      idGenerator: ports.idGenerator,
      logger: ports.logger,
      toolUseCases: useCases,
      readiness: ports.readiness,
    }, {
      onStep: (step) => {
        steps.push(step)
        readinessAtStep.push(ports.readiness.isReady())
      },
    })
    await runtime.start(null)
    expect(runtime.state).toBe('ready')
    expect(runtime.readiness.isReady()).toBe(true)
    expect(runtime.config).not.toBeNull()
    expect(steps).toEqual([...LIFECYCLE_START_STEPS])
    expect(readinessAtStep.every(ready => !ready)).toBe(true)
    expect(runtime.readiness.isReady()).toBe(true)
    expect(ports.calls).toEqual([
      'config.resolve', 'businessConfig.loadAndValidate', 'lock.acquire',
      'storage.openAndMigrate', 'storage.restore', 'storage.rebuildIndexes',
      'storage.coordinateRecovery', 'scheduler.start',
      'tools.registerAll', 'admin.start',
    ])
    const ready = toolEnvelopeSchema.parse(await runtime.toolService.invoke('get_monitor_health', {}, 'session-1'))
    expect(ready.ok).toBe(true)
    await runtime.stop()
    expect(runtime.state).toBe('stopped')
    expect(runtime.readiness.isReady()).toBe(false)
    expect(steps).toEqual([...LIFECYCLE_START_STEPS, ...LIFECYCLE_STOP_STEPS])
    expect(ports.calls.slice(10)).toEqual([
      'scheduler.stopAcceptingSchedules', 'scheduler.stopClaimingTasks',
      'scheduler.drainInFlightOrReleaseLeases', 'storage.flushOutbox',
      'tools.unregisterAll', 'admin.stop', 'storage.close', 'lock.release',
    ])
    expect(ports.isLockHeld).toBe(false)
    await runtime.stop()
  })

  it('stops accepting schedules and tools immediately while shutdown drains in-flight work', async () => {
    const ports = new RecordingLifecyclePorts()
    let releaseDrain: (() => void) | null = null
    const drain = new Promise<void>((resolve) => { releaseDrain = resolve })
    const scheduler: SchedulerPort = {
      ...ports.scheduler,
      drainInFlightOrReleaseLeases: async () => {
        ports.calls.push('scheduler.drainInFlightOrReleaseLeases')
        await drain
      },
    }
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      config: ports.config,
      businessConfig: ports.businessConfig,
      lock: ports.lock,
      storage: ports.storage,
      scheduler,
      admin: ports.admin,
      tools: ports.tools,
      audit: ports.audit,
      clock: ports.clock,
      idGenerator: ports.idGenerator,
      logger: ports.logger,
      readiness: ports.readiness,
    })
    await runtime.start(null)
    const stopping = runtime.stop()
    await Promise.resolve()
    await Promise.resolve()
    expect(runtime.state).toBe('stopping')
    expect(runtime.readiness.isReady()).toBe(false)
    expect(ports.calls).toContain('scheduler.stopAcceptingSchedules')
    expect(ports.calls).toContain('scheduler.stopClaimingTasks')
    expect(ports.calls).not.toContain('storage.flushOutbox')
    expect(ports.calls).not.toContain('tools.unregisterAll')
    const notReady = toolEnvelopeSchema.parse(await runtime.toolService.invoke('get_monitor_health', {}, 'session-1'))
    expect(notReady.ok).toBe(false)
    expect(notReady.error).toMatchObject({ code: 'PLUGIN_NOT_READY', retryable: true })
    if (releaseDrain !== null) releaseDrain()
    await stopping
    expect(runtime.state).toBe('stopped')
  })

  it('rejects an invalid runtime configuration before acquiring the lock', async () => {
    const dir = await makeTempDir()
    const audit = new RecordingAuditPort()
    const toolsCalls: string[] = []
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      audit,
      logger: new RecordingLogger(),
      tools: recordingRegistrar(toolsCalls),
    })
    await expect(runtime.start({ enabled: true })).rejects.toBeInstanceOf(RiskMonitorConfigError)
    expect(runtime.state).toBe('failed')
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
    expect(toolsCalls).toEqual([])
  })

  it('rejects an invalid business configuration before acquiring the lock', async () => {
    const dir = await makeTempDir()
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    const badPath = join(dir, 'bad-business-config.yaml')
    await writeFile(badPath, sample.replace('      sourceId: src-mysql-tx\n', '      sourceId: src-missing\n'), 'utf8')
    const toolsCalls: string[] = []
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar(toolsCalls),
    })
    await expect(runtime.start(realConfig(dir, badPath))).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
    })
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
    expect(toolsCalls).toEqual([])
  })

  it('opens real storage, registers tools, rejects a second instance, and releases on stop', async () => {
    const dir = await makeTempDir()
    const config = realConfig(dir)
    const firstTools: string[] = []
    const firstAudit = new RecordingAuditPort()
    const firstLogger = new RecordingLogger()
    const first = createRiskMonitorRuntime(await createCtx(), {
      audit: firstAudit,
      logger: firstLogger,
      tools: recordingRegistrar(firstTools),
    })
    await first.start(config)
    expect(first.state).toBe('ready')
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(true)
    expect(existsSync(join(dir, 'risk-monitor.sqlite'))).toBe(true)
    expect(firstTools).toEqual(['tools.registerAll'])

    const secondTools: string[] = []
    const secondAudit = new RecordingAuditPort()
    const secondLogger = new RecordingLogger()
    const second = createRiskMonitorRuntime(await createCtx(), {
      audit: secondAudit,
      logger: secondLogger,
      tools: recordingRegistrar(secondTools),
    })
    await expect(second.start(config)).rejects.toBeInstanceOf(RiskMonitorLockConflictError)
    expect(second.state).toBe('failed')
    expect(secondTools).toEqual([])
    expect(secondAudit.records).toHaveLength(1)
    expect(secondAudit.records[0]).toMatchObject({
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-host',
      action: 'plugin.lock_conflict',
      resultStatus: 'REJECTED',
      objectRefs: [{ type: 'directory_lock', id: join(dir, '.risk-monitor.lock') }],
    })
    expect(secondLogger.entries.some(entry => entry.level === 'error')).toBe(false)

    await first.stop()
    expect(first.state).toBe('stopped')
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
    expect(firstTools).toEqual(['tools.registerAll', 'tools.unregisterAll'])

    const third = createRiskMonitorRuntime(await createCtx(), {
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar([]),
    })
    await third.start(config)
    expect(third.state).toBe('ready')
    await third.stop()
  })

  it('cleans a stale lock after a crash and restores pending work before reporting ready', async () => {
    const dir = await makeTempDir()
    const config = realConfig(dir)
    const bootstrap = createRiskMonitorRuntime(await createCtx(), {
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar([]),
    })
    await bootstrap.start(config)
    await bootstrap.stop()

    const db = new DatabaseSync(join(dir, 'risk-monitor.sqlite'))
    db.exec("INSERT INTO task (task_id, task_type, status, cycle_id, trigger_id, input_hash, window_start, window_end, config_snapshot_id, idempotency_key_hash, attempt, max_attempts, progress, deadline_at, created_at, lease_owner, lease_expires_at, version) VALUES ('task_recovered', 'COLLECTION', 'RUNNING', NULL, 'trigger_1', 'hash_1', '2025-12-31T23:55:00.000Z', '2026-01-01T00:00:00.000Z', 'cfg_1', 'idem_task_1', 1, 3, 0, '2026-01-01T00:05:00.000Z', '2025-12-31T23:55:00.000Z', 'crashed-instance', '2025-12-31T23:59:00.000Z', 1)")
    db.exec("INSERT INTO outbox (outbox_id, aggregate_type, aggregate_id, event_type, payload_ref, payload_hash, status, attempts, next_attempt_at) VALUES ('outbox_recovered', 'task', 'task_recovered', 'TASK_STATE', 'ref_1', 'hash_outbox', 'PENDING', 0, '2026-01-01T00:00:00.000Z')")
    db.exec("INSERT INTO inbox (inbox_id, source, message_id, payload_hash, status, received_at) VALUES ('inbox_recovered', 'admin', 'msg_1', 'hash_inbox', 'RECEIVED', '2025-12-31T23:59:00.000Z')")
    db.close()
    await writeFile(join(dir, '.risk-monitor.lock'), JSON.stringify({
      pid: 2147483646,
      instanceId: 'crashed-instance',
      acquiredAt: '2025-12-31T23:50:00.000Z',
      heartbeatAt: '2025-12-31T23:55:00.000Z',
      leaseExpiresAt: '2025-12-31T23:56:00.000Z',
    }), 'utf8')

    const logger = new RecordingLogger()
    const toolsCalls: string[] = []
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      audit: new RecordingAuditPort(),
      logger,
      tools: recordingRegistrar(toolsCalls),
    })
    await runtime.start(config)
    expect(runtime.state).toBe('ready')
    expect(toolsCalls).toEqual(['tools.registerAll'])
    const recovery = logger.entries.find(entry => entry.message === 'risk-monitor recovery completed')
    expect(recovery?.meta).toMatchObject({
      pendingTaskIds: ['task_recovered'],
      pendingOutboxIds: ['outbox_recovered'],
      pendingInboxIds: ['inbox_recovered'],
      expiredLeaseTaskIds: ['task_recovered'],
    })
    const ready = toolEnvelopeSchema.parse(await runtime.toolService.invoke('get_monitor_health', {}, 'session-1'))
    expect(ready.ok).toBe(false)
    expect(ready.error?.code).not.toBe('PLUGIN_NOT_READY')
    await runtime.stop()
  })

  it('leaves the scheduler stopped when scheduler.enabled is false', async () => {
    const ports = new RecordingLifecyclePorts({
      runtimeConfig: makeTestRuntimeConfig({ scheduler: { enabled: false } }),
    })
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      config: ports.config,
      businessConfig: ports.businessConfig,
      lock: ports.lock,
      storage: ports.storage,
      scheduler: ports.scheduler,
      admin: ports.admin,
      tools: ports.tools,
      audit: ports.audit,
      clock: ports.clock,
      idGenerator: ports.idGenerator,
      logger: ports.logger,
      readiness: ports.readiness,
    })
    await runtime.start(null)
    expect(runtime.state).toBe('ready')
    expect(ports.calls).not.toContain('scheduler.start')
    await runtime.stop()
    expect(ports.calls.filter(call => call.startsWith('scheduler.'))).toEqual([])
  })

  it('does not start the scheduler or tools when restore fails, and cleans up lock and storage', async () => {
    const ports = new RecordingLifecyclePorts()
    const storage: StoragePort = {
      ...ports.storage,
      restore: async () => {
        ports.calls.push('storage.restore')
        throw new Error('restore failed')
      },
    }
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      config: ports.config,
      businessConfig: ports.businessConfig,
      lock: ports.lock,
      storage,
      scheduler: ports.scheduler,
      admin: ports.admin,
      tools: ports.tools,
      audit: ports.audit,
      clock: ports.clock,
      idGenerator: ports.idGenerator,
      logger: ports.logger,
      readiness: ports.readiness,
    })
    await expect(runtime.start(null)).rejects.toBeInstanceOf(RiskMonitorLifecycleError)
    expect(runtime.state).toBe('failed')
    expect(runtime.readiness.isReady()).toBe(false)
    expect(ports.calls).not.toContain('scheduler.start')
    expect(ports.calls).not.toContain('tools.registerAll')
    expect(ports.calls).not.toContain('admin.start')
    expect(ports.calls).toContain('storage.close')
    expect(ports.calls).toContain('lock.release')
    expect(ports.isLockHeld).toBe(false)
  })

  it('does not register tools when the runtime is disabled', async () => {
    const dir = await makeTempDir()
    const toolsCalls: string[] = []
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar(toolsCalls),
    })
    await runtime.start({ ...realConfig(dir), enabled: false })
    expect(runtime.state).toBe('stopped')
    expect(toolsCalls).toEqual([])
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
  })
})

describe('risk-monitor runtime readiness', () => {
  it('returns PLUGIN_NOT_READY with an audit record before recovery completes', async () => {
    const ports = new RecordingLifecyclePorts()
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      config: ports.config,
      businessConfig: ports.businessConfig,
      lock: ports.lock,
      storage: ports.storage,
      scheduler: ports.scheduler,
      admin: ports.admin,
      tools: ports.tools,
      audit: ports.audit,
      clock: ports.clock,
      idGenerator: ports.idGenerator,
      logger: ports.logger,
      readiness: new TestReadiness(),
    })
    const envelope = toolEnvelopeSchema.parse(await runtime.toolService.invoke('get_monitor_health', {}, 'session-1'))
    expect(envelope.ok).toBe(false)
    expect(envelope.error).toMatchObject({ code: 'PLUGIN_NOT_READY', retryable: true })
    expect(ports.audit.records).toHaveLength(1)
    expect(ports.audit.records[0]).toMatchObject({
      actorType: 'AGENT',
      actorId: 'session-1',
      action: 'get_monitor_health',
      resultStatus: 'REJECTED',
    })
    expect(runtime.state).toBe('idle')
  })

  it('returns PLUGIN_NOT_READY and audits while restore is still in progress', async () => {
    const ports = new RecordingLifecyclePorts()
    let enterRestore: (() => void) | null = null
    let releaseRestore: (() => void) | null = null
    const restoreEntered = new Promise<void>((resolve) => { enterRestore = resolve })
    const restoreGate = new Promise<void>((resolve) => { releaseRestore = resolve })
    const storage: StoragePort = {
      ...ports.storage,
      restore: async () => {
        ports.calls.push('storage.restore')
        if (enterRestore !== null) enterRestore()
        await restoreGate
        return { pendingTaskIds: [], pendingOutboxIds: [], pendingInboxIds: [], pendingCycleIds: [], expiredLeaseTaskIds: [] }
      },
    }
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      config: ports.config,
      businessConfig: ports.businessConfig,
      lock: ports.lock,
      storage,
      scheduler: ports.scheduler,
      admin: ports.admin,
      tools: ports.tools,
      audit: ports.audit,
      clock: ports.clock,
      idGenerator: ports.idGenerator,
      logger: ports.logger,
      readiness: ports.readiness,
    })
    const starting = runtime.start(null)
    await restoreEntered
    expect(runtime.state).toBe('starting')
    expect(ports.calls).not.toContain('tools.registerAll')
    const envelope = toolEnvelopeSchema.parse(await runtime.toolService.invoke('get_monitor_health', {}, 'session-1'))
    expect(envelope.ok).toBe(false)
    expect(envelope.error).toMatchObject({ code: 'PLUGIN_NOT_READY', retryable: true })
    expect(ports.audit.records.at(-1)).toMatchObject({
      actorType: 'AGENT',
      action: 'get_monitor_health',
      resultStatus: 'REJECTED',
    })
    if (releaseRestore !== null) releaseRestore()
    await starting
    expect(runtime.state).toBe('ready')
    expect(ports.calls).toContain('tools.registerAll')
  })

  it('keeps the shutdown failure structured when a stop step fails', async () => {
    const ports = new RecordingLifecyclePorts()
    const runtime = createRiskMonitorRuntime(await createCtx(), {
      config: ports.config,
      businessConfig: ports.businessConfig,
      lock: ports.lock,
      storage: ports.storage,
      scheduler: ports.scheduler,
      admin: {
        ...ports.admin,
        stop: async () => { throw new Error('watcher stop failed') },
      },
      tools: ports.tools,
      audit: ports.audit,
      clock: ports.clock,
      idGenerator: ports.idGenerator,
      logger: ports.logger,
      readiness: ports.readiness,
    })
    await runtime.start(null)
    await expect(runtime.stop()).rejects.toBeInstanceOf(RiskMonitorLifecycleError)
    expect(runtime.state).toBe('stopped')
    expect(ports.calls).toContain('lock.release')
    expect(TOOL_NAMES).toHaveLength(11)
  })
})
