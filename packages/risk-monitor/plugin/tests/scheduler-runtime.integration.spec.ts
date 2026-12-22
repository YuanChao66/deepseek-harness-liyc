import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import type {
  ClockPort,
  IdGeneratorPort,
  PersistencePort,
  SchedulerTimers,
  StoragePort,
  ToolRegistrarPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { canonicalizeJson } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  RecordingAuditPort,
  RecordingLogger,
  RecordingToolUseCases,
  SequentialIdGenerator,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryCredentials } from '../../../credentials/credentials/tests/memory.ts'
import { createRiskMonitorRuntime } from '../src/runtime.ts'

const SAMPLE_BUSINESS_CONFIG = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const T0 = '2026-01-01T00:00:00.000Z'
const T_PLUS_5M = '2026-01-01T00:05:00.000Z'
const T_PLUS_30M = '2026-01-01T00:30:00.000Z'

const tempDirs: string[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-scheduler-runtime-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

class MutableClock implements ClockPort {
  private value: string

  constructor(value: string) {
    this.value = value
  }

  now(): string {
    return this.value
  }

  set(value: string): void {
    this.value = value
  }
}

class ManualTimers implements SchedulerTimers {
  private nextHandle = 1
  readonly scheduled = new Map<number, { callback: () => void; delayMs: number }>()

  schedule(callback: () => void, delayMs: number): unknown {
    const handle = this.nextHandle
    this.nextHandle += 1
    this.scheduled.set(handle, { callback, delayMs })
    return handle
  }

  cancel(handle: unknown): void {
    if (typeof handle === 'number') this.scheduled.delete(handle)
  }

  get count(): number {
    return this.scheduled.size
  }

  firstDelayMs(): number | undefined {
    for (const entry of this.scheduled.values()) return entry.delayMs
    return undefined
  }
}

type CycleRow = Record<string, unknown>

function readCycles(sqlitePath: string): CycleRow[] {
  const db = new DatabaseSync(sqlitePath)
  try {
    return db.prepare('SELECT * FROM inspection_cycle ORDER BY window_start, cycle_id').all() as CycleRow[]
  } finally {
    db.close()
  }
}

function setCycleStatus(sqlitePath: string, cycleId: unknown, status: string): void {
  const db = new DatabaseSync(sqlitePath)
  try {
    db.prepare('UPDATE inspection_cycle SET status = ? WHERE cycle_id = ?').run(status, String(cycleId))
  } finally {
    db.close()
  }
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

function adminCommand(
  operationType: 'CONFIG_RELOAD' | 'CYCLE_CATCHUP',
  payload: Record<string, unknown>,
  options: {
    commandId: string
    nonce: string
    expectedVersion: number
    reason: string
    targetId: string
    issuedAt: string
  },
) {
  return {
    commandId: options.commandId,
    schemaVersion: '1.0',
    operationType,
    targetId: options.targetId,
    operator: 'admin-1',
    reason: options.reason,
    expectedVersion: options.expectedVersion,
    payload,
    issuedAt: options.issuedAt,
    nonce: options.nonce,
    payloadHash: sha256Json(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
  }
}

function realConfig(
  dir: string,
  options: {
    businessConfigPath?: string
    allowedCommands?: readonly ('CONFIG_RELOAD' | 'CYCLE_CATCHUP')[]
    schedulerEnabled?: boolean
  } = {},
) {
  return makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    businessConfigPath: options.businessConfigPath ?? SAMPLE_BUSINESS_CONFIG,
    scheduler: { enabled: options.schedulerEnabled ?? true },
    admin: {
      authMode: 'OS_ACL',
      commandDir: join(dir, 'admin'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: [...(options.allowedCommands ?? ['CONFIG_RELOAD', 'CYCLE_CATCHUP'])],
      signingKeyRef: null,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
  })
}

function recordingRegistrar(): ToolRegistrarPort {
  return {
    registerAll: async () => {},
    unregisterAll: async () => {},
  }
}

async function createRuntime(options: {
  clock: ClockPort
  timers?: SchedulerTimers
  tools?: ToolRegistrarPort
  audit?: RecordingAuditPort
  logger?: RecordingLogger
  toolUseCases?: RecordingToolUseCases
  persistence?: PersistencePort
  storage?: StoragePort
  idGenerator?: IdGeneratorPort
}) {
  const ctx = new Context()
  await ctx.plugin(MemoryCredentials, {
    RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
    RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
  })
  const runtime = createRiskMonitorRuntime(ctx, {
    audit: options.audit ?? new RecordingAuditPort(),
    logger: options.logger ?? new RecordingLogger(),
    tools: options.tools ?? recordingRegistrar(),
    toolUseCases: options.toolUseCases ?? new RecordingToolUseCases(),
    clock: options.clock,
    idGenerator: options.idGenerator ?? new SequentialIdGenerator(),
    ...(options.timers === undefined ? {} : { schedulerTimers: options.timers }),
    ...(options.persistence === undefined ? {} : { persistence: options.persistence }),
    ...(options.storage === undefined ? {} : { storage: options.storage }),
  })
  return { ctx, runtime }
}

describe('risk-monitor scheduler runtime integration', () => {
  it('creates the current window without tools, LLM availability, or ctx.schedule', async () => {
    const dir = await makeTempDir()
    const clock = new MutableClock(T0)
    const timers = new ManualTimers()
    const useCases = new RecordingToolUseCases()
    useCases.error = new Error('LLM provider unavailable')
    const { ctx, runtime } = await createRuntime({ clock, timers, toolUseCases: useCases })
    await runtime.start(realConfig(dir))
    expect(runtime.state).toBe('ready')
    expect(Reflect.has(ctx, 'schedule')).toBe(false)
    expect(timers.count).toBe(1)
    const snapshot = await runtime.getActiveSnapshot()
    const cycles = readCycles(join(dir, 'risk-monitor.sqlite'))
    expect(cycles).toHaveLength(1)
    expect(cycles[0]).toMatchObject({
      schedule_id: 'sched-5m',
      window_start: T0,
      window_end: T_PLUS_5M,
      trigger_type: 'SCHEDULE',
      status: 'PENDING',
      created_by: 'SCHEDULER',
      catch_up: 0,
      snapshot_id: snapshot?.configSnapshotId,
    })
    expect(useCases.contexts).toEqual([])
    await runtime.stop()
    expect(timers.count).toBe(0)
  })

  it('recovers after a long outage, marks earlier windows MISSED with warnings, and creates only the latest window', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const first = await createRuntime({ clock, timers: new ManualTimers(), idGenerator: ids })
    await first.runtime.start(realConfig(dir))
    expect(readCycles(sqlitePath)).toHaveLength(1)
    await first.runtime.stop()
    expect(readCycles(sqlitePath).map(row => row.window_start)).toEqual([T0])

    clock.set(T_PLUS_30M)
    const logger = new RecordingLogger()
    const second = await createRuntime({ clock, timers: new ManualTimers(), logger, idGenerator: ids })
    await second.runtime.start(realConfig(dir))
    const cycles = readCycles(sqlitePath)
    expect(cycles.map(row => [row.window_start, row.status])).toEqual([
      [T0, 'PENDING'],
      ['2026-01-01T00:05:00.000Z', 'MISSED'],
      ['2026-01-01T00:10:00.000Z', 'MISSED'],
      ['2026-01-01T00:15:00.000Z', 'MISSED'],
      ['2026-01-01T00:20:00.000Z', 'MISSED'],
      ['2026-01-01T00:25:00.000Z', 'MISSED'],
      [T_PLUS_30M, 'PENDING'],
    ])
    expect(cycles.filter(row => row.status === 'MISSED').every(row => row.created_by === 'RECOVERY' && row.completed_at !== null)).toBe(true)
    expect(logger.entries.filter(entry => entry.level === 'warn' && entry.message.includes('inspection window missed'))).toHaveLength(5)
    await second.runtime.stop()
  })

  it('handles administrator CYCLE_CATCHUP by reusing MISSED cycles, creating missing windows, and rejecting conflicts', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const first = await createRuntime({ clock, timers: new ManualTimers(), idGenerator: ids })
    await first.runtime.start(realConfig(dir))
    await first.runtime.stop()

    clock.set(T_PLUS_30M)
    const audit = new RecordingAuditPort()
    const timers = new ManualTimers()
    const { runtime } = await createRuntime({ clock, timers, audit, idGenerator: ids })
    await runtime.start(realConfig(dir))
    const missed = readCycles(sqlitePath).find(row => row.window_start === '2026-01-01T00:05:00.000Z')
    expect(missed).toMatchObject({ status: 'MISSED' })

    const payload = {
      windowStart: '2026-01-01T00:05:00.000Z',
      windowEnd: '2026-01-01T00:10:00.000Z',
      reason: 'operator catch-up',
    }
    const reused = await runtime.adminCommands.handle(adminCommand('CYCLE_CATCHUP', payload, {
      commandId: 'cmd-catchup-1',
      nonce: 'nonce-catchup-1',
      expectedVersion: 1,
      reason: 'operator catch-up',
      targetId: 'sched-5m',
      issuedAt: clock.now(),
    }))
    expect(reused.status).toBe('COMPLETED')
    expect(reused.result).toMatchObject({
      cycleId: missed?.cycle_id,
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T00:05:00.000Z',
      windowEnd: '2026-01-01T00:10:00.000Z',
      status: 'RUNNING',
      catchUp: true,
      created: false,
      reusedMissed: true,
    })
    const afterReuse = readCycles(sqlitePath)
    expect(afterReuse.filter(row => row.window_start === '2026-01-01T00:05:00.000Z')).toHaveLength(1)
    expect(afterReuse.find(row => row.cycle_id === missed?.cycle_id)).toMatchObject({
      status: 'RUNNING',
      catch_up: 1,
      snapshot_id: missed?.snapshot_id,
    })
    expect(audit.records.some(record => record.action === 'admin.command.completed' && record.requestId === 'cmd-catchup-1')).toBe(true)

    const newPayload = {
      windowStart: '2026-01-01T00:35:00.000Z',
      windowEnd: '2026-01-01T00:40:00.000Z',
      reason: 'operator catch-up new',
    }
    const created = await runtime.adminCommands.handle(adminCommand('CYCLE_CATCHUP', newPayload, {
      commandId: 'cmd-catchup-2',
      nonce: 'nonce-catchup-2',
      expectedVersion: 1,
      reason: 'operator catch-up new',
      targetId: 'sched-5m',
      issuedAt: clock.now(),
    }))
    expect(created.status).toBe('COMPLETED')
    expect(created.result).toMatchObject({
      windowStart: '2026-01-01T00:35:00.000Z',
      windowEnd: '2026-01-01T00:40:00.000Z',
      status: 'PENDING',
      catchUp: true,
      created: true,
      reusedMissed: false,
    })
    expect(readCycles(sqlitePath).find(row => row.window_start === '2026-01-01T00:35:00.000Z')).toMatchObject({
      trigger_type: 'BACKFILL',
      created_by: 'ADMIN',
      catch_up: 1,
      status: 'PENDING',
    })

    setCycleStatus(sqlitePath, missed?.cycle_id, 'SUCCEEDED')
    const conflict = await runtime.adminCommands.handle(adminCommand('CYCLE_CATCHUP', payload, {
      commandId: 'cmd-catchup-3',
      nonce: 'nonce-catchup-3',
      expectedVersion: 1,
      reason: 'operator catch-up',
      targetId: 'sched-5m',
      issuedAt: clock.now(),
    }))
    expect(conflict.status).toBe('REJECTED')
    expect(conflict.error).toMatchObject({ code: 'CYCLE_WINDOW_CONFLICT' })
    expect(readCycles(sqlitePath).filter(row => row.window_start === '2026-01-01T00:05:00.000Z')).toHaveLength(1)
    expect(audit.records.some(record => record.action === 'admin.command.rejected' && record.requestId === 'cmd-catchup-3')).toBe(true)
    await runtime.stop()

    const db = new DatabaseSync(sqlitePath)
    try {
      expect(db.prepare('SELECT command_id, status FROM admin_command ORDER BY rowid').all()).toEqual([
        { command_id: 'cmd-catchup-1', status: 'COMPLETED' },
        { command_id: 'cmd-catchup-2', status: 'COMPLETED' },
        { command_id: 'cmd-catchup-3', status: 'REJECTED' },
      ])
    } finally {
      db.close()
    }
  })

  it('pins the configuration snapshot per cycle and applies hot reload only to later cycles', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    await writeFile(configPath, sample, 'utf8')
    const clock = new MutableClock(T0)
    const timers = new ManualTimers()
    const { runtime } = await createRuntime({ clock, timers })
    await runtime.start(realConfig(dir, { businessConfigPath: configPath }))
    const v1 = await runtime.getActiveSnapshot()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    expect(readCycles(sqlitePath)[0]?.snapshot_id).toBe(v1?.configSnapshotId)

    await writeFile(configPath, sample.replace('value: 1000', 'value: 2000'), 'utf8')
    const reload = await runtime.adminCommands.handle(adminCommand('CONFIG_RELOAD', { expectedVersion: 1, reason: 'raise threshold' }, {
      commandId: 'cmd-reload',
      nonce: 'nonce-reload',
      expectedVersion: 1,
      reason: 'raise threshold',
      targetId: 'business-config',
      issuedAt: clock.now(),
    }))
    expect(reload.status).toBe('COMPLETED')
    const v2 = await runtime.getActiveSnapshot()
    expect(v2?.configSnapshotId).not.toBe(v1?.configSnapshotId)

    clock.set(T_PLUS_5M)
    const scheduler = runtime.inspectionScheduler
    expect(scheduler).not.toBeNull()
    await scheduler?.tick()
    const cycles = readCycles(sqlitePath)
    expect(cycles).toHaveLength(2)
    expect(cycles.find(row => row.window_start === T0)?.snapshot_id).toBe(v1?.configSnapshotId)
    expect(cycles.find(row => row.window_start === T_PLUS_5M)?.snapshot_id).toBe(v2?.configSnapshotId)
    await runtime.stop()
  })

  it('never creates a second cycle for the same window across ticks and explicit catch-up', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const timers = new ManualTimers()
    const { runtime } = await createRuntime({ clock, timers })
    await runtime.start(realConfig(dir))
    const scheduler = runtime.inspectionScheduler
    expect(scheduler).not.toBeNull()
    await scheduler?.tick()
    await scheduler?.tick()
    const outcome = await runtime.cycleCatchUp?.catchUp({
      scheduleId: 'sched-5m',
      windowStart: T0,
      windowEnd: T_PLUS_5M,
      reason: 'repeat the same window',
      operator: 'admin-1',
      commandId: 'cmd-repeat',
    })
    expect(outcome?.created).toBe(false)
    expect(outcome?.reusedMissed).toBe(false)
    expect(readCycles(sqlitePath)).toHaveLength(1)
    await runtime.stop()
  })

  it('creates no cycle and schedules no timer until recovery coordination finishes', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const timers = new ManualTimers()
    const adapter = new SqlitePersistenceAdapter(sqlitePath, () => clock.now())
    const gate = { release: () => {} }
    const gatePromise = new Promise<void>((resolve) => { gate.release = resolve })
    const reached = { signal: () => {} }
    const reachedPromise = new Promise<void>((resolve) => { reached.signal = resolve })
    const gatedStorage: StoragePort = {
      openAndMigrate: () => adapter.openAndMigrate(),
      restore: () => adapter.restore(),
      rebuildIndexes: () => adapter.rebuildIndexes(),
      coordinateRecovery: async (summary) => {
        reached.signal()
        await gatePromise
        await adapter.coordinateRecovery(summary)
      },
      flushOutbox: () => adapter.flushOutbox(),
      close: () => adapter.close(),
    }
    const { runtime } = await createRuntime({ clock, timers, persistence: adapter, storage: gatedStorage })
    const starting = runtime.start(realConfig(dir))
    await reachedPromise
    expect(readCycles(sqlitePath)).toHaveLength(0)
    expect(timers.count).toBe(0)
    gate.release()
    await starting
    expect(runtime.state).toBe('ready')
    expect(readCycles(sqlitePath)).toHaveLength(1)
    expect(timers.count).toBe(1)
    await runtime.stop()
  })

  it('does not start the scheduler when DSH Config scheduler.enabled is false', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const timers = new ManualTimers()
    const { runtime } = await createRuntime({ clock, timers })
    await runtime.start(realConfig(dir, { schedulerEnabled: false }))
    expect(runtime.state).toBe('ready')
    expect(timers.count).toBe(0)
    expect(readCycles(sqlitePath)).toHaveLength(0)
    await runtime.stop()
  })

  it('skips a nonexistent DST local time when scheduling the next daily window', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'dst-business-config.yaml')
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    const dstConfig = sample.replace(
      '  timezone: Asia/Shanghai\n  trigger:\n    mode: rrule\n    rrule: "FREQ=MINUTELY;INTERVAL=5"',
      '  timezone: America/New_York\n  trigger:\n    mode: daily\n    time: "02:30"',
    )
    expect(dstConfig).not.toBe(sample)
    await writeFile(configPath, dstConfig, 'utf8')
    const clock = new MutableClock('2026-03-08T12:00:00.000Z')
    const timers = new ManualTimers()
    const { runtime } = await createRuntime({ clock, timers })
    await runtime.start(realConfig(dir, { businessConfigPath: configPath }))
    expect(readCycles(join(dir, 'risk-monitor.sqlite'))).toHaveLength(0)
    expect(timers.count).toBe(1)
    expect(timers.firstDelayMs()).toBe(Date.parse('2026-03-09T06:30:00.000Z') - Date.parse('2026-03-08T12:00:00.000Z'))
    await runtime.stop()
  })
})
