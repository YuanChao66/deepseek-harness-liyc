import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigStore,
  InspectionCycleBindingService,
  InspectionScheduler,
  type ConfigStorePort,
  type SchedulerTimers,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfig, InspectionCycle } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

class MutableClock {
  value: string
  constructor(value: string) { this.value = value }
  now(): string { return this.value }
  set(value: string): void { this.value = value }
}

interface ScheduledTimer {
  callback: () => void
  delayMs: number
  handle: object
}

class FakeTimers implements SchedulerTimers {
  readonly pending: ScheduledTimer[] = []
  readonly cancelled: object[] = []

  schedule(callback: () => void, delayMs: number): unknown {
    const handle = {}
    this.pending.push({ callback, delayMs, handle })
    return handle
  }

  cancel(handle: unknown): void {
    this.cancelled.push(handle as object)
    const index = this.pending.findIndex(timer => timer.handle === handle)
    if (index >= 0) this.pending.splice(index, 1)
  }

  fireNext(): void {
    const next = this.pending.shift()
    if (next === undefined) throw new Error('no scheduled timer')
    next.callback()
  }
}

interface SetupOptions {
  now?: string
  schedule?: Partial<BusinessConfig['schedule']>
  store?: ConfigStorePort
}

async function setup(options: SetupOptions = {}) {
  const base = makeTestBusinessConfig()
  let current: BusinessConfig = {
    ...base,
    schedule: { ...base.schedule, ...options.schedule },
  }
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const store = options.store ?? new InMemoryConfigStore()
  const clock = new MutableClock(options.now ?? '2026-01-01T00:07:00.000Z')
  const idGenerator = new SequentialIdGenerator()
  const timers = new FakeTimers()
  const configService = new ConfigService({
    loader: { loadAndValidate: async () => current },
    runtimeConfig: () => makeTestRuntimeConfig(),
    store,
    audit,
    clock,
    idGenerator,
    logger,
  })
  await configService.loadAndValidate()
  await configService.activateInitialSnapshot()
  const binding = new InspectionCycleBindingService({ configService, store, clock, idGenerator })
  const scheduler = new InspectionScheduler({ configService, store, clock, idGenerator, logger, timers })
  return {
    scheduler,
    binding,
    configService,
    store,
    clock,
    timers,
    logger,
    setConfig: (next: BusinessConfig) => { current = next },
  }
}

async function stop(scheduler: InspectionScheduler): Promise<void> {
  await scheduler.stopAcceptingSchedules()
  await scheduler.stopClaimingTasks()
  await scheduler.drainInFlightOrReleaseLeases()
}

const windows = (cycles: InspectionCycle[]) => cycles.map(cycle => [cycle.windowStart, cycle.windowEnd, cycle.status, cycle.catchUp])

describe('InspectionScheduler', () => {
  it('creates only the current window on first enable and schedules the next occurrence', async () => {
    const { scheduler, store, timers } = await setup()
    await scheduler.start()
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(windows(cycles)).toEqual([['2026-01-01T00:05:00.000Z', '2026-01-01T00:10:00.000Z', 'PENDING', false]])
    expect(cycles[0]?.createdBy).toBe('SCHEDULER')
    expect(cycles[0]?.triggerType).toBe('SCHEDULE')
    expect(timers.pending).toHaveLength(1)
    expect(timers.pending[0]?.delayMs).toBe(180_000)
    await stop(scheduler)
    expect(timers.pending).toHaveLength(0)
  })

  it('creates the next window on a later tick without duplicating an existing window', async () => {
    const { scheduler, store, clock } = await setup()
    await scheduler.start()
    clock.set('2026-01-01T00:10:00.000Z')
    await scheduler.tick()
    await scheduler.tick()
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(windows(cycles)).toEqual([
      ['2026-01-01T00:05:00.000Z', '2026-01-01T00:10:00.000Z', 'PENDING', false],
      ['2026-01-01T00:10:00.000Z', '2026-01-01T00:15:00.000Z', 'PENDING', false],
    ])
    await stop(scheduler)
  })

  it('after a long outage marks earlier windows MISSED with warnings and creates only the latest window', async () => {
    const { scheduler, binding, store, logger, setConfig } = await setup({
      now: '2026-01-04T10:00:00.000Z',
      schedule: { trigger: { mode: 'daily', time: '09:00' }, timezone: 'UTC', window: '5m' },
    })
    // Seed the last processed window from three days earlier.
    await binding.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T09:00:00.000Z',
      windowEnd: '2026-01-01T09:05:00.000Z',
    })
    setConfig({ ...makeTestBusinessConfig(), schedule: { ...makeTestBusinessConfig().schedule, trigger: { mode: 'daily', time: '09:00' }, timezone: 'UTC', window: '5m' } })
    await scheduler.start()
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(windows(cycles)).toEqual([
      ['2026-01-01T09:00:00.000Z', '2026-01-01T09:05:00.000Z', 'PENDING', false],
      ['2026-01-02T09:00:00.000Z', '2026-01-02T09:05:00.000Z', 'MISSED', false],
      ['2026-01-03T09:00:00.000Z', '2026-01-03T09:05:00.000Z', 'MISSED', false],
      ['2026-01-04T09:00:00.000Z', '2026-01-04T09:05:00.000Z', 'PENDING', true],
    ])
    const latest = cycles[3]!
    expect(latest.createdBy).toBe('RECOVERY')
    expect(latest.triggerType).toBe('BACKFILL')
    expect(cycles[1]?.missedReason).toBeTruthy()
    expect(cycles[1]?.completedAt).toBe('2026-01-04T10:00:00.000Z')
    const warnings = logger.entries.filter(entry => entry.level === 'warn')
    expect(warnings).toHaveLength(2)
    expect(warnings[0]?.message).toContain('missed')
    await stop(scheduler)
  })

  it('marks the latest ended window MISSED when automatic catch-up is disabled', async () => {
    const { scheduler, binding, store, logger } = await setup({
      now: '2026-01-03T10:00:00.000Z',
      schedule: {
        trigger: { mode: 'daily', time: '09:00' },
        timezone: 'UTC',
        window: '5m',
        catchUpPolicy: 'ADMIN_ONLY',
        missedWindowPolicy: 'LATEST_ONLY',
      },
    })
    await binding.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T09:00:00.000Z',
      windowEnd: '2026-01-01T09:05:00.000Z',
    })
    await scheduler.start()
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(windows(cycles)).toEqual([
      ['2026-01-01T09:00:00.000Z', '2026-01-01T09:05:00.000Z', 'PENDING', false],
      ['2026-01-03T09:00:00.000Z', '2026-01-03T09:05:00.000Z', 'MISSED', false],
    ])
    expect(logger.entries.filter(entry => entry.level === 'warn')).toHaveLength(1)
    await stop(scheduler)
  })

  it('skips missed windows entirely under missedWindowPolicy SKIP', async () => {
    const { scheduler, binding, store, logger } = await setup({
      now: '2026-01-03T10:00:00.000Z',
      schedule: {
        trigger: { mode: 'daily', time: '09:00' },
        timezone: 'UTC',
        window: '5m',
        missedWindowPolicy: 'SKIP',
      },
    })
    await binding.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T09:00:00.000Z',
      windowEnd: '2026-01-01T09:05:00.000Z',
    })
    await scheduler.start()
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(cycles).toHaveLength(1)
    expect(logger.entries.filter(entry => entry.level === 'warn')).toHaveLength(0)
    await stop(scheduler)
  })

  it('does not create a cycle before the first occurrence when enabling during a gap', async () => {
    const { scheduler, store, timers } = await setup({
      now: '2026-01-01T10:00:00.000Z',
      schedule: { trigger: { mode: 'daily', time: '09:00' }, timezone: 'UTC', window: '5m' },
    })
    await scheduler.start()
    expect(await store.listInspectionCyclesBySchedule('sched-5m')).toHaveLength(0)
    expect(timers.pending).toHaveLength(1)
    expect(timers.pending[0]?.delayMs).toBe(82_800_000)
    await stop(scheduler)
  })

  it('does not schedule when the business schedule is disabled', async () => {
    const { scheduler, store, timers } = await setup({ schedule: { enabled: false } })
    await scheduler.start()
    expect(await store.listInspectionCyclesBySchedule('sched-5m')).toHaveLength(0)
    expect(timers.pending).toHaveLength(0)
    await stop(scheduler)
  })

  it('fixes the configuration snapshot per cycle and leaves existing cycles untouched after hot reload', async () => {
    const { scheduler, configService, store, clock, setConfig } = await setup()
    await scheduler.start()
    const first = (await store.listInspectionCyclesBySchedule('sched-5m'))[0]!
    const firstSnapshot = first.snapshotId
    const next = structuredClone(makeTestBusinessConfig())
    next.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
    setConfig(next)
    await configService.reload({ expectedVersion: 1, reason: 'update', operator: 'admin-1' })
    await scheduler.tick()
    expect(await store.listInspectionCyclesBySchedule('sched-5m')).toHaveLength(1)
    clock.set('2026-01-01T00:10:00.000Z')
    await scheduler.tick()
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(cycles).toHaveLength(2)
    expect(cycles[0]?.snapshotId).toBe(firstSnapshot)
    expect(cycles[1]?.snapshotId).not.toBe(firstSnapshot)
    expect((await configService.resolveBinding(cycles[1]!.snapshotId)).snapshot.version).toBe(2)
    expect((await configService.resolveBinding(firstSnapshot)).snapshot.version).toBe(1)
    await stop(scheduler)
  })

  it('serializes concurrent ticks so a window is never created twice', async () => {
    const { scheduler, store, clock } = await setup()
    await scheduler.start()
    clock.set('2026-01-01T00:10:00.000Z')
    await Promise.all([scheduler.tick(), scheduler.tick(), scheduler.tick()])
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(cycles).toHaveLength(2)
    await stop(scheduler)
  })

  it('does not create new cycles before recovery finishes', async () => {
    let release!: () => void
    const gate = new Promise<void>((resolve) => { release = resolve })
    const inner = new InMemoryConfigStore()
    const created: string[] = []
    const store: ConfigStorePort = {
      listConfigSnapshots: () => inner.listConfigSnapshots(),
      getConfigSnapshot: id => inner.getConfigSnapshot(id),
      getConfigSnapshotByVersion: version => inner.getConfigSnapshotByVersion(version),
      getActiveConfigSnapshot: () => inner.getActiveConfigSnapshot(),
      commitConfigSnapshot: commit => inner.commitConfigSnapshot(commit),
      recordConfigAudit: record => inner.recordConfigAudit(record),
      findAuditRefByRequestId: requestId => inner.findAuditRefByRequestId(requestId),
      getAdminCommand: id => inner.getAdminCommand(id),
      listAdminCommands: () => inner.listAdminCommands(),
      recordRejectedAdminCommand: (command, audit) => inner.recordRejectedAdminCommand(command, audit),
      recoverAdminCommand: (update, audit) => inner.recoverAdminCommand(update, audit),
      getAdminNonce: (operator, nonce) => inner.getAdminNonce(operator, nonce),
      saveAdminCommand: command => inner.saveAdminCommand(command),
      claimAdminCommand: (command, nonce) => inner.claimAdminCommand(command, nonce),
      finalizeAdminCommand: update => inner.finalizeAdminCommand(update),
      getInspectionCycleByIdempotencyKey: hash => inner.getInspectionCycleByIdempotencyKey(hash),
      createInspectionCycleIfAbsent: async (cycle) => {
        created.push(cycle.windowStart)
        return inner.createInspectionCycleIfAbsent(cycle)
      },
      getInspectionCycle: id => inner.getInspectionCycle(id),
      listInspectionCyclesBySchedule: async (scheduleId) => {
        await gate
        return inner.listInspectionCyclesBySchedule(scheduleId)
      },
      updateInspectionCycle: cycle => inner.updateInspectionCycle(cycle),
    }
    const { scheduler, timers } = await setup({ store })
    const starting = scheduler.start()
    await Promise.resolve()
    await Promise.resolve()
    expect(created).toEqual([])
    expect(timers.pending).toHaveLength(0)
    await scheduler.tick()
    expect(created).toEqual([])
    expect(timers.pending).toHaveLength(0)
    release()
    await starting
    expect(created).toEqual(['2026-01-01T00:05:00.000Z'])
    expect(timers.pending).toHaveLength(1)
    await stop(scheduler)
  })

  it('allows only one active scheduler instance and releases it on drain', async () => {
    const first = await setup()
    const second = await setup()
    await first.scheduler.start()
    await expect(second.scheduler.start()).rejects.toMatchObject({ code: 'RISK_MONITOR_LIFECYCLE_FAILED' })
    await expect(first.scheduler.start()).rejects.toMatchObject({ code: 'RISK_MONITOR_LIFECYCLE_FAILED' })
    await stop(first.scheduler)
    await second.scheduler.start()
    await stop(second.scheduler)
  })

  it('stops timers on stopAcceptingSchedules and ignores a late timer callback', async () => {
    const { scheduler, store, clock, timers } = await setup()
    await scheduler.start()
    const pending = timers.pending[0]!
    await scheduler.stopAcceptingSchedules()
    expect(timers.pending).toHaveLength(0)
    expect(timers.cancelled).toContain(pending.handle)
    clock.set('2026-01-01T00:10:00.000Z')
    pending.callback()
    await scheduler.drainInFlightOrReleaseLeases()
    expect(await store.listInspectionCyclesBySchedule('sched-5m')).toHaveLength(1)
  })

  it('drains in-flight reconciliation before releasing the scheduler', async () => {
    let release!: () => void
    const gate = new Promise<void>((resolve) => { release = resolve })
    const inner = new InMemoryConfigStore()
    let blockCreate = false
    const store: ConfigStorePort = {
      listConfigSnapshots: () => inner.listConfigSnapshots(),
      getConfigSnapshot: id => inner.getConfigSnapshot(id),
      getConfigSnapshotByVersion: version => inner.getConfigSnapshotByVersion(version),
      getActiveConfigSnapshot: () => inner.getActiveConfigSnapshot(),
      commitConfigSnapshot: commit => inner.commitConfigSnapshot(commit),
      recordConfigAudit: record => inner.recordConfigAudit(record),
      findAuditRefByRequestId: requestId => inner.findAuditRefByRequestId(requestId),
      getAdminCommand: id => inner.getAdminCommand(id),
      listAdminCommands: () => inner.listAdminCommands(),
      recordRejectedAdminCommand: (command, audit) => inner.recordRejectedAdminCommand(command, audit),
      recoverAdminCommand: (update, audit) => inner.recoverAdminCommand(update, audit),
      getAdminNonce: (operator, nonce) => inner.getAdminNonce(operator, nonce),
      saveAdminCommand: command => inner.saveAdminCommand(command),
      claimAdminCommand: (command, nonce) => inner.claimAdminCommand(command, nonce),
      finalizeAdminCommand: update => inner.finalizeAdminCommand(update),
      getInspectionCycleByIdempotencyKey: hash => inner.getInspectionCycleByIdempotencyKey(hash),
      createInspectionCycleIfAbsent: async (cycle) => {
        if (blockCreate) await gate
        return inner.createInspectionCycleIfAbsent(cycle)
      },
      getInspectionCycle: id => inner.getInspectionCycle(id),
      listInspectionCyclesBySchedule: scheduleId => inner.listInspectionCyclesBySchedule(scheduleId),
      updateInspectionCycle: cycle => inner.updateInspectionCycle(cycle),
    }
    const { scheduler, clock } = await setup({ store })
    await scheduler.start()
    clock.set('2026-01-01T00:10:00.000Z')
    blockCreate = true
    const ticking = scheduler.tick()
    await Promise.resolve()
    await Promise.resolve()
    await scheduler.stopAcceptingSchedules()
    await scheduler.stopClaimingTasks()
    let drained = false
    const draining = scheduler.drainInFlightOrReleaseLeases().then(() => { drained = true })
    await Promise.resolve()
    await Promise.resolve()
    expect(drained).toBe(false)
    release()
    await ticking
    await draining
    expect(drained).toBe(true)
  })
})
