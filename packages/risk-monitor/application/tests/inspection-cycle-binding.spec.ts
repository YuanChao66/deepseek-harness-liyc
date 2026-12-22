import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigStore,
  InspectionCycleBindingService,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

async function setup() {
  let current: BusinessConfig = makeTestBusinessConfig()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const store = new InMemoryConfigStore()
  const clock = new FixedClock()
  const idGenerator = new SequentialIdGenerator()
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
  const cycles = new InspectionCycleBindingService({ configService, store, clock, idGenerator })
  return {
    configService,
    cycles,
    store,
    setConfig: (next: BusinessConfig) => { current = next },
  }
}

const window = {
  scheduleId: 'sched-5m',
  windowStart: '2026-01-01T00:00:00.000Z',
  windowEnd: '2026-01-01T00:05:00.000Z',
}

describe('InspectionCycleBindingService', () => {
  it('fixes the active configuration snapshot when creating a cycle', async () => {
    const { configService, cycles } = await setup()
    const active = await configService.getActiveSnapshot()
    const result = await cycles.bindWindow(window)
    expect(result.created).toBe(true)
    expect(result.cycle.snapshotId).toBe(active?.configSnapshotId)
    expect(result.cycle.scheduleSnapshotHash).toBe(active?.scheduleSnapshotHash)
    expect(result.cycle.status).toBe('PENDING')
    expect(result.cycle.createdBy).toBe('SCHEDULER')
  })

  it('returns the existing cycle and original snapshot for the same schedule window after a hot reload', async () => {
    const { configService, cycles, setConfig } = await setup()
    const first = await cycles.bindWindow(window)
    const next = structuredClone(makeTestBusinessConfig())
    next.sources[0]!.credentialRef = 'credential-ref/mysql-ro-v2'
    setConfig(next)
    await configService.reload({ expectedVersion: 1, reason: 'update', operator: 'admin-1' })
    const repeated = await cycles.bindWindow(window)
    expect(repeated.created).toBe(false)
    expect(repeated.cycle.cycleId).toBe(first.cycle.cycleId)
    expect(repeated.cycle.snapshotId).toBe(first.cycle.snapshotId)
    expect(repeated.cycle.snapshotId).not.toBe((await configService.getActiveSnapshot())?.configSnapshotId)
    expect((await configService.resolveBinding(repeated.cycle.snapshotId)).snapshot.version).toBe(1)
  })

  it('uses the new snapshot for a new window after a hot reload without changing the old cycle', async () => {
    const { configService, cycles, setConfig } = await setup()
    const first = await cycles.bindWindow(window)
    const next = structuredClone(makeTestBusinessConfig())
    next.sources[0]!.credentialRef = 'credential-ref/mysql-ro-v2'
    setConfig(next)
    await configService.reload({ expectedVersion: 1, reason: 'update', operator: 'admin-1' })
    const later = await cycles.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T00:05:00.000Z',
      windowEnd: '2026-01-01T00:10:00.000Z',
    })
    expect(later.created).toBe(true)
    expect(later.cycle.snapshotId).not.toBe(first.cycle.snapshotId)
    expect((await configService.resolveBinding(later.cycle.snapshotId)).snapshot.version).toBe(2)
    expect((await configService.resolveBinding(first.cycle.snapshotId)).snapshot.version).toBe(1)
  })

  it('creates exactly one cycle for concurrent bindings of the same window', async () => {
    const { cycles } = await setup()
    const [first, second] = await Promise.all([cycles.bindWindow(window), cycles.bindWindow(window)])
    expect([first.created, second.created].filter(Boolean)).toHaveLength(1)
    expect(first.cycle.cycleId).toBe(second.cycle.cycleId)
    expect(first.cycle.snapshotId).toBe(second.cycle.snapshotId)
  })
})
