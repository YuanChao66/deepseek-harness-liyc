import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigStore,
  InspectionCycleBindingService,
  InspectionCycleCatchUpService,
  InspectionCycleStateMachine,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

async function setup() {
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const store = new InMemoryConfigStore()
  const clock = new FixedClock()
  const idGenerator = new SequentialIdGenerator()
  const configService = new ConfigService({
    loader: { loadAndValidate: async () => makeTestBusinessConfig() },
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
  const machine = new InspectionCycleStateMachine({ store, clock })
  const catchUp = new InspectionCycleCatchUpService({ configService, store, clock, idGenerator })
  return { configService, binding, machine, catchUp, store }
}

const request = {
  scheduleId: 'sched-5m',
  windowStart: '2026-01-01T00:00:00.000Z',
  windowEnd: '2026-01-01T00:05:00.000Z',
  reason: 'operator requested catch-up',
  operator: 'admin-1',
  commandId: 'cmd-1',
}

describe('InspectionCycleCatchUpService', () => {
  it('creates a catch-up cycle for a window without a cycle', async () => {
    const { catchUp, store } = await setup()
    const result = await catchUp.catchUp(request)
    expect(result.created).toBe(true)
    expect(result.reusedMissed).toBe(false)
    expect(result.cycle.status).toBe('PENDING')
    expect(result.cycle.triggerType).toBe('BACKFILL')
    expect(result.cycle.createdBy).toBe('ADMIN')
    expect(result.cycle.catchUp).toBe(true)
    expect(result.cycle.windowStart).toBe(request.windowStart)
    expect(result.cycle.windowEnd).toBe(request.windowEnd)
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(cycles).toHaveLength(1)
  })

  it('reuses a MISSED cycle for the same window, marks catchUp, and keeps its snapshot', async () => {
    const { binding, machine, catchUp, store } = await setup()
    const first = await binding.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: request.windowStart,
      windowEnd: request.windowEnd,
    })
    await machine.transition(first.cycle.cycleId, 'MARK_MISSED', { missedReason: 'scheduler offline' })
    const result = await catchUp.catchUp(request)
    expect(result.created).toBe(false)
    expect(result.reusedMissed).toBe(true)
    expect(result.cycle.cycleId).toBe(first.cycle.cycleId)
    expect(result.cycle.status).toBe('RUNNING')
    expect(result.cycle.catchUp).toBe(true)
    expect(result.cycle.snapshotId).toBe(first.cycle.snapshotId)
    expect(await store.listInspectionCyclesBySchedule('sched-5m')).toHaveLength(1)
  })

  it('rejects a terminal cycle in the same window with CYCLE_WINDOW_CONFLICT', async () => {
    const { binding, machine, catchUp, store } = await setup()
    const first = await binding.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: request.windowStart,
      windowEnd: request.windowEnd,
    })
    await machine.transition(first.cycle.cycleId, 'START')
    await machine.transition(first.cycle.cycleId, 'SUCCEED')
    await expect(catchUp.catchUp(request)).rejects.toMatchObject({ code: 'CYCLE_WINDOW_CONFLICT' })
    const cycles = await store.listInspectionCyclesBySchedule('sched-5m')
    expect(cycles).toHaveLength(1)
    expect(cycles[0]?.status).toBe('SUCCEEDED')
  })

  it('returns an existing PENDING or RUNNING cycle without creating a second one', async () => {
    const { binding, machine, catchUp, store } = await setup()
    const first = await binding.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: request.windowStart,
      windowEnd: request.windowEnd,
    })
    const pending = await catchUp.catchUp(request)
    expect(pending.created).toBe(false)
    expect(pending.cycle.cycleId).toBe(first.cycle.cycleId)
    expect(pending.cycle.status).toBe('PENDING')
    await machine.transition(first.cycle.cycleId, 'START')
    const running = await catchUp.catchUp(request)
    expect(running.created).toBe(false)
    expect(running.cycle.cycleId).toBe(first.cycle.cycleId)
    expect(running.cycle.status).toBe('RUNNING')
    expect(await store.listInspectionCyclesBySchedule('sched-5m')).toHaveLength(1)
  })

  it('is idempotent for the same window across repeated catch-up requests', async () => {
    const { catchUp, store } = await setup()
    const first = await catchUp.catchUp(request)
    const second = await catchUp.catchUp({ ...request, commandId: 'cmd-2' })
    expect(second.created).toBe(false)
    expect(second.cycle.cycleId).toBe(first.cycle.cycleId)
    expect(await store.listInspectionCyclesBySchedule('sched-5m')).toHaveLength(1)
  })

  it('rejects an unknown schedule, wrong window length, and non-occurrence window start', async () => {
    const { catchUp } = await setup()
    await expect(catchUp.catchUp({ ...request, scheduleId: 'other' }))
      .rejects.toMatchObject({ code: 'CYCLE_WINDOW_INVALID' })
    await expect(catchUp.catchUp({ ...request, windowEnd: '2026-01-01T00:06:00.000Z' }))
      .rejects.toMatchObject({ code: 'CYCLE_WINDOW_INVALID' })
    await expect(catchUp.catchUp({
      ...request,
      windowStart: '2026-01-01T00:01:00.000Z',
      windowEnd: '2026-01-01T00:06:00.000Z',
    })).rejects.toMatchObject({ code: 'CYCLE_WINDOW_INVALID' })
  })
})
