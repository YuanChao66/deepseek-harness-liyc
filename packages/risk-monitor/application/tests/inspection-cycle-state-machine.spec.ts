import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigStore,
  InspectionCycleBindingService,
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
  const { cycle } = await binding.bindWindow({
    scheduleId: 'sched-5m',
    windowStart: '2026-01-01T00:00:00.000Z',
    windowEnd: '2026-01-01T00:05:00.000Z',
  })
  return { store, machine, cycle }
}

const failure = { code: 'COLLECTION_FAILED', message: 'collection failed', reasons: [] }

describe('InspectionCycleStateMachine', () => {
  it('drives a cycle from PENDING through RUNNING to SUCCEEDED with completedAt', async () => {
    const { machine, cycle } = await setup()
    const running = await machine.transition(cycle.cycleId, 'START')
    expect(running.status).toBe('RUNNING')
    expect(running.completedAt ?? null).toBeNull()
    const done = await machine.transition(cycle.cycleId, 'SUCCEED')
    expect(done.status).toBe('SUCCEEDED')
    expect(done.completedAt).toBe('2026-01-01T00:00:00.000Z')
  })

  it('records PARTIAL, FAILED, CANCELLED, UNKNOWN, and recovery transitions with their fields', async () => {
    const partial = await setup()
    await partial.machine.transition(partial.cycle.cycleId, 'START')
    const partialCycle = await partial.machine.transition(partial.cycle.cycleId, 'PARTIAL', { error: failure })
    expect(partialCycle.status).toBe('PARTIAL')
    expect(partialCycle.error).toEqual(failure)
    expect(partialCycle.completedAt).toBe('2026-01-01T00:00:00.000Z')
    const retried = await partial.machine.transition(partial.cycle.cycleId, 'RETRY')
    expect(retried.status).toBe('RUNNING')
    expect(retried.completedAt ?? null).toBeNull()
    expect(retried.error ?? null).toBeNull()

    const failed = await setup()
    await failed.machine.transition(failed.cycle.cycleId, 'START')
    const failedCycle = await failed.machine.transition(failed.cycle.cycleId, 'FAIL', { error: failure })
    expect(failedCycle.status).toBe('FAILED')
    expect(failedCycle.error).toEqual(failure)

    const unknown = await setup()
    await unknown.machine.transition(unknown.cycle.cycleId, 'START')
    const unknownCycle = await unknown.machine.transition(unknown.cycle.cycleId, 'MARK_UNKNOWN', { error: failure })
    expect(unknownCycle.status).toBe('UNKNOWN')
    expect(unknownCycle.error).toEqual(failure)
    const recovered = await unknown.machine.transition(unknown.cycle.cycleId, 'RECOVER')
    expect(recovered.status).toBe('RUNNING')
    expect(recovered.completedAt ?? null).toBeNull()

    const cancelled = await setup()
    const cancelledCycle = await cancelled.machine.transition(cancelled.cycle.cycleId, 'CANCEL')
    expect(cancelledCycle.status).toBe('CANCELLED')
    expect(cancelledCycle.completedAt).toBe('2026-01-01T00:00:00.000Z')
  })

  it('marks PENDING as MISSED with a reason and reuses it on CATCHUP with catchUp=true', async () => {
    const { machine, cycle } = await setup()
    const missed = await machine.transition(cycle.cycleId, 'MARK_MISSED', { missedReason: 'scheduler was offline' })
    expect(missed.status).toBe('MISSED')
    expect(missed.missedReason).toBe('scheduler was offline')
    expect(missed.completedAt).toBe('2026-01-01T00:00:00.000Z')
    expect(missed.catchUp).toBe(false)
    const caughtUp = await machine.transition(cycle.cycleId, 'CATCHUP')
    expect(caughtUp.cycleId).toBe(cycle.cycleId)
    expect(caughtUp.status).toBe('RUNNING')
    expect(caughtUp.catchUp).toBe(true)
    expect(caughtUp.completedAt ?? null).toBeNull()
    expect(caughtUp.snapshotId).toBe(cycle.snapshotId)
  })

  it('rejects illegal transitions without mutating the stored cycle', async () => {
    const { machine, store, cycle } = await setup()
    await expect(machine.transition(cycle.cycleId, 'SUCCEED'))
      .rejects.toMatchObject({ code: 'ILLEGAL_TRANSITION' })
    const stored = await store.getInspectionCycle(cycle.cycleId)
    expect(stored?.status).toBe('PENDING')
    await machine.transition(cycle.cycleId, 'START')
    await expect(machine.transition(cycle.cycleId, 'START'))
      .rejects.toMatchObject({ code: 'ILLEGAL_TRANSITION' })
    await expect(machine.transition('missing-cycle', 'START'))
      .rejects.toMatchObject({ code: 'NOT_FOUND' })
  })
})
