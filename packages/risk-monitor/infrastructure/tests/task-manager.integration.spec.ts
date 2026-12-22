import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  QueryTaskStatusService,
  TaskManager,
  type NonPeriodicTaskEnqueueRequest,
  type PeriodicTaskEnqueueRequest,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { ConcurrencyConfig, Task } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { makeInspectionCycle, makeOutbox } from './persistence-fixtures.ts'

const T0 = '2026-01-01T00:00:00.000Z'
const T1 = '2026-01-01T00:05:00.000Z'
const T5 = '2026-01-01T00:25:00.000Z'
const BUDGETS: ConcurrencyConfig = { global: 8, collection: 3, evaluation: 2, notification: 1, report: 1 }

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c1-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

interface Harness {
  adapter: SqlitePersistenceAdapter
  manager: TaskManager
  setNow: (value: string) => void
  setBudgets: (value: ConcurrencyConfig) => void
}

async function createHarness(budgets: ConcurrencyConfig = BUDGETS): Promise<Harness> {
  const sqlitePath = await tempDbPath()
  let now = T0
  const adapter = new SqlitePersistenceAdapter(sqlitePath, () => now)
  adapters.push(adapter)
  await adapter.openAndMigrate()
  let currentBudgets = budgets
  let sequence = 0
  const manager = new TaskManager({
    writeTransaction: action => adapter.runWriteTransaction(tx => action(tx)),
    clock: { now: () => now },
    idGenerator: { nextId: prefix => `${prefix}-${++sequence}` },
    concurrency: () => currentBudgets,
  })
  return {
    adapter,
    manager,
    setNow: (value) => { now = value },
    setBudgets: (value) => { currentBudgets = value },
  }
}

function periodic(overrides: Partial<PeriodicTaskEnqueueRequest> = {}): PeriodicTaskEnqueueRequest {
  return {
    kind: 'periodic',
    scheduleId: 'sched-5m',
    cycleId: 'cycle-1',
    window: { start: T0, end: T1 },
    taskType: 'COLLECTION',
    sourceId: 'src-mysql-tx',
    mode: 'WINDOW',
    inputHash: 'input-hash-1',
    configSnapshotId: 'snapshot-1',
    maxAttempts: 3,
    deadlineAt: T5,
    ...overrides,
  }
}

function nonPeriodic(overrides: Partial<NonPeriodicTaskEnqueueRequest> = {}): NonPeriodicTaskEnqueueRequest {
  return {
    kind: 'non_periodic',
    triggerId: 'trigger-1',
    window: { start: T0, end: T1 },
    taskType: 'EVALUATION',
    sourceId: null,
    mode: null,
    inputHash: 'input-hash-2',
    configSnapshotId: 'snapshot-1',
    maxAttempts: 2,
    deadlineAt: T5,
    ...overrides,
  }
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) {
    await adapter.close()
  }
  for (const dir of dirs.splice(0)) {
    await rm(dir, { recursive: true, force: true })
  }
})

describe('risk-monitor C1 task manager integration', () => {
  it('returns a taskId from async enqueue and persists exactly one QUEUED task for a duplicate key', async () => {
    const { adapter, manager } = await createHarness()
    const first = await manager.enqueue(periodic())
    const second = await manager.enqueue(periodic())
    expect(first.task.taskId).toMatch(/^task-/)
    expect(second.reused).toBe(true)
    expect(second.task.taskId).toBe(first.task.taskId)
    const persisted = await adapter.getTask(first.task.taskId)
    expect(persisted).toMatchObject({
      taskId: first.task.taskId,
      taskType: 'COLLECTION',
      status: 'QUEUED',
      cycleId: 'cycle-1',
      triggerId: null,
      attempt: 0,
      progress: 0,
      deadlineAt: T5,
      version: 0,
    })
    const audits = await adapter.listAuditRecords('task.created')
    expect(audits).toHaveLength(1)
  })

  it('moves a crashed worker lease to UNKNOWN and refuses a direct retry', async () => {
    const { adapter, manager, setNow } = await createHarness()
    const { task } = await manager.enqueue(periodic())
    const claimed = await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 30_000 })
    expect(claimed.kind).toBe('CLAIMED')
    setNow(T1)
    const expired = await manager.expireLeases()
    expect(expired).toEqual([task.taskId])
    const persisted = await adapter.getTask(task.taskId)
    expect(persisted).toMatchObject({
      status: 'UNKNOWN',
      leaseOwner: null,
      leaseExpiresAt: null,
      error: { code: 'TASK_LEASE_EXPIRED', reasons: ['UNKNOWN'] },
    })
    expect(await manager.heartbeatTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'LEASE_LOST' })
    expect(await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'NOT_QUEUED' })
    expect(await adapter.listAuditRecords('task.lease_expired')).toHaveLength(1)
  })

  it('supports TASK_CANCEL through the admin-facing request and worker checkpoint', async () => {
    const { adapter, manager } = await createHarness()
    const running = await manager.enqueue(periodic({ sourceId: 'src-running' }))
    await manager.claimTask(running.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    const requested = await manager.requestCancel(running.task.taskId, 'operator cancel', { expectedVersion: 1 })
    expect(requested).toMatchObject({ status: 'RUNNING', cancelReason: 'operator cancel', version: 2 })
    expect(await manager.completeTask(running.task.taskId, 'worker-1', { status: 'SUCCEEDED' }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CANCEL_REQUESTED' })
    const cancelled = await manager.checkpointCancellation(running.task.taskId, 'worker-1')
    expect(cancelled).toMatchObject({
      status: 'CANCELLED',
      error: { code: 'CANCELLED_BY_OPERATOR', reasons: ['CANCELLED_BY_OPERATOR'] },
      leaseOwner: null,
    })
    expect(await adapter.getTask(running.task.taskId)).toMatchObject({ status: 'CANCELLED' })
    expect(await adapter.listAuditRecords('task.cancel_requested')).toHaveLength(1)
    expect(await adapter.listAuditRecords('task.cancelled')).toHaveLength(1)

    const queued = await manager.enqueue(periodic({ sourceId: 'src-queued' }))
    await manager.requestCancel(queued.task.taskId, 'cancel before start')
    const cancelledQueued = await manager.checkpointCancellation(queued.task.taskId)
    expect(cancelledQueued).toMatchObject({ status: 'CANCELLED', progress: 100 })
  })

  it('enforces the five concurrency budgets over persisted RUNNING tasks', async () => {
    const { manager } = await createHarness()
    const collectionTasks = await Promise.all([
      manager.enqueue(periodic({ sourceId: 'src-1' })),
      manager.enqueue(periodic({ sourceId: 'src-2' })),
      manager.enqueue(periodic({ sourceId: 'src-3' })),
      manager.enqueue(periodic({ sourceId: 'src-4' })),
    ])
    const evaluationTasks = await Promise.all([
      manager.enqueue(nonPeriodic({ triggerId: 'trigger-e1', inputHash: 'hash-e1' })),
      manager.enqueue(nonPeriodic({ triggerId: 'trigger-e2', inputHash: 'hash-e2' })),
      manager.enqueue(nonPeriodic({ triggerId: 'trigger-e3', inputHash: 'hash-e3' })),
    ])
    const notificationTasks = await Promise.all([
      manager.enqueue(nonPeriodic({ taskType: 'NOTIFICATION', triggerId: 'trigger-n1', inputHash: 'hash-n1' })),
      manager.enqueue(nonPeriodic({ taskType: 'NOTIFICATION', triggerId: 'trigger-n2', inputHash: 'hash-n2' })),
    ])
    const reportTasks = await Promise.all([
      manager.enqueue(nonPeriodic({ taskType: 'REPORT', triggerId: 'trigger-r1', inputHash: 'hash-r1' })),
      manager.enqueue(nonPeriodic({ taskType: 'REPORT', triggerId: 'trigger-r2', inputHash: 'hash-r2' })),
    ])
    const claim = (task: Task) => manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    expect((await claim(collectionTasks[0]!.task)).kind).toBe('CLAIMED')
    expect((await claim(collectionTasks[1]!.task)).kind).toBe('CLAIMED')
    expect((await claim(collectionTasks[2]!.task)).kind).toBe('CLAIMED')
    expect(await claim(collectionTasks[3]!.task)).toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    expect((await claim(evaluationTasks[0]!.task)).kind).toBe('CLAIMED')
    expect((await claim(evaluationTasks[1]!.task)).kind).toBe('CLAIMED')
    expect(await claim(evaluationTasks[2]!.task)).toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    expect((await claim(notificationTasks[0]!.task)).kind).toBe('CLAIMED')
    expect(await claim(notificationTasks[1]!.task)).toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    expect((await claim(reportTasks[0]!.task)).kind).toBe('CLAIMED')
    expect(await claim(reportTasks[1]!.task)).toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
  })

  it('applies the global budget when it is tighter than the per-type budgets', async () => {
    const { manager } = await createHarness({ global: 5, collection: 3, evaluation: 2, notification: 1, report: 1 })
    const collectionTasks = await Promise.all([
      manager.enqueue(periodic({ sourceId: 'src-1' })),
      manager.enqueue(periodic({ sourceId: 'src-2' })),
      manager.enqueue(periodic({ sourceId: 'src-3' })),
    ])
    const evaluationTasks = await Promise.all([
      manager.enqueue(nonPeriodic({ triggerId: 'trigger-e1', inputHash: 'hash-e1' })),
      manager.enqueue(nonPeriodic({ triggerId: 'trigger-e2', inputHash: 'hash-e2' })),
    ])
    const notification = await manager.enqueue(nonPeriodic({ taskType: 'NOTIFICATION', triggerId: 'trigger-n1', inputHash: 'hash-n1' }))
    for (const task of [...collectionTasks, ...evaluationTasks]) {
      expect((await manager.claimTask(task.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })).kind).toBe('CLAIMED')
    }
    expect(await manager.claimTask(notification.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    const first = collectionTasks[0]!.task
    expect((await manager.completeTask(first.taskId, 'worker-1', { status: 'SUCCEEDED' })).kind).toBe('COMPLETED')
    expect((await manager.claimTask(notification.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })).kind).toBe('CLAIMED')
  })

  it('queries a PARTIAL task and its cycle without side effects and keeps outbox rows intact', async () => {
    const { adapter, manager } = await createHarness()
    const { task } = await manager.enqueue(periodic())
    await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    await manager.updateProgress(task.taskId, 'worker-1', 60)
    const completed = await manager.completeTask(task.taskId, 'worker-1', {
      status: 'PARTIAL',
      resultRef: { coveredCount: 3, expectedCount: 5 },
      error: { code: 'PARTIAL_COVERAGE', message: 'Rows missing', reasons: ['PARTIAL_COVERAGE'] },
    })
    expect(completed.kind).toBe('COMPLETED')
    await adapter.putInspectionCycle(makeInspectionCycle({
      cycleId: 'cycle-1',
      status: 'RUNNING',
      taskIds: [task.taskId],
      snapshotId: 'snapshot-1',
    }))
    await adapter.enqueueOutbox(makeOutbox({ outboxId: 'outbox-task-1' }))
    const auditsBefore = await adapter.listAuditRecords()
    const beforeTask = await adapter.getTask(task.taskId)
    const service = new QueryTaskStatusService({ getStore: () => adapter })
    const taskOutput = await service.query({ taskId: task.taskId, taskType: 'COLLECTION' })
    expect(taskOutput).toMatchObject({
      taskStatus: 'PARTIAL',
      progress: 100,
      attempt: 1,
      collectionStatus: {
        status: 'PARTIAL',
        coveredCount: 3,
        expectedCount: 5,
        reasons: ['PARTIAL_COVERAGE'],
      },
      error: { code: 'PARTIAL_COVERAGE', reasons: ['PARTIAL_COVERAGE'] },
    })
    const cycleOutput = await service.query({ taskId: 'cycle-1', taskType: 'CYCLE' })
    expect(cycleOutput).toMatchObject({
      taskId: 'cycle-1',
      taskType: 'CYCLE',
      taskStatus: 'RUNNING',
      collectionStatus: null,
      progress: 100,
      configSnapshotId: 'snapshot-1',
      attempt: null,
      deadlineAt: null,
    })
    expect(await adapter.listAuditRecords()).toEqual(auditsBefore)
    expect(await adapter.getTask(task.taskId)).toEqual(beforeTask)
    expect(await adapter.listOutbox()).toHaveLength(1)
    expect(await adapter.getOutbox('outbox-task-1')).not.toBeNull()
  })
})
