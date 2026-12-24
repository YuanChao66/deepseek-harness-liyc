import { describe, expect, it } from 'vitest'
import {
  TaskManager,
  type NonPeriodicTaskEnqueueRequest,
  type PeriodicTaskEnqueueRequest,
  type TaskWriteTransaction,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  computeIdempotencyKeyHash,
  taskSchema,
  type AuditRecord,
  type ConcurrencyConfig,
  type Task,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { TaskLease } from '@deepseek-ai/dsh-risk-monitor-application'

const T0 = '2026-01-01T00:00:00.000Z'
const T0_30 = '2026-01-01T00:00:30.000Z'
const T0_60 = '2026-01-01T00:01:00.000Z'
const T1 = '2026-01-01T00:05:00.000Z'
const T2 = '2026-01-01T00:10:00.000Z'
const T5 = '2026-01-01T00:25:00.000Z'
const BUDGETS: ConcurrencyConfig = { global: 8, collection: 3, evaluation: 2, notification: 1, report: 1 }

class MemoryTaskStore {
  readonly tasks = new Map<string, Task>()
  readonly leases = new Map<string, TaskLease>()
  readonly audits: AuditRecord[] = []

  async writeTransaction<T>(action: (tx: TaskWriteTransaction) => T | Promise<T>): Promise<T> {
    const tx: TaskWriteTransaction = {
      getTask: taskId => this.tasks.get(taskId) ?? null,
      putTask: (task) => { this.tasks.set(task.taskId, task) },
      getTaskByIdempotencyKeyHash: hash =>
        [...this.tasks.values()].find(task => task.idempotencyKeyHash === hash) ?? null,
      listTasksByStatus: status => [...this.tasks.values()].filter(task => task.status === status),
      getTaskLease: taskId => this.leases.get(taskId) ?? null,
      putTaskLease: (lease) => { this.leases.set(lease.taskId, lease) },
      deleteTaskLease: (taskId) => { this.leases.delete(taskId) },
      insertAuditRecord: (record) => { this.audits.push(record) },
    }
    return await action(tx)
  }
}

function createHarness(concurrency: ConcurrencyConfig | (() => ConcurrencyConfig) = () => BUDGETS) {
  const store = new MemoryTaskStore()
  let now = T0
  let sequence = 0
  const manager = new TaskManager({
    writeTransaction: action => store.writeTransaction(action),
    clock: { now: () => now },
    idGenerator: { nextId: prefix => `${prefix}-${++sequence}` },
    concurrency,
  })
  return {
    store,
    manager,
    setNow: (value: string) => { now = value },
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

describe('TaskManager', () => {
  it('enqueues a periodic task in QUEUED state with a fixed deadline and frozen idempotency hash', async () => {
    const { store, manager } = createHarness()
    const result = await manager.enqueue(periodic())
    expect(result.reused).toBe(false)
    expect(result.task).toMatchObject({
      taskId: 'task-1',
      taskType: 'COLLECTION',
      status: 'QUEUED',
      cycleId: 'cycle-1',
      triggerId: null,
      mode: 'WINDOW',
      sourceId: 'src-mysql-tx',
      configSnapshotId: 'snapshot-1',
      attempt: 0,
      maxAttempts: 3,
      progress: 0,
      deadlineAt: T5,
      createdAt: T0,
      updatedAt: T0,
      version: 0,
    })
    expect(result.task.idempotencyKeyHash).toBe(computeIdempotencyKeyHash('periodic_task', {
      scheduleId: 'sched-5m',
      windowStart: T0,
      windowEnd: T1,
      taskType: 'COLLECTION',
      sourceId: 'src-mysql-tx',
      mode: 'WINDOW',
    }))
    expect(store.tasks.size).toBe(1)
    expect(store.audits.map(record => record.action)).toEqual(['task.created'])
  })

  it('reuses the original task for the same periodic key and input hash even when the snapshot changes', async () => {
    const { store, manager } = createHarness()
    const first = await manager.enqueue(periodic())
    const second = await manager.enqueue(periodic({ configSnapshotId: 'snapshot-2' }))
    expect(second.reused).toBe(true)
    expect(second.task.taskId).toBe(first.task.taskId)
    expect(second.task.configSnapshotId).toBe('snapshot-1')
    expect(store.tasks.size).toBe(1)
    expect(store.audits).toHaveLength(1)
  })

  it('rejects the same periodic key with a different input hash as an idempotency conflict', async () => {
    const { store, manager } = createHarness()
    await manager.enqueue(periodic())
    await expect(manager.enqueue(periodic({ inputHash: 'other-input-hash' }))).rejects.toMatchObject({
      code: 'IDEMPOTENCY_CONFLICT',
    })
    expect(store.tasks.size).toBe(1)
  })

  it('keys non-periodic tasks by trigger, type, input hash, and config snapshot', async () => {
    const { manager } = createHarness()
    const first = await manager.enqueue(nonPeriodic())
    expect(first.task.idempotencyKeyHash).toBe(computeIdempotencyKeyHash('non_periodic_task', {
      triggerId: 'trigger-1',
      taskType: 'EVALUATION',
      inputHash: 'input-hash-2',
      configSnapshotId: 'snapshot-1',
    }))
    const duplicate = await manager.enqueue(nonPeriodic({ window: { start: T1, end: T2 } }))
    expect(duplicate.reused).toBe(true)
    expect(duplicate.task.taskId).toBe(first.task.taskId)
    const otherSnapshot = await manager.enqueue(nonPeriodic({ configSnapshotId: 'snapshot-2' }))
    expect(otherSnapshot.reused).toBe(false)
    expect(otherSnapshot.task.taskId).not.toBe(first.task.taskId)
    const otherHash = await manager.enqueue(nonPeriodic({ inputHash: 'input-hash-3' }))
    expect(otherHash.reused).toBe(false)
    expect(otherHash.task.taskId).not.toBe(first.task.taskId)
  })

  it('validates task requests at enqueue', async () => {
    const { manager } = createHarness()
    await expect(manager.enqueue(periodic({ mode: null }))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.enqueue(nonPeriodic({ mode: 'WINDOW' }))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.enqueue(periodic({ maxAttempts: 0 }))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.enqueue(periodic({ deadlineAt: 'not-a-time' }))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.enqueue(periodic({ window: { start: T1, end: T0 } }))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    const ok = await manager.enqueue(nonPeriodic({ taskType: 'REPORT', inputHash: 'report-input' }))
    expect(ok.task.taskType).toBe('REPORT')
    expect(ok.task.mode).toBeNull()
  })

  it('claims a queued task with lease, owner, and attempt', async () => {
    const { store, manager } = createHarness()
    const { task } = await manager.enqueue(periodic())
    const claimed = await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    expect(claimed.kind).toBe('CLAIMED')
    if (claimed.kind !== 'CLAIMED') throw new Error('expected claim')
    expect(claimed.task).toMatchObject({
      status: 'RUNNING',
      leaseOwner: 'worker-1',
      leaseExpiresAt: T0_60,
      startedAt: T0,
      attempt: 1,
      version: 1,
    })
    expect(store.leases.get(task.taskId)).toEqual({
      taskId: task.taskId,
      leaseOwner: 'worker-1',
      acquiredAt: T0,
      expiresAt: T0_60,
      heartbeatAt: T0,
    })
    const second = await manager.claimTask(task.taskId, 'worker-2', { leaseDurationMs: 60_000 })
    expect(second).toMatchObject({ kind: 'CONFLICT', reason: 'NOT_QUEUED' })
    const missing = await manager.claimTask('missing-task', 'worker-1', { leaseDurationMs: 60_000 })
    expect(missing).toEqual({ kind: 'NOT_FOUND' })
    expect(store.audits.map(record => record.action)).toContain('task.lease_claimed')
  })

  it('renews the lease on heartbeat and rejects a stale owner', async () => {
    const { manager, setNow } = createHarness()
    const { task } = await manager.enqueue(periodic())
    await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    setNow(T0_30)
    const renewed = await manager.heartbeatTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    expect(renewed.kind).toBe('RENEWED')
    if (renewed.kind !== 'RENEWED') throw new Error('expected renewal')
    expect(renewed.task.leaseExpiresAt).toBe('2026-01-01T00:01:30.000Z')
    expect(renewed.task.version).toBe(1)
    setNow(T0_60)
    const stale = await manager.heartbeatTask(task.taskId, 'worker-2', { leaseDurationMs: 60_000 })
    expect(stale).toMatchObject({ kind: 'LEASE_LOST' })
    expect(await manager.heartbeatTask('missing-task', 'worker-1', { leaseDurationMs: 60_000 })).toEqual({ kind: 'NOT_FOUND' })
  })

  it('expires overdue leases into UNKNOWN and blocks a direct retry', async () => {
    const { store, manager, setNow } = createHarness()
    const first = await manager.enqueue(periodic({ sourceId: 'src-1' }))
    const second = await manager.enqueue(periodic({ sourceId: 'src-2' }))
    await manager.claimTask(first.task.taskId, 'worker-1', { leaseDurationMs: 30_000 })
    setNow(T1)
    const claimed = await manager.claimTask(second.task.taskId, 'worker-2', { leaseDurationMs: 60_000 })
    expect(claimed.kind).toBe('CLAIMED')
    const expired = store.tasks.get(first.task.taskId)!
    expect(expired.status).toBe('UNKNOWN')
    expect(expired.error).toMatchObject({ code: 'TASK_LEASE_EXPIRED', reasons: ['UNKNOWN'] })
    expect(expired.leaseOwner).toBeNull()
    expect(expired.leaseExpiresAt).toBeNull()
    expect(store.leases.has(first.task.taskId)).toBe(false)
    expect(store.audits.map(record => record.action)).toContain('task.lease_expired')
    expect(await manager.heartbeatTask(first.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'LEASE_LOST' })
    expect(await manager.claimTask(first.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'NOT_QUEUED' })
  })

  it('expires overdue leases through expireLeases and returns the expired task ids', async () => {
    const { manager, setNow } = createHarness()
    const { task } = await manager.enqueue(periodic())
    await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 30_000 })
    setNow(T0_60)
    expect(await manager.expireLeases()).toEqual([task.taskId])
    expect(await manager.expireLeases()).toEqual([])
  })

  it('enforces the five concurrency budgets and re-reads dynamic config per claim', async () => {
    let budgets: ConcurrencyConfig = { global: 8, collection: 1, evaluation: 1, notification: 1, report: 1 }
    const { manager, setNow } = createHarness(() => budgets)
    const c1 = await manager.enqueue(periodic({ sourceId: 'src-1' }))
    const c2 = await manager.enqueue(periodic({ sourceId: 'src-2' }))
    const e1 = await manager.enqueue(nonPeriodic({ triggerId: 'trigger-e1', inputHash: 'hash-e1' }))
    const e2 = await manager.enqueue(nonPeriodic({ triggerId: 'trigger-e2', inputHash: 'hash-e2' }))
    const n1 = await manager.enqueue(nonPeriodic({ taskType: 'NOTIFICATION', triggerId: 'trigger-n1', inputHash: 'hash-n1' }))
    const n2 = await manager.enqueue(nonPeriodic({ taskType: 'NOTIFICATION', triggerId: 'trigger-n2', inputHash: 'hash-n2' }))
    const r1 = await manager.enqueue(nonPeriodic({ taskType: 'REPORT', triggerId: 'trigger-r1', inputHash: 'hash-r1' }))
    const r2 = await manager.enqueue(nonPeriodic({ taskType: 'REPORT', triggerId: 'trigger-r2', inputHash: 'hash-r2' }))
    expect((await manager.claimTask(c1.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })).kind).toBe('CLAIMED')
    expect(await manager.claimTask(c2.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    expect((await manager.claimTask(e1.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })).kind).toBe('CLAIMED')
    expect(await manager.claimTask(e2.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    expect((await manager.claimTask(n1.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })).kind).toBe('CLAIMED')
    expect(await manager.claimTask(n2.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    expect((await manager.claimTask(r1.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })).kind).toBe('CLAIMED')
    expect(await manager.claimTask(r2.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    budgets = { global: 4, collection: 2, evaluation: 2, notification: 2, report: 2 }
    expect(await manager.claimTask(c2.task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CONCURRENCY_LIMIT' })
    const completed = await manager.completeTask(c1.task.taskId, 'worker-1', { status: 'SUCCEEDED' })
    expect(completed.kind).toBe('COMPLETED')
    setNow(T0_30)
    expect((await manager.claimTask(c2.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })).kind).toBe('CLAIMED')
  })

  it('updates progress monotonically for the lease owner', async () => {
    const { manager } = createHarness()
    const { task } = await manager.enqueue(periodic())
    expect(await manager.updateProgress(task.taskId, 'worker-1', 10)).toMatchObject({ kind: 'LEASE_LOST' })
    await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    const first = await manager.updateProgress(task.taskId, 'worker-1', 40)
    expect(first.kind).toBe('UPDATED')
    if (first.kind !== 'UPDATED') throw new Error('expected update')
    expect(first.task).toMatchObject({ progress: 40, version: 2 })
    expect((await manager.updateProgress(task.taskId, 'worker-1', 70))).toMatchObject({ kind: 'UPDATED' })
    await expect(manager.updateProgress(task.taskId, 'worker-1', 60)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.updateProgress(task.taskId, 'worker-1', 101)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.updateProgress(task.taskId, 'worker-1', 50.5)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    expect(await manager.updateProgress(task.taskId, 'worker-2', 80)).toMatchObject({ kind: 'LEASE_LOST' })
    expect(await manager.updateProgress('missing-task', 'worker-1', 80)).toEqual({ kind: 'NOT_FOUND' })
  })

  it('completes tasks with terminal status, PARTIAL reasons, and deadline timeout', async () => {
    const { store, manager, setNow } = createHarness()
    const ok = await manager.enqueue(periodic({ sourceId: 'src-ok' }))
    await manager.claimTask(ok.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    const succeeded = await manager.completeTask(ok.task.taskId, 'worker-1', {
      status: 'SUCCEEDED',
      resultRef: { coveredCount: 5, expectedCount: 5 },
    })
    expect(succeeded.kind).toBe('COMPLETED')
    if (succeeded.kind !== 'COMPLETED') throw new Error('expected completion')
    expect(succeeded.task).toMatchObject({
      status: 'SUCCEEDED',
      progress: 100,
      finishedAt: T0,
      error: null,
      leaseOwner: null,
      leaseExpiresAt: null,
      resultRef: { coveredCount: 5, expectedCount: 5 },
    })
    expect(store.leases.has(ok.task.taskId)).toBe(false)
    expect(await manager.completeTask(ok.task.taskId, 'worker-1', { status: 'SUCCEEDED' }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'NOT_RUNNING' })

    const partial = await manager.enqueue(periodic({ sourceId: 'src-partial' }))
    await manager.claimTask(partial.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    await expect(manager.completeTask(partial.task.taskId, 'worker-1', { status: 'PARTIAL' }))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.completeTask(partial.task.taskId, 'worker-1', {
      status: 'PARTIAL',
      error: { code: 'PARTIAL_COVERAGE', message: 'Rows missing', reasons: [] },
    })).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    const completedPartial = await manager.completeTask(partial.task.taskId, 'worker-1', {
      status: 'PARTIAL',
      resultRef: { coveredCount: 3, expectedCount: 5 },
      error: { code: 'PARTIAL_COVERAGE', message: 'Rows missing', reasons: ['PARTIAL_COVERAGE', 'ROW_LIMIT'] },
    })
    expect(completedPartial).toMatchObject({
      kind: 'COMPLETED',
      task: {
        status: 'PARTIAL',
        error: { code: 'PARTIAL_COVERAGE', reasons: ['PARTIAL_COVERAGE', 'ROW_LIMIT'] },
      },
    })

    const failed = await manager.enqueue(periodic({ sourceId: 'src-failed' }))
    await manager.claimTask(failed.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    await expect(manager.completeTask(failed.task.taskId, 'worker-1', { status: 'FAILED' }))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    expect(await manager.completeTask(failed.task.taskId, 'worker-1', {
      status: 'FAILED',
      error: { code: 'DATA_SOURCE_UNAVAILABLE', message: 'MySQL down', reasons: ['DATA_SOURCE_UNAVAILABLE'] },
    })).toMatchObject({ kind: 'COMPLETED', task: { status: 'FAILED' } })

    const late = await manager.enqueue(periodic({ sourceId: 'src-late', deadlineAt: T1 }))
    await manager.claimTask(late.task.taskId, 'worker-1', { leaseDurationMs: 3_600_000 })
    setNow(T2)
    const timedOut = await manager.completeTask(late.task.taskId, 'worker-1', { status: 'SUCCEEDED' })
    expect(timedOut).toMatchObject({
      kind: 'COMPLETED',
      task: {
        status: 'TIMED_OUT',
        progress: 100,
        error: { code: 'DEADLINE_EXCEEDED', reasons: ['DEADLINE_EXCEEDED'] },
      },
    })
    expect(await manager.completeTask(late.task.taskId, 'worker-1', {
      status: 'FAILED',
      error: { code: 'DATA_SOURCE_UNAVAILABLE', message: 'Too late', reasons: ['DATA_SOURCE_UNAVAILABLE'] },
    })).toMatchObject({ kind: 'CONFLICT', reason: 'NOT_RUNNING' })
  })

  it('rejects completion from a stale owner or expired lease', async () => {
    const { manager, setNow } = createHarness()
    const { task } = await manager.enqueue(periodic())
    await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 30_000 })
    expect(await manager.completeTask(task.taskId, 'worker-2', { status: 'SUCCEEDED' }))
      .toMatchObject({ kind: 'LEASE_LOST' })
    setNow(T0_30)
    expect(await manager.completeTask(task.taskId, 'worker-1', { status: 'SUCCEEDED' }))
      .toMatchObject({ kind: 'LEASE_LOST' })
    expect(await manager.completeTask('missing-task', 'worker-1', { status: 'SUCCEEDED' }))
      .toEqual({ kind: 'NOT_FOUND' })
  })

  it('requests cancellation without changing execution status, then checkpoints to CANCELLED', async () => {
    const { store, manager } = createHarness()
    const queued = await manager.enqueue(periodic({ sourceId: 'src-queued' }))
    const requested = await manager.requestCancel(queued.task.taskId, 'operator requested', { expectedVersion: 0 })
    expect(requested).toMatchObject({
      status: 'QUEUED',
      cancelRequestedAt: T0,
      cancelReason: 'operator requested',
      version: 1,
    })
    const repeated = await manager.requestCancel(queued.task.taskId, 'operator requested')
    expect(repeated.version).toBe(1)
    const cancelled = await manager.checkpointCancellation(queued.task.taskId, undefined, T0)
    expect(cancelled).toMatchObject({
      status: 'CANCELLED',
      progress: 100,
      finishedAt: T0,
      error: { code: 'CANCELLED_BY_OPERATOR', reasons: ['CANCELLED_BY_OPERATOR'] },
      version: 2,
    })
    expect(store.audits.map(record => record.action)).toEqual([
      'task.created',
      'task.cancel_requested',
      'task.cancelled',
    ])
    await expect(manager.requestCancel(queued.task.taskId, 'again')).rejects.toMatchObject({ code: 'CONFLICT' })

    const running = await manager.enqueue(periodic({ sourceId: 'src-running' }))
    await manager.claimTask(running.task.taskId, 'worker-1', { leaseDurationMs: 60_000 })
    await manager.requestCancel(running.task.taskId, 'stop now')
    expect(await manager.completeTask(running.task.taskId, 'worker-1', { status: 'SUCCEEDED' }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'CANCEL_REQUESTED' })
    await expect(manager.checkpointCancellation(running.task.taskId, 'worker-2'))
      .rejects.toMatchObject({ code: 'CONFLICT' })
    const cancelledRunning = await manager.checkpointCancellation(running.task.taskId, 'worker-1')
    expect(cancelledRunning.status).toBe('CANCELLED')
    expect(cancelledRunning.leaseOwner).toBeNull()
    expect(store.leases.has(running.task.taskId)).toBe(false)
  })

  it('validates cancellation requests and checkpoints', async () => {
    const { manager } = createHarness()
    const { task } = await manager.enqueue(periodic())
    await expect(manager.requestCancel(task.taskId, '   ')).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(manager.requestCancel('missing-task', 'reason')).rejects.toMatchObject({ code: 'TASK_NOT_FOUND' })
    await expect(manager.requestCancel(task.taskId, 'reason', { expectedVersion: 9 }))
      .rejects.toMatchObject({ code: 'CONFLICT' })
    await expect(manager.checkpointCancellation(task.taskId)).rejects.toMatchObject({ code: 'CONFLICT' })
    await expect(manager.checkpointCancellation('missing-task')).rejects.toMatchObject({ code: 'TASK_NOT_FOUND' })
  })

  it('rejects claims once maxAttempts is exhausted and refuses cancellation of UNKNOWN tasks', async () => {
    const { store, manager, setNow } = createHarness()
    const { task } = await manager.enqueue(periodic())
    store.tasks.set(task.taskId, taskSchema.parse({ ...task, attempt: 1, maxAttempts: 1 }))
    expect(await manager.claimTask(task.taskId, 'worker-1', { leaseDurationMs: 60_000 }))
      .toMatchObject({ kind: 'CONFLICT', reason: 'MAX_ATTEMPTS' })

    const other = await manager.enqueue(periodic({ sourceId: 'src-other' }))
    await manager.claimTask(other.task.taskId, 'worker-1', { leaseDurationMs: 30_000 })
    setNow(T1)
    await manager.expireLeases()
    await expect(manager.requestCancel(other.task.taskId, 'too late')).rejects.toMatchObject({ code: 'CONFLICT' })
  })
})
