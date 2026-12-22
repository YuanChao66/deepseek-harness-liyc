import { describe, expect, it } from 'vitest'
import {
  QueryTaskStatusService,
  QueryTaskStatusUseCase,
  type QueryTaskStatusStore,
  type ToolUseCaseContext,
  type ToolUseCasePort,
  type ToolUseCaseResult,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  taskSchema,
  type InspectionCycle,
  type Task,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

const T0 = '2026-01-01T00:00:00.000Z'
const T1 = '2026-01-01T00:05:00.000Z'
const T2 = '2026-01-01T00:10:00.000Z'
const T5 = '2026-01-01T00:25:00.000Z'

function makeTask(overrides: Partial<Task> = {}): Task {
  return taskSchema.parse({
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    taskId: 'task-1',
    taskType: 'COLLECTION',
    status: 'QUEUED',
    cycleId: 'cycle-1',
    triggerId: null,
    inputHash: 'input-hash-1',
    window: { start: T0, end: T1 },
    mode: 'WINDOW',
    sourceId: 'source-1',
    configSnapshotId: 'snapshot-1',
    idempotencyKeyHash: 'a'.repeat(64),
    attempt: 0,
    maxAttempts: 3,
    progress: 0,
    deadlineAt: T5,
    startedAt: null,
    finishedAt: null,
    error: null,
    resultRef: null,
    leaseOwner: null,
    leaseExpiresAt: null,
    cancelRequestedAt: null,
    cancelReason: null,
    version: 0,
    ...overrides,
  })
}

function makeCycle(overrides: Partial<InspectionCycle> = {}): InspectionCycle {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    cycleId: 'cycle-1',
    scheduleId: 'sched-5m',
    windowStart: T0,
    windowEnd: T1,
    triggerType: 'SCHEDULE',
    status: 'PENDING',
    snapshotId: 'snapshot-1',
    scheduleSnapshotHash: 'b'.repeat(64),
    expectedComponents: ['JAVA'],
    taskIds: ['task-1', 'task-2'],
    createdBy: 'SCHEDULER',
    idempotencyKeyHash: 'c'.repeat(64),
    catchUp: false,
    ...overrides,
  }
}

class MemoryQueryStore implements QueryTaskStatusStore {
  readonly tasks = new Map<string, Task>()
  readonly cycles = new Map<string, InspectionCycle>()
  taskReads = 0
  cycleReads = 0
  async getTask(taskId: string): Promise<Task | null> {
    this.taskReads += 1
    return this.tasks.get(taskId) ?? null
  }
  async getInspectionCycle(cycleId: string): Promise<InspectionCycle | null> {
    this.cycleReads += 1
    return this.cycles.get(cycleId) ?? null
  }
}

function setup(task?: Task): { store: MemoryQueryStore; service: QueryTaskStatusService } {
  const store = new MemoryQueryStore()
  if (task !== undefined) store.tasks.set(task.taskId, task)
  const service = new QueryTaskStatusService({ getStore: () => store })
  return { store, service }
}

describe('QueryTaskStatusService', () => {
  it('reports task status separately from collection status and never pre-writes success', async () => {
    const queued = makeTask()
    const { service } = setup(queued)
    const output = await service.query({ taskId: 'task-1', taskType: 'COLLECTION' })
    expect(output).toMatchObject({
      taskId: 'task-1',
      taskType: 'COLLECTION',
      taskStatus: 'QUEUED',
      collectionStatus: null,
      progress: 0,
      attempt: null,
      cycleId: 'cycle-1',
      windowStart: T0,
      windowEnd: T1,
      configSnapshotId: 'snapshot-1',
      deadlineAt: T5,
      cancelRequestedAt: null,
      cancelReason: null,
      resultRef: null,
      error: null,
      createdAt: T0,
      startedAt: null,
      finishedAt: null,
    })

    const runningStore = new MemoryQueryStore()
    runningStore.tasks.set('task-1', makeTask({
      status: 'RUNNING',
      attempt: 1,
      progress: 40,
      startedAt: T0,
      leaseOwner: 'worker-1',
      leaseExpiresAt: T1,
    }))
    const running = await new QueryTaskStatusService({ getStore: () => runningStore })
      .query({ taskId: 'task-1', taskType: 'COLLECTION' })
    expect(running.taskStatus).toBe('RUNNING')
    expect(running.collectionStatus).toBeNull()
    expect(running.attempt).toBe(1)
    expect(running.progress).toBe(40)
  })

  it('maps terminal collection statuses with coverage counts and PARTIAL reasons', async () => {
    const succeeded = makeTask({
      status: 'SUCCEEDED',
      attempt: 1,
      progress: 100,
      startedAt: T0,
      finishedAt: T1,
      updatedAt: T1,
      resultRef: { coveredCount: 8, expectedCount: 8 },
    })
    const ok = await setup(succeeded).service.query({ taskId: 'task-1', taskType: 'COLLECTION' })
    expect(ok.collectionStatus).toEqual({
      status: 'SUCCEEDED',
      coveredCount: 8,
      expectedCount: 8,
      reasons: [],
      lastUpdatedAt: T1,
    })

    const partial = makeTask({
      status: 'PARTIAL',
      attempt: 1,
      progress: 100,
      startedAt: T0,
      finishedAt: T1,
      updatedAt: T1,
      resultRef: { coveredCount: 3, expectedCount: 8 },
      error: { code: 'PARTIAL_COVERAGE', message: 'Rows missing', reasons: ['PARTIAL_COVERAGE', 'ROW_LIMIT'] },
    })
    const partialOutput = await setup(partial).service.query({ taskId: 'task-1', taskType: 'COLLECTION' })
    expect(partialOutput.taskStatus).toBe('PARTIAL')
    expect(partialOutput.collectionStatus).toEqual({
      status: 'PARTIAL',
      coveredCount: 3,
      expectedCount: 8,
      reasons: ['PARTIAL_COVERAGE', 'ROW_LIMIT'],
      lastUpdatedAt: T1,
    })
    expect(partialOutput.error).toEqual(partial.error)

    const failureReasons = {
      FAILED: 'PERSISTENCE_FAILED',
      CANCELLED: 'CANCELLED_BY_OPERATOR',
      TIMED_OUT: 'DEADLINE_EXCEEDED',
      UNKNOWN: 'UNKNOWN',
    } as const
    for (const status of ['FAILED', 'CANCELLED', 'TIMED_OUT', 'UNKNOWN'] as const) {
      const reason = failureReasons[status]
      const task = makeTask({
        status,
        attempt: 1,
        progress: 100,
        startedAt: T0,
        finishedAt: status === 'UNKNOWN' ? null : T1,
        updatedAt: T1,
        error: { code: status, message: `${status} task`, reasons: [reason] },
      })
      const output = await setup(task).service.query({ taskId: 'task-1', taskType: 'COLLECTION' })
      expect(output.taskStatus).toBe(status)
      expect(output.collectionStatus).toMatchObject({
        status,
        reasons: [reason],
        lastUpdatedAt: T1,
      })
    }
  })

  it('returns a null collection status for non-collection tasks', async () => {
    const task = makeTask({
      taskType: 'EVALUATION',
      cycleId: null,
      triggerId: 'trigger-1',
      mode: null,
      sourceId: null,
      status: 'FAILED',
      attempt: 1,
      progress: 100,
      startedAt: T0,
      finishedAt: T1,
      error: { code: 'DATA_SOURCE_UNAVAILABLE', message: 'failed', reasons: ['DATA_SOURCE_UNAVAILABLE'] },
      resultRef: { coveredCount: 1 },
    })
    const output = await setup(task).service.query({ taskId: 'task-1', taskType: 'EVALUATION' })
    expect(output.taskStatus).toBe('FAILED')
    expect(output.collectionStatus).toBeNull()
    expect(output.error).toEqual(task.error)
  })

  it('reports missing tasks and mismatched task types as query failures', async () => {
    const { service } = setup(makeTask())
    await expect(service.query({ taskId: 'missing-task', taskType: 'COLLECTION' }))
      .rejects.toMatchObject({ code: 'TASK_NOT_FOUND' })
    await expect(service.query({ taskId: 'task-1', taskType: 'EVALUATION' }))
      .rejects.toMatchObject({ code: 'TASK_TYPE_UNSUPPORTED' })
    await expect(service.query({ taskId: '', taskType: 'COLLECTION' }))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    const unavailable = new QueryTaskStatusService({ getStore: () => null })
    await expect(unavailable.query({ taskId: 'task-1', taskType: 'COLLECTION' }))
      .rejects.toMatchObject({ code: 'PERSISTENCE_ERROR' })
  })

  it('queries inspection cycles by cycle id with derived progress', async () => {
    const store = new MemoryQueryStore()
    store.cycles.set('cycle-1', makeCycle({
      status: 'RUNNING',
      evaluationId: 'eval-1',
      error: null,
    }))
    store.tasks.set('task-1', makeTask({ status: 'SUCCEEDED', progress: 100 }))
    store.tasks.set('task-2', makeTask({ taskId: 'task-2', status: 'RUNNING', progress: 50 }))
    const service = new QueryTaskStatusService({ getStore: () => store })
    const running = await service.query({ taskId: 'cycle-1', taskType: 'CYCLE' })
    expect(running).toEqual({
      taskId: 'cycle-1',
      taskType: 'CYCLE',
      taskStatus: 'RUNNING',
      collectionStatus: null,
      progress: 50,
      cycleId: 'cycle-1',
      windowStart: T0,
      windowEnd: T1,
      resultRef: { evaluationId: 'eval-1' },
      error: null,
      configSnapshotId: 'snapshot-1',
      attempt: null,
      deadlineAt: null,
      cancelRequestedAt: null,
      cancelReason: null,
      createdAt: T0,
      startedAt: null,
      finishedAt: null,
    })

    store.cycles.set('cycle-1', makeCycle({ status: 'PENDING' }))
    expect((await service.query({ taskId: 'cycle-1', taskType: 'CYCLE' })).progress).toBe(0)
    store.cycles.set('cycle-1', makeCycle({
      status: 'PARTIAL',
      completedAt: T2,
      reportId: 'report-1',
      notificationId: 'notification-1',
      error: { code: 'PARTIAL_COVERAGE', message: 'Partial', reasons: ['PARTIAL_COVERAGE'] },
    }))
    const partial = await service.query({ taskId: 'cycle-1', taskType: 'CYCLE' })
    expect(partial).toMatchObject({
      taskStatus: 'PARTIAL',
      progress: 100,
      finishedAt: T2,
      resultRef: { reportId: 'report-1', notificationId: 'notification-1' },
      error: { code: 'PARTIAL_COVERAGE', reasons: ['PARTIAL_COVERAGE'] },
    })
    await expect(service.query({ taskId: 'missing-cycle', taskType: 'CYCLE' }))
      .rejects.toMatchObject({ code: 'TASK_NOT_FOUND' })
  })

  it('performs read-only queries without mutating tasks or cycles', async () => {
    const task = makeTask({ status: 'PARTIAL', progress: 100, error: { code: 'PARTIAL_COVERAGE', message: 'x', reasons: ['PARTIAL_COVERAGE'] } })
    const cycle = makeCycle()
    const store = new MemoryQueryStore()
    store.tasks.set(task.taskId, task)
    store.cycles.set(cycle.cycleId, cycle)
    const service = new QueryTaskStatusService({ getStore: () => store })
    const beforeTask = JSON.stringify(task)
    const beforeCycle = JSON.stringify(cycle)
    await service.query({ taskId: task.taskId, taskType: 'COLLECTION' })
    await service.query({ taskId: cycle.cycleId, taskType: 'CYCLE' })
    expect(JSON.stringify(store.tasks.get(task.taskId))).toBe(beforeTask)
    expect(JSON.stringify(store.cycles.get(cycle.cycleId))).toBe(beforeCycle)
    expect(store.taskReads).toBeGreaterThan(0)
    expect(store.cycleReads).toBe(1)
  })
})

describe('QueryTaskStatusUseCase', () => {
  const fallback: ToolUseCasePort = {
    async execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
      return { output: { fallback: context.toolName } }
    },
  }

  it('routes query_task_status to the service and delegates other tools', async () => {
    const store = new MemoryQueryStore()
    store.tasks.set('task-1', makeTask({ status: 'RUNNING', attempt: 1, progress: 10, startedAt: T0 }))
    const service = new QueryTaskStatusService({ getStore: () => store })
    const useCase = new QueryTaskStatusUseCase(service, fallback)
    const result = await useCase.execute({
      requestId: 'request-1',
      toolName: 'query_task_status',
      sessionId: 'session-1',
      input: { taskId: 'task-1', taskType: 'COLLECTION' },
    })
    expect(result.output).toMatchObject({ taskId: 'task-1', taskType: 'COLLECTION', taskStatus: 'RUNNING' })
    expect(result.objectRefs).toEqual([{ type: 'task', id: 'task-1' }])
    const other = await useCase.execute({
      requestId: 'request-2',
      toolName: 'collect_transactions',
      sessionId: 'session-1',
      input: {},
    })
    expect(other.output).toEqual({ fallback: 'collect_transactions' })
  })
})
