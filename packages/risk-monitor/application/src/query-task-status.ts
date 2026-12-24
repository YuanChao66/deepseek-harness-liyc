/**
 * query_task_status service layer: side-effect-free reads of tasks and
 * inspection cycles with taskStatus and collectionStatus kept separate.
 */
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  queryTaskStatusInputSchema,
  queryTaskStatusOutputSchema,
  taskStatusToCollectionStatus,
  type InspectionCycle,
  type QueryTaskStatusOutput,
  type Task,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ToolUseCaseContext, ToolUseCasePort, ToolUseCaseResult } from './tool-service.ts'

/** Read-only store used by QueryTaskStatusService. */
export interface QueryTaskStatusStore {
  /** Read a task by identifier. */
  getTask(taskId: string): Promise<Task | null>
  /** Read an inspection cycle by identifier. */
  getInspectionCycle(cycleId: string): Promise<InspectionCycle | null>
}

/** Dependencies of QueryTaskStatusService. */
export interface QueryTaskStatusServiceDeps {
  /** Return the current read-only store, or null when persistence is unavailable. */
  getStore(): QueryTaskStatusStore | null
}

const FINISHED_TASK_STATUSES = new Set(['SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'TIMED_OUT'])

function nonNegativeCount(value: unknown): number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : 0
}

function collectionStatusFor(task: Task): QueryTaskStatusOutput['collectionStatus'] {
  const status = taskStatusToCollectionStatus(task.status)
  if (status === null) return null
  const resultRef = task.resultRef ?? {}
  return {
    status,
    coveredCount: nonNegativeCount(resultRef.coveredCount),
    expectedCount: nonNegativeCount(resultRef.expectedCount),
    reasons: task.error?.reasons ?? [],
    lastUpdatedAt: task.finishedAt ?? task.updatedAt,
  }
}

function cycleProgress(cycle: InspectionCycle, finishedCount: number): number {
  if (cycle.status === 'PENDING') return 0
  if (cycle.status !== 'RUNNING') return 100
  if (cycle.taskIds.length === 0) return 0
  return Math.floor((finishedCount / cycle.taskIds.length) * 100)
}

function cycleResultRef(cycle: InspectionCycle): Record<string, unknown> | null {
  const result: Record<string, unknown> = {}
  if (cycle.evaluationId !== null && cycle.evaluationId !== undefined) result.evaluationId = cycle.evaluationId
  if (cycle.reportId !== null && cycle.reportId !== undefined) result.reportId = cycle.reportId
  if (cycle.notificationId !== null && cycle.notificationId !== undefined) result.notificationId = cycle.notificationId
  return Object.keys(result).length === 0 ? null : result
}

/**
 * Query task and cycle status without side effects. A missing task or cycle is a
 * query failure (TASK_NOT_FOUND); a task-level failure is reported in the
 * returned taskStatus, collectionStatus, and error fields.
 */
export class QueryTaskStatusService {
  private readonly getStore: QueryTaskStatusServiceDeps['getStore']

  /**
   * Create a query service.
   * @param deps - store provider.
   */
  constructor(deps: QueryTaskStatusServiceDeps) {
    this.getStore = deps.getStore
  }

  /**
   * Query a task or inspection cycle by identifier and declared type.
   * @param input - unvalidated query_task_status input.
   * @returns contract-valid query_task_status output.
   */
  async query(input: unknown): Promise<QueryTaskStatusOutput> {
    const parsed = queryTaskStatusInputSchema.safeParse(input)
    if (!parsed.success) {
      throw new HarnessError(
        `Invalid query_task_status input: ${parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}`,
        'VALIDATION_ERROR',
      )
    }
    const { taskId, taskType } = parsed.data
    const store = this.getStore()
    if (store === null) throw new HarnessError('Risk-monitor persistence is not available', 'PERSISTENCE_ERROR')
    let output: QueryTaskStatusOutput
    if (taskType === 'CYCLE') {
      const cycle = await this.read(() => store.getInspectionCycle(taskId))
      if (cycle === null) throw new HarnessError(`Inspection cycle not found: ${taskId}`, 'TASK_NOT_FOUND')
      const tasks: Task[] = []
      for (const id of cycle.taskIds) {
        const task = await this.read(() => store.getTask(id))
        if (task !== null) tasks.push(task)
      }
      const finishedCount = tasks.filter(task => FINISHED_TASK_STATUSES.has(task.status)).length
      output = {
        taskId,
        taskType: 'CYCLE',
        taskStatus: cycle.status,
        collectionStatus: null,
        progress: cycleProgress(cycle, finishedCount),
        cycleId: cycle.cycleId,
        windowStart: cycle.windowStart,
        windowEnd: cycle.windowEnd,
        resultRef: cycleResultRef(cycle),
        error: cycle.error ?? null,
        configSnapshotId: cycle.snapshotId,
        attempt: null,
        deadlineAt: null,
        cancelRequestedAt: null,
        cancelReason: null,
        createdAt: cycle.createdAt,
        startedAt: null,
        finishedAt: cycle.completedAt ?? null,
      }
    } else {
      const task = await this.read(() => store.getTask(taskId))
      if (task === null) throw new HarnessError(`Task not found: ${taskId}`, 'TASK_NOT_FOUND')
      if (task.taskType !== taskType) {
        throw new HarnessError(
          `Task ${taskId} has type ${task.taskType}, not ${taskType}`,
          'TASK_TYPE_UNSUPPORTED',
        )
      }
      output = {
        taskId,
        taskType,
        taskStatus: task.status,
        collectionStatus: task.taskType === 'COLLECTION' ? collectionStatusFor(task) : null,
        progress: task.progress,
        cycleId: task.cycleId ?? null,
        windowStart: task.window.start,
        windowEnd: task.window.end,
        resultRef: task.resultRef ?? null,
        error: task.error ?? null,
        configSnapshotId: task.configSnapshotId,
        attempt: task.attempt > 0 ? task.attempt : null,
        deadlineAt: task.deadlineAt,
        cancelRequestedAt: task.cancelRequestedAt ?? null,
        cancelReason: task.cancelReason ?? null,
        createdAt: task.createdAt,
        startedAt: task.startedAt ?? null,
        finishedAt: task.finishedAt ?? null,
      }
    }
    const validated = queryTaskStatusOutputSchema.safeParse(output)
    if (!validated.success) {
      throw new HarnessError('query_task_status produced an invalid output', 'INTERNAL_ERROR')
    }
    return validated.data
  }

  private async read<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation()
    } catch (error) {
      if (error instanceof HarnessError) throw error
      throw new HarnessError('Risk-monitor persistence read failed', 'PERSISTENCE_ERROR', { cause: error })
    }
  }
}

/**
 * Business tool use case that routes query_task_status to the query service and
 * delegates every other tool to the wrapped use case.
 */
export class QueryTaskStatusUseCase implements ToolUseCasePort {
  private readonly service: QueryTaskStatusService
  private readonly fallback: ToolUseCasePort

  /**
   * Create the routing use case.
   * @param service - task status query service.
   * @param fallback - use case for all other business tools.
   */
  constructor(service: QueryTaskStatusService, fallback: ToolUseCasePort) {
    this.service = service
    this.fallback = fallback
  }

  /**
   * Execute one tool invocation.
   * @param context - invocation context and validated input.
   * @returns output and audited object references.
   */
  async execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
    if (context.toolName !== 'query_task_status') return this.fallback.execute(context)
    const output = await this.service.query(context.input)
    const taskId = output.taskId
    const objectRef = output.taskType === 'CYCLE'
      ? { type: 'inspection_cycle', id: taskId }
      : { type: 'task', id: taskId }
    return { output: { ...output }, objectRefs: [objectRef] }
  }
}
