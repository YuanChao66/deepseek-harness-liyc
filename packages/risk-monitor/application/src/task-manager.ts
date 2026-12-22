/**
 * TaskManager: durable task enqueue with idempotency keys, worker leases with
 * heartbeat and attempt limits, concurrency budgets, cooperative cancellation,
 * deadlines, and terminal status transitions for all risk-monitor task types.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  COLLECTION_MODES,
  CONTRACT_SCHEMA_VERSION,
  TASK_TYPES,
  canonicalizeJson,
  computeIdempotencyKeyHash,
  isoDateTimeSchema,
  taskErrorSchema,
  taskSchema,
  type AuditRecord,
  type CollectionMode,
  type ConcurrencyConfig,
  type Task,
  type TaskError,
  type TaskStatus,
  type TaskType,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import type { TaskLease } from './persistence.ts'
import type { ClockPort, IdGeneratorPort } from './ports.ts'

/** Transaction-scoped synchronous task operations used by TaskManager. */
export interface TaskWriteTransaction {
  /** Read a task inside the transaction. */
  getTask(taskId: string): Task | null
  /** Insert or update a task. */
  putTask(task: Task): void
  /** Read the earliest task recorded for an idempotency-key hash. */
  getTaskByIdempotencyKeyHash(idempotencyKeyHash: string): Task | null
  /** List tasks currently in the given status. */
  listTasksByStatus(status: TaskStatus): Task[]
  /** Read the active lease row for a task. */
  getTaskLease(taskId: string): TaskLease | null
  /** Insert or update the active lease row for a task. */
  putTaskLease(lease: TaskLease): void
  /** Delete the active lease row for a task. */
  deleteTaskLease(taskId: string): void
  /** Insert an audit record. */
  insertAuditRecord(record: AuditRecord): void
}


/** Dependencies of TaskManager. */
export interface TaskManagerDependencies {
  /** Run one task write transaction with serialized access. */
  writeTransaction<T>(action: (tx: TaskWriteTransaction) => T | Promise<T>): Promise<T>
  /** Clock used for timestamps. */
  clock: ClockPort
  /** Identifier source for tasks and audit records. */
  idGenerator: IdGeneratorPort
  /** Five concurrency budgets, or a provider re-read on every claim. */
  concurrency: ConcurrencyConfig | (() => ConcurrencyConfig)
}

/** Request to enqueue a task owned by a periodic inspection cycle. */
export interface PeriodicTaskEnqueueRequest {
  /** Discriminator for cycle-owned tasks. */
  readonly kind: 'periodic'
  /** Schedule that produced the cycle. */
  readonly scheduleId: string
  /** Inspection cycle owning the task. */
  readonly cycleId: string
  /** Collection or evaluation window. */
  readonly window: Window
  /** Task type. */
  readonly taskType: TaskType
  /** Data source identifier for collection tasks. */
  readonly sourceId: string | null
  /** Collection mode for collection tasks. */
  readonly mode: CollectionMode | null
  /** Hash of the task input. */
  readonly inputHash: string
  /** Config snapshot the task runs against. */
  readonly configSnapshotId: string
  /** Maximum execution attempts. */
  readonly maxAttempts: number
  /** UTC ISO deadline after which the task times out. */
  readonly deadlineAt: string
}

/** Request to enqueue a task owned by a non-periodic trigger. */
export interface NonPeriodicTaskEnqueueRequest {
  /** Discriminator for trigger-owned tasks. */
  readonly kind: 'non_periodic'
  /** Trigger that produced the task. */
  readonly triggerId: string
  /** Collection or evaluation window. */
  readonly window: Window
  /** Task type. */
  readonly taskType: TaskType
  /** Data source identifier for collection tasks. */
  readonly sourceId?: string | null
  /** Collection mode for collection tasks. */
  readonly mode?: CollectionMode | null
  /** Hash of the task input. */
  readonly inputHash: string
  /** Config snapshot the task runs against. */
  readonly configSnapshotId: string
  /** Maximum execution attempts. */
  readonly maxAttempts: number
  /** UTC ISO deadline after which the task times out. */
  readonly deadlineAt: string
}

/** Request accepted by TaskManager.enqueue. */
export type TaskEnqueueRequest = PeriodicTaskEnqueueRequest | NonPeriodicTaskEnqueueRequest

/** Result of TaskManager.enqueue. */
export interface TaskEnqueueResult {
  /** Persisted task, either new or reused for the same idempotency key. */
  readonly task: Task
  /** True when an existing task matched the idempotency key and input hash. */
  readonly reused: boolean
}

/** Reason a queued task could not be claimed. */
export type TaskClaimConflictReason =
  | 'NOT_QUEUED'
  | 'LEASE_ACTIVE'
  | 'CONCURRENCY_LIMIT'
  | 'MAX_ATTEMPTS'
  | 'CANCEL_REQUESTED'

/** Result of TaskManager.claimTask. */
export type TaskClaimResult =
  | { readonly kind: 'CLAIMED'; readonly task: Task }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'CONFLICT'; readonly task: Task; readonly reason: TaskClaimConflictReason }

/** Result of TaskManager.heartbeatTask. */
export type TaskHeartbeatResult =
  | { readonly kind: 'RENEWED'; readonly task: Task }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'LEASE_LOST'; readonly task: Task }

/** Result of TaskManager.updateProgress. */
export type TaskProgressResult =
  | { readonly kind: 'UPDATED'; readonly task: Task }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'LEASE_LOST'; readonly task: Task }

/** Terminal statuses a worker may report when completing a task. */
export type TaskCompletionStatus = 'SUCCEEDED' | 'PARTIAL' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT'

/** Worker completion payload. */
export interface TaskCompletion {
  /** Terminal status requested by the worker. */
  readonly status: TaskCompletionStatus
  /** Optional final progress before the terminal 100. */
  readonly progress?: number
  /** Result reference stored on the task. */
  readonly resultRef?: Record<string, unknown> | null
  /** Task error; required for PARTIAL, FAILED, and TIMED_OUT. */
  readonly error?: TaskError | null
  /** UTC ISO completion time; defaults to the current clock time. */
  readonly finishedAt?: string
}

/** Reason a running task could not be completed. */
export type TaskCompletionConflictReason =
  | 'NOT_RUNNING'
  | 'ILLEGAL_TRANSITION'
  | 'CANCEL_REQUESTED'
  | 'CANCEL_NOT_REQUESTED'

/** Result of TaskManager.completeTask. */
export type TaskCompleteResult =
  | { readonly kind: 'COMPLETED'; readonly task: Task }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'LEASE_LOST'; readonly task: Task }
  | { readonly kind: 'CONFLICT'; readonly task: Task; readonly reason: TaskCompletionConflictReason }

/** Result of TaskManager.releaseTask. */
export type TaskReleaseResult =
  | { readonly kind: 'RELEASED'; readonly task: Task }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'LEASE_LOST'; readonly task: Task }

/** Options for lease operations. */
export interface TaskLeaseOptions {
  /** Lease duration in milliseconds. */
  readonly leaseDurationMs: number
  /** Optional current time overriding the clock. */
  readonly now?: string
}

/** Options for cancellation requests. */
export interface TaskCancelOptions {
  /** Expected task version for optimistic concurrency. */
  readonly expectedVersion?: number
  /** Optional request time overriding the clock. */
  readonly requestedAt?: string
}

const TERMINAL_COMPLETION_STATUSES: readonly TaskCompletionStatus[] = [
  'SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'TIMED_OUT',
]
const TERMINAL_TASK_STATUSES: readonly TaskStatus[] = [
  'SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'TIMED_OUT',
]
const BUDGET_KEY_BY_TASK_TYPE: Record<TaskType, keyof ConcurrencyConfig> = {
  COLLECTION: 'collection',
  EVALUATION: 'evaluation',
  NOTIFICATION: 'notification',
  REPORT: 'report',
}

function validationError(message: string): HarnessError {
  return new HarnessError(message, 'VALIDATION_ERROR')
}

function parseIso(value: unknown, field: string): string {
  const parsed = isoDateTimeSchema.safeParse(value)
  if (!parsed.success) throw validationError(`${field} must be an ISO-8601 UTC timestamp`)
  return parsed.data
}

function requireNonEmpty(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw validationError(`${field} must be a non-empty string`)
  }
  return value
}

function addMilliseconds(iso: string, durationMs: number): string {
  return new Date(Date.parse(iso) + durationMs).toISOString()
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value)).digest('hex')
}

function validateWindow(window: Window): Window {
  const start = parseIso(window?.start, 'window.start')
  const end = parseIso(window?.end, 'window.end')
  if (Date.parse(start) >= Date.parse(end)) {
    throw validationError('window.start must be earlier than window.end')
  }
  return { start, end }
}

function validateTaskError(error: unknown, field: string): TaskError {
  const parsed = taskErrorSchema.safeParse(error)
  if (!parsed.success) throw validationError(`${field} is not a valid task error`)
  return parsed.data
}

function validateProgress(progress: unknown): number {
  if (typeof progress !== 'number' || !Number.isInteger(progress) || progress < 0 || progress > 100) {
    throw validationError('progress must be an integer between 0 and 100')
  }
  return progress
}

function isTerminal(status: TaskStatus): boolean {
  return TERMINAL_TASK_STATUSES.includes(status)
}

/**
 * Own durable task lifecycle: enqueue, lease claims, heartbeats, progress,
 * completion, cancellation, and deadline handling.
 */
export class TaskManager {
  private readonly writeTransaction: TaskManagerDependencies['writeTransaction']
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort
  private readonly concurrency: TaskManagerDependencies['concurrency']

  /**
   * Create a task manager.
   * @param deps - transaction runner, clock, id generator, and concurrency budgets.
   */
  constructor(deps: TaskManagerDependencies) {
    this.writeTransaction = deps.writeTransaction
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
    this.concurrency = deps.concurrency
  }

  /**
   * Persist a QUEUED task, or reuse the existing task for the same idempotency
   * key and input hash. A periodic task keys on schedule, window, type, source,
   * and mode; a non-periodic task keys on trigger, type, input hash, and config
   * snapshot. The same key with a different input hash is rejected.
   * @param request - periodic or non-periodic task request.
   * @returns the persisted task and whether an existing task was reused.
   */
  async enqueue(request: TaskEnqueueRequest): Promise<TaskEnqueueResult> {
    const normalized = this.validateEnqueueRequest(request)
    return this.writeTransaction((tx) => {
      const existing = tx.getTaskByIdempotencyKeyHash(normalized.idempotencyKeyHash)
      if (existing !== null) {
        if (existing.inputHash !== normalized.inputHash) {
          throw new HarnessError(
            `Task idempotency key ${normalized.idempotencyKeyHash} already exists with a different input hash`,
            'IDEMPOTENCY_CONFLICT',
          )
        }
        return { task: existing, reused: true }
      }
      const now = this.clock.now()
      const taskId = this.idGenerator.nextId('task')
      const candidate: Task = {
        schemaVersion: CONTRACT_SCHEMA_VERSION,
        createdAt: now,
        updatedAt: now,
        piiLevel: 'NONE',
        auditRef: taskId,
        taskId,
        taskType: normalized.taskType,
        status: 'QUEUED',
        cycleId: normalized.cycleId,
        triggerId: normalized.triggerId,
        inputHash: normalized.inputHash,
        window: normalized.window,
        mode: normalized.mode,
        sourceId: normalized.sourceId,
        configSnapshotId: normalized.configSnapshotId,
        idempotencyKeyHash: normalized.idempotencyKeyHash,
        attempt: 0,
        maxAttempts: normalized.maxAttempts,
        progress: 0,
        deadlineAt: normalized.deadlineAt,
        cancelRequestedAt: null,
        cancelReason: null,
        startedAt: null,
        finishedAt: null,
        error: null,
        resultRef: null,
        leaseOwner: null,
        leaseExpiresAt: null,
        version: 0,
      }
      const parsed = taskSchema.safeParse(candidate)
      if (!parsed.success) {
        throw validationError(`Task request is invalid: ${parsed.error.issues.map(issue => issue.message).join('; ')}`)
      }
      const task = parsed.data
      tx.putTask(task)
      this.writeAudit(tx, {
        action: 'task.created',
        actorType: 'SYSTEM',
        actorId: 'task-manager',
        taskId,
        at: now,
        configSnapshotId: task.configSnapshotId,
        params: { taskType: task.taskType, idempotencyKeyHash: task.idempotencyKeyHash },
        afterState: { status: task.status },
      })
      return { task, reused: false }
    })
  }

  /**
   * Claim a QUEUED task for a worker. Expired RUNNING leases are moved to
   * UNKNOWN first, then the global and per-type concurrency budgets are checked.
   * @param taskId - task to claim.
   * @param owner - worker identity taking the lease.
   * @param options - lease duration and optional current time.
   * @returns claim outcome, or a conflict reason.
   */
  async claimTask(taskId: string, owner: string, options: TaskLeaseOptions): Promise<TaskClaimResult> {
    requireNonEmpty(owner, 'owner')
    const leaseDurationMs = this.validateLeaseDuration(options.leaseDurationMs)
    const now = parseIso(options.now ?? this.clock.now(), 'now')
    const leaseExpiresAt = addMilliseconds(now, leaseDurationMs)
    return this.writeTransaction((tx) => {
      this.expireOverdueLeases(tx, now)
      const task = tx.getTask(taskId)
      if (task === null) return { kind: 'NOT_FOUND' }
      if (task.status !== 'QUEUED') return { kind: 'CONFLICT', task, reason: 'NOT_QUEUED' }
      if (task.cancelRequestedAt !== null && task.cancelRequestedAt !== undefined) {
        return { kind: 'CONFLICT', task, reason: 'CANCEL_REQUESTED' }
      }
      if (task.attempt >= task.maxAttempts) return { kind: 'CONFLICT', task, reason: 'MAX_ATTEMPTS' }
      if (tx.getTaskLease(taskId) !== null) return { kind: 'CONFLICT', task, reason: 'LEASE_ACTIVE' }
      const budgets = this.currentBudgets()
      const running = tx.listTasksByStatus('RUNNING')
      if (running.length >= budgets.global) return { kind: 'CONFLICT', task, reason: 'CONCURRENCY_LIMIT' }
      const sameType = running.filter(candidate => candidate.taskType === task.taskType).length
      if (sameType >= budgets[BUDGET_KEY_BY_TASK_TYPE[task.taskType]]) {
        return { kind: 'CONFLICT', task, reason: 'CONCURRENCY_LIMIT' }
      }
      const claimed: Task = {
        ...task,
        status: 'RUNNING',
        leaseOwner: owner,
        leaseExpiresAt,
        startedAt: task.startedAt ?? now,
        attempt: task.attempt + 1,
        version: task.version + 1,
        updatedAt: now,
        error: null,
      }
      tx.putTask(claimed)
      tx.putTaskLease({ taskId, leaseOwner: owner, acquiredAt: now, expiresAt: leaseExpiresAt, heartbeatAt: now })
      this.writeAudit(tx, {
        action: 'task.lease_claimed',
        actorType: 'AGENT',
        actorId: owner,
        taskId,
        at: now,
        configSnapshotId: task.configSnapshotId,
        params: { owner, leaseExpiresAt },
        beforeState: { status: task.status },
        afterState: { status: 'RUNNING', leaseOwner: owner },
      })
      return { kind: 'CLAIMED', task: claimed }
    })
  }

  /**
   * Move every RUNNING task with an expired lease to UNKNOWN, clear its lease,
   * and record a task.lease_expired audit.
   * @param now - optional current time overriding the clock.
   * @returns identifiers of the expired tasks in ascending order.
   */
  async expireLeases(now?: string): Promise<string[]> {
    const at = parseIso(now ?? this.clock.now(), 'now')
    return this.writeTransaction(tx => this.expireOverdueLeases(tx, at))
  }

  /**
   * Renew a task lease for its current owner without bumping task version.
   * @param taskId - task to renew.
   * @param owner - worker identity that must own the lease.
   * @param options - lease duration and optional current time.
   * @returns renewal outcome or LEASE_LOST.
   */
  async heartbeatTask(taskId: string, owner: string, options: TaskLeaseOptions): Promise<TaskHeartbeatResult> {
    requireNonEmpty(owner, 'owner')
    const leaseDurationMs = this.validateLeaseDuration(options.leaseDurationMs)
    const now = parseIso(options.now ?? this.clock.now(), 'now')
    const leaseExpiresAt = addMilliseconds(now, leaseDurationMs)
    return this.writeTransaction((tx) => {
      const task = tx.getTask(taskId)
      if (task === null) return { kind: 'NOT_FOUND' }
      const lease = tx.getTaskLease(taskId)
      if (task.status !== 'RUNNING' || task.leaseOwner !== owner || lease === null) {
        return { kind: 'LEASE_LOST', task }
      }
      if (task.leaseExpiresAt === null || task.leaseExpiresAt === undefined || Date.parse(task.leaseExpiresAt) <= Date.parse(now)) {
        return { kind: 'LEASE_LOST', task }
      }
      tx.putTaskLease({ ...lease, leaseOwner: owner, expiresAt: leaseExpiresAt, heartbeatAt: now })
      const renewed: Task = { ...task, leaseExpiresAt, updatedAt: now }
      tx.putTask(renewed)
      return { kind: 'RENEWED', task: renewed }
    })
  }

  /**
   * Update task progress for the lease owner. Progress must be an integer from
   * 0 to 100 and must not decrease.
   * @param taskId - task to update.
   * @param owner - worker identity that must own the lease.
   * @param progress - new progress percentage.
   * @param now - optional current time overriding the clock.
   * @returns update outcome or LEASE_LOST.
   */
  async updateProgress(taskId: string, owner: string, progress: number, now?: string): Promise<TaskProgressResult> {
    requireNonEmpty(owner, 'owner')
    const nextProgress = validateProgress(progress)
    const at = parseIso(now ?? this.clock.now(), 'now')
    return this.writeTransaction((tx) => {
      const task = tx.getTask(taskId)
      if (task === null) return { kind: 'NOT_FOUND' }
      const lease = tx.getTaskLease(taskId)
      if (
        task.status !== 'RUNNING'
        || task.leaseOwner !== owner
        || lease === null
        || task.leaseExpiresAt === null
        || task.leaseExpiresAt === undefined
        || Date.parse(task.leaseExpiresAt) <= Date.parse(at)
      ) {
        return { kind: 'LEASE_LOST', task }
      }
      if (nextProgress < task.progress) {
        throw validationError('progress must not decrease')
      }
      const updated: Task = { ...task, progress: nextProgress, version: task.version + 1, updatedAt: at }
      tx.putTask(updated)
      return { kind: 'UPDATED', task: updated }
    })
  }

  /**
   * Complete a RUNNING task for its lease owner. PARTIAL, FAILED, and TIMED_OUT
   * require an error with at least one reason. A requested cancellation blocks
   * non-CANCELLED completion; a SUCCEEDED or PARTIAL completion at or past the
   * deadline becomes TIMED_OUT with DEADLINE_EXCEEDED.
   * @param taskId - task to complete.
   * @param owner - worker identity that must own the lease.
   * @param completion - terminal status and optional result, error, finish time.
   * @param now - optional current time overriding the clock.
   * @returns completion outcome or a conflict reason.
   */
  async completeTask(taskId: string, owner: string, completion: TaskCompletion, now?: string): Promise<TaskCompleteResult> {
    requireNonEmpty(owner, 'owner')
    if (!TERMINAL_COMPLETION_STATUSES.includes(completion.status)) {
      throw validationError(`Unsupported completion status: ${String(completion.status)}`)
    }
    if (completion.progress !== undefined) validateProgress(completion.progress)
    if (completion.finishedAt !== undefined) parseIso(completion.finishedAt, 'finishedAt')
    const error = completion.error === undefined || completion.error === null
      ? null
      : validateTaskError(completion.error, 'error')
    if (completion.status === 'SUCCEEDED' && error !== null) {
      throw validationError('A SUCCEEDED task must not carry an error')
    }
    if ((completion.status === 'PARTIAL' || completion.status === 'FAILED' || completion.status === 'TIMED_OUT')
      && (error === null || error.reasons.length === 0)) {
      throw validationError(`A ${completion.status} task requires an error with at least one reason`)
    }
    const at = parseIso(now ?? this.clock.now(), 'now')
    return this.writeTransaction((tx) => {
      const task = tx.getTask(taskId)
      if (task === null) return { kind: 'NOT_FOUND' }
      if (task.status !== 'RUNNING') return { kind: 'CONFLICT', task, reason: 'NOT_RUNNING' }
      const lease = tx.getTaskLease(taskId)
      if (
        task.leaseOwner !== owner
        || lease === null
        || task.leaseExpiresAt === null
        || task.leaseExpiresAt === undefined
        || Date.parse(task.leaseExpiresAt) <= Date.parse(at)
      ) {
        return { kind: 'LEASE_LOST', task }
      }
      const cancelRequested = task.cancelRequestedAt !== null && task.cancelRequestedAt !== undefined
      if (cancelRequested && completion.status !== 'CANCELLED') {
        return { kind: 'CONFLICT', task, reason: 'CANCEL_REQUESTED' }
      }
      if (!cancelRequested && completion.status === 'CANCELLED') {
        return { kind: 'CONFLICT', task, reason: 'CANCEL_NOT_REQUESTED' }
      }
      const deadlineExceeded = Date.parse(at) >= Date.parse(task.deadlineAt)
      const finalStatus: TaskStatus = deadlineExceeded && (completion.status === 'SUCCEEDED' || completion.status === 'PARTIAL')
        ? 'TIMED_OUT'
        : completion.status
      const finalError: TaskError | null = finalStatus === 'SUCCEEDED'
        ? null
        : finalStatus === 'TIMED_OUT' && completion.status !== 'TIMED_OUT'
          ? { code: 'DEADLINE_EXCEEDED', message: 'Task deadline exceeded', reasons: ['DEADLINE_EXCEEDED'] }
          : finalStatus === 'CANCELLED' && error === null
            ? { code: 'CANCELLED_BY_OPERATOR', message: 'Cancelled by operator', reasons: ['CANCELLED_BY_OPERATOR'] }
            : error
      const finishedAt = completion.finishedAt ?? at
      const updated: Task = {
        ...task,
        status: finalStatus,
        progress: 100,
        finishedAt,
        error: finalError,
        resultRef: completion.resultRef ?? task.resultRef ?? null,
        leaseOwner: null,
        leaseExpiresAt: null,
        version: task.version + 1,
        updatedAt: at,
      }
      tx.putTask(updated)
      tx.deleteTaskLease(taskId)
      this.writeAudit(tx, {
        action: finalStatus === 'CANCELLED' ? 'task.cancelled' : 'task.completed',
        actorType: 'AGENT',
        actorId: owner,
        taskId,
        at,
        configSnapshotId: task.configSnapshotId,
        params: { status: finalStatus, owner },
        beforeState: { status: task.status },
        afterState: { status: finalStatus, progress: 100 },
      })
      return { kind: 'COMPLETED', task: updated }
    })
  }

  /**
   * Record a cooperative cancellation request without changing execution status.
   * Only QUEUED and RUNNING tasks can be cancelled; repeating the request returns
   * the task unchanged.
   * @param taskId - task to cancel.
   * @param reason - non-empty operator reason.
   * @param options - optional expected version and request time.
   * @returns the updated or unchanged task.
   */
  async requestCancel(taskId: string, reason: string, options: TaskCancelOptions = {}): Promise<Task> {
    const cancelReason = requireNonEmpty(reason, 'reason')
    const at = parseIso(options.requestedAt ?? this.clock.now(), 'requestedAt')
    if (options.expectedVersion !== undefined && (!Number.isInteger(options.expectedVersion) || options.expectedVersion < 0)) {
      throw validationError('expectedVersion must be a non-negative integer')
    }
    return this.writeTransaction((tx) => {
      const task = tx.getTask(taskId)
      if (task === null) throw new HarnessError(`Task not found: ${taskId}`, 'TASK_NOT_FOUND')
      if (task.status !== 'QUEUED' && task.status !== 'RUNNING') {
        throw new HarnessError(`Task cannot be cancelled in status ${task.status}: ${taskId}`, 'CONFLICT')
      }
      if (options.expectedVersion !== undefined && task.version !== options.expectedVersion) {
        throw new HarnessError(`Task version conflict for ${taskId}: expected ${options.expectedVersion}, found ${task.version}`, 'CONFLICT')
      }
      if (task.cancelRequestedAt !== null && task.cancelRequestedAt !== undefined) return task
      const updated: Task = {
        ...task,
        cancelRequestedAt: at,
        cancelReason,
        version: task.version + 1,
        updatedAt: at,
      }
      tx.putTask(updated)
      this.writeAudit(tx, {
        action: 'task.cancel_requested',
        actorType: 'ADMIN',
        actorId: 'operator',
        taskId,
        at,
        configSnapshotId: task.configSnapshotId,
        params: { reason: cancelReason },
        beforeState: { status: task.status },
        afterState: { status: task.status, cancelRequestedAt: at },
      })
      return updated
    })
  }

  /**
   * Checkpoint a cancellation request and move the task to CANCELLED. When an
   * owner is given, it must match the current lease owner. Terminal tasks are
   * returned unchanged.
   * @param taskId - task to checkpoint.
   * @param owner - optional worker identity that must own the lease.
   * @param finishedAt - optional completion time.
   * @param now - optional current time overriding the clock.
   * @returns the cancelled or unchanged task.
   */
  async checkpointCancellation(taskId: string, owner?: string, finishedAt?: string, now?: string): Promise<Task> {
    const at = parseIso(now ?? this.clock.now(), 'now')
    const finish = finishedAt === undefined ? at : parseIso(finishedAt, 'finishedAt')
    if (owner !== undefined) requireNonEmpty(owner, 'owner')
    return this.writeTransaction((tx) => {
      const task = tx.getTask(taskId)
      if (task === null) throw new HarnessError(`Task not found: ${taskId}`, 'TASK_NOT_FOUND')
      if (task.cancelRequestedAt === null || task.cancelRequestedAt === undefined) {
        throw new HarnessError(`Task cancellation was not requested: ${taskId}`, 'CONFLICT')
      }
      if (owner !== undefined && task.leaseOwner !== owner) {
        throw new HarnessError(`Task lease owner does not match for cancellation checkpoint: ${taskId}`, 'CONFLICT')
      }
      if (isTerminal(task.status)) return task
      const updated: Task = {
        ...task,
        status: 'CANCELLED',
        progress: 100,
        finishedAt: finish,
        error: { code: 'CANCELLED_BY_OPERATOR', message: 'Cancelled by operator', reasons: ['CANCELLED_BY_OPERATOR'] },
        leaseOwner: null,
        leaseExpiresAt: null,
        version: task.version + 1,
        updatedAt: at,
      }
      tx.putTask(updated)
      tx.deleteTaskLease(taskId)
      this.writeAudit(tx, {
        action: 'task.cancelled',
        actorType: owner === undefined ? 'ADMIN' : 'AGENT',
        actorId: owner ?? 'operator',
        taskId,
        at,
        configSnapshotId: task.configSnapshotId,
        params: { reason: task.cancelReason ?? '' },
        beforeState: { status: task.status },
        afterState: { status: 'CANCELLED' },
      })
      return updated
    })
  }

  /**
   * Release a task lease without changing the task status.
   * @param taskId - task whose lease is released.
   * @param owner - worker identity that must own the lease.
   * @param now - optional current time overriding the clock.
   * @returns release outcome or LEASE_LOST.
   */
  async releaseTask(taskId: string, owner: string, now?: string): Promise<TaskReleaseResult> {
    requireNonEmpty(owner, 'owner')
    const at = parseIso(now ?? this.clock.now(), 'now')
    return this.writeTransaction((tx) => {
      const task = tx.getTask(taskId)
      if (task === null) return { kind: 'NOT_FOUND' }
      if (task.status !== 'RUNNING' || task.leaseOwner !== owner) return { kind: 'LEASE_LOST', task }
      const updated: Task = { ...task, leaseOwner: null, leaseExpiresAt: null, version: task.version + 1, updatedAt: at }
      tx.putTask(updated)
      tx.deleteTaskLease(taskId)
      this.writeAudit(tx, {
        action: 'task.lease_released',
        actorType: 'AGENT',
        actorId: owner,
        taskId,
        at,
        configSnapshotId: task.configSnapshotId,
        params: { owner },
        beforeState: { status: task.status, leaseOwner: owner },
        afterState: { status: task.status, leaseOwner: null },
      })
      return { kind: 'RELEASED', task: updated }
    })
  }

  private validateLeaseDuration(value: unknown): number {
    if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
      throw validationError('leaseDurationMs must be a positive integer')
    }
    return value
  }

  private currentBudgets(): ConcurrencyConfig {
    return typeof this.concurrency === 'function' ? this.concurrency() : this.concurrency
  }

  private validateEnqueueRequest(request: TaskEnqueueRequest): {
    cycleId: string | null
    triggerId: string | null
    taskType: TaskType
    sourceId: string | null
    mode: CollectionMode | null
    window: Window
    inputHash: string
    configSnapshotId: string
    maxAttempts: number
    deadlineAt: string
    idempotencyKeyHash: string
  } {
    if (request === null || typeof request !== 'object') throw validationError('Task request must be an object')
    if (request.kind !== 'periodic' && request.kind !== 'non_periodic') {
      throw validationError(`Unsupported task request kind: ${String((request as { kind?: unknown }).kind)}`)
    }
    if (!TASK_TYPES.includes(request.taskType)) throw validationError(`Unsupported task type: ${String(request.taskType)}`)
    const window = validateWindow(request.window)
    const inputHash = requireNonEmpty(request.inputHash, 'inputHash')
    const configSnapshotId = requireNonEmpty(request.configSnapshotId, 'configSnapshotId')
    if (typeof request.maxAttempts !== 'number' || !Number.isInteger(request.maxAttempts) || request.maxAttempts < 1) {
      throw validationError('maxAttempts must be a positive integer')
    }
    const deadlineAt = parseIso(request.deadlineAt, 'deadlineAt')
    const mode = request.mode ?? null
    const sourceId = request.sourceId ?? null
    if (request.taskType === 'COLLECTION') {
      if (mode === null || !COLLECTION_MODES.includes(mode)) {
        throw validationError('Collection tasks require mode WINDOW or BACKFILL')
      }
      if (typeof sourceId !== 'string' || sourceId.trim().length === 0) {
        throw validationError('Collection tasks require a non-empty sourceId')
      }
    } else {
      if (mode !== null) throw validationError('Non-collection tasks must not set mode')
      if (sourceId !== null) throw validationError('Non-collection tasks must not set sourceId')
    }
    if (request.kind === 'periodic') {
      const scheduleId = requireNonEmpty(request.scheduleId, 'scheduleId')
      const cycleId = requireNonEmpty(request.cycleId, 'cycleId')
      return {
        cycleId,
        triggerId: null,
        taskType: request.taskType,
        sourceId,
        mode,
        window,
        inputHash,
        configSnapshotId,
        maxAttempts: request.maxAttempts,
        deadlineAt,
        idempotencyKeyHash: computeIdempotencyKeyHash('periodic_task', {
          scheduleId,
          windowStart: window.start,
          windowEnd: window.end,
          taskType: request.taskType,
          sourceId,
          mode,
        }),
      }
    }
    const triggerId = requireNonEmpty(request.triggerId, 'triggerId')
    return {
      cycleId: null,
      triggerId,
      taskType: request.taskType,
      sourceId,
      mode,
      window,
      inputHash,
      configSnapshotId,
      maxAttempts: request.maxAttempts,
      deadlineAt,
      idempotencyKeyHash: computeIdempotencyKeyHash('non_periodic_task', {
        triggerId,
        taskType: request.taskType,
        inputHash,
        configSnapshotId,
      }),
    }
  }

  private expireOverdueLeases(tx: TaskWriteTransaction, now: string): string[] {
    const expired: string[] = []
    for (const task of tx.listTasksByStatus('RUNNING')) {
      const leaseExpiresAt = task.leaseExpiresAt
      if (leaseExpiresAt === null || leaseExpiresAt === undefined) continue
      if (Date.parse(leaseExpiresAt) > Date.parse(now)) continue
      const updated: Task = {
        ...task,
        status: 'UNKNOWN',
        error: { code: 'TASK_LEASE_EXPIRED', message: 'Task lease expired; coordination required', reasons: ['UNKNOWN'] },
        leaseOwner: null,
        leaseExpiresAt: null,
        version: task.version + 1,
        updatedAt: now,
      }
      tx.putTask(updated)
      tx.deleteTaskLease(task.taskId)
      this.writeAudit(tx, {
        action: 'task.lease_expired',
        actorType: 'SYSTEM',
        actorId: 'task-manager',
        taskId: task.taskId,
        at: now,
        configSnapshotId: task.configSnapshotId,
        params: { taskId: task.taskId },
        beforeState: { status: task.status, leaseOwner: task.leaseOwner ?? null },
        afterState: { status: 'UNKNOWN' },
      })
      expired.push(task.taskId)
    }
    return expired.sort()
  }

  private writeAudit(
    tx: TaskWriteTransaction,
    input: {
      action: string
      actorType: 'AGENT' | 'ADMIN' | 'SYSTEM'
      actorId: string
      taskId: string
      at: string
      configSnapshotId: string
      params: Record<string, unknown>
      beforeState?: Record<string, unknown>
      afterState?: Record<string, unknown>
    },
  ): void {
    const auditId = this.idGenerator.nextId('audit')
    tx.insertAuditRecord(buildAuditRecord({
      auditId,
      actorType: input.actorType,
      actorId: input.actorId,
      action: input.action,
      objectRefs: [{ type: 'task', id: input.taskId }],
      paramsHash: sha256Json(input.params),
      resultStatus: 'SUCCESS',
      at: input.at,
      traceId: auditId,
      requestId: auditId,
      configSnapshotId: input.configSnapshotId,
      ...(input.beforeState !== undefined ? { beforeState: input.beforeState } : {}),
      ...(input.afterState !== undefined ? { afterState: input.afterState } : {}),
    }))
  }
}
