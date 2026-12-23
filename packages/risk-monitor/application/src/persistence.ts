/**
 * Authoritative persistence port, transaction coordinator, and recovery/lease
 * types shared by the application layer and SQLite infrastructure adapter.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  canonicalizeJson,
  type AttackEvent,
  type AttackEventLink,
  type AuditRecord,
  type Evidence,
  type EventLifecycle,
  type Inbox,
  type InspectionCycle,
  type Outbox,
  type RiskCycle,
  type RiskEvent,
  type RiskEventHistory,
  type RiskMonitorEvent,
  type Task,
  type TaskStatus,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { StoragePort } from './ports.ts'

/** Reserved audit action used to store logical Journal commit records. */
export const RISK_AGGREGATE_JOURNAL_ACTION = 'journal.risk_aggregate.commit'

/** Reserved audit action used to record idempotent risk evaluation commits. */
export const RISK_EVALUATION_COMMIT_ACTION = 'risk.evaluation.commit'

/** Risk-cycle statuses that count as an active cycle for a risk event. */
export const ACTIVE_RISK_CYCLE_STATUSES: readonly RiskCycle['status'][] = ['PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'UNKNOWN']

/** One recorded risk-cycle status transition. */
export interface RiskCycleTransitionRecord {
  /** Transition identifier. */
  readonly transitionId: string
  /** Owning risk-cycle identifier. */
  readonly riskCycleId: string
  /** Status before the transition. */
  readonly fromStatus: RiskCycle['status']
  /** Status after the transition. */
  readonly toStatus: RiskCycle['status']
  /** Trigger or event that caused the transition. */
  readonly trigger: string
  /** Closure source when the transition closes a cycle. */
  readonly closureSource: string | null
  /** Reopen source when the transition reopens a cycle. */
  readonly reopenSource: string | null
  /** Human-readable transition reason. */
  readonly reason: string | null
  /** Actor that caused the transition. */
  readonly actor: string
  /** Audit reference for the transition. */
  readonly auditRef: string
  /** UTC ISO timestamp when the transition occurred. */
  readonly occurredAt: string
}

/** Logical commit record written alongside one risk-aggregate transaction. */
export interface RiskAggregateJournalRecord {
  /** Deterministic journal identifier. */
  readonly journalId: string
  /** Journal operation type. */
  readonly operationType: 'RISK_AGGREGATE_COMMIT'
  /** Aggregate family covered by the journal record. */
  readonly aggregateType: 'RISK_EVENT'
  /** Risk-event identifier of the aggregate. */
  readonly aggregateId: string
  /** Journal version before this commit. */
  readonly beforeVersion: number
  /** Journal version after this commit. */
  readonly afterVersion: number
  /** SHA-256 hash of the canonical aggregate payload. */
  readonly hash: string
  /** UTC ISO timestamp of the commit. */
  readonly at: string
  /** Actor that performed the commit. */
  readonly actor: string
}

/** Caller-supplied Journal metadata for a risk-aggregate commit. */
export interface RiskAggregateJournalInput {
  /** Actor that performed the commit. */
  readonly actor: string
  /** UTC ISO timestamp of the commit. */
  readonly at: string
}

/** One atomic risk-aggregate transaction payload. */
export interface RiskAggregateCommit {
  /** Risk event root of the aggregate. */
  readonly riskEvent: RiskEvent
  /** Active or updated risk cycle belonging to the risk event. */
  readonly riskCycle: RiskCycle
  /** Status transitions recorded by this commit. */
  readonly transitions?: readonly RiskCycleTransitionRecord[]
  /** Evidence rows appended by this commit. */
  readonly evidence?: readonly Evidence[]
  /** Risk-event history rows appended by this commit. */
  readonly history?: readonly RiskEventHistory[]
  /** Attack events upserted by this commit. */
  readonly attackEvents?: readonly AttackEvent[]
  /** Attack-event links written by this commit. */
  readonly attackEventLinks?: readonly AttackEventLink[]
  /** Outbox rows enqueued by this commit. */
  readonly outbox?: readonly Outbox[]
  /** Journal actor and timestamp metadata. */
  readonly journal: RiskAggregateJournalInput
  /** Optional evaluation key that makes the commit idempotent. */
  readonly idempotencyKey?: string
  /** Optional expected aggregate journal version for optimistic concurrency. */
  readonly expectedVersion?: number
}

/** Result of committing a risk aggregate. */
export interface RiskAggregateCommitResult {
  /** Journal record written or replayed for the commit. */
  readonly journal: RiskAggregateJournalRecord
  /** True when an identical previously committed aggregate was detected and not rewritten. */
  readonly replayed: boolean
}

/** Result of verifying all Journal records against persisted aggregates. */
export interface JournalVerificationResult {
  /** True when every Journal record is intact and unique. */
  readonly valid: boolean
  /** Journal records read in commit order. */
  readonly records: readonly RiskAggregateJournalRecord[]
  /** Human-readable integrity issues. */
  readonly issues: readonly string[]
}

/** Transaction-scoped synchronous persistence operations. */
export interface PersistenceWriteTransaction {
  /** Read a risk event inside the transaction. */
  getRiskEvent(riskEventId: string): RiskEvent | null
  /** Insert or update a risk event. */
  putRiskEvent(riskEvent: RiskEvent): void
  /** Read a risk cycle inside the transaction. */
  getRiskCycle(riskCycleId: string): RiskCycle | null
  /** Insert or update a risk cycle. */
  putRiskCycle(riskCycle: RiskCycle): void
  /** Insert a risk-cycle transition. */
  insertRiskCycleTransition(transition: RiskCycleTransitionRecord): void
  /** Append an evidence version. */
  insertEvidence(evidence: Evidence): void
  /** Append a risk-event history record. */
  insertRiskEventHistory(history: RiskEventHistory): void
  /** List risk cycles belonging to a risk event in creation order. */
  listRiskCycles(riskEventId: string): RiskCycle[]
  /** List history records for a risk event in occurrence order. */
  listRiskEventHistory(riskEventId: string): RiskEventHistory[]
  /** Find a risk event by its unique subject and risk-type scope. */
  findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): RiskEvent | null
  /** Read an attack event inside the transaction. */
  getAttackEvent(attackEventId: string): AttackEvent | null
  /** Insert or update an attack event. */
  putAttackEvent(attackEvent: AttackEvent): void
  /** Insert an attack-event link. */
  insertAttackEventLink(link: AttackEventLink): void
  /** Read an attack-event link inside the transaction. */
  getAttackEventLink(linkId: string): AttackEventLink | null
  /** List attack-event links for an attack event in insertion order. */
  listAttackEventLinks(attackEventId: string): AttackEventLink[]
  /** List attack-event links that reference a risk event. */
  listAttackEventLinksForRiskEvent(riskEventId: string): AttackEventLink[]
  /** Insert or update an attack-event link. */
  putAttackEventLink(link: AttackEventLink): void
  /** List attack events of one attack type. */
  listAttackEventsByType(attackType: string): AttackEvent[]
  /** Insert an outbox row. */
  insertOutbox(outbox: Outbox): void
  /** Insert an audit record, including logical Journal records. */
  insertAuditRecord(record: AuditRecord): void
  /** List Journal records for one aggregate in commit order. */
  listJournalRecords(aggregateId: string): RiskAggregateJournalRecord[]
  /** Read a task inside the transaction. */
  getTask(taskId: string): Task | null
  /** Insert or update a task. */
  putTask(task: Task): void
  /** Read the earliest task recorded for an idempotency-key hash. */
  getTaskByIdempotencyKeyHash(idempotencyKeyHash: string): Task | null
  /** List tasks currently in the given status in creation order. */
  listTasksByStatus(status: TaskStatus): Task[]
  /** Read the active lease row for a task. */
  getTaskLease(taskId: string): TaskLease | null
  /** Insert or update the active lease row for a task. */
  putTaskLease(lease: TaskLease): void
  /** Delete the active lease row for a task. */
  deleteTaskLease(taskId: string): void
  /** Read an inspection cycle inside the transaction. */
  getInspectionCycle(cycleId: string): InspectionCycle | null
  /** Insert or update an inspection cycle. */
  putInspectionCycle(cycle: InspectionCycle): void
  /** Read an event inside the transaction. */
  getEvent(eventId: string): RiskMonitorEvent | null
  /** Read an event by its canonical idempotency key hash. */
  getEventByIdempotencyKeyHash(idempotencyKeyHash: string): RiskMonitorEvent | null
  /** List events for one source in event-time order. */
  listEventsBySource(sourceId: string): RiskMonitorEvent[]
  /** Insert an event, or apply a legal status transition to an existing event; any other change throws. */
  putEvent(event: RiskMonitorEvent): void
  /** Read an event lifecycle record by its lifecycle id. */
  getEventLifecycle(lifecycleId: string): EventLifecycle | null
  /** List lifecycle records for an event. */
  listEventLifecycles(eventId: string): EventLifecycle[]
  /** Insert or update an event lifecycle record. */
  putEventLifecycle(lifecycle: EventLifecycle): void
  /** Read audit records in insertion order, optionally filtered by action. */
  listAuditRecords(action?: string): AuditRecord[]
}

/** Read-only snapshot view pinned to a consistent SQLite read transaction. */
export interface PersistenceSnapshotReader {
  /** Read a risk event from the snapshot. */
  getRiskEvent(riskEventId: string): RiskEvent | null
  /** Read a risk cycle from the snapshot. */
  getRiskCycle(riskCycleId: string): RiskCycle | null
  /** Read evidence rows for a risk event, optionally narrowed to a cycle. */
  listEvidence(riskEventId: string, riskCycleId?: string): Evidence[]
  /** List risk cycles for a risk event in creation order. */
  listRiskCycles(riskEventId: string): RiskCycle[]
  /** List history records for a risk event in occurrence order. */
  listRiskEventHistory(riskEventId: string): RiskEventHistory[]
  /** Find a risk event by its unique subject and risk-type scope. */
  findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): RiskEvent | null
  /** Read a task from the snapshot. */
  getTask(taskId: string): Task | null
  /** Read an outbox row from the snapshot. */
  getOutbox(outboxId: string): Outbox | null
  /** Read an inbox row from the snapshot. */
  getInbox(inboxId: string): Inbox | null
  /** Read an inspection cycle from the snapshot. */
  getInspectionCycle(cycleId: string): InspectionCycle | null
  /** Read Journal records in commit order. */
  listJournalRecords(aggregateId?: string): RiskAggregateJournalRecord[]
  /** Read audit records, optionally filtered by action. */
  listAuditRecords(action?: string): AuditRecord[]
  /** Read an event from the snapshot. */
  getEvent(eventId: string): RiskMonitorEvent | null
  /** Read an event by its canonical idempotency key hash from the snapshot. */
  getEventByIdempotencyKeyHash(idempotencyKeyHash: string): RiskMonitorEvent | null
  /** List events for one source from the snapshot. */
  listEventsBySource(sourceId: string): RiskMonitorEvent[]
  /** List lifecycle records for an event from the snapshot. */
  listEventLifecycles(eventId: string): EventLifecycle[]
  /** Read an attack event from the snapshot. */
  getAttackEvent(attackEventId: string): AttackEvent | null
  /** Read an attack-event link from the snapshot. */
  getAttackEventLink(linkId: string): AttackEventLink | null
  /** List attack-event links for an attack event from the snapshot. */
  listAttackEventLinks(attackEventId: string): AttackEventLink[]
  /** List attack-event links that reference a risk event from the snapshot. */
  listAttackEventLinksForRiskEvent(riskEventId: string): AttackEventLink[]
  /** List attack events of one attack type from the snapshot. */
  listAttackEventsByType(attackType: string): AttackEvent[]
}

/** Durable lease row held by the worker that currently owns a task. */
export interface TaskLease {
  /** Task owning the lease. */
  readonly taskId: string
  /** Worker identity holding the lease. */
  readonly leaseOwner: string
  /** UTC ISO timestamp when the lease was acquired. */
  readonly acquiredAt: string
  /** UTC ISO timestamp when the lease expires. */
  readonly expiresAt: string
  /** UTC ISO timestamp of the last heartbeat. */
  readonly heartbeatAt: string
}

/** Lease claim request for one queued task. */
export interface TaskLeaseClaimRequest {
  /** Task to claim. */
  readonly taskId: string
  /** Worker identity taking the lease. */
  readonly owner: string
  /** UTC ISO lease expiry. */
  readonly leaseExpiresAt: string
  /** Optional current time used for lease checks. */
  readonly now?: string
}

/** Lease claim result. */
export type TaskLeaseClaimResult =
  | { readonly kind: 'CLAIMED'; readonly task: Task }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'CONFLICT'; readonly task: Task; readonly reason: 'NOT_QUEUED' | 'LEASE_ACTIVE' }

/** Lease heartbeat request. */
export interface TaskLeaseHeartbeatRequest {
  /** Task whose lease is renewed. */
  readonly taskId: string
  /** Current lease owner. */
  readonly owner: string
  /** New UTC ISO lease expiry. */
  readonly leaseExpiresAt: string
  /** Optional current time used to detect expiry. */
  readonly now?: string
}

/** Lease heartbeat result. */
export type TaskLeaseHeartbeatResult =
  | { readonly kind: 'RENEWED'; readonly task: Task }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'LEASE_LOST'; readonly task: Task }

/** Cooperative task-cancellation request. */
export interface TaskCancelRequest {
  /** Task to cancel. */
  readonly taskId: string
  /** Operator-provided cancellation reason. */
  readonly reason: string
  /** Optional UTC ISO request time. */
  readonly requestedAt?: string
}

/** Worker checkpoint that observes a cancellation request and terminates the task. */
export interface TaskCancellationCheckpoint {
  /** Task being checkpointed. */
  readonly taskId: string
  /** Optional lease owner required to perform the checkpoint. */
  readonly owner?: string
  /** Optional UTC ISO finish time. */
  readonly finishedAt?: string
}

/** Incoming inbox message to record idempotently. */
export interface InboxReceiveInput {
  /** Inbox row identifier. */
  readonly inboxId: string
  /** Message source identifier. */
  readonly source: string
  /** Source-local message identifier. */
  readonly messageId: string
  /** SHA-256 hash of the canonical message payload. */
  readonly payloadHash: string
  /** Optional UTC ISO receive time. */
  readonly receivedAt?: string
}

/** Inbox receive result. */
export type InboxReceiveResult =
  | { readonly kind: 'RECEIVED'; readonly inbox: Inbox }
  | { readonly kind: 'DUPLICATE'; readonly inbox: Inbox }
  | { readonly kind: 'CONFLICT'; readonly inbox: Inbox }

/** Outbox claim result. */
export type OutboxClaimResult =
  | { readonly kind: 'CLAIMED'; readonly outbox: Outbox }
  | { readonly kind: 'NOT_FOUND' }
  | { readonly kind: 'CONFLICT'; readonly outbox: Outbox }

/** Options for marking an outbox row failed. */
export interface OutboxFailureOptions {
  /** Whether the row should be retried after nextAttemptAt. */
  readonly retryable?: boolean
  /** Optional UTC ISO next-attempt time. */
  readonly nextAttemptAt?: string
}

/** Export output format. */
export type ExportFormat = 'json' | 'jsonl'

/** Export options. */
export interface ExportOptions {
  /** Output format; defaults to JSON. */
  readonly format?: ExportFormat
  /** Optional UTC ISO generation timestamp. */
  readonly generatedAt?: string
}

/** Complete export document and its deterministic hash. */
export interface ExportDocument {
  /** SQLite schema version of the exported database. */
  readonly schemaVersion: number
  /** UTC ISO generation timestamp. */
  readonly generatedAt: string
  /** Selected output format. */
  readonly format: ExportFormat
  /** SHA-256 hash of the canonical exported tables. */
  readonly hash: string
  /** All exported table rows keyed by table name. */
  readonly tables: Readonly<Record<string, readonly Record<string, unknown>[]>>
  /** Serialized JSON or JSONL content. */
  readonly content: string
}

/** Authoritative persistence port implemented by the SQLite adapter. */
export interface PersistencePort extends StoragePort {
  /** Path of the most recent pre-migration backup, if one was created. */
  readonly lastBackupPath: string | null
  /** Run one write callback inside a single serialized SQLite transaction. */
  runWriteTransaction<T>(action: (tx: PersistenceWriteTransaction) => T | Promise<T>): Promise<T>
  /** Run one read callback against a pinned SQLite snapshot. */
  runReadSnapshot<T>(action: (reader: PersistenceSnapshotReader) => T | Promise<T>): Promise<T>
  /** Read a risk event. */
  getRiskEvent(riskEventId: string): Promise<RiskEvent | null>
  /** Read a risk cycle. */
  getRiskCycle(riskCycleId: string): Promise<RiskCycle | null>
  /** List evidence for a risk event, optionally narrowed to a cycle. */
  listEvidence(riskEventId: string, riskCycleId?: string): Promise<Evidence[]>
  /** List transitions for a risk cycle in occurrence order. */
  listRiskCycleTransitions(riskCycleId: string): Promise<RiskCycleTransitionRecord[]>
  /** List risk cycles for a risk event in creation order. */
  listRiskCycles(riskEventId: string): Promise<RiskCycle[]>
  /** List history records for a risk event in occurrence order. */
  listRiskEventHistory(riskEventId: string): Promise<RiskEventHistory[]>
  /** Find a risk event by its unique subject and risk-type scope. */
  findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): Promise<RiskEvent | null>
  /** Read an attack event. */
  getAttackEvent(attackEventId: string): Promise<AttackEvent | null>
  /** Read an attack-event link. */
  getAttackEventLink(linkId: string): Promise<AttackEventLink | null>
  /** List attack-event links for an attack event in insertion order. */
  listAttackEventLinks(attackEventId: string): Promise<AttackEventLink[]>
  /** List attack-event links that reference a risk event. */
  listAttackEventLinksForRiskEvent(riskEventId: string): Promise<AttackEventLink[]>
  /** List attack events of one attack type. */
  listAttackEventsByType(attackType: string): Promise<AttackEvent[]>
  /** Read a task. */
  getTask(taskId: string): Promise<Task | null>
  /** Insert or update a task. */
  putTask(task: Task): Promise<void>
  /** Read an inspection cycle. */
  getInspectionCycle(cycleId: string): Promise<InspectionCycle | null>
  /** Insert or update an inspection cycle. */
  putInspectionCycle(cycle: InspectionCycle): Promise<void>
  /** Read an outbox row. */
  getOutbox(outboxId: string): Promise<Outbox | null>
  /** List outbox rows, optionally narrowed to an aggregate. */
  listOutbox(aggregateId?: string): Promise<Outbox[]>
  /** Insert an outbox row. */
  enqueueOutbox(outbox: Outbox): Promise<void>
  /** Read an inbox row. */
  getInbox(inboxId: string): Promise<Inbox | null>
  /** Record an incoming message idempotently. */
  receiveInbox(input: InboxReceiveInput): Promise<InboxReceiveResult>
  /** Mark an inbox row processed. */
  markInboxProcessed(inboxId: string, processedAt?: string): Promise<Inbox>
  /** Mark an inbox row failed. */
  markInboxFailed(inboxId: string, processedAt?: string): Promise<Inbox>
  /** Read audit records in insertion order, optionally filtered by action. */
  listAuditRecords(action?: string): Promise<AuditRecord[]>
  /** Read an event. */
  getEvent(eventId: string): Promise<RiskMonitorEvent | null>
  /** Read an event by its canonical idempotency key hash. */
  getEventByIdempotencyKeyHash(idempotencyKeyHash: string): Promise<RiskMonitorEvent | null>
  /** List events for one source in event-time order. */
  listEventsBySource(sourceId: string): Promise<RiskMonitorEvent[]>
  /** Insert an event, or apply a legal status transition; any other change is rejected. */
  putEvent(event: RiskMonitorEvent): Promise<void>
  /** List lifecycle records for an event in start order. */
  listEventLifecycles(eventId: string): Promise<EventLifecycle[]>
  /** Replay logical Journal records in commit order. */
  replayJournal(): Promise<RiskAggregateJournalRecord[]>
  /** Claim a queued task with a lease. */
  claimTaskLease(request: TaskLeaseClaimRequest): Promise<TaskLeaseClaimResult>
  /** Renew a task lease. */
  heartbeatTaskLease(request: TaskLeaseHeartbeatRequest): Promise<TaskLeaseHeartbeatResult>
  /** Expire overdue task leases and move RUNNING tasks to UNKNOWN. */
  expireTaskLeases(now?: string): Promise<string[]>
  /** Release a task lease held by the given owner without changing terminal task state. */
  releaseTaskLease(taskId: string, owner: string): Promise<void>
  /** Record a cooperative cancellation request on a task. */
  requestTaskCancel(request: TaskCancelRequest): Promise<Task>
  /** Checkpoint a cancellation request and terminate the task as CANCELLED. */
  checkpointTaskCancellation(request: TaskCancellationCheckpoint): Promise<Task>
  /** Claim an outbox row for delivery. */
  claimOutbox(outboxId: string, now?: string): Promise<OutboxClaimResult>
  /** Mark an outbox row SENT. */
  markOutboxSent(outboxId: string, deliveredAt?: string): Promise<Outbox>
  /** Mark an outbox row FAILED with optional retry scheduling. */
  markOutboxFailed(outboxId: string, options?: OutboxFailureOptions): Promise<Outbox>
  /** Mark an outbox row UNKNOWN after an uncertain side effect. */
  markOutboxUnknown(outboxId: string): Promise<Outbox>
  /** Move a FAILED outbox row back to PROCESSING for retry. */
  retryOutbox(outboxId: string): Promise<Outbox>
  /** Rebuild all SQLite indexes. */
  rebuildIndexes(): Promise<void>
  /** Export all tables as JSON or JSONL with a deterministic hash. */
  exportData(options?: ExportOptions): Promise<ExportDocument>
}

/**
 * Coordinate risk-aggregate commits and Journal records on a PersistencePort.
 */
export class PersistenceTransactionCoordinator {
  private readonly persistence: PersistencePort

  /**
   * Create a coordinator over a persistence port.
   * @param persistence - authoritative persistence port.
   */
  constructor(persistence: PersistencePort) {
    this.persistence = persistence
  }

  /**
   * Run one write transaction on the underlying persistence port so several
   * risk aggregates and audit records commit atomically.
   * @param action - transactional work receiving the write transaction.
   * @returns the action result.
   */
  async runWriteTransaction<T>(action: (tx: PersistenceWriteTransaction) => T | Promise<T>): Promise<T> {
    return this.persistence.runWriteTransaction(action)
  }

  /**
   * Commit one risk aggregate atomically with its Journal logical record.
   * An identical previously committed aggregate is returned as a replay without
   * writing duplicate facts.
   * @param input - risk aggregate and Journal metadata.
   * @returns Journal record and replay flag.
   */
  async commitRiskAggregate(
    input: RiskAggregateCommit,
    existingTransaction?: PersistenceWriteTransaction,
  ): Promise<RiskAggregateCommitResult> {
    validateRiskAggregate(input)
    const hash = hashRiskAggregate(input)
    const aggregateId = input.riskEvent.riskEventId
    const execute = (tx: PersistenceWriteTransaction): RiskAggregateCommitResult => {
      const existing = tx.listJournalRecords(aggregateId)
      if (input.expectedVersion !== undefined && existing.length !== input.expectedVersion) {
        throw new HarnessError(
          `Risk aggregate version conflict for ${aggregateId}: expected ${input.expectedVersion}, actual ${existing.length}`,
          'RISK_MONITOR_VERSION_CONFLICT',
        )
      }
      if (input.idempotencyKey !== undefined) {
        const marker = tx.listAuditRecords(RISK_EVALUATION_COMMIT_ACTION).find(record => record.paramsHash === input.idempotencyKey && markerText(record, 'riskEventId') === aggregateId)
        if (marker !== undefined) {
          const journalId = markerText(marker, 'journalId')
          const journal = journalId === null ? undefined : existing.find(record => record.journalId === journalId)
          if (journal !== undefined) return { journal, replayed: true }
        }
      }
      const replay = existing.find(record => record.hash === hash)
      if (replay !== undefined) {
        return { journal: replay, replayed: true }
      }
      if (ACTIVE_RISK_CYCLE_STATUSES.includes(input.riskCycle.status)) {
        const others = tx.listRiskCycles(aggregateId).filter(cycle =>
          cycle.riskCycleId !== input.riskCycle.riskCycleId && ACTIVE_RISK_CYCLE_STATUSES.includes(cycle.status))
        if (others.length > 0) {
          throw new HarnessError(`Risk event ${aggregateId} already has an active risk cycle: ${others[0]?.riskCycleId ?? 'unknown'}`, 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS')
        }
      }
      tx.putRiskEvent(input.riskEvent)
      tx.putRiskCycle(input.riskCycle)
      for (const transition of input.transitions ?? []) tx.insertRiskCycleTransition(transition)
      for (const evidence of input.evidence ?? []) tx.insertEvidence(evidence)
      for (const history of input.history ?? []) tx.insertRiskEventHistory(history)
      for (const attackEvent of input.attackEvents ?? []) tx.putAttackEvent(attackEvent)
      for (const link of input.attackEventLinks ?? []) tx.insertAttackEventLink(link)
      for (const outbox of input.outbox ?? []) tx.insertOutbox(outbox)
      const beforeVersion = existing.length
      const afterVersion = beforeVersion + 1
      const journal: RiskAggregateJournalRecord = {
        journalId: `journal-${aggregateId}-${afterVersion}`,
        operationType: 'RISK_AGGREGATE_COMMIT',
        aggregateType: 'RISK_EVENT',
        aggregateId,
        beforeVersion,
        afterVersion,
        hash,
        at: input.journal.at,
        actor: input.journal.actor,
      }
      tx.insertAuditRecord(buildJournalAuditRecord(journal, input))
      if (input.idempotencyKey !== undefined) tx.insertAuditRecord(buildEvaluationMarker(journal, input))
      return { journal, replayed: false }
    }
    return existingTransaction === undefined ? this.persistence.runWriteTransaction(execute) : execute(existingTransaction)
  }

  /**
   * Replay all Journal records in commit order.
   * @returns Journal records exactly once each.
   */
  async replayJournal(): Promise<RiskAggregateJournalRecord[]> {
    return this.persistence.replayJournal()
  }

  /**
   * Verify Journal records are unique, contiguous per aggregate, and backed by
   * persisted risk-event rows.
   * @returns verification result with issues.
   */
  async verifyJournal(): Promise<JournalVerificationResult> {
    const records = await this.replayJournal()
    const issues: string[] = []
    const seenIds = new Set<string>()
    const versions = new Map<string, number>()
    for (const record of records) {
      if (seenIds.has(record.journalId)) issues.push(`Duplicate Journal record: ${record.journalId}`)
      seenIds.add(record.journalId)
      const expected = (versions.get(record.aggregateId) ?? 0) + 1
      if (record.beforeVersion !== expected - 1 || record.afterVersion !== expected) {
        issues.push(`Non-contiguous Journal version for ${record.aggregateId}: ${record.beforeVersion}->${record.afterVersion}`)
      }
      versions.set(record.aggregateId, record.afterVersion)
      const event = await this.persistence.getRiskEvent(record.aggregateId)
      if (event === null) issues.push(`Journal record ${record.journalId} has no persisted risk event`)
    }
    return { valid: issues.length === 0, records, issues }
  }
}

/**
 * Validate the structural relationships of a risk aggregate.
 * @param input - risk aggregate to validate.
 */
function validateRiskAggregate(input: RiskAggregateCommit): void {
  const eventId = input.riskEvent.riskEventId
  if (input.riskCycle.riskEventId !== eventId) {
    throw new HarnessError('Risk cycle does not belong to the committed risk event', 'RISK_MONITOR_AGGREGATE_INVALID')
  }
  for (const transition of input.transitions ?? []) {
    if (transition.riskCycleId !== input.riskCycle.riskCycleId) {
      throw new HarnessError('Risk cycle transition does not belong to the committed risk cycle', 'RISK_MONITOR_AGGREGATE_INVALID')
    }
  }
  for (const evidence of input.evidence ?? []) {
    if (evidence.riskEventId !== eventId || evidence.riskCycleId !== input.riskCycle.riskCycleId) {
      throw new HarnessError('Evidence does not belong to the committed risk aggregate', 'RISK_MONITOR_AGGREGATE_INVALID')
    }
  }
  for (const history of input.history ?? []) {
    if (history.riskEventId !== eventId || history.riskCycleId !== input.riskCycle.riskCycleId) {
      throw new HarnessError('Risk-event history does not belong to the committed risk aggregate', 'RISK_MONITOR_AGGREGATE_INVALID')
    }
  }
  for (const link of input.attackEventLinks ?? []) {
    if (link.riskEventId !== eventId) {
      throw new HarnessError('Attack-event link does not belong to the committed risk event', 'RISK_MONITOR_AGGREGATE_INVALID')
    }
  }
  for (const outbox of input.outbox ?? []) {
    if (outbox.aggregateId !== eventId) {
      throw new HarnessError('Outbox row does not belong to the committed risk event aggregate', 'RISK_MONITOR_AGGREGATE_INVALID')
    }
  }
}

/**
 * Compute the canonical SHA-256 hash of a risk aggregate payload.
 * @param input - risk aggregate.
 * @returns lowercase hex digest.
 */
function hashRiskAggregate(input: RiskAggregateCommit): string {
  const payload = {
    riskEvent: input.riskEvent,
    riskCycle: input.riskCycle,
    transitions: input.transitions ?? [],
    evidence: input.evidence ?? [],
    history: input.history ?? [],
    attackEvents: input.attackEvents ?? [],
    attackEventLinks: input.attackEventLinks ?? [],
    outbox: input.outbox ?? [],
  }
  return createHash('sha256').update(canonicalizeJson(payload), 'utf8').digest('hex')
}

/**
 * Build the audit record that stores a Journal logical commit record.
 * @param journal - logical Journal record.
 * @param input - committed risk aggregate.
 * @returns audit record to insert in the same transaction.
 */
function buildJournalAuditRecord(journal: RiskAggregateJournalRecord, input: RiskAggregateCommit): AuditRecord {
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: journal.at,
    updatedAt: journal.at,
    piiLevel: 'NONE',
    auditRef: journal.journalId,
    auditId: journal.journalId,
    actorType: 'SYSTEM',
    actorId: journal.actor,
    action: RISK_AGGREGATE_JOURNAL_ACTION,
    objectRefs: [{ type: 'risk_event', id: journal.aggregateId, version: journal.afterVersion }],
    paramsHash: journal.hash,
    resultStatus: 'SUCCESS',
    beforeState: { version: journal.beforeVersion },
    afterState: {
      journal,
      aggregate: {
        riskEventId: input.riskEvent.riskEventId,
        riskCycleId: input.riskCycle.riskCycleId,
        transitionIds: (input.transitions ?? []).map(item => item.transitionId),
        evidenceIds: (input.evidence ?? []).map(item => `${item.evidenceId}@${item.version}`),
        historyIds: (input.history ?? []).map(item => item.historyId),
        attackEventIds: (input.attackEvents ?? []).map(item => item.attackEventId),
        attackEventLinkIds: (input.attackEventLinks ?? []).map(item => item.linkId),
        outboxIds: (input.outbox ?? []).map(item => item.outboxId),
      },
    },
    at: journal.at,
    traceId: journal.journalId,
    requestId: journal.journalId,
    configSnapshotId: input.riskEvent.configSnapshotId ?? null,
  }
}

/** Read a string field from an audit record's after-state. */
function markerText(record: AuditRecord, key: string): string | null {
  const state = record.afterState
  if (state === null || typeof state !== 'object') return null
  const value = state[key]
  return typeof value === 'string' ? value : null
}

/**
 * Build the audit record that marks an idempotent risk evaluation commit.
 * @param journal - journal record written by the commit.
 * @param input - committed risk aggregate.
 * @returns audit record to insert in the same transaction.
 */
function buildEvaluationMarker(journal: RiskAggregateJournalRecord, input: RiskAggregateCommit): AuditRecord {
  const auditId = `${journal.journalId}:evaluation`
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: journal.at,
    updatedAt: journal.at,
    piiLevel: 'NONE',
    auditRef: auditId,
    auditId,
    actorType: 'SYSTEM',
    actorId: journal.actor,
    action: RISK_EVALUATION_COMMIT_ACTION,
    objectRefs: [{ type: 'risk_event', id: journal.aggregateId, version: journal.afterVersion }],
    paramsHash: input.idempotencyKey ?? journal.hash,
    resultStatus: 'SUCCESS',
    beforeState: null,
    afterState: {
      evaluationKey: input.idempotencyKey ?? journal.hash,
      journalId: journal.journalId,
      riskEventId: input.riskEvent.riskEventId,
      riskCycleId: input.riskCycle.riskCycleId,
      status: input.riskCycle.status,
    },
    at: journal.at,
    traceId: auditId,
    requestId: auditId,
    configSnapshotId: input.riskEvent.configSnapshotId ?? null,
  }
}
