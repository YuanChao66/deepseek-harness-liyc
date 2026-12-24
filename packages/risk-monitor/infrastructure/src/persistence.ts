/**
 * Authoritative SQLite persistence adapter: migrations with pre-migration
 * backup and rollback, single writer queue, WAL snapshot reads, risk aggregate
 * transactions, task leases, cooperative cancellation, Outbox/Inbox, startup
 * recovery, index rebuild, and export.
 */
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  RISK_AGGREGATE_JOURNAL_ACTION,
  type AdminCommandClaimResult,
  type AuditQueryFilter,
  type AdminCommandFinalize,
  type ConfigSnapshotCommit,
  type ConfigStorePort,
  type ExportDocument,
  type ExportOptions,
  type InboxReceiveInput,
  type InboxReceiveResult,
  type InspectionCycleInsertResult,
  type OutboxClaimResult,
  type OutboxFailureOptions,
  type PersistencePort,
  type PersistenceSnapshotReader,
  type PersistenceWriteTransaction,
  type RecoverySummary,
  type RiskAggregateJournalRecord,
  type RiskCycleTransitionRecord,
  type TaskCancelRequest,
  type TaskCancellationCheckpoint,
  type TaskLease,
  type TaskLeaseClaimRequest,
  type TaskLeaseClaimResult,
  type TaskLeaseHeartbeatRequest,
  type TaskLeaseHeartbeatResult,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  CONTRACT_SCHEMA_VERSION,
  EVENT_TRANSITIONS,
  MIGRATIONS,
  applyTransition,
  canonicalizeJson,
  eventLifecycleSchema,
  eventSchema,
  metricSchema,
  type AdminCommand,
  type AdminNonce,
  type AttackEvent,
  type AttackEventLink,
  type AuditRecord,
  type ConfigSnapshot,
  type Evidence,
  type Evaluation,
  type EventLifecycle,
  type Inbox,
  type InspectionCycle,
  type Metric,
  type Outbox,
  type Proposal,
  type ProposalReviewRecord,
  type RiskCycle,
  type RiskEvent,
  type RiskEventHistory,
  type RiskMonitorEvent,
  type SchemaMigration,
  type Task,
  type TaskStatus,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { exportRiskMonitorDatabase } from './export.ts'

/** Row returned by node:sqlite as a plain record. */
type Row = Record<string, unknown>

/** Options for the SQLite persistence adapter. */
export interface SqlitePersistenceOptions {
  /** Ordered schema migrations; defaults to the contract migrations. */
  readonly migrations?: readonly SchemaMigration[]
  /** SQLite busy timeout in milliseconds. */
  readonly busyTimeoutMs?: number
}

/** Convert a node:sqlite row into a plain record. */
function toRow(value: object): Row {
  return Object.fromEntries(Object.entries(value))
}

/** Convert a synchronous SQLite operation into a promise, preserving failures as rejections. */
function syncPromise<T>(operation: () => T): Promise<T> {
  try {
    return Promise.resolve(operation())
  } catch (error) {
    return Promise.reject(error instanceof Error ? error : new Error(String(error)))
  }
}

/** Read a text column, coercing null to an empty string. */
function text(row: Row, key: string): string {
  const value = row[key]
  if (typeof value === 'string') return value
  if (value === null || value === undefined) return ''
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'boolean') return String(value)
  return ''
}

/** Read a nullable text column. */
function textOrNull(row: Row, key: string): string | null {
  const value = row[key]
  return typeof value === 'string' ? value : null
}

/** Read a numeric column. */
function num(row: Row, key: string): number {
  const value = row[key]
  if (typeof value === 'number') return value
  if (typeof value === 'bigint') return Number(value)
  return 0
}

/** Read a nullable numeric column. */
function numOrNull(row: Row, key: string): number | null {
  const value = row[key]
  if (typeof value === 'number') return value
  if (typeof value === 'bigint') return Number(value)
  return null
}

/** Read a 0/1 boolean column. */
function bool(row: Row, key: string): boolean {
  return num(row, key) === 1
}

/** Parse a required JSON column. */
// oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- callers type the JSON column they own
function parseJson<T>(value: unknown): T {
  if (typeof value !== 'string') {
    throw new HarnessError('Expected JSON text in risk-monitor SQLite row', 'RISK_MONITOR_STORAGE_ERROR')
  }
  return JSON.parse(value) as T
}

/** Parse a nullable JSON column. */
// oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- callers type the JSON column they own
function parseOptionalJson<T>(value: unknown): T | null {
  if (typeof value !== 'string' || value.length === 0) return null
  return JSON.parse(value) as T
}

/** Serialize a value with object keys sorted so equal records compare equal. */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(item => canonicalJson(item)).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value)
      .filter(([, entry]) => entry !== undefined)
      .sort(([left], [right]) => left.localeCompare(right))
    return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`).join(',')}}`
  }
  if (value === undefined) return 'null'
  return JSON.stringify(value)
}

/** Compare two audit records for field equality. */
function sameAuditRecord(left: AuditRecord, right: AuditRecord): boolean {
  return canonicalJson(left) === canonicalJson(right)
}

/** Convert an optional string to a nullable SQL value. */
function nullable(value: string | null | undefined): string | null {
  return value ?? null
}

/** Map a risk_event row to the domain object. */
function mapRiskEvent(row: Row): RiskEvent {
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: text(row, 'created_at'),
    updatedAt: text(row, 'updated_at'),
    piiLevel: 'NONE',
    auditRef: text(row, 'risk_event_id'),
    riskEventId: text(row, 'risk_event_id'),
    subjectType: text(row, 'subject_type'),
    subjectId: text(row, 'subject_id'),
    riskType: text(row, 'risk_type') as RiskEvent['riskType'],
    firstDetectedAt: text(row, 'first_detected_at'),
    lastDetectedAt: text(row, 'last_detected_at'),
    currentSeverity: textOrNull(row, 'current_severity') as RiskEvent['currentSeverity'],
    activeRiskCycleId: textOrNull(row, 'active_risk_cycle_id'),
    riskCycleIds: parseJson<RiskEvent['riskCycleIds']>(row.risk_cycle_ids_json),
    dataQuality: parseJson<RiskEvent['dataQuality']>(row.data_quality_json),
    sourceRefs: parseJson<RiskEvent['sourceRefs']>(row.source_refs_json),
  }
}

/** Map a risk_cycle row to the domain object. */
function mapRiskCycle(row: Row): RiskCycle {
  const createdAt = text(row, 'created_at')
  const closedAt = textOrNull(row, 'closed_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt,
    updatedAt: closedAt ?? createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'risk_cycle_id'),
    riskCycleId: text(row, 'risk_cycle_id'),
    riskEventId: text(row, 'risk_event_id'),
    windowStart: text(row, 'window_start'),
    windowEnd: text(row, 'window_end'),
    status: text(row, 'status') as RiskCycle['status'],
    score: numOrNull(row, 'score'),
    severity: textOrNull(row, 'severity') as RiskCycle['severity'],
    closureSource: textOrNull(row, 'closure_source') as RiskCycle['closureSource'],
    reopenSource: textOrNull(row, 'reopen_source') as RiskCycle['reopenSource'],
    previousCycleId: textOrNull(row, 'previous_cycle_id'),
    consecutiveNoHitWindows: num(row, 'consecutive_no_hit_windows'),
    requiredNoHitWindows: num(row, 'required_no_hit_windows'),
    dataQualityStreak: parseJson<RiskCycle['dataQualityStreak']>(row.data_quality_streak_json),
    snapshotId: text(row, 'snapshot_id'),
    closedAt,
  }
}

/** Map a risk_cycle_transition row. */
function mapTransition(row: Row): RiskCycleTransitionRecord {
  return {
    transitionId: text(row, 'transition_id'),
    riskCycleId: text(row, 'risk_cycle_id'),
    fromStatus: text(row, 'from_status') as RiskCycle['status'],
    toStatus: text(row, 'to_status') as RiskCycle['status'],
    trigger: text(row, 'trigger'),
    closureSource: textOrNull(row, 'closure_source'),
    reopenSource: textOrNull(row, 'reopen_source'),
    reason: textOrNull(row, 'reason'),
    actor: text(row, 'actor'),
    auditRef: text(row, 'audit_ref'),
    occurredAt: text(row, 'occurred_at'),
  }
}

/** Map an evidence row to the domain object. */
function mapEvidence(row: Row): Evidence {
  const appendedAt = text(row, 'appended_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: appendedAt,
    updatedAt: appendedAt,
    piiLevel: text(row, 'pii_level') as Evidence['piiLevel'],
    auditRef: text(row, 'audit_ref'),
    evidenceId: text(row, 'evidence_id'),
    riskEventId: text(row, 'risk_event_id'),
    riskCycleId: text(row, 'risk_cycle_id'),
    evidenceType: text(row, 'evidence_type') as Evidence['evidenceType'],
    ruleRefs: parseJson<Evidence['ruleRefs']>(row.rule_refs_json),
    metricRefs: parseJson<Evidence['metricRefs']>(row.metric_refs_json),
    calculationVersion: text(row, 'calculation_version'),
    keyInputSnapshotRef: text(row, 'key_input_snapshot_ref'),
    relationRefs: parseJson<Evidence['relationRefs']>(row.relation_refs_json),
    sourceRefs: parseJson<Evidence['sourceRefs']>(row.source_refs_json),
    summary: text(row, 'summary'),
    contentRef: text(row, 'content_ref'),
    contentHash: text(row, 'content_hash'),
    dataQuality: parseJson<Evidence['dataQuality']>(row.data_quality_json),
    computedAt: text(row, 'computed_at'),
    ruleSetVersion: text(row, 'rule_set_version'),
    scoreFormulaVersion: text(row, 'score_formula_version'),
    version: num(row, 'version'),
    appendedAt,
    supersedes: textOrNull(row, 'supersedes') ?? undefined,
  }
}

/** Map a risk_event_history row to the domain object. */
function mapRiskEventHistory(row: Row): RiskEventHistory {
  const occurredAt = text(row, 'occurred_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: occurredAt,
    updatedAt: occurredAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'audit_ref'),
    historyId: text(row, 'history_id'),
    riskEventId: text(row, 'risk_event_id'),
    riskCycleId: text(row, 'risk_cycle_id'),
    fromStatus: textOrNull(row, 'from_status') as RiskEventHistory['fromStatus'],
    toStatus: text(row, 'to_status') as RiskEventHistory['toStatus'],
    trigger: text(row, 'trigger'),
    ruleRefs: parseJson<RiskEventHistory['ruleRefs']>(row.rule_refs_json),
    operator: text(row, 'operator'),
    occurredAt,
  }
}

/** Map an evaluation row to the domain object. */
function mapEvaluation(row: Row): Evaluation {
  const computedAt = text(row, 'computed_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: computedAt,
    updatedAt: computedAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'evaluation_id'),
    evaluationId: text(row, 'evaluation_id'),
    ruleSetVersion: text(row, 'rule_set_version'),
    scoreFormulaVersion: text(row, 'score_formula_version'),
    configSnapshotId: text(row, 'config_snapshot_id'),
    window: {
      start: text(row, 'window_start'),
      end: text(row, 'window_end'),
    },
    inputRefs: parseJson<Evaluation['inputRefs']>(row.input_refs_json),
    inputMetricVersions: parseJson<Evaluation['inputMetricVersions']>(row.input_metric_versions_json),
    entityScope: parseJson<Evaluation['entityScope']>(row.entity_scope_json),
    evaluationStatus: text(row, 'evaluation_status') as Evaluation['evaluationStatus'],
    matchedRules: parseJson<Evaluation['matchedRules']>(row.matched_rules_json),
    riskRefs: parseJson<Evaluation['riskRefs']>(row.risk_refs_json),
    evidenceRefs: parseJson<Evaluation['evidenceRefs']>(row.evidence_refs_json),
    dataQuality: parseJson<Evaluation['dataQuality']>(row.data_quality_json),
    score: numOrNull(row, 'score'),
    severity: textOrNull(row, 'severity') as Evaluation['severity'],
    computedAt,
  }
}

/** Map an attack_event row. */
function mapAttackEvent(row: Row): AttackEvent {
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: text(row, 'created_at'),
    updatedAt: text(row, 'created_at'),
    piiLevel: 'NONE',
    auditRef: text(row, 'attack_event_id'),
    attackEventId: text(row, 'attack_event_id'),
    attackType: text(row, 'attack_type'),
    riskEventIds: parseJson<AttackEvent['riskEventIds']>(row.risk_event_ids_json),
    firstSeenAt: text(row, 'first_seen_at'),
    lastSeenAt: text(row, 'last_seen_at'),
    severity: textOrNull(row, 'severity') as AttackEvent['severity'],
    evidenceRefs: parseJson<AttackEvent['evidenceRefs']>(row.evidence_refs_json),
    status: text(row, 'status') as AttackEvent['status'],
    closedAt: textOrNull(row, 'closed_at'),
  }
}

/** Map an attack_event_link row. The link table stores no timestamps, so link times come from validity bounds. */
function mapAttackEventLink(row: Row): AttackEventLink {
  const validFrom = textOrNull(row, 'valid_from')
  const validTo = textOrNull(row, 'valid_to')
  const createdAt = validFrom ?? '1970-01-01T00:00:00.000Z'
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt,
    updatedAt: validTo ?? createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'link_id'),
    linkId: text(row, 'link_id'),
    attackEventId: text(row, 'attack_event_id'),
    riskEventId: text(row, 'risk_event_id'),
    basis: text(row, 'basis'),
    confidence: num(row, 'confidence'),
    validFrom,
    validTo,
    source: text(row, 'source') as AttackEventLink['source'],
    invalidated: num(row, 'invalidated') === 1,
  }
}

/** Map a proposal row. */
function mapProposal(row: Row): Proposal {
  const createdAt = textOrNull(row, 'created_at') ?? '1970-01-01T00:00:00.000Z'
  const submittedAt = textOrNull(row, 'submitted_at')
  const withdrawnAt = textOrNull(row, 'withdrawn_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    updatedAt: withdrawnAt ?? submittedAt ?? createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'proposal_id'),
    proposalId: text(row, 'proposal_id'),
    riskEventId: text(row, 'risk_event_id'),
    riskCycleId: text(row, 'risk_cycle_id'),
    category: text(row, 'category') as Proposal['category'],
    proposalType: text(row, 'proposal_type') as Proposal['proposalType'],
    title: text(row, 'title'),
    summary: text(row, 'summary'),
    recommendation: text(row, 'recommendation'),
    reason: text(row, 'reason'),
    applicableTargets: parseJson<Proposal['applicableTargets']>(row.applicable_targets_json),
    ruleRefs: parseJson<Proposal['ruleRefs']>(row.rule_refs_json),
    evidenceRefs: parseJson<Proposal['evidenceRefs']>(row.evidence_refs_json),
    status: text(row, 'status') as Proposal['status'],
    version: num(row, 'version'),
    createdBy: text(row, 'created_by'),
    createdAt,
    submittedAt,
    withdrawnAt,
    supersededBy: textOrNull(row, 'superseded_by'),
    expiresAt: textOrNull(row, 'expires_at'),
    idempotencyKeyHash: text(row, 'idempotency_key_hash'),
  }
}

/** Map a proposal_review row. */
function mapProposalReview(row: Row): ProposalReviewRecord {
  const recordedAt = text(row, 'recorded_at')
  const note = textOrNull(row, 'note')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: recordedAt,
    updatedAt: recordedAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'audit_ref'),
    reviewId: text(row, 'review_id'),
    proposalId: text(row, 'proposal_id'),
    proposalVersion: num(row, 'proposal_version'),
    reviewer: text(row, 'reviewer'),
    outcome: text(row, 'outcome') as ProposalReviewRecord['outcome'],
    ...(note === null ? {} : { note }),
    recordedAt,
  }
}

/** Map a task row to the domain object. */
function mapTask(row: Row): Task {
  const createdAt = text(row, 'created_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt,
    updatedAt: createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'task_id'),
    taskId: text(row, 'task_id'),
    taskType: text(row, 'task_type') as Task['taskType'],
    status: text(row, 'status') as Task['status'],
    cycleId: textOrNull(row, 'cycle_id'),
    triggerId: textOrNull(row, 'trigger_id'),
    inputHash: text(row, 'input_hash'),
    window: { start: text(row, 'window_start'), end: text(row, 'window_end') },
    mode: textOrNull(row, 'mode') as Task['mode'],
    sourceId: textOrNull(row, 'source_id'),
    configSnapshotId: text(row, 'config_snapshot_id'),
    idempotencyKeyHash: text(row, 'idempotency_key_hash'),
    attempt: num(row, 'attempt'),
    maxAttempts: num(row, 'max_attempts'),
    progress: num(row, 'progress'),
    deadlineAt: text(row, 'deadline_at'),
    cancelRequestedAt: textOrNull(row, 'cancel_requested_at'),
    cancelReason: textOrNull(row, 'cancel_reason'),
    startedAt: textOrNull(row, 'started_at'),
    finishedAt: textOrNull(row, 'finished_at'),
    error: parseOptionalJson<Task['error']>(row.error_json),
    resultRef: parseOptionalJson<Record<string, unknown>>(row.result_ref_json),
    leaseOwner: textOrNull(row, 'lease_owner'),
    leaseExpiresAt: textOrNull(row, 'lease_expires_at'),
    version: num(row, 'version'),
  }
}

/** Map an inspection_cycle row to the domain object. */
function mapInspectionCycle(row: Row): InspectionCycle {
  const createdAt = text(row, 'created_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt,
    updatedAt: createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'cycle_id'),
    cycleId: text(row, 'cycle_id'),
    scheduleId: text(row, 'schedule_id'),
    windowStart: text(row, 'window_start'),
    windowEnd: text(row, 'window_end'),
    triggerType: text(row, 'trigger_type') as InspectionCycle['triggerType'],
    status: text(row, 'status') as InspectionCycle['status'],
    snapshotId: text(row, 'snapshot_id'),
    scheduleSnapshotHash: text(row, 'schedule_snapshot_hash'),
    expectedComponents: parseJson<InspectionCycle['expectedComponents']>(row.expected_components_json),
    taskIds: parseJson<InspectionCycle['taskIds']>(row.task_ids_json),
    evaluationId: textOrNull(row, 'evaluation_id'),
    reportId: textOrNull(row, 'report_id'),
    notificationId: textOrNull(row, 'notification_id'),
    createdBy: text(row, 'created_by') as InspectionCycle['createdBy'],
    completedAt: textOrNull(row, 'completed_at'),
    idempotencyKeyHash: text(row, 'idempotency_key_hash'),
    catchUp: bool(row, 'catch_up'),
    missedReason: textOrNull(row, 'missed_reason'),
    error: parseOptionalJson<InspectionCycle['error']>(row.error_json),
  }
}

/** Map an outbox row to the domain object. */
function mapOutbox(row: Row): Outbox {
  const nextAttemptAt = text(row, 'next_attempt_at')
  const createdAt = textOrNull(row, 'created_at') ?? nextAttemptAt
  const configSnapshotId = textOrNull(row, 'config_snapshot_id')
  const sourceVersions = parseOptionalJson<Record<string, string>>(row.source_versions_json)
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt,
    updatedAt: createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'outbox_id'),
    outboxId: text(row, 'outbox_id'),
    aggregateType: text(row, 'aggregate_type'),
    aggregateId: text(row, 'aggregate_id'),
    eventType: text(row, 'event_type'),
    payloadRef: text(row, 'payload_ref'),
    payloadHash: text(row, 'payload_hash'),
    status: text(row, 'status') as Outbox['status'],
    attempts: num(row, 'attempts'),
    nextAttemptAt,
    deliveredAt: textOrNull(row, 'delivered_at'),
    ...(configSnapshotId === null ? {} : { configSnapshotId }),
    ...(sourceVersions === null ? {} : { sourceVersions }),
  }
}

/** Map an inbox row to the domain object. */
function mapInbox(row: Row): Inbox {
  const receivedAt = textOrNull(row, 'received_at')
  const processedAt = textOrNull(row, 'processed_at')
  const createdAt = receivedAt ?? processedAt ?? ''
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt,
    updatedAt: createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'inbox_id'),
    inboxId: text(row, 'inbox_id'),
    source: text(row, 'source'),
    messageId: text(row, 'message_id'),
    payloadHash: text(row, 'payload_hash'),
    status: text(row, 'status') as Inbox['status'],
    receivedAt,
    processedAt,
  }
}

/** Map an audit_log row to the domain object. */
function mapAuditRecord(row: Row): AuditRecord {
  const at = text(row, 'at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: at,
    updatedAt: at,
    piiLevel: text(row, 'pii_level') as AuditRecord['piiLevel'],
    auditRef: text(row, 'audit_id'),
    auditId: text(row, 'audit_id'),
    actorType: text(row, 'actor_type') as AuditRecord['actorType'],
    actorId: text(row, 'actor_id'),
    action: text(row, 'action'),
    objectRefs: parseJson<AuditRecord['objectRefs']>(row.object_refs_json),
    paramsHash: text(row, 'params_hash'),
    resultStatus: text(row, 'result_status') as AuditRecord['resultStatus'],
    beforeState: parseOptionalJson<Record<string, unknown>>(row.before_state_json),
    afterState: parseOptionalJson<Record<string, unknown>>(row.after_state_json),
    at,
    traceId: text(row, 'trace_id'),
    requestId: text(row, 'request_id'),
    configSnapshotId: textOrNull(row, 'config_snapshot_id'),
  }
}

/** Map a config_snapshot row to the domain object. */
function mapConfigSnapshot(row: Row): ConfigSnapshot {
  const loadedAt = text(row, 'loaded_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: loadedAt,
    updatedAt: loadedAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'config_snapshot_id'),
    configSnapshotId: text(row, 'config_snapshot_id'),
    version: num(row, 'version'),
    dshConfigHash: text(row, 'dsh_config_hash'),
    businessConfigHash: text(row, 'business_config_hash'),
    scheduleSnapshotHash: text(row, 'schedule_snapshot_hash'),
    credentialRefs: parseJson<ConfigSnapshot['credentialRefs']>(row.credential_refs_json),
    loadedAt,
    effectiveAt: text(row, 'effective_at'),
    status: text(row, 'status') as ConfigSnapshot['status'],
    validatedAt: text(row, 'validated_at'),
    rolledBackFrom: textOrNull(row, 'rolled_back_from'),
    validationErrors: parseJson<ConfigSnapshot['validationErrors']>(row.validation_errors_json),
  }
}

/** Map an admin_command row to the domain object. */
function mapAdminCommand(row: Row): AdminCommand {
  const createdAt = text(row, 'created_at')
  return {
    schemaVersion: text(row, 'schema_version') || CONTRACT_SCHEMA_VERSION,
    createdAt,
    updatedAt: createdAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'command_id'),
    commandId: text(row, 'command_id'),
    operationType: text(row, 'operation_type') as AdminCommand['operationType'],
    targetId: text(row, 'target_id'),
    operator: text(row, 'operator'),
    reason: text(row, 'reason'),
    expectedVersion: num(row, 'expected_version'),
    payload: parseJson<AdminCommand['payload']>(row.payload_json),
    issuedAt: text(row, 'issued_at'),
    nonce: text(row, 'nonce'),
    payloadHash: text(row, 'payload_hash'),
    authMode: text(row, 'auth_mode') as AdminCommand['authMode'],
    signature: textOrNull(row, 'signature'),
    keyId: textOrNull(row, 'key_id'),
    status: text(row, 'status') as AdminCommand['status'],
    result: parseOptionalJson<Record<string, unknown>>(row.result_json),
    error: parseOptionalJson<NonNullable<AdminCommand['error']>>(row.error_json),
    completedAt: textOrNull(row, 'completed_at'),
  }
}

/** Map an admin_nonce row to the domain object. */
function mapAdminNonce(row: Row): AdminNonce {
  const issuedAt = text(row, 'issued_at')
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: issuedAt,
    updatedAt: issuedAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'command_id'),
    operator: text(row, 'operator'),
    nonce: text(row, 'nonce'),
    commandId: text(row, 'command_id'),
    issuedAt,
    expiresAt: text(row, 'expires_at'),
  }
}

/** Insert a config_snapshot row. */
function insertConfigSnapshotRow(db: DatabaseSync, snapshot: ConfigSnapshot): void {
  db.prepare(
    'INSERT INTO config_snapshot (config_snapshot_id, version, dsh_config_hash, business_config_hash, schedule_snapshot_hash, credential_refs_json, loaded_at, effective_at, status, validated_at, rolled_back_from, validation_errors_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    snapshot.configSnapshotId,
    snapshot.version,
    snapshot.dshConfigHash,
    snapshot.businessConfigHash,
    snapshot.scheduleSnapshotHash,
    JSON.stringify(snapshot.credentialRefs),
    snapshot.loadedAt,
    snapshot.effectiveAt,
    snapshot.status,
    snapshot.validatedAt,
    snapshot.rolledBackFrom ?? null,
    JSON.stringify(snapshot.validationErrors),
  )
}

/** Insert an admin_command row. */
function insertAdminCommandRow(db: DatabaseSync, command: AdminCommand): void {
  db.prepare(
    'INSERT INTO admin_command (command_id, schema_version, operation_type, target_id, operator, reason, expected_version, payload_json, issued_at, nonce, payload_hash, auth_mode, signature, key_id, status, result_json, error_json, created_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    command.commandId,
    command.schemaVersion,
    command.operationType,
    command.targetId,
    command.operator,
    command.reason,
    command.expectedVersion,
    JSON.stringify(command.payload),
    command.issuedAt,
    command.nonce,
    command.payloadHash,
    command.authMode,
    command.signature ?? null,
    command.keyId ?? null,
    command.status,
    command.result === null || command.result === undefined ? null : JSON.stringify(command.result),
    command.error === null || command.error === undefined ? null : JSON.stringify(command.error),
    command.createdAt,
    command.completedAt ?? null,
  )
}

/** Insert an admin_nonce row. */
function insertAdminNonceRow(db: DatabaseSync, nonce: AdminNonce): void {
  db.prepare(
    'INSERT INTO admin_nonce (operator, nonce, command_id, issued_at, expires_at) VALUES (?, ?, ?, ?, ?)',
  ).run(nonce.operator, nonce.nonce, nonce.commandId, nonce.issuedAt, nonce.expiresAt)
}

/** Read a config_snapshot row by id. */
function readConfigSnapshot(db: DatabaseSync, configSnapshotId: string): ConfigSnapshot | null {
  const row = db.prepare('SELECT * FROM config_snapshot WHERE config_snapshot_id = ?').get(configSnapshotId)
  return row === undefined ? null : mapConfigSnapshot(toRow(row))
}

/** Read a config_snapshot row by version. */
function readConfigSnapshotByVersion(db: DatabaseSync, version: number): ConfigSnapshot | null {
  const row = db.prepare('SELECT * FROM config_snapshot WHERE version = ?').get(version)
  return row === undefined ? null : mapConfigSnapshot(toRow(row))
}

/** Read the active config_snapshot row. */
function readActiveConfigSnapshot(db: DatabaseSync): ConfigSnapshot | null {
  const row = db.prepare("SELECT * FROM config_snapshot WHERE status = 'ACTIVE' ORDER BY version DESC LIMIT 1").get()
  return row === undefined ? null : mapConfigSnapshot(toRow(row))
}

/** Read an admin_command row. */
function readAdminCommand(db: DatabaseSync, commandId: string): AdminCommand | null {
  const row = db.prepare('SELECT * FROM admin_command WHERE command_id = ?').get(commandId)
  return row === undefined ? null : mapAdminCommand(toRow(row))
}

/** Read an admin_nonce row. */
function readAdminNonce(db: DatabaseSync, operator: string, nonce: string): AdminNonce | null {
  const row = db.prepare('SELECT * FROM admin_nonce WHERE operator = ? AND nonce = ?').get(operator, nonce)
  return row === undefined ? null : mapAdminNonce(toRow(row))
}

/** Read an inspection_cycle row by idempotency key hash. */
function readInspectionCycleByIdempotencyKey(db: DatabaseSync, idempotencyKeyHash: string): InspectionCycle | null {
  const row = db.prepare('SELECT * FROM inspection_cycle WHERE idempotency_key_hash = ?').get(idempotencyKeyHash)
  return row === undefined ? null : mapInspectionCycle(toRow(row))
}

/** Read the stored row version of a risk cycle. */
function readRiskCycleVersion(db: DatabaseSync, riskCycleId: string): number | null {
  const row = db.prepare('SELECT version FROM risk_cycle WHERE risk_cycle_id = ?').get(riskCycleId)
  return row === undefined ? null : num(toRow(row), 'version')
}

/** Read a proposal row from a database handle. */
function readProposal(db: DatabaseSync, proposalId: string): Proposal | null {
  const row = db.prepare('SELECT * FROM proposal WHERE proposal_id = ?').get(proposalId)
  return row === undefined ? null : mapProposal(toRow(row))
}

/** List proposal review rows for one proposal. */
function readProposalReviews(db: DatabaseSync, proposalId: string): ProposalReviewRecord[] {
  const rows = db.prepare('SELECT * FROM proposal_review WHERE proposal_id = ? ORDER BY recorded_at, rowid').all(proposalId)
  return rows.map(row => mapProposalReview(toRow(row)))
}

/** List every admin_command row in creation order. */
function readAllAdminCommands(db: DatabaseSync): AdminCommand[] {
  const rows = db.prepare('SELECT * FROM admin_command ORDER BY created_at, rowid').all()
  return rows.map(row => mapAdminCommand(toRow(row)))
}

/** Map a Journal audit row to its logical record. */
function mapJournalRow(row: Row): RiskAggregateJournalRecord {
  const after = parseJson<{ journal?: RiskAggregateJournalRecord }>(row.after_state_json)
  if (after.journal === undefined) {
    throw new HarnessError('Journal audit row is missing its logical record', 'RISK_MONITOR_STORAGE_ERROR')
  }
  return after.journal
}

/** Map an event row to the contract Event record; derived common fields follow the frozen schema v1 projection. */
function mapEvent(row: Row): RiskMonitorEvent {
  const base: Record<string, unknown> = {
    schemaVersion: text(row, 'schema_version'),
    createdAt: text(row, 'ingested_at'),
    updatedAt: text(row, 'ingested_at'),
    piiLevel: 'NONE',
    auditRef: text(row, 'lifecycle_ref'),
    eventId: text(row, 'event_id'),
    sourceId: text(row, 'source_id'),
    sourceType: text(row, 'source_type'),
    eventType: text(row, 'event_type'),
    subjectType: text(row, 'subject_type'),
    subjectId: text(row, 'subject_id'),
    eventTime: text(row, 'event_time'),
    collectedAt: text(row, 'collected_at'),
    ingestedAt: text(row, 'ingested_at'),
    traceId: textOrNull(row, 'trace_id'),
    correlationId: textOrNull(row, 'correlation_id'),
    payloadHash: text(row, 'payload_hash'),
    sourceReference: parseJson<unknown>(row.source_reference_json),
    sourceVersion: textOrNull(row, 'source_version'),
    idempotencyKey: text(row, 'idempotency_key'),
    idempotencyKeyHash: text(row, 'idempotency_key_hash'),
    quality: parseJson<unknown>(row.quality_json),
    status: text(row, 'status'),
    statusReason: textOrNull(row, 'status_reason'),
    lifecycleRef: text(row, 'lifecycle_ref'),
    supersedesEventId: textOrNull(row, 'supersedes_event_id'),
    supersededByEventId: textOrNull(row, 'superseded_by_event_id'),
    payload: parseJson<unknown>(row.payload_json),
  }
  const producer = textOrNull(row, 'producer')
  if (producer !== null) base.producer = producer
  const tags = parseOptionalJson<unknown>(row.tags_json)
  if (tags !== null) base.tags = tags
  const parsed = eventSchema.safeParse(base)
  if (!parsed.success) {
    throw new HarnessError(
      `Invalid event row ${text(row, 'event_id')}: ${parsed.error.issues.map(issue => `${issue.path.join('.') || '$'}: ${issue.message}`).join('; ')}`,
      'RISK_MONITOR_STORAGE_ERROR',
    )
  }
  return parsed.data
}

/** Map an event_lifecycle row to the contract lifecycle record. */
function mapEventLifecycle(row: Row): EventLifecycle {
  const startedAt = textOrNull(row, 'started_at')
  const finishedAt = textOrNull(row, 'finished_at')
  const base: Record<string, unknown> = {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: startedAt ?? finishedAt ?? '',
    updatedAt: finishedAt ?? startedAt ?? '',
    piiLevel: 'NONE',
    auditRef: text(row, 'lifecycle_id'),
    eventId: text(row, 'event_id'),
    status: text(row, 'status'),
    reason: textOrNull(row, 'reason'),
    attempt: num(row, 'attempt'),
    startedAt,
    finishedAt,
    nextRetryAt: textOrNull(row, 'next_retry_at'),
    lastError: parseOptionalJson<unknown>(row.last_error_json),
  }
  const parsed = eventLifecycleSchema.safeParse(base)
  if (!parsed.success) {
    throw new HarnessError(
      `Invalid event lifecycle row ${text(row, 'lifecycle_id')}: ${parsed.error.issues.map(issue => `${issue.path.join('.') || '$'}: ${issue.message}`).join('; ')}`,
      'RISK_MONITOR_STORAGE_ERROR',
    )
  }
  return parsed.data
}

/** Immutable event fields used for in-place mutation detection. */
function immutableEventFields(event: RiskMonitorEvent): Record<string, unknown> {
  const record: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(event)) {
    if (key === 'status' || key === 'statusReason' || key === 'supersededByEventId') continue
    if (value !== undefined) record[key] = value
  }
  return record
}

/** Map a metric row to the contract Metric record; derived common fields follow the frozen schema v1 projection. */
function mapMetric(row: Row): Metric {
  const computedAt = text(row, 'computed_at')
  const base: Record<string, unknown> = {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: computedAt,
    updatedAt: computedAt,
    piiLevel: 'NONE',
    auditRef: text(row, 'calculation_id'),
    metricId: text(row, 'metric_id'),
    metricKey: text(row, 'metric_key'),
    metricVersion: text(row, 'metric_version'),
    subjectType: text(row, 'subject_type'),
    subjectId: text(row, 'subject_id'),
    window: { start: text(row, 'window_start'), end: text(row, 'window_end') },
    value: parseOptionalJson<number | string>(row.value_text),
    unit: text(row, 'unit'),
    precision: num(row, 'precision'),
    aggregation: text(row, 'aggregation'),
    sampleCount: num(row, 'sample_count'),
    dimensions: parseJson<Record<string, string>>(row.dimensions_json),
    calculationId: text(row, 'calculation_id'),
    calculationVersion: text(row, 'calculation_version'),
    dataQuality: parseJson<unknown>(row.data_quality_json),
    computedAt,
    sourceVersions: parseJson<Record<string, string>>(row.source_versions_json),
  }
  const parsed = metricSchema.safeParse(base)
  if (!parsed.success) {
    throw new HarnessError(
      `Invalid metric row ${text(row, 'metric_id')}: ${parsed.error.issues.map(issue => `${issue.path.join('.') || '$'}: ${issue.message}`).join('; ')}`,
      'RISK_MONITOR_STORAGE_ERROR',
    )
  }
  return parsed.data
}

/** Whether an audit row records an action against a metric calculation version. */
function auditReferencesMetric(row: Row, metric: Metric): boolean {
  const refs = parseOptionalJson<unknown>(row.object_refs_json)
  if (!Array.isArray(refs)) return false
  return refs.some((ref) => {
    if (typeof ref !== 'object' || ref === null) return false
    const record = ref as Record<string, unknown>
    return record.type === 'metric' && record.id === metric.metricId && (record.version === undefined || record.version === metric.calculationVersion)
  })
}

/** Whether any audit row records an action against a metric calculation version. */
function hasMetricAudit(db: DatabaseSync, metric: Metric): boolean {
  const rows = db.prepare('SELECT object_refs_json FROM audit_log ORDER BY rowid').all()
  return rows.some(row => auditReferencesMetric(toRow(row), metric))
}

/** Upsert a metric row, rejecting mutation of an existing calculation version and unaudited recalculations. */
function upsertMetricRow(db: DatabaseSync, metric: Metric): void {
  const existingRow = db.prepare('SELECT * FROM metric WHERE metric_id = ?').get(metric.metricId)
  if (existingRow !== undefined) {
    const existing = mapMetric(toRow(existingRow))
    if (canonicalizeJson(existing) !== canonicalizeJson(metric)) {
      throw new HarnessError(
        `Metric ${metric.metricId} is immutable; a calculation version cannot be overwritten`,
        'RISK_MONITOR_METRIC_IMMUTABLE',
      )
    }
    return
  }
  const seriesRows = db.prepare(
    'SELECT metric_id, calculation_version FROM metric WHERE metric_key = ? AND subject_type = ? AND subject_id = ? AND window_start = ? AND window_end = ?',
  ).all(metric.metricKey, metric.subjectType, metric.subjectId, metric.window.start, metric.window.end)
  const series = seriesRows.map(row => toRow(row))
  for (const row of series) {
    if (text(row, 'calculation_version') === metric.calculationVersion) {
      throw new HarnessError(
        `Metric ${metric.metricKey} already has calculation version ${metric.calculationVersion} under ${text(row, 'metric_id')}`,
        'RISK_MONITOR_METRIC_CONFLICT',
      )
    }
  }
  if (series.length > 0 && !hasMetricAudit(db, metric)) {
    throw new HarnessError(
      `Recalculating metric ${metric.metricKey} requires an audit record for calculation version ${metric.calculationVersion}`,
      'RISK_MONITOR_METRIC_AUDIT_REQUIRED',
    )
  }
  db.prepare(
    'INSERT INTO metric (metric_id, metric_key, metric_version, subject_type, subject_id, window_start, window_end, value_text, unit, precision, aggregation, sample_count, dimensions_json, calculation_id, calculation_version, data_quality_json, computed_at, source_versions_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    metric.metricId,
    metric.metricKey,
    metric.metricVersion,
    metric.subjectType,
    metric.subjectId,
    metric.window.start,
    metric.window.end,
    metric.value === null || metric.value === undefined ? null : JSON.stringify(metric.value),
    metric.unit,
    metric.precision,
    metric.aggregation,
    metric.sampleCount,
    canonicalizeJson(metric.dimensions),
    metric.calculationId,
    metric.calculationVersion,
    canonicalizeJson(metric.dataQuality),
    metric.computedAt,
    canonicalizeJson(metric.sourceVersions),
  )
}

/** Map a target Event status pair to the transition event that permits it. */
function eventTransitionForStatus(from: RiskMonitorEvent['status'], to: RiskMonitorEvent['status']): 'ACCEPT' | 'REJECT' | 'SUPERSEDE' | null {
  if (from === 'ACCEPTED' && to === 'SUPERSEDED') return 'SUPERSEDE'
  if (from === 'QUARANTINED' && to === 'ACCEPTED') return 'ACCEPT'
  if (from === 'QUARANTINED' && to === 'REJECTED') return 'REJECT'
  return null
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Insert or update a risk_event row. */
function upsertRiskEvent(db: DatabaseSync, event: RiskEvent): void {
  db.prepare(
    'INSERT INTO risk_event (risk_event_id, subject_type, subject_id, risk_type, first_detected_at, last_detected_at, current_severity, active_risk_cycle_id, risk_cycle_ids_json, data_quality_json, source_refs_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(risk_event_id) DO UPDATE SET subject_type = excluded.subject_type, subject_id = excluded.subject_id, risk_type = excluded.risk_type, first_detected_at = excluded.first_detected_at, last_detected_at = excluded.last_detected_at, current_severity = excluded.current_severity, active_risk_cycle_id = excluded.active_risk_cycle_id, risk_cycle_ids_json = excluded.risk_cycle_ids_json, data_quality_json = excluded.data_quality_json, source_refs_json = excluded.source_refs_json, updated_at = excluded.updated_at',
  ).run(
    event.riskEventId,
    event.subjectType,
    event.subjectId,
    event.riskType,
    event.firstDetectedAt,
    event.lastDetectedAt,
    nullable(event.currentSeverity),
    nullable(event.activeRiskCycleId),
    JSON.stringify(event.riskCycleIds),
    JSON.stringify(event.dataQuality),
    JSON.stringify(event.sourceRefs),
    event.createdAt,
    event.updatedAt,
  )
}

/** Insert or update a risk_cycle row, incrementing its row version on update. */
function upsertRiskCycle(db: DatabaseSync, cycle: RiskCycle): void {
  db.prepare(
    'INSERT INTO risk_cycle (risk_cycle_id, risk_event_id, window_start, window_end, status, score, severity, closure_source, reopen_source, previous_cycle_id, consecutive_no_hit_windows, required_no_hit_windows, data_quality_streak_json, snapshot_id, created_at, closed_at, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0) ' +
    'ON CONFLICT(risk_cycle_id) DO UPDATE SET risk_event_id = excluded.risk_event_id, window_start = excluded.window_start, window_end = excluded.window_end, status = excluded.status, score = excluded.score, severity = excluded.severity, closure_source = excluded.closure_source, reopen_source = excluded.reopen_source, previous_cycle_id = excluded.previous_cycle_id, consecutive_no_hit_windows = excluded.consecutive_no_hit_windows, required_no_hit_windows = excluded.required_no_hit_windows, data_quality_streak_json = excluded.data_quality_streak_json, snapshot_id = excluded.snapshot_id, closed_at = excluded.closed_at, version = risk_cycle.version + 1',
  ).run(
    cycle.riskCycleId,
    cycle.riskEventId,
    cycle.windowStart,
    cycle.windowEnd,
    cycle.status,
    cycle.score ?? null,
    nullable(cycle.severity),
    nullable(cycle.closureSource),
    nullable(cycle.reopenSource),
    nullable(cycle.previousCycleId),
    cycle.consecutiveNoHitWindows,
    cycle.requiredNoHitWindows,
    JSON.stringify(cycle.dataQualityStreak),
    cycle.snapshotId,
    cycle.createdAt,
    nullable(cycle.closedAt),
  )
}

/** Insert a risk_cycle_transition row. */
function insertTransition(db: DatabaseSync, transition: RiskCycleTransitionRecord): void {
  db.prepare(
    'INSERT INTO risk_cycle_transition (transition_id, risk_cycle_id, from_status, to_status, trigger, closure_source, reopen_source, reason, actor, audit_ref, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    transition.transitionId,
    transition.riskCycleId,
    transition.fromStatus,
    transition.toStatus,
    transition.trigger,
    transition.closureSource,
    transition.reopenSource,
    transition.reason,
    transition.actor,
    transition.auditRef,
    transition.occurredAt,
  )
}

/** Insert an evidence version row. */
function insertEvidenceRow(db: DatabaseSync, evidence: Evidence): void {
  db.prepare(
    'INSERT INTO evidence (evidence_id, version, risk_event_id, risk_cycle_id, evidence_type, rule_refs_json, metric_refs_json, calculation_version, key_input_snapshot_ref, relation_refs_json, source_refs_json, summary, content_ref, content_hash, pii_level, data_quality_json, computed_at, rule_set_version, score_formula_version, appended_at, supersedes, audit_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    evidence.evidenceId,
    evidence.version,
    evidence.riskEventId,
    evidence.riskCycleId,
    evidence.evidenceType,
    JSON.stringify(evidence.ruleRefs),
    JSON.stringify(evidence.metricRefs),
    evidence.calculationVersion,
    evidence.keyInputSnapshotRef,
    JSON.stringify(evidence.relationRefs),
    JSON.stringify(evidence.sourceRefs),
    evidence.summary,
    evidence.contentRef,
    evidence.contentHash,
    evidence.piiLevel,
    JSON.stringify(evidence.dataQuality),
    evidence.computedAt,
    evidence.ruleSetVersion,
    evidence.scoreFormulaVersion,
    evidence.appendedAt,
    evidence.supersedes ?? null,
    evidence.auditRef,
  )
}

/** Insert a risk_event_history row. */
function insertRiskEventHistoryRow(db: DatabaseSync, history: RiskEventHistory): void {
  db.prepare(
    'INSERT INTO risk_event_history (history_id, risk_event_id, risk_cycle_id, from_status, to_status, trigger, rule_refs_json, operator, occurred_at, audit_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    history.historyId,
    history.riskEventId,
    history.riskCycleId,
    history.fromStatus,
    history.toStatus,
    history.trigger,
    JSON.stringify(history.ruleRefs),
    history.operator,
    history.occurredAt,
    history.auditRef,
  )
}

/** Insert or update an evaluation row. */
function upsertEvaluationRow(db: DatabaseSync, evaluation: Evaluation): void {
  db.prepare(
    'INSERT INTO evaluation (evaluation_id, rule_set_version, score_formula_version, config_snapshot_id, window_start, window_end, input_refs_json, input_metric_versions_json, entity_scope_json, evaluation_status, matched_rules_json, risk_refs_json, evidence_refs_json, data_quality_json, score, severity, computed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(evaluation_id) DO UPDATE SET rule_set_version = excluded.rule_set_version, score_formula_version = excluded.score_formula_version, config_snapshot_id = excluded.config_snapshot_id, window_start = excluded.window_start, window_end = excluded.window_end, input_refs_json = excluded.input_refs_json, input_metric_versions_json = excluded.input_metric_versions_json, entity_scope_json = excluded.entity_scope_json, evaluation_status = excluded.evaluation_status, matched_rules_json = excluded.matched_rules_json, risk_refs_json = excluded.risk_refs_json, evidence_refs_json = excluded.evidence_refs_json, data_quality_json = excluded.data_quality_json, score = excluded.score, severity = excluded.severity, computed_at = excluded.computed_at',
  ).run(
    evaluation.evaluationId,
    evaluation.ruleSetVersion,
    evaluation.scoreFormulaVersion,
    evaluation.configSnapshotId,
    evaluation.window.start,
    evaluation.window.end,
    JSON.stringify(evaluation.inputRefs),
    JSON.stringify(evaluation.inputMetricVersions),
    JSON.stringify(evaluation.entityScope),
    evaluation.evaluationStatus,
    JSON.stringify(evaluation.matchedRules),
    JSON.stringify(evaluation.riskRefs),
    JSON.stringify(evaluation.evidenceRefs),
    JSON.stringify(evaluation.dataQuality),
    evaluation.score ?? null,
    nullable(evaluation.severity),
    evaluation.computedAt,
  )
}

/** Insert or update an attack_event row. */
function upsertAttackEvent(db: DatabaseSync, attackEvent: AttackEvent): void {
  db.prepare(
    'INSERT INTO attack_event (attack_event_id, attack_type, risk_event_ids_json, first_seen_at, last_seen_at, severity, evidence_refs_json, status, created_at, closed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(attack_event_id) DO UPDATE SET attack_type = excluded.attack_type, risk_event_ids_json = excluded.risk_event_ids_json, first_seen_at = excluded.first_seen_at, last_seen_at = excluded.last_seen_at, severity = excluded.severity, evidence_refs_json = excluded.evidence_refs_json, status = excluded.status, created_at = excluded.created_at, closed_at = excluded.closed_at',
  ).run(
    attackEvent.attackEventId,
    attackEvent.attackType,
    JSON.stringify(attackEvent.riskEventIds),
    attackEvent.firstSeenAt,
    attackEvent.lastSeenAt,
    nullable(attackEvent.severity),
    JSON.stringify(attackEvent.evidenceRefs),
    attackEvent.status,
    attackEvent.createdAt,
    nullable(attackEvent.closedAt),
  )
}

/** Insert an attack_event_link row. */
function insertAttackEventLink(db: DatabaseSync, link: AttackEventLink): void {
  db.prepare(
    'INSERT INTO attack_event_link (link_id, attack_event_id, risk_event_id, basis, confidence, valid_from, valid_to, source, invalidated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    link.linkId,
    link.attackEventId,
    link.riskEventId,
    link.basis,
    link.confidence,
    nullable(link.validFrom),
    nullable(link.validTo),
    link.source,
    link.invalidated ? 1 : 0,
  )
}

/** Update a mutable attack_event_link row and fail when the link does not exist. */
function updateAttackEventLinkRow(db: DatabaseSync, link: AttackEventLink): void {
  const result = db.prepare(
    'UPDATE attack_event_link SET attack_event_id = ?, risk_event_id = ?, basis = ?, confidence = ?, valid_from = ?, valid_to = ?, source = ?, invalidated = ? WHERE link_id = ?',
  ).run(
    link.attackEventId,
    link.riskEventId,
    link.basis,
    link.confidence,
    nullable(link.validFrom),
    nullable(link.validTo),
    link.source,
    link.invalidated ? 1 : 0,
    link.linkId,
  )
  if (Number(result.changes) === 0) {
    throw new HarnessError(`Attack-event link ${link.linkId} not found`, 'RISK_MONITOR_ATTACK_LINK_NOT_FOUND')
  }
}

/** Insert an append-only proposal_review row. */
function insertProposalReviewRow(db: DatabaseSync, review: ProposalReviewRecord): void {
  db.prepare(
    'INSERT INTO proposal_review (review_id, proposal_id, proposal_version, reviewer, outcome, note, recorded_at, audit_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    review.reviewId,
    review.proposalId,
    review.proposalVersion,
    review.reviewer,
    review.outcome,
    nullable(review.note),
    review.recordedAt,
    review.auditRef,
  )
}

/** Insert an outbox row. */
function insertOutboxRow(db: DatabaseSync, outbox: Outbox): void {
  db.prepare(
    'INSERT INTO outbox (outbox_id, aggregate_type, aggregate_id, event_type, payload_ref, payload_hash, status, attempts, next_attempt_at, created_at, delivered_at, config_snapshot_id, source_versions_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    outbox.outboxId,
    outbox.aggregateType,
    outbox.aggregateId,
    outbox.eventType,
    outbox.payloadRef,
    outbox.payloadHash,
    outbox.status,
    outbox.attempts,
    outbox.nextAttemptAt,
    outbox.createdAt,
    nullable(outbox.deliveredAt),
    nullable(outbox.configSnapshotId),
    nullable(outbox.sourceVersions === undefined ? undefined : JSON.stringify(outbox.sourceVersions)),
  )
}

/** Insert an audit_log row. */
function insertAuditRow(db: DatabaseSync, record: AuditRecord): void {
  db.prepare(
    'INSERT INTO audit_log (audit_id, actor_type, actor_id, action, object_refs_json, params_hash, result_status, before_state_json, after_state_json, at, trace_id, request_id, config_snapshot_id, pii_level) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    record.auditId,
    record.actorType,
    record.actorId,
    record.action,
    JSON.stringify(record.objectRefs),
    record.paramsHash,
    record.resultStatus,
    record.beforeState === undefined || record.beforeState === null ? null : JSON.stringify(record.beforeState),
    record.afterState === undefined || record.afterState === null ? null : JSON.stringify(record.afterState),
    record.at,
    record.traceId,
    record.requestId,
    nullable(record.configSnapshotId),
    record.piiLevel,
  )
}

/** Insert an event row, or apply a legal status transition to an existing immutable event. */
function upsertEventRow(db: DatabaseSync, event: RiskMonitorEvent): void {
  const existingRow = db.prepare('SELECT * FROM event WHERE event_id = ?').get(event.eventId)
  if (existingRow !== undefined) {
    const existing = mapEvent(toRow(existingRow))
    if (canonicalizeJson(immutableEventFields(existing)) !== canonicalizeJson(immutableEventFields(event))) {
      throw new HarnessError(
        `Event ${event.eventId} is immutable; only status transitions and supersede links may change`,
        'RISK_MONITOR_EVENT_IMMUTABLE',
      )
    }
    if (existing.status === event.status) {
      if (existing.statusReason !== event.statusReason || existing.supersededByEventId !== event.supersededByEventId) {
        throw new HarnessError(
          `Event ${event.eventId} is immutable; status reason and supersede link require a status transition`,
          'RISK_MONITOR_EVENT_IMMUTABLE',
        )
      }
      return
    }
    const transitionEvent = eventTransitionForStatus(existing.status, event.status)
    if (transitionEvent === null) {
      throw new HarnessError(
        `Event ${event.eventId} cannot transition from ${existing.status} to ${event.status}`,
        'RISK_MONITOR_EVENT_TRANSITION',
      )
    }
    const transition = applyTransition(EVENT_TRANSITIONS, existing.status, transitionEvent)
    if (!transition.ok) {
      throw new HarnessError(`Event ${event.eventId}: ${transition.message}`, 'RISK_MONITOR_EVENT_TRANSITION')
    }
    if (event.status === 'SUPERSEDED' && (event.supersededByEventId === null || event.supersededByEventId === undefined)) {
      throw new HarnessError(`Event ${event.eventId} requires supersededByEventId when superseded`, 'RISK_MONITOR_EVENT_IMMUTABLE')
    }
    db.prepare('UPDATE event SET status = ?, status_reason = ?, superseded_by_event_id = ? WHERE event_id = ?').run(
      event.status,
      nullable(event.statusReason),
      nullable(event.supersededByEventId),
      event.eventId,
    )
    return
  }
  const hashConflict = db.prepare('SELECT event_id FROM event WHERE idempotency_key_hash = ?').get(event.idempotencyKeyHash)
  if (hashConflict !== undefined) {
    throw new HarnessError(
      `Idempotency key hash ${event.idempotencyKeyHash} is already bound to event ${text(toRow(hashConflict), 'event_id')}`,
      'RISK_MONITOR_IDEMPOTENCY_CONFLICT',
    )
  }
  db.prepare(
    'INSERT INTO event (event_id, schema_version, source_id, source_type, event_type, subject_type, subject_id, event_time, collected_at, ingested_at, producer, trace_id, correlation_id, tags_json, payload_json, payload_hash, source_reference_json, source_version, idempotency_key, idempotency_key_hash, quality_json, status, status_reason, lifecycle_ref, supersedes_event_id, superseded_by_event_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    event.eventId,
    event.schemaVersion,
    event.sourceId,
    event.sourceType,
    event.eventType,
    event.subjectType,
    event.subjectId,
    event.eventTime,
    event.collectedAt,
    event.ingestedAt,
    nullable(event.producer),
    nullable(event.traceId),
    nullable(event.correlationId),
    event.tags === undefined ? null : JSON.stringify(event.tags),
    JSON.stringify(event.payload),
    event.payloadHash,
    JSON.stringify(event.sourceReference),
    nullable(event.sourceVersion),
    event.idempotencyKey,
    event.idempotencyKeyHash,
    JSON.stringify(event.quality),
    event.status,
    nullable(event.statusReason),
    event.lifecycleRef,
    nullable(event.supersedesEventId),
    nullable(event.supersededByEventId),
  )
}

/** Insert or update an event_lifecycle row keyed by its auditRef. */
function upsertEventLifecycleRow(db: DatabaseSync, lifecycle: EventLifecycle): void {
  db.prepare(
    'INSERT INTO event_lifecycle (lifecycle_id, event_id, status, reason, attempt, started_at, finished_at, next_retry_at, last_error_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(lifecycle_id) DO UPDATE SET event_id = excluded.event_id, status = excluded.status, reason = excluded.reason, attempt = excluded.attempt, started_at = excluded.started_at, finished_at = excluded.finished_at, next_retry_at = excluded.next_retry_at, last_error_json = excluded.last_error_json',
  ).run(
    lifecycle.auditRef,
    lifecycle.eventId,
    lifecycle.status,
    nullable(lifecycle.reason),
    lifecycle.attempt,
    nullable(lifecycle.startedAt),
    nullable(lifecycle.finishedAt),
    nullable(lifecycle.nextRetryAt),
    lifecycle.lastError === undefined || lifecycle.lastError === null ? null : JSON.stringify(lifecycle.lastError),
  )
}

/** Insert or update a task row. */
function upsertTaskRow(db: DatabaseSync, task: Task): void {
  db.prepare(
    'INSERT INTO task (task_id, task_type, status, cycle_id, trigger_id, input_hash, window_start, window_end, mode, source_id, config_snapshot_id, idempotency_key_hash, attempt, max_attempts, progress, deadline_at, cancel_requested_at, cancel_reason, created_at, started_at, finished_at, error_json, result_ref_json, lease_owner, lease_expires_at, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(task_id) DO UPDATE SET task_type = excluded.task_type, status = excluded.status, cycle_id = excluded.cycle_id, trigger_id = excluded.trigger_id, input_hash = excluded.input_hash, window_start = excluded.window_start, window_end = excluded.window_end, mode = excluded.mode, source_id = excluded.source_id, config_snapshot_id = excluded.config_snapshot_id, idempotency_key_hash = excluded.idempotency_key_hash, attempt = excluded.attempt, max_attempts = excluded.max_attempts, progress = excluded.progress, deadline_at = excluded.deadline_at, cancel_requested_at = excluded.cancel_requested_at, cancel_reason = excluded.cancel_reason, created_at = excluded.created_at, started_at = excluded.started_at, finished_at = excluded.finished_at, error_json = excluded.error_json, result_ref_json = excluded.result_ref_json, lease_owner = excluded.lease_owner, lease_expires_at = excluded.lease_expires_at, version = excluded.version',
  ).run(
    task.taskId,
    task.taskType,
    task.status,
    nullable(task.cycleId),
    nullable(task.triggerId),
    task.inputHash,
    task.window.start,
    task.window.end,
    nullable(task.mode),
    nullable(task.sourceId),
    task.configSnapshotId,
    task.idempotencyKeyHash,
    task.attempt,
    task.maxAttempts,
    task.progress,
    task.deadlineAt,
    nullable(task.cancelRequestedAt),
    nullable(task.cancelReason),
    task.createdAt,
    nullable(task.startedAt),
    nullable(task.finishedAt),
    task.error === undefined || task.error === null ? null : JSON.stringify(task.error),
    task.resultRef === undefined || task.resultRef === null ? null : JSON.stringify(task.resultRef),
    nullable(task.leaseOwner),
    nullable(task.leaseExpiresAt),
    task.version,
  )
}

/** Insert or update an inspection_cycle row. */
function upsertInspectionCycleRow(db: DatabaseSync, cycle: InspectionCycle): void {
  db.prepare(
    'INSERT INTO inspection_cycle (cycle_id, schedule_id, window_start, window_end, trigger_type, status, snapshot_id, schedule_snapshot_hash, expected_components_json, task_ids_json, evaluation_id, report_id, notification_id, created_by, created_at, completed_at, idempotency_key_hash, catch_up, missed_reason, error_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(cycle_id) DO UPDATE SET schedule_id = excluded.schedule_id, window_start = excluded.window_start, window_end = excluded.window_end, trigger_type = excluded.trigger_type, status = excluded.status, snapshot_id = excluded.snapshot_id, schedule_snapshot_hash = excluded.schedule_snapshot_hash, expected_components_json = excluded.expected_components_json, task_ids_json = excluded.task_ids_json, evaluation_id = excluded.evaluation_id, report_id = excluded.report_id, notification_id = excluded.notification_id, created_by = excluded.created_by, created_at = excluded.created_at, completed_at = excluded.completed_at, idempotency_key_hash = excluded.idempotency_key_hash, catch_up = excluded.catch_up, missed_reason = excluded.missed_reason, error_json = excluded.error_json',
  ).run(
    cycle.cycleId,
    cycle.scheduleId,
    cycle.windowStart,
    cycle.windowEnd,
    cycle.triggerType,
    cycle.status,
    cycle.snapshotId,
    cycle.scheduleSnapshotHash,
    JSON.stringify(cycle.expectedComponents),
    JSON.stringify(cycle.taskIds),
    nullable(cycle.evaluationId),
    nullable(cycle.reportId),
    nullable(cycle.notificationId),
    cycle.createdBy,
    cycle.createdAt,
    nullable(cycle.completedAt),
    cycle.idempotencyKeyHash,
    cycle.catchUp ? 1 : 0,
    nullable(cycle.missedReason),
    cycle.error === undefined || cycle.error === null ? null : JSON.stringify(cycle.error),
  )
}

/** Insert or update a proposal row. */
function upsertProposalRow(db: DatabaseSync, proposal: Proposal): void {
  db.prepare(
    'INSERT INTO proposal (proposal_id, risk_event_id, risk_cycle_id, category, proposal_type, title, summary, recommendation, reason, applicable_targets_json, rule_refs_json, evidence_refs_json, status, version, created_by, created_at, submitted_at, withdrawn_at, superseded_by, expires_at, idempotency_key_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(proposal_id) DO UPDATE SET risk_event_id = excluded.risk_event_id, risk_cycle_id = excluded.risk_cycle_id, category = excluded.category, proposal_type = excluded.proposal_type, title = excluded.title, summary = excluded.summary, recommendation = excluded.recommendation, reason = excluded.reason, applicable_targets_json = excluded.applicable_targets_json, rule_refs_json = excluded.rule_refs_json, evidence_refs_json = excluded.evidence_refs_json, status = excluded.status, version = excluded.version, created_by = excluded.created_by, created_at = excluded.created_at, submitted_at = excluded.submitted_at, withdrawn_at = excluded.withdrawn_at, superseded_by = excluded.superseded_by, expires_at = excluded.expires_at, idempotency_key_hash = excluded.idempotency_key_hash',
  ).run(
    proposal.proposalId,
    proposal.riskEventId,
    proposal.riskCycleId,
    proposal.category,
    proposal.proposalType,
    proposal.title,
    proposal.summary,
    proposal.recommendation,
    proposal.reason,
    JSON.stringify(proposal.applicableTargets),
    JSON.stringify(proposal.ruleRefs),
    JSON.stringify(proposal.evidenceRefs),
    proposal.status,
    proposal.version,
    proposal.createdBy,
    proposal.createdAt,
    nullable(proposal.submittedAt),
    nullable(proposal.withdrawnAt),
    nullable(proposal.supersededBy),
    nullable(proposal.expiresAt),
    proposal.idempotencyKeyHash,
  )
}

/** Read a risk event from a database handle. */
function readRiskEvent(db: DatabaseSync, riskEventId: string): RiskEvent | null {
  const row = db.prepare('SELECT * FROM risk_event WHERE risk_event_id = ?').get(riskEventId)
  return row === undefined ? null : mapRiskEvent(toRow(row))
}

/** Read a risk cycle from a database handle. */
function readRiskCycle(db: DatabaseSync, riskCycleId: string): RiskCycle | null {
  const row = db.prepare('SELECT * FROM risk_cycle WHERE risk_cycle_id = ?').get(riskCycleId)
  return row === undefined ? null : mapRiskCycle(toRow(row))
}

/** Read a rule evaluation from a database handle. */
function readEvaluation(db: DatabaseSync, evaluationId: string): Evaluation | null {
  const row = db.prepare('SELECT * FROM evaluation WHERE evaluation_id = ?').get(evaluationId)
  return row === undefined ? null : mapEvaluation(toRow(row))
}

/** List every risk cycle for the risk events of one subject in creation order. */
function listRiskCyclesForSubject(db: DatabaseSync, subjectType: string, subjectId: string): RiskCycle[] {
  const rows = db.prepare(
    'SELECT c.* FROM risk_cycle c JOIN risk_event e ON e.risk_event_id = c.risk_event_id WHERE e.subject_type = ? AND e.subject_id = ? ORDER BY c.created_at, c.risk_cycle_id',
  ).all(subjectType, subjectId)
  return rows.map(row => mapRiskCycle(toRow(row)))
}

/** Read evidence rows from a database handle. */
function readEvidence(db: DatabaseSync, riskEventId: string, riskCycleId?: string): Evidence[] {
  const rows = riskCycleId === undefined
    ? db.prepare('SELECT * FROM evidence WHERE risk_event_id = ? ORDER BY appended_at, evidence_id, version').all(riskEventId)
    : db.prepare('SELECT * FROM evidence WHERE risk_event_id = ? AND risk_cycle_id = ? ORDER BY appended_at, evidence_id, version').all(riskEventId, riskCycleId)
  return rows.map(row => mapEvidence(toRow(row)))
}

/** Read evidence versions appended strictly before a cutoff, oldest first. */
function readEvidenceOlderThan(db: DatabaseSync, cutoff: string, limit?: number): Evidence[] {
  const rows = limit === undefined
    ? db.prepare('SELECT * FROM evidence WHERE appended_at < ? ORDER BY appended_at, evidence_id, version').all(cutoff)
    : db.prepare('SELECT * FROM evidence WHERE appended_at < ? ORDER BY appended_at, evidence_id, version LIMIT ?').all(cutoff, limit)
  return rows.map(row => mapEvidence(toRow(row)))
}

/** List risk cycles for one risk event in creation order. */
function readRiskCycles(db: DatabaseSync, riskEventId: string): RiskCycle[] {
  const rows = db.prepare('SELECT * FROM risk_cycle WHERE risk_event_id = ? ORDER BY created_at, rowid').all(riskEventId)
  return rows.map(row => mapRiskCycle(toRow(row)))
}

/** List all risk events in creation order. */
function readAllRiskEvents(db: DatabaseSync): RiskEvent[] {
  const rows = db.prepare('SELECT * FROM risk_event ORDER BY created_at, risk_event_id').all()
  return rows.map(row => mapRiskEvent(toRow(row)))
}

/** List all risk cycles in creation order. */
function readAllRiskCycles(db: DatabaseSync): RiskCycle[] {
  const rows = db.prepare('SELECT * FROM risk_cycle ORDER BY created_at, rowid').all()
  return rows.map(row => mapRiskCycle(toRow(row)))
}

/** List all evidence rows in append order. */
function readAllEvidence(db: DatabaseSync): Evidence[] {
  const rows = db.prepare('SELECT * FROM evidence ORDER BY appended_at, evidence_id, version').all()
  return rows.map(row => mapEvidence(toRow(row)))
}

/** List risk-event history records in occurrence order. */
function readRiskEventHistory(db: DatabaseSync, riskEventId: string): RiskEventHistory[] {
  const rows = db.prepare('SELECT * FROM risk_event_history WHERE risk_event_id = ? ORDER BY occurred_at, rowid').all(riskEventId)
  return rows.map(row => mapRiskEventHistory(toRow(row)))
}

/** Find a risk event by its unique subject and risk-type scope. */
function findRiskEventByScope(db: DatabaseSync, subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): RiskEvent | null {
  const row = db.prepare('SELECT * FROM risk_event WHERE subject_type = ? AND subject_id = ? AND risk_type = ? ORDER BY created_at, risk_event_id LIMIT 1').get(subjectType, subjectId, riskType)
  return row === undefined ? null : mapRiskEvent(toRow(row))
}

/** Read an attack event from a database handle. */
function readAttackEvent(db: DatabaseSync, attackEventId: string): AttackEvent | null {
  const row = db.prepare('SELECT * FROM attack_event WHERE attack_event_id = ?').get(attackEventId)
  return row === undefined ? null : mapAttackEvent(toRow(row))
}

/** Read an attack-event link from a database handle. */
function readAttackEventLink(db: DatabaseSync, linkId: string): AttackEventLink | null {
  const row = db.prepare('SELECT * FROM attack_event_link WHERE link_id = ?').get(linkId)
  return row === undefined ? null : mapAttackEventLink(toRow(row))
}

/** List links of one attack event in append order. */
function readAttackEventLinks(db: DatabaseSync, attackEventId: string): AttackEventLink[] {
  const rows = db.prepare('SELECT * FROM attack_event_link WHERE attack_event_id = ? ORDER BY rowid').all(attackEventId)
  return rows.map(row => mapAttackEventLink(toRow(row)))
}

/** List links that reference one risk event in append order. */
function readAttackEventLinksForRiskEvent(db: DatabaseSync, riskEventId: string): AttackEventLink[] {
  const rows = db.prepare('SELECT * FROM attack_event_link WHERE risk_event_id = ? ORDER BY rowid').all(riskEventId)
  return rows.map(row => mapAttackEventLink(toRow(row)))
}

/** List attack events of one attack type in last-seen order. */
function readAttackEventsByType(db: DatabaseSync, attackType: string): AttackEvent[] {
  const rows = db.prepare('SELECT * FROM attack_event WHERE attack_type = ? ORDER BY last_seen_at, rowid').all(attackType)
  return rows.map(row => mapAttackEvent(toRow(row)))
}

/** List all attack events in creation order. */
function readAllAttackEvents(db: DatabaseSync): AttackEvent[] {
  const rows = db.prepare('SELECT * FROM attack_event ORDER BY created_at, rowid').all()
  return rows.map(row => mapAttackEvent(toRow(row)))
}

/** List proposals of one risk event in creation order. */
function readProposalsByRiskEvent(db: DatabaseSync, riskEventId: string): Proposal[] {
  const rows = db.prepare('SELECT * FROM proposal WHERE risk_event_id = ? ORDER BY created_at, proposal_id').all(riskEventId)
  return rows.map(row => mapProposal(toRow(row)))
}

/** List proposals of one risk cycle in creation order. */
function readProposalsByRiskCycle(db: DatabaseSync, riskCycleId: string): Proposal[] {
  const rows = db.prepare('SELECT * FROM proposal WHERE risk_cycle_id = ? ORDER BY created_at, proposal_id').all(riskCycleId)
  return rows.map(row => mapProposal(toRow(row)))
}

/** List submitted proposals whose expiry time is at or before the given instant. */
function readExpirableProposals(db: DatabaseSync, now: string): Proposal[] {
  const rows = db.prepare("SELECT * FROM proposal WHERE status = 'SUBMITTED' AND expires_at IS NOT NULL AND expires_at <= ? ORDER BY expires_at, proposal_id").all(now)
  return rows.map(row => mapProposal(toRow(row)))
}

/** Read a task from a database handle. */
function readTask(db: DatabaseSync, taskId: string): Task | null {
  const row = db.prepare('SELECT * FROM task WHERE task_id = ?').get(taskId)
  return row === undefined ? null : mapTask(toRow(row))
}

/** Read an outbox row from a database handle. */
function readOutbox(db: DatabaseSync, outboxId: string): Outbox | null {
  const row = db.prepare('SELECT * FROM outbox WHERE outbox_id = ?').get(outboxId)
  return row === undefined ? null : mapOutbox(toRow(row))
}

/** Read an inbox row from a database handle. */
function readInbox(db: DatabaseSync, inboxId: string): Inbox | null {
  const row = db.prepare('SELECT * FROM inbox WHERE inbox_id = ?').get(inboxId)
  return row === undefined ? null : mapInbox(toRow(row))
}

/** Read an inspection cycle from a database handle. */
function readInspectionCycle(db: DatabaseSync, cycleId: string): InspectionCycle | null {
  const row = db.prepare('SELECT * FROM inspection_cycle WHERE cycle_id = ?').get(cycleId)
  return row === undefined ? null : mapInspectionCycle(toRow(row))
}

/** List Journal records from a database handle. */
function readJournal(db: DatabaseSync, aggregateId?: string): RiskAggregateJournalRecord[] {
  const rows = db.prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY rowid').all(RISK_AGGREGATE_JOURNAL_ACTION)
  const records = rows.map(row => mapJournalRow(toRow(row)))
  return aggregateId === undefined ? records : records.filter(record => record.aggregateId === aggregateId)
}

/** List audit records from a database handle. */
function readAuditRecords(db: DatabaseSync, action?: string): AuditRecord[] {
  const rows = action === undefined
    ? db.prepare('SELECT * FROM audit_log ORDER BY rowid').all()
    : db.prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY rowid').all(action)
  return rows.map(row => mapAuditRecord(toRow(row)))
}

/** Read audit records matching a filter from a database handle. */
function readAuditRecordsFiltered(db: DatabaseSync, filter: AuditQueryFilter = {}): AuditRecord[] {
  const clauses: string[] = []
  const values: (string | number)[] = []
  if (filter.action !== undefined) {
    clauses.push('action = ?')
    values.push(filter.action)
  }
  if (filter.actorType !== undefined) {
    clauses.push('actor_type = ?')
    values.push(filter.actorType)
  }
  if (filter.actorId !== undefined) {
    clauses.push('actor_id = ?')
    values.push(filter.actorId)
  }
  if (filter.from !== undefined) {
    clauses.push('at >= ?')
    values.push(filter.from)
  }
  if (filter.to !== undefined) {
    clauses.push('at < ?')
    values.push(filter.to)
  }
  let sql = 'SELECT * FROM audit_log'
  if (clauses.length > 0) sql += ` WHERE ${clauses.join(' AND ')}`
  sql += ' ORDER BY at, rowid'
  if (filter.limit !== undefined) {
    sql += ' LIMIT ?'
    values.push(filter.limit)
  }
  const rows = db.prepare(sql).all(...values)
  return rows.map(row => mapAuditRecord(toRow(row)))
}

/** Insert an audit row unless the same audit id already exists with identical fields. */
function insertAuditRowIdempotent(db: DatabaseSync, record: AuditRecord): void {
  const existing = db.prepare('SELECT * FROM audit_log WHERE audit_id = ?').get(record.auditId)
  if (existing !== undefined) {
    const current = mapAuditRecord(toRow(existing))
    if (!sameAuditRecord(current, record)) {
      throw new HarnessError(`Audit record ${record.auditId} already exists with different content`, 'RISK_MONITOR_AUDIT_CONFLICT')
    }
    return
  }
  insertAuditRow(db, record)
}

/** Read an event from a database handle. */
function readEvent(db: DatabaseSync, eventId: string): RiskMonitorEvent | null {
  const row = db.prepare('SELECT * FROM event WHERE event_id = ?').get(eventId)
  return row === undefined ? null : mapEvent(toRow(row))
}

/** Read an event by canonical idempotency key hash. */
function readEventByIdempotencyKeyHash(db: DatabaseSync, idempotencyKeyHash: string): RiskMonitorEvent | null {
  const row = db.prepare('SELECT * FROM event WHERE idempotency_key_hash = ?').get(idempotencyKeyHash)
  return row === undefined ? null : mapEvent(toRow(row))
}

/** List events for one source in event-time order. */
function listEventsBySource(db: DatabaseSync, sourceId: string): RiskMonitorEvent[] {
  const rows = db.prepare('SELECT * FROM event WHERE source_id = ? ORDER BY event_time, event_id').all(sourceId)
  return rows.map(row => mapEvent(toRow(row)))
}

/** Read an event lifecycle record by lifecycle id. */
function readEventLifecycle(db: DatabaseSync, lifecycleId: string): EventLifecycle | null {
  const row = db.prepare('SELECT * FROM event_lifecycle WHERE lifecycle_id = ?').get(lifecycleId)
  return row === undefined ? null : mapEventLifecycle(toRow(row))
}

/** List lifecycle records for an event in start order. */
function readEventLifecycles(db: DatabaseSync, eventId: string): EventLifecycle[] {
  const rows = db.prepare('SELECT * FROM event_lifecycle WHERE event_id = ? ORDER BY started_at, lifecycle_id').all(eventId)
  return rows.map(row => mapEventLifecycle(toRow(row)))
}

/** List events whose event time falls in the half-open window. */
function listEventsInWindow(db: DatabaseSync, window: Window): RiskMonitorEvent[] {
  const rows = db.prepare('SELECT * FROM event WHERE event_time >= ? AND event_time < ? ORDER BY event_time, event_id').all(window.start, window.end)
  return rows.map(row => mapEvent(toRow(row)))
}

/** Read a metric by identifier. */
function readMetric(db: DatabaseSync, metricId: string): Metric | null {
  const row = db.prepare('SELECT * FROM metric WHERE metric_id = ?').get(metricId)
  return row === undefined ? null : mapMetric(toRow(row))
}

/** List metric calculation versions for one series in computation order. */
function listMetricsBySeries(
  db: DatabaseSync,
  metricKey: string,
  subjectType: string,
  subjectId: string,
  window: Window,
  dimensions: Readonly<Record<string, string>>,
): Metric[] {
  const rows = db.prepare(
    'SELECT * FROM metric WHERE metric_key = ? AND subject_type = ? AND subject_id = ? AND window_start = ? AND window_end = ? ORDER BY computed_at, metric_id',
  ).all(metricKey, subjectType, subjectId, window.start, window.end)
  const expected = canonicalizeJson(dimensions)
  return rows.map(row => mapMetric(toRow(row))).filter(metric => canonicalizeJson(metric.dimensions) === expected)
}

/** List metric versions whose windows lie fully inside a half-open range, ordered by window then computation order. */
function listMetricsInWindowRange(
  db: DatabaseSync,
  metricKey: string,
  subjectType: string,
  subjectId: string,
  range: Window,
  dimensions: Readonly<Record<string, string>>,
): Metric[] {
  const rows = db.prepare(
    'SELECT * FROM metric WHERE metric_key = ? AND subject_type = ? AND subject_id = ? AND window_start >= ? AND window_end <= ? ORDER BY window_start, computed_at, metric_id',
  ).all(metricKey, subjectType, subjectId, range.start, range.end)
  const expected = canonicalizeJson(dimensions)
  return rows.map(row => mapMetric(toRow(row))).filter(metric => canonicalizeJson(metric.dimensions) === expected)
}

/** Delete a metric calculation version row. */
function deleteMetricRow(db: DatabaseSync, metricId: string): void {
  db.prepare('DELETE FROM metric WHERE metric_id = ?').run(metricId)
}

/** Build a recovery or lease audit record. */
function makeSystemAudit(
  action: string,
  objectType: string,
  objectId: string,
  beforeState: Record<string, unknown>,
  afterState: Record<string, unknown>,
  at: string,
  actorId = 'risk-monitor-recovery',
): AuditRecord {
  const id = randomUUID()
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: at,
    updatedAt: at,
    piiLevel: 'NONE',
    auditRef: id,
    auditId: id,
    actorType: 'SYSTEM',
    actorId,
    action,
    objectRefs: [{ type: objectType, id: objectId }],
    paramsHash: sha256(''),
    resultStatus: 'SUCCESS',
    beforeState,
    afterState,
    at,
    traceId: id,
    requestId: id,
    configSnapshotId: null,
  }
}

/** Transaction implementation over an open SQLite database handle. */
class SqliteWriteTransaction implements PersistenceWriteTransaction {
  private readonly db: DatabaseSync

  constructor(db: DatabaseSync) {
    this.db = db
  }

  getRiskEvent(riskEventId: string): RiskEvent | null {
    return readRiskEvent(this.db, riskEventId)
  }

  putRiskEvent(riskEvent: RiskEvent): void {
    upsertRiskEvent(this.db, riskEvent)
  }

  getRiskCycle(riskCycleId: string): RiskCycle | null {
    return readRiskCycle(this.db, riskCycleId)
  }

  putRiskCycle(riskCycle: RiskCycle): void {
    upsertRiskCycle(this.db, riskCycle)
  }

  getRiskCycleVersion(riskCycleId: string): number | null {
    return readRiskCycleVersion(this.db, riskCycleId)
  }

  getEvaluation(evaluationId: string): Evaluation | null {
    return readEvaluation(this.db, evaluationId)
  }

  putEvaluation(evaluation: Evaluation): void {
    upsertEvaluationRow(this.db, evaluation)
  }

  insertRiskCycleTransition(transition: RiskCycleTransitionRecord): void {
    insertTransition(this.db, transition)
  }

  insertEvidence(evidence: Evidence): void {
    insertEvidenceRow(this.db, evidence)
  }

  deleteEvidence(evidenceId: string, version: number): void {
    this.db.prepare('DELETE FROM evidence WHERE evidence_id = ? AND version = ?').run(evidenceId, version)
  }

  insertRiskEventHistory(history: RiskEventHistory): void {
    insertRiskEventHistoryRow(this.db, history)
  }

  listRiskCycles(riskEventId: string): RiskCycle[] {
    return readRiskCycles(this.db, riskEventId)
  }

  listAllRiskEvents(): RiskEvent[] {
    return readAllRiskEvents(this.db)
  }

  listAllRiskCycles(): RiskCycle[] {
    return readAllRiskCycles(this.db)
  }

  listAllEvidence(): Evidence[] {
    return readAllEvidence(this.db)
  }

  listRiskEventHistory(riskEventId: string): RiskEventHistory[] {
    return readRiskEventHistory(this.db, riskEventId)
  }

  findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): RiskEvent | null {
    return findRiskEventByScope(this.db, subjectType, subjectId, riskType)
  }

  getAttackEvent(attackEventId: string): AttackEvent | null {
    return readAttackEvent(this.db, attackEventId)
  }

  putAttackEvent(attackEvent: AttackEvent): void {
    upsertAttackEvent(this.db, attackEvent)
  }

  insertAttackEventLink(link: AttackEventLink): void {
    insertAttackEventLink(this.db, link)
  }

  getAttackEventLink(linkId: string): AttackEventLink | null {
    return readAttackEventLink(this.db, linkId)
  }

  listAttackEventLinks(attackEventId: string): AttackEventLink[] {
    return readAttackEventLinks(this.db, attackEventId)
  }

  listAttackEventLinksForRiskEvent(riskEventId: string): AttackEventLink[] {
    return readAttackEventLinksForRiskEvent(this.db, riskEventId)
  }

  putAttackEventLink(link: AttackEventLink): void {
    updateAttackEventLinkRow(this.db, link)
  }

  listAttackEventsByType(attackType: string): AttackEvent[] {
    return readAttackEventsByType(this.db, attackType)
  }

  listAllAttackEvents(): AttackEvent[] {
    return readAllAttackEvents(this.db)
  }

  getProposal(proposalId: string): Proposal | null {
    return readProposal(this.db, proposalId)
  }

  putProposal(proposal: Proposal): void {
    upsertProposalRow(this.db, proposal)
  }

  listProposalsByRiskEvent(riskEventId: string): Proposal[] {
    return readProposalsByRiskEvent(this.db, riskEventId)
  }

  listProposalsByRiskCycle(riskCycleId: string): Proposal[] {
    return readProposalsByRiskCycle(this.db, riskCycleId)
  }

  listExpirableProposals(now: string): Proposal[] {
    return readExpirableProposals(this.db, now)
  }

  insertProposalReview(review: ProposalReviewRecord): void {
    insertProposalReviewRow(this.db, review)
  }

  listProposalReviews(proposalId: string): ProposalReviewRecord[] {
    return readProposalReviews(this.db, proposalId)
  }

  insertOutbox(outbox: Outbox): void {
    insertOutboxRow(this.db, outbox)
  }

  getOutbox(outboxId: string): Outbox | null {
    return readOutbox(this.db, outboxId)
  }

  insertAuditRecord(record: AuditRecord): void {
    insertAuditRow(this.db, record)
  }

  listJournalRecords(aggregateId: string): RiskAggregateJournalRecord[] {
    return readJournal(this.db, aggregateId)
  }

  getTask(taskId: string): Task | null {
    return readTask(this.db, taskId)
  }

  putTask(task: Task): void {
    upsertTaskRow(this.db, task)
  }

  getTaskByIdempotencyKeyHash(idempotencyKeyHash: string): Task | null {
    const row = this.db.prepare('SELECT * FROM task WHERE idempotency_key_hash = ? ORDER BY created_at ASC, task_id ASC LIMIT 1').get(idempotencyKeyHash)
    return row === undefined ? null : mapTask(toRow(row))
  }

  listTasksByStatus(status: TaskStatus): Task[] {
    const rows = this.db.prepare('SELECT * FROM task WHERE status = ? ORDER BY created_at ASC, task_id ASC').all(status)
    return rows.map(row => mapTask(toRow(row)))
  }

  getTaskLease(taskId: string): TaskLease | null {
    const row = this.db.prepare('SELECT * FROM task_lease WHERE task_id = ?').get(taskId)
    if (row === undefined) return null
    const record = toRow(row)
    return {
      taskId: text(record, 'task_id'),
      leaseOwner: text(record, 'lease_owner'),
      acquiredAt: text(record, 'acquired_at'),
      expiresAt: text(record, 'expires_at'),
      heartbeatAt: text(record, 'heartbeat_at'),
    }
  }

  putTaskLease(lease: TaskLease): void {
    this.db.prepare('INSERT INTO task_lease (task_id, lease_owner, acquired_at, expires_at, heartbeat_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(task_id) DO UPDATE SET lease_owner = excluded.lease_owner, acquired_at = excluded.acquired_at, expires_at = excluded.expires_at, heartbeat_at = excluded.heartbeat_at').run(
      lease.taskId,
      lease.leaseOwner,
      lease.acquiredAt,
      lease.expiresAt,
      lease.heartbeatAt,
    )
  }

  deleteTaskLease(taskId: string): void {
    this.db.prepare('DELETE FROM task_lease WHERE task_id = ?').run(taskId)
  }

  getInspectionCycle(cycleId: string): InspectionCycle | null {
    return readInspectionCycle(this.db, cycleId)
  }

  putInspectionCycle(cycle: InspectionCycle): void {
    upsertInspectionCycleRow(this.db, cycle)
  }

  getInspectionCycleByIdempotencyKey(idempotencyKeyHash: string): InspectionCycle | null {
    return readInspectionCycleByIdempotencyKey(this.db, idempotencyKeyHash)
  }

  getEvent(eventId: string): RiskMonitorEvent | null {
    return readEvent(this.db, eventId)
  }

  getEventByIdempotencyKeyHash(idempotencyKeyHash: string): RiskMonitorEvent | null {
    return readEventByIdempotencyKeyHash(this.db, idempotencyKeyHash)
  }

  listEventsBySource(sourceId: string): RiskMonitorEvent[] {
    return listEventsBySource(this.db, sourceId)
  }

  putEvent(event: RiskMonitorEvent): void {
    upsertEventRow(this.db, event)
  }

  getEventLifecycle(lifecycleId: string): EventLifecycle | null {
    return readEventLifecycle(this.db, lifecycleId)
  }

  listEventLifecycles(eventId: string): EventLifecycle[] {
    return readEventLifecycles(this.db, eventId)
  }

  putEventLifecycle(lifecycle: EventLifecycle): void {
    upsertEventLifecycleRow(this.db, lifecycle)
  }

  getMetric(metricId: string): Metric | null {
    return readMetric(this.db, metricId)
  }

  listMetricsBySeries(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    window: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Metric[] {
    return listMetricsBySeries(this.db, metricKey, subjectType, subjectId, window, dimensions)
  }

  listMetricsInWindowRange(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    range: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Metric[] {
    return listMetricsInWindowRange(this.db, metricKey, subjectType, subjectId, range, dimensions)
  }

  listRiskCyclesForSubject(subjectType: string, subjectId: string): RiskCycle[] {
    return listRiskCyclesForSubject(this.db, subjectType, subjectId)
  }

  putMetric(metric: Metric): void {
    upsertMetricRow(this.db, metric)
  }

  deleteMetric(metricId: string): void {
    deleteMetricRow(this.db, metricId)
  }

  listEventsInWindow(window: Window): RiskMonitorEvent[] {
    return listEventsInWindow(this.db, window)
  }

  listAuditRecords(action?: string): AuditRecord[] {
    return readAuditRecords(this.db, action)
  }
}

/** Snapshot reader implementation over a read-only SQLite connection. */
class SqliteSnapshotReader implements PersistenceSnapshotReader {
  private readonly db: DatabaseSync

  constructor(db: DatabaseSync) {
    this.db = db
  }

  getRiskEvent(riskEventId: string): RiskEvent | null {
    return readRiskEvent(this.db, riskEventId)
  }

  getRiskCycle(riskCycleId: string): RiskCycle | null {
    return readRiskCycle(this.db, riskCycleId)
  }

  getEvaluation(evaluationId: string): Evaluation | null {
    return readEvaluation(this.db, evaluationId)
  }

  listEvidence(riskEventId: string, riskCycleId?: string): Evidence[] {
    return readEvidence(this.db, riskEventId, riskCycleId)
  }

  listRiskCycles(riskEventId: string): RiskCycle[] {
    return readRiskCycles(this.db, riskEventId)
  }

  listAllRiskEvents(): RiskEvent[] {
    return readAllRiskEvents(this.db)
  }

  listAllRiskCycles(): RiskCycle[] {
    return readAllRiskCycles(this.db)
  }

  listAllEvidence(): Evidence[] {
    return readAllEvidence(this.db)
  }

  listRiskEventHistory(riskEventId: string): RiskEventHistory[] {
    return readRiskEventHistory(this.db, riskEventId)
  }

  findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): RiskEvent | null {
    return findRiskEventByScope(this.db, subjectType, subjectId, riskType)
  }

  getAttackEvent(attackEventId: string): AttackEvent | null {
    return readAttackEvent(this.db, attackEventId)
  }

  getAttackEventLink(linkId: string): AttackEventLink | null {
    return readAttackEventLink(this.db, linkId)
  }

  listAttackEventLinks(attackEventId: string): AttackEventLink[] {
    return readAttackEventLinks(this.db, attackEventId)
  }

  listAttackEventLinksForRiskEvent(riskEventId: string): AttackEventLink[] {
    return readAttackEventLinksForRiskEvent(this.db, riskEventId)
  }

  listAttackEventsByType(attackType: string): AttackEvent[] {
    return readAttackEventsByType(this.db, attackType)
  }

  listAllAttackEvents(): AttackEvent[] {
    return readAllAttackEvents(this.db)
  }

  getProposal(proposalId: string): Proposal | null {
    return readProposal(this.db, proposalId)
  }

  listProposalsByRiskEvent(riskEventId: string): Proposal[] {
    return readProposalsByRiskEvent(this.db, riskEventId)
  }

  listProposalsByRiskCycle(riskCycleId: string): Proposal[] {
    return readProposalsByRiskCycle(this.db, riskCycleId)
  }

  listExpirableProposals(now: string): Proposal[] {
    return readExpirableProposals(this.db, now)
  }

  listProposalReviews(proposalId: string): ProposalReviewRecord[] {
    return readProposalReviews(this.db, proposalId)
  }

  getTask(taskId: string): Task | null {
    return readTask(this.db, taskId)
  }

  getOutbox(outboxId: string): Outbox | null {
    return readOutbox(this.db, outboxId)
  }

  getInbox(inboxId: string): Inbox | null {
    return readInbox(this.db, inboxId)
  }

  getInspectionCycle(cycleId: string): InspectionCycle | null {
    return readInspectionCycle(this.db, cycleId)
  }

  listJournalRecords(aggregateId?: string): RiskAggregateJournalRecord[] {
    return readJournal(this.db, aggregateId)
  }

  listAuditRecords(action?: string): AuditRecord[] {
    return readAuditRecords(this.db, action)
  }

  listEvidenceOlderThan(cutoff: string, limit?: number): Evidence[] {
    return readEvidenceOlderThan(this.db, cutoff, limit)
  }

  getEvent(eventId: string): RiskMonitorEvent | null {
    return readEvent(this.db, eventId)
  }

  getEventByIdempotencyKeyHash(idempotencyKeyHash: string): RiskMonitorEvent | null {
    return readEventByIdempotencyKeyHash(this.db, idempotencyKeyHash)
  }

  listEventsBySource(sourceId: string): RiskMonitorEvent[] {
    return listEventsBySource(this.db, sourceId)
  }

  listEventLifecycles(eventId: string): EventLifecycle[] {
    return readEventLifecycles(this.db, eventId)
  }

  getMetric(metricId: string): Metric | null {
    return readMetric(this.db, metricId)
  }

  listMetricsBySeries(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    window: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Metric[] {
    return listMetricsBySeries(this.db, metricKey, subjectType, subjectId, window, dimensions)
  }

  listMetricsInWindowRange(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    range: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Metric[] {
    return listMetricsInWindowRange(this.db, metricKey, subjectType, subjectId, range, dimensions)
  }

  listRiskCyclesForSubject(subjectType: string, subjectId: string): RiskCycle[] {
    return listRiskCyclesForSubject(this.db, subjectType, subjectId)
  }

  listEventsInWindow(window: Window): RiskMonitorEvent[] {
    return listEventsInWindow(this.db, window)
  }
}

/** Authoritative SQLite persistence adapter for the risk-monitor plugin. */
export class SqlitePersistenceAdapter implements PersistencePort, ConfigStorePort {
  private readonly sqlitePath: string
  private readonly now: () => string
  private readonly migrations: readonly SchemaMigration[]
  private readonly busyTimeoutMs: number
  private db: DatabaseSync | null = null
  private reader: DatabaseSync | null = null
  private writeQueue: Promise<void> = Promise.resolve()
  private backupPath: string | null = null

  /**
   * Create a SQLite persistence adapter.
   * @param sqlitePath - path of the SQLite database file.
   * @param now - clock returning UTC ISO timestamps; defaults to the system clock.
   * @param options - optional migration and busy-timeout configuration.
   */
  constructor(
    sqlitePath: string,
    now: () => string = () => new Date().toISOString(),
    options: SqlitePersistenceOptions = {},
  ) {
    this.sqlitePath = sqlitePath
    this.now = now
    this.migrations = options.migrations ?? MIGRATIONS
    this.busyTimeoutMs = options.busyTimeoutMs ?? 5000
  }

  /** Path of the most recent pre-migration backup, if one was created. */
  get lastBackupPath(): string | null {
    return this.backupPath
  }

  /**
   * Open the database, create a pre-migration backup when needed, apply all
   * pending migrations in one transaction, rebuild indexes, and verify integrity.
   * @returns completion when the schema is at the current version.
   */
  // oxlint-disable-next-line typescript/require-await -- async keeps open and migration failures as promise rejections
  async openAndMigrate(): Promise<void> {
    if (this.db !== null) return
    let db: DatabaseSync | null = null
    let reader: DatabaseSync | null = null
    try {
      mkdirSync(dirname(this.sqlitePath), { recursive: true })
      db = new DatabaseSync(this.sqlitePath)
      db.exec('PRAGMA foreign_keys = ON')
      db.exec(`PRAGMA busy_timeout = ${this.busyTimeoutMs}`)
      db.exec('PRAGMA journal_mode = WAL')
      db.exec('PRAGMA synchronous = NORMAL')
      const currentVersion = this.inspectSchema(db)
      const pending = this.migrations
        .filter(migration => migration.version > currentVersion)
        .sort((left, right) => left.version - right.version)
      if (pending.length > 0) {
        const existingTables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all()
        if (existingTables.length > 0) this.backupPath = this.createBackup(db)
        db.exec('BEGIN IMMEDIATE')
        try {
          for (const migration of pending) {
            const checksum = sha256(migration.ddl)
            db.exec(migration.ddl)
            db.prepare('INSERT INTO schema_migration (version, name, applied_at, checksum) VALUES (?, ?, ?, ?)').run(
              migration.version,
              migration.name,
              this.now(),
              checksum,
            )
          }
          db.exec('REINDEX')
          this.verifyDatabase(db)
          db.exec('COMMIT')
        } catch (error) {
          try {
            db.exec('ROLLBACK')
          } catch (rollbackError) {
            void rollbackError
          }
          throw error
        }
      } else {
        this.verifyDatabase(db)
      }
      reader = new DatabaseSync(this.sqlitePath, { readOnly: true })
      reader.exec(`PRAGMA busy_timeout = ${this.busyTimeoutMs}`)
      this.db = db
      this.reader = reader
    } catch (error) {
      if (reader !== null) {
        try {
          reader.close()
        } catch (closeError) {
          void closeError
        }
      }
      if (db !== null) {
        try {
          db.close()
        } catch (closeError) {
          void closeError
        }
      }
      if (error instanceof HarnessError) throw error
      throw new HarnessError(
        `Failed to open or migrate risk-monitor SQLite database: ${errorMessage(error)}`,
        'RISK_MONITOR_STORAGE_ERROR',
        { cause: error },
      )
    }
  }

  /**
   * Read unfinished work before it is coordinated. The database state is not
   * changed; callers rebuild indexes and then coordinate the returned summary.
   * @returns recovery summary with deterministic identifier ordering.
   */
  async restore(): Promise<RecoverySummary> {
    return this.enqueueWrite(() => {
      const reader = this.requireReader()
      try {
        return this.readRecoverySummary(reader)
      } catch (error) {
        if (error instanceof HarnessError) throw error
        throw new HarnessError(
          `Failed to recover risk-monitor SQLite state: ${errorMessage(error)}`,
          'RISK_MONITOR_STORAGE_ERROR',
          { cause: error },
        )
      }
    })
  }

  /**
   * Coordinate interrupted work: move RUNNING tasks, cycles, and PROCESSING
   * outbox rows to UNKNOWN, clear interrupted leases, and audit each decision.
   * @param summary - recovery summary read by restore.
   * @returns completion when coordination commits.
   */
  async coordinateRecovery(summary: RecoverySummary): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      try {
        this.applyRecoveryCoordination(db, summary)
      } catch (error) {
        if (error instanceof HarnessError) throw error
        throw new HarnessError(
          `Failed to recover risk-monitor SQLite state: ${errorMessage(error)}`,
          'RISK_MONITOR_STORAGE_ERROR',
          { cause: error },
        )
      }
    })
  }

  /**
   * Run one write callback inside a serialized SQLite transaction.
   * @param action - transaction callback.
   * @returns callback result after COMMIT.
   */
  async runWriteTransaction<T>(action: (tx: PersistenceWriteTransaction) => T | Promise<T>): Promise<T> {
    return this.enqueueWrite(async () => {
      const db = this.requireDb()
      db.exec('BEGIN IMMEDIATE')
      try {
        const result = await action(new SqliteWriteTransaction(db))
        db.exec('COMMIT')
        return result
      } catch (error) {
        try {
          db.exec('ROLLBACK')
        } catch (rollbackError) {
          void rollbackError
        }
        if (error instanceof HarnessError) throw error
        throw new HarnessError(
          `Risk-monitor SQLite transaction failed: ${errorMessage(error)}`,
          'RISK_MONITOR_STORAGE_ERROR',
          { cause: error },
        )
      }
    })
  }

  /**
   * Run one read callback against a pinned SQLite snapshot.
   * @param action - snapshot callback.
   * @returns callback result.
   */
  async runReadSnapshot<T>(action: (reader: PersistenceSnapshotReader) => T | Promise<T>): Promise<T> {
    this.requireDb()
    let snapshot: DatabaseSync | null = null
    try {
      snapshot = new DatabaseSync(this.sqlitePath, { readOnly: true })
      snapshot.exec(`PRAGMA busy_timeout = ${this.busyTimeoutMs}`)
      snapshot.exec('BEGIN')
      const result = await action(new SqliteSnapshotReader(snapshot))
      snapshot.exec('COMMIT')
      return result
    } catch (error) {
      if (snapshot !== null) {
        try {
          snapshot.exec('ROLLBACK')
        } catch (rollbackError) {
          void rollbackError
        }
      }
      if (error instanceof HarnessError) throw error
      throw new HarnessError(
        `Risk-monitor SQLite snapshot read failed: ${errorMessage(error)}`,
        'RISK_MONITOR_STORAGE_ERROR',
        { cause: error },
      )
    } finally {
      if (snapshot !== null) {
        try {
          snapshot.close()
        } catch (closeError) {
          void closeError
        }
      }
    }
  }

  getRiskEvent(riskEventId: string): Promise<RiskEvent | null> {
    return syncPromise(() => readRiskEvent(this.requireReader(), riskEventId))
  }

  getRiskCycle(riskCycleId: string): Promise<RiskCycle | null> {
    return syncPromise(() => readRiskCycle(this.requireReader(), riskCycleId))
  }

  getRiskCycleVersion(riskCycleId: string): Promise<number | null> {
    return syncPromise(() => readRiskCycleVersion(this.requireReader(), riskCycleId))
  }

  getEvaluation(evaluationId: string): Promise<Evaluation | null> {
    return Promise.resolve(readEvaluation(this.requireReader(), evaluationId))
  }

  listEvidence(riskEventId: string, riskCycleId?: string): Promise<Evidence[]> {
    return syncPromise(() => readEvidence(this.requireReader(), riskEventId, riskCycleId))
  }

  listAllRiskEvents(): Promise<RiskEvent[]> {
    return Promise.resolve(readAllRiskEvents(this.requireReader()))
  }

  listAllRiskCycles(): Promise<RiskCycle[]> {
    return Promise.resolve(readAllRiskCycles(this.requireReader()))
  }

  listAllAttackEvents(): Promise<AttackEvent[]> {
    return Promise.resolve(readAllAttackEvents(this.requireReader()))
  }

  listAllEvidence(): Promise<Evidence[]> {
    return Promise.resolve(readAllEvidence(this.requireReader()))
  }

  listRiskCycleTransitions(riskCycleId: string): Promise<RiskCycleTransitionRecord[]> {
    return syncPromise(() => {
      const rows = this.requireReader().prepare('SELECT * FROM risk_cycle_transition WHERE risk_cycle_id = ? ORDER BY occurred_at, transition_id').all(riskCycleId)
      return rows.map(row => mapTransition(toRow(row)))
    })
  }

  listRiskCycles(riskEventId: string): Promise<RiskCycle[]> {
    return Promise.resolve(readRiskCycles(this.requireReader(), riskEventId))
  }

  listRiskEventHistory(riskEventId: string): Promise<RiskEventHistory[]> {
    return Promise.resolve(readRiskEventHistory(this.requireReader(), riskEventId))
  }

  findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): Promise<RiskEvent | null> {
    return Promise.resolve(findRiskEventByScope(this.requireReader(), subjectType, subjectId, riskType))
  }

  getAttackEvent(attackEventId: string): Promise<AttackEvent | null> {
    return Promise.resolve(readAttackEvent(this.requireReader(), attackEventId))
  }

  getAttackEventLink(linkId: string): Promise<AttackEventLink | null> {
    return Promise.resolve(readAttackEventLink(this.requireReader(), linkId))
  }

  listAttackEventLinks(attackEventId: string): Promise<AttackEventLink[]> {
    return Promise.resolve(readAttackEventLinks(this.requireReader(), attackEventId))
  }

  listAttackEventLinksForRiskEvent(riskEventId: string): Promise<AttackEventLink[]> {
    return Promise.resolve(readAttackEventLinksForRiskEvent(this.requireReader(), riskEventId))
  }

  listAttackEventsByType(attackType: string): Promise<AttackEvent[]> {
    return Promise.resolve(readAttackEventsByType(this.requireReader(), attackType))
  }

  getProposal(proposalId: string): Promise<Proposal | null> {
    return Promise.resolve(readProposal(this.requireReader(), proposalId))
  }

  listProposalsByRiskEvent(riskEventId: string): Promise<Proposal[]> {
    return Promise.resolve(readProposalsByRiskEvent(this.requireReader(), riskEventId))
  }

  listProposalsByRiskCycle(riskCycleId: string): Promise<Proposal[]> {
    return Promise.resolve(readProposalsByRiskCycle(this.requireReader(), riskCycleId))
  }

  listExpirableProposals(now: string): Promise<Proposal[]> {
    return Promise.resolve(readExpirableProposals(this.requireReader(), now))
  }

  listProposalReviews(proposalId: string): Promise<ProposalReviewRecord[]> {
    return Promise.resolve(readProposalReviews(this.requireReader(), proposalId))
  }

  async getEvent(eventId: string): Promise<RiskMonitorEvent | null> {
    return readEvent(this.requireReader(), eventId)
  }

  async getEventByIdempotencyKeyHash(idempotencyKeyHash: string): Promise<RiskMonitorEvent | null> {
    return readEventByIdempotencyKeyHash(this.requireReader(), idempotencyKeyHash)
  }

  async listEventsBySource(sourceId: string): Promise<RiskMonitorEvent[]> {
    return listEventsBySource(this.requireReader(), sourceId)
  }

  async putEvent(event: RiskMonitorEvent): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => upsertEventRow(db, event))
    })
  }

  getMetric(metricId: string): Promise<Metric | null> {
    return Promise.resolve(readMetric(this.requireReader(), metricId))
  }

  listMetricsBySeries(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    window: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Promise<Metric[]> {
    return Promise.resolve(listMetricsBySeries(this.requireReader(), metricKey, subjectType, subjectId, window, dimensions))
  }

  listMetricsInWindowRange(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    range: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Promise<Metric[]> {
    return Promise.resolve(listMetricsInWindowRange(this.requireReader(), metricKey, subjectType, subjectId, range, dimensions))
  }

  listRiskCyclesForSubject(subjectType: string, subjectId: string): Promise<RiskCycle[]> {
    return Promise.resolve(listRiskCyclesForSubject(this.requireReader(), subjectType, subjectId))
  }

  async putMetric(metric: Metric): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => {
        upsertMetricRow(db, metric)
      })
    })
  }

  async deleteMetric(metricId: string): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => {
        deleteMetricRow(db, metricId)
      })
    })
  }

  listEventsInWindow(window: Window): Promise<RiskMonitorEvent[]> {
    return Promise.resolve(listEventsInWindow(this.requireReader(), window))
  }

  async listEventLifecycles(eventId: string): Promise<EventLifecycle[]> {
    return readEventLifecycles(this.requireReader(), eventId)
  }

  async getTask(taskId: string): Promise<Task | null> {
    return readTask(this.requireReader(), taskId)
  }

  async putTask(task: Task): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => { upsertTaskRow(db, task) })
    })
  }

  getInspectionCycle(cycleId: string): Promise<InspectionCycle | null> {
    return syncPromise(() => readInspectionCycle(this.requireReader(), cycleId))
  }

  async putInspectionCycle(cycle: InspectionCycle): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => { upsertInspectionCycleRow(db, cycle) })
    })
  }

  getOutbox(outboxId: string): Promise<Outbox | null> {
    return syncPromise(() => readOutbox(this.requireReader(), outboxId))
  }

  listOutbox(aggregateId?: string): Promise<Outbox[]> {
    return syncPromise(() => {
      const rows = aggregateId === undefined
        ? this.requireReader().prepare('SELECT * FROM outbox ORDER BY created_at, outbox_id').all()
        : this.requireReader().prepare('SELECT * FROM outbox WHERE aggregate_id = ? ORDER BY created_at, outbox_id').all(aggregateId)
      return rows.map(row => mapOutbox(toRow(row)))
    })
  }

  async enqueueOutbox(outbox: Outbox): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => { insertOutboxRow(db, outbox) })
    })
  }

  getInbox(inboxId: string): Promise<Inbox | null> {
    return syncPromise(() => readInbox(this.requireReader(), inboxId))
  }

  async receiveInbox(input: InboxReceiveInput): Promise<InboxReceiveResult> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const byId = readInbox(db, input.inboxId)
        if (byId !== null) {
          if (byId.source === input.source && byId.messageId === input.messageId && byId.payloadHash === input.payloadHash) {
            return { kind: 'DUPLICATE', inbox: byId }
          }
          return { kind: 'CONFLICT', inbox: byId }
        }
        const existingRow = db.prepare('SELECT * FROM inbox WHERE source = ? AND message_id = ?').get(input.source, input.messageId)
        if (existingRow !== undefined) {
          const existing = mapInbox(toRow(existingRow))
          if (existing.payloadHash === input.payloadHash) return { kind: 'DUPLICATE', inbox: existing }
          return { kind: 'CONFLICT', inbox: existing }
        }
        const now = input.receivedAt ?? this.now()
        const inbox: Inbox = {
          schemaVersion: CONTRACT_SCHEMA_VERSION,
          createdAt: now,
          updatedAt: now,
          piiLevel: 'NONE',
          auditRef: input.inboxId,
          inboxId: input.inboxId,
          source: input.source,
          messageId: input.messageId,
          payloadHash: input.payloadHash,
          status: 'RECEIVED',
          receivedAt: now,
          processedAt: null,
        }
        db.prepare('INSERT INTO inbox (inbox_id, source, message_id, payload_hash, status, received_at, processed_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
          inbox.inboxId,
          inbox.source,
          inbox.messageId,
          inbox.payloadHash,
          inbox.status,
          nullable(inbox.receivedAt),
          nullable(inbox.processedAt),
        )
        insertAuditRow(db, makeSystemAudit('inbox.received', 'inbox', inbox.inboxId, {}, { status: 'RECEIVED' }, now, 'risk-monitor-inbox'))
        return { kind: 'RECEIVED', inbox }
      })
    })
  }

  async markInboxProcessed(inboxId: string, processedAt?: string): Promise<Inbox> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const inbox = readInbox(db, inboxId)
        if (inbox === null) throw new HarnessError(`Inbox message not found: ${inboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (inbox.status === 'PROCESSED') return inbox
        if (inbox.status === 'FAILED') throw new HarnessError(`Inbox message failed and cannot be marked processed: ${inboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        const at = processedAt ?? this.now()
        db.prepare("UPDATE inbox SET status = 'PROCESSED', processed_at = ? WHERE inbox_id = ?").run(at, inboxId)
        insertAuditRow(db, makeSystemAudit('inbox.processed', 'inbox', inboxId, { status: inbox.status }, { status: 'PROCESSED' }, at, 'risk-monitor-inbox'))
        return { ...inbox, status: 'PROCESSED', processedAt: at, updatedAt: at }
      })
    })
  }

  async markInboxFailed(inboxId: string, processedAt?: string): Promise<Inbox> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const inbox = readInbox(db, inboxId)
        if (inbox === null) throw new HarnessError(`Inbox message not found: ${inboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (inbox.status === 'FAILED') return inbox
        const at = processedAt ?? this.now()
        db.prepare("UPDATE inbox SET status = 'FAILED', processed_at = ? WHERE inbox_id = ?").run(at, inboxId)
        insertAuditRow(db, makeSystemAudit('inbox.failed', 'inbox', inboxId, { status: inbox.status }, { status: 'FAILED' }, at, 'risk-monitor-inbox'))
        return { ...inbox, status: 'FAILED', processedAt: at, updatedAt: at }
      })
    })
  }

  listAuditRecords(action?: string): Promise<AuditRecord[]> {
    return syncPromise(() => readAuditRecords(this.requireReader(), action))
  }

  async appendAuditRecord(record: AuditRecord): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => { insertAuditRowIdempotent(db, record) })
    })
  }

  queryAuditRecords(filter: AuditQueryFilter = {}): Promise<AuditRecord[]> {
    return syncPromise(() => readAuditRecordsFiltered(this.requireReader(), filter))
  }

  listEvidenceOlderThan(cutoff: string, limit?: number): Promise<Evidence[]> {
    return syncPromise(() => readEvidenceOlderThan(this.requireReader(), cutoff, limit))
  }

  async deleteEvidenceWithAudit(evidenceId: string, version: number, audit: AuditRecord): Promise<boolean> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = db.prepare('SELECT * FROM evidence WHERE evidence_id = ? AND version = ?').get(evidenceId, version)
        if (existing === undefined) return false
        insertAuditRowIdempotent(db, audit)
        db.prepare('DELETE FROM evidence WHERE evidence_id = ? AND version = ?').run(evidenceId, version)
        return true
      })
    })
  }

  replayJournal(): Promise<RiskAggregateJournalRecord[]> {
    return syncPromise(() => readJournal(this.requireReader()))
  }

  async claimTaskLease(request: TaskLeaseClaimRequest): Promise<TaskLeaseClaimResult> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const task = readTask(db, request.taskId)
        if (task === null) return { kind: 'NOT_FOUND' }
        if (task.status !== 'QUEUED') return { kind: 'CONFLICT', task, reason: 'NOT_QUEUED' }
        const lease = db.prepare('SELECT task_id FROM task_lease WHERE task_id = ?').get(request.taskId)
        if (lease !== undefined) return { kind: 'CONFLICT', task, reason: 'LEASE_ACTIVE' }
        const now = request.now ?? this.now()
        const claimed: Task = {
          ...task,
          status: 'RUNNING',
          leaseOwner: request.owner,
          leaseExpiresAt: request.leaseExpiresAt,
          startedAt: task.startedAt ?? now,
          attempt: task.attempt + 1,
          version: task.version + 1,
          updatedAt: now,
        }
        upsertTaskRow(db, claimed)
        db.prepare('INSERT INTO task_lease (task_id, lease_owner, acquired_at, expires_at, heartbeat_at) VALUES (?, ?, ?, ?, ?)').run(
          request.taskId,
          request.owner,
          now,
          request.leaseExpiresAt,
          now,
        )
        insertAuditRow(db, makeSystemAudit('task.lease_claimed', 'task', request.taskId, { status: task.status }, { status: 'RUNNING', owner: request.owner, leaseExpiresAt: request.leaseExpiresAt }, now, request.owner))
        return { kind: 'CLAIMED', task: claimed }
      })
    })
  }

  async heartbeatTaskLease(request: TaskLeaseHeartbeatRequest): Promise<TaskLeaseHeartbeatResult> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const task = readTask(db, request.taskId)
        if (task === null) return { kind: 'NOT_FOUND' }
        const now = request.now ?? this.now()
        if (task.status !== 'RUNNING' || task.leaseOwner !== request.owner) return { kind: 'LEASE_LOST', task }
        if (task.leaseExpiresAt === null || task.leaseExpiresAt === undefined || task.leaseExpiresAt <= now) return { kind: 'LEASE_LOST', task }
        const lease = db.prepare('SELECT task_id FROM task_lease WHERE task_id = ?').get(request.taskId)
        if (lease === undefined) return { kind: 'LEASE_LOST', task }
        db.prepare('UPDATE task_lease SET lease_owner = ?, expires_at = ?, heartbeat_at = ? WHERE task_id = ?').run(request.owner, request.leaseExpiresAt, now, request.taskId)
        const renewed: Task = { ...task, leaseExpiresAt: request.leaseExpiresAt, updatedAt: now }
        upsertTaskRow(db, renewed)
        return { kind: 'RENEWED', task: renewed }
      })
    })
  }

  async expireTaskLeases(now?: string): Promise<string[]> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      const at = now ?? this.now()
      return this.withSyncTransaction(db, () => {
        const rows = db.prepare("SELECT task_id FROM task WHERE status IN ('RUNNING', 'UNKNOWN') AND lease_expires_at IS NOT NULL AND lease_expires_at <= ? ORDER BY task_id").all(at)
        const expired: string[] = []
        for (const row of rows) {
          const taskId = text(toRow(row), 'task_id')
          const task = readTask(db, taskId)
          if (task === null) continue
          const updated: Task = {
            ...task,
            status: task.status === 'RUNNING' ? 'UNKNOWN' : task.status,
            error: task.status === 'RUNNING' ? { code: 'TASK_LEASE_EXPIRED', message: 'Task lease expired; coordination required', reasons: ['UNKNOWN'] } : task.error,
            leaseOwner: null,
            leaseExpiresAt: null,
            version: task.version + 1,
            updatedAt: at,
          }
          upsertTaskRow(db, updated)
          db.prepare('DELETE FROM task_lease WHERE task_id = ?').run(taskId)
          insertAuditRow(db, makeSystemAudit('task.lease_expired', 'task', taskId, { status: task.status, leaseOwner: task.leaseOwner }, { status: updated.status, decision: 'COORDINATE_BY_IDEMPOTENCY' }, at))
          expired.push(taskId)
        }
        return expired.sort()
      })
    })
  }

  async releaseTaskLease(taskId: string, owner: string): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => {
        const task = readTask(db, taskId)
        if (task === null) return
        if (task.leaseOwner !== owner) return
        db.prepare('DELETE FROM task_lease WHERE task_id = ?').run(taskId)
        const at = this.now()
        upsertTaskRow(db, { ...task, leaseOwner: null, leaseExpiresAt: null, version: task.version + 1, updatedAt: at })
        insertAuditRow(db, makeSystemAudit('task.lease_released', 'task', taskId, { leaseOwner: task.leaseOwner }, { leaseOwner: null }, at))
      })
    })
  }

  async requestTaskCancel(request: TaskCancelRequest): Promise<Task> {
    if (request.reason.trim().length === 0) {
      throw new HarnessError('Task cancellation reason must not be empty', 'RISK_MONITOR_STORAGE_ERROR')
    }
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const task = readTask(db, request.taskId)
        if (task === null) throw new HarnessError(`Task not found: ${request.taskId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (task.status === 'SUCCEEDED' || task.status === 'PARTIAL' || task.status === 'FAILED' || task.status === 'CANCELLED' || task.status === 'TIMED_OUT') return task
        const at = request.requestedAt ?? this.now()
        const updated: Task = {
          ...task,
          cancelRequestedAt: at,
          cancelReason: request.reason,
          version: task.version + 1,
          updatedAt: at,
        }
        upsertTaskRow(db, updated)
        insertAuditRow(db, makeSystemAudit('task.cancel_requested', 'task', request.taskId, { status: task.status }, { cancelRequestedAt: at, cancelReason: request.reason }, at, 'risk-monitor-admin'))
        return updated
      })
    })
  }

  async checkpointTaskCancellation(request: TaskCancellationCheckpoint): Promise<Task> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const task = readTask(db, request.taskId)
        if (task === null) throw new HarnessError(`Task not found: ${request.taskId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (task.status === 'CANCELLED') return task
        if (task.status === 'SUCCEEDED' || task.status === 'PARTIAL' || task.status === 'FAILED' || task.status === 'TIMED_OUT') return task
        if (task.cancelRequestedAt === null || task.cancelRequestedAt === undefined) {
          throw new HarnessError(`Task cancellation was not requested: ${request.taskId}`, 'RISK_MONITOR_STORAGE_ERROR')
        }
        if (request.owner !== undefined && task.leaseOwner !== request.owner) {
          throw new HarnessError(`Task lease owner does not match for cancellation checkpoint: ${request.taskId}`, 'RISK_MONITOR_STORAGE_ERROR')
        }
        const at = request.finishedAt ?? this.now()
        const cancelled: Task = {
          ...task,
          status: 'CANCELLED',
          finishedAt: at,
          error: { code: 'CANCELLED_BY_OPERATOR', message: 'Cancelled by operator', reasons: ['CANCELLED_BY_OPERATOR'] },
          leaseOwner: null,
          leaseExpiresAt: null,
          version: task.version + 1,
          updatedAt: at,
        }
        upsertTaskRow(db, cancelled)
        db.prepare('DELETE FROM task_lease WHERE task_id = ?').run(request.taskId)
        insertAuditRow(db, makeSystemAudit('task.cancelled', 'task', request.taskId, { status: task.status }, { status: 'CANCELLED', error: cancelled.error }, at, 'risk-monitor-worker'))
        return cancelled
      })
    })
  }

  async claimOutbox(outboxId: string, now?: string): Promise<OutboxClaimResult> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      const at = now ?? this.now()
      return this.withSyncTransaction(db, () => {
        const outbox = readOutbox(db, outboxId)
        if (outbox === null) return { kind: 'NOT_FOUND' }
        const claimable = outbox.status === 'PENDING' || (outbox.status === 'FAILED' && outbox.nextAttemptAt <= at)
        if (!claimable) return { kind: 'CONFLICT', outbox }
        db.prepare("UPDATE outbox SET status = 'PROCESSING', attempts = attempts + 1, delivered_at = NULL WHERE outbox_id = ?").run(outboxId)
        const claimed = readOutbox(db, outboxId)
        if (claimed === null) throw new HarnessError(`Outbox row disappeared: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        insertAuditRow(db, makeSystemAudit('outbox.claimed', 'outbox', outboxId, { status: outbox.status, attempts: outbox.attempts }, { status: 'PROCESSING', attempts: claimed.attempts }, at, 'risk-monitor-outbox'))
        return { kind: 'CLAIMED', outbox: claimed }
      })
    })
  }

  async markOutboxSent(outboxId: string, deliveredAt?: string): Promise<Outbox> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const outbox = readOutbox(db, outboxId)
        if (outbox === null) throw new HarnessError(`Outbox row not found: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (outbox.status === 'SENT') return outbox
        if (outbox.status !== 'PROCESSING' && outbox.status !== 'UNKNOWN') {
          throw new HarnessError(`Outbox row cannot be marked SENT from ${outbox.status}: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        }
        const at = deliveredAt ?? this.now()
        db.prepare("UPDATE outbox SET status = 'SENT', delivered_at = ? WHERE outbox_id = ?").run(at, outboxId)
        const updated = readOutbox(db, outboxId)
        if (updated === null) throw new HarnessError(`Outbox row disappeared: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        insertAuditRow(db, makeSystemAudit('outbox.sent', 'outbox', outboxId, { status: outbox.status }, { status: 'SENT', deliveredAt: at }, at, 'risk-monitor-outbox'))
        return updated
      })
    })
  }

  async markOutboxFailed(outboxId: string, options: OutboxFailureOptions = {}): Promise<Outbox> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const outbox = readOutbox(db, outboxId)
        if (outbox === null) throw new HarnessError(`Outbox row not found: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (outbox.status === 'SENT') throw new HarnessError(`Sent outbox row cannot fail: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        const at = this.now()
        const nextAttemptAt = options.nextAttemptAt ?? at
        db.prepare("UPDATE outbox SET status = 'FAILED', next_attempt_at = ?, delivered_at = NULL WHERE outbox_id = ?").run(nextAttemptAt, outboxId)
        const updated = readOutbox(db, outboxId)
        if (updated === null) throw new HarnessError(`Outbox row disappeared: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        insertAuditRow(db, makeSystemAudit('outbox.failed', 'outbox', outboxId, { status: outbox.status }, { status: 'FAILED', retryable: options.retryable ?? true, nextAttemptAt }, at, 'risk-monitor-outbox'))
        return updated
      })
    })
  }

  async markOutboxUnknown(outboxId: string): Promise<Outbox> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const outbox = readOutbox(db, outboxId)
        if (outbox === null) throw new HarnessError(`Outbox row not found: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (outbox.status === 'UNKNOWN') return outbox
        if (outbox.status !== 'PROCESSING' && outbox.status !== 'FAILED') {
          throw new HarnessError(`Outbox row cannot be marked UNKNOWN from ${outbox.status}: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        }
        const at = this.now()
        db.prepare("UPDATE outbox SET status = 'UNKNOWN', delivered_at = NULL WHERE outbox_id = ?").run(outboxId)
        const updated = readOutbox(db, outboxId)
        if (updated === null) throw new HarnessError(`Outbox row disappeared: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        insertAuditRow(db, makeSystemAudit('outbox.unknown', 'outbox', outboxId, { status: outbox.status }, { status: 'UNKNOWN', decision: 'COORDINATE_BY_IDEMPOTENCY' }, at, 'risk-monitor-outbox'))
        return updated
      })
    })
  }

  async retryOutbox(outboxId: string): Promise<Outbox> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const outbox = readOutbox(db, outboxId)
        if (outbox === null) throw new HarnessError(`Outbox row not found: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        if (outbox.status !== 'FAILED') throw new HarnessError(`Outbox row cannot be retried from ${outbox.status}: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        const at = this.now()
        db.prepare("UPDATE outbox SET status = 'PROCESSING', next_attempt_at = ? WHERE outbox_id = ?").run(at, outboxId)
        const updated = readOutbox(db, outboxId)
        if (updated === null) throw new HarnessError(`Outbox row disappeared: ${outboxId}`, 'RISK_MONITOR_STORAGE_ERROR')
        insertAuditRow(db, makeSystemAudit('outbox.retry', 'outbox', outboxId, { status: outbox.status }, { status: 'PROCESSING' }, at, 'risk-monitor-outbox'))
        return updated
      })
    })
  }

  /**
   * Rebuild all SQLite indexes.
   * @returns completion when REINDEX finishes.
   */
  async rebuildIndexes(): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      try {
        db.exec('REINDEX')
      } catch (error) {
        throw new HarnessError(`Failed to rebuild risk-monitor SQLite indexes: ${errorMessage(error)}`, 'RISK_MONITOR_STORAGE_ERROR', { cause: error })
      }
    })
  }

  /**
   * Export all tables as JSON or JSONL.
   * @param options - format and timestamp options.
   * @returns export document.
   */
  exportData(options: ExportOptions = {}): Promise<ExportDocument> {
    return syncPromise(() => {
      this.requireDb()
      return exportRiskMonitorDatabase(this.sqlitePath, options)
    })
  }

  /**
   * Flush pending WAL frames before closing.
   * @returns completion when the checkpoint is done.
   */
  async flushOutbox(): Promise<void> {
    await this.enqueueWrite(() => {
      if (this.db === null) return
      try {
        this.db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
      } catch (error) {
        throw new HarnessError(`Failed to flush risk-monitor SQLite outbox state: ${errorMessage(error)}`, 'RISK_MONITOR_STORAGE_ERROR', { cause: error })
      }
    })
  }

  /**
   * Close the database handles. Idempotent.
   * @returns completion when handles are closed.
   */
  async close(): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.db
      const reader = this.reader
      this.db = null
      this.reader = null
      try {
        if (reader !== null) reader.close()
        if (db !== null) db.close()
      } catch (error) {
        throw new HarnessError(`Failed to close risk-monitor SQLite database: ${errorMessage(error)}`, 'RISK_MONITOR_STORAGE_ERROR', { cause: error })
      }
    })
  }

  listConfigSnapshots(): Promise<ConfigSnapshot[]> {
    return syncPromise(() => {
      const rows = this.requireReader().prepare('SELECT * FROM config_snapshot ORDER BY version ASC').all()
      return rows.map(row => mapConfigSnapshot(toRow(row)))
    })
  }

  getConfigSnapshot(configSnapshotId: string): Promise<ConfigSnapshot | null> {
    return syncPromise(() => readConfigSnapshot(this.requireReader(), configSnapshotId))
  }

  getConfigSnapshotByVersion(version: number): Promise<ConfigSnapshot | null> {
    return syncPromise(() => readConfigSnapshotByVersion(this.requireReader(), version))
  }

  getActiveConfigSnapshot(): Promise<ConfigSnapshot | null> {
    return syncPromise(() => readActiveConfigSnapshot(this.requireReader()))
  }

  async commitConfigSnapshot(commit: ConfigSnapshotCommit): Promise<void> {
    await this.enqueueWrite(() => {
      const db = this.requireDb()
      this.withSyncTransaction(db, () => {
        const current = readActiveConfigSnapshot(db)
        if ((current?.version ?? null) !== commit.expectedActiveVersion) {
          throw new HarnessError(
            'Risk-monitor configuration snapshot version conflict',
            'CONFLICT',
          )
        }
        if (current !== null && commit.previousActiveStatus === null) {
          throw new HarnessError('Previous active snapshot status is required', 'CONFLICT')
        }
        if (current === null && commit.previousActiveStatus !== null) {
          throw new HarnessError('Previous active snapshot does not exist', 'CONFLICT')
        }
        if (readConfigSnapshotByVersion(db, commit.next.version) !== null) {
          throw new HarnessError('Configuration snapshot version already exists', 'CONFLICT')
        }
        if (current !== null && commit.previousActiveStatus !== null) {
          db.prepare('UPDATE config_snapshot SET status = ? WHERE config_snapshot_id = ?').run(
            commit.previousActiveStatus,
            current.configSnapshotId,
          )
        }
        insertConfigSnapshotRow(db, commit.next)
        insertAuditRow(db, commit.audit)
      })
    })
  }

  async recordConfigAudit(record: AuditRecord): Promise<void> {
    await this.appendAuditRecord(record)
  }

  findAuditRefByRequestId(requestId: string): Promise<string | null> {
    return syncPromise(() => {
      const row = this.requireReader()
        .prepare('SELECT audit_id FROM audit_log WHERE request_id = ? ORDER BY at DESC, rowid DESC LIMIT 1')
        .get(requestId)
      return row === undefined ? null : text(toRow(row), 'audit_id')
    })
  }

  findAuditRefByRequestIdPrefix(requestIdPrefix: string): Promise<string | null> {
    return syncPromise(() => {
      const row = this.requireReader()
        .prepare('SELECT audit_id FROM audit_log WHERE substr(request_id, 1, length(?)) = ? ORDER BY at ASC, rowid ASC LIMIT 1')
        .get(requestIdPrefix, requestIdPrefix)
      return row === undefined ? null : text(toRow(row), 'audit_id')
    })
  }

  getAdminCommand(commandId: string): Promise<AdminCommand | null> {
    return syncPromise(() => readAdminCommand(this.requireReader(), commandId))
  }

  getAdminNonce(operator: string, nonce: string): Promise<AdminNonce | null> {
    return syncPromise(() => readAdminNonce(this.requireReader(), operator, nonce))
  }

  listAdminCommands(): Promise<AdminCommand[]> {
    return syncPromise(() => readAllAdminCommands(this.requireReader()))
  }

  async saveAdminCommand(command: AdminCommand): Promise<AdminCommand> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = readAdminCommand(db, command.commandId)
        if (existing !== null) return existing
        insertAdminCommandRow(db, command)
        return command
      })
    })
  }

  async claimAdminCommand(command: AdminCommand, nonce: AdminNonce): Promise<AdminCommandClaimResult> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = readAdminCommand(db, command.commandId)
        if (existing !== null) return { kind: 'EXISTING' as const, command: existing }
        if (readAdminNonce(db, nonce.operator, nonce.nonce) !== null) {
          throw new HarnessError('Administrator command nonce was already used', 'REPLAY_DETECTED')
        }
        insertAdminCommandRow(db, command)
        insertAdminNonceRow(db, nonce)
        return { kind: 'CLAIMED' as const, command }
      })
    })
  }

  async finalizeAdminCommand(update: AdminCommandFinalize): Promise<AdminCommand> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = readAdminCommand(db, update.commandId)
        if (existing === null) throw new HarnessError('Administrator command not found', 'NOT_FOUND')
        db.prepare(
          'UPDATE admin_command SET status = ?, result_json = ?, error_json = ?, completed_at = ? WHERE command_id = ?',
        ).run(
          update.status,
          update.result === null ? null : JSON.stringify(update.result),
          update.error === null || update.error === undefined ? null : JSON.stringify(update.error),
          update.completedAt,
          update.commandId,
        )
        const updated = readAdminCommand(db, update.commandId)
        if (updated === null) throw new HarnessError('Administrator command not found', 'NOT_FOUND')
        return updated
      })
    })
  }

  async recordRejectedAdminCommand(
    command: AdminCommand,
    audit: AuditRecord,
  ): Promise<{ readonly stored: AdminCommand; readonly inserted: boolean }> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = readAdminCommand(db, command.commandId)
        insertAuditRowIdempotent(db, audit)
        if (existing !== null) return { stored: existing, inserted: false }
        insertAdminCommandRow(db, command)
        return { stored: command, inserted: true }
      })
    })
  }

  async recoverAdminCommand(update: AdminCommandFinalize, audit: AuditRecord): Promise<AdminCommand> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = readAdminCommand(db, update.commandId)
        if (existing === null) throw new HarnessError('Administrator command not found', 'NOT_FOUND')
        db.prepare(
          'UPDATE admin_command SET status = ?, result_json = ?, error_json = ?, completed_at = ? WHERE command_id = ?',
        ).run(
          update.status,
          update.result === null ? null : JSON.stringify(update.result),
          update.error === null || update.error === undefined ? null : JSON.stringify(update.error),
          update.completedAt,
          update.commandId,
        )
        insertAuditRowIdempotent(db, audit)
        const updated = readAdminCommand(db, update.commandId)
        if (updated === null) throw new HarnessError('Administrator command not found', 'NOT_FOUND')
        return updated
      })
    })
  }

  getInspectionCycleByIdempotencyKey(idempotencyKeyHash: string): Promise<InspectionCycle | null> {
    return syncPromise(() => readInspectionCycleByIdempotencyKey(this.requireReader(), idempotencyKeyHash))
  }

  async createInspectionCycleIfAbsent(cycle: InspectionCycle): Promise<InspectionCycleInsertResult> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = readInspectionCycleByIdempotencyKey(db, cycle.idempotencyKeyHash)
        if (existing !== null) return { cycle: existing, created: false }
        upsertInspectionCycleRow(db, cycle)
        return { cycle, created: true }
      })
    })
  }


  async listInspectionCyclesBySchedule(scheduleId: string): Promise<InspectionCycle[]> {
    const rows = this.requireReader()
      .prepare('SELECT * FROM inspection_cycle WHERE schedule_id = ? ORDER BY window_start, cycle_id')
      .all(scheduleId)
    return rows.map(row => mapInspectionCycle(toRow(row)))
  }

  async updateInspectionCycle(cycle: InspectionCycle): Promise<InspectionCycle> {
    return this.enqueueWrite(() => {
      const db = this.requireDb()
      return this.withSyncTransaction(db, () => {
        const existing = readInspectionCycle(db, cycle.cycleId)
        if (existing === null) throw new HarnessError('Inspection cycle not found', 'NOT_FOUND')
        upsertInspectionCycleRow(db, cycle)
        return cycle
      })
    })
  }

  private enqueueWrite<T>(action: () => T | Promise<T>): Promise<T> {
    const run = this.writeQueue.then(action)
    this.writeQueue = run.then(() => undefined, () => undefined)
    return run
  }

  private withSyncTransaction<T>(db: DatabaseSync, action: () => T): T {
    db.exec('BEGIN IMMEDIATE')
    try {
      const result = action()
      db.exec('COMMIT')
      return result
    } catch (error) {
      try {
        db.exec('ROLLBACK')
      } catch (rollbackError) {
        void rollbackError
      }
      if (error instanceof HarnessError) throw error
      throw new HarnessError(`Risk-monitor SQLite transaction failed: ${errorMessage(error)}`, 'RISK_MONITOR_STORAGE_ERROR', { cause: error })
    }
  }

  private inspectSchema(db: DatabaseSync): number {
    const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migration'").get()
    if (table === undefined) return 0
    const known = new Map(this.migrations.map(migration => [migration.version, migration]))
    const rows = db.prepare('SELECT version, name, checksum FROM schema_migration ORDER BY version').all()
    let currentVersion = 0
    for (const row of rows) {
      const record = toRow(row)
      const version = num(record, 'version')
      const migration = known.get(version)
      if (migration === undefined) {
        throw new HarnessError(`Unknown risk-monitor schema migration version: ${version}`, 'RISK_MONITOR_MIGRATION_FAILED')
      }
      const expected = sha256(migration.ddl)
      if (text(record, 'checksum') !== expected) {
        throw new HarnessError(`Risk-monitor schema migration checksum mismatch at version ${version}`, 'RISK_MONITOR_MIGRATION_FAILED')
      }
      currentVersion = Math.max(currentVersion, version)
    }
    const latest = this.migrations.reduce((max, migration) => Math.max(max, migration.version), 0)
    if (currentVersion > latest) {
      throw new HarnessError(`Risk-monitor schema version ${currentVersion} is newer than supported version ${latest}`, 'RISK_MONITOR_MIGRATION_FAILED')
    }
    return currentVersion
  }

  private createBackup(db: DatabaseSync): string {
    const dir = dirname(this.sqlitePath)
    const base = basename(this.sqlitePath)
    const stamp = this.now().replace(/[:.]/gu, '-')
    let target = join(dir, `${base}.backup-${stamp}.sqlite`)
    let counter = 1
    while (existsSync(target)) {
      target = join(dir, `${base}.backup-${stamp}-${counter}.sqlite`)
      counter += 1
    }
    db.prepare('VACUUM INTO ?').run(target)
    return target
  }

  private verifyDatabase(db: DatabaseSync): void {
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()
    const present = new Set<string>()
    for (const row of tables) {
      const name = text(toRow(row), 'name')
      if (name.length > 0) present.add(name)
    }
    const expectedTables: string[] = []
    for (const migration of this.migrations) {
      for (const match of migration.ddl.matchAll(/CREATE TABLE\s+(\w+)/gu)) {
        const table = match[1]
        if (table !== undefined) expectedTables.push(table)
      }
    }
    const missing = expectedTables.filter(table => !present.has(table))
    if (missing.length > 0) {
      throw new HarnessError(`Risk-monitor SQLite schema is missing tables: ${missing.join(', ')}`, 'RISK_MONITOR_MIGRATION_FAILED')
    }
    const integrity = db.prepare('PRAGMA integrity_check').all()
    const integrityRow = integrity.length === 1 ? integrity[0] : undefined
    const integrityValue = integrityRow === undefined ? '' : text(toRow(integrityRow), 'integrity_check')
    if (integrityValue !== 'ok') {
      throw new HarnessError(`Risk-monitor SQLite integrity check failed: ${integrityValue || 'unknown'}`, 'RISK_MONITOR_MIGRATION_FAILED')
    }
    const foreignKeys = db.prepare('PRAGMA foreign_key_check').all()
    if (foreignKeys.length > 0) {
      throw new HarnessError(`Risk-monitor SQLite foreign key check reported ${foreignKeys.length} violation(s)`, 'RISK_MONITOR_MIGRATION_FAILED')
    }
  }

  private readRecoverySummary(db: DatabaseSync): RecoverySummary {
    const at = this.now()
    const query = (sql: string, column: string, ...params: (string | number | null)[]): string[] => {
      const rows = db.prepare(sql).all(...params)
      const ids: string[] = []
      for (const row of rows) {
        const id = text(toRow(row), column)
        if (id.length > 0) ids.push(id)
      }
      return ids.sort()
    }
    return {
      pendingTaskIds: query("SELECT task_id FROM task WHERE status IN ('QUEUED', 'RUNNING', 'UNKNOWN')", 'task_id'),
      pendingOutboxIds: query("SELECT outbox_id FROM outbox WHERE status IN ('PENDING', 'PROCESSING', 'UNKNOWN')", 'outbox_id'),
      pendingInboxIds: query("SELECT inbox_id FROM inbox WHERE status = 'RECEIVED'", 'inbox_id'),
      pendingCycleIds: query("SELECT cycle_id FROM inspection_cycle WHERE status IN ('PENDING', 'RUNNING', 'UNKNOWN')", 'cycle_id'),
      expiredLeaseTaskIds: query(
        "SELECT task_id FROM task WHERE status IN ('RUNNING', 'UNKNOWN') AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?",
        'task_id',
        at,
      ),
    }
  }

  private applyRecoveryCoordination(db: DatabaseSync, summary: RecoverySummary): void {
    const hasPendingWork = summary.pendingTaskIds.length > 0
      || summary.pendingOutboxIds.length > 0
      || summary.pendingInboxIds.length > 0
      || summary.pendingCycleIds.length > 0
    if (!hasPendingWork) return
    const at = this.now()
    this.withSyncTransaction(db, () => {
      for (const taskId of summary.pendingTaskIds) {
        const task = readTask(db, taskId)
        if (task === null) continue
        if (task.status === 'RUNNING') {
          const updated: Task = {
            ...task,
            status: 'UNKNOWN',
            error: { code: 'TASK_INTERRUPTED', message: 'Task was running during startup recovery; coordination required', reasons: ['UNKNOWN'] },
            leaseOwner: null,
            leaseExpiresAt: null,
            version: task.version + 1,
            updatedAt: at,
          }
          upsertTaskRow(db, updated)
          db.prepare('DELETE FROM task_lease WHERE task_id = ?').run(taskId)
          insertAuditRow(db, makeSystemAudit('recovery.task_coordinated', 'task', taskId, { status: task.status }, { status: 'UNKNOWN', decision: 'COORDINATE_BY_IDEMPOTENCY' }, at))
        } else if (task.status === 'UNKNOWN') {
          if (task.leaseOwner !== null && task.leaseOwner !== undefined) {
            upsertTaskRow(db, { ...task, leaseOwner: null, leaseExpiresAt: null, version: task.version + 1, updatedAt: at })
            db.prepare('DELETE FROM task_lease WHERE task_id = ?').run(taskId)
          }
          insertAuditRow(db, makeSystemAudit('recovery.task_coordinated', 'task', taskId, { status: task.status }, { status: 'UNKNOWN', decision: 'REQUIRES_COORDINATION' }, at))
        }
      }
      for (const outboxId of summary.pendingOutboxIds) {
        const outbox = readOutbox(db, outboxId)
        if (outbox === null) continue
        if (outbox.status === 'PROCESSING') {
          db.prepare("UPDATE outbox SET status = 'UNKNOWN', delivered_at = NULL WHERE outbox_id = ?").run(outboxId)
          insertAuditRow(db, makeSystemAudit('recovery.outbox_coordinated', 'outbox', outboxId, { status: outbox.status }, { status: 'UNKNOWN', decision: 'COORDINATE_BY_IDEMPOTENCY' }, at))
        } else if (outbox.status === 'UNKNOWN') {
          insertAuditRow(db, makeSystemAudit('recovery.outbox_coordinated', 'outbox', outboxId, { status: outbox.status }, { status: 'UNKNOWN', decision: 'REQUIRES_COORDINATION' }, at))
        }
      }
      for (const inboxId of summary.pendingInboxIds) {
        const inbox = readInbox(db, inboxId)
        if (inbox === null) continue
        insertAuditRow(db, makeSystemAudit('recovery.inbox_coordinated', 'inbox', inboxId, { status: inbox.status }, { status: 'RECEIVED', decision: 'PROCESS_IDEMPOTENTLY' }, at))
      }
      for (const cycleId of summary.pendingCycleIds) {
        const cycle = readInspectionCycle(db, cycleId)
        if (cycle === null) continue
        if (cycle.status === 'RUNNING') {
          upsertInspectionCycleRow(db, {
            ...cycle,
            status: 'UNKNOWN',
            error: { code: 'CYCLE_INTERRUPTED', message: 'Inspection cycle was running during startup recovery; coordination required', reasons: ['UNKNOWN'] },
            updatedAt: at,
          })
          insertAuditRow(db, makeSystemAudit('recovery.cycle_coordinated', 'inspection_cycle', cycleId, { status: cycle.status }, { status: 'UNKNOWN', decision: 'COORDINATE_BY_IDEMPOTENCY' }, at))
        } else if (cycle.status === 'UNKNOWN') {
          insertAuditRow(db, makeSystemAudit('recovery.cycle_coordinated', 'inspection_cycle', cycleId, { status: cycle.status }, { status: 'UNKNOWN', decision: 'REQUIRES_COORDINATION' }, at))
        }
      }
    })
  }

  private requireDb(): DatabaseSync {
    if (this.db === null) {
      throw new HarnessError('Risk-monitor SQLite storage is not open', 'RISK_MONITOR_STORAGE_ERROR')
    }
    return this.db
  }

  private requireReader(): DatabaseSync {
    if (this.reader === null) {
      throw new HarnessError('Risk-monitor SQLite storage is not open', 'RISK_MONITOR_STORAGE_ERROR')
    }
    return this.reader
  }
}

/** Backwards-compatible P1 name for the authoritative persistence adapter. */
export { SqlitePersistenceAdapter as SqliteBootstrapStorageAdapter }
