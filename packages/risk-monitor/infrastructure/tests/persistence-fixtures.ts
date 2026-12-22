/**
 * Shared valid domain fixtures for risk-monitor persistence tests.
 */
import type {
  AttackEvent,
  AttackEventLink,
  AuditRecord,
  Evidence,
  Inbox,
  InspectionCycle,
  Outbox,
  RiskCycle,
  RiskEvent,
  Task,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { RiskCycleTransitionRecord } from '@deepseek-ai/dsh-risk-monitor-application'

/** Fixed timestamps used across persistence fixtures. */
export const T0 = '2026-01-01T00:00:00.000Z'
export const T1 = '2026-01-01T00:05:00.000Z'
export const T2 = '2026-01-01T00:10:00.000Z'
export const T3 = '2026-01-01T00:15:00.000Z'
export const T4 = '2026-01-01T00:20:00.000Z'
export const T5 = '2026-01-01T00:25:00.000Z'
export const HASH_A = 'a'.repeat(64)
export const HASH_B = 'b'.repeat(64)
export const HASH_C = 'c'.repeat(64)

const COMMON = {
  schemaVersion: '1.0',
  createdAt: T0,
  updatedAt: T0,
  piiLevel: 'NONE',
  auditRef: 'audit-ref-1',
} as const

function dataQuality() {
  return {
    status: 'NORMAL' as const,
    completeness: 1,
    freshness: null,
    parseErrorRate: 0,
    missingFields: [],
    reasons: [],
    sampledAt: T0,
  }
}

/** Build a valid risk event fixture. */
export function makeRiskEvent(overrides: Partial<RiskEvent> = {}): RiskEvent {
  return {
    ...COMMON,
    riskEventId: 'risk-event-1',
    subjectType: 'ACCOUNT',
    subjectId: 'account-1',
    riskType: 'BR-001',
    firstDetectedAt: T0,
    lastDetectedAt: T0,
    currentSeverity: 'HIGH',
    activeRiskCycleId: 'risk-cycle-1',
    riskCycleIds: ['risk-cycle-1'],
    dataQuality: dataQuality(),
    sourceRefs: ['source:mysql'],
    ...overrides,
  }
}

/** Build a valid risk cycle fixture. */
export function makeRiskCycle(overrides: Partial<RiskCycle> = {}): RiskCycle {
  return {
    ...COMMON,
    riskCycleId: 'risk-cycle-1',
    riskEventId: 'risk-event-1',
    windowStart: T0,
    windowEnd: T1,
    status: 'TRIGGERED',
    score: 80,
    severity: 'HIGH',
    consecutiveNoHitWindows: 0,
    requiredNoHitWindows: 2,
    dataQualityStreak: ['NORMAL'],
    snapshotId: 'snapshot-1',
    ...overrides,
  }
}

/** Build a valid risk-cycle transition fixture. */
export function makeTransition(overrides: Partial<RiskCycleTransitionRecord> = {}): RiskCycleTransitionRecord {
  return {
    transitionId: 'transition-1',
    riskCycleId: 'risk-cycle-1',
    fromStatus: 'PENDING',
    toStatus: 'TRIGGERED',
    trigger: 'RULE_HIT',
    closureSource: null,
    reopenSource: null,
    reason: 'Rule hit crossed threshold',
    actor: 'system',
    auditRef: 'audit-transition-1',
    occurredAt: T0,
    ...overrides,
  }
}

/** Build a valid evidence fixture. */
export function makeEvidence(overrides: Partial<Evidence> = {}): Evidence {
  return {
    ...COMMON,
    evidenceId: 'evidence-1',
    riskEventId: 'risk-event-1',
    riskCycleId: 'risk-cycle-1',
    evidenceType: 'RULE_HIT',
    ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
    metricRefs: [{ metricId: 'metric-1', metricVersion: '1', calculationVersion: '1' }],
    calculationVersion: '1',
    keyInputSnapshotRef: 'snapshot-input-1',
    relationRefs: [],
    sourceRefs: ['source:mysql'],
    summary: 'Rule hit summary',
    contentRef: 'content-1',
    contentHash: HASH_A,
    dataQuality: dataQuality(),
    computedAt: T0,
    ruleSetVersion: '1',
    scoreFormulaVersion: '1',
    version: 1,
    appendedAt: T0,
    ...overrides,
  }
}

/** Build a valid attack event fixture. */
export function makeAttackEvent(overrides: Partial<AttackEvent> = {}): AttackEvent {
  return {
    ...COMMON,
    attackEventId: 'attack-event-1',
    attackType: 'CREDENTIAL_STUFFING',
    riskEventIds: ['risk-event-1'],
    firstSeenAt: T0,
    lastSeenAt: T1,
    severity: 'HIGH',
    evidenceRefs: ['evidence-1@1'],
    status: 'ACTIVE',
    ...overrides,
  }
}

/** Build a valid attack-event link fixture. */
export function makeAttackEventLink(overrides: Partial<AttackEventLink> = {}): AttackEventLink {
  return {
    ...COMMON,
    linkId: 'link-1',
    attackEventId: 'attack-event-1',
    riskEventId: 'risk-event-1',
    basis: 'shared source address',
    confidence: 0.9,
    validFrom: T0,
    source: 'AUTO',
    invalidated: false,
    ...overrides,
  }
}

/** Build a valid outbox fixture. */
export function makeOutbox(overrides: Partial<Outbox> = {}): Outbox {
  return {
    ...COMMON,
    outboxId: 'outbox-1',
    aggregateType: 'RISK_EVENT',
    aggregateId: 'risk-event-1',
    eventType: 'RISK_TRIGGERED',
    payloadRef: 'payload-1',
    payloadHash: HASH_A,
    status: 'PENDING',
    attempts: 0,
    nextAttemptAt: T0,
    ...overrides,
  }
}

/** Build a valid inbox fixture. */
export function makeInbox(overrides: Partial<Inbox> = {}): Inbox {
  return {
    ...COMMON,
    inboxId: 'inbox-1',
    source: 'notification',
    messageId: 'message-1',
    payloadHash: HASH_A,
    status: 'RECEIVED',
    receivedAt: T0,
    ...overrides,
  }
}

/** Build a valid audit record fixture. */
export function makeAuditRecord(overrides: Partial<AuditRecord> = {}): AuditRecord {
  return {
    ...COMMON,
    auditId: 'audit-1',
    actorType: 'SYSTEM',
    actorId: 'test-actor',
    action: 'test.action',
    objectRefs: [],
    paramsHash: 'params-1',
    resultStatus: 'SUCCESS',
    at: T0,
    traceId: 'trace-1',
    requestId: 'request-1',
    configSnapshotId: null,
    beforeState: null,
    afterState: null,
    ...overrides,
    auditRef: overrides.auditRef ?? overrides.auditId ?? 'audit-ref-1',
  }
}

/** Build a valid queued task fixture. */
export function makeTask(overrides: Partial<Task> = {}): Task {
  return {
    ...COMMON,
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
    idempotencyKeyHash: HASH_A,
    attempt: 0,
    maxAttempts: 3,
    progress: 0,
    deadlineAt: T1,
    createdAt: T0,
    version: 0,
    ...overrides,
  }
}

/** Build a valid inspection cycle fixture. */
export function makeInspectionCycle(overrides: Partial<InspectionCycle> = {}): InspectionCycle {
  return {
    ...COMMON,
    cycleId: 'cycle-1',
    scheduleId: 'schedule-1',
    windowStart: T0,
    windowEnd: T1,
    triggerType: 'SCHEDULE',
    status: 'PENDING',
    snapshotId: 'snapshot-1',
    scheduleSnapshotHash: HASH_A,
    expectedComponents: ['JAVA'],
    taskIds: ['task-1'],
    createdBy: 'SCHEDULER',
    createdAt: T0,
    idempotencyKeyHash: HASH_B,
    catchUp: false,
    ...overrides,
  }
}
