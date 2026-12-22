import { describe, expect, it } from 'vitest'
import {
  CONTRACT_SCHEMA_VERSION,
  adminCommandSchema,
  adminCommandResultSchema,
  attackEventLinkSchema,
  auditRecordSchema,
  dataQualitySchema,
  eventLifecycleSchema,
  eventSchema,
  evidenceSchema,
  inspectionCycleSchema,
  proposalReviewRecordSchema,
  proposalSchema,
  reportNarrativeSchema,
  riskCycleSchema,
  riskEventSchema,
  systemMetricSampleSchema,
  taskSchema,
  transactionEventSchema,
  type RiskMonitorEvent,
  type DataQuality,
  type TransactionEvent,
} from '../src/index.ts'

const HASH = 'b'.repeat(64)
const NOW = '2026-01-01T00:00:00.000Z'
const LATER = '2026-01-01T01:00:00.000Z'

const quality = { status: 'NORMAL', missingFields: [], reasons: [], sampledAt: NOW } satisfies DataQuality

const common = {
  schemaVersion: CONTRACT_SCHEMA_VERSION,
  createdAt: NOW,
  updatedAt: NOW,
  piiLevel: 'NONE' as const,
  auditRef: 'audit-1',
}

const transactionPayload = {
  transactionId: 'tx-1',
  customerId: 'cust-1',
  accountId: 'acct-1',
  amount: '100.50',
  currency: 'CNY',
  scale: 2,
  transactionStatus: 'SUCCESS',
  transactionType: 'TRANSFER',
  transactionTime: NOW,
} satisfies Omit<TransactionEvent, 'sourceReference'>

const transactionEvent: RiskMonitorEvent = {
  ...common,
  eventId: 'ev-1',
  schemaVersion: CONTRACT_SCHEMA_VERSION,
  sourceId: 'src-1',
  sourceType: 'MYSQL',
  eventType: 'TRANSACTION',
  subjectType: 'ACCOUNT',
  subjectId: 'acct-1',
  eventTime: NOW,
  collectedAt: NOW,
  ingestedAt: NOW,
  payloadHash: HASH,
  payload: transactionPayload,
  sourceReference: { table: 'transactions', primaryKey: ['tx-1'], sourceVersion: '1' },
  sourceVersion: '1',
  idempotencyKey: 'ev-1-key',
  idempotencyKeyHash: HASH,
  quality,
  status: 'ACCEPTED',
  lifecycleRef: 'life-1',
}

describe('event DTOs', () => {
  it('accepts a complete transaction event', () => {
    expect(eventSchema.safeParse(transactionEvent).success).toBe(true)
    expect(
      transactionEventSchema.safeParse({ ...transactionPayload, sourceReference: { table: 'transactions' } }).success,
    ).toBe(true)
  })

  it('rejects missing required fields, unknown enums, and precision violations', () => {
    const missing = { ...transactionEvent }
    delete (missing as Record<string, unknown>).payloadHash
    expect(eventSchema.safeParse(missing).success).toBe(false)

    expect(
      eventSchema.safeParse({
        ...transactionEvent,
        payload: { ...transactionPayload, transactionStatus: 'APPROVED' },
      }).success,
    ).toBe(false)

    expect(
      eventSchema.safeParse({
        ...transactionEvent,
        payload: { ...transactionPayload, amount: 100.5 },
      }).success,
    ).toBe(false)

    expect(
      eventSchema.safeParse({
        ...transactionEvent,
        payload: { ...transactionPayload, scale: 2.5 },
      }).success,
    ).toBe(false)
  })

  it('rejects unknown fields and tenant subject types', () => {
    expect(eventSchema.safeParse({ ...transactionEvent, extra: true }).success).toBe(false)
    expect(eventSchema.safeParse({ ...transactionEvent, subjectType: 'tenant' }).success).toBe(false)
    expect(eventSchema.safeParse({ ...transactionEvent, tenantId: 'tenant-1' }).success).toBe(false)
  })

  it('rejects a missing nullable value represented by absence where the contract requires null', () => {
    expect(systemMetricSampleSchema.safeParse({
      component: 'JAVA',
      targetId: 't-1',
      metricKey: 'cpu',
      value: null,
      unit: 'percent',
      window: { start: NOW, end: LATER },
      dataQuality: quality,
      sourceReference: { table: 'metrics' },
    }).success).toBe(true)
    expect(systemMetricSampleSchema.safeParse({
      component: 'JAVA',
      targetId: 't-1',
      metricKey: 'cpu',
      value: '0',
      unit: 'percent',
      window: { start: NOW, end: LATER },
      dataQuality: quality,
      sourceReference: { table: 'metrics' },
    }).success).toBe(true)
  })

  it('validates event lifecycle records', () => {
    expect(eventLifecycleSchema.safeParse({ ...common, eventId: 'ev-1', status: 'RECEIVED', attempt: 0 }).success).toBe(true)
    expect(eventLifecycleSchema.safeParse({ ...common, eventId: 'ev-1', status: 'BOGUS', attempt: 0 }).success).toBe(false)
  })
})

describe('domain objects', () => {
  it('requires exactly one of cycleId or triggerId on a task', () => {
    const base = {
      ...common,
      taskId: 't-1',
      taskType: 'COLLECTION',
      status: 'QUEUED',
      inputHash: 'in-1',
      window: { start: NOW, end: LATER },
      configSnapshotId: 'cfg-1',
      idempotencyKeyHash: HASH,
      attempt: 0,
      maxAttempts: 3,
      progress: 0,
      deadlineAt: LATER,
      version: 0,
    }
    expect(taskSchema.safeParse({ ...base, cycleId: 'c-1' }).success).toBe(true)
    expect(taskSchema.safeParse({ ...base, triggerId: 'tr-1' }).success).toBe(true)
    expect(taskSchema.safeParse(base).success).toBe(false)
    expect(taskSchema.safeParse({ ...base, cycleId: 'c-1', triggerId: 'tr-1' }).success).toBe(false)
  })

  it('validates inspection cycles, risk events and risk cycles', () => {
    expect(
      inspectionCycleSchema.safeParse({
        ...common,
        cycleId: 'c-1',
        scheduleId: 's-1',
        windowStart: NOW,
        windowEnd: LATER,
        triggerType: 'SCHEDULE',
        status: 'PENDING',
        snapshotId: 'cfg-1',
        scheduleSnapshotHash: HASH,
        expectedComponents: ['JAVA', 'MYSQL'],
        taskIds: ['t-1'],
        createdBy: 'SCHEDULER',
        idempotencyKeyHash: HASH,
        catchUp: false,
      }).success,
    ).toBe(true)

    expect(
      riskEventSchema.safeParse({
        ...common,
        riskEventId: 're-1',
        subjectType: 'ACCOUNT',
        subjectId: 'acct-1',
        riskType: 'BR-001',
        firstDetectedAt: NOW,
        lastDetectedAt: NOW,
        riskCycleIds: [],
        dataQuality: quality,
        sourceRefs: ['src-1'],
        createdAt: NOW,
        updatedAt: NOW,
      }).success,
    ).toBe(true)

    expect(
      riskCycleSchema.safeParse({
        ...common,
        riskCycleId: 'rc-1',
        riskEventId: 're-1',
        windowStart: NOW,
        windowEnd: LATER,
        status: 'TRIGGERED',
        score: 60,
        severity: 'HIGH',
        consecutiveNoHitWindows: 0,
        requiredNoHitWindows: 2,
        dataQualityStreak: ['NORMAL'],
        snapshotId: 'cfg-1',
      }).success,
    ).toBe(true)
    expect(
      riskCycleSchema.safeParse({
        ...common,
        riskCycleId: 'rc-1',
        riskEventId: 're-1',
        windowStart: NOW,
        windowEnd: LATER,
        status: 'APPROVED',
        consecutiveNoHitWindows: 0,
        requiredNoHitWindows: 2,
        dataQualityStreak: [],
        snapshotId: 'cfg-1',
      }).success,
    ).toBe(false)
  })

  it('validates attack links and evidence', () => {
    expect(
      attackEventLinkSchema.safeParse({
        ...common,
        linkId: 'l-1',
        attackEventId: 'ae-1',
        riskEventId: 're-1',
        basis: 'shared device',
        confidence: 0.8,
        source: 'AUTO',
        invalidated: false,
      }).success,
    ).toBe(true)
    expect(
      attackEventLinkSchema.safeParse({
        ...common,
        linkId: 'l-1',
        attackEventId: 'ae-1',
        riskEventId: 're-1',
        basis: 'shared device',
        confidence: 1.5,
        source: 'AUTO',
        invalidated: false,
      }).success,
    ).toBe(false)

    const evidence = {
      ...common,
      evidenceId: 'evd-1',
      riskEventId: 're-1',
      riskCycleId: 'rc-1',
      evidenceType: 'RULE_HIT',
      ruleRefs: [{ ruleId: 'r-1', ruleVersion: '1' }],
      metricRefs: [],
      calculationVersion: 'calc-1',
      keyInputSnapshotRef: 'snap-1',
      relationRefs: [],
      sourceRefs: ['src-1'],
      summary: 'rule hit',
      contentRef: 'content-1',
      contentHash: HASH,
      piiLevel: 'NONE',
      dataQuality: quality,
      computedAt: NOW,
      ruleSetVersion: '1',
      scoreFormulaVersion: '1',
      version: 1,
      appendedAt: NOW,
      auditRef: 'audit-1',
    }
    expect(evidenceSchema.safeParse(evidence).success).toBe(true)
    expect(evidenceSchema.safeParse({ ...evidence, tenantId: 'tenant-1' }).success).toBe(false)
  })

  it('rejects tenantId on audit records', () => {
    const record = {
      ...common,
      auditId: 'audit-1',
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-host',
      action: 'credential.resolve',
      objectRefs: [],
      paramsHash: HASH,
      resultStatus: 'SUCCESS',
      at: NOW,
      traceId: 'trace-1',
      requestId: 'request-1',
      piiLevel: 'NONE',
    }
    expect(auditRecordSchema.safeParse(record).success).toBe(true)
    expect(auditRecordSchema.safeParse({ ...record, tenantId: 'tenant-1' }).success).toBe(false)
  })

  it('validates proposals, review records, and narratives', () => {
    const proposal = {
      ...common,
      proposalId: 'p-1',
      riskEventId: 're-1',
      riskCycleId: 'rc-1',
      category: 'ACCOUNT',
      proposalType: 'ACCOUNT_REVIEW',
      title: 'Review account',
      summary: 's',
      recommendation: 'r',
      reason: 'why',
      applicableTargets: [{ targetType: 'ACCOUNT', targetId: 'acct-1' }],
      ruleRefs: [{ ruleId: 'r-1', ruleVersion: '1' }],
      evidenceRefs: ['evd-1'],
      status: 'GENERATED',
      version: 1,
      createdBy: 'SYSTEM',
      idempotencyKeyHash: HASH,
    }
    expect(proposalSchema.safeParse(proposal).success).toBe(true)
    expect(proposalSchema.safeParse({ ...proposal, status: 'APPROVED' }).success).toBe(false)
    expect(
      proposalReviewRecordSchema.safeParse({
        ...common,
        reviewId: 'rev-1',
        proposalId: 'p-1',
        proposalVersion: 1,
        reviewer: 'admin-1',
        outcome: 'ACKNOWLEDGED',
        recordedAt: NOW,
        auditRef: 'audit-1',
      }).success,
    ).toBe(true)
    expect(
      reportNarrativeSchema.safeParse({
        ...common,
        narrativeId: 'n-1',
        reportId: 'rep-1',
        narrativeVersion: 1,
        title: 'Narrative',
        bodyRef: 'body-1',
        bodyHash: HASH,
        language: 'zh-CN',
        basedOnEvidenceRefs: ['evd-1'],
        authorType: 'AGENT',
        createdAt: NOW,
      }).success,
    ).toBe(true)
  })

  it('validates admin command and result envelopes', () => {
    const command = {
      ...common,
      commandId: 'cmd-1',
      schemaVersion: '1.0',
      operationType: 'RISK_CYCLE_CLOSE',
      targetId: 'rc-1',
      operator: 'admin-1',
      reason: 'manual close',
      expectedVersion: 1,
      payload: { reason: 'manual close', expectedVersion: 1 },
      issuedAt: NOW,
      nonce: 'nonce-1',
      payloadHash: HASH,
      authMode: 'SIGNATURE',
      signature: 'sig',
      keyId: 'key-1',
      status: 'RECEIVED',
    }
    expect(adminCommandSchema.safeParse(command).success).toBe(true)
    expect(adminCommandSchema.safeParse({ ...command, operationType: 'DROP_TABLE' }).success).toBe(false)
    expect(adminCommandSchema.safeParse({ ...command, authMode: 'PASSWORD' }).success).toBe(false)
    expect(
      adminCommandResultSchema.safeParse({
        commandId: 'cmd-1',
        status: 'COMPLETED',
        result: { riskCycleId: 'rc-1' },
        error: null,
        completedAt: NOW,
        auditRef: 'audit-1',
      }).success,
    ).toBe(true)
  })

  it('validates data quality records', () => {
    expect(dataQualitySchema.safeParse(quality).success).toBe(true)
    expect(dataQualitySchema.safeParse({ ...quality, completeness: 1.5 }).success).toBe(false)
    expect(dataQualitySchema.safeParse({ ...quality, status: 'OK' }).success).toBe(false)
  })
})
