import { afterEach, describe, expect, it } from 'vitest'
import { createHash } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  canonicalizeJson,
  type RiskEvaluationInput,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  ConfigService,
  InMemoryConfigStore,
  PersistenceTransactionCoordinator,
  RISK_AGGREGATE_JOURNAL_ACTION,
  RiskLifecycleService,
  RiskQueryService,
  type ConfigBinding,
  type RiskLifecycleConfigPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { HASH_B, T2, makeEvidence } from './persistence-fixtures.ts'

class MutableClock {
  value = '2026-01-01T00:00:00.000Z'
  now(): string {
    return this.value
  }
}

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-l5-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

async function setup(sqlitePath: string) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const adapter = new SqlitePersistenceAdapter(sqlitePath, () => clock.now())
  adapters.push(adapter)
  await adapter.openAndMigrate()
  const businessConfig = makeTestBusinessConfig()
  businessConfig.risk = { requiredNoHitWindows: 2, dataQualityRequired: 'NORMAL' }
  const configService = new ConfigService({
    loader: { loadAndValidate: async () => businessConfig },
    runtimeConfig: () => makeTestRuntimeConfig(),
    store: new InMemoryConfigStore(),
    audit,
    clock,
    idGenerator,
    logger,
  })
  await configService.loadAndValidate()
  await configService.activateInitialSnapshot()
  const snapshot = await configService.getActiveSnapshot()
  if (snapshot === null) throw new Error('expected active snapshot')
  const binding: ConfigBinding = { snapshot, config: businessConfig }
  const config: RiskLifecycleConfigPort = {
    resolveBinding: async () => binding,
    bindNewWork: async () => binding,
  }
  const lifecycle = new RiskLifecycleService({
    persistence: new PersistenceTransactionCoordinator(adapter),
    clock,
    idGenerator,
    audit,
    config,
    logger,
  })
  const query = new RiskQueryService({
    persistence: adapter,
    businessConfig: { loadAndValidate: async () => businessConfig },
    clock,
    idGenerator,
    logger,
  })
  return { adapter, lifecycle, query, clock, snapshot, businessConfig }
}

let windowCounter = 0
function evaluation(overrides: Record<string, unknown> = {}): RiskEvaluationInput {
  windowCounter += 1
  const start = new Date(Date.UTC(2026, 0, 1, 0, windowCounter, 0)).toISOString()
  const end = new Date(Date.UTC(2026, 0, 1, 0, windowCounter + 1, 0)).toISOString()
  return {
    subjectType: 'SERVICE',
    subjectId: 'svc-1',
    riskType: 'BR-001',
    windowStart: start,
    windowEnd: end,
    evaluationStatus: 'HIT',
    dataQuality: { status: 'NORMAL', missingFields: [], reasons: [], sampledAt: start },
    score: 80,
    severity: 'HIGH',
    matchedRules: [{ ruleId: 'rule-1', ruleVersion: '1', score: 80, severity: 'HIGH' }],
    snapshotId: `snap-${windowCounter}`,
    configSnapshotId: 'cfg-1',
    sourceRefs: ['src-1'],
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

describe('risk-monitor L5 query and report trigger integration', () => {
  it('queries seeded risk events and redacted evidence summaries, writes one audit row, and leaves state unchanged', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, lifecycle, query } = await setup(sqlitePath)
    const created = await lifecycle.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    await adapter.runWriteTransaction((tx) => {
      tx.insertEvidence(makeEvidence({
        evidenceId: 'evidence-pii-1',
        riskEventId: eventId,
        riskCycleId: cycleId,
        summary: 'customerId=cust-123 email alice@example.com',
        contentRef: 'raw-content-body-should-not-leak',
        contentHash: HASH_B,
        piiLevel: 'MASKED',
        computedAt: T2,
        appendedAt: T2,
      }))
    })
    const context = { sessionId: 'session-1', requestId: 'req-1', traceId: 'trace-1' }
    const events = await query.query({
      queryType: 'RISK_EVENT',
      status: ['TRIGGERED'],
      severity: ['HIGH'],
      subjectType: 'SERVICE',
      subjectId: 'svc-1',
      timeRange: { start: '2025-12-31T23:00:00.000Z', end: '2026-01-01T01:00:00.000Z' },
    }, context)
    expect(events.items).toHaveLength(1)
    expect(events.items[0]).toMatchObject({ riskEventId: eventId, subjectId: 'svc-1', currentSeverity: 'HIGH' })
    expect(events.nextCursor).toBeNull()

    const evidenceBefore = await adapter.listAllEvidence()
    const evidence = await query.query({ queryType: 'EVIDENCE_REF', subjectId: 'svc-1' }, context)
    expect(evidence.redactionLevel).toBe('PARTIAL')
    const summaries = evidence.evidenceSummaries ?? []
    expect(summaries).toHaveLength(2)
    const piiSummary = summaries.find(summary => summary.evidenceId === 'evidence-pii-1')
    expect(piiSummary).toBeDefined()
    expect(piiSummary?.summary).toContain('customerId=[REDACTED]')
    expect(piiSummary?.summary).not.toContain('alice@example.com')
    expect(piiSummary?.summary).not.toContain('cust-123')
    expect(piiSummary?.piiTokenized).toBe(false)
    expect(JSON.stringify(evidence)).not.toContain('raw-content-body-should-not-leak')
    expect(JSON.stringify(evidence)).not.toContain('contentRef')
    expect(await adapter.listAllEvidence()).toEqual(evidenceBefore)

    const queryAudits = await adapter.listAuditRecords('risk.query')
    expect(queryAudits).toHaveLength(2)
    expect(queryAudits[0]).toMatchObject({
      action: 'risk.query',
      actorType: 'AGENT',
      actorId: 'session-1',
      resultStatus: 'SUCCESS',
      objectRefs: [{ type: 'risk_query', id: 'RISK_EVENT' }],
    })
    const auditJson = JSON.stringify(queryAudits)
    expect(auditJson).not.toContain('svc-1')
    expect(auditJson).not.toContain('alice@example.com')
    expect(auditJson).not.toContain('raw-content-body-should-not-leak')
  })

  it('persists a report-requested outbox row with the lifecycle commit and emits a manual close trigger', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, lifecycle, query, clock, snapshot } = await setup(sqlitePath)
    const created = await lifecycle.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null || created.evidence === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    const outbox = await adapter.listOutbox(eventId)
    expect(outbox).toHaveLength(1)
    const row = outbox[0]
    if (row === undefined) throw new Error('expected outbox')
    expect(row).toMatchObject({
      outboxId: `outbox-report-newRisk-${eventId}-${cycleId}`,
      aggregateType: 'RISK_EVENT',
      aggregateId: eventId,
      eventType: 'report-requested',
      payloadRef: `report-request:${eventId}:${cycleId}:newRisk`,
      status: 'PENDING',
      attempts: 0,
      nextAttemptAt: clock.now(),
      createdAt: clock.now(),
    })
    const sourceVersions = {
      configSnapshotVersion: String(snapshot.version),
      businessConfigHash: snapshot.businessConfigHash,
      scheduleSnapshotHash: snapshot.scheduleSnapshotHash,
      ruleSetVersion: created.evidence.ruleSetVersion,
      scoreFormulaVersion: created.evidence.scoreFormulaVersion,
      calculationVersion: created.evidence.calculationVersion,
    }
    expect(row.payloadHash).toBe(sha256Json({
      trigger: 'newRisk',
      riskEventId: eventId,
      riskCycleId: cycleId,
      cycleStatus: created.riskCycle.status,
      closureSource: created.riskCycle.closureSource ?? null,
      snapshotId: created.riskCycle.snapshotId,
      configSnapshotId: snapshot.configSnapshotId,
      sourceVersions,
      occurredAt: clock.now(),
    }))
    expect(row.configSnapshotId).toBe(snapshot.configSnapshotId)
    expect(row.sourceVersions).toEqual(sourceVersions)
    const journals = await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)
    expect(journals).toHaveLength(1)
    expect(journals[0]?.afterState).toMatchObject({ aggregate: { outboxIds: [row.outboxId] } })

    const closed = await lifecycle.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'manual close' })
    expect(closed.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    const afterClose = await adapter.listOutbox(eventId)
    expect(afterClose.map(item => item.outboxId).sort()).toEqual([
      `outbox-report-newRisk-${eventId}-${cycleId}`,
      `outbox-report-manualClose-${eventId}-${cycleId}`,
    ].sort())
    const cycles = await query.query({ queryType: 'RISK_CYCLE', status: ['RECOVERED'] }, { sessionId: 'session-1', requestId: 'req-2', traceId: 'trace-2' })
    expect(cycles.items).toHaveLength(1)
    expect(cycles.items[0]).toMatchObject({ riskCycleId: cycleId, status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    expect(await adapter.listOutbox(eventId)).toHaveLength(2)
  })
})
