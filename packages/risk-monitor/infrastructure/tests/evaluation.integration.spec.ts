import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  ConfigService,
  EvaluationService,
  InMemoryConfigStore,
  InMemoryEvidenceVault,
  PersistenceTransactionCoordinator,
  RULE_EVALUATION_AUDIT_ACTION,
  type PersistencePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type {
  BusinessConfig,
  DataQuality,
  InspectionCycle,
  Metric,
  PiiConfig,
  Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

const W0: Window = { start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T01:00:00.000Z' }
const W1: Window = { start: '2026-01-01T01:00:00.000Z', end: '2026-01-01T02:00:00.000Z' }
const W2: Window = { start: '2026-01-01T02:00:00.000Z', end: '2026-01-01T03:00:00.000Z' }
const W3: Window = { start: '2026-01-01T03:00:00.000Z', end: '2026-01-01T04:00:00.000Z' }
const NOW = '2026-01-01T04:00:00.000Z'

const PII: PiiConfig = { classes: [] }

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-r6-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

async function createAdapter(sqlitePath: string, now: () => string = () => NOW): Promise<SqlitePersistenceAdapter> {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now)
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

function quality(status: DataQuality['status'] = 'NORMAL'): DataQuality {
  return {
    status,
    completeness: 1,
    freshness: null,
    parseErrorRate: 0,
    missingFields: [],
    reasons: [],
    sampledAt: NOW,
  }
}

function metric(value: number, window: Window): Metric {
  return {
    schemaVersion: '1.0',
    createdAt: window.start,
    updatedAt: window.start,
    piiLevel: 'NONE',
    auditRef: 'audit-metric',
    metricId: `metric-transaction.count-${window.start}`,
    metricKey: 'transaction.count',
    metricVersion: '1',
    subjectType: 'GLOBAL',
    subjectId: 'DEFAULT',
    window,
    value,
    unit: 'count',
    precision: 0,
    aggregation: 'COUNT',
    sampleCount: 1,
    dimensions: {},
    calculationId: `calc-transaction.count-${window.start}`,
    calculationVersion: '1',
    dataQuality: quality(),
    computedAt: window.end,
    sourceVersions: {},
  }
}

function inspectionCycle(cycleId: string, snapshotId: string, window: Window): InspectionCycle {
  return {
    schemaVersion: '1.0',
    createdAt: window.start,
    updatedAt: window.start,
    piiLevel: 'NONE',
    auditRef: 'audit-cycle',
    cycleId,
    scheduleId: 'sched-5m',
    windowStart: window.start,
    windowEnd: window.end,
    triggerType: 'SCHEDULE',
    status: 'RUNNING',
    snapshotId,
    scheduleSnapshotHash: 'c'.repeat(64),
    expectedComponents: [],
    taskIds: [],
    evaluationId: null,
    createdBy: 'SCHEDULER',
    completedAt: null,
    idempotencyKeyHash: 'd'.repeat(64),
    catchUp: false,
  }
}

async function createConfigService(config: () => BusinessConfig): Promise<ConfigService> {
  const service = new ConfigService({
    loader: { loadAndValidate: async () => config() },
    runtimeConfig: () => makeTestRuntimeConfig(),
    store: new InMemoryConfigStore(),
    audit: new RecordingAuditPort(),
    clock: new FixedClock(NOW),
    idGenerator: new SequentialIdGenerator(),
    logger: new RecordingLogger(),
  })
  await service.loadAndValidate()
  await service.activateInitialSnapshot()
  return service
}

function evaluationService(
  persistence: PersistencePort,
  config: ConfigService,
  now: () => string = () => NOW,
): EvaluationService {
  return new EvaluationService({
    config,
    getPersistence: () => persistence,
    clock: { now },
    vault: new InMemoryEvidenceVault('integration-secret'),
    pii: PII,
    coordinator: new PersistenceTransactionCoordinator(persistence),
  })
}

function request(overrides: { window?: Window; cycleId?: string } = {}) {
  return {
    ruleProfileId: 'rp-default',
    window: overrides.window ?? W0,
    input: {
      ...(overrides.cycleId === undefined ? {} : { cycleId: overrides.cycleId }),
      metricResultRef: 'metric-result-1',
    },
  }
}

function failingPort(adapter: SqlitePersistenceAdapter): PersistencePort {
  const port = Object.create(adapter) as PersistencePort
  port.runWriteTransaction = async action =>
    adapter.runWriteTransaction(async (tx) => {
      await action(tx)
      throw new Error('injected commit failure')
    })
  return port
}

function failingSecondAggregatePort(adapter: SqlitePersistenceAdapter): PersistencePort {
  const port = Object.create(adapter) as PersistencePort
  port.runWriteTransaction = async action =>
    adapter.runWriteTransaction((tx) => {
      let riskEventWrites = 0
      const failingTx = Object.create(tx) as typeof tx
      failingTx.putRiskEvent = (riskEvent) => {
        riskEventWrites += 1
        if (riskEventWrites === 2) throw new Error('injected second aggregate failure')
        tx.putRiskEvent(riskEvent)
      }
      return action(failingTx)
    })
  return port
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) {
    await adapter.close()
  }
  for (const dir of dirs.splice(0)) {
    await rm(dir, { recursive: true, force: true })
  }
})

describe('risk-monitor R6 evaluation integration', () => {
  it('evaluates a rule profile end to end and persists risk facts in SQLite', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const config = await createConfigService(makeTestBusinessConfig)
    const service = evaluationService(adapter, config)
    await adapter.putMetric(metric(1500, W0))

    const evaluation = await service.evaluate(request())
    expect(evaluation.evaluationStatus).toBe('HIT')
    expect(evaluation.riskRefs).toHaveLength(2)
    expect(evaluation.evidenceRefs).toHaveLength(1)

    expect(await adapter.getEvaluation(evaluation.evaluationId)).toMatchObject({
      evaluationId: evaluation.evaluationId,
      evaluationStatus: 'HIT',
      score: 60,
      severity: 'HIGH',
      riskRefs: evaluation.riskRefs,
      evidenceRefs: evaluation.evidenceRefs,
    })
    const eventId = evaluation.riskRefs[0] ?? ''
    const cycleId = evaluation.riskRefs[1] ?? ''
    expect(await adapter.getRiskEvent(eventId)).toMatchObject({
      riskType: 'BR-001',
      activeRiskCycleId: cycleId,
      currentSeverity: 'HIGH',
    })
    expect(await adapter.getRiskCycle(cycleId)).toMatchObject({
      riskEventId: eventId,
      status: 'TRIGGERED',
      score: 60,
      severity: 'HIGH',
    })
    expect(await adapter.listRiskCycleTransitions(cycleId)).toEqual([])
    expect(await adapter.listEvidence(eventId)).toHaveLength(1)
    expect(await adapter.listAuditRecords(RULE_EVALUATION_AUDIT_ACTION)).toHaveLength(1)
    expect(await adapter.runReadSnapshot(reader => reader.listJournalRecords(eventId))).toHaveLength(1)

    const replayed = await service.evaluate(request())
    expect(replayed.evaluationId).toBe(evaluation.evaluationId)
    expect(replayed.evaluationStatus).toBe('HIT')
    expect(await adapter.listEvidence(eventId)).toHaveLength(1)
    expect(await adapter.listAuditRecords(RULE_EVALUATION_AUDIT_ACTION)).toHaveLength(1)
    expect(await adapter.runReadSnapshot(reader => reader.listJournalRecords(eventId))).toHaveLength(1)
  })

  it('keeps a bound inspection cycle on its snapshot after config hot reload', async () => {
    let current = makeTestBusinessConfig()
    const adapter = await createAdapter(await tempDbPath())
    const config = await createConfigService(() => current)
    const service = evaluationService(adapter, config)
    const firstBinding = await config.bindNewWork()
    const firstSnapshotId = firstBinding.snapshot.configSnapshotId
    await adapter.putMetric(metric(1500, W0))
    await adapter.putInspectionCycle(inspectionCycle('cycle-1', firstSnapshotId, W0))

    const bound = await service.evaluate(request({ cycleId: 'cycle-1' }))
    expect(bound.configSnapshotId).toBe(firstSnapshotId)
    expect(await adapter.getInspectionCycle('cycle-1')).toMatchObject({ evaluationId: bound.evaluationId })

    const updated = structuredClone(current)
    updated.ruleProfiles[0]!.rules[0]!.score = 90
    current = updated
    const reload = await config.reload({ expectedVersion: 1, reason: 'raise rule score', operator: 'admin-1' })
    expect(reload.error).toBeNull()
    const secondBinding = await config.bindNewWork()
    const secondSnapshotId = secondBinding.snapshot.configSnapshotId
    expect(secondSnapshotId).not.toBe(firstSnapshotId)

    const replayed = await service.evaluate(request({ cycleId: 'cycle-1' }))
    expect(replayed.evaluationId).toBe(bound.evaluationId)
    expect(replayed.configSnapshotId).toBe(firstSnapshotId)

    await adapter.putMetric(metric(1500, W1))
    const fresh = await service.evaluate(request({ window: W1 }))
    expect(fresh.configSnapshotId).toBe(secondSnapshotId)
    expect(fresh.score).toBe(90)
    expect(fresh.severity).toBe('CRITICAL')
  })

  it('recovers a cycle after consecutive NO_HIT windows and opens a new cycle on a later HIT', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const config = await createConfigService(makeTestBusinessConfig)
    const service = evaluationService(adapter, config)
    await adapter.putMetric(metric(1500, W0))

    const hit = await service.evaluate(request())
    const eventId = hit.riskRefs[0] ?? ''
    const cycleId = hit.riskRefs[1] ?? ''

    await adapter.putMetric(metric(500, W1))
    const firstNoHit = await service.evaluate(request({ window: W1 }))
    expect(firstNoHit.evaluationStatus).toBe('NO_HIT')
    expect(firstNoHit.riskRefs).toEqual([eventId, cycleId])
    expect(await adapter.getRiskCycle(cycleId)).toMatchObject({
      status: 'TRIGGERED',
      consecutiveNoHitWindows: 1,
    })

    await adapter.putMetric(metric(500, W2))
    const secondNoHit = await service.evaluate(request({ window: W2 }))
    expect(secondNoHit.riskRefs).toEqual([eventId, cycleId])
    expect(await adapter.getRiskCycle(cycleId)).toMatchObject({
      status: 'RECOVERED',
      consecutiveNoHitWindows: 2,
    })
    expect(await adapter.getRiskEvent(eventId)).toMatchObject({
      activeRiskCycleId: null,
      currentSeverity: null,
    })

    await adapter.putMetric(metric(2000, W3))
    const reopened = await service.evaluate(request({ window: W3 }))
    expect(reopened.evaluationStatus).toBe('HIT')
    const newCycleId = reopened.riskRefs[1] ?? ''
    expect(newCycleId).not.toBe(cycleId)
    expect(await adapter.getRiskCycle(newCycleId)).toMatchObject({
      status: 'TRIGGERED',
      previousCycleId: cycleId,
    })
    expect(await adapter.getRiskEvent(eventId)).toMatchObject({
      activeRiskCycleId: newCycleId,
      riskCycleIds: [cycleId, newCycleId],
    })
  })

  it('persists a NO_HIT evaluation and binds the inspection cycle without risk facts', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const config = await createConfigService(makeTestBusinessConfig)
    const service = evaluationService(adapter, config)
    const binding = await config.bindNewWork()
    await adapter.putInspectionCycle(inspectionCycle('cycle-1', binding.snapshot.configSnapshotId, W0))
    await adapter.putMetric(metric(500, W0))

    const evaluation = await service.evaluate(request({ cycleId: 'cycle-1' }))
    expect(evaluation.evaluationStatus).toBe('NO_HIT')
    expect(await adapter.getEvaluation(evaluation.evaluationId)).toMatchObject({
      evaluationId: evaluation.evaluationId,
      evaluationStatus: 'NO_HIT',
      score: null,
      severity: null,
      riskRefs: [],
      evidenceRefs: [],
    })
    expect(await adapter.getInspectionCycle('cycle-1')).toMatchObject({ evaluationId: evaluation.evaluationId })
    expect(await adapter.listAuditRecords(RULE_EVALUATION_AUDIT_ACTION)).toHaveLength(1)
    expect(await adapter.listRiskCycleTransitions('cycle-1')).toEqual([])
  })

  it('rolls back the evaluation and risk facts when the commit transaction fails', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const config = await createConfigService(makeTestBusinessConfig)
    const failing = failingPort(adapter)
    const service = evaluationService(failing, config)
    await adapter.putMetric(metric(1500, W0))

    await expect(service.evaluate(request())).rejects.toThrow('injected commit failure')
    expect(await adapter.listRiskCyclesForSubject('GLOBAL', 'DEFAULT')).toEqual([])
    expect(await adapter.listAuditRecords(RULE_EVALUATION_AUDIT_ACTION)).toEqual([])

    const noHitService = evaluationService(failing, config)
    await adapter.putMetric(metric(500, W1))
    await expect(noHitService.evaluate(request({ window: W1 }))).rejects.toThrow('injected commit failure')
    expect(await adapter.listAuditRecords(RULE_EVALUATION_AUDIT_ACTION)).toEqual([])
  })

  it('rolls back every HIT risk type when the second aggregate fails in the shared transaction', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const config = await createConfigService(() => {
      const business = makeTestBusinessConfig()
      business.ruleProfiles[0]!.rules.push({
        ruleId: 'rule-second-risk-type',
        version: '1',
        name: 'Second risk type transaction count rule',
        category: 'BR-002',
        entityType: 'RISK_EVENT',
        when: { kind: 'compare', metric: 'transaction.count', op: 'gt', value: 100 },
        score: 55,
        priority: 10,
        proposalType: 'ESCALATE',
        enabled: true,
      })
      return business
    })
    await adapter.putMetric(metric(1500, W0))

    const failing = failingSecondAggregatePort(adapter)
    await expect(evaluationService(failing, config).evaluate(request()))
      .rejects.toThrow('injected second aggregate failure')
    expect(await adapter.listRiskCyclesForSubject('GLOBAL', 'DEFAULT')).toEqual([])
    expect(await adapter.listAuditRecords(RULE_EVALUATION_AUDIT_ACTION)).toEqual([])
    expect(await adapter.replayJournal()).toEqual([])

    const retried = await evaluationService(adapter, config).evaluate(request())
    expect(retried.evaluationStatus).toBe('HIT')
    expect(retried.riskRefs).toHaveLength(4)
    expect(retried.evidenceRefs).toHaveLength(2)
    const eventIds = [retried.riskRefs[0] ?? '', retried.riskRefs[2] ?? '']
    const cycleIds = [retried.riskRefs[1] ?? '', retried.riskRefs[3] ?? '']
    for (const eventId of eventIds) {
      expect(await adapter.getRiskEvent(eventId)).not.toBeNull()
      expect(await adapter.listEvidence(eventId)).toHaveLength(1)
      expect(await adapter.runReadSnapshot(reader => reader.listJournalRecords(eventId))).toHaveLength(1)
    }
    for (const cycleId of cycleIds) {
      expect(await adapter.getRiskCycle(cycleId)).toMatchObject({ status: 'TRIGGERED' })
    }
    expect(await adapter.listAuditRecords(RULE_EVALUATION_AUDIT_ACTION)).toHaveLength(1)
  })
})
