import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigStore,
  PersistenceTransactionCoordinator,
  RISK_AGGREGATE_JOURNAL_ACTION,
  RiskLifecycleService,
  RiskMonitorRiskError,
  type ConfigBinding,
  type RiskLifecycleConfigPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { canonicalizeJson, type BusinessConfig, type Outbox, type RiskEvaluationInput } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryRiskPersistence } from './support/memory-persistence.ts'

class MutableClock {
  value = '2026-01-01T00:00:00.000Z'
  now(): string {
    return this.value
  }
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

async function setup(mutator?: (config: BusinessConfig) => void) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const persistence = new MemoryRiskPersistence()
  const businessConfig = makeTestBusinessConfig()
  businessConfig.risk = { requiredNoHitWindows: 2, dataQualityRequired: 'NORMAL' }
  mutator?.(businessConfig)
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
  const coordinator = new PersistenceTransactionCoordinator(persistence)
  const service = new RiskLifecycleService({ persistence: coordinator, clock, idGenerator, audit, config, logger })
  return { service, persistence, audit, clock, snapshot, businessConfig }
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

function noHit(): RiskEvaluationInput {
  return evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] })
}

function triggerOf(outbox: Outbox): string {
  const match = /^outbox-report-([^-]+)-/u.exec(outbox.outboxId)
  if (match === null) throw new Error(`unexpected outbox id ${outbox.outboxId}`)
  return match[1] ?? ''
}

async function expectRiskError(promise: Promise<unknown>, code: string): Promise<void> {
  const error = await promise.then(() => null, (reason: unknown) => reason)
  expect(error).toBeInstanceOf(RiskMonitorRiskError)
  if (!(error instanceof RiskMonitorRiskError)) throw new Error('expected RiskMonitorRiskError')
  expect(error.riskCode).toBe(code)
}

describe('report trigger outbox emission', () => {
  it('emits one report-requested outbox row for a new risk with snapshot and versions, idempotently', async () => {
    const { service, persistence, clock, snapshot } = await setup()
    const input = evaluation()
    const created = await service.applyEvaluation(input)
    if (created.riskEvent === null || created.riskCycle === null || created.evidence === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    const outbox = await persistence.listOutbox(eventId)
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
      configSnapshotId: snapshot.configSnapshotId,
    })
    const sourceVersions = {
      configSnapshotVersion: String(snapshot.version),
      businessConfigHash: snapshot.businessConfigHash,
      scheduleSnapshotHash: snapshot.scheduleSnapshotHash,
      ruleSetVersion: created.evidence.ruleSetVersion,
      scoreFormulaVersion: created.evidence.scoreFormulaVersion,
      calculationVersion: created.evidence.calculationVersion,
    }
    expect(row.sourceVersions).toEqual(sourceVersions)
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
    const journals = await persistence.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)
    expect(journals).toHaveLength(1)
    expect(journals[0]?.afterState).toMatchObject({ aggregate: { outboxIds: [row.outboxId] } })
    const replay = await service.applyEvaluation(input)
    expect(replay.replayed).toBe(true)
    expect(await persistence.listOutbox(eventId)).toHaveLength(1)
  })

  it('emits a recovery trigger on automatic recovery and does not duplicate on replay', async () => {
    const { service, persistence } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    await service.applyEvaluation(noHit())
    const closingInput = noHit()
    const recovered = await service.applyEvaluation(closingInput)
    expect(recovered.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY' })
    const outbox = await persistence.listOutbox(eventId)
    expect(outbox).toHaveLength(2)
    const recovery = outbox.find(row => triggerOf(row) === 'recovery')
    if (recovery === undefined) throw new Error('expected recovery outbox')
    expect(recovery).toMatchObject({
      outboxId: `outbox-report-recovery-${eventId}-${cycleId}`,
      payloadRef: `report-request:${eventId}:${cycleId}:recovery`,
      eventType: 'report-requested',
      status: 'PENDING',
    })
    expect(recovery.sourceVersions).not.toHaveProperty('ruleSetVersion')
    const replay = await service.applyEvaluation(closingInput)
    expect(replay.kind).toBe('NO_RISK_EVENT')
    expect(await persistence.listOutbox(eventId)).toHaveLength(2)
  })

  it('emits a manual close trigger and falls back to cycle completion when configured', async () => {
    const first = await setup()
    const created = await first.service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    await first.service.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'manual close' })
    const closed = await first.persistence.listOutbox(eventId)
    expect(closed.map(triggerOf)).toEqual(['newRisk', 'manualClose'])
    expect(closed[1]?.payloadRef).toBe(`report-request:${eventId}:${cycleId}:manualClose`)
    await expectRiskError(first.service.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'again' }), 'RISK_MONITOR_ILLEGAL_TRANSITION')
    expect(await first.persistence.listOutbox(eventId)).toHaveLength(2)

    const fallback = await setup((config) => {
      config.reportTrigger.triggers.manualClose = false
    })
    const second = await fallback.service.applyEvaluation(evaluation())
    if (second.riskEvent === null || second.riskCycle === null) throw new Error('expected aggregate')
    await fallback.service.closeRiskCycle({ riskCycleId: second.riskCycle.riskCycleId, operator: 'admin', reason: 'manual close' })
    const rows = await fallback.persistence.listOutbox(second.riskEvent.riskEventId)
    expect(rows.map(triggerOf)).toEqual(['newRisk', 'cycleCompleted'])
  })

  it('emits cycle completion only when an UNKNOWN cycle resolves to RECOVERED', async () => {
    const { service, persistence } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    await service.applyEvaluation(evaluation({ evaluationStatus: 'INSUFFICIENT_DATA', score: 0, severity: 'INFO', matchedRules: [] }))
    await service.resolveUnknown({ riskCycleId: cycleId, resolution: 'TRIGGERED', basis: 'manual verification', operator: 'admin', reason: 'data restored' })
    expect(await persistence.listOutbox(eventId)).toHaveLength(1)
    await service.markUnknown({ riskCycleId: cycleId, operator: 'admin', reason: 'unknown again' })
    await service.resolveUnknown({ riskCycleId: cycleId, resolution: 'RECOVERED', basis: 'manual verification', operator: 'admin', reason: 'recovered' })
    const outbox = await persistence.listOutbox(eventId)
    expect(outbox.map(triggerOf)).toEqual(['newRisk', 'cycleCompleted'])
    expect(outbox[1]?.payloadRef).toBe(`report-request:${eventId}:${cycleId}:cycleCompleted`)
  })

  it('emits nothing when report triggers are disabled', async () => {
    const { service, persistence } = await setup((config) => {
      config.reportTrigger.enabled = false
    })
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    await service.closeRiskCycle({ riskCycleId: created.riskCycle.riskCycleId, operator: 'admin', reason: 'manual close' })
    expect(await persistence.listOutbox(created.riskEvent.riskEventId)).toHaveLength(0)
  })

  it('honors individual trigger flags without affecting other lifecycle triggers', async () => {
    const { service, persistence } = await setup((config) => {
      config.reportTrigger.triggers.newRisk = false
      config.reportTrigger.triggers.cycleCompleted = false
    })
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    expect(await persistence.listOutbox(eventId)).toHaveLength(0)
    await service.applyEvaluation(noHit())
    await service.applyEvaluation(noHit())
    const outbox = await persistence.listOutbox(eventId)
    expect(outbox.map(triggerOf)).toEqual(['recovery'])
  })
})
