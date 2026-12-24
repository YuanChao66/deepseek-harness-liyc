import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigStore,
  PersistenceTransactionCoordinator,
  RiskLifecycleService,
  RiskMonitorRiskError,
  type ConfigBinding,
  type RiskLifecycleConfigPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfig, RiskEvaluationInput } from '@deepseek-ai/dsh-risk-monitor-contracts'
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

function riskConfig(requiredNoHitWindows = 2): BusinessConfig {
  const base = makeTestBusinessConfig()
  return { ...base, risk: { requiredNoHitWindows, dataQualityRequired: 'NORMAL' } }
}

async function setup(requiredNoHitWindows = 2) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const persistence = new MemoryRiskPersistence()
  const businessConfig = riskConfig(requiredNoHitWindows)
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
  return { service, persistence, audit, clock, idGenerator, coordinator }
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

async function expectRiskError(promise: Promise<unknown>, code: string): Promise<RiskMonitorRiskError> {
  const error = await promise.then(() => null, (reason: unknown) => reason)
  expect(error).toBeInstanceOf(RiskMonitorRiskError)
  if (!(error instanceof RiskMonitorRiskError)) throw new Error('expected RiskMonitorRiskError')
  expect(error.riskCode).toBe(code)
  return error
}

describe('RiskLifecycleService evaluation', () => {
  it('creates a risk event, TRIGGERED cycle, history, evidence, and audit on first HIT', async () => {
    const { service, persistence, clock } = await setup()
    const input = evaluation()
    const result = await service.applyEvaluation(input)
    expect(result.kind).toBe('CREATED')
    expect(result.replayed).toBe(false)
    expect(result.transition).toBeNull()
    const event = result.riskEvent
    const cycle = result.riskCycle
    if (event === null || cycle === null || result.history === null || result.evidence === null) throw new Error('expected aggregate')
    expect(event).toMatchObject({ subjectType: 'SERVICE', subjectId: 'svc-1', riskType: 'BR-001', currentSeverity: 'HIGH', firstDetectedAt: clock.now(), lastDetectedAt: clock.now() })
    expect(event.activeRiskCycleId).toBe(cycle.riskCycleId)
    expect(event.riskCycleIds).toEqual([cycle.riskCycleId])
    expect(cycle).toMatchObject({ status: 'TRIGGERED', score: 80, severity: 'HIGH', closureSource: null, reopenSource: null, previousCycleId: null, consecutiveNoHitWindows: 0, requiredNoHitWindows: 2, snapshotId: 'snap-1' })
    expect(result.history).toMatchObject({ fromStatus: null, toStatus: 'TRIGGERED', trigger: 'DETECTED_ABNORMAL', operator: 'SYSTEM', occurredAt: clock.now() })
    expect(result.history.ruleRefs).toEqual([{ ruleId: 'rule-1', ruleVersion: '1' }])
    expect(result.history.auditRef).toBe(cycle.auditRef)
    expect(result.evidence).toMatchObject({ riskEventId: event.riskEventId, riskCycleId: cycle.riskCycleId, evidenceType: 'RULE_HIT', version: 1 })
    expect(await persistence.listRiskCycles(event.riskEventId)).toHaveLength(1)
    expect(await persistence.listRiskEventHistory(event.riskEventId)).toHaveLength(1)
    expect(await persistence.listEvidence(event.riskEventId)).toHaveLength(1)
    const audits = await persistence.listAuditRecords('risk.evaluation')
    expect(audits).toHaveLength(1)
    expect(audits[0]).toMatchObject({ actorType: 'SYSTEM', resultStatus: 'SUCCESS' })
  })

  it('creates nothing for NO_HIT or INSUFFICIENT_DATA without an existing risk event', async () => {
    for (const evaluationStatus of ['NO_HIT', 'INSUFFICIENT_DATA'] as const) {
      const { service, persistence } = await setup()
      const result = await service.applyEvaluation(evaluation({ evaluationStatus }))
      expect(result).toMatchObject({ kind: 'NO_RISK_EVENT', riskEvent: null, riskCycle: null, transition: null, history: null, evidence: null })
      expect(await persistence.findRiskEventByScope('SERVICE', 'svc-1', 'BR-001')).toBeNull()
      expect(persistence.state.cycles.size).toBe(0)
      expect(persistence.state.history).toHaveLength(0)
      expect(persistence.state.evidence).toHaveLength(0)
    }
  })

  it('moves NORMAL to TRIGGERED, TRIGGERED to ONGOING, and keeps ONGOING on further HITs', async () => {
    const { service, clock } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const firstCycleId = created.riskCycle.riskCycleId
    await service.closeRiskCycle({ riskCycleId: firstCycleId, operator: 'admin', reason: 'close for observation' })
    const observed = await service.observeRiskEvent({ riskEventId: eventId, initialStatus: 'NORMAL', operator: 'admin', reason: 'observation' })
    expect(observed.riskCycle.status).toBe('NORMAL')
    const hit = await service.applyEvaluation(evaluation())
    expect(hit.transition).toMatchObject({ fromStatus: 'NORMAL', toStatus: 'TRIGGERED', trigger: 'DETECTED_ABNORMAL' })
    expect(hit.history).toMatchObject({ fromStatus: 'NORMAL', toStatus: 'TRIGGERED', trigger: 'DETECTED_ABNORMAL', operator: 'SYSTEM' })
    const ongoing = await service.applyEvaluation(evaluation())
    expect(ongoing.riskCycle).toMatchObject({ status: 'ONGOING', score: 80, severity: 'HIGH' })
    expect(ongoing.transition).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'ONGOING', trigger: 'CONTINUED_HIT' })
    const again = await service.applyEvaluation(evaluation({ score: 55, severity: 'MEDIUM', matchedRules: [{ ruleId: 'rule-1', ruleVersion: '1', score: 55, severity: 'MEDIUM' }] }))
    expect(again.riskCycle).toMatchObject({ status: 'ONGOING', score: 55, severity: 'MEDIUM', consecutiveNoHitWindows: 0 })
    expect(again.transition).toBeNull()
    expect(again.history).toBeNull()
    expect(again.evidence).not.toBeNull()
    expect(again.riskEvent?.currentSeverity).toBe('MEDIUM')
    expect(again.riskEvent?.lastDetectedAt).toBe(clock.now())
  })

  it('rejects a HIT evaluation without matched rules', async () => {
    const { service, persistence } = await setup()
    await expectRiskError(
      service.applyEvaluation(evaluation({ matchedRules: [] })),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    expect(await persistence.listAllRiskEvents()).toHaveLength(0)
  })

  it('recovers after two consecutive NO_HIT windows with NORMAL data quality', async () => {
    const { service, persistence, clock } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const first = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(first.riskCycle).toMatchObject({ status: 'TRIGGERED', consecutiveNoHitWindows: 1 })
    expect(first.transition).toBeNull()
    expect(first.history).toBeNull()
    expect(first.evidence).toBeNull()
    const second = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(second.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY', consecutiveNoHitWindows: 2, closedAt: clock.now() })
    expect(second.transition).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'RECOVERED', trigger: 'RECOVERY_CONDITIONS_MET', closureSource: 'AUTO_RECOVERY' })
    expect(second.history).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'RECOVERED', trigger: 'RECOVERY_CONDITIONS_MET' })
    expect(second.riskEvent).toMatchObject({ activeRiskCycleId: null, currentSeverity: null })
    expect(await persistence.listEvidence(eventId)).toHaveLength(1)
    expect(await persistence.listRiskCycles(eventId)).toHaveLength(1)
  })

  it('resets the recovery streak on a low-score HIT', async () => {
    const { service } = await setup()
    await service.applyEvaluation(evaluation())
    const first = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(first.riskCycle?.consecutiveNoHitWindows).toBe(1)
    const lowHit = await service.applyEvaluation(evaluation({ score: 5, severity: 'LOW', matchedRules: [{ ruleId: 'rule-1', ruleVersion: '1', score: 5, severity: 'LOW' }] }))
    expect(lowHit.riskCycle).toMatchObject({ status: 'ONGOING', consecutiveNoHitWindows: 0, score: 5, severity: 'LOW' })
    expect(lowHit.transition).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'ONGOING', trigger: 'CONTINUED_HIT' })
    const second = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(second.riskCycle).toMatchObject({ status: 'ONGOING', consecutiveNoHitWindows: 1 })
    const third = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(third.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY' })
  })

  it('does not count INSUFFICIENT_DATA and enters UNKNOWN without triggering recovery', async () => {
    const { service } = await setup()
    await service.applyEvaluation(evaluation())
    await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    const unknown = await service.applyEvaluation(evaluation({ evaluationStatus: 'INSUFFICIENT_DATA', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(unknown.riskCycle).toMatchObject({ status: 'UNKNOWN', consecutiveNoHitWindows: 1 })
    expect(unknown.transition).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'UNKNOWN', trigger: 'INSUFFICIENT_DATA', closureSource: null })
    const stays = await service.applyEvaluation(evaluation({ evaluationStatus: 'INSUFFICIENT_DATA', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(stays.riskCycle?.status).toBe('UNKNOWN')
    expect(stays.transition).toBeNull()
    expect(stays.riskCycle?.consecutiveNoHitWindows).toBe(1)
    const recovered = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(recovered.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY' })
    expect(recovered.transition).toMatchObject({ fromStatus: 'UNKNOWN', toStatus: 'RECOVERED', trigger: 'DATA_QUALITY_RECOVERED_RECOVERED', closureSource: 'AUTO_RECOVERY' })
  })

  it('keeps UNKNOWN until enough NO_HIT windows accumulate and exits UNKNOWN on HIT', async () => {
    const { service } = await setup()
    await service.applyEvaluation(evaluation())
    await service.applyEvaluation(evaluation({ evaluationStatus: 'INSUFFICIENT_DATA', score: 0, severity: 'INFO', matchedRules: [] }))
    const first = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(first.riskCycle).toMatchObject({ status: 'UNKNOWN', consecutiveNoHitWindows: 1 })
    expect(first.transition).toBeNull()
    const hit = await service.applyEvaluation(evaluation({ score: 70, severity: 'HIGH' }))
    expect(hit.riskCycle).toMatchObject({ status: 'TRIGGERED', score: 70, severity: 'HIGH', consecutiveNoHitWindows: 0 })
    expect(hit.transition).toMatchObject({ fromStatus: 'UNKNOWN', toStatus: 'TRIGGERED', trigger: 'DATA_QUALITY_RECOVERED_TRIGGERED', closureSource: null })
    expect(hit.history).toMatchObject({ fromStatus: 'UNKNOWN', toStatus: 'TRIGGERED', trigger: 'DATA_QUALITY_RECOVERED_TRIGGERED' })
    expect(hit.evidence).not.toBeNull()
  })

  it('does not recover an UNKNOWN cycle on NO_HIT with non-NORMAL data quality when the streak already met the threshold', async () => {
    for (const initialStatus of ['NORMAL', 'PENDING'] as const) {
      const { service } = await setup()
      const created = await service.applyEvaluation(evaluation())
      if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
      await service.closeRiskCycle({ riskCycleId: created.riskCycle.riskCycleId, operator: 'admin', reason: 'close' })
      const observed = await service.observeRiskEvent({ riskEventId: created.riskEvent.riskEventId, initialStatus, operator: 'admin', reason: 'observe' })
      await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
      const capped = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
      expect(capped.riskCycle).toMatchObject({ status: initialStatus, consecutiveNoHitWindows: 2 })
      await service.markUnknown({ riskCycleId: observed.riskCycle.riskCycleId, operator: 'admin', reason: 'quality drop' })
      const stale = await service.applyEvaluation(evaluation({
        evaluationStatus: 'NO_HIT',
        dataQuality: { status: 'STALE', missingFields: [], reasons: ['stale'], sampledAt: '2026-01-01T00:00:00.000Z' },
        score: 0,
        severity: 'INFO',
        matchedRules: [],
      }))
      expect(stale.riskCycle).toMatchObject({ status: 'UNKNOWN', consecutiveNoHitWindows: 2 })
      expect(stale.transition).toBeNull()
      expect(stale.history).toBeNull()
      const recovered = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
      expect(recovered.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY' })
      expect(recovered.transition).toMatchObject({ fromStatus: 'UNKNOWN', toStatus: 'RECOVERED', trigger: 'DATA_QUALITY_RECOVERED_RECOVERED' })
    }
  })

  it('does not count NO_HIT windows with non-NORMAL data quality', async () => {
    const { service } = await setup()
    await service.applyEvaluation(evaluation())
    const stale = await service.applyEvaluation(evaluation({
      evaluationStatus: 'NO_HIT',
      dataQuality: { status: 'STALE', missingFields: [], reasons: ['stale'], sampledAt: '2026-01-01T00:00:00.000Z' },
      score: 0,
      severity: 'INFO',
      matchedRules: [],
    }))
    expect(stale.riskCycle).toMatchObject({ status: 'TRIGGERED', consecutiveNoHitWindows: 0 })
    const normal = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(normal.riskCycle?.consecutiveNoHitWindows).toBe(1)
    const staleAgain = await service.applyEvaluation(evaluation({
      evaluationStatus: 'NO_HIT',
      dataQuality: { status: 'STALE', missingFields: [], reasons: ['stale'], sampledAt: '2026-01-01T00:00:00.000Z' },
      score: 0,
      severity: 'INFO',
      matchedRules: [],
    }))
    expect(staleAgain.riskCycle).toMatchObject({ status: 'TRIGGERED', consecutiveNoHitWindows: 1 })
  })

  it('uses requiredNoHitWindows from configuration', async () => {
    const { service } = await setup(3)
    const created = await service.applyEvaluation(evaluation())
    expect(created.riskCycle?.requiredNoHitWindows).toBe(3)
    await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    const second = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(second.riskCycle).toMatchObject({ status: 'TRIGGERED', consecutiveNoHitWindows: 2 })
    const third = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(third.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY', consecutiveNoHitWindows: 3 })
  })

  it('rejects evaluation inputs carrying a target status or entity relationship', async () => {
    const { service, persistence } = await setup()
    await expectRiskError(service.applyEvaluation({ ...evaluation(), targetStatus: 'RECOVERED' }), 'RISK_MONITOR_RISK_INPUT_INVALID')
    await expectRiskError(service.applyEvaluation({ ...evaluation(), previousCycleId: 'rc_x' }), 'RISK_MONITOR_RISK_INPUT_INVALID')
    expect(persistence.state.events.size).toBe(0)
    expect(persistence.state.cycles.size).toBe(0)
    expect(persistence.state.audits).toHaveLength(0)
  })

  it('replays an identical evaluation without duplicating facts', async () => {
    const { service, persistence } = await setup()
    const input = evaluation()
    const first = await service.applyEvaluation(input)
    const second = await service.applyEvaluation(input)
    expect(first.replayed).toBe(false)
    expect(second.replayed).toBe(true)
    expect(second.riskEvent?.riskEventId).toBe(first.riskEvent?.riskEventId)
    expect(second.riskCycle?.riskCycleId).toBe(first.riskCycle?.riskCycleId)
    expect(second.riskEvent).toEqual(persistence.state.events.get(first.riskEvent?.riskEventId ?? ''))
    expect(second.riskCycle).toEqual(persistence.state.cycles.get(first.riskCycle?.riskCycleId ?? ''))
    expect(second.transition).toBeNull()
    expect(second.history).toBeNull()
    expect(second.evidence).toBeNull()
    expect(persistence.state.events.size).toBe(1)
    expect(persistence.state.cycles.size).toBe(1)
    expect(persistence.state.history).toHaveLength(1)
    expect(persistence.state.evidence).toHaveLength(1)
    expect(await persistence.listAuditRecords('risk.evaluation')).toHaveLength(1)
    expect(await persistence.replayJournal()).toHaveLength(1)
  })

  it('returns no phantom transition, history, or evidence on a replayed HIT transition', async () => {
    const { service, persistence } = await setup()
    await service.applyEvaluation(evaluation())
    const hit = evaluation({ evaluationStatus: 'HIT', score: 82, severity: 'HIGH' })
    const first = await service.applyEvaluation(hit)
    expect(first.replayed).toBe(false)
    expect(first.transition).not.toBeNull()
    expect(first.history).not.toBeNull()
    expect(first.evidence).not.toBeNull()
    const second = await service.applyEvaluation(hit)
    expect(second.replayed).toBe(true)
    expect(second.transition).toBeNull()
    expect(second.history).toBeNull()
    expect(second.evidence).toBeNull()
    expect(second.riskEvent).toEqual(persistence.state.events.get(first.riskEvent?.riskEventId ?? ''))
    expect(second.riskCycle).toEqual(persistence.state.cycles.get(first.riskCycle?.riskCycleId ?? ''))
    expect(persistence.state.transitions).toHaveLength(1)
    expect(persistence.state.history).toHaveLength(2)
    expect(persistence.state.evidence).toHaveLength(2)
  })

  it('rejects a second active cycle for the same risk event', async () => {
    const { service, coordinator } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const duplicateCycle = { ...created.riskCycle, riskCycleId: 'rc_extra', auditRef: 'audit-extra' }
    await expect(coordinator.commitRiskAggregate({
      riskEvent: { ...created.riskEvent, activeRiskCycleId: 'rc_extra', riskCycleIds: [...created.riskEvent.riskCycleIds, 'rc_extra'] },
      riskCycle: duplicateCycle,
      journal: { actor: 'test', at: '2026-01-01T00:00:00.000Z' },
    })).rejects.toMatchObject({ code: 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS' })
  })
})

describe('RiskLifecycleService manual operations', () => {
  it('closes only the active cycle manually and does not let NO_HIT overwrite the close', async () => {
    const { service, persistence, clock, audit } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    const closed = await service.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'manual close' })
    expect(closed.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE', closedAt: clock.now() })
    expect(closed.riskEvent).toMatchObject({ activeRiskCycleId: null, currentSeverity: null })
    expect(closed.transition).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'RECOVERED', trigger: 'MANUAL_CLOSE', closureSource: 'MANUAL_CLOSE' })
    expect(closed.history).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'RECOVERED', trigger: 'MANUAL_CLOSE', operator: 'admin' })
    expect(closed.history.auditRef).toBe(closed.auditRef)
    expect(await persistence.listEvidence(eventId)).toHaveLength(1)
    const noHit = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(noHit.kind).toBe('NO_RISK_EVENT')
    expect(await persistence.listRiskCycles(eventId)).toHaveLength(1)
    const reread = await persistence.getRiskCycle(cycleId)
    expect(reread).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    expect(audit.records.filter(record => record.action === 'risk.cycle.close')).toHaveLength(0)
    expect(await persistence.listAuditRecords('risk.cycle.close')).toHaveLength(1)
    await expectRiskError(service.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'again' }), 'RISK_MONITOR_ILLEGAL_TRANSITION')
    const rejected = audit.records.filter(record => record.action === 'risk.cycle.close')
    expect(rejected).toHaveLength(1)
    expect(rejected[0]).toMatchObject({ actorType: 'ADMIN', actorId: 'admin', resultStatus: 'REJECTED' })
  })

  it('reuses the risk event and creates a new cycle on automatic detection after recovery', async () => {
    const { service, persistence } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const firstCycleId = created.riskCycle.riskCycleId
    await service.closeRiskCycle({ riskCycleId: firstCycleId, operator: 'admin', reason: 'manual close' })
    const reopened = await service.applyEvaluation(evaluation({ score: 90, severity: 'CRITICAL' }))
    if (reopened.riskEvent === null || reopened.riskCycle === null) throw new Error('expected aggregate')
    expect(reopened.kind).toBe('CREATED')
    expect(reopened.riskEvent.riskEventId).toBe(eventId)
    expect(reopened.riskCycle.riskCycleId).not.toBe(firstCycleId)
    expect(reopened.riskCycle).toMatchObject({ status: 'TRIGGERED', previousCycleId: firstCycleId, reopenSource: 'AUTO_DETECTION', score: 90, severity: 'CRITICAL' })
    expect(reopened.riskEvent.riskCycleIds).toEqual([firstCycleId, reopened.riskCycle.riskCycleId])
    expect(reopened.riskEvent.activeRiskCycleId).toBe(reopened.riskCycle.riskCycleId)
    expect(reopened.transition).toMatchObject({ fromStatus: 'RECOVERED', toStatus: 'TRIGGERED', trigger: 'ABNORMAL_AGAIN', reopenSource: 'AUTO_DETECTION' })
    expect(reopened.history).toMatchObject({ fromStatus: 'RECOVERED', toStatus: 'TRIGGERED', trigger: 'ABNORMAL_AGAIN', operator: 'SYSTEM' })
    const original = await persistence.getRiskCycle(firstCycleId)
    expect(original).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    expect(await persistence.listRiskCycles(eventId)).toHaveLength(2)
  })

  it('reopens a recovered event with a new cycle and rejects a second active cycle', async () => {
    const { service, persistence, audit } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const firstCycleId = created.riskCycle.riskCycleId
    await service.closeRiskCycle({ riskCycleId: firstCycleId, operator: 'admin', reason: 'close' })
    const reopened = await service.reopenRiskCycle({ riskEventId: eventId, operator: 'admin', reason: 'reopen' })
    expect(reopened.riskCycle).toMatchObject({ status: 'TRIGGERED', previousCycleId: firstCycleId, reopenSource: 'MANUAL_REOPEN', score: null, severity: null })
    expect(reopened.transition).toMatchObject({ fromStatus: 'RECOVERED', toStatus: 'TRIGGERED', trigger: 'MANUAL_REOPEN', reopenSource: 'MANUAL_REOPEN' })
    expect(reopened.history).toMatchObject({ fromStatus: 'RECOVERED', toStatus: 'TRIGGERED', trigger: 'MANUAL_REOPEN', operator: 'admin' })
    expect(reopened.riskEvent.activeRiskCycleId).toBe(reopened.riskCycle.riskCycleId)
    expect(await persistence.getRiskCycle(firstCycleId)).toMatchObject({ status: 'RECOVERED' })
    await expectRiskError(service.reopenRiskCycle({ riskEventId: eventId, operator: 'admin', reason: 'again' }), 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS')
    await expectRiskError(service.observeRiskEvent({ riskEventId: eventId, initialStatus: 'PENDING', operator: 'admin', reason: 'observe' }), 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS')
    const rejected = audit.records.filter(record => record.action === 'risk.cycle.reopen' && record.resultStatus === 'REJECTED')
    expect(rejected).toHaveLength(1)
  })

  it('creates observation cycles in PENDING or NORMAL without creating a risk event', async () => {
    const { service, persistence } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const firstCycleId = created.riskCycle.riskCycleId
    await service.closeRiskCycle({ riskCycleId: firstCycleId, operator: 'admin', reason: 'close' })
    const observed = await service.observeRiskEvent({ riskEventId: eventId, initialStatus: 'NORMAL', operator: 'admin', reason: 'observation' })
    expect(observed.riskCycle).toMatchObject({ status: 'NORMAL', previousCycleId: firstCycleId, reopenSource: null, closureSource: null, score: null, severity: null })
    expect(observed.transition).toBeNull()
    expect(observed.history).toMatchObject({ fromStatus: null, toStatus: 'NORMAL', trigger: 'MANUAL_OBSERVE', operator: 'admin' })
    expect(observed.riskEvent.riskCycleIds).toEqual([firstCycleId, observed.riskCycle.riskCycleId])
    expect(persistence.state.events.size).toBe(1)
    await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    const capped = await service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(capped.riskCycle).toMatchObject({ status: 'NORMAL', consecutiveNoHitWindows: 2 })
    expect(capped.transition).toBeNull()
    const hit = await service.applyEvaluation(evaluation())
    expect(hit.riskCycle?.status).toBe('TRIGGERED')
    expect(hit.transition).toMatchObject({ fromStatus: 'NORMAL', toStatus: 'TRIGGERED', trigger: 'DETECTED_ABNORMAL' })
  })

  it('keeps a PENDING observation cycle on automatic HIT and confirms it manually', async () => {
    const { service } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    await service.closeRiskCycle({ riskCycleId: created.riskCycle.riskCycleId, operator: 'admin', reason: 'close' })
    const observed = await service.observeRiskEvent({ riskEventId: eventId, initialStatus: 'PENDING', operator: 'admin', reason: 'observe pending' })
    const hit = await service.applyEvaluation(evaluation({ score: 60, severity: 'MEDIUM' }))
    expect(hit.riskCycle).toMatchObject({ status: 'PENDING', score: 60, severity: 'MEDIUM', consecutiveNoHitWindows: 0 })
    expect(hit.transition).toBeNull()
    const confirmed = await service.confirmPendingAbnormal({ riskCycleId: observed.riskCycle.riskCycleId, operator: 'admin', reason: 'confirmed' })
    expect(confirmed.riskCycle.status).toBe('TRIGGERED')
    expect(confirmed.transition).toMatchObject({ fromStatus: 'PENDING', toStatus: 'TRIGGERED', trigger: 'MANUAL_CONFIRM_ABNORMAL' })
    expect(confirmed.history).toMatchObject({ fromStatus: 'PENDING', toStatus: 'TRIGGERED', trigger: 'MANUAL_CONFIRM_ABNORMAL', operator: 'admin' })
    await expectRiskError(service.confirmPendingAbnormal({ riskCycleId: observed.riskCycle.riskCycleId, operator: 'admin', reason: 'again' }), 'RISK_MONITOR_ILLEGAL_TRANSITION')
  })

  it('resolves an UNKNOWN cycle to TRIGGERED, ONGOING, or RECOVERED without changing score or evidence', async () => {
    const { service, persistence, clock } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    await service.applyEvaluation(evaluation({ evaluationStatus: 'INSUFFICIENT_DATA', score: 0, severity: 'INFO', matchedRules: [] }))
    const toTriggered = await service.resolveUnknown({ riskCycleId: cycleId, resolution: 'TRIGGERED', basis: 'manual verification', operator: 'admin', reason: 'data restored' })
    expect(toTriggered.riskCycle).toMatchObject({ status: 'TRIGGERED', score: 80, severity: 'HIGH', closureSource: null })
    expect(toTriggered.transition).toMatchObject({ fromStatus: 'UNKNOWN', toStatus: 'TRIGGERED', trigger: 'UNKNOWN_RESOLVE_TRIGGERED', closureSource: null })
    await service.markUnknown({ riskCycleId: cycleId, operator: 'admin', reason: 'mark unknown' })
    const toOngoing = await service.resolveUnknown({ riskCycleId: cycleId, resolution: 'ONGOING', basis: 'manual verification', operator: 'admin', reason: 'still ongoing' })
    expect(toOngoing.riskCycle).toMatchObject({ status: 'ONGOING', score: 80, severity: 'HIGH' })
    expect(toOngoing.transition).toMatchObject({ fromStatus: 'UNKNOWN', toStatus: 'ONGOING', trigger: 'UNKNOWN_RESOLVE_ONGOING', closureSource: null })
    await service.markUnknown({ riskCycleId: cycleId, operator: 'admin', reason: 'mark unknown again' })
    const toRecovered = await service.resolveUnknown({ riskCycleId: cycleId, resolution: 'RECOVERED', basis: 'manual verification', operator: 'admin', reason: 'recovered' })
    expect(toRecovered.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'UNKNOWN_RESOLVE', closedAt: clock.now(), score: 80, severity: 'HIGH' })
    expect(toRecovered.transition).toMatchObject({ fromStatus: 'UNKNOWN', toStatus: 'RECOVERED', trigger: 'UNKNOWN_RESOLVE_RECOVERED', closureSource: 'UNKNOWN_RESOLVE' })
    expect(toRecovered.riskEvent).toMatchObject({ activeRiskCycleId: null, currentSeverity: null })
    expect(await persistence.listEvidence(eventId)).toHaveLength(1)
    await expectRiskError(service.resolveUnknown({ riskCycleId: cycleId, resolution: 'TRIGGERED', basis: 'x', operator: 'admin', reason: 'x' }), 'RISK_MONITOR_ILLEGAL_TRANSITION')
    expect(await persistence.getRiskCycle(cycleId)).toMatchObject({ status: 'RECOVERED', closureSource: 'UNKNOWN_RESOLVE', score: 80 })
  })

  it('marks an active cycle UNKNOWN manually and rejects marking a closed cycle', async () => {
    const { service, persistence } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const cycleId = created.riskCycle.riskCycleId
    const marked = await service.markUnknown({ riskCycleId: cycleId, operator: 'admin', reason: 'quality drop' })
    expect(marked.riskCycle.status).toBe('UNKNOWN')
    expect(marked.transition).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'UNKNOWN', trigger: 'MANUAL_MARK_UNKNOWN', closureSource: null })
    expect(marked.history).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'UNKNOWN', trigger: 'MANUAL_MARK_UNKNOWN', operator: 'admin' })
    await expectRiskError(service.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'close unknown' }), 'RISK_MONITOR_ILLEGAL_TRANSITION')
    expect(await persistence.getRiskCycle(cycleId)).toMatchObject({ status: 'UNKNOWN' })
  })

  it('enforces expectedVersion against the risk event journal and reports version conflicts', async () => {
    const { service, persistence, audit } = await setup()
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    await expectRiskError(service.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'close', expectedVersion: 0 }), 'RISK_MONITOR_VERSION_CONFLICT')
    expect(await persistence.getRiskCycle(cycleId)).toMatchObject({ status: 'TRIGGERED' })
    const rejected = audit.records.filter(record => record.action === 'risk.cycle.close' && record.resultStatus === 'REJECTED')
    expect(rejected).toHaveLength(1)
    const closed = await service.closeRiskCycle({ riskCycleId: cycleId, operator: 'admin', reason: 'close', expectedVersion: 1 })
    expect(closed.riskCycle.status).toBe('RECOVERED')
    await expectRiskError(service.reopenRiskCycle({ riskEventId: eventId, operator: 'admin', reason: 'reopen', expectedVersion: 1 }), 'RISK_MONITOR_VERSION_CONFLICT')
    const reopened = await service.reopenRiskCycle({ riskEventId: eventId, operator: 'admin', reason: 'reopen', expectedVersion: 2 })
    expect(reopened.riskCycle.status).toBe('TRIGGERED')
    expect(await persistence.replayJournal()).toHaveLength(3)
  })

  it('reports missing risk events and cycles with structured errors and rejected audits', async () => {
    const { service, audit } = await setup()
    await expectRiskError(service.closeRiskCycle({ riskCycleId: 'rc_missing', operator: 'admin', reason: 'x' }), 'RISK_MONITOR_RISK_CYCLE_NOT_FOUND')
    await expectRiskError(service.reopenRiskCycle({ riskEventId: 're_missing', operator: 'admin', reason: 'x' }), 'RISK_MONITOR_RISK_EVENT_NOT_FOUND')
    await expectRiskError(service.closeRiskCycle({ riskCycleId: 'rc_missing', operator: '', reason: 'x' }), 'RISK_MONITOR_RISK_INPUT_INVALID')
    const rejected = audit.records.filter(record => record.resultStatus === 'REJECTED')
    expect(rejected).toHaveLength(3)
    expect(rejected.every(record => record.actorType === 'ADMIN')).toBe(true)
  })
})
