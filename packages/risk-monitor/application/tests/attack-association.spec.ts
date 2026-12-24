import { describe, expect, it } from 'vitest'
import {
  AttackEventService,
  ConfigService,
  InMemoryConfigStore,
  PersistenceTransactionCoordinator,
  RISK_AGGREGATE_JOURNAL_ACTION,
  RiskLifecycleService,
  RiskMonitorRiskError,
  type ConfigBinding,
  type RiskLifecycleConfigPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { AttackAssociationConfig, BusinessConfig, RiskEvaluationInput } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryRiskPersistence } from './support/memory-persistence.ts'

const ASSOCIATION: AttackAssociationConfig = {
  attackType: 'BRUTE_FORCE',
  basis: 'shared-source-ip',
  confidence: 0.8,
  window: '5m',
}

class MutableClock {
  value = '2026-01-01T00:00:00.000Z'
  now(): string {
    return this.value
  }
}

interface SetupOptions {
  readonly requiredNoHitWindows?: number
  readonly attackAssociation?: AttackAssociationConfig
  readonly withAttackEvents?: boolean
}

async function setup(options: SetupOptions = {}) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const persistence = new MemoryRiskPersistence()
  const requiredNoHitWindows = options.requiredNoHitWindows ?? 2
  const base = makeTestBusinessConfig()
  let businessConfig: BusinessConfig = {
    ...base,
    risk: { requiredNoHitWindows, dataQualityRequired: 'NORMAL' },
    ...(options.attackAssociation === undefined ? {} : { attackAssociation: options.attackAssociation }),
  }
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
  let binding: ConfigBinding = { snapshot, config: businessConfig }
  const config: RiskLifecycleConfigPort = {
    resolveBinding: async () => binding,
    bindNewWork: async () => binding,
  }
  const coordinator = new PersistenceTransactionCoordinator(persistence)
  const attackEvents = new AttackEventService({ persistence: coordinator, clock, idGenerator, audit, logger })
  const service = new RiskLifecycleService({
    persistence: coordinator,
    clock,
    idGenerator,
    audit,
    config,
    logger,
    ...(options.withAttackEvents === false ? {} : { attackEvents }),
  })
  const setAttackAssociation = (value: AttackAssociationConfig | undefined): void => {
    const next: BusinessConfig = { ...base, risk: { requiredNoHitWindows, dataQualityRequired: 'NORMAL' } }
    businessConfig = value === undefined ? next : { ...next, attackAssociation: value }
    binding = { snapshot, config: businessConfig }
  }
  return { service, persistence, audit, clock, idGenerator, coordinator, attackEvents, setAttackAssociation }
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

function noHit(overrides: Record<string, unknown> = {}): RiskEvaluationInput {
  return evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [], ...overrides })
}

async function expectRiskError(promise: Promise<unknown>, code: string): Promise<RiskMonitorRiskError> {
  const error = await promise.then(() => null, (reason: unknown) => reason)
  expect(error).toBeInstanceOf(RiskMonitorRiskError)
  if (!(error instanceof RiskMonitorRiskError)) throw new Error('expected RiskMonitorRiskError')
  expect(error.riskCode).toBe(code)
  return error
}

describe('AttackEvent automatic association', () => {
  it('creates an AttackEvent and AUTO link on a configured rule hit with the risk aggregate commit', async () => {
    const { service, persistence, clock } = await setup({ attackAssociation: ASSOCIATION })
    const result = await service.applyEvaluation(evaluation())
    if (result.riskEvent === null || result.riskCycle === null || result.evidence === null) throw new Error('expected aggregate')
    const events = await persistence.listAttackEventsByType('BRUTE_FORCE')
    expect(events).toHaveLength(1)
    const attackEvent = events[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    expect(attackEvent).toMatchObject({
      attackType: 'BRUTE_FORCE',
      riskEventIds: [result.riskEvent.riskEventId],
      firstSeenAt: clock.now(),
      lastSeenAt: clock.now(),
      severity: 'HIGH',
      status: 'ACTIVE',
      evidenceRefs: [result.evidence.evidenceId],
      closedAt: null,
      configSnapshotId: 'cfg-1',
    })
    const links = await persistence.listAttackEventLinks(attackEvent.attackEventId)
    expect(links).toHaveLength(1)
    const link = links[0]
    if (link === undefined) throw new Error('expected link')
    expect(link).toMatchObject({
      attackEventId: attackEvent.attackEventId,
      riskEventId: result.riskEvent.riskEventId,
      basis: 'shared-source-ip',
      confidence: 0.8,
      validFrom: clock.now(),
      validTo: null,
      source: 'AUTO',
      invalidated: false,
    })
    const associationAudits = await persistence.listAuditRecords('attack.association')
    expect(associationAudits).toHaveLength(1)
    expect(associationAudits[0]).toMatchObject({ actorType: 'SYSTEM', actorId: 'risk-monitor-evaluator', resultStatus: 'SUCCESS' })
    const journalAudits = await persistence.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)
    expect(journalAudits).toHaveLength(1)
    expect(journalAudits[0]?.afterState).toMatchObject({
      aggregate: {
        riskEventId: result.riskEvent.riskEventId,
        attackEventIds: [attackEvent.attackEventId],
        attackEventLinkIds: [link.linkId],
      },
    })
    expect(await persistence.getRiskEvent(result.riskEvent.riskEventId)).toEqual(result.riskEvent)
    expect(await persistence.getRiskCycle(result.riskCycle.riskCycleId)).toEqual(result.riskCycle)
  })

  it('reuses the open AttackEvent within the window, links multiple risk events, and takes the maximum severity', async () => {
    const { service, persistence } = await setup({ attackAssociation: ASSOCIATION })
    const first = await service.applyEvaluation(evaluation({ subjectId: 'svc-1', severity: 'HIGH', score: 80 }))
    const second = await service.applyEvaluation(evaluation({
      subjectId: 'svc-2',
      severity: 'CRITICAL',
      score: 95,
      matchedRules: [{ ruleId: 'rule-2', ruleVersion: '1', score: 95, severity: 'CRITICAL' }],
    }))
    if (first.riskEvent === null || second.riskEvent === null) throw new Error('expected risk events')
    const events = await persistence.listAttackEventsByType('BRUTE_FORCE')
    expect(events).toHaveLength(1)
    const attackEvent = events[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    expect(attackEvent.riskEventIds).toEqual([first.riskEvent.riskEventId, second.riskEvent.riskEventId])
    expect(attackEvent).toMatchObject({ severity: 'CRITICAL', status: 'ACTIVE' })
    const links = await persistence.listAttackEventLinks(attackEvent.attackEventId)
    expect(links.map(link => link.riskEventId)).toEqual([first.riskEvent.riskEventId, second.riskEvent.riskEventId])
    expect(links.every(link => link.source === 'AUTO')).toBe(true)
    expect(await persistence.listAuditRecords('attack.association')).toHaveLength(2)
    const third = await service.applyEvaluation(evaluation({ subjectId: 'svc-1', severity: 'HIGH', score: 80 }))
    expect(third.kind).toBe('UPDATED')
    expect(await persistence.listAttackEventLinks(attackEvent.attackEventId)).toHaveLength(2)
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      riskEventIds: [first.riskEvent.riskEventId, second.riskEvent.riskEventId],
      severity: 'CRITICAL',
      status: 'ACTIVE',
    })
    expect(await persistence.listAttackEventsByType('BRUTE_FORCE')).toHaveLength(1)
  })

  it('creates a new AttackEvent when the association window has elapsed', async () => {
    const { service, persistence, clock } = await setup({ attackAssociation: ASSOCIATION })
    await service.applyEvaluation(evaluation({ subjectId: 'svc-1' }))
    clock.value = '2026-01-01T00:06:00.000Z'
    await service.applyEvaluation(evaluation({ subjectId: 'svc-2' }))
    const events = await persistence.listAttackEventsByType('BRUTE_FORCE')
    expect(events).toHaveLength(2)
    expect(events.map(event => event.riskEventIds.length)).toEqual([1, 1])
    expect(events.map(event => event.lastSeenAt)).toEqual(['2026-01-01T00:00:00.000Z', '2026-01-01T00:06:00.000Z'])
  })

  it('replays an identical evaluation without duplicating the attack event or link', async () => {
    const { service, persistence } = await setup({ attackAssociation: ASSOCIATION })
    const input = evaluation()
    const first = await service.applyEvaluation(input)
    const second = await service.applyEvaluation(input)
    expect(first.replayed).toBe(false)
    expect(second.replayed).toBe(true)
    const events = await persistence.listAttackEventsByType('BRUTE_FORCE')
    expect(events).toHaveLength(1)
    const attackEvent = events[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    expect(await persistence.listAttackEventLinks(attackEvent.attackEventId)).toHaveLength(1)
    expect(await persistence.listAuditRecords('attack.association')).toHaveLength(1)
  })
})

describe('AttackEvent status derivation', () => {
  it('keeps ACTIVE until all linked cycles recover, then derives RESOLVED with the latest closed time', async () => {
    const { service, persistence, clock } = await setup({ requiredNoHitWindows: 1, attackAssociation: ASSOCIATION })
    const first = await service.applyEvaluation(evaluation({ subjectId: 'svc-1', severity: 'HIGH' }))
    const second = await service.applyEvaluation(evaluation({
      subjectId: 'svc-2',
      severity: 'MEDIUM',
      score: 60,
      matchedRules: [{ ruleId: 'rule-2', ruleVersion: '1', score: 60, severity: 'MEDIUM' }],
    }))
    if (first.riskEvent === null || second.riskEvent === null) throw new Error('expected risk events')
    const attackEvent = (await persistence.listAttackEventsByType('BRUTE_FORCE'))[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    clock.value = '2026-01-01T00:01:00.000Z'
    await service.applyEvaluation(noHit({ subjectId: 'svc-1' }))
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      status: 'ACTIVE',
      severity: 'MEDIUM',
      closedAt: null,
    })
    clock.value = '2026-01-01T00:02:00.000Z'
    const recovered = await service.applyEvaluation(noHit({ subjectId: 'svc-2' }))
    expect(recovered.riskCycle?.status).toBe('RECOVERED')
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      status: 'RESOLVED',
      severity: null,
      closedAt: '2026-01-01T00:02:00.000Z',
      riskEventIds: [first.riskEvent.riskEventId, second.riskEvent.riskEventId],
    })
    const derivationAudits = await persistence.listAuditRecords('attack.derivation')
    expect(derivationAudits.some(record => record.afterState !== null
      && JSON.stringify(record.afterState).includes('"status":"RESOLVED"'))).toBe(true)
    clock.value = '2026-01-01T00:03:00.000Z'
    await service.applyEvaluation(evaluation({ subjectId: 'svc-1', severity: 'HIGH' }))
    const events = await persistence.listAttackEventsByType('BRUTE_FORCE')
    expect(events).toHaveLength(1)
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      status: 'ACTIVE',
      severity: 'HIGH',
      riskEventIds: [first.riskEvent.riskEventId, second.riskEvent.riskEventId],
      firstSeenAt: '2026-01-01T00:00:00.000Z',
      lastSeenAt: '2026-01-01T00:03:00.000Z',
      closedAt: null,
    })
  })

  it('derives state after a manual risk-cycle close without transitioning the AttackEvent independently', async () => {
    const { service, persistence, clock } = await setup({ attackAssociation: ASSOCIATION })
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const attackEvent = (await persistence.listAttackEventsByType('BRUTE_FORCE'))[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    expect(attackEvent.status).toBe('ACTIVE')
    clock.value = '2026-01-01T00:02:00.000Z'
    const closed = await service.closeRiskCycle({
      riskCycleId: created.riskCycle.riskCycleId,
      operator: 'admin-1',
      reason: 'verified',
    })
    expect(closed.riskCycle.status).toBe('RECOVERED')
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      status: 'RESOLVED',
      severity: null,
      closedAt: '2026-01-01T00:02:00.000Z',
      riskEventIds: [created.riskEvent.riskEventId],
    })
    expect(await persistence.getRiskEvent(created.riskEvent.riskEventId)).toMatchObject({
      activeRiskCycleId: null,
      currentSeverity: null,
    })
    const derivationAudits = await persistence.listAuditRecords('attack.derivation')
    expect(derivationAudits).toHaveLength(1)
    expect(derivationAudits[0]).toMatchObject({ actorType: 'SYSTEM', actorId: 'risk-monitor-evaluator', resultStatus: 'SUCCESS' })
  })

  it('derives UNKNOWN when the linked risk cycle has insufficient data', async () => {
    const { service, persistence } = await setup({ attackAssociation: ASSOCIATION })
    await service.applyEvaluation(evaluation())
    const attackEvent = (await persistence.listAttackEventsByType('BRUTE_FORCE'))[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    expect(attackEvent.status).toBe('ACTIVE')
    const unknown = await service.applyEvaluation(evaluation({
      evaluationStatus: 'INSUFFICIENT_DATA',
      score: 0,
      severity: 'INFO',
      matchedRules: [],
    }))
    expect(unknown.riskCycle?.status).toBe('UNKNOWN')
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      status: 'UNKNOWN',
      closedAt: null,
      riskEventIds: [attackEvent.riskEventIds[0]],
    })
  })

  it('does not create an automatic association for NO_HIT and derives recovery only for linked events', async () => {
    const { service, persistence } = await setup({ requiredNoHitWindows: 1, attackAssociation: ASSOCIATION })
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null) throw new Error('expected risk event')
    const noEvent = await service.applyEvaluation(noHit({ subjectId: 'svc-2' }))
    expect(noEvent.kind).toBe('NO_RISK_EVENT')
    expect(await persistence.listAttackEventsByType('BRUTE_FORCE')).toHaveLength(1)
    expect(await persistence.listAuditRecords('attack.association')).toHaveLength(1)
    const recovered = await service.applyEvaluation(noHit({ subjectId: 'svc-1' }))
    expect(recovered.riskCycle?.status).toBe('RECOVERED')
    const events = await persistence.listAttackEventsByType('BRUTE_FORCE')
    expect(events).toHaveLength(1)
    expect(events[0]).toMatchObject({ status: 'RESOLVED', riskEventIds: [created.riskEvent.riskEventId] })
    expect(await persistence.listAuditRecords('attack.association')).toHaveLength(1)
    expect(await persistence.listAuditRecords('attack.derivation')).toHaveLength(1)
  })
})

describe('AttackEvent manual links and invalidation', () => {
  it('marks manual links MANUAL, audits them, and keeps them when automatic association runs again', async () => {
    const { service, persistence, clock, attackEvents, audit, setAttackAssociation } = await setup({
      attackAssociation: ASSOCIATION,
    })
    const first = await service.applyEvaluation(evaluation({ subjectId: 'svc-1', severity: 'HIGH' }))
    if (first.riskEvent === null) throw new Error('expected risk event')
    const attackEvent = (await persistence.listAttackEventsByType('BRUTE_FORCE'))[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    setAttackAssociation(undefined)
    const second = await service.applyEvaluation(evaluation({
      subjectId: 'svc-2',
      severity: 'CRITICAL',
      score: 95,
      matchedRules: [{ ruleId: 'rule-2', ruleVersion: '1', score: 95, severity: 'CRITICAL' }],
    }))
    if (second.riskEvent === null) throw new Error('expected risk event')
    expect(await persistence.listAttackEventsByType('BRUTE_FORCE')).toHaveLength(1)
    expect(await persistence.listAttackEventLinks(attackEvent.attackEventId)).toHaveLength(1)
    clock.value = '2026-01-01T00:01:00.000Z'
    const manual = await attackEvents.linkRiskEvent({
      attackEventId: attackEvent.attackEventId,
      riskEventId: second.riskEvent.riskEventId,
      basis: 'analyst-confirmed-shared-ip',
      confidence: 0.9,
      operator: 'admin-1',
      reason: 'shared source',
    })
    expect(manual.link).toMatchObject({
      attackEventId: attackEvent.attackEventId,
      riskEventId: second.riskEvent.riskEventId,
      basis: 'analyst-confirmed-shared-ip',
      confidence: 0.9,
      validFrom: '2026-01-01T00:01:00.000Z',
      validTo: null,
      source: 'MANUAL',
      invalidated: false,
    })
    expect(manual.attackEvent).toMatchObject({
      riskEventIds: [first.riskEvent.riskEventId, second.riskEvent.riskEventId],
      severity: 'CRITICAL',
      status: 'ACTIVE',
      lastSeenAt: '2026-01-01T00:01:00.000Z',
    })
    const manualAudits = await persistence.listAuditRecords('attack.link')
    expect(manualAudits).toHaveLength(1)
    expect(manualAudits[0]).toMatchObject({
      actorType: 'ADMIN',
      actorId: 'admin-1',
      resultStatus: 'SUCCESS',
      auditId: manual.auditRef,
    })
    setAttackAssociation(ASSOCIATION)
    clock.value = '2026-01-01T00:02:00.000Z'
    const hitAgain = await service.applyEvaluation(evaluation({
      subjectId: 'svc-2',
      severity: 'CRITICAL',
      score: 95,
      matchedRules: [{ ruleId: 'rule-2', ruleVersion: '1', score: 95, severity: 'CRITICAL' }],
    }))
    expect(hitAgain.kind).toBe('UPDATED')
    expect(await persistence.listAttackEventsByType('BRUTE_FORCE')).toHaveLength(1)
    const links = await persistence.listAttackEventLinks(attackEvent.attackEventId)
    expect(links).toHaveLength(2)
    const secondRiskEvent = second.riskEvent
    const manualLinks = links.filter(link => link.riskEventId === secondRiskEvent.riskEventId)
    expect(manualLinks).toHaveLength(1)
    expect(manualLinks[0]).toMatchObject({ source: 'MANUAL', basis: 'analyst-confirmed-shared-ip', invalidated: false })
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      riskEventIds: [first.riskEvent.riskEventId, second.riskEvent.riskEventId],
      severity: 'CRITICAL',
      status: 'ACTIVE',
    })
    await expectRiskError(attackEvents.linkRiskEvent({
      attackEventId: attackEvent.attackEventId,
      riskEventId: second.riskEvent.riskEventId,
      basis: 'duplicate',
      confidence: 0.5,
      operator: 'admin-1',
      reason: 'duplicate manual link',
    }), 'RISK_MONITOR_ATTACK_LINK_EXISTS')
    await expectRiskError(attackEvents.linkRiskEvent({
      attackEventId: 'ae_missing',
      riskEventId: first.riskEvent.riskEventId,
      basis: 'missing event',
      confidence: 0.5,
      operator: 'admin-1',
      reason: 'missing event',
    }), 'RISK_MONITOR_ATTACK_EVENT_NOT_FOUND')
    await expectRiskError(attackEvents.linkRiskEvent({
      attackEventId: attackEvent.attackEventId,
      riskEventId: 're_missing',
      basis: 'missing risk event',
      confidence: 0.5,
      operator: 'admin-1',
      reason: 'missing risk event',
    }), 'RISK_MONITOR_RISK_EVENT_NOT_FOUND')
    await expectRiskError(attackEvents.linkRiskEvent({
      attackEventId: attackEvent.attackEventId,
      riskEventId: second.riskEvent.riskEventId,
      basis: '',
      confidence: 2,
      operator: 'admin-1',
      reason: '',
    }), 'RISK_MONITOR_RISK_INPUT_INVALID')
    const rejected = audit.records.filter(record => record.action === 'attack.link' && record.resultStatus === 'REJECTED')
    expect(rejected).toHaveLength(4)
  })

  it('invalidates links, recomputes state from remaining active links, and leaves risk aggregates unchanged', async () => {
    const { service, persistence, clock, attackEvents, audit } = await setup({ attackAssociation: ASSOCIATION })
    const first = await service.applyEvaluation(evaluation({ subjectId: 'svc-1', severity: 'HIGH' }))
    const second = await service.applyEvaluation(evaluation({
      subjectId: 'svc-2',
      severity: 'LOW',
      score: 20,
      matchedRules: [{ ruleId: 'rule-2', ruleVersion: '1', score: 20, severity: 'LOW' }],
    }))
    if (first.riskEvent === null || first.riskCycle === null || second.riskEvent === null) {
      throw new Error('expected risk aggregates')
    }
    const attackEvent = (await persistence.listAttackEventsByType('BRUTE_FORCE'))[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    const links = await persistence.listAttackEventLinks(attackEvent.attackEventId)
    const highLink = links.find(link => link.riskEventId === first.riskEvent?.riskEventId)
    const lowLink = links.find(link => link.riskEventId === second.riskEvent?.riskEventId)
    if (highLink === undefined || lowLink === undefined) throw new Error('expected links')
    clock.value = '2026-01-01T00:03:00.000Z'
    const invalidated = await attackEvents.invalidateLink({
      linkId: highLink.linkId,
      operator: 'admin-1',
      reason: 'false positive',
    })
    expect(invalidated.link).toMatchObject({
      linkId: highLink.linkId,
      invalidated: true,
      validTo: '2026-01-01T00:03:00.000Z',
      updatedAt: '2026-01-01T00:03:00.000Z',
    })
    expect(invalidated.attackEvent).toMatchObject({
      riskEventIds: [lowLink.riskEventId],
      severity: 'LOW',
      status: 'ACTIVE',
      closedAt: null,
    })
    expect(await persistence.getAttackEventLink(highLink.linkId)).toMatchObject({
      invalidated: true,
      validTo: '2026-01-01T00:03:00.000Z',
    })
    expect(await persistence.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      riskEventIds: [lowLink.riskEventId],
      severity: 'LOW',
    })
    const invalidationAudits = await persistence.listAuditRecords('attack.link.invalidate')
    expect(invalidationAudits).toHaveLength(1)
    expect(invalidationAudits[0]).toMatchObject({
      actorType: 'ADMIN',
      actorId: 'admin-1',
      resultStatus: 'SUCCESS',
      auditId: invalidated.auditRef,
    })
    expect(await persistence.getRiskEvent(first.riskEvent.riskEventId)).toEqual(first.riskEvent)
    expect(await persistence.getRiskCycle(first.riskCycle.riskCycleId)).toEqual(first.riskCycle)
    const empty = await attackEvents.invalidateLink({
      linkId: lowLink.linkId,
      operator: 'admin-1',
      reason: 'retracted',
    })
    expect(empty.attackEvent).toMatchObject({
      riskEventIds: [],
      severity: null,
      status: 'UNKNOWN',
      closedAt: null,
    })
    await expectRiskError(attackEvents.invalidateLink({
      linkId: highLink.linkId,
      operator: 'admin-1',
      reason: 'again',
    }), 'RISK_MONITOR_ATTACK_LINK_STATE_INVALID')
    await expectRiskError(attackEvents.invalidateLink({
      linkId: 'ael_missing',
      operator: 'admin-1',
      reason: 'missing',
    }), 'RISK_MONITOR_ATTACK_LINK_NOT_FOUND')
    await expectRiskError(attackEvents.invalidateLink({
      linkId: highLink.linkId,
      operator: 'admin-1',
      reason: '',
    }), 'RISK_MONITOR_RISK_INPUT_INVALID')
    const rejected = audit.records.filter(
      record => record.action === 'attack.link.invalidate' && record.resultStatus === 'REJECTED',
    )
    expect(rejected).toHaveLength(3)
  })
})

describe('AttackEvent failure isolation', () => {
  it('fails loud and rolls back when association is configured without an AttackEventService', async () => {
    const { service, persistence } = await setup({ attackAssociation: ASSOCIATION, withAttackEvents: false })
    await expectRiskError(service.applyEvaluation(evaluation()), 'RISK_MONITOR_ATTACK_ASSOCIATION_UNAVAILABLE')
    expect(persistence.state.events.size).toBe(0)
    expect(persistence.state.cycles.size).toBe(0)
    expect(persistence.state.attackEvents.size).toBe(0)
    expect(persistence.state.attackLinks.size).toBe(0)
  })

  it('does not create attack events when no association is configured', async () => {
    const { service, persistence } = await setup()
    const result = await service.applyEvaluation(evaluation())
    expect(result.kind).toBe('CREATED')
    expect(await persistence.listAttackEventsByType('BRUTE_FORCE')).toHaveLength(0)
    expect(persistence.state.attackLinks.size).toBe(0)
  })
})
