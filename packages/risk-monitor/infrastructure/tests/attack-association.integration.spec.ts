import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { AttackAssociationConfig, BusinessConfig, RiskEvaluationInput } from '@deepseek-ai/dsh-risk-monitor-contracts'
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
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

class MutableClock {
  value = '2026-01-01T00:00:00.000Z'
  now(): string {
    return this.value
  }
}

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

const ASSOCIATION: AttackAssociationConfig = {
  attackType: 'BRUTE_FORCE',
  basis: 'shared-source-ip',
  confidence: 0.8,
  window: '5m',
}

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-l2-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, clock: MutableClock): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, () => clock.now())
  adapters.push(adapter)
  return adapter
}

function businessConfig(requiredNoHitWindows = 2): BusinessConfig {
  const base = makeTestBusinessConfig()
  return {
    ...base,
    risk: { requiredNoHitWindows, dataQualityRequired: 'NORMAL' },
    attackAssociation: ASSOCIATION,
  }
}

async function setup(sqlitePath: string, requiredNoHitWindows = 2) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const adapter = createAdapter(sqlitePath, clock)
  await adapter.openAndMigrate()
  const config = businessConfig(requiredNoHitWindows)
  const configService = new ConfigService({
    loader: { loadAndValidate: async () => config },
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
  const binding: ConfigBinding = { snapshot, config }
  const configPort: RiskLifecycleConfigPort = {
    resolveBinding: async () => binding,
    bindNewWork: async () => binding,
  }
  const coordinator = new PersistenceTransactionCoordinator(adapter)
  const attackEvents = new AttackEventService({ persistence: coordinator, clock, idGenerator, audit, logger })
  const service = new RiskLifecycleService({
    persistence: coordinator,
    clock,
    idGenerator,
    audit,
    config: configPort,
    logger,
    attackEvents,
  })
  return { adapter, service, attackEvents, coordinator, audit, clock, idGenerator }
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

function count(db: DatabaseSync, table: string): number {
  const row = db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get()
  return Number((row as { count?: number } | undefined)?.count ?? 0)
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) {
    await adapter.close()
  }
  for (const dir of dirs.splice(0)) {
    await rm(dir, { recursive: true, force: true })
  }
})

describe('risk-monitor L2 attack association integration', () => {
  it('persists AttackEvent and AttackEventLink atomically with the risk aggregate and audit records', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service } = await setup(sqlitePath)
    const result = await service.applyEvaluation(evaluation())
    if (result.riskEvent === null || result.riskCycle === null) throw new Error('expected aggregate')
    const events = await adapter.listAttackEventsByType('BRUTE_FORCE')
    expect(events).toHaveLength(1)
    const attackEvent = events[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    expect(attackEvent).toMatchObject({
      attackType: 'BRUTE_FORCE',
      riskEventIds: [result.riskEvent.riskEventId],
      firstSeenAt: '2026-01-01T00:00:00.000Z',
      lastSeenAt: '2026-01-01T00:00:00.000Z',
      severity: 'HIGH',
      status: 'ACTIVE',
      closedAt: null,
    })
    const links = await adapter.listAttackEventLinks(attackEvent.attackEventId)
    expect(links).toHaveLength(1)
    expect(links[0]).toMatchObject({
      attackEventId: attackEvent.attackEventId,
      riskEventId: result.riskEvent.riskEventId,
      basis: 'shared-source-ip',
      confidence: 0.8,
      validFrom: '2026-01-01T00:00:00.000Z',
      validTo: null,
      source: 'AUTO',
      invalidated: false,
    })
    const associationAudits = await adapter.listAuditRecords('attack.association')
    expect(associationAudits).toHaveLength(1)
    expect(associationAudits[0]).toMatchObject({
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-evaluator',
      resultStatus: 'SUCCESS',
    })
    const journalAudits = await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)
    expect(journalAudits).toHaveLength(1)
    const journalAfter = journalAudits[0]?.afterState as {
      aggregate?: { riskEventId?: string; attackEventIds?: string[]; attackEventLinkIds?: string[] }
    } | undefined
    expect(journalAfter?.aggregate).toMatchObject({
      riskEventId: result.riskEvent.riskEventId,
      attackEventIds: [attackEvent.attackEventId],
      attackEventLinkIds: [links[0]?.linkId],
    })
    expect(await adapter.getAttackEvent(attackEvent.attackEventId)).toEqual(attackEvent)
    expect(await adapter.getRiskEvent(result.riskEvent.riskEventId)).toMatchObject({
      riskEventId: result.riskEvent.riskEventId,
      activeRiskCycleId: result.riskCycle.riskCycleId,
      currentSeverity: 'HIGH',
    })
    expect(await adapter.getRiskCycle(result.riskCycle.riskCycleId)).toMatchObject({
      riskCycleId: result.riskCycle.riskCycleId,
      riskEventId: result.riskEvent.riskEventId,
      status: 'TRIGGERED',
    })
    const db = new DatabaseSync(sqlitePath, { readOnly: true })
    try {
      expect(count(db, 'attack_event')).toBe(1)
      expect(count(db, 'attack_event_link')).toBe(1)
      expect(count(db, 'risk_event')).toBe(1)
      expect(count(db, 'risk_cycle')).toBe(1)
      const auditRow = db.prepare("SELECT COUNT(*) AS count FROM audit_log WHERE action IN ('attack.association', ?)").get(RISK_AGGREGATE_JOURNAL_ACTION)
      expect(Number((auditRow as { count?: number } | undefined)?.count ?? 0)).toBe(2)
    } finally {
      db.close()
    }
  })

  it('rolls back the risk aggregate and attack association together when the link insert fails', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service } = await setup(sqlitePath)
    const setupDb = new DatabaseSync(sqlitePath)
    try {
      setupDb.exec([
        'CREATE TRIGGER fail_attack_link BEFORE INSERT ON attack_event_link',
        'BEGIN',
        "  SELECT RAISE(ABORT, 'attack link insert blocked');",
        'END',
      ].join('\n'))
    } finally {
      setupDb.close()
    }
    await expect(service.applyEvaluation(evaluation())).rejects.toThrow('attack link insert blocked')
    const afterFailure = new DatabaseSync(sqlitePath, { readOnly: true })
    try {
      for (const table of ['risk_event', 'risk_cycle', 'evidence', 'risk_event_history', 'attack_event', 'attack_event_link', 'audit_log']) {
        expect(count(afterFailure, table)).toBe(0)
      }
    } finally {
      afterFailure.close()
    }
    const retryDb = new DatabaseSync(sqlitePath)
    try {
      retryDb.exec('DROP TRIGGER fail_attack_link')
    } finally {
      retryDb.close()
    }
    const retried = await service.applyEvaluation(evaluation())
    expect(retried.kind).toBe('CREATED')
    expect(await adapter.listAttackEventsByType('BRUTE_FORCE')).toHaveLength(1)
    expect(await adapter.listAuditRecords('attack.association')).toHaveLength(1)
  })

  it('persists manual links and invalidations, derives state on risk close and reopen, and survives a reopen', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service, attackEvents, clock, audit } = await setup(sqlitePath, 1)
    const first = await service.applyEvaluation(evaluation({ subjectId: 'svc-1', severity: 'HIGH' }))
    if (first.riskEvent === null || first.riskCycle === null) throw new Error('expected aggregate')
    const attackEvent = (await adapter.listAttackEventsByType('BRUTE_FORCE'))[0]
    if (attackEvent === undefined) throw new Error('expected attack event')
    const autoLink = (await adapter.listAttackEventLinks(attackEvent.attackEventId))[0]
    if (autoLink === undefined) throw new Error('expected automatic link')
    clock.value = '2026-01-01T00:01:00.000Z'
    const manual = await attackEvents.linkRiskEvent({
      attackEventId: attackEvent.attackEventId,
      riskEventId: first.riskEvent.riskEventId,
      basis: 'analyst-confirmed-shared-ip',
      confidence: 0.9,
      operator: 'admin-1',
      reason: 'confirmed shared source',
    })
    expect(manual.link).toMatchObject({ source: 'MANUAL', invalidated: false })
    expect(await adapter.listAttackEventLinks(attackEvent.attackEventId)).toHaveLength(2)
    await expect(attackEvents.linkRiskEvent({
      attackEventId: attackEvent.attackEventId,
      riskEventId: first.riskEvent.riskEventId,
      basis: 'duplicate',
      confidence: 0.5,
      operator: 'admin-1',
      reason: 'duplicate manual link',
    })).rejects.toBeInstanceOf(RiskMonitorRiskError)
    expect(audit.records.filter(record => record.action === 'attack.link' && record.resultStatus === 'REJECTED')).toHaveLength(1)
    clock.value = '2026-01-01T00:02:00.000Z'
    const invalidated = await attackEvents.invalidateLink({
      linkId: autoLink.linkId,
      operator: 'admin-1',
      reason: 'auto link superseded by manual confirmation',
    })
    expect(invalidated.link).toMatchObject({ invalidated: true, validTo: '2026-01-01T00:02:00.000Z' })
    expect(invalidated.attackEvent).toMatchObject({
      riskEventIds: [first.riskEvent.riskEventId],
      severity: 'HIGH',
      status: 'ACTIVE',
    })
    clock.value = '2026-01-01T00:03:00.000Z'
    await service.closeRiskCycle({
      riskCycleId: first.riskCycle.riskCycleId,
      operator: 'admin-1',
      reason: 'verified recovered',
    })
    expect(await adapter.getAttackEvent(attackEvent.attackEventId)).toMatchObject({
      status: 'RESOLVED',
      severity: null,
      closedAt: '2026-01-01T00:03:00.000Z',
    })
    expect(await adapter.listAuditRecords('attack.link')).toHaveLength(1)
    expect(await adapter.listAuditRecords('attack.link.invalidate')).toHaveLength(1)
    expect(await adapter.listAuditRecords('attack.derivation')).toHaveLength(1)
    await adapter.close()
    const reopenedClock = new MutableClock()
    reopenedClock.value = '2026-01-01T00:04:00.000Z'
    const reopened = createAdapter(sqlitePath, reopenedClock)
    await reopened.openAndMigrate()
    const reopenedEvent = await reopened.getAttackEvent(attackEvent.attackEventId)
    expect(reopenedEvent).toMatchObject({ status: 'RESOLVED', severity: null, closedAt: '2026-01-01T00:03:00.000Z' })
    const reopenedLinks = await reopened.listAttackEventLinks(attackEvent.attackEventId)
    expect(reopenedLinks).toHaveLength(2)
    expect(reopenedLinks.find(link => link.linkId === autoLink.linkId)).toMatchObject({
      invalidated: true,
      validTo: '2026-01-01T00:02:00.000Z',
    })
    expect(reopenedLinks.find(link => link.linkId === manual.link.linkId)).toMatchObject({
      source: 'MANUAL',
      invalidated: false,
    })
    expect(await reopened.listAuditRecords('attack.association')).toHaveLength(1)
    expect(await reopened.listAuditRecords('attack.derivation')).toHaveLength(1)
  })
})
