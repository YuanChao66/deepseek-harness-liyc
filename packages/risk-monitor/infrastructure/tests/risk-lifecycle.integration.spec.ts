import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  SCHEMA_V1_DDL,
  type BusinessConfig,
  type RiskEvaluationInput,
  type RiskEventHistory,
  type SchemaMigration,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  ConfigService,
  InMemoryConfigStore,
  PersistenceTransactionCoordinator,
  RISK_AGGREGATE_JOURNAL_ACTION,
  RiskLifecycleService,
  RiskMonitorRiskError,
  type ConfigBinding,
  type RiskAggregateCommit,
  type RiskLifecycleConfigPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqlitePersistenceAdapter,
  type SqlitePersistenceOptions,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import {
  T0,
  makeEvidence,
  makeRiskCycle,
  makeRiskEvent,
  makeTransition,
} from './persistence-fixtures.ts'

class MutableClock {
  value = '2026-01-01T00:00:00.000Z'
  now(): string {
    return this.value
  }
}

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-l1-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, clock: MutableClock, options?: SqlitePersistenceOptions): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, () => clock.now(), options)
  adapters.push(adapter)
  return adapter
}

function riskConfig(requiredNoHitWindows = 2): BusinessConfig {
  const base = makeTestBusinessConfig()
  return { ...base, risk: { requiredNoHitWindows, dataQualityRequired: 'NORMAL' } }
}

async function setup(sqlitePath: string, requiredNoHitWindows = 2) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const adapter = createAdapter(sqlitePath, clock)
  await adapter.openAndMigrate()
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
  const coordinator = new PersistenceTransactionCoordinator(adapter)
  const service = new RiskLifecycleService({ persistence: coordinator, clock, idGenerator, audit, config, logger })
  return { adapter, service, coordinator, audit, clock, idGenerator }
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

function count(db: DatabaseSync, table: string): number {
  const row = db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get()
  return (row as { count?: number } | undefined)?.count ?? 0
}

function makeHistory(overrides: Partial<RiskEventHistory> = {}): RiskEventHistory {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-ref-1',
    historyId: 'history-1',
    riskEventId: 'risk-event-1',
    riskCycleId: 'risk-cycle-1',
    fromStatus: null,
    toStatus: 'TRIGGERED',
    trigger: 'DETECTED_ABNORMAL',
    ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
    operator: 'SYSTEM',
    occurredAt: T0,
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

describe('risk-monitor L1 lifecycle integration', () => {
  it('persists evaluation facts as RiskEvent, RiskCycle, RiskEventHistory, and Evidence rows', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service, clock } = await setup(sqlitePath)
    const result = await service.applyEvaluation(evaluation())
    if (result.riskEvent === null || result.riskCycle === null) throw new Error('expected aggregate')
    const event = await adapter.getRiskEvent(result.riskEvent.riskEventId)
    const cycle = await adapter.getRiskCycle(result.riskCycle.riskCycleId)
    expect(event).toMatchObject({ subjectType: 'SERVICE', subjectId: 'svc-1', riskType: 'BR-001', currentSeverity: 'HIGH', activeRiskCycleId: cycle?.riskCycleId })
    expect(cycle).toMatchObject({ status: 'TRIGGERED', score: 80, severity: 'HIGH', requiredNoHitWindows: 2, snapshotId: 'snap-1', closedAt: null })
    const cycles = await adapter.listRiskCycles(event?.riskEventId ?? '')
    expect(cycles).toHaveLength(1)
    const history = await adapter.listRiskEventHistory(event?.riskEventId ?? '')
    expect(history).toHaveLength(1)
    expect(history[0]).toMatchObject({ fromStatus: null, toStatus: 'TRIGGERED', trigger: 'DETECTED_ABNORMAL', operator: 'SYSTEM', occurredAt: clock.now() })
    expect(history[0]?.ruleRefs).toEqual([{ ruleId: 'rule-1', ruleVersion: '1' }])
    const evidence = await adapter.listEvidence(event?.riskEventId ?? '')
    expect(evidence).toHaveLength(1)
    expect(evidence[0]).toMatchObject({ riskCycleId: cycle?.riskCycleId, evidenceType: 'RULE_HIT', version: 1 })
    expect(await adapter.findRiskEventByScope('SERVICE', 'svc-1', 'BR-001')).toMatchObject({ riskEventId: event?.riskEventId })
    const db = new DatabaseSync(sqlitePath, { readOnly: true })
    try {
      expect(count(db, 'risk_event')).toBe(1)
      expect(count(db, 'risk_cycle')).toBe(1)
      expect(count(db, 'risk_event_history')).toBe(1)
      expect(count(db, 'evidence')).toBe(1)
    } finally {
      db.close()
    }
  })

  it('commits state, history, and evidence in one transaction and rolls back on injected failure', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, coordinator } = await setup(sqlitePath)
    const commit: RiskAggregateCommit = {
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      transitions: [makeTransition()],
      evidence: [makeEvidence()],
      history: [makeHistory()],
      journal: { actor: 'system', at: T0 },
    }
    await expect(adapter.runWriteTransaction(async (tx) => {
      await coordinator.commitRiskAggregate(commit, tx)
      throw new Error('injected failure after aggregate write')
    })).rejects.toThrow('injected failure after aggregate write')
    const db = new DatabaseSync(sqlitePath, { readOnly: true })
    try {
      expect(count(db, 'risk_event')).toBe(0)
      expect(count(db, 'risk_cycle')).toBe(0)
      expect(count(db, 'risk_cycle_transition')).toBe(0)
      expect(count(db, 'risk_event_history')).toBe(0)
      expect(count(db, 'evidence')).toBe(0)
      expect(count(db, 'audit_log')).toBe(0)
    } finally {
      db.close()
    }
    const committed = await coordinator.commitRiskAggregate(commit)
    expect(committed.replayed).toBe(false)
    const journals = await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)
    expect(journals).toHaveLength(1)
    const afterState = journals[0]?.afterState as {
      aggregate?: { evidenceIds?: string[]; historyIds?: string[]; riskEventId?: string; riskCycleId?: string }
    } | undefined
    expect(afterState?.aggregate).toMatchObject({
      riskEventId: 'risk-event-1',
      riskCycleId: 'risk-cycle-1',
      evidenceIds: ['evidence-1@1'],
      historyIds: ['history-1'],
    })
    expect(await adapter.listRiskEventHistory('risk-event-1')).toHaveLength(1)
    expect(await adapter.listEvidence('risk-event-1')).toHaveLength(1)
  })

  it('keeps evidence and history across manual close and reopen and writes audit records', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service, audit } = await setup(sqlitePath)
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const firstCycleId = created.riskCycle.riskCycleId
    const closed = await service.closeRiskCycle({ riskCycleId: firstCycleId, operator: 'admin', reason: 'manual close' })
    expect(closed.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    expect(await adapter.listEvidence(eventId)).toHaveLength(1)
    expect(await adapter.getRiskEvent(eventId)).toMatchObject({ activeRiskCycleId: null, currentSeverity: null })
    const reopened = await service.reopenRiskCycle({ riskEventId: eventId, operator: 'admin', reason: 'manual reopen' })
    expect(reopened.riskCycle).toMatchObject({ status: 'TRIGGERED', previousCycleId: firstCycleId, reopenSource: 'MANUAL_REOPEN' })
    expect(await adapter.getRiskCycle(firstCycleId)).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    expect(await adapter.listEvidence(eventId)).toHaveLength(1)
    expect(await adapter.listRiskCycles(eventId)).toHaveLength(2)
    const history = await adapter.listRiskEventHistory(eventId)
    expect(history).toHaveLength(3)
    expect(history.map(entry => entry.trigger)).toEqual(['DETECTED_ABNORMAL', 'MANUAL_CLOSE', 'MANUAL_REOPEN'])
    const closeAudits = await adapter.listAuditRecords('risk.cycle.close')
    expect(closeAudits).toHaveLength(1)
    expect(closeAudits[0]).toMatchObject({ actorType: 'ADMIN', actorId: 'admin', resultStatus: 'SUCCESS' })
    const reopenAudits = await adapter.listAuditRecords('risk.cycle.reopen')
    expect(reopenAudits).toHaveLength(1)
    expect(reopenAudits[0]).toMatchObject({ actorType: 'ADMIN', actorId: 'admin', resultStatus: 'SUCCESS' })
    await expect(service.closeRiskCycle({ riskCycleId: firstCycleId, operator: 'admin', reason: 'close old cycle' })).rejects.toBeInstanceOf(RiskMonitorRiskError)
    const rejected = audit.records.filter(record => record.action === 'risk.cycle.close' && record.resultStatus === 'REJECTED')
    expect(rejected).toHaveLength(1)
  })

  it('recovers the same state after closing and reopening the SQLite database', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service, clock } = await setup(sqlitePath)
    const created = await service.applyEvaluation(evaluation())
    if (created.riskEvent === null || created.riskCycle === null) throw new Error('expected aggregate')
    const eventId = created.riskEvent.riskEventId
    const cycleId = created.riskCycle.riskCycleId
    await service.applyEvaluation(noHit())
    const recovered = await service.applyEvaluation(noHit())
    expect(recovered.riskCycle).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY' })
    await adapter.close()
    const reopenedClock = new MutableClock()
    const reopened = createAdapter(sqlitePath, reopenedClock)
    await reopened.openAndMigrate()
    expect(await reopened.getRiskEvent(eventId)).toMatchObject({ activeRiskCycleId: null, currentSeverity: null })
    expect(await reopened.getRiskCycle(cycleId)).toMatchObject({ status: 'RECOVERED', closureSource: 'AUTO_RECOVERY', consecutiveNoHitWindows: 2 })
    const history = await reopened.listRiskEventHistory(eventId)
    expect(history.map(entry => entry.toStatus)).toEqual(['TRIGGERED', 'RECOVERED'])
    expect(await reopened.listEvidence(eventId)).toHaveLength(1)
    expect(clock.now()).toBe(reopenedClock.now())
  })

  it('migrates an existing v1 database to the current schema and serves lifecycle writes', async () => {
    const sqlitePath = await tempDbPath()
    const clock = new MutableClock()
    const v1Migrations: readonly SchemaMigration[] = [{ version: 1, name: 'initial', ddl: SCHEMA_V1_DDL }]
    const v1Adapter = createAdapter(sqlitePath, clock, { migrations: v1Migrations })
    await v1Adapter.openAndMigrate()
    const legacyCommit: RiskAggregateCommit = {
      riskEvent: makeRiskEvent({ subjectType: 'SERVICE', subjectId: 'svc-1' }),
      riskCycle: makeRiskCycle(),
      transitions: [makeTransition()],
      evidence: [makeEvidence()],
      journal: { actor: 'system', at: T0 },
    }
    await new PersistenceTransactionCoordinator(v1Adapter).commitRiskAggregate(legacyCommit)
    await v1Adapter.close()
    const { adapter, service } = await setup(sqlitePath)
    const backupPath = adapter.lastBackupPath
    expect(backupPath).not.toBeNull()
    const db = new DatabaseSync(sqlitePath, { readOnly: true })
    try {
      expect(db.prepare('SELECT MAX(version) AS version FROM schema_migration').get()).toMatchObject({ version: 4 })
      expect(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'risk_event_history'").get()).toBeDefined()
      expect(count(db, 'risk_event')).toBe(1)
      expect(count(db, 'evidence')).toBe(1)
    } finally {
      db.close()
    }
    const legacyCycle = await adapter.getRiskCycle('risk-cycle-1')
    expect(legacyCycle).toMatchObject({ status: 'TRIGGERED' })
    const result = await service.applyEvaluation(evaluation())
    expect(result.kind).toBe('UPDATED')
    expect(result.riskCycle).toMatchObject({ riskCycleId: 'risk-cycle-1', status: 'ONGOING' })
    const history = await adapter.listRiskEventHistory('risk-event-1')
    expect(history).toHaveLength(1)
    expect(history[0]).toMatchObject({ riskCycleId: 'risk-cycle-1', fromStatus: 'TRIGGERED', toStatus: 'ONGOING', trigger: 'CONTINUED_HIT' })
  })
})
