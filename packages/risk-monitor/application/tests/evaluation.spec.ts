import { describe, expect, it } from 'vitest'
import {
  canonicalizeJson,
  configSnapshotSchema,
  type AuditRecord,
  type BusinessConfig,
  type ConfigSnapshot,
  type DataQuality,
  type Evaluation,
  type Evidence,
  type InspectionCycle,
  type Metric,
  type Outbox,
  type RiskCycle,
  type RiskEvent,
  type RiskMonitorEvent,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { makeTestBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'
import type { ConfigBinding } from '../src/config-service.ts'
import { InMemoryEvidenceVault } from '../src/evidence.ts'
import {
  EVALUATION_ID_PREFIX,
  RULE_EVALUATION_AUDIT_ACTION,
  EvaluationService,
  deriveEvaluationId,
  type EvaluationCommitPort,
  type EvaluationConfigPort,
  type EvaluationPersistencePort,
  type EvaluationWriteTransaction,
} from '../src/evaluation.ts'
import type { RiskAggregateCommit, RiskCycleTransitionRecord } from '../src/persistence.ts'
import { computeRuleSetVersion } from '../src/rule-engine.ts'

const T0 = '2026-01-01T00:00:00.000Z'
const T1 = '2026-01-01T01:00:00.000Z'
const T2 = '2026-01-01T02:00:00.000Z'
const T3 = '2026-01-01T03:00:00.000Z'
const WINDOW: Window = { start: T0, end: T1 }
const NEXT_WINDOW: Window = { start: T1, end: T2 }

function quality(status: DataQuality['status'] = 'NORMAL'): DataQuality {
  return {
    status,
    completeness: 1,
    freshness: null,
    parseErrorRate: 0,
    missingFields: [],
    reasons: [],
    sampledAt: T0,
  }
}

function metric(value: number | null, overrides: { window?: Window; metricKey?: string } = {}): Metric {
  const window = overrides.window ?? WINDOW
  const metricKey = overrides.metricKey ?? 'transaction.count'
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-metric',
    metricId: `metric-${metricKey}-${window.start}`,
    metricKey,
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
    calculationId: `calc-${metricKey}-${window.start}`,
    calculationVersion: '1',
    dataQuality: quality(),
    computedAt: window.end,
    sourceVersions: {},
  }
}

function snapshot(configSnapshotId: string, version: number): ConfigSnapshot {
  return configSnapshotSchema.parse({
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: `audit-snapshot-${version}`,
    configSnapshotId,
    version,
    dshConfigHash: 'a'.repeat(64),
    businessConfigHash: 'b'.repeat(64),
    scheduleSnapshotHash: 'c'.repeat(64),
    credentialRefs: [],
    loadedAt: T0,
    effectiveAt: T0,
    status: 'ACTIVE',
    validatedAt: T0,
    validationErrors: [],
    rolledBackFrom: null,
  })
}

function binding(config: BusinessConfig, configSnapshotId: string, version: number): ConfigBinding {
  return { snapshot: snapshot(configSnapshotId, version), config }
}

function inspectionCycle(cycleId: string, snapshotId: string, window: Window): InspectionCycle {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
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

class MemoryStore {
  readonly evaluations = new Map<string, Evaluation>()
  readonly cycles = new Map<string, InspectionCycle>()
  readonly riskEvents = new Map<string, RiskEvent>()
  readonly riskCycles = new Map<string, RiskCycle>()
  readonly transitions = new Map<string, RiskCycleTransitionRecord[]>()
  readonly evidence: Evidence[] = []
  readonly outbox: Outbox[] = []
  readonly audits: AuditRecord[] = []
  metrics: Metric[] = []
  events: RiskMonitorEvent[] = []
}

class MemoryPersistence implements EvaluationPersistencePort, EvaluationCommitPort {
  readonly store = new MemoryStore()

  runWriteTransaction<T>(action: (tx: EvaluationWriteTransaction) => T | Promise<T>): Promise<T> {
    const tx: EvaluationWriteTransaction = {
      putEvaluation: (evaluation) => {
        this.store.evaluations.set(evaluation.evaluationId, evaluation)
      },
      insertAuditRecord: (audit) => {
        this.store.audits.push(audit)
      },
      putInspectionCycle: (cycle) => {
        this.store.cycles.set(cycle.cycleId, cycle)
      },
    }
    return Promise.resolve().then(() => action(tx))
  }

  getEvaluation(evaluationId: string): Promise<Evaluation | null> {
    return Promise.resolve(this.store.evaluations.get(evaluationId) ?? null)
  }

  getInspectionCycle(cycleId: string): Promise<InspectionCycle | null> {
    return Promise.resolve(this.store.cycles.get(cycleId) ?? null)
  }

  getRiskEvent(riskEventId: string): Promise<RiskEvent | null> {
    return Promise.resolve(this.store.riskEvents.get(riskEventId) ?? null)
  }

  listRiskCyclesForSubject(subjectType: string, subjectId: string): Promise<RiskCycle[]> {
    const eventIds = new Set(
      [...this.store.riskEvents.values()]
        .filter(event => event.subjectType === subjectType && event.subjectId === subjectId)
        .map(event => event.riskEventId),
    )
    return Promise.resolve([...this.store.riskCycles.values()].filter(cycle => eventIds.has(cycle.riskEventId)))
  }

  listMetricsInWindowRange(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    range: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Promise<Metric[]> {
    const expected = canonicalizeJson(dimensions)
    return Promise.resolve(
      this.store.metrics.filter(metric =>
        metric.metricKey === metricKey
        && metric.subjectType === subjectType
        && metric.subjectId === subjectId
        && metric.window.start >= range.start
        && metric.window.end <= range.end
        && canonicalizeJson(metric.dimensions) === expected),
    )
  }

  listEventsInWindow(window: Window): Promise<RiskMonitorEvent[]> {
    return Promise.resolve(
      this.store.events.filter(event => event.eventTime >= window.start && event.eventTime < window.end),
    )
  }

  listEvidence(riskEventId: string, riskCycleId?: string): Promise<Evidence[]> {
    return Promise.resolve(
      this.store.evidence.filter(evidence =>
        evidence.riskEventId === riskEventId
        && (riskCycleId === undefined || evidence.riskCycleId === riskCycleId)),
    )
  }

  commitRiskAggregate(commit: RiskAggregateCommit): Promise<{ readonly replayed: boolean }> {
    this.applyCommit(commit)
    return Promise.resolve({ replayed: false })
  }

  commitRiskAggregates(commits: readonly RiskAggregateCommit[]): Promise<{ readonly replayed: boolean }[]> {
    for (const commit of commits) this.applyCommit(commit)
    return Promise.resolve(commits.map(() => ({ replayed: false })))
  }

  private applyCommit(commit: RiskAggregateCommit): void {
    this.store.riskEvents.set(commit.riskEvent.riskEventId, commit.riskEvent)
    this.store.riskCycles.set(commit.riskCycle.riskCycleId, commit.riskCycle)
    for (const transition of commit.transitions ?? []) {
      const existing = this.store.transitions.get(transition.riskCycleId) ?? []
      existing.push(transition)
      this.store.transitions.set(transition.riskCycleId, existing)
    }
    for (const evidence of commit.evidence ?? []) this.store.evidence.push(evidence)
    for (const outbox of commit.outbox ?? []) this.store.outbox.push(outbox)
    for (const audit of commit.auditRecords ?? []) this.store.audits.push(audit)
    if (commit.evaluation !== undefined) this.store.evaluations.set(commit.evaluation.evaluationId, commit.evaluation)
  }
}

interface Harness {
  readonly service: EvaluationService
  readonly persistence: MemoryPersistence
  readonly store: MemoryStore
  readonly active: { binding: ConfigBinding }
  readonly bindings: Map<string, ConfigBinding>
  readonly config: BusinessConfig
}

function createHarness(config: BusinessConfig = makeTestBusinessConfig()): Harness {
  const persistence = new MemoryPersistence()
  const bindings = new Map<string, ConfigBinding>()
  const initial = binding(config, 'snapshot-1', 1)
  bindings.set('snapshot-1', initial)
  const active = { binding: initial }
  const configPort: EvaluationConfigPort = {
    bindNewWork: () => Promise.resolve(active.binding),
    resolveBinding: (configSnapshotId) => {
      const found = bindings.get(configSnapshotId)
      if (found === undefined) throw new Error(`missing snapshot ${configSnapshotId}`)
      return Promise.resolve(found)
    },
  }
  const service = new EvaluationService({
    config: configPort,
    getPersistence: () => persistence,
    clock: { now: () => T1 },
    vault: new InMemoryEvidenceVault('unit-test-secret'),
    pii: { classes: [] },
    coordinator: persistence,
  })
  return { service, persistence, store: persistence.store, active, bindings, config }
}

function request(overrides: { window?: Window; cycleId?: string; metricResultRef?: string } = {}) {
  return {
    ruleProfileId: 'rp-default',
    window: overrides.window ?? WINDOW,
    input: {
      ...(overrides.cycleId === undefined ? {} : { cycleId: overrides.cycleId }),
      metricResultRef: overrides.metricResultRef ?? 'metric-result-1',
    },
  }
}

describe('deriveEvaluationId', () => {
  it('derives a stable prefixed identifier from the idempotency fields', () => {
    const id = deriveEvaluationId({
      ruleSetVersion: 'rules-v1',
      metricResultVersions: { 'metric-1': 'calc-v1' },
      entityScope: { subjectType: 'GLOBAL', subjectIds: ['DEFAULT'] },
      window: WINDOW,
    })
    expect(id.startsWith(EVALUATION_ID_PREFIX)).toBe(true)
    expect(id).toBe(deriveEvaluationId({
      ruleSetVersion: 'rules-v1',
      metricResultVersions: { 'metric-1': 'calc-v1' },
      entityScope: { subjectType: 'GLOBAL', subjectIds: ['DEFAULT'] },
      window: WINDOW,
    }))
    expect(id).not.toBe(deriveEvaluationId({
      ruleSetVersion: 'rules-v2',
      metricResultVersions: { 'metric-1': 'calc-v1' },
      entityScope: { subjectType: 'GLOBAL', subjectIds: ['DEFAULT'] },
      window: WINDOW,
    }))
  })
})

describe('EvaluationService rule hits', () => {
  it('persists the evaluation and commits risk event, cycle, evidence, and audit on HIT', async () => {
    const harness = createHarness()
    harness.store.metrics.push(metric(1500))

    const evaluation = await harness.service.evaluate(request())

    expect(evaluation.evaluationStatus).toBe('HIT')
    expect(evaluation.score).toBe(60)
    expect(evaluation.severity).toBe('HIGH')
    expect(evaluation.ruleSetVersion).toBe(computeRuleSetVersion(harness.config.ruleProfiles[0]!.rules))
    expect(evaluation.configSnapshotId).toBe('snapshot-1')
    expect(evaluation.inputMetricVersions).toEqual({ 'metric-transaction.count-2026-01-01T00:00:00.000Z': '1' })
    expect(evaluation.matchedRules).toHaveLength(1)
    expect(evaluation.matchedRules[0]).toMatchObject({ ruleId: 'rule-high-tx-count', score: 60, severity: 'HIGH' })
    expect(evaluation.riskRefs).toHaveLength(2)
    expect(evaluation.evidenceRefs).toHaveLength(1)

    const event = harness.store.riskEvents.get(evaluation.riskRefs[0] ?? '')
    expect(event).toMatchObject({
      riskType: 'BR-001',
      subjectType: 'GLOBAL',
      subjectId: 'DEFAULT',
      currentSeverity: 'HIGH',
    })
    expect(event?.riskCycleIds).toEqual([evaluation.riskRefs[1]])
    expect(event?.activeRiskCycleId).toBe(evaluation.riskRefs[1])

    const cycle = harness.store.riskCycles.get(evaluation.riskRefs[1] ?? '')
    expect(cycle).toMatchObject({
      riskEventId: evaluation.riskRefs[0],
      status: 'TRIGGERED',
      score: 60,
      severity: 'HIGH',
      consecutiveNoHitWindows: 0,
      requiredNoHitWindows: harness.config.risk.requiredNoHitWindows,
      dataQualityStreak: ['NORMAL'],
      snapshotId: 'snapshot-1',
    })

    expect(harness.store.evidence).toHaveLength(1)
    expect(harness.store.evidence[0]).toMatchObject({
      evidenceId: evaluation.evidenceRefs[0],
      evidenceType: 'RULE_HIT',
      riskEventId: evaluation.riskRefs[0],
      riskCycleId: evaluation.riskRefs[1],
    })
    expect(harness.store.evidence[0]?.ruleRefs).toEqual([{ ruleId: 'rule-high-tx-count', ruleVersion: '1' }])
    expect(harness.store.audits.some(audit => audit.action === RULE_EVALUATION_AUDIT_ACTION)).toBe(true)
    expect(harness.store.audits.find(audit => audit.action === RULE_EVALUATION_AUDIT_ACTION)?.afterState).toMatchObject({
      evaluationId: evaluation.evaluationId,
      evaluationStatus: 'HIT',
      score: 60,
      severity: 'HIGH',
    })
  })

  it('records every hit rule of a risk type in its evidence ruleRefs', async () => {
    const config = structuredClone(makeTestBusinessConfig())
    config.ruleProfiles[0]!.rules.push({
      ruleId: 'rule-second-tx-count',
      version: '1',
      name: 'Second transaction count rule',
      category: 'BR-001',
      entityType: 'RISK_EVENT',
      when: { kind: 'compare', metric: 'transaction.count', op: 'gt', value: 1200 },
      score: 70,
      priority: 20,
      proposalType: 'ESCALATE',
      enabled: true,
    })
    const harness = createHarness(config)
    harness.store.metrics.push(metric(1500))

    const evaluation = await harness.service.evaluate(request())

    expect(evaluation.matchedRules.map(rule => rule.ruleId)).toEqual([
      'rule-high-tx-count',
      'rule-second-tx-count',
    ])
    const eventId = evaluation.riskRefs[0] ?? ''
    const evidence = harness.store.evidence.filter(item => item.riskEventId === eventId)
    expect(evidence).toHaveLength(1)
    expect(evidence[0]?.ruleRefs).toEqual([
      { ruleId: 'rule-high-tx-count', ruleVersion: '1' },
      { ruleId: 'rule-second-tx-count', ruleVersion: '1' },
    ])
  })

  it('replays an identical evaluation without duplicating risk facts, evidence, or audit', async () => {
    const harness = createHarness()
    harness.store.metrics.push(metric(1500))

    const first = await harness.service.evaluate(request())
    const auditsAfterFirst = harness.store.audits.length
    const second = await harness.service.evaluate(request())

    expect(second.evaluationId).toBe(first.evaluationId)
    expect(second).toEqual(first)
    expect(harness.store.evaluations.size).toBe(1)
    expect(harness.store.riskEvents.size).toBe(1)
    expect(harness.store.riskCycles.size).toBe(1)
    expect(harness.store.evidence).toHaveLength(1)
    expect(harness.store.audits).toHaveLength(auditsAfterFirst)
  })

  it('transitions a TRIGGERED cycle to ONGOING on a later HIT window', async () => {
    const harness = createHarness()
    harness.store.metrics.push(metric(1500))
    const first = await harness.service.evaluate(request())

    harness.store.metrics.push(metric(1800, { window: NEXT_WINDOW }))
    const second = await harness.service.evaluate(request({ window: NEXT_WINDOW }))

    expect(second.evaluationId).not.toBe(first.evaluationId)
    expect(second.evaluationStatus).toBe('HIT')
    const cycleId = second.riskRefs[1] ?? ''
    expect(harness.store.riskCycles.get(cycleId)).toMatchObject({
      status: 'ONGOING',
      score: 60,
      severity: 'HIGH',
    })
    const transitions = harness.store.transitions.get(cycleId) ?? []
    expect(transitions.map(transition => [transition.fromStatus, transition.toStatus, transition.trigger])).toEqual([
      ['TRIGGERED', 'ONGOING', 'CONTINUED_HIT'],
    ])
    expect(harness.store.evidence).toHaveLength(2)
  })
})

describe('EvaluationService non-hit outcomes', () => {
  it('persists NO_HIT without creating risk events, risk cycles, or evidence', async () => {
    const harness = createHarness()
    harness.store.metrics.push(metric(500))

    const evaluation = await harness.service.evaluate(request())

    expect(evaluation.evaluationStatus).toBe('NO_HIT')
    expect(evaluation.score).toBeNull()
    expect(evaluation.severity).toBeNull()
    expect(evaluation.matchedRules).toEqual([])
    expect(evaluation.riskRefs).toEqual([])
    expect(evaluation.evidenceRefs).toEqual([])
    expect(harness.store.riskEvents.size).toBe(0)
    expect(harness.store.riskCycles.size).toBe(0)
    expect(harness.store.evidence).toHaveLength(0)
    expect(harness.store.evaluations.get(evaluation.evaluationId)).toEqual(evaluation)
    expect(harness.store.audits.some(audit => audit.action === RULE_EVALUATION_AUDIT_ACTION)).toBe(true)
  })

  it('persists INSUFFICIENT_DATA when a required metric is missing instead of reporting NO_HIT', async () => {
    const harness = createHarness()

    const evaluation = await harness.service.evaluate(request())

    expect(evaluation.evaluationStatus).toBe('INSUFFICIENT_DATA')
    expect(evaluation.score).toBeNull()
    expect(evaluation.severity).toBeNull()
    expect(evaluation.riskRefs).toEqual([])
    expect(harness.store.riskEvents.size).toBe(0)
    expect(harness.store.evidence).toHaveLength(0)
  })
})

describe('EvaluationService snapshot binding', () => {
  it('uses the inspection cycle snapshot even after the active snapshot changes', async () => {
    const harness = createHarness()
    harness.store.metrics.push(metric(1500))
    harness.store.cycles.set('cycle-1', inspectionCycle('cycle-1', 'snapshot-1', WINDOW))

    const updated = structuredClone(harness.config)
    updated.ruleProfiles[0]!.rules[0]!.score = 90
    harness.bindings.set('snapshot-2', binding(updated, 'snapshot-2', 2))
    harness.active.binding = harness.bindings.get('snapshot-2')!

    const bound = await harness.service.evaluate(request({ cycleId: 'cycle-1' }))
    expect(bound.configSnapshotId).toBe('snapshot-1')
    expect(bound.ruleSetVersion).toBe(computeRuleSetVersion(harness.config.ruleProfiles[0]!.rules))
    expect(harness.store.cycles.get('cycle-1')?.evaluationId).toBe(bound.evaluationId)

    harness.store.metrics.push(metric(1500, { window: NEXT_WINDOW }))
    const fresh = await harness.service.evaluate(request({ window: NEXT_WINDOW }))
    expect(fresh.configSnapshotId).toBe('snapshot-2')
    expect(fresh.ruleSetVersion).toBe(computeRuleSetVersion(updated.ruleProfiles[0]!.rules))
    expect(fresh.ruleSetVersion).not.toBe(bound.ruleSetVersion)
    expect(fresh.score).toBe(90)
    expect(fresh.severity).toBe('CRITICAL')
  })

  it('rejects an inspection cycle whose window differs from the request window', async () => {
    const harness = createHarness()
    harness.store.cycles.set('cycle-1', inspectionCycle('cycle-1', 'snapshot-1', WINDOW))

    await expect(harness.service.evaluate(request({ cycleId: 'cycle-1', window: NEXT_WINDOW })))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
  })
})

describe('EvaluationService recovery', () => {
  it('uses risk.requiredNoHitWindows from the bound config snapshot for new cycles', async () => {
    const config = structuredClone(makeTestBusinessConfig())
    config.risk = { ...config.risk, requiredNoHitWindows: 3 }
    const harness = createHarness(config)
    harness.store.metrics.push(metric(1500))
    const hit = await harness.service.evaluate(request())
    const cycleId = hit.riskRefs[1] ?? ''
    const eventId = hit.riskRefs[0] ?? ''
    expect(harness.store.riskCycles.get(cycleId)?.requiredNoHitWindows).toBe(3)

    const windows: Window[] = [
      { start: T1, end: T2 },
      { start: T2, end: T3 },
      { start: T3, end: '2026-01-01T04:00:00.000Z' },
    ]
    for (const [index, window] of windows.entries()) {
      harness.store.metrics.push(metric(500, { window }))
      await harness.service.evaluate(request({ window }))
      const status = index === windows.length - 1 ? 'RECOVERED' : 'TRIGGERED'
      expect(harness.store.riskCycles.get(cycleId)).toMatchObject({
        status,
        consecutiveNoHitWindows: index + 1,
      })
    }
    expect(harness.store.riskEvents.get(eventId)).toMatchObject({
      activeRiskCycleId: null,
      currentSeverity: null,
    })
  })

  it('auto-recovers after consecutive NO_HIT windows with NORMAL quality', async () => {
    const harness = createHarness()
    harness.store.metrics.push(metric(1500))
    const hit = await harness.service.evaluate(request())
    const cycleId = hit.riskRefs[1] ?? ''
    const eventId = hit.riskRefs[0] ?? ''

    harness.store.metrics.push(metric(500, { window: NEXT_WINDOW }))
    const firstNoHit = await harness.service.evaluate(request({ window: NEXT_WINDOW }))
    expect(firstNoHit.evaluationStatus).toBe('NO_HIT')
    expect(firstNoHit.riskRefs).toEqual([eventId, cycleId])
    expect(harness.store.riskCycles.get(cycleId)).toMatchObject({
      status: 'TRIGGERED',
      consecutiveNoHitWindows: 1,
      score: null,
      severity: null,
    })

    const thirdWindow: Window = { start: T2, end: T3 }
    harness.store.metrics.push(metric(500, { window: thirdWindow }))
    const secondNoHit = await harness.service.evaluate(request({ window: thirdWindow }))
    expect(secondNoHit.riskRefs).toEqual([eventId, cycleId])
    expect(harness.store.riskCycles.get(cycleId)).toMatchObject({
      status: 'RECOVERED',
      consecutiveNoHitWindows: 2,
      score: null,
      severity: null,
    })
    expect(harness.store.riskCycles.get(cycleId)?.closedAt).toBe(T1)
    expect(harness.store.riskEvents.get(eventId)).toMatchObject({
      activeRiskCycleId: null,
      currentSeverity: null,
    })
  })

  it('creates a new TRIGGERED cycle after recovery and links the previous cycle', async () => {
    const harness = createHarness()
    harness.store.metrics.push(metric(1500))
    const hit = await harness.service.evaluate(request())
    const cycleId = hit.riskRefs[1] ?? ''
    const eventId = hit.riskRefs[0] ?? ''

    harness.store.metrics.push(metric(500, { window: NEXT_WINDOW }))
    await harness.service.evaluate(request({ window: NEXT_WINDOW }))
    const thirdWindow: Window = { start: T2, end: T3 }
    harness.store.metrics.push(metric(500, { window: thirdWindow }))
    await harness.service.evaluate(request({ window: thirdWindow }))

    const fourthWindow: Window = { start: T3, end: '2026-01-01T04:00:00.000Z' }
    harness.store.metrics.push(metric(2000, { window: fourthWindow }))
    const reopened = await harness.service.evaluate(request({ window: fourthWindow }))

    expect(reopened.evaluationStatus).toBe('HIT')
    expect(reopened.riskRefs[0]).toBe(eventId)
    const newCycleId = reopened.riskRefs[1] ?? ''
    expect(newCycleId).not.toBe(cycleId)
    expect(harness.store.riskCycles.get(newCycleId)).toMatchObject({
      status: 'TRIGGERED',
      previousCycleId: cycleId,
      score: 60,
      severity: 'HIGH',
    })
    expect(harness.store.riskEvents.get(eventId)?.activeRiskCycleId).toBe(newCycleId)
    expect(harness.store.riskEvents.get(eventId)?.riskCycleIds).toEqual([cycleId, newCycleId])
  })
})

describe('EvaluationService validation', () => {
  it('rejects unknown rule profiles, non-active profiles, and invalid requests', async () => {
    const harness = createHarness()

    await expect(harness.service.evaluate({ ...request(), ruleProfileId: 'missing' }))
      .rejects.toMatchObject({ code: 'NOT_FOUND' })
    await expect(harness.service.evaluate({}))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(harness.service.evaluate({ ...request(), entityScope: { subjectIds: ['a', 'b'] } }))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })

    const draft = structuredClone(harness.config)
    draft.ruleProfiles[0]!.status = 'DRAFT'
    const draftHarness = createHarness(draft)
    await expect(draftHarness.service.evaluate(request()))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })

    const retired = structuredClone(harness.config)
    retired.ruleProfiles[0]!.status = 'RETIRED'
    const retiredHarness = createHarness(retired)
    await expect(retiredHarness.service.evaluate(request()))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
  })

  it('rejects a rule profile outside its effective interval', async () => {
    const config = structuredClone(makeTestBusinessConfig())
    config.ruleProfiles[0]!.effectiveFrom = T1
    const harness = createHarness(config)

    await expect(harness.service.evaluate(request()))
      .rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
  })

  it('rejects rule selection and outcome overrides supplied by the caller', async () => {
    const harness = createHarness()

    await expect(harness.service.evaluate({
      ...request(),
      rules: [{ ruleId: 'rule-high-tx-count' }],
      score: 99,
      severity: 'CRITICAL',
    })).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
  })
})

describe('EvaluationService baseline and combined rules', () => {
  it('evaluates historical-mean and multi-condition rules over lookback metrics', async () => {
    const config = structuredClone(makeTestBusinessConfig())
    config.ruleProfiles[0]!.rules.push(
      {
        ruleId: 'rule-baseline-tx-count',
        version: '1',
        name: 'Transaction count above baseline',
        category: 'BR-002',
        entityType: 'RISK_EVENT',
        when: {
          kind: 'historicalMean',
          metric: 'transaction.count',
          baselineWindow: '1h',
          minSamples: 1,
          op: 'gt',
          multiplier: 1.5,
        },
        score: 55,
        priority: 40,
        proposalType: 'NOTIFY',
        enabled: true,
      },
      {
        ruleId: 'rule-combined-tx-count',
        version: '1',
        name: 'High count and above baseline',
        category: 'BR-003',
        entityType: 'RISK_EVENT',
        when: {
          kind: 'all',
          nodes: [
            { kind: 'compare', metric: 'transaction.count', op: 'gt', value: 150 },
            {
              kind: 'historicalMean',
              metric: 'transaction.count',
              baselineWindow: '1h',
              minSamples: 1,
              op: 'gt',
              multiplier: 1.2,
            },
          ],
        },
        score: 70,
        priority: 60,
        proposalType: 'ESCALATE',
        enabled: true,
      },
    )
    const harness = createHarness(config)
    harness.store.metrics.push(
      metric(100, { window: { start: '2025-12-31T23:00:00.000Z', end: T0 } }),
      metric(200),
    )

    const evaluation = await harness.service.evaluate(request())

    expect(evaluation.evaluationStatus).toBe('HIT')
    expect(evaluation.matchedRules.map(rule => rule.ruleId)).toEqual([
      'rule-baseline-tx-count',
      'rule-combined-tx-count',
    ])
    expect(evaluation.score).toBe(70)
    expect(evaluation.severity).toBe('HIGH')
    expect(evaluation.riskRefs).toHaveLength(4)
    expect(evaluation.evidenceRefs).toHaveLength(2)
  })
})
