import { describe, expect, it } from 'vitest'
import {
  deriveAttackEventSeverity,
  updateRecoveryStreak,
  type DataQuality,
  type Metric,
  type MetricDefinitionConfig,
  type RuleConfig,
  type ScoringConfig,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { evaluateRuleSet, parseRuleEvaluationRequest } from '../src/rule-engine.ts'
import { evaluateRiskScoring, RiskScoringError } from '../src/scoring.ts'

const T0 = '2026-01-01T00:00:00.000Z'
const WINDOW: Window = { start: T0, end: '2026-01-01T01:00:00.000Z' }
const COMPUTED_AT = '2026-01-01T01:00:00.000Z'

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

function definition(metricKey: string): MetricDefinitionConfig {
  return {
    metricKey,
    version: '1',
    type: 'COUNTER',
    unit: 'count',
    precision: 0,
    aggregation: 'COUNT',
    inputRefs: [],
    status: 'ACTIVE',
  }
}

function metric(metricKey: string, value: number): Metric {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-metric',
    metricId: `metric-${metricKey}`,
    metricKey,
    metricVersion: '1',
    subjectType: 'ACCOUNT',
    subjectId: 'acct-1',
    window: WINDOW,
    value,
    unit: 'count',
    precision: 0,
    aggregation: 'COUNT',
    sampleCount: 1,
    dimensions: {},
    calculationId: 'calc-1',
    calculationVersion: '1',
    dataQuality: quality(),
    computedAt: T0,
    sourceVersions: { 'src-mysql': 'v1' },
  }
}

function rule(overrides: Partial<RuleConfig> = {}): RuleConfig {
  return {
    ruleId: 'r-1',
    version: '1',
    name: 'Test rule',
    category: 'BR-001',
    entityType: 'RISK_EVENT',
    when: { kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 },
    score: 50,
    priority: 10,
    proposalType: null,
    enabled: true,
    ...overrides,
  }
}

function scoring(overrides: Partial<ScoringConfig> = {}): ScoringConfig {
  return {
    scoreFormulaVersion: '1',
    multiHitBonus: { byRiskType: {} },
    severityBands: [
      { minScore: 0, severity: 'INFO' },
      { minScore: 20, severity: 'LOW' },
      { minScore: 40, severity: 'MEDIUM' },
      { minScore: 60, severity: 'HIGH' },
      { minScore: 80, severity: 'CRITICAL' },
    ],
    ...overrides,
  }
}

const METRIC_DEFINITIONS = [definition('tx-count'), definition('missing-metric')]

function evaluate(rules: readonly RuleConfig[], metricResults: readonly Metric[], computedAt = COMPUTED_AT) {
  return evaluateRuleSet({
    rules,
    metricDefinitions: METRIC_DEFINITIONS,
    window: WINDOW,
    metricResults,
    computedAt,
  })
}

function score(
  rules: readonly RuleConfig[],
  metricResults: readonly Metric[],
  scoringConfig: ScoringConfig = scoring(),
  options: {
    readonly computedAt?: string
    readonly configSnapshotId?: string | null
  } = {},
) {
  const evaluation = evaluate(rules, metricResults, options.computedAt ?? COMPUTED_AT)
  return evaluateRiskScoring({
    rules,
    evaluation,
    scoring: scoringConfig,
    window: WINDOW,
    entityScope: { subjectType: 'ACCOUNT', subjectIds: ['acct-1'] },
    configSnapshotId: options.configSnapshotId === undefined ? 'cfg-1' : options.configSnapshotId,
    computedAt: options.computedAt ?? COMPUTED_AT,
  })
}

const HIT_METRICS = [metric('tx-count', 5)]

describe('risk scoring aggregation', () => {
  it('scores each risk type, maps severity, selects one proposal, and records versions', () => {
    const rules = [
      rule({ ruleId: 'r-a', score: 30, priority: 10, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-b', score: 50, priority: 20, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-c', score: 60, priority: 20 }),
      rule({ ruleId: 'r-d', category: 'BR-002', score: 80, priority: 50, proposalType: 'ESCALATE' }),
      rule({
        ruleId: 'r-e',
        category: 'BR-003',
        score: 70,
        when: { kind: 'compare', metric: 'missing-metric', op: 'gt', value: 1 },
      }),
      rule({
        ruleId: 'r-f',
        category: 'APP_LOG_ERROR',
        score: 40,
        when: { kind: 'compare', metric: 'tx-count', op: 'gt', value: 100 },
      }),
    ]
    const evaluation = evaluate(rules, HIT_METRICS)
    const result = evaluateRiskScoring({
      rules,
      evaluation,
      scoring: scoring(),
      window: WINDOW,
      entityScope: { subjectType: 'ACCOUNT', subjectIds: ['acct-1'] },
      configSnapshotId: 'cfg-1',
      computedAt: COMPUTED_AT,
    })
    expect(result.riskTypes.map(item => item.riskType)).toEqual(['BR-001', 'BR-002', 'BR-003', 'APP_LOG_ERROR'])
    expect(result.evaluationStatus).toBe('HIT')
    expect(result.ruleSetVersion).toBe(evaluation.ruleSetVersion)
    expect(result.scoreFormulaVersion).toBe('1')
    expect(result.configSnapshotId).toBe('cfg-1')
    expect(result.window).toEqual(WINDOW)
    expect(result.inputMetricVersions).toEqual(evaluation.inputMetricVersions)
    expect(result.evaluationVersion).toMatch(/^[0-9a-f]{64}$/)

    const br1 = result.riskTypes[0]!
    expect(br1.evaluationStatus).toBe('HIT')
    expect(br1.score).toBe(80)
    expect(br1.severity).toBe('CRITICAL')
    expect(br1.hitRuleIds).toEqual(['r-a', 'r-b', 'r-c'])
    expect(br1.matchedRules.map(item => item.ruleId)).toEqual(['r-a', 'r-b', 'r-c'])
    expect(br1.matchedRules.map(item => item.severity)).toEqual(['LOW', 'MEDIUM', 'HIGH'])
    expect(br1.proposals.map(item => item.ruleId)).toEqual(['r-b'])

    const br2 = result.riskTypes[1]!
    expect(br2.score).toBe(80)
    expect(br2.severity).toBe('CRITICAL')
    expect(br2.proposals.map(item => item.ruleId)).toEqual(['r-d'])

    const br3 = result.riskTypes[2]!
    expect(br3.evaluationStatus).toBe('INSUFFICIENT_DATA')
    expect(br3.score).toBeNull()
    expect(br3.severity).toBeNull()
    expect(br3.matchedRules).toEqual([])

    const app = result.riskTypes[3]!
    expect(app.evaluationStatus).toBe('NO_HIT')
    expect(app.score).toBeNull()
    expect(app.severity).toBeNull()
    expect(app.proposals).toEqual([])

    expect(result.matchedRules.map(item => item.ruleId)).toEqual(['r-a', 'r-b', 'r-c', 'r-d'])
    expect(result.proposals.map(item => item.ruleId)).toEqual(['r-b', 'r-d'])
    expect(deriveAttackEventSeverity(result.riskTypes.map(item => item.severity))).toBe('CRITICAL')
  })

  it('returns the same result for the same input and versions, excluding computed time', () => {
    const rules = [rule({ ruleId: 'r-a', score: 50 })]
    const first = score(rules, HIT_METRICS)
    const second = score(rules, HIT_METRICS)
    expect(second).toEqual(first)
    const later = score(rules, HIT_METRICS, scoring(), { computedAt: '2026-01-01T02:00:00.000Z' })
    expect(later.evaluationVersion).toBe(first.evaluationVersion)
    expect(later.computedAt).not.toBe(first.computedAt)
  })

  it('creates a new evaluation version when rules, formula, bands, bonus, or snapshot change', () => {
    const rules = [rule({ ruleId: 'r-a', score: 50 })]
    const base = score(rules, HIT_METRICS)
    expect(score(rules, HIT_METRICS, scoring({ scoreFormulaVersion: '2' })).evaluationVersion)
      .not.toBe(base.evaluationVersion)
    expect(score(rules, HIT_METRICS, scoring(), { configSnapshotId: 'cfg-2' }).evaluationVersion)
      .not.toBe(base.evaluationVersion)
    expect(score(rules, HIT_METRICS, scoring({ multiHitBonus: { byRiskType: { 'BR-001': 0 } } })).evaluationVersion)
      .not.toBe(base.evaluationVersion)
    expect(score(rules, HIT_METRICS, scoring({
      severityBands: [
        { minScore: 0, severity: 'INFO' },
        { minScore: 50, severity: 'HIGH' },
      ],
    })).evaluationVersion).not.toBe(base.evaluationVersion)
    const changedRules = [rule({ ruleId: 'r-a', score: 51 })]
    const changed = score(changedRules, HIT_METRICS)
    expect(changed.ruleSetVersion).not.toBe(base.ruleSetVersion)
    expect(changed.evaluationVersion).not.toBe(base.evaluationVersion)
  })

  it('produces no score or severity for NO_HIT and INSUFFICIENT_DATA', () => {
    const rules = [
      rule({
        ruleId: 'r-nohit',
        when: { kind: 'compare', metric: 'tx-count', op: 'gt', value: 100 },
      }),
      rule({
        ruleId: 'r-missing',
        category: 'BR-002',
        when: { kind: 'compare', metric: 'missing-metric', op: 'gt', value: 1 },
      }),
    ]
    const result = score(rules, HIT_METRICS)
    expect(result.evaluationStatus).toBe('INSUFFICIENT_DATA')
    expect(result.riskTypes.map(item => item.evaluationStatus)).toEqual(['NO_HIT', 'INSUFFICIENT_DATA'])
    for (const item of result.riskTypes) {
      expect(item.score).toBeNull()
      expect(item.severity).toBeNull()
      expect(item.matchedRules).toEqual([])
      expect(item.proposals).toEqual([])
    }
    expect(result.matchedRules).toEqual([])
    expect(result.proposals).toEqual([])
  })

  it('counts a HIT even at score 1 and resets the recovery streak without comparing scores', () => {
    const rules = [rule({ ruleId: 'r-low', score: 1 })]
    const result = score(rules, HIT_METRICS)
    const br1 = result.riskTypes[0]!
    expect(br1.evaluationStatus).toBe('HIT')
    expect(br1.score).toBe(1)
    expect(br1.severity).toBe('INFO')
    expect(br1.matchedRules.map(item => item.ruleId)).toEqual(['r-low'])
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 1,
      requiredNoHitWindows: 2,
      evaluationStatus: result.evaluationStatus,
      dataQualityStatus: result.dataQuality.status,
    })).toEqual({ consecutiveNoHitWindows: 0, recovered: false })
  })

  it('resolves multi-hit bonus per risk type with 0, 20, and default 10', () => {
    const rules = [
      rule({ ruleId: 'r-a', score: 40 }),
      rule({ ruleId: 'r-b', score: 50 }),
    ]
    const zero = score(rules, HIT_METRICS, scoring({ multiHitBonus: { byRiskType: { 'BR-001': 0 } } }))
    expect(zero.riskTypes[0]!.multiHitBonus).toBe(0)
    expect(zero.riskTypes[0]!.score).toBe(50)
    const max = score(rules, HIT_METRICS, scoring({ multiHitBonus: { byRiskType: { 'BR-001': 20 } } }))
    expect(max.riskTypes[0]!.multiHitBonus).toBe(20)
    expect(max.riskTypes[0]!.score).toBe(70)
    const defaults = score(rules, HIT_METRICS, scoring({ multiHitBonus: { byRiskType: { 'BR-002': 20 } } }))
    expect(defaults.riskTypes[0]!.multiHitBonus).toBe(10)
    expect(defaults.riskTypes[0]!.score).toBe(60)
  })

  it('breaks proposal priority ties by ascending ruleId and keeps one proposal per proposalType', () => {
    const rules = [
      rule({ ruleId: 'r-b', score: 40, priority: 50, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-a', score: 40, priority: 50, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-c', score: 40, priority: 50 }),
    ]
    const result = score(rules, HIT_METRICS)
    const br1 = result.riskTypes[0]!
    expect(br1.matchedRules.map(item => item.ruleId)).toEqual(['r-a', 'r-b', 'r-c'])
    expect(br1.proposals.map(item => item.ruleId)).toEqual(['r-a'])
    expect(result.proposals.map(item => item.ruleId)).toEqual(['r-a'])
  })

  it('keeps one proposal per distinct proposalType within a risk type', () => {
    const rules = [
      rule({ ruleId: 'r-review', score: 40, priority: 10, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-escalate', score: 50, priority: 20, proposalType: 'ESCALATE' }),
      rule({ ruleId: 'r-notify', score: 60, priority: 30, proposalType: 'NOTIFY' }),
    ]
    const result = score(rules, HIT_METRICS)
    expect(result.riskTypes[0]!.proposals.map(item => item.ruleId)).toEqual(['r-review', 'r-escalate', 'r-notify'])
    expect(result.proposals.map(item => item.ruleId)).toEqual(['r-review', 'r-escalate', 'r-notify'])
  })

  it('selects the highest priority rule per proposalType and breaks ties by ascending ruleId', () => {
    const rules = [
      rule({ ruleId: 'r-low', score: 40, priority: 10, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-high-b', score: 40, priority: 50, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-high-a', score: 40, priority: 50, proposalType: 'ACCOUNT_REVIEW' }),
    ]
    const result = score(rules, HIT_METRICS)
    expect(result.proposals.map(item => item.ruleId)).toEqual(['r-high-a'])
  })

  it('produces no proposal for hits whose proposalType is null', () => {
    const rules = [
      rule({ ruleId: 'r-a', score: 40, proposalType: null }),
      rule({ ruleId: 'r-b', category: 'BR-002', score: 50, proposalType: null }),
    ]
    const result = score(rules, HIT_METRICS)
    expect(result.evaluationStatus).toBe('HIT')
    expect(result.proposals).toEqual([])
    expect(result.riskTypes.map(item => item.proposals)).toEqual([[], []])
  })

  it('keeps one proposal per proposalType across risk types and picks the highest priority winner', () => {
    const rules = [
      rule({ ruleId: 'r-br1', category: 'BR-001', score: 40, priority: 10, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-br2', category: 'BR-002', score: 50, priority: 20, proposalType: 'ACCOUNT_REVIEW' }),
    ]
    const result = score(rules, HIT_METRICS)
    expect(result.proposals.map(item => item.ruleId)).toEqual(['r-br2'])
    expect(result.riskTypes.map(item => item.proposals.map(proposal => proposal.ruleId))).toEqual([[], ['r-br2']])
  })

  it('does not aggregate scores across risk types', () => {
    const rules = [
      rule({ ruleId: 'r-a', category: 'BR-001', score: 40, proposalType: 'ACCOUNT_REVIEW' }),
      rule({ ruleId: 'r-b', category: 'BR-002', score: 50, proposalType: 'ESCALATE' }),
    ]
    const result = score(rules, HIT_METRICS)
    expect(result.riskTypes.map(item => item.score)).toEqual([40, 50])
    expect(result.riskTypes.map(item => item.multiHitBonus)).toEqual([10, 10])
    expect(result.matchedRules.map(item => item.ruleId)).toEqual(['r-a', 'r-b'])
    expect(result.proposals.map(item => item.ruleId)).toEqual(['r-a', 'r-b'])
  })

  it('rejects a rule evaluation produced from a different rule set', () => {
    const rules = [rule({ ruleId: 'r-a', score: 50 })]
    const evaluation = evaluate(rules, HIT_METRICS)
    expect(() => evaluateRiskScoring({
      rules: [rule({ ruleId: 'r-a', score: 51 })],
      evaluation,
      scoring: scoring(),
      window: WINDOW,
      entityScope: { subjectType: 'ACCOUNT', subjectIds: ['acct-1'] },
      configSnapshotId: 'cfg-1',
      computedAt: COMPUTED_AT,
    })).toThrow(RiskScoringError)
  })

  it('deduplicates repeated ruleId evaluations for the same risk type', () => {
    const rules = [rule({ ruleId: 'r-dup', score: 50, priority: 10 })]
    const evaluation = evaluate(rules, HIT_METRICS)
    const duplicated = {
      ...evaluation,
      evaluations: [...evaluation.evaluations, ...evaluation.evaluations],
    }
    const result = evaluateRiskScoring({
      rules,
      evaluation: duplicated,
      scoring: scoring(),
      window: WINDOW,
      entityScope: { subjectType: 'ACCOUNT', subjectIds: ['acct-1'] },
      configSnapshotId: 'cfg-1',
      computedAt: COMPUTED_AT,
    })
    expect(result.riskTypes[0]?.hitRuleIds).toEqual(['r-dup'])
    expect(result.riskTypes[0]?.matchedRules).toHaveLength(1)
    expect(result.riskTypes[0]?.score).toBe(50)
  })

  it('rejects agent requests that supply score, severity, priority, or multi-hit bonus', () => {
    const request = { ruleProfileId: 'rp-1', window: WINDOW, input: { metricResultRef: 'mr-1' } }
    for (const forbidden of [
      { score: 100 },
      { severity: 'CRITICAL' },
      { priority: 50 },
      { multiHitBonus: 5 },
    ]) {
      expect(() => parseRuleEvaluationRequest({ ...request, ...forbidden })).toThrow()
    }
  })
})
