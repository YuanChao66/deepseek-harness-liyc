import { describe, expect, it } from 'vitest'
import {
  RULE_AST_TYPES,
  metricRefNodeSchema,
  ruleAstSchema,
  validateMetricDefinitions,
  validateRuleAst,
  validateRuleSet,
  ruleAstMetricReferences,
  type RuleMetricDefinitionView,
} from '../src/index.ts'

const definitions: RuleMetricDefinitionView[] = [
  { metricKey: 'login_fail_count', version: '1', type: 'COUNTER', unit: 'count', aggregation: 'SUM', inputRefs: [] },
  { metricKey: 'login_fail_rate', version: '1', type: 'RATIO', unit: 'ratio', aggregation: 'AVG', inputRefs: [] },
  { metricKey: 'login_volume', version: '1', type: 'COUNTER', unit: 'count', aggregation: 'SUM', inputRefs: [] },
  { metricKey: 'risk_ratio', version: '1', type: 'DERIVED', unit: 'ratio', aggregation: 'AVG', formulaRef: 'login_fail_count/login_volume', inputRefs: ['login_fail_count', 'login_volume'] },
]

const threshold = { kind: 'threshold', metric: 'login_fail_count', op: 'gt', value: 10 } as const

describe('rule AST closure', () => {
  it('accepts all seventeen closed node kinds', () => {
    expect(RULE_AST_TYPES).toHaveLength(17)
    const ast = {
      kind: 'all',
      nodes: [
        { kind: 'any', nodes: [{ kind: 'not', node: threshold }] },
        { kind: 'compare', metric: 'login_fail_rate', op: 'gte', value: 0.5 },
        { kind: 'between', metric: 'login_fail_count', min: 1, max: 100 },
        { kind: 'in', metric: 'login_fail_rate', values: [0.5, 0.8] },
        { kind: 'exists', metric: 'login_fail_count' },
        { kind: 'windowAggregate', metric: 'login_fail_count', aggregation: 'SUM', window: '5m' },
        { kind: 'historicalMean', metric: 'login_fail_count', baselineWindow: '7d', minSamples: 3, op: 'gt', multiplier: 2 },
        { kind: 'movingAverage', metric: 'login_fail_count', window: '1h', samples: 12, minSamples: 6, op: 'gt', multiplier: 1.5 },
        { kind: 'sequence', events: ['LOGIN'], count: 5, window: '5m', order: 'ORDERED' },
        { kind: 'interval', eventType: 'API_ACCESS', fromStage: 'REQUEST_RECEIVED', toStage: 'BUSINESS_COMPLETED', statistic: 'P95', window: '5m', op: 'gt', value: 1000 },
        { kind: 'operationCombination', operations: ['op-1', 'op-2'], mode: 'ALL', window: '5m', groupBy: ['SUBJECT'] },
        { kind: 'operationFlow', stages: [{ operation: 'op-1', minCount: 1 }], order: 'ORDERED', window: '5m', violation: 'OUT_OF_ORDER' },
        { kind: 'threshold', metric: 'login_fail_count', op: 'gt', value: 10 },
        { kind: 'constant', value: true, type: 'BOOLEAN' },
        { kind: 'metricRef', metricKey: 'login_fail_count', version: '1' },
      ],
    }
    expect(ruleAstSchema.safeParse(ast).success).toBe(true)
  })

  it('rejects unknown node kinds and unknown fields', () => {
    expect(ruleAstSchema.safeParse({ kind: 'eval', code: '1 > 0' }).success).toBe(false)
    expect(ruleAstSchema.safeParse({ ...threshold, extra: true }).success).toBe(false)
    expect(ruleAstSchema.safeParse({ kind: 'all', nodes: [] }).success).toBe(false)
  })

  it('requires positive minSamples and valid duration strings', () => {
    expect(
      ruleAstSchema.safeParse({ kind: 'historicalMean', metric: 'login_fail_count', baselineWindow: '7d', minSamples: 0, op: 'gt', multiplier: 2 }).success,
    ).toBe(false)
    expect(
      ruleAstSchema.safeParse({ kind: 'windowAggregate', metric: 'login_fail_count', aggregation: 'SUM', window: '5 minutes' }).success,
    ).toBe(false)
    expect(metricRefNodeSchema.safeParse({ kind: 'metricRef', metricKey: 'login_fail_count' }).success).toBe(true)
  })
})

describe('rule validation', () => {
  it('accepts a valid nested rule set', () => {
    const issues = validateRuleSet(
      [{ ruleId: 'r-1', when: { kind: 'all', nodes: [threshold, { kind: 'compare', metric: 'login_fail_rate', op: 'gte', value: 0.5 }] } }],
      { metricDefinitions: definitions },
    )
    expect(issues).toEqual([])
  })

  it('rejects unknown metric references and version mismatches', () => {
    const issues = validateRuleAst({ kind: 'threshold', metric: 'nope', op: 'gt', value: 1 }, definitions)
    expect(issues.map(issue => issue.code)).toContain('UNKNOWN_METRIC_REF')
    const mismatch = validateRuleAst({ kind: 'metricRef', metricKey: 'login_fail_count', version: '2' }, definitions)
    expect(mismatch.map(issue => issue.code)).toContain('METRIC_VERSION_MISMATCH')
  })

  it('rejects non-numeric thresholds for numeric metrics', () => {
    const issues = validateRuleAst({ kind: 'threshold', metric: 'login_fail_count', op: 'gt', value: 'ten' }, definitions)
    expect(issues.map(issue => issue.code)).toContain('THRESHOLD_TYPE_MISMATCH')
    const bounds = validateRuleAst({ kind: 'between', metric: 'login_fail_count', min: 5, max: 1 }, definitions)
    expect(bounds.map(issue => issue.code)).toContain('INVALID_BOUNDS')
  })

  it('rejects aggregation incompatible with metric type', () => {
    const issues = validateRuleAst({ kind: 'windowAggregate', metric: 'login_fail_rate', aggregation: 'SUM', window: '5m' }, definitions)
    expect(issues.map(issue => issue.code)).toContain('UNIT_INCOMPATIBLE_AGGREGATION')
  })

  it('rejects unknown operations, missing interval stages, and invalid stage counts', () => {
    const combo = validateRuleAst(
      { kind: 'operationCombination', operations: ['op-unknown'], mode: 'ALL', window: '5m', groupBy: ['SUBJECT'] },
      definitions,
      'when',
      { registeredOperations: ['op-1'] },
    )
    expect(combo.map(issue => issue.code)).toContain('UNKNOWN_OPERATION')
    const interval = validateRuleAst({ kind: 'interval', eventType: 'LOGIN', statistic: 'P95', window: '5m', op: 'gt', value: 1 }, definitions)
    expect(interval.map(issue => issue.code)).toContain('INTERVAL_MISSING_STAGE')
    const flow = validateRuleAst(
      { kind: 'operationFlow', stages: [{ operation: 'op-1', minCount: 3, maxCount: 1 }], order: 'ORDERED', window: '5m', violation: 'OUT_OF_ORDER' },
      definitions,
    )
    expect(flow.map(issue => issue.code)).toContain('INVALID_STAGE_COUNTS')
  })

  it('rejects duplicate rule IDs and metric dependency cycles', () => {
    const duplicate = validateRuleSet(
      [
        { ruleId: 'r-1', when: threshold },
        { ruleId: 'r-1', when: threshold },
      ],
      { metricDefinitions: definitions },
    )
    expect(duplicate.map(issue => issue.code)).toContain('DUPLICATE_RULE_ID')

    const cyclic: RuleMetricDefinitionView[] = [
      { metricKey: 'a', version: '1', type: 'DERIVED', unit: 'ratio', aggregation: 'AVG', formulaRef: 'b', inputRefs: ['b'] },
      { metricKey: 'b', version: '1', type: 'DERIVED', unit: 'ratio', aggregation: 'AVG', formulaRef: 'a', inputRefs: ['a'] },
    ]
    expect(validateMetricDefinitions(cyclic).map(issue => issue.code)).toContain('METRIC_DEPENDENCY_CYCLE')
  })

  it('reports metric references used by an AST', () => {
    const refs = ruleAstMetricReferences({ kind: 'all', nodes: [threshold, { kind: 'exists', metric: 'login_volume' }] })
    expect(refs.map(ref => ref.metric).sort()).toEqual(['login_fail_count', 'login_volume'])
  })
})
