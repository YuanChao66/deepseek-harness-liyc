import { describe, expect, it } from 'vitest'
import type { RuleAst } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { evaluateRuleAst, type MetricObservation, type RuleEvaluationContext } from '../src/index.ts'

function context(metrics: Record<string, MetricObservation>, overrides: Partial<RuleEvaluationContext> = {}): RuleEvaluationContext {
  return {
    getMetric: key => metrics[key],
    ...overrides,
  }
}

describe('three-valued logic', () => {
  it('evaluates all, any and not with UNKNOWN propagation', () => {
    const all = (nodes: RuleAst[]): RuleAst => ({ kind: 'all', nodes })
    const any = (nodes: RuleAst[]): RuleAst => ({ kind: 'any', nodes })
    const not = (node: RuleAst): RuleAst => ({ kind: 'not', node })
    const constant = (value: boolean): RuleAst => ({ kind: 'constant', value, type: 'BOOLEAN' })
    const ctx = context({}, {})
    expect(evaluateRuleAst(all([constant(true), constant(true)]), ctx)).toBe('TRUE')
    expect(evaluateRuleAst(all([constant(true), constant(false), constant(true)]), ctx)).toBe('FALSE')
    expect(evaluateRuleAst(any([constant(false), constant(true)]), ctx)).toBe('TRUE')
    expect(evaluateRuleAst(any([constant(false), constant(false)]), ctx)).toBe('FALSE')
    expect(evaluateRuleAst(not(constant(true)), ctx)).toBe('FALSE')
    expect(evaluateRuleAst(not(constant(false)), ctx)).toBe('TRUE')
    expect(evaluateRuleAst(not({ kind: 'exists', metric: 'missing' }), ctx)).toBe('TRUE')
    expect(evaluateRuleAst(not({ kind: 'compare', metric: 'absent', op: 'gt', value: 1 }), ctx)).toBe('UNKNOWN')
  })

  it('treats missing, null and non-NORMAL observations as UNKNOWN', () => {
    const ast: RuleAst = { kind: 'compare', metric: 'm', op: 'gt', value: 1 }
    expect(evaluateRuleAst(ast, context({}))).toBe('UNKNOWN')
    expect(evaluateRuleAst(ast, context({ m: { value: null } }))).toBe('UNKNOWN')
    expect(evaluateRuleAst(ast, context({ m: { value: 5, status: 'STALE' } }))).toBe('UNKNOWN')
    expect(evaluateRuleAst(ast, context({ m: { value: 5, status: 'NORMAL' } }))).toBe('TRUE')
    expect(evaluateRuleAst(ast, context({ m: { value: '5' } }))).toBe('TRUE')
  })
})

describe('leaf predicates', () => {
  it('evaluates compare and threshold operators', () => {
    const ctx = context({ m: { value: 5 } })
    expect(evaluateRuleAst({ kind: 'compare', metric: 'm', op: 'eq', value: 5 }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 'm', op: 'ne', value: 5 }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 'm', op: 'gt', value: 4 }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 'm', op: 'gte', value: 5 }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 'm', op: 'lt', value: 5 }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 'm', op: 'lte', value: 5 }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'threshold', metric: 'm', op: 'gt', value: 5 }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 'm', op: 'gt', value: 'abc' }, ctx)).toBe('UNKNOWN')
  })

  it('supports string equality fallback', () => {
    const ctx = context({ s: { value: 'FAILED' } })
    expect(evaluateRuleAst({ kind: 'compare', metric: 's', op: 'eq', value: 'FAILED' }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 's', op: 'eq', value: 'SUCCESS' }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'compare', metric: 's', op: 'ne', value: 'SUCCESS' }, ctx)).toBe('TRUE')
  })

  it('evaluates between, in and exists', () => {
    const ctx = context({ m: { value: 5 }, s: { value: 'A' }, n: { value: null } })
    expect(evaluateRuleAst({ kind: 'between', metric: 'm', min: 5, max: 10 }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'between', metric: 'm', min: 6, max: 10 }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'between', metric: 's', min: 0, max: 1 }, ctx)).toBe('UNKNOWN')
    expect(evaluateRuleAst({ kind: 'in', metric: 's', values: ['A', 'B'] }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'in', metric: 's', values: ['B'] }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'in', metric: 'absent', values: ['A'] }, ctx)).toBe('UNKNOWN')
    expect(evaluateRuleAst({ kind: 'exists', metric: 'm' }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'exists', metric: 'n' }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'exists', metric: 'absent' }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'exists', metric: 'm' }, context({ m: { value: 5, status: 'ERROR' } }))).toBe('UNKNOWN')
  })

  it('evaluates constants of each type', () => {
    const ctx = context({})
    expect(evaluateRuleAst({ kind: 'constant', value: true, type: 'BOOLEAN' }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'constant', value: false, type: 'BOOLEAN' }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'constant', value: '1', type: 'NUMBER' }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'constant', value: 0, type: 'NUMBER' }, ctx)).toBe('FALSE')
    expect(evaluateRuleAst({ kind: 'constant', value: 'x', type: 'NUMBER' }, ctx)).toBe('UNKNOWN')
    expect(evaluateRuleAst({ kind: 'constant', value: 'abc', type: 'STRING' }, ctx)).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'constant', value: '', type: 'STRING' }, ctx)).toBe('FALSE')
  })

  it('resolves metricRef through the exists semantics', () => {
    expect(evaluateRuleAst({ kind: 'metricRef', metricKey: 'm' }, context({ m: { value: 1 } }))).toBe('TRUE')
    expect(evaluateRuleAst({ kind: 'metricRef', metricKey: 'm' }, context({}))).toBe('FALSE')
  })
})

describe('aggregate, baseline and event nodes', () => {
  it('delegates windowAggregate and treats missing resolvers as UNKNOWN', () => {
    const node: RuleAst = { kind: 'windowAggregate', metric: 'm', aggregation: 'AVG', window: '5m' }
    expect(evaluateRuleAst(node, context({}))).toBe('UNKNOWN')
    expect(evaluateRuleAst(node, context({}, {
      getWindowAggregate: () => ({ value: 5 }),
    }))).toBe('TRUE')
    expect(evaluateRuleAst(node, context({}, {
      getWindowAggregate: () => ({ value: 5, status: 'INVALID' }),
    }))).toBe('UNKNOWN')
    expect(evaluateRuleAst(node, context({}, {
      getWindowAggregate: () => ({ value: null }),
    }))).toBe('UNKNOWN')
  })

  it('evaluates historicalMean and movingAverage against baselines', () => {
    const historical: RuleAst = {
      kind: 'historicalMean',
      metric: 'm',
      baselineWindow: '7d',
      minSamples: 3,
      op: 'gt',
      multiplier: 2,
    }
    expect(evaluateRuleAst(historical, context({ m: { value: 11 } }, {
      getHistoricalMean: () => 5,
    }))).toBe('TRUE')
    expect(evaluateRuleAst(historical, context({ m: { value: 10 } }, {
      getHistoricalMean: () => 5,
    }))).toBe('FALSE')
    expect(evaluateRuleAst(historical, context({ m: { value: 11 } }, {
      getHistoricalMean: () => undefined,
    }))).toBe('UNKNOWN')
    expect(evaluateRuleAst(historical, context({}, {
      getHistoricalMean: () => 5,
    }))).toBe('UNKNOWN')

    const moving: RuleAst = {
      kind: 'movingAverage',
      metric: 'm',
      window: '5m',
      samples: 10,
      minSamples: 5,
      op: 'gte',
      multiplier: 1.5,
    }
    expect(evaluateRuleAst(moving, context({ m: { value: 8 } }, {
      getMovingAverage: () => 4,
    }))).toBe('TRUE')
    expect(evaluateRuleAst(moving, context({ m: { value: 5 } }, {
      getMovingAverage: () => 4,
    }))).toBe('FALSE')
  })

  it('evaluates sequence, interval, operationCombination and operationFlow', () => {
    const sequence: RuleAst = {
      kind: 'sequence',
      events: ['LOGIN'],
      count: 3,
      window: '5m',
      order: 'ORDERED',
    }
    expect(evaluateRuleAst(sequence, context({}, { getSequence: () => 3 }))).toBe('TRUE')
    expect(evaluateRuleAst(sequence, context({}, { getSequence: () => 2 }))).toBe('FALSE')
    expect(evaluateRuleAst(sequence, context({}))).toBe('UNKNOWN')

    const interval: RuleAst = {
      kind: 'interval',
      eventType: 'API_ACCESS',
      fromStage: 'REQUEST_RECEIVED',
      toStage: 'BUSINESS_COMPLETED',
      statistic: 'P95',
      window: '5m',
      op: 'gt',
      value: 1000,
    }
    expect(evaluateRuleAst(interval, context({}, { getInterval: () => 1500 }))).toBe('TRUE')
    expect(evaluateRuleAst(interval, context({}, { getInterval: () => 500 }))).toBe('FALSE')
    expect(evaluateRuleAst(interval, context({}))).toBe('UNKNOWN')

    const combination: RuleAst = {
      kind: 'operationCombination',
      operations: ['op-1', 'op-2'],
      mode: 'ALL',
      window: '5m',
      groupBy: ['SUBJECT'],
    }
    expect(evaluateRuleAst(combination, context({}, { getOperationCombination: () => true }))).toBe('TRUE')
    expect(evaluateRuleAst(combination, context({}, { getOperationCombination: () => false }))).toBe('FALSE')
    expect(evaluateRuleAst(combination, context({}))).toBe('UNKNOWN')

    const flow: RuleAst = {
      kind: 'operationFlow',
      stages: [{ operation: 'op-1' }, { operation: 'op-2' }],
      order: 'ORDERED',
      window: '5m',
      violation: 'MISSING_REQUIRED',
    }
    expect(evaluateRuleAst(flow, context({}, { getOperationFlow: () => true }))).toBe('TRUE')
    expect(evaluateRuleAst(flow, context({}, { getOperationFlow: () => false }))).toBe('FALSE')
    expect(evaluateRuleAst(flow, context({}))).toBe('UNKNOWN')
  })
})
