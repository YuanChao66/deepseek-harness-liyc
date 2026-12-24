import { describe, expect, it } from 'vitest'
import {
  evaluateMetricFormula,
  parseMetricEventInputRef,
  parseMetricFormula,
} from '../src/metrics.ts'
import {
  addDecimal,
  canonicalDecimalString,
  compareDecimal,
  divideDecimal,
  formatDecimal,
  parseDecimal,
  roundDecimal,
  subtractDecimal,
} from '../src/decimal.ts'
import { validateMetricDefinitions, type RuleMetricDefinitionView } from '../src/rules.ts'

function definition(overrides: Partial<RuleMetricDefinitionView> & { metricKey: string }): RuleMetricDefinitionView {
  return {
    version: '1',
    type: 'COUNTER',
    unit: 'count',
    aggregation: 'COUNT',
    inputRefs: [],
    ...overrides,
  }
}

function codes(issues: readonly { code: string }[]): string[] {
  return issues.map(issue => issue.code)
}

function parseOk(formula: string) {
  const parsed = parseMetricFormula(formula)
  if (!parsed.ok) throw new Error(`formula did not parse: ${formula}: ${parsed.message}`)
  return parsed
}

describe('controlled metric input references', () => {
  it('parses event type and optional payload field references', () => {
    expect(parseMetricEventInputRef('event:TRANSACTION')).toEqual({ ok: true, value: { eventType: 'TRANSACTION' } })
    expect(parseMetricEventInputRef('event:API_ACCESS.latencyMs')).toEqual({
      ok: true,
      value: { eventType: 'API_ACCESS', field: 'latencyMs' },
    })
  })

  it('rejects unknown event types and non-reference text', () => {
    for (const ref of ['event:UNKNOWN', 'event:TRANSACTION.amount; DROP TABLE event', 'event:transaction.amount', 'SELECT 1', 'event:TRANSACTION..amount']) {
      expect(parseMetricEventInputRef(ref).ok, ref).toBe(false)
    }
  })
})

describe('controlled derived-metric formulas', () => {
  it('parses arithmetic over metric keys with precedence and references', () => {
    const parsed = parseMetricFormula('login_fail_count / login_volume')
    expect(parsed.ok).toBe(true)
    if (!parsed.ok) return
    expect(parsed.references).toEqual(['login_fail_count', 'login_volume'])

    const precedence = parseMetricFormula('a + b * 2')
    expect(precedence.ok).toBe(true)
    if (!precedence.ok) return
    expect(precedence.node).toMatchObject({
      kind: 'binary',
      operator: '+',
      left: { kind: 'metric', metricKey: 'a' },
      right: { kind: 'binary', operator: '*', left: { kind: 'metric', metricKey: 'b' }, right: { kind: 'number', value: '2' } },
    })
  })

  it('rejects arbitrary JavaScript, SQL, and malformed expressions', () => {
    const rejected = [
      'process.exit(1)',
      'eval("1+1")',
      'a; DROP TABLE metric',
      'a && b',
      'a || b',
      'return a',
      'a b',
      'a +',
      '(a + b',
      '',
      '1'.repeat(600),
    ]
    for (const formula of rejected) {
      expect(parseMetricFormula(formula).ok, formula).toBe(false)
    }
  })

  it('evaluates exactly with declared precision and detects missing inputs and division by zero', () => {
    const parsed = parseMetricFormula('a / b + c')
    expect(parsed.ok).toBe(true)
    if (!parsed.ok) return
    const ok = evaluateMetricFormula(parsed.node, new Map([['a', '10'], ['b', '4'], ['c', '0.005']]), 2)
    expect(ok).toEqual({ status: 'OK', value: '2.51' })

    expect(evaluateMetricFormula(parsed.node, new Map([['a', '10'], ['b', null], ['c', '0']]), 2)).toEqual({
      status: 'MISSING',
      missing: ['b'],
    })
    expect(evaluateMetricFormula(parsed.node, new Map([['a', '10'], ['b', '0'], ['c', '0']]), 2)).toEqual({
      status: 'DIVISION_BY_ZERO',
    })
  })

  it('rounds half away from zero and formats fixed precision', () => {
    expect(evaluateMetricFormula(parseOk('a / b').node, new Map([['a', '0.005'], ['b', '1']]), 2)).toEqual({ status: 'OK', value: '0.01' })
    expect(evaluateMetricFormula(parseOk('a / b').node, new Map([['a', '-0.005'], ['b', '1']]), 2)).toEqual({ status: 'OK', value: '-0.01' })
  })
})

describe('exact decimal helpers', () => {
  it('computes without binary floating point drift', () => {
    expect(canonicalDecimalString(addDecimal({ coefficient: 1n, scale: 1 }, { coefficient: 2n, scale: 1 }))).toBe('0.3')
    expect(canonicalDecimalString(subtractDecimal({ coefficient: 3n, scale: 1 }, { coefficient: 1n, scale: 1 }))).toBe('0.2')
    expect(formatDecimal({ coefficient: 1235n, scale: 3 }, 2)).toBe('1.24')
    expect(formatDecimal(roundDecimal({ coefficient: -1235n, scale: 3 }, 2), 2)).toBe('-1.24')
    expect(divideDecimal({ coefficient: 1n, scale: 0 }, { coefficient: 3n, scale: 0 }, 4)).toEqual({ coefficient: 3333n, scale: 4 })
    expect(divideDecimal({ coefficient: 1n, scale: 0 }, { coefficient: 0n, scale: 0 }, 4)).toBeNull()
    expect(compareDecimal({ coefficient: 100n, scale: 2 }, { coefficient: 1n, scale: 0 })).toBe(0)
    expect(parseDecimal('not-a-number')).toBeNull()
  })
})

describe('metric definition validation', () => {
  it('accepts event-sourced metrics and acyclic derived metrics with formulas', () => {
    const issues = validateMetricDefinitions([
      definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] }),
      definition({ metricKey: 'tx_amount', aggregation: 'SUM', unit: 'CNY', inputRefs: ['event:TRANSACTION.amount'] }),
      definition({ metricKey: 'tx_rate', type: 'RATIO', aggregation: 'RATIO', inputRefs: ['event:TRANSACTION', 'event:API_ACCESS'] }),
      definition({
        metricKey: 'tx_amount_per_count',
        type: 'DERIVED',
        aggregation: 'AVG',
        inputRefs: ['tx_amount', 'tx_count'],
        formulaRef: 'tx_amount / tx_count',
      }),
    ])
    expect(issues).toEqual([])
  })

  it('requires a formula for derived metrics and rejects formulas on event metrics', () => {
    const missing = validateMetricDefinitions([
      definition({ metricKey: 'ratio', type: 'DERIVED', inputRefs: ['tx_count'] }),
    ])
    expect(codes(missing)).toContain('DERIVED_METRIC_MISSING_FORMULA')

    const misplaced = validateMetricDefinitions([
      definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'], formulaRef: 'tx_count + 1' }),
    ])
    expect(codes(misplaced)).toContain('FORMULA_ON_NON_DERIVED_METRIC')
  })

  it('rejects formulas that reference undeclared inputs or non-arithmetic code', () => {
    const undeclared = validateMetricDefinitions([
      definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] }),
      definition({ metricKey: 'ratio', type: 'DERIVED', inputRefs: ['tx_count'], formulaRef: 'tx_count / tx_volume' }),
    ])
    expect(codes(undeclared)).toContain('FORMULA_UNDECLARED_INPUT')

    const code = validateMetricDefinitions([
      definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] }),
      definition({ metricKey: 'ratio', type: 'DERIVED', inputRefs: ['tx_count'], formulaRef: 'tx_count; process.exit(1)' }),
    ])
    expect(codes(code)).toContain('INVALID_METRIC_FORMULA')
  })

  it('rejects SQL-like input references, fieldless value aggregations, and malformed ratios', () => {
    const issues = validateMetricDefinitions([
      definition({ metricKey: 'bad_ref', inputRefs: ['ref-m-1'] }),
      definition({ metricKey: 'bad_sum', aggregation: 'SUM', inputRefs: ['event:TRANSACTION'] }),
      definition({ metricKey: 'bad_ratio', aggregation: 'RATIO', inputRefs: ['event:TRANSACTION'] }),
      definition({ metricKey: 'bad_ratio_field', aggregation: 'RATIO', inputRefs: ['event:TRANSACTION.amount', 'event:API_ACCESS'] }),
    ])
    const found = codes(issues)
    expect(found.filter(code => code === 'INVALID_METRIC_INPUT_REF').length).toBeGreaterThanOrEqual(2)
    expect(found).toContain('METRIC_INPUT_REF_FIELD_REQUIRED')
    expect(found).toContain('RATIO_METRIC_REQUIRES_TWO_INPUTS')
  })

  it('detects derived dependency cycles', () => {
    const issues = validateMetricDefinitions([
      definition({ metricKey: 'a', type: 'DERIVED', inputRefs: ['b'], formulaRef: 'b + 1' }),
      definition({ metricKey: 'b', type: 'DERIVED', inputRefs: ['a'], formulaRef: 'a + 1' }),
    ])
    expect(codes(issues)).toContain('METRIC_DEPENDENCY_CYCLE')
  })

  it('reports unknown derived inputs', () => {
    const issues = validateMetricDefinitions([
      definition({ metricKey: 'ratio', type: 'DERIVED', inputRefs: ['missing'], formulaRef: 'missing + 1' }),
    ])
    expect(codes(issues)).toContain('UNKNOWN_METRIC_REF')
  })
})
