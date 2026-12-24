import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  eventSchema,
  type DataQuality,
  type EntityScope,
  type Metric,
  type RiskMonitorEvent,
  type RuleAst,
  type RuleConfig,
  type RuleMetricDefinitionView,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  RuleEngineError,
  computeRuleSetVersion,
  evaluateRuleSet,
  parseRuleEvaluationRequest,
  parseRuleSet,
  type RuleOperationRecord,
} from '../src/rule-engine.ts'

const T0 = '2026-01-01T00:00:00.000Z'
const WINDOW: Window = { start: T0, end: '2026-01-01T01:00:00.000Z' }

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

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

function definition(metricKey: string, overrides: Partial<RuleMetricDefinitionView> = {}): RuleMetricDefinitionView {
  return {
    metricKey,
    version: '1',
    type: 'COUNTER',
    unit: 'count',
    aggregation: 'COUNT',
    inputRefs: [],
    ...overrides,
  }
}

function metric(
  metricKey: string,
  value: number | string | null,
  overrides: {
    readonly window?: Window
    readonly aggregation?: Metric['aggregation']
    readonly unit?: string
    readonly subjectId?: string
    readonly status?: DataQuality['status']
    readonly sampleCount?: number
  } = {},
): Metric {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-metric',
    metricId: `metric-${metricKey}-${overrides.window?.start ?? WINDOW.start}`,
    metricKey,
    metricVersion: '1',
    subjectType: 'ACCOUNT',
    subjectId: overrides.subjectId ?? 'acct-1',
    window: overrides.window ?? WINDOW,
    value,
    unit: overrides.unit ?? 'count',
    precision: 0,
    aggregation: overrides.aggregation ?? 'COUNT',
    sampleCount: overrides.sampleCount ?? 1,
    dimensions: {},
    calculationId: 'calc-1',
    calculationVersion: '1',
    dataQuality: quality(overrides.status),
    computedAt: T0,
    sourceVersions: { 'src-mysql': 'v1' },
  }
}

function rule(when: RuleAst, overrides: Partial<RuleConfig> = {}): RuleConfig {
  return {
    ruleId: 'r-1',
    version: '1',
    name: 'Test rule',
    category: 'BR-001',
    entityType: 'RISK_EVENT',
    when,
    score: 50,
    priority: 10,
    enabled: true,
    ...overrides,
  }
}

function event(
  eventId: string,
  eventType: RiskMonitorEvent['eventType'],
  eventTime: string,
  payload: Record<string, unknown> = {},
): RiskMonitorEvent {
  return eventSchema.parse({
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: `audit-${eventId}`,
    eventId,
    sourceId: 'src-http',
    sourceType: 'HTTP',
    subjectType: 'ACCOUNT',
    subjectId: 'acct-1',
    eventType,
    eventTime,
    collectedAt: eventTime,
    ingestedAt: eventTime,
    payloadHash: sha256(eventId),
    sourceReference: { logSourceId: 'api-gateway' },
    sourceVersion: 'v1',
    idempotencyKey: `idem-${eventId}`,
    idempotencyKeyHash: sha256(eventId),
    quality: quality(),
    status: 'ACCEPTED',
    lifecycleRef: `lifecycle-${eventId}`,
    payload,
  })
}

function apiEvent(eventId: string, eventTime: string, requestStage: string): RiskMonitorEvent {
  return event(eventId, 'API_ACCESS', eventTime, {
    requestId: `req-${eventId}`,
    apiId: 'api-1',
    apiPath: '/orders',
    httpMethod: 'POST',
    apiCategory: 'order',
    requestStage,
    subjectId: 'acct-1',
    accountId: 'acct-1',
    sourceIp: '10.0.0.1',
    authResult: 'SUCCESS',
    responseStatus: 200,
    businessResult: 'SUCCESS',
    latencyMs: 10,
    timeout: false,
  })
}

function loginEvent(eventId: string, eventTime: string): RiskMonitorEvent {
  return event(eventId, 'LOGIN', eventTime, {
    subjectId: 'acct-1',
    accountId: 'acct-1',
    authResult: 'SUCCESS',
    failureReason: null,
    sourceIp: '10.0.0.1',
    deviceId: null,
    channel: 'WEB',
    applicationId: 'app-1',
    traceId: null,
  })
}

function transactionEvent(eventId: string, eventTime: string): RiskMonitorEvent {
  return event(eventId, 'TRANSACTION', eventTime, {
    transactionId: `tx-${eventId}`,
    customerId: 'cust-1',
    accountId: 'acct-1',
    amount: '10.50',
    currency: 'CNY',
    scale: 2,
    transactionStatus: 'SUCCESS',
    transactionType: 'DEBIT',
    transactionTime: eventTime,
  })
}

const METRIC_DEFINITIONS = [definition('tx-count'), definition('tx-amount', { aggregation: 'SUM' })]

function evaluate(
  rules: readonly RuleConfig[],
  metricResults: readonly Metric[],
  extra: {
    readonly events?: readonly RiskMonitorEvent[]
    readonly operations?: readonly RuleOperationRecord[]
    readonly entityScope?: EntityScope
  } = {},
) {
  return evaluateRuleSet({
    rules,
    metricDefinitions: METRIC_DEFINITIONS,
    registeredOperations: ['op-login', 'op-transfer', 'op-withdraw'],
    window: WINDOW,
    metricResults,
    computedAt: '2026-01-01T01:00:00.000Z',
    ...extra,
  })
}

describe('rule engine parsing and validation', () => {
  it('rejects unknown nodes, arbitrary expressions, and invalid fields', () => {
    const options = { metricDefinitions: METRIC_DEFINITIONS, registeredOperations: ['op-login'] }
    const invalidInputs: unknown[] = [
      [{
        ruleId: 'r-1',
        version: '1',
        name: 'Test rule',
        category: 'BR-001',
        entityType: 'RISK_EVENT',
        when: { kind: 'eval', expression: '1 + 1' },
        score: 50,
        priority: 10,
        enabled: true,
      }],
      [rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 }, { score: 0 })],
      [rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 }, { priority: 101 })],
      [
        rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 }, { ruleId: 'dup' }),
        rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 }, { ruleId: 'dup' }),
      ],
      [rule({ kind: 'compare', metric: 'missing-metric', op: 'gt', value: 1 })],
      [rule({ kind: 'constant', type: 'NUMBER', value: 'text' })],
      [rule({ kind: 'operationCombination', operations: ['op-unknown'], mode: 'ALL', window: '5m', groupBy: ['SUBJECT'] })],
    ]
    for (const input of invalidInputs) {
      const result = parseRuleSet(input, options)
      expect(result.ok).toBe(false)
      if (!result.ok) expect(result.issues.length).toBeGreaterThan(0)
    }
    const valid = parseRuleSet([rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 })], options)
    expect(valid.ok).toBe(true)
  })

  it('computes a deterministic rule set version independent of rule order', () => {
    const first = rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 }, { ruleId: 'r-a' })
    const second = rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 2 }, { ruleId: 'r-b' })
    const versionA = computeRuleSetVersion([first, second])
    const versionB = computeRuleSetVersion([second, first])
    expect(versionA).toBe(versionB)
    expect(versionA).not.toBe(computeRuleSetVersion([first, { ...second, version: '2' }]))
    expect(versionA).toMatch(/^[0-9a-f]{64}$/)
  })

  it('rejects evaluation requests that try to select rules or override outcomes', () => {
    const request = { ruleProfileId: 'rp-1', window: WINDOW, input: { metricResultRef: 'mr-1' } }
    expect(parseRuleEvaluationRequest(request)).toEqual(request)
    for (const forbidden of [
      { ruleId: 'r-1' },
      { threshold: 5 },
      { expression: 'metric > 1' },
      { score: 100 },
      { severity: 'CRITICAL' },
      { targetState: 'CONFIRMED' },
    ]) {
      expect(() => parseRuleEvaluationRequest({ ...request, ...forbidden })).toThrow(RuleEngineError)
    }
  })
})

describe('rule evaluation', () => {
  it('returns HIT with score and NO_HIT without score or severity', () => {
    const rules = [rule({ kind: 'compare', metric: 'tx-count', op: 'gte', value: 5 })]
    const hit = evaluate(rules, [metric('tx-count', 5)])
    expect(hit.evaluations[0]).toMatchObject({ ruleId: 'r-1', status: 'HIT', score: 50 })
    const miss = evaluate(rules, [metric('tx-count', 3)])
    expect(miss.evaluations[0]).toMatchObject({ ruleId: 'r-1', status: 'NO_HIT' })
    expect('score' in miss.evaluations[0]!).toBe(false)
    expect('severity' in miss.evaluations[0]!).toBe(false)
  })

  it('treats missing, null, and INVALID metrics as INSUFFICIENT_DATA instead of zero', () => {
    const rules = [rule({ kind: 'compare', metric: 'tx-count', op: 'eq', value: 0 })]
    expect(evaluate(rules, []).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
    expect(evaluate(rules, [metric('tx-count', null)]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
    expect(evaluate(rules, [metric('tx-count', 0, { status: 'INVALID' })]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
    expect(evaluate(rules, [metric('tx-count', 0, { status: 'STALE' })]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
  })

  it('propagates tri-value logic through all, any, not, and nested nodes', () => {
    const trueNode: RuleAst = { kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 }
    const falseNode: RuleAst = { kind: 'compare', metric: 'tx-count', op: 'gt', value: 100 }
    const unknownNode: RuleAst = { kind: 'compare', metric: 'tx-amount', op: 'gt', value: 1 }
    expect(evaluate([rule({ kind: 'all', nodes: [trueNode, unknownNode] })], [metric('tx-count', 5)]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
    expect(evaluate([rule({ kind: 'any', nodes: [trueNode, unknownNode] })], [metric('tx-count', 5)]).evaluations[0]?.status).toBe('HIT')
    expect(evaluate([rule({ kind: 'any', nodes: [falseNode, unknownNode] })], [metric('tx-count', 5)]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
    expect(evaluate([rule({ kind: 'not', node: unknownNode })], [metric('tx-count', 5)]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
    expect(evaluate([rule({ kind: 'not', node: falseNode })], [metric('tx-count', 5)]).evaluations[0]?.status).toBe('HIT')
  })

  it('evaluates between, in, exists, constant, metricRef, threshold, and windowAggregate', () => {
    const cases: readonly [RuleAst, Metric | undefined, 'HIT' | 'NO_HIT' | 'INSUFFICIENT_DATA'][] = [
      [{ kind: 'between', metric: 'tx-count', min: 2, max: 4 }, metric('tx-count', 3), 'HIT'],
      [{ kind: 'in', metric: 'tx-count', values: [1, 3] }, metric('tx-count', 3), 'HIT'],
      [{ kind: 'exists', metric: 'tx-count' }, metric('tx-count', 0), 'HIT'],
      [{ kind: 'constant', type: 'BOOLEAN', value: true }, undefined, 'HIT'],
      [{ kind: 'all', nodes: [{ kind: 'metricRef', metricKey: 'tx-count' }, { kind: 'threshold', metric: 'tx-count', op: 'gt', value: 2 }] }, metric('tx-count', 3), 'HIT'],
      [{ kind: 'windowAggregate', metric: 'tx-count', aggregation: 'COUNT', window: '1h' }, metric('tx-count', 3), 'HIT'],
    ]
    for (const [when, result, expected] of cases) {
      const evaluation = evaluate([rule(when)], result === undefined ? [] : [result]).evaluations[0]
      expect(evaluation?.status).toBe(expected)
    }
    expect(evaluate([rule({ kind: 'exists', metric: 'tx-count' })], []).evaluations[0]?.status).toBe('NO_HIT')
    expect(evaluate([rule({ kind: 'windowAggregate', metric: 'tx-count', aggregation: 'SUM', window: '1h' })], [metric('tx-count', 3)]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
  })

  it('evaluates sequence in ANY_ORDER and ORDERED modes', () => {
    const events = [
      loginEvent('e1', '2026-01-01T00:10:00.000Z'),
      transactionEvent('e2', '2026-01-01T00:11:00.000Z'),
    ]
    const anyOrder = rule({ kind: 'sequence', events: ['LOGIN', 'TRANSACTION'], count: 1, window: '1h', order: 'ANY_ORDER' })
    const ordered = rule({ kind: 'sequence', events: ['TRANSACTION', 'LOGIN'], count: 1, window: '1h', order: 'ORDERED' })
    expect(evaluate([anyOrder], [], { events }).evaluations[0]?.status).toBe('HIT')
    expect(evaluate([ordered], [], { events }).evaluations[0]?.status).toBe('NO_HIT')
    expect(evaluate([anyOrder], [], { events: [] }).evaluations[0]?.status).toBe('NO_HIT')
  })

  it('uses nearest-rank quantiles for interval statistics', () => {
    const events = [
      apiEvent('a1', '2026-01-01T00:00:00.000Z', 'REQUEST_RECEIVED'),
      apiEvent('a2', '2026-01-01T00:00:00.100Z', 'REQUEST_RECEIVED'),
      apiEvent('a3', '2026-01-01T00:00:00.300Z', 'REQUEST_RECEIVED'),
      apiEvent('a4', '2026-01-01T00:00:00.600Z', 'REQUEST_RECEIVED'),
      apiEvent('a5', '2026-01-01T00:00:01.000Z', 'REQUEST_RECEIVED'),
      apiEvent('a6', '2026-01-01T00:00:01.500Z', 'REQUEST_RECEIVED'),
    ]
    const p50 = rule({ kind: 'interval', eventType: 'API_ACCESS', fromStage: 'REQUEST_RECEIVED', statistic: 'P50', window: '1h', op: 'eq', value: 300 })
    expect(evaluate([p50], [], { events }).evaluations[0]?.status).toBe('HIT')
    const p90 = rule({ kind: 'interval', eventType: 'API_ACCESS', fromStage: 'REQUEST_RECEIVED', statistic: 'P90', window: '1h', op: 'eq', value: 500 })
    expect(evaluate([p90], [], { events }).evaluations[0]?.status).toBe('HIT')
  })

  it('returns INSUFFICIENT_DATA for missing or unordered interval timestamps', () => {
    const intervalRule = rule({ kind: 'interval', eventType: 'API_ACCESS', fromStage: 'REQUEST_RECEIVED', statistic: 'MAX', window: '1h', op: 'gt', value: 0 })
    expect(evaluate([intervalRule], [], { events: [apiEvent('a1', '2026-01-01T00:00:00.000Z', 'REQUEST_RECEIVED')] }).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
    const unordered = [
      apiEvent('a2', '2026-01-01T00:00:02.000Z', 'REQUEST_RECEIVED'),
      apiEvent('a1', '2026-01-01T00:00:01.000Z', 'REQUEST_RECEIVED'),
    ]
    expect(evaluate([intervalRule], [], { events: unordered }).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
  })

  it('evaluates operationCombination and ignores undeclared operations in operationFlow', () => {
    const operations: readonly RuleOperationRecord[] = [
      { operation: 'op-login', subjectId: 'acct-1', accountId: 'acct-1', occurredAt: '2026-01-01T00:10:00.000Z' },
      { operation: 'op-transfer', subjectId: 'acct-1', accountId: 'acct-1', occurredAt: '2026-01-01T00:11:00.000Z' },
      { operation: 'op-other', subjectId: 'acct-1', accountId: 'acct-1', occurredAt: '2026-01-01T00:12:00.000Z' },
    ]
    const combination = rule({ kind: 'operationCombination', operations: ['op-login', 'op-transfer'], mode: 'ALL', window: '1h', groupBy: ['ACCOUNT'] })
    expect(evaluate([combination], [], { operations }).evaluations[0]?.status).toBe('HIT')
    const flow = rule({
      kind: 'operationFlow',
      stages: [{ operation: 'op-transfer', minCount: 1 }, { operation: 'op-login' }],
      order: 'ORDERED',
      window: '1h',
      violation: 'OUT_OF_ORDER',
    })
    expect(evaluate([flow], [], { operations }).evaluations[0]?.status).toBe('HIT')
    const nonViolation = rule({
      kind: 'operationFlow',
      stages: [{ operation: 'op-login' }, { operation: 'op-transfer' }],
      order: 'ORDERED',
      window: '1h',
      violation: 'OUT_OF_ORDER',
    })
    expect(evaluate([nonViolation], [], { operations }).evaluations[0]?.status).toBe('NO_HIT')
  })

  it('evaluates historicalMean and movingAverage against baseline windows', () => {
    const baseline: Window = { start: '2025-12-31T23:00:00.000Z', end: T0 }
    const historical = rule({
      kind: 'historicalMean',
      metric: 'tx-count',
      baselineWindow: '1h',
      minSamples: 1,
      op: 'gt',
      multiplier: 2,
    })
    expect(evaluate([historical], [metric('tx-count', 10, { window: baseline }), metric('tx-count', 30)]).evaluations[0]?.status).toBe('HIT')
    expect(evaluate([historical], [metric('tx-count', 10, { window: baseline }), metric('tx-count', 15)]).evaluations[0]?.status).toBe('NO_HIT')
    expect(evaluate([historical], [metric('tx-count', 30)]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')

    const previous: Window = { start: '2025-12-31T23:00:00.000Z', end: T0 }
    const moving = rule({
      kind: 'movingAverage',
      metric: 'tx-count',
      window: '1h',
      samples: 1,
      minSamples: 1,
      op: 'gt',
      multiplier: 1.5,
    })
    expect(evaluate([moving], [metric('tx-count', 10, { window: previous }), metric('tx-count', 20)]).evaluations[0]?.status).toBe('HIT')
    expect(evaluate([moving], [metric('tx-count', 20)]).evaluations[0]?.status).toBe('INSUFFICIENT_DATA')
  })

  it('records rule set version, per-rule version, metric versions, and data quality deterministically', () => {
    const rules = [rule({ kind: 'compare', metric: 'tx-count', op: 'gt', value: 1 })]
    const first = evaluate(rules, [metric('tx-count', 5)])
    const second = evaluate(rules, [metric('tx-count', 5)])
    expect(first).toEqual(second)
    expect(first.ruleSetVersion).toBe(computeRuleSetVersion(rules))
    expect(first.evaluations[0]).toMatchObject({ ruleId: 'r-1', ruleVersion: '1', status: 'HIT' })
    expect(first.inputMetricVersions).toEqual({ 'tx-count': '1' })
    expect(first.dataQuality.status).toBe('NORMAL')
    expect(first.evaluations[0]?.dataQuality.status).toBe('NORMAL')
  })
})
