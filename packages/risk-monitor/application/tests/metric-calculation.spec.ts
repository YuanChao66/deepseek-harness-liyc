import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  computeIdempotencyKeyHash,
  eventSchema,
  type DataQuality,
  type MetricDefinitionConfig,
  type RiskMonitorEvent,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { calculateMetrics, resolveMetricSelection } from '../src/metric-calculation.ts'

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

function definition(overrides: Partial<MetricDefinitionConfig> & { metricKey: string }): MetricDefinitionConfig {
  return {
    version: '1',
    type: 'COUNTER',
    unit: 'count',
    precision: 0,
    aggregation: 'COUNT',
    inputRefs: [],
    status: 'ACTIVE',
    ...overrides,
  }
}

interface EventOverrides {
  readonly eventId: string
  readonly eventTime?: string
  readonly ingestedAt?: string
  readonly amount?: string
  readonly currency?: string
  readonly status?: RiskMonitorEvent['status']
  readonly sourceId?: string
  readonly sourceVersion?: string
  readonly payloadHash?: string
  readonly quality?: DataQuality['status']
}

function transactionEvent(overrides: EventOverrides): RiskMonitorEvent {
  const eventTime = overrides.eventTime ?? '2026-01-01T00:10:00.000Z'
  return eventSchema.parse({
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: `audit-${overrides.eventId}`,
    eventId: overrides.eventId,
    sourceId: overrides.sourceId ?? 'src-mysql',
    sourceType: 'MYSQL',
    subjectType: 'ACCOUNT',
    subjectId: 'acct-1',
    eventType: 'TRANSACTION',
    eventTime,
    collectedAt: eventTime,
    ingestedAt: overrides.ingestedAt ?? eventTime,
    payloadHash: overrides.payloadHash ?? sha256(overrides.eventId),
    sourceReference: { table: 'transactions' },
    sourceVersion: overrides.sourceVersion ?? 'v1',
    idempotencyKey: `idem-${overrides.eventId}`,
    idempotencyKeyHash: sha256(overrides.eventId),
    quality: quality(overrides.quality),
    status: overrides.status ?? 'ACCEPTED',
    lifecycleRef: `lifecycle-${overrides.eventId}`,
    payload: {
      transactionId: `tx-${overrides.eventId}`,
      customerId: 'cust-1',
      accountId: 'acct-1',
      amount: overrides.amount ?? '10.50',
      currency: overrides.currency ?? 'CNY',
      scale: 2,
      transactionStatus: 'SUCCESS',
      transactionType: 'DEBIT',
      transactionTime: eventTime,
    },
  })
}

function apiEvent(eventId: string, latencyMs: number, overrides: { eventTime?: string; ingestedAt?: string } = {}): RiskMonitorEvent {
  const eventTime = overrides.eventTime ?? '2026-01-01T00:10:00.000Z'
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
    eventType: 'API_ACCESS',
    eventTime,
    collectedAt: eventTime,
    ingestedAt: overrides.ingestedAt ?? eventTime,
    payloadHash: sha256(eventId),
    sourceReference: { logSourceId: 'api-gateway' },
    sourceVersion: 'v1',
    idempotencyKey: `idem-${eventId}`,
    idempotencyKeyHash: sha256(eventId),
    quality: quality(),
    status: 'ACCEPTED',
    lifecycleRef: `lifecycle-${eventId}`,
    payload: {
      requestId: `req-${eventId}`,
      apiId: 'api-1',
      apiPath: '/orders',
      httpMethod: 'GET',
      apiCategory: 'order',
      requestStage: 'BUSINESS_COMPLETED',
      subjectId: 'acct-1',
      accountId: 'acct-1',
      sourceIp: '10.0.0.1',
      authResult: 'SUCCESS',
      responseStatus: 200,
      businessResult: 'SUCCESS',
      latencyMs,
      timeout: false,
    },
  })
}

function systemMetricEvent(eventId: string, metricKey: string, value: string | null): RiskMonitorEvent {
  return eventSchema.parse({
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: `audit-${eventId}`,
    eventId,
    sourceId: 'src-ssh',
    sourceType: 'SSH',
    subjectType: 'COMPONENT',
    subjectId: 'tomcat-1',
    eventType: 'SYSTEM_METRIC',
    eventTime: '2026-01-01T00:30:00.000Z',
    collectedAt: '2026-01-01T00:30:01.000Z',
    ingestedAt: '2026-01-01T00:30:02.000Z',
    payloadHash: sha256(eventId),
    sourceReference: { logSourceId: 'ssh-1' },
    sourceVersion: 'v1',
    idempotencyKey: `idem-${eventId}`,
    idempotencyKeyHash: sha256(eventId),
    quality: quality(),
    status: 'ACCEPTED',
    lifecycleRef: `lifecycle-${eventId}`,
    payload: {
      component: 'TOMCAT',
      targetId: 'tomcat-1',
      metricKey,
      value,
      unit: 'percent',
      window: { start: '2026-01-01T00:25:00.000Z', end: '2026-01-01T00:30:00.000Z' },
      sampleCount: 5,
      dataQuality: quality(),
    },
  })
}

function baseInput(definitions: readonly MetricDefinitionConfig[], events: readonly RiskMonitorEvent[]) {
  return {
    definitions,
    window: WINDOW,
    dimensions: {},
    inputRefs: ['event:TRANSACTION'],
    events,
    lateData: null,
    timezone: 'Asia/Shanghai',
    computedAt: '2026-01-01T01:05:00.000Z',
    subjectType: 'GLOBAL',
    subjectId: 'DEFAULT',
  }
}

describe('metric calculation window and missing data', () => {
  it('computes over the half-open window [start, end)', () => {
    const events = [
      transactionEvent({ eventId: 'before', eventTime: '2025-12-31T23:59:59.999Z' }),
      transactionEvent({ eventId: 'at-start', eventTime: '2026-01-01T00:00:00.000Z' }),
      transactionEvent({ eventId: 'inside', eventTime: '2026-01-01T00:30:00.000Z' }),
      transactionEvent({ eventId: 'at-end', eventTime: '2026-01-01T01:00:00.000Z' }),
    ]
    const output = calculateMetrics(baseInput([definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] })], events))
    expect(output.metrics[0]?.value).toBe(2)
    expect(output.metrics[0]?.sampleCount).toBe(2)
  })

  it('reports missing data as null, never zero', () => {
    const output = calculateMetrics(baseInput([definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] })], []))
    const metric = output.metrics[0]
    expect(metric?.value).toBeNull()
    expect(metric?.sampleCount).toBe(0)
    expect(metric?.dataQuality.status).toBe('PARTIAL')
    expect(metric?.dataQuality.reasons).toContain('NO_MATCHING_EVENTS')
    expect(output.warnings.some(warning => warning.includes('value is null'))).toBe(true)
  })

  it('ignores non-accepted events', () => {
    const events = [
      transactionEvent({ eventId: 'accepted' }),
      transactionEvent({ eventId: 'quarantined', status: 'QUARANTINED' }),
      transactionEvent({ eventId: 'rejected', status: 'REJECTED' }),
    ]
    const output = calculateMetrics(baseInput([definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] })], events))
    expect(output.metrics[0]?.value).toBe(1)
  })
})

describe('metric values, precision, and data quality', () => {
  it('sums amounts as fixed-point decimal strings', () => {
    const events = [
      transactionEvent({ eventId: 'e1', amount: '10.10' }),
      transactionEvent({ eventId: 'e2', amount: '20.20' }),
      transactionEvent({ eventId: 'e3', amount: '0.01' }),
    ]
    const output = calculateMetrics(baseInput([
      definition({ metricKey: 'tx_amount', type: 'GAUGE', aggregation: 'SUM', unit: 'CNY', precision: 2, inputRefs: ['event:TRANSACTION.amount'] }),
    ], events))
    expect(output.metrics[0]?.value).toBe('30.31')
    expect(typeof output.metrics[0]?.value).toBe('string')
    expect(output.metrics[0]?.sampleCount).toBe(3)
    expect(output.metrics[0]?.unit).toBe('CNY')
    expect(output.metrics[0]?.precision).toBe(2)
  })

  it('rounds averages and rates to the declared precision', () => {
    const events = [apiEvent('a1', 100), apiEvent('a2', 101)]
    const average = calculateMetrics(baseInput([
      definition({ metricKey: 'latency_avg', type: 'GAUGE', aggregation: 'AVG', unit: 'ms', precision: 1, inputRefs: ['event:API_ACCESS.latencyMs'] }),
    ], events))
    expect(average.metrics[0]?.value).toBe(100.5)

    const rounded = calculateMetrics(baseInput([
      definition({ metricKey: 'latency_avg', type: 'GAUGE', aggregation: 'AVG', unit: 'ms', precision: 0, inputRefs: ['event:API_ACCESS.latencyMs'] }),
    ], events))
    expect(rounded.metrics[0]?.value).toBe(101)

    const rate = calculateMetrics(baseInput([
      definition({ metricKey: 'tx_rate', type: 'RATE', aggregation: 'RATE', unit: 'per-second', precision: 4, inputRefs: ['event:TRANSACTION'] }),
    ], [transactionEvent({ eventId: 'e1' })]))
    expect(rate.metrics[0]?.value).toBe(0.0003)
  })

  it('treats division by zero as INVALID with a null value', () => {
    const events = [transactionEvent({ eventId: 'e1' }), transactionEvent({ eventId: 'e2' })]
    const output = calculateMetrics(baseInput([
      definition({ metricKey: 'tx_ratio', type: 'RATIO', aggregation: 'RATIO', unit: 'ratio', precision: 4, inputRefs: ['event:TRANSACTION', 'event:API_ACCESS'] }),
    ], events))
    const metric = output.metrics[0]
    expect(metric?.value).toBeNull()
    expect(metric?.dataQuality.status).toBe('INVALID')
    expect(metric?.dataQuality.reasons).toContain('DIVISION_BY_ZERO')
  })

  it('reports a currency mismatch as INVALID instead of summing across currencies', () => {
    const events = [
      transactionEvent({ eventId: 'e1', amount: '10.00', currency: 'CNY' }),
      transactionEvent({ eventId: 'e2', amount: '10.00', currency: 'USD' }),
    ]
    const output = calculateMetrics(baseInput([
      definition({ metricKey: 'tx_amount', type: 'GAUGE', aggregation: 'SUM', unit: 'CNY', precision: 2, inputRefs: ['event:TRANSACTION.amount'] }),
    ], events))
    const metric = output.metrics[0]
    expect(metric?.value).toBeNull()
    expect(metric?.dataQuality.status).toBe('INVALID')
    expect(metric?.dataQuality.reasons).toContain('CURRENCY_MISMATCH')
  })

  it('warns when a value leaves the declared valid range', () => {
    const output = calculateMetrics(baseInput([
      definition({
        metricKey: 'tx_count',
        inputRefs: ['event:TRANSACTION'],
        validRange: { min: 100 },
      }),
    ], [transactionEvent({ eventId: 'e1' })]))
    expect(output.metrics[0]?.value).toBe(1)
    expect(output.metrics[0]?.dataQuality.reasons).toContain('VALUE_OUT_OF_RANGE')
    expect(output.warnings.some(warning => warning.includes('below validRange.min'))).toBe(true)
  })

  it('combines event quality, freshness, and source versions into the metric', () => {
    const events = [
      transactionEvent({ eventId: 'e1', quality: 'STALE', sourceId: 'src-a', sourceVersion: 'v2' }),
      transactionEvent({ eventId: 'e2', quality: 'NORMAL', sourceId: 'src-b', sourceVersion: 'v1' }),
    ]
    const output = calculateMetrics(baseInput([definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] })], events))
    const metric = output.metrics[0]
    expect(metric?.dataQuality.status).toBe('STALE')
    expect(metric?.dataQuality.freshness).not.toBeNull()
    expect(metric?.dataQuality.sampledAt).toBe('2026-01-01T01:05:00.000Z')
    expect(metric?.sourceVersions['src-a']).toBe(`v2:${events[0]?.payloadHash}`)
    expect(metric?.sourceVersions['src-b']).toBe(`v1:${events[1]?.payloadHash}`)
  })
})

describe('derived metrics and lineage', () => {
  const txCount = definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] })
  const apiCount = definition({ metricKey: 'api_count', inputRefs: ['event:API_ACCESS'] })
  const ratio = definition({
    metricKey: 'tx_per_api',
    type: 'DERIVED',
    aggregation: 'AVG',
    precision: 4,
    inputRefs: ['tx_count', 'api_count'],
    formulaRef: 'tx_count / api_count',
  })

  it('evaluates derived formulas over computed input metrics with lineage', () => {
    const events = [
      transactionEvent({ eventId: 'e1' }),
      transactionEvent({ eventId: 'e2' }),
      apiEvent('a1', 100),
    ]
    const output = calculateMetrics(baseInput([txCount, apiCount, ratio], events))
    const derived = output.metrics[2]
    expect(derived?.metricKey).toBe('tx_per_api')
    expect(derived?.value).toBe(2)
    expect(derived?.sampleCount).toBe(1)
    expect(derived?.sourceVersions['metric:tx_count']).toBe(output.metrics[0]?.calculationVersion)
    expect(derived?.sourceVersions['metric:api_count']).toBe(output.metrics[1]?.calculationVersion)
  })

  it('marks a derived metric PARTIAL when an input metric is missing', () => {
    const output = calculateMetrics(baseInput([txCount, apiCount, ratio], [transactionEvent({ eventId: 'e1' })]))
    const derived = output.metrics[2]
    expect(derived?.value).toBeNull()
    expect(derived?.dataQuality.status).toBe('PARTIAL')
    expect(derived?.dataQuality.reasons).toContain('MISSING_INPUT_METRIC')
    expect(derived?.dataQuality.missingFields).toContain('api_count')
  })

  it('marks a derived metric INVALID when its formula divides by zero', () => {
    const events = [transactionEvent({ eventId: 'e1' })]
    const zero = definition({
      metricKey: 'zero_count',
      type: 'DERIVED',
      aggregation: 'AVG',
      inputRefs: ['tx_count'],
      formulaRef: 'tx_count - tx_count',
    })
    const derived = definition({
      metricKey: 'tx_per_zero',
      type: 'DERIVED',
      aggregation: 'AVG',
      precision: 4,
      inputRefs: ['tx_count', 'zero_count'],
      formulaRef: 'tx_count / zero_count',
    })
    const output = calculateMetrics(baseInput([txCount, zero, derived], events))
    const metric = output.metrics[2]
    expect(metric?.value).toBeNull()
    expect(metric?.dataQuality.status).toBe('INVALID')
    expect(metric?.dataQuality.reasons).toContain('DIVISION_BY_ZERO')
  })

  it('resolves selection closures in dependency order and rejects unknown or deprecated definitions', () => {
    const selected = resolveMetricSelection([txCount, apiCount, ratio], ['tx_per_api'])
    expect(selected.ok).toBe(true)
    if (selected.ok) expect(selected.definitions.map(item => item.metricKey)).toEqual(['tx_count', 'api_count', 'tx_per_api'])

    const unknown = resolveMetricSelection([txCount], ['missing'])
    expect(unknown.ok).toBe(false)
    if (!unknown.ok) expect(unknown.issues[0]?.code).toBe('METRIC_NOT_FOUND')

    const deprecated = resolveMetricSelection([{ ...txCount, status: 'DEPRECATED' }], ['tx_count'])
    expect(deprecated.ok).toBe(false)
    if (!deprecated.ok) expect(deprecated.issues[0]?.code).toBe('METRIC_DEPRECATED')
  })

  it('builds stable ids and calculation versions with idempotency-key lineage', () => {
    const events = [transactionEvent({ eventId: 'e1' })]
    const definitions = [definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] })]
    const first = calculateMetrics(baseInput(definitions, events)).metrics[0]
    const second = calculateMetrics(baseInput(definitions, events)).metrics[0]
    expect(first?.calculationId).toBe(second?.calculationId)
    expect(first?.calculationVersion).toBe(second?.calculationVersion)
    expect(first?.metricId).toBe(second?.metricId)
    expect(first?.calculationId).toBe(computeIdempotencyKeyHash('metric_calculation', {
      metricDefinitionVersion: 'tx_count@1',
      inputRefs: ['event:TRANSACTION'],
      window: WINDOW,
      dimensions: {},
    }))

    const differentWindow = calculateMetrics({ ...baseInput(definitions, events), window: { start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T02:00:00.000Z' } }).metrics[0]
    expect(differentWindow?.calculationId).not.toBe(first?.calculationId)

    const reingested = calculateMetrics(baseInput(definitions, [transactionEvent({ eventId: 'e1', ingestedAt: '2026-01-01T00:20:00.000Z' })])).metrics[0]
    expect(reingested?.calculationId).toBe(first?.calculationId)
    expect(reingested?.calculationVersion).not.toBe(first?.calculationVersion)
  })
})

describe('late data and default system-metric input', () => {
  it('includes late events within the threshold and excludes and reports events beyond it', () => {
    const events = [
      transactionEvent({ eventId: 'on-time', ingestedAt: '2026-01-01T00:10:00.000Z' }),
      transactionEvent({ eventId: 'late-within', eventTime: '2026-01-01T00:20:00.000Z', ingestedAt: '2026-01-01T00:50:00.000Z' }),
      transactionEvent({ eventId: 'late-beyond', eventTime: '2026-01-01T00:30:00.000Z', ingestedAt: '2026-01-01T03:00:00.000Z' }),
    ]
    const output = calculateMetrics({
      ...baseInput([definition({ metricKey: 'tx_count', inputRefs: ['event:TRANSACTION'] })], events),
      lateData: { threshold: '1h', recalcVersionRetention: 2 },
    })
    expect(output.metrics[0]?.value).toBe(2)
    expect(output.lateEventsRecalculated).toEqual(['late-within'])
    expect(output.lateEventsDropped.map(event => event.eventId)).toEqual(['late-beyond'])
    expect(output.lateEventsDropped[0]?.thresholdMs).toBe(3_600_000)
    expect(output.warnings.some(warning => warning.includes('late-beyond'))).toBe(true)
  })

  it('reads SYSTEM_METRIC samples by metric key when inputRefs is empty', () => {
    const events = [
      systemMetricEvent('m1', 'cpu.usage', '40.5'),
      systemMetricEvent('m2', 'cpu.usage', '50.5'),
      systemMetricEvent('m3', 'heap.usage', '70.0'),
    ]
    const output = calculateMetrics(baseInput([
      definition({ metricKey: 'cpu.usage', type: 'GAUGE', aggregation: 'AVG', unit: 'percent', precision: 2, inputRefs: [] }),
    ], events))
    const metric = output.metrics[0]
    expect(metric?.value).toBe('45.50')
    expect(metric?.sampleCount).toBe(2)
    expect(metric?.dataQuality.status).toBe('NORMAL')
  })
})
