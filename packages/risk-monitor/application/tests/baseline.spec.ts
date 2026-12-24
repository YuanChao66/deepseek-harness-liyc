import { describe, expect, it } from 'vitest'
import {
  metricSchema,
  riskCycleSchema,
  type Metric,
  type MetricBaselineConfig,
  type RiskCycle,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { evaluateBaseline, selectBaselineHistory } from '../src/baseline.ts'

const T0 = '2026-01-01T00:00:00.000Z'
const HOUR = 60 * 60 * 1000

function at(hours: number): string {
  return new Date(Date.parse(T0) + hours * HOUR).toISOString()
}

function window(startHours: number, endHours: number): Window {
  return { start: at(startHours), end: at(endHours) }
}

const DEFINITION = { metricKey: 'login_fail_count', version: '1', precision: 2 }

function config(overrides: Partial<MetricBaselineConfig> = {}): MetricBaselineConfig {
  return {
    type: 'HISTORICAL_MEAN',
    window: '2h',
    minSamples: 2,
    freezePolicy: 'FREEZE_ON_ACTIVE_RISK',
    exclusionPolicy: 'EXCLUDE_FLAGGED_ABNORMAL',
    ...overrides,
  }
}

function metric(overrides: {
  id: string
  window: Window
  value?: string | number | null
  computedAt?: string
  quality?: 'NORMAL' | 'STALE' | 'MISSING' | 'PARSE_ERROR'
}): Metric {
  return metricSchema.parse({
    schemaVersion: '1.0',
    createdAt: overrides.computedAt ?? overrides.window.end,
    updatedAt: overrides.computedAt ?? overrides.window.end,
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    metricId: overrides.id,
    metricKey: DEFINITION.metricKey,
    metricVersion: DEFINITION.version,
    subjectType: 'GLOBAL',
    subjectId: 'profile-1',
    window: overrides.window,
    value: overrides.value === undefined ? '10' : overrides.value,
    unit: 'count',
    precision: 2,
    aggregation: 'COUNT',
    sampleCount: 1,
    dimensions: {},
    calculationId: `calc-${overrides.id}`,
    calculationVersion: 'cv-1',
    dataQuality: {
      status: overrides.quality ?? 'NORMAL',
      completeness: 1,
      freshness: null,
      parseErrorRate: 0,
      missingFields: [],
      reasons: [],
      sampledAt: overrides.computedAt ?? overrides.window.end,
    },
    computedAt: overrides.computedAt ?? overrides.window.end,
    sourceVersions: {},
  })
}

function cycle(overrides: {
  id: string
  status: RiskCycle['status']
  window: Window
  createdAt: string
}): RiskCycle {
  return riskCycleSchema.parse({
    schemaVersion: '1.0',
    createdAt: overrides.createdAt,
    updatedAt: overrides.createdAt,
    piiLevel: 'NONE',
    auditRef: 'audit-cycle',
    riskCycleId: overrides.id,
    riskEventId: 'risk-event-1',
    windowStart: overrides.window.start,
    windowEnd: overrides.window.end,
    status: overrides.status,
    score: 80,
    severity: 'HIGH',
    consecutiveNoHitWindows: 0,
    requiredNoHitWindows: 2,
    dataQualityStreak: ['NORMAL'],
    snapshotId: 'snapshot-1',
  })
}

function evaluate(samples: readonly Metric[], riskCycles: readonly RiskCycle[] = [], overrides: {
  currentWindow?: Window
  config?: MetricBaselineConfig
  calculatedAt?: string
} = {}) {
  return evaluateBaseline({
    definition: DEFINITION,
    config: overrides.config ?? config(),
    subjectType: 'GLOBAL',
    subjectId: 'profile-1',
    dimensions: {},
    currentWindow: overrides.currentWindow ?? window(10, 11),
    samples,
    riskCycles,
    calculatedAt: overrides.calculatedAt ?? at(11),
  })
}

describe('selectBaselineHistory', () => {
  it('ends the historical window before the current window starts', () => {
    const selection = selectBaselineHistory({
      config: config({ window: '2h' }),
      currentWindow: window(10, 11),
      riskCycles: [],
    })
    expect(selection.historyWindow).toEqual(window(8, 10))
    expect(selection.frozen).toBe(false)
    expect(selection.freezePoint).toBeNull()
    expect(selection.activeCycleIds).toEqual([])
  })

  it('freezes the historical window at the earliest active risk cycle creation instant', () => {
    const selection = selectBaselineHistory({
      config: config({ window: '2h' }),
      currentWindow: window(10, 11),
      riskCycles: [
        cycle({ id: 'cycle-late', status: 'ONGOING', window: window(9, 10), createdAt: at(10) }),
        cycle({ id: 'cycle-early', status: 'TRIGGERED', window: window(8, 9), createdAt: at(9.5) }),
      ],
    })
    expect(selection.historyWindow).toEqual(window(7.5, 9.5))
    expect(selection.frozen).toBe(true)
    expect(selection.freezePoint).toBe(at(9.5))
    expect(selection.activeCycleIds).toEqual(['cycle-early', 'cycle-late'])
  })

  it('does not freeze when the freeze policy is NONE', () => {
    const selection = selectBaselineHistory({
      config: config({ freezePolicy: 'NONE' }),
      currentWindow: window(10, 11),
      riskCycles: [cycle({ id: 'cycle-1', status: 'TRIGGERED', window: window(9, 10), createdAt: at(10) })],
    })
    expect(selection.historyWindow).toEqual(window(8, 10))
    expect(selection.frozen).toBe(false)
  })
})

describe('evaluateBaseline', () => {
  it('computes the historical mean over completed history samples', () => {
    const result = evaluate([
      metric({ id: 'm-1', window: window(8, 9), value: '10' }),
      metric({ id: 'm-2', window: window(9, 10), value: '20' }),
    ])
    expect(result.status).toBe('AVAILABLE')
    expect(result.value).toBe('15.00')
    expect(result.sampleCount).toBe(2)
    expect(result.historyWindow).toEqual(window(8, 10))
    expect(result.baselineVersion).toMatch(/^bl-[0-9a-f]{24}$/)
    expect(result.baselineVersion).not.toBeNull()
  })

  it('never fabricates a baseline from too few samples', () => {
    const result = evaluate(
      [metric({ id: 'm-1', window: window(8, 9), value: '10' })],
      [],
      { config: config({ minSamples: 2 }) },
    )
    expect(result.status).toBe('UNKNOWN')
    expect(result.reason).toBe('INSUFFICIENT_SAMPLES')
    expect(result.value).toBeNull()
    expect(result.baselineVersion).toBeNull()
    expect(result.sampleCount).toBe(1)
  })

  it('returns UNKNOWN when there are no samples at all', () => {
    const result = evaluate([], [], { config: config({ minSamples: 1 }) })
    expect(result.status).toBe('UNKNOWN')
    expect(result.value).toBeNull()
    expect(result.baselineVersion).toBeNull()
    expect(result.sampleCount).toBe(0)
  })

  it('excludes the current window from its own baseline', () => {
    const result = evaluate(
      [
        metric({ id: 'm-1', window: window(8, 9), value: '10' }),
        metric({ id: 'm-2', window: window(9, 10), value: '20' }),
        metric({ id: 'm-current', window: window(10, 11), value: '1000' }),
      ],
      [],
      { config: config({ minSamples: 2 }) },
    )
    expect(result.status).toBe('AVAILABLE')
    expect(result.value).toBe('15.00')
    expect(result.sampleCount).toBe(2)
  })

  it('excludes samples whose data quality is not NORMAL', () => {
    const result = evaluate(
      [
        metric({ id: 'm-1', window: window(8, 9), value: '10' }),
        metric({ id: 'm-2', window: window(9, 10), value: '20' }),
        metric({ id: 'm-stale', window: window(7, 8), value: '1000', quality: 'STALE' }),
      ],
      [],
      { config: config({ window: '3h', minSamples: 2 }) },
    )
    expect(result.status).toBe('AVAILABLE')
    expect(result.value).toBe('15.00')
    expect(result.sampleCount).toBe(2)
    expect(result.excludedByQualityCount).toBe(1)
    expect(result.excludedSampleCount).toBe(1)
  })

  it('excludes samples whose window overlaps a flagged abnormal cycle', () => {
    const flagged = cycle({ id: 'cycle-1', status: 'RECOVERED', window: window(9, 10), createdAt: at(10) })
    const result = evaluate(
      [
        metric({ id: 'm-1', window: window(8, 9), value: '10' }),
        metric({ id: 'm-2', window: window(9, 10), value: '1000' }),
        metric({ id: 'm-3', window: window(7, 8), value: '20' }),
      ],
      [flagged],
      { config: config({ window: '3h', minSamples: 2 }) },
    )
    expect(result.status).toBe('AVAILABLE')
    expect(result.value).toBe('15.00')
    expect(result.excludedByFlagCount).toBe(1)
    expect(result.sampleCount).toBe(2)
  })

  it('does not exclude flagged samples when the exclusion policy is NONE', () => {
    const flagged = cycle({ id: 'cycle-1', status: 'RECOVERED', window: window(9, 10), createdAt: at(10) })
    const result = evaluate(
      [
        metric({ id: 'm-1', window: window(8, 9), value: '10' }),
        metric({ id: 'm-2', window: window(9, 10), value: '20' }),
      ],
      [flagged],
      { config: config({ exclusionPolicy: 'NONE', minSamples: 2 }) },
    )
    expect(result.value).toBe('15.00')
    expect(result.excludedByFlagCount).toBe(0)
  })

  it('freezes baseline updates while an active risk cycle exists', () => {
    const active = cycle({ id: 'cycle-1', status: 'ONGOING', window: window(10, 11), createdAt: at(10) })
    const result = evaluate(
      [
        metric({ id: 'm-1', window: window(8, 9), value: '10' }),
        metric({ id: 'm-2', window: window(9, 10), value: '20' }),
        metric({ id: 'm-late', window: window(9, 10), value: '1000', computedAt: at(10.1) }),
      ],
      [active],
    )
    expect(result.frozen).toBe(true)
    expect(result.freezePoint).toBe(at(10))
    expect(result.activeCycleIds).toEqual(['cycle-1'])
    expect(result.historyWindow).toEqual(window(8, 10))
    expect(result.excludedLateCount).toBe(1)
    expect(result.value).toBe('15.00')
  })

  it('keeps the frozen baseline stable when later windows and late samples arrive', () => {
    const active = cycle({ id: 'cycle-1', status: 'ONGOING', window: window(10, 11), createdAt: at(10) })
    const baseSamples = [
      metric({ id: 'm-1', window: window(8, 9), value: '10' }),
      metric({ id: 'm-2', window: window(9, 10), value: '20' }),
    ]
    const first = evaluate(baseSamples, [active], { currentWindow: window(10, 11) })
    const second = evaluate(
      [
        ...baseSamples,
        metric({ id: 'm-late-1', window: window(8, 9), value: '500', computedAt: at(10.5) }),
        metric({ id: 'm-next', window: window(11, 12), value: '900', computedAt: at(12) }),
      ],
      [active],
      { currentWindow: window(11, 12), calculatedAt: at(12) },
    )
    expect(second.frozen).toBe(true)
    expect(second.historyWindow).toEqual(first.historyWindow)
    expect(second.freezePoint).toBe(first.freezePoint)
    expect(second.value).toBe(first.value)
    expect(second.baselineVersion).toBe(first.baselineVersion)
    expect(second.excludedLateCount).toBe(1)
  })

  it('changes the version when the included sample set changes', () => {
    const samples = [
      metric({ id: 'm-1', window: window(8, 9), value: '10' }),
      metric({ id: 'm-2', window: window(9, 10), value: '20' }),
    ]
    const first = evaluate(samples)
    const same = evaluate(samples)
    const changed = evaluate([
      ...samples,
      metric({ id: 'm-1b', window: window(8, 9), value: '30', computedAt: at(9.5) }),
    ])
    expect(same.baselineVersion).toBe(first.baselineVersion)
    expect(same.value).toBe(first.value)
    expect(changed.baselineVersion).not.toBe(first.baselineVersion)
    expect(changed.value).toBe('25.00')
    expect(changed.excludedSupersededCount).toBe(1)
    expect(changed.sampleCount).toBe(2)
  })

  it('ignores missing values and does not count them toward the minimum sample size', () => {
    const result = evaluate(
      [
        metric({ id: 'm-1', window: window(8, 9), value: '10' }),
        metric({ id: 'm-missing', window: window(9, 10), value: null }),
      ],
      [],
      { config: config({ minSamples: 2 }) },
    )
    expect(result.status).toBe('UNKNOWN')
    expect(result.value).toBeNull()
    expect(result.excludedMissingValueCount).toBe(1)
  })

  it('rounds the mean to the metric definition precision', () => {
    const result = evaluate(
      [
        metric({ id: 'm-1', window: window(8, 9), value: '1' }),
        metric({ id: 'm-2', window: window(9, 10), value: '2' }),
      ],
      [],
      { config: config({ minSamples: 2 }) },
    )
    expect(result.value).toBe('1.50')
  })
})
