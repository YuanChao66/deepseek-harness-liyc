import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  metricProfileConfigSchema,
  metricSchema,
  type BusinessConfig,
  type Metric,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  BASELINE_CALCULATED_ACTION,
  BaselineService,
  CalculateMetricsUseCase,
  METRIC_CALCULATED_ACTION,
  type ToolUseCaseContext,
  type ToolUseCasePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqlitePersistenceAdapter,
  YamlBusinessConfigAdapter,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { makeAuditRecord, makeRiskCycle, makeRiskEvent } from './persistence-fixtures.ts'

const HOUR = 60 * 60 * 1000
const T0 = '2026-01-01T00:00:00.000Z'

function at(hours: number): string {
  return new Date(Date.parse(T0) + hours * HOUR).toISOString()
}

function window(startHours: number, endHours: number): Window {
  return { start: at(startHours), end: at(endHours) }
}

const CURRENT_WINDOW = window(10, 11)

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-r2-baseline-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, now: () => string): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now)
  adapters.push(adapter)
  return adapter
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function sampleFile(name: string): string {
  return fileURLToPath(new URL(`../../contracts/config/samples/${name}`, import.meta.url))
}

const BASELINE_PROFILE = metricProfileConfigSchema.parse({
  metricProfileId: 'mp-r2',
  metrics: [
    {
      metricKey: 'tx_count',
      version: '1',
      type: 'COUNTER',
      unit: 'count',
      precision: 0,
      aggregation: 'COUNT',
      formulaRef: null,
      inputRefs: ['event:TRANSACTION'],
      status: 'ACTIVE',
      baseline: {
        type: 'HISTORICAL_MEAN',
        window: '2h',
        minSamples: 2,
        freezePolicy: 'FREEZE_ON_ACTIVE_RISK',
        exclusionPolicy: 'EXCLUDE_FLAGGED_ABNORMAL',
      },
    },
  ],
})

async function loadConfig(): Promise<BusinessConfig> {
  const sample = await new YamlBusinessConfigAdapter(sampleFile('business-config.yaml')).loadAndValidate()
  return { ...sample, metricProfiles: [BASELINE_PROFILE] }
}

function historyMetric(overrides: {
  id: string
  window: Window
  value: string
  computedAt?: string
  quality?: 'NORMAL' | 'STALE'
}): Metric {
  return metricSchema.parse({
    schemaVersion: '1.0',
    createdAt: overrides.computedAt ?? overrides.window.end,
    updatedAt: overrides.computedAt ?? overrides.window.end,
    piiLevel: 'NONE',
    auditRef: `audit-${overrides.id}`,
    metricId: overrides.id,
    metricKey: 'tx_count',
    metricVersion: '1',
    subjectType: 'GLOBAL',
    subjectId: 'mp-r2',
    window: overrides.window,
    value: overrides.value,
    unit: 'count',
    precision: 0,
    aggregation: 'COUNT',
    sampleCount: 1,
    dimensions: {},
    calculationId: `calc-${overrides.id}`,
    calculationVersion: `cv-${overrides.id}`,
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

function request(overrides: {
  currentWindow?: Window
  metricKey?: string
  metricProfileId?: string
} = {}) {
  return {
    metricProfileId: overrides.metricProfileId ?? 'mp-r2',
    metricKey: overrides.metricKey ?? 'tx_count',
    subjectType: 'GLOBAL',
    subjectId: 'mp-r2',
    currentWindow: overrides.currentWindow ?? CURRENT_WINDOW,
    requestId: 'request-1',
    traceId: 'trace-1',
  }
}

function service(adapter: SqlitePersistenceAdapter, now: () => string): BaselineService {
  return new BaselineService({
    getPersistence: () => adapter,
    loadConfig,
    clock: { now },
    getConfigSnapshotId: () => 'snapshot-1',
  })
}

const FALLBACK_OUTPUT = { output: { marker: 'fallback' }, objectRefs: [] }

function fallback(): ToolUseCasePort {
  return { execute: async () => FALLBACK_OUTPUT }
}

function toolContext(input: Record<string, unknown>): ToolUseCaseContext {
  return { requestId: 'request-metrics-1', toolName: 'calculate_metrics', sessionId: 'session-1', input }
}

describe('R2 baseline persistence, freeze, versioning, and audit integration', () => {
  it('computes a baseline from persisted metric history and audits the version', async () => {
    const now = at(11.05)
    const adapter = createAdapter(await tempDbPath(), () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putMetric(historyMetric({ id: 'm-1', window: window(8, 9), value: '10' }))
      tx.putMetric(historyMetric({ id: 'm-2', window: window(9, 10), value: '20' }))
      tx.putMetric(historyMetric({ id: 'm-current', window: window(10, 11), value: '1000' }))
    })

    const result = await service(adapter, () => now).calculate(request())

    expect(result.status).toBe('AVAILABLE')
    expect(result.value).toBe('15')
    expect(result.sampleCount).toBe(2)
    expect(result.historyWindow).toEqual(window(8, 10))
    expect(result.baselineVersion).toMatch(/^bl-[0-9a-f]{24}$/)

    const audits = await adapter.listAuditRecords(BASELINE_CALCULATED_ACTION)
    expect(audits).toHaveLength(1)
    expect(audits[0]?.resultStatus).toBe('SUCCESS')
    expect(audits[0]?.objectRefs).toEqual([{ type: 'metric_series', id: 'GLOBAL:mp-r2:tx_count' }])
    expect(audits[0]?.afterState?.baselineVersion).toBe(result.baselineVersion)
    expect(audits[0]?.afterState?.historyWindow).toEqual(window(8, 10))
    expect(audits[0]?.traceId).toBe('trace-1')
  })

  it('never fabricates a baseline when persisted history has too few samples', async () => {
    const now = at(11.05)
    const adapter = createAdapter(await tempDbPath(), () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putMetric(historyMetric({ id: 'm-1', window: window(8, 9), value: '10' }))
    })

    const result = await service(adapter, () => now).calculate(request())

    expect(result.status).toBe('UNKNOWN')
    expect(result.reason).toBe('INSUFFICIENT_SAMPLES')
    expect(result.value).toBeNull()
    expect(result.baselineVersion).toBeNull()
    expect(result.sampleCount).toBe(1)

    const audits = await adapter.listAuditRecords(BASELINE_CALCULATED_ACTION)
    expect(audits).toHaveLength(1)
    expect(audits[0]?.resultStatus).toBe('UNKNOWN')
    expect(audits[0]?.afterState?.value).toBeNull()
    expect(audits[0]?.afterState?.baselineVersion).toBeNull()
  })

  it('freezes the baseline during an active risk and ignores late data', async () => {
    const now = at(11.05)
    const adapter = createAdapter(await tempDbPath(), () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putMetric(historyMetric({ id: 'm-1', window: window(8, 9), value: '10' }))
      tx.putMetric(historyMetric({ id: 'm-2', window: window(9, 10), value: '20' }))
      tx.putRiskEvent(makeRiskEvent({
        riskEventId: 'risk-event-1',
        subjectType: 'GLOBAL',
        subjectId: 'mp-r2',
        activeRiskCycleId: 'risk-cycle-1',
        riskCycleIds: ['risk-cycle-1'],
      }))
      tx.putRiskCycle(makeRiskCycle({
        riskCycleId: 'risk-cycle-1',
        riskEventId: 'risk-event-1',
        windowStart: at(10),
        windowEnd: at(11),
        status: 'ONGOING',
        createdAt: at(10),
        updatedAt: at(10),
      }))
    })
    const baseline = service(adapter, () => now)

    const frozen = await baseline.calculate(request({ currentWindow: window(10, 11) }))
    expect(frozen.frozen).toBe(true)
    expect(frozen.freezePoint).toBe(at(10))
    expect(frozen.activeCycleIds).toEqual(['risk-cycle-1'])
    expect(frozen.historyWindow).toEqual(window(8, 10))
    expect(frozen.value).toBe('15')

    await adapter.runWriteTransaction((tx) => {
      tx.insertAuditRecord(makeAuditRecord({
        action: METRIC_CALCULATED_ACTION,
        objectRefs: [{ type: 'metric', id: 'm-late' }],
      }))
      tx.putMetric(historyMetric({
        id: 'm-late',
        window: window(9, 10),
        value: '1000',
        computedAt: at(10.1),
      }))
    })
    const afterLateData = await baseline.calculate(request({ currentWindow: window(11, 12) }))

    expect(afterLateData.frozen).toBe(true)
    expect(afterLateData.freezePoint).toBe(frozen.freezePoint)
    expect(afterLateData.historyWindow).toEqual(frozen.historyWindow)
    expect(afterLateData.excludedLateCount).toBe(1)
    expect(afterLateData.value).toBe('15')
    expect(afterLateData.baselineVersion).toBe(frozen.baselineVersion)
  })

  it('records the baseline version in metric calculations and their audit records', async () => {
    const now = at(11.05)
    const adapter = createAdapter(await tempDbPath(), () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putMetric(historyMetric({ id: 'm-1', window: window(8, 9), value: '10' }))
      tx.putMetric(historyMetric({ id: 'm-2', window: window(9, 10), value: '20' }))
    })
    const useCase = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
    })

    const result = await useCase.execute(toolContext({
      metricProfileId: 'mp-r2',
      metricKeys: ['tx_count'],
      window: window(10, 11),
      inputRefs: ['event:TRANSACTION'],
    }))
    const metric = (result.output.results as Metric[])[0]
    expect(metric?.metricKey).toBe('tx_count')
    const recordedVersion = metric?.sourceVersions['baseline:tx_count']
    expect(recordedVersion).toMatch(/^bl-[0-9a-f]{24}$/)

    const audits = await adapter.listAuditRecords(METRIC_CALCULATED_ACTION)
    expect(audits).toHaveLength(1)
    expect(audits[0]?.afterState?.baselineVersion).toBe(recordedVersion)
  })
})
