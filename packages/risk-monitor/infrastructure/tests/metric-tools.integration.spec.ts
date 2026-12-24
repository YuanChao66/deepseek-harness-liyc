import { createHash } from 'node:crypto'
import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  eventSchema,
  metricProfileConfigSchema,
  metricSchema,
  type BusinessConfig,
  type DataQuality,
  type Metric,
  type RiskMonitorEvent,
  type ToolName,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  CalculateMetricsUseCase,
  METRIC_CALCULATED_ACTION,
  METRIC_RECALCULATED_ACTION,
  METRIC_VERSION_PRUNED_ACTION,
  type LateDataAlert,
  type ToolUseCaseContext,
  type ToolUseCasePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqlitePersistenceAdapter,
  YamlBusinessConfigAdapter,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const WINDOW: Window = { start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T01:00:00.000Z' }
const T0 = '2026-01-01T00:00:00.000Z'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-r1-metrics-'))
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

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function quality(): DataQuality {
  return {
    status: 'NORMAL',
    completeness: 1,
    freshness: null,
    parseErrorRate: 0,
    missingFields: [],
    reasons: [],
    sampledAt: T0,
  }
}

function transactionEvent(eventId: string, overrides: { eventTime?: string; ingestedAt?: string; amount?: string } = {}): RiskMonitorEvent {
  const eventTime = overrides.eventTime ?? '2026-01-01T00:10:00.000Z'
  return eventSchema.parse({
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: `audit-${eventId}`,
    eventId,
    sourceId: 'src-mysql',
    sourceType: 'MYSQL',
    subjectType: 'ACCOUNT',
    subjectId: 'acct-1',
    eventType: 'TRANSACTION',
    eventTime,
    collectedAt: eventTime,
    ingestedAt: overrides.ingestedAt ?? eventTime,
    payloadHash: sha256(eventId),
    sourceReference: { table: 'transactions' },
    sourceVersion: 'v1',
    idempotencyKey: `idem-${eventId}`,
    idempotencyKeyHash: sha256(eventId),
    quality: quality(),
    status: 'ACCEPTED',
    lifecycleRef: `lifecycle-${eventId}`,
    payload: {
      transactionId: `tx-${eventId}`,
      customerId: 'cust-1',
      accountId: 'acct-1',
      amount: overrides.amount ?? '10.50',
      currency: 'CNY',
      scale: 2,
      transactionStatus: 'SUCCESS',
      transactionType: 'DEBIT',
      transactionTime: eventTime,
    },
  })
}

const METRIC_PROFILE = metricProfileConfigSchema.parse({
  metricProfileId: 'mp-r1',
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
    },
    {
      metricKey: 'tx_amount',
      version: '1',
      type: 'GAUGE',
      unit: 'CNY',
      precision: 2,
      aggregation: 'SUM',
      formulaRef: null,
      inputRefs: ['event:TRANSACTION.amount'],
      status: 'ACTIVE',
    },
    {
      metricKey: 'tx_per_minute',
      version: '1',
      type: 'RATE',
      unit: 'per-minute',
      precision: 4,
      aggregation: 'RATE',
      formulaRef: null,
      inputRefs: ['event:TRANSACTION'],
      status: 'ACTIVE',
    },
    {
      metricKey: 'tx_amount_per_count',
      version: '1',
      type: 'DERIVED',
      unit: 'CNY',
      precision: 2,
      aggregation: 'AVG',
      formulaRef: 'tx_amount / tx_count',
      inputRefs: ['tx_amount', 'tx_count'],
      status: 'ACTIVE',
    },
    {
      metricKey: 'tx_count_deprecated',
      version: '1',
      type: 'COUNTER',
      unit: 'count',
      precision: 0,
      aggregation: 'COUNT',
      formulaRef: null,
      inputRefs: ['event:TRANSACTION'],
      status: 'DEPRECATED',
    },
  ],
})

async function loadConfig(): Promise<BusinessConfig> {
  const sample = await new YamlBusinessConfigAdapter(sampleFile('business-config.yaml')).loadAndValidate()
  return {
    ...sample,
    metricProfiles: [METRIC_PROFILE],
    lateData: { threshold: '1h', recalcVersionRetention: 2 },
  }
}

const FALLBACK_OUTPUT = { output: { marker: 'fallback' }, objectRefs: [] }

function fallback(): ToolUseCasePort {
  return {
    execute: async () => FALLBACK_OUTPUT,
  }
}

function context(input: Record<string, unknown>, toolName: ToolName = 'calculate_metrics'): ToolUseCaseContext {
  return { requestId: `request-${Math.random().toString(16).slice(2)}`, toolName, sessionId: 'session-1', input }
}

function input(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    metricProfileId: 'mp-r1',
    metricKeys: ['tx_count', 'tx_amount'],
    window: WINDOW,
    inputRefs: ['event:TRANSACTION'],
    ...overrides,
  }
}

describe('R1 metric persistence, recalculation, and audit integration', () => {
  it('computes metrics from standardized events, persists them, audits, snapshots, and exports them', async () => {
    const now = '2026-01-01T01:05:00.000Z'
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e1', { amount: '10.10' }))
      tx.putEvent(transactionEvent('e2', { amount: '20.20' }))
    })
    const useCase = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
    })

    const result = await useCase.execute(context(input()))
    const results = result.output.results as Metric[]
    expect(results.map(metric => metric.metricKey)).toEqual(['tx_count', 'tx_amount'])
    expect(results[0]?.value).toBe(2)
    expect(results[1]?.value).toBe('30.30')
    expect(results[0]?.dataQuality).toEqual({
      status: 'NORMAL',
      completeness: 1,
      freshness: { latestSourceAt: '2026-01-01T00:10:00.000Z', maxAgeMs: 3300000 },
      parseErrorRate: 0,
      missingFields: [],
      reasons: [],
      sampledAt: now,
    })
    expect(results[1]?.dataQuality).toMatchObject({
      status: 'NORMAL',
      completeness: 1,
      parseErrorRate: 0,
      sampledAt: now,
    })
    expect(results[0]?.subjectType).toBe('GLOBAL')
    expect(results[0]?.subjectId).toBe('mp-r1')
    expect(results[0]?.window).toEqual(WINDOW)
    expect(results[0]?.configSnapshotId).toBe('snapshot-1')
    expect(result.objectRefs?.map(ref => ref.id)).toEqual(results.map(metric => metric.metricId))

    const stored = await adapter.getMetric(results[0]?.metricId ?? '')
    expect(stored).not.toBeNull()
    expect(metricSchema.parse(stored)).toEqual(stored)
    expect(stored?.value).toBe(2)
    expect(stored?.dataQuality).toEqual(results[0]?.dataQuality)
    expect(stored?.calculationVersion).toBe(results[0]?.calculationVersion)
    expect(await adapter.listMetricsBySeries('tx_count', 'GLOBAL', 'mp-r1', WINDOW, {})).toHaveLength(1)

    const audits = await adapter.listAuditRecords(METRIC_CALCULATED_ACTION)
    expect(audits).toHaveLength(2)
    expect(audits[0]?.objectRefs).toEqual([{ type: 'metric', id: results[0]?.metricId }])
    expect(audits[0]?.actorType).toBe('SYSTEM')
    expect(audits[0]?.beforeState).toBeNull()

    const snapshotMetric = await adapter.runReadSnapshot(reader => reader.getMetric(results[1]?.metricId ?? ''))
    expect(snapshotMetric?.value).toBe('30.30')
    const snapshotSeries = await adapter.runReadSnapshot(reader => reader.listMetricsBySeries('tx_count', 'GLOBAL', 'mp-r1', WINDOW, {}))
    expect(snapshotSeries).toHaveLength(1)

    const exported = await adapter.exportData()
    expect(exported.tables['metric']).toHaveLength(2)
  })

  it('replays an identical calculation without duplicating rows or audit records', async () => {
    let now = '2026-01-01T01:05:00.000Z'
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e1'))
    })
    const useCase = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
    })
    const first = await useCase.execute(context(input()))
    now = '2026-01-01T01:10:00.000Z'
    const second = await useCase.execute(context(input()))
    expect((second.output.results as Metric[])[0]?.calculationVersion).toBe((first.output.results as Metric[])[0]?.calculationVersion)
    expect((second.output.results as Metric[])[0]?.metricId).toBe((first.output.results as Metric[])[0]?.metricId)
    expect(await adapter.listMetricsBySeries('tx_count', 'GLOBAL', 'mp-r1', WINDOW, {})).toHaveLength(1)
    expect(await adapter.listAuditRecords(METRIC_CALCULATED_ACTION)).toHaveLength(2)
    expect(await adapter.listAuditRecords(METRIC_RECALCULATED_ACTION)).toHaveLength(0)
  })

  it('recalculates late data, retains the current and two historical versions, and audits every change', async () => {
    let now = '2026-01-01T01:05:00.000Z'
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e1'))
    })
    const alerts: LateDataAlert[] = []
    const useCase = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
      alertSink: { alert: (alert) => { alerts.push(alert) } },
    })
    const first = await useCase.execute(context(input({ metricKeys: ['tx_count'] })))
    const firstVersion = (first.output.results as Metric[])[0]?.calculationVersion ?? ''
    const firstMetricId = (first.output.results as Metric[])[0]?.metricId ?? ''

    // Late event within the one-hour threshold triggers a recalculation.
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e2', { eventTime: '2026-01-01T00:50:00.000Z', ingestedAt: '2026-01-01T01:30:00.000Z' }))
    })
    now = '2026-01-01T01:40:00.000Z'
    const second = await useCase.execute(context(input({ metricKeys: ['tx_count'] })))
    const secondMetric = (second.output.results as Metric[])[0]
    expect(secondMetric?.value).toBe(2)
    expect(secondMetric?.calculationVersion).not.toBe(firstVersion)
    const afterSecond = await adapter.listMetricsBySeries('tx_count', 'GLOBAL', 'mp-r1', WINDOW, {})
    expect(afterSecond).toHaveLength(2)
    const recalculated = await adapter.listAuditRecords(METRIC_RECALCULATED_ACTION)
    expect(recalculated).toHaveLength(1)
    expect(recalculated[0]?.beforeState).not.toBeNull()
    expect((recalculated[0]?.afterState as { retainedVersions?: string[] } | undefined)?.retainedVersions).toHaveLength(2)

    // Two further versions exceed the retention of current + 2 historical versions.
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e3', { eventTime: '2026-01-01T00:30:00.000Z' }))
    })
    now = '2026-01-01T01:50:00.000Z'
    await useCase.execute(context(input({ metricKeys: ['tx_count'] })))
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e4', { eventTime: '2026-01-01T00:40:00.000Z' }))
    })
    now = '2026-01-01T02:00:00.000Z'
    const fourth = await useCase.execute(context(input({ metricKeys: ['tx_count'] })))
    expect((fourth.output.results as Metric[])[0]?.value).toBe(4)
    const retained = await adapter.listMetricsBySeries('tx_count', 'GLOBAL', 'mp-r1', WINDOW, {})
    expect(retained).toHaveLength(3)
    expect(retained.map(metric => metric.calculationVersion)).not.toContain(firstVersion)
    expect(retained[retained.length - 1]?.calculationVersion).toBe((fourth.output.results as Metric[])[0]?.calculationVersion)
    const pruned = await adapter.listAuditRecords(METRIC_VERSION_PRUNED_ACTION)
    expect(pruned).toHaveLength(1)
    expect(pruned[0]?.objectRefs[0]?.type).toBe('metric')
    expect(await adapter.getMetric(firstMetricId)).toBeNull()
    expect(await adapter.listAuditRecords(METRIC_RECALCULATED_ACTION)).toHaveLength(3)

    // An event beyond the threshold is dropped, excluded from the value, and alerted.
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e5', { eventTime: '2026-01-01T00:45:00.000Z', ingestedAt: '2026-01-01T04:00:00.000Z' }))
    })
    now = '2026-01-01T04:10:00.000Z'
    const fifth = await useCase.execute(context(input({ metricKeys: ['tx_count'] })))
    expect((fifth.output.results as Metric[])[0]?.value).toBe(4)
    expect(alerts).toHaveLength(1)
    expect(alerts[0]?.type).toBe('LATE_DATA_DROPPED')
    expect(alerts[0]?.eventId).toBe('e5')
    expect((fifth.output.warnings as string[]).some(warning => warning.includes('e5'))).toBe(true)
  })

  it('rejects unaudited recalculation and mutation of an existing calculation version', async () => {
    const now = '2026-01-01T01:05:00.000Z'
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e1'))
    })
    const useCase = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
    })
    const first = await useCase.execute(context(input({ metricKeys: ['tx_count'] })))
    const existing = (first.output.results as Metric[])[0]
    if (existing === undefined) throw new Error('expected a persisted metric')

    const mutated = metricSchema.parse({ ...existing, value: 99 })
    await expect(adapter.putMetric(mutated)).rejects.toMatchObject({ code: 'RISK_MONITOR_METRIC_IMMUTABLE' })

    const recalculation = metricSchema.parse({
      ...existing,
      metricId: sha256('unaudited-recalculation'),
      calculationVersion: sha256('unaudited-version'),
      computedAt: '2026-01-01T01:20:00.000Z',
      createdAt: '2026-01-01T01:20:00.000Z',
      updatedAt: '2026-01-01T01:20:00.000Z',
      value: 5,
    })
    await expect(adapter.putMetric(recalculation)).rejects.toMatchObject({ code: 'RISK_MONITOR_METRIC_AUDIT_REQUIRED' })
    await expect(adapter.putMetric(recalculation)).rejects.toBeInstanceOf(HarnessError)
  })

  it('rejects invalid windows, unknown or deprecated definitions, unsafe references, and unavailable dependencies', async () => {
    const now = '2026-01-01T01:05:00.000Z'
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => now)
    await adapter.openAndMigrate()
    const useCase = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
    })

    await expect(useCase.execute(context(input({ window: { start: WINDOW.end, end: WINDOW.start } })))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(useCase.execute(context(input({ metricKeys: ['missing'] })))).rejects.toMatchObject({ code: 'NOT_FOUND' })
    await expect(useCase.execute(context(input({ metricKeys: ['tx_count_deprecated'] })))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(useCase.execute(context(input({ metricProfileId: 'missing-profile' })))).rejects.toMatchObject({ code: 'NOT_FOUND' })
    await expect(useCase.execute(context(input({ inputRefs: ['SELECT * FROM event'] })))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(useCase.execute(context(input({ dimensions: { 'bad;key': 'v' } })))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })
    await expect(useCase.execute(context({ metricKeys: ['tx_count'], window: WINDOW }))).rejects.toMatchObject({ code: 'VALIDATION_ERROR' })

    const withoutPersistence = new CalculateMetricsUseCase({
      getPersistence: () => null,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
    })
    await expect(withoutPersistence.execute(context(input()))).rejects.toMatchObject({ code: 'PERSISTENCE_ERROR' })

    const withoutSnapshot = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => null,
      clock: { now: () => now },
      fallback: fallback(),
    })
    await expect(withoutSnapshot.execute(context(input()))).rejects.toMatchObject({ code: 'PLUGIN_NOT_READY' })

    const delegated = await useCase.execute(context({ anything: true }, 'query_task_status'))
    expect(delegated).toEqual(FALLBACK_OUTPUT)
  })

  it('computes derived metrics through the tool use case and keeps their lineage', async () => {
    const now = '2026-01-01T01:05:00.000Z'
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => now)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putEvent(transactionEvent('e1', { amount: '10.00' }))
      tx.putEvent(transactionEvent('e2', { amount: '20.00' }))
    })
    const useCase = new CalculateMetricsUseCase({
      getPersistence: () => adapter,
      loadConfig,
      getConfigSnapshotId: () => 'snapshot-1',
      clock: { now: () => now },
      fallback: fallback(),
    })
    const result = await useCase.execute(context(input({ metricKeys: ['tx_amount_per_count'] })))
    const results = result.output.results as Metric[]
    expect(results.map(metric => metric.metricKey)).toEqual(['tx_amount', 'tx_count', 'tx_amount_per_count'])
    expect(results[2]?.value).toBe('15.00')
    expect(results[2]?.sourceVersions['metric:tx_count']).toBe(results[1]?.calculationVersion)
    expect(results[2]?.sourceVersions['metric:tx_amount']).toBe(results[0]?.calculationVersion)
    expect(results[2]?.sampleCount).toBe(2)
  })
})
