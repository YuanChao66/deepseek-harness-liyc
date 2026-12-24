import { afterEach, describe, expect, it } from 'vitest'
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { load } from 'js-yaml'
import {
  componentMappingManifestSchema,
  eventSchema,
  sourceMappingManifestSchema,
  type ComponentMappingManifest,
  type RiskMonitorEvent,
  type SourceMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  EventLifecycleService,
  standardizeMappedRow,
  standardizeSystemMetrics,
  type EventStandardizationResult,
  type LateDataAlert,
  type LateDataAlertSink,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqlitePersistenceAdapter,
  YamlBusinessConfigAdapter,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const TX_TIME = '2026-01-01T00:00:00Z'
const COLLECTED = '2026-01-01T00:00:05Z'
const INGESTED = '2026-01-01T00:00:06Z'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c3-integration-'))
  dirs.push(dir)
  return dir
}

async function tempDbPath(): Promise<string> {
  return join(await tempDir(), 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, now: () => string = () => INGESTED): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now)
  adapters.push(adapter)
  return adapter
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) {
    await adapter.close()
  }
  for (const dir of dirs.splice(0)) {
    await rm(dir, { recursive: true, force: true })
  }
})

function sampleFile(name: string): string {
  return fileURLToPath(new URL(`../../contracts/config/samples/${name}`, import.meta.url))
}

function loadYaml(name: string): unknown {
  return load(readFileSync(sampleFile(name), 'utf8'))
}

function transactionMapping(): SourceMappingManifest {
  return sourceMappingManifestSchema.parse(loadYaml('source-mapping.yaml'))
}

function componentMapping(component: 'JAVA' | 'TOMCAT'): ComponentMappingManifest {
  const entries = loadYaml('component-mappings.yaml')
  if (!Array.isArray(entries)) throw new Error('component mappings sample must be an array')
  const entry = entries.find(item => typeof item === 'object' && item !== null && (item as { component?: unknown }).component === component)
  if (entry === undefined) throw new Error(`component mapping ${component} not found`)
  return componentMappingManifestSchema.parse(entry)
}

function transactionRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    transaction_id: 'tx-1',
    customer_id: 'cust-1',
    account_id: 'acct-1',
    amount: 100.5,
    currency: 'CNY',
    scale: 2,
    status: 'SUCCESS',
    type: 'DEBIT',
    created_at: '2026-01-01 00:00:00',
    updated_at: '2026-01-01T00:00:05Z',
    ...overrides,
  }
}

function requireEvent(result: EventStandardizationResult): RiskMonitorEvent {
  if (result.outcome !== 'EVENT') throw new Error(`expected EVENT, got ${result.outcome}: ${result.reason}`)
  return result.event
}

function standardizeTransaction(
  overrides: Record<string, unknown> = {},
  envelopeOverrides: { collectedAt?: string; ingestedAt?: string } = {},
): RiskMonitorEvent {
  return requireEvent(standardizeMappedRow({
    mapping: transactionMapping(),
    sourceType: 'MYSQL',
    row: transactionRow(overrides),
    collectedAt: envelopeOverrides.collectedAt ?? COLLECTED,
    ingestedAt: envelopeOverrides.ingestedAt ?? INGESTED,
  }))
}

describe('C3 event standardization and lifecycle integration', () => {
  it('standardizes MySQL, SSH, HTTP, and log-table sources, persists lifecycle, and exports them', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })

    const transactionEvent = standardizeTransaction()
    const transactionResult = await service.ingestEvent({ event: transactionEvent })
    expect(transactionResult.outcome).toBe('STORED')
    expect(transactionResult.lifecycle.status).toBe('STORED')
    expect(transactionResult.lifecycle.attempt).toBe(1)
    expect(transactionResult.lifecycle.finishedAt).toBe(INGESTED)
    const storedTransaction = await adapter.getEvent(transactionEvent.eventId)
    expect(storedTransaction).not.toBeNull()
    if (storedTransaction === null || storedTransaction.eventType !== 'TRANSACTION') throw new Error('transaction event was not persisted')
    expect(eventSchema.parse(storedTransaction)).toEqual(storedTransaction)
    expect(storedTransaction.status).toBe('ACCEPTED')
    expect(storedTransaction.sourceType).toBe('MYSQL')
    expect(storedTransaction.sourceId).toBe('src-mysql-tx')
    expect(storedTransaction.eventTime).toBe('2026-01-01T00:00:00.000Z')
    expect(storedTransaction.idempotencyKey).toBe(transactionEvent.idempotencyKey)
    expect(storedTransaction.quality.status).toBe('NORMAL')
    expect(storedTransaction.payload.transactionStatus).toBe('SUCCESS')
    expect(await adapter.listEventLifecycles(transactionEvent.eventId)).toHaveLength(1)

    const sshMapping = componentMapping('JAVA')
    const sshEvents = standardizeSystemMetrics({
      mapping: sshMapping,
      sourceId: 'src-ssh-app-1',
      sourceType: 'SSH',
      samples: sshMapping.requiredMetrics.map(metric => ({ metricKey: metric.metricKey, value: metric.metricKey === 'CPU' ? 42.5 : 10 })),
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }).map(requireEvent)
    expect(sshEvents.length).toBeGreaterThan(0)
    for (const event of sshEvents) {
      const result = await service.ingestEvent({ event })
      expect(result.outcome).toBe('STORED')
      const stored = await adapter.getEvent(event.eventId)
      expect(stored?.sourceType).toBe('SSH')
      expect(stored?.eventType).toBe('SYSTEM_METRIC')
      if (stored === null || stored.eventType !== 'SYSTEM_METRIC') throw new Error('expected stored SYSTEM_METRIC event')
      expect(stored.payload.component).toBe('JAVA')
    }

    const httpMapping = componentMapping('TOMCAT')
    const httpEvents = standardizeSystemMetrics({
      mapping: httpMapping,
      sourceId: 'src-http-app-1',
      sourceType: 'HTTP',
      samples: httpMapping.requiredMetrics.map(metric => ({ metricKey: metric.metricKey, value: '1' })),
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }).map(requireEvent)
    expect(httpEvents.length).toBeGreaterThan(0)
    for (const event of httpEvents) {
      expect((await service.ingestEvent({ event })).outcome).toBe('STORED')
      expect((await adapter.getEvent(event.eventId))?.sourceType).toBe('HTTP')
    }

    const logMapping: SourceMappingManifest = {
      mappingId: 'map-app-log',
      version: '1',
      sourceId: 'src-mysql-logs',
      eventType: 'APPLICATION_LOG',
      table: 'application_logs',
      primaryKey: ['log_id'],
      eventTimeColumn: 'log_time',
      eventTimeFormat: 'UTC timestamp',
      sourceVersionColumn: null,
      watermark: { type: 'TIMESTAMP', column: 'log_time', initialValue: TX_TIME, overlapMs: 0 },
      deleteSemantics: 'NONE',
      statusMapping: [],
      fieldMappings: [
        { sourceColumn: 'application_id', targetField: 'applicationId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'log_time', targetField: 'timestamp', type: 'datetime', transform: 'toUtcIso', required: true, piiClass: 'NONE' },
        { sourceColumn: 'level', targetField: 'level', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'logger', targetField: 'logger', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'message', targetField: 'message', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
      ],
      piiFields: [],
      schemaDrift: { mode: 'FAIL', maxUnknownColumns: 0 },
      timezone: 'UTC',
      configSnapshotId: null,
    }
    const logEvent = requireEvent(standardizeMappedRow({
      mapping: logMapping,
      sourceType: 'MYSQL_LOG_TABLE',
      row: { log_id: 'log-1', application_id: 'app-1', log_time: '2026-01-01 00:00:00', level: 'ERROR', logger: 'com.example.Service', message: 'failed' },
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }))
    expect((await service.ingestEvent({ event: logEvent })).outcome).toBe('STORED')
    const storedLog = await adapter.getEvent(logEvent.eventId)
    expect(storedLog?.sourceType).toBe('MYSQL_LOG_TABLE')
    expect(storedLog?.eventType).toBe('APPLICATION_LOG')
    expect(storedLog?.subjectType).toBe('APPLICATION')

    const exported = await adapter.exportData({ format: 'json', generatedAt: INGESTED })
    expect(exported.tables.event?.length).toBe(1 + sshEvents.length + httpEvents.length + 1)
    expect(exported.tables.event_lifecycle?.length).toBe(exported.tables.event?.length)
    expect(exported.hash).toMatch(/^[0-9a-f]{64}$/u)
  })

  it('rejects in-place event mutation while allowing legal status transitions', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })
    const event = standardizeTransaction()
    await service.ingestEvent({ event })
    const stored = await adapter.getEvent(event.eventId)
    if (stored === null || stored.eventType !== 'TRANSACTION') throw new Error('event missing')
    await expect(adapter.putEvent({ ...stored, payload: { ...stored.payload, amount: '999.99' } })).rejects.toMatchObject({ code: 'RISK_MONITOR_EVENT_IMMUTABLE' })
    await expect(adapter.putEvent({ ...stored, status: 'SUPERSEDED' })).rejects.toMatchObject({ code: 'RISK_MONITOR_EVENT_IMMUTABLE' })
    await expect(adapter.putEvent({ ...stored, status: 'REJECTED' })).rejects.toMatchObject({ code: 'RISK_MONITOR_EVENT_TRANSITION' })
    await expect(adapter.runWriteTransaction((tx) => {
      const current = tx.getEvent(event.eventId)
      if (current === null) throw new Error('event missing')
      tx.putEvent({ ...current, statusReason: 'tampered' })
    })).rejects.toMatchObject({ code: 'RISK_MONITOR_EVENT_IMMUTABLE' })
    expect(await adapter.getEvent(event.eventId)).toEqual(stored)
  })

  it('deduplicates an idempotent replay and keeps one event row and lifecycle', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })
    const event = standardizeTransaction()
    const first = await service.ingestEvent({ event })
    expect(first.outcome).toBe('STORED')
    const replay = standardizeTransaction()
    expect(replay.eventId).toBe(event.eventId)
    const second = await service.ingestEvent({ event: replay })
    expect(second.outcome).toBe('DUPLICATE')
    expect(second.duplicateOf).toBe(event.eventId)
    expect(second.event.eventId).toBe(event.eventId)
    expect(await adapter.listEventsBySource('src-mysql-tx')).toHaveLength(1)
    expect(await adapter.listEventLifecycles(event.eventId)).toHaveLength(1)
    expect(await adapter.listAuditRecords('event.stored')).toHaveLength(1)
  })

  it('rejects a conflicting payload for the same source version without overwriting the stored event', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })
    const original = standardizeTransaction()
    expect((await service.ingestEvent({ event: original })).outcome).toBe('STORED')
    const conflicting = standardizeTransaction({ amount: 250 })
    expect(conflicting.eventId).toBe(original.eventId)
    expect(conflicting.payloadHash).not.toBe(original.payloadHash)
    await expect(service.ingestEvent({ event: conflicting })).rejects.toMatchObject({ code: 'RISK_MONITOR_IDEMPOTENCY_CONFLICT' })
    const stored = await adapter.getEvent(original.eventId)
    if (stored === null || stored.eventType !== 'TRANSACTION') throw new Error('expected stored transaction event')
    expect(stored.payload.amount).toBe('100.5')
    expect(stored?.payloadHash).toBe(original.payloadHash)
    expect(await adapter.listEventsBySource('src-mysql-tx')).toHaveLength(1)
    expect(await adapter.listAuditRecords('event.stored')).toHaveLength(1)
  })

  it('ingests a rejected event as terminal with a failed lifecycle and returns the stored rejection on replay', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })
    const rejected = eventSchema.parse({
      ...standardizeTransaction(),
      eventId: 'evt-rejected-1',
      lifecycleRef: 'life-rejected-1',
      status: 'REJECTED',
      statusReason: 'SCHEMA_DRIFT',
    })
    const first = await service.ingestEvent({ event: rejected })
    expect(first.outcome).toBe('REJECTED')
    expect(first.event.status).toBe('REJECTED')
    expect(first.lifecycle.status).toBe('FAILED')
    expect(first.lifecycle.reason).toBe('SCHEMA_DRIFT')
    expect(first.lifecycle.finishedAt).toBe(INGESTED)
    expect(await adapter.listAuditRecords('event.rejected')).toHaveLength(1)
    const replay = await service.ingestEvent({ event: rejected })
    expect(replay.outcome).toBe('DUPLICATE')
    expect(replay.event.status).toBe('REJECTED')
    expect(await adapter.listEventsBySource('src-mysql-tx')).toHaveLength(1)
    expect(await adapter.listEventLifecycles(rejected.eventId)).toHaveLength(1)
  })

  it('creates a new event version and supersedes the previous accepted version when the source version changes', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })
    const v1 = standardizeTransaction()
    expect((await service.ingestEvent({ event: v1 })).outcome).toBe('STORED')
    const v2 = standardizeTransaction({ amount: 200, updated_at: '2026-01-01T00:00:10Z' })
    expect(v2.eventId).not.toBe(v1.eventId)
    const second = await service.ingestEvent({ event: v2 })
    expect(second.outcome).toBe('STORED')
    expect(second.supersededEventId).toBe(v1.eventId)
    expect(second.event.supersedesEventId).toBe(v1.eventId)
    expect(second.event.status).toBe('ACCEPTED')
    const oldEvent = await adapter.getEvent(v1.eventId)
    if (oldEvent === null || oldEvent.eventType !== 'TRANSACTION') throw new Error('expected superseded transaction event')
    expect(oldEvent?.status).toBe('SUPERSEDED')
    expect(oldEvent?.supersededByEventId).toBe(v2.eventId)
    expect(oldEvent?.statusReason).toBe(`SUPERSEDED_BY:${v2.eventId}`)
    expect(oldEvent?.sourceReference).toEqual(v1.sourceReference)
    expect(oldEvent.payload.amount).toBe('100.5')
    const newEvent = await adapter.getEvent(v2.eventId)
    if (newEvent === null || newEvent.eventType !== 'TRANSACTION') throw new Error('expected new transaction event')
    expect(newEvent?.status).toBe('ACCEPTED')
    expect(newEvent.payload.amount).toBe('200')
    expect(newEvent?.sourceReference).toEqual(v2.sourceReference)
    const events = await adapter.listEventsBySource('src-mysql-tx')
    expect(events).toHaveLength(2)
    expect(events.map(event => event.status).sort()).toEqual(['ACCEPTED', 'SUPERSEDED'])
  })

  it('records sequential recalculation versions for late data within threshold and retains the configured history', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, {
      now: () => '2026-01-01T00:30:00Z',
      lateData: { threshold: '1h', recalcVersionRetention: 2 },
      businessSchedule: { timezone: 'Asia/Shanghai', window: '5m' },
    })
    const versions: number[] = []
    let lastRetained: readonly number[] = []
    for (let index = 0; index < 4; index += 1) {
      const event = standardizeTransaction(
        { transaction_id: `tx-late-${index + 1}`, created_at: `2026-01-01 00:0${index}:00` },
        { collectedAt: '2026-01-01T00:00:05Z', ingestedAt: '2026-01-01T00:30:00Z' },
      )
      const result = await service.ingestEvent({ event })
      expect(result.outcome).toBe('STORED')
      expect(result.recalculation?.version).toBe(index + 1)
      expect(result.recalculation?.window).toEqual({ start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T00:05:00.000Z' })
      expect(result.event.tags).toContain('LATE_DATA_RECALCULATION')
      versions.push(result.recalculation?.version ?? 0)
      lastRetained = result.recalculation?.retainedVersions ?? []
    }
    expect(versions).toEqual([1, 2, 3, 4])
    expect(lastRetained).toEqual([2, 3, 4])
    const recalculationAudits = await adapter.listAuditRecords('event.late_data.recalculation')
    expect(recalculationAudits).toHaveLength(4)
    expect(await adapter.listAuditRecords('event.late_data.dropped')).toHaveLength(0)
  })

  it('drops late data beyond threshold, alerts, audits the drop, and does not recalculate', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const alerts: LateDataAlert[] = []
    const sink: LateDataAlertSink = { alert: (alert) => { alerts.push(alert) } }
    const service = new EventLifecycleService(adapter, {
      now: () => '2026-01-01T02:00:00Z',
      lateData: { threshold: '1h', recalcVersionRetention: 2 },
      businessSchedule: { timezone: 'Asia/Shanghai', window: '5m' },
      alertSink: sink,
    })
    const event = standardizeTransaction({}, { collectedAt: COLLECTED, ingestedAt: '2026-01-01T02:00:00Z' })
    const result = await service.ingestEvent({ event })
    expect(result.outcome).toBe('DROPPED')
    expect(result.event.status).toBe('REJECTED')
    expect(result.event.statusReason).toBe('LATE_DATA_BEYOND_THRESHOLD')
    expect(result.lifecycle.status).toBe('DROPPED')
    expect(result.lifecycle.reason).toBe('LATE_DATA_BEYOND_THRESHOLD')
    expect(result.alert).toMatchObject({
      type: 'LATE_DATA_DROPPED',
      eventId: event.eventId,
      sourceId: 'src-mysql-tx',
      latenessMs: 7_200_000,
      thresholdMs: 3_600_000,
    })
    expect(alerts).toHaveLength(1)
    expect(alerts[0]?.eventId).toBe(event.eventId)
    expect(result.recalculation).toBeUndefined()
    const stored = await adapter.getEvent(event.eventId)
    expect(stored?.status).toBe('REJECTED')
    expect(stored?.statusReason).toBe('LATE_DATA_BEYOND_THRESHOLD')
    const lifecycles = await adapter.listEventLifecycles(event.eventId)
    expect(lifecycles).toHaveLength(1)
    expect(lifecycles[0]?.status).toBe('DROPPED')
    expect(await adapter.listAuditRecords('event.late_data.dropped')).toHaveLength(1)
    expect(await adapter.listAuditRecords('event.late_data.recalculation')).toHaveLength(0)
  })

  it('resolves quarantined events to ACCEPTED or REJECTED and rejects illegal resolutions', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })
    const mapping = transactionMapping()
    const withOptional: SourceMappingManifest = {
      ...mapping,
      fieldMappings: [
        ...mapping.fieldMappings,
        { sourceColumn: 'refund_ref', targetField: 'refundOrReversalRef', type: 'string', transform: 'none', required: false, piiClass: 'NONE' },
      ],
    }
    const quarantine = (id: string): RiskMonitorEvent => requireEvent(standardizeMappedRow({
      mapping: withOptional,
      sourceType: 'MYSQL',
      row: transactionRow({ transaction_id: id }),
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }))
    const acceptedCandidate = quarantine('tx-q-accept')
    expect(acceptedCandidate.status).toBe('QUARANTINED')
    const ingestResult = await service.ingestEvent({ event: acceptedCandidate })
    expect(ingestResult.outcome).toBe('QUARANTINED')
    expect(ingestResult.lifecycle.status).toBe('FAILED')
    expect((await adapter.getEvent(acceptedCandidate.eventId))?.status).toBe('QUARANTINED')
    const accepted = await service.resolveQuarantinedEvent(acceptedCandidate.eventId, 'ACCEPT', { at: '2026-01-01T00:01:00Z', reason: 'manually verified' })
    expect(accepted.event.status).toBe('ACCEPTED')
    expect(accepted.lifecycle.status).toBe('STORED')
    expect(accepted.lifecycle.attempt).toBe(2)
    expect((await adapter.getEvent(acceptedCandidate.eventId))?.status).toBe('ACCEPTED')
    await expect(service.resolveQuarantinedEvent(acceptedCandidate.eventId, 'REJECT')).rejects.toMatchObject({ code: 'RISK_MONITOR_EVENT_TRANSITION' })
    await expect(service.resolveQuarantinedEvent('missing-event', 'ACCEPT')).rejects.toMatchObject({ code: 'RISK_MONITOR_EVENT_NOT_FOUND' })

    const rejectedCandidate = quarantine('tx-q-reject')
    await service.ingestEvent({ event: rejectedCandidate })
    const rejected = await service.resolveQuarantinedEvent(rejectedCandidate.eventId, 'REJECT', { at: '2026-01-01T00:01:00Z' })
    expect(rejected.event.status).toBe('REJECTED')
    expect(rejected.event.statusReason).toBe('MANUAL_REJECTED')
    expect(rejected.lifecycle.status).toBe('DROPPED')
    expect(await adapter.listAuditRecords('event.quarantine.accepted')).toHaveLength(1)
    expect(await adapter.listAuditRecords('event.quarantine.rejected')).toHaveLength(1)
  })

  it('recovers committed events after a crash and does not duplicate facts on replay', async () => {
    const dir = await tempDir()
    const sqlitePath = join(dir, 'data', 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = new EventLifecycleService(adapter, { now: () => INGESTED })
    const event = standardizeTransaction()
    expect((await service.ingestEvent({ event })).outcome).toBe('STORED')
    const crashDir = join(dir, 'crash')
    mkdirSync(crashDir, { recursive: true })
    const crashDb = join(crashDir, 'risk-monitor.sqlite')
    copyFileSync(sqlitePath, crashDb)
    if (existsSync(`${sqlitePath}-wal`)) copyFileSync(`${sqlitePath}-wal`, `${crashDb}-wal`)
    const recovered = createAdapter(crashDb)
    await recovered.openAndMigrate()
    const recoveredEvent = await recovered.getEvent(event.eventId)
    expect(recoveredEvent?.status).toBe('ACCEPTED')
    expect(await recovered.listEventLifecycles(event.eventId)).toHaveLength(1)
    const recoveredService = new EventLifecycleService(recovered, { now: () => INGESTED })
    const replay = await recoveredService.ingestEvent({ event: standardizeTransaction() })
    expect(replay.outcome).toBe('DUPLICATE')
    expect(await recovered.listEventsBySource('src-mysql-tx')).toHaveLength(1)
    expect(await recovered.listEventLifecycles(event.eventId)).toHaveLength(1)
  })

  it('loads the business YAML sample with its late-data policy', async () => {
    const config = await new YamlBusinessConfigAdapter(sampleFile('business-config.yaml')).loadAndValidate()
    expect(config.lateData).toEqual({ threshold: '1h', recalcVersionRetention: 2 })
  })
})
