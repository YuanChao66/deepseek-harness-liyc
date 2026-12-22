import { afterEach, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { load } from 'js-yaml'
import {
  businessConfigSchema,
  type AuditRecord,
  type BusinessConfig,
  type SourceConfig,
  type SourceMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  CollectionService,
  MySqlSourceClientError,
  RiskMonitorCollectionError,
  type ClockPort,
  type CollectionCredentialResolver,
  type MySqlConnectionSpec,
  type MySqlQueryRequest,
  type MySqlQueryResult,
  type MySqlSourceClientFactory,
  type PersistencePort,
  type PersistenceWriteTransaction,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const SOURCE_ID = 'src-mysql-tx'
const CREDENTIAL_VALUE = 'ro:secret'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c4-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, now: () => string = () => '2026-01-01T00:00:20Z'): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now)
  adapters.push(adapter)
  return adapter
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

class FailCheckpointPersistence extends SqlitePersistenceAdapter {
  failOnCall: number | null = null
  private calls = 0

  override async runWriteTransaction<T>(action: (tx: PersistenceWriteTransaction) => T | Promise<T>): Promise<T> {
    this.calls += 1
    if (this.failOnCall !== null && this.calls === this.failOnCall) {
      this.failOnCall = null
      throw new Error('simulated crash before checkpoint commit')
    }
    return super.runWriteTransaction(action)
  }
}

function sampleConfig(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

function sourceOf(config: BusinessConfig): SourceConfig {
  const source = config.sources.find(candidate => candidate.sourceId === SOURCE_ID)
  if (!source) throw new Error('sample source is missing')
  return source
}

function mappingOf(config: BusinessConfig): SourceMappingManifest {
  const mapping = sourceOf(config).mapping
  if (!mapping) throw new Error('sample mapping is missing')
  return mapping
}

function withSource(config: BusinessConfig, patch: Partial<SourceConfig>): BusinessConfig {
  return { ...config, sources: config.sources.map(source => source.sourceId === SOURCE_ID ? { ...source, ...patch } : source) }
}

function withTemplate(config: BusinessConfig, template: string): BusinessConfig {
  return {
    ...config,
    queries: {
      ...config.queries,
      templates: config.queries.templates.map(candidate => candidate.queryTemplateId === 'qtpl-tx' ? { ...candidate, template } : candidate),
    },
  }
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

function createClock(start: string): ClockPort {
  const base = Date.parse(start)
  let offset = 0
  return { now: () => new Date(base + (offset++) * 1000).toISOString() }
}

interface FakeFactoryState {
  readonly specs: MySqlConnectionSpec[]
  readonly requests: MySqlQueryRequest[]
  closes: number
}

type Responder = (request: MySqlQueryRequest, callIndex: number) => MySqlQueryResult | Promise<MySqlQueryResult>

function fakeFactory(responder: Responder): { factory: MySqlSourceClientFactory; state: FakeFactoryState } {
  const state: FakeFactoryState = { specs: [], requests: [], closes: 0 }
  const factory: MySqlSourceClientFactory = {
    async create(spec) {
      state.specs.push(spec)
      return {
        async query(request) {
          state.requests.push(request)
          return responder(request, state.requests.length)
        },
        async close() {
          state.closes += 1
        },
      }
    },
  }
  return { factory, state }
}

let globalIds = 0

function makeService(options: {
  adapter: PersistencePort
  config: BusinessConfig
  responder: Responder
  clockStart?: string
  credentials?: CollectionCredentialResolver
}): { service: CollectionService; state: FakeFactoryState } {
  const { factory, state } = fakeFactory(options.responder)
  const service = new CollectionService({
    persistence: options.adapter,
    businessConfig: { loadAndValidate: async () => options.config },
    credentials: options.credentials ?? { resolveForAccess: async () => ({ value: CREDENTIAL_VALUE }) },
    clientFactory: factory,
    clock: createClock(options.clockStart ?? '2026-01-01T00:00:10.000Z'),
    idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
  })
  return { service, state }
}

async function expectCollectionError(run: () => Promise<unknown>, code: string): Promise<RiskMonitorCollectionError> {
  try {
    await run()
  } catch (error) {
    expect(error).toBeInstanceOf(RiskMonitorCollectionError)
    const collectionError = error as RiskMonitorCollectionError
    expect(collectionError.code).toBe(code)
    return collectionError
  }
  throw new Error(`expected ${code}`)
}

function afterStateOf(record: AuditRecord | undefined): Record<string, unknown> {
  const state = record?.afterState
  if (typeof state !== 'object' || state === null || Array.isArray(state)) throw new Error('audit record has no afterState')
  return state as Record<string, unknown>
}

describe('C4 MySQL collection integration', () => {
  it('persists events before advancing the checkpoint, dedups retries, and audits without secrets', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const rows = [transactionRow(), transactionRow({ transaction_id: 'tx-2', updated_at: '2026-01-01T00:00:06Z' })]
    const { service, state } = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows }) })

    const first = await service.collect({ sourceId: SOURCE_ID })
    expect(first.status).toBe('SUCCEEDED')
    expect(first.rowsFetched).toBe(2)
    expect(first.rowsProcessed).toBe(2)
    expect(first.eventsStored).toBe(2)
    expect(first.checkpointAdvanced).toBe(true)
    expect(first.checkpointAfter).toEqual({ watermarkValue: '2026-01-01T00:00:06Z', primaryKeyValues: ['tx-2'] })
    expect(state.requests[0]?.params).toEqual(['2025-12-31 23:59:00.000', '2025-12-31 23:59:00.000', '', 10001])
    expect(state.specs[0]).toMatchObject({ sourceId: SOURCE_ID, readOnly: true, credentialRef: 'RISK_MONITOR_MYSQL_RO', credentialValue: CREDENTIAL_VALUE })
    expect(state.closes).toBe(1)

    const events = await adapter.listEventsBySource(SOURCE_ID)
    expect(events).toHaveLength(2)
    expect(events.every(event => event.status === 'ACCEPTED' && event.sourceType === 'MYSQL' && event.eventType === 'TRANSACTION')).toBe(true)
    const checkpoints = await adapter.listAuditRecords('collection.checkpoint.advanced')
    expect(checkpoints).toHaveLength(1)
    expect(afterStateOf(checkpoints[0])).toMatchObject({ sourceId: SOURCE_ID, table: 'transactions', mode: 'INCREMENTAL', rowsProcessed: 2 })
    expect(await adapter.listAuditRecords('collection.started')).toHaveLength(1)
    expect(await adapter.listAuditRecords('collection.completed')).toHaveLength(1)
    const healthRecords = await adapter.listAuditRecords('collection.source.health')
    expect(afterStateOf(healthRecords.at(-1))).toMatchObject({ sourceId: SOURCE_ID, status: 'HEALTHY' })
    expect(await service.getSourceState(SOURCE_ID)).toMatchObject({
      enabled: true,
      health: { status: 'HEALTHY' },
      checkpoint: { watermarkValue: '2026-01-01T00:00:06Z', primaryKeyValues: ['tx-2'] },
    })

    const second = await service.collect({ sourceId: SOURCE_ID })
    expect(second.status).toBe('SUCCEEDED')
    expect(second.eventsStored).toBe(0)
    expect(second.eventsDuplicate).toBe(2)
    expect(second.checkpointAdvanced).toBe(false)
    expect(second.checkpointAfter).toEqual(first.checkpointAfter)
    expect(state.requests[1]?.params).toEqual(['2025-12-31 23:59:06.000', '2025-12-31 23:59:06.000', 'tx-2', 10001])
    expect(await adapter.listEventsBySource(SOURCE_ID)).toHaveLength(2)
    expect(await adapter.listAuditRecords('collection.checkpoint.advanced')).toHaveLength(1)
    expect(state.closes).toBe(2)

    const auditText = JSON.stringify(await adapter.listAuditRecords())
    const eventText = JSON.stringify(await adapter.listEventsBySource(SOURCE_ID))
    expect(auditText).not.toContain('ro:secret')
    expect(auditText).not.toContain('ro-secret')
    expect(eventText).not.toContain('ro:secret')
  })

  it('does not advance the checkpoint when the completion transaction fails, and resumes idempotently after reopen', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = new FailCheckpointPersistence(sqlitePath, () => '2026-01-01T00:00:20Z')
    adapters.push(adapter)
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const rows = [transactionRow(), transactionRow({ transaction_id: 'tx-2', updated_at: '2026-01-01T00:00:06Z' })]
    const responder: Responder = () => ({ rows })
    const { service } = makeService({ adapter, config, responder })
    // 1: started audit, 2-3: event persistence, 4: checkpoint and completion transaction
    adapter.failOnCall = 4
    const error = await expectCollectionError(() => service.collect({ sourceId: SOURCE_ID }), 'PERSISTENCE_FAILED')
    expect(error.message).not.toContain('simulated crash')
    expect(await adapter.listAuditRecords('collection.checkpoint.advanced')).toHaveLength(0)
    expect(await adapter.listEventsBySource(SOURCE_ID)).toHaveLength(2)
    expect(await adapter.listAuditRecords('collection.failed')).toHaveLength(1)
    await adapter.close()

    const reopened = createAdapter(sqlitePath, () => '2026-01-01T00:00:30Z')
    await reopened.openAndMigrate()
    const { service: retryService } = makeService({ adapter: reopened, config, responder })
    const retried = await retryService.collect({ sourceId: SOURCE_ID })
    expect(retried.eventsStored).toBe(0)
    expect(retried.eventsDuplicate).toBe(2)
    expect(retried.checkpointAdvanced).toBe(true)
    expect(await reopened.listEventsBySource(SOURCE_ID)).toHaveLength(2)
    expect(await reopened.listAuditRecords('collection.checkpoint.advanced')).toHaveLength(1)
  })

  it('marks rows missing from a full reconciliation scan as tombstones and keeps NONE sources untouched', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const base = sampleConfig()
    const tombstoneConfig = withSource(base, {
      mapping: { ...mappingOf(base), deleteSemantics: 'TOMBSTONE', deleteColumn: 'type', deleteValue: 'DELETE' },
    })
    const rows = [transactionRow(), transactionRow({ transaction_id: 'tx-2', updated_at: '2026-01-01T00:00:06Z' })]
    const { service } = makeService({
      adapter,
      config: tombstoneConfig,
      responder: (_request, index) => ({ rows: index === 1 ? rows : [rows[1] as Record<string, unknown>] }),
    })
    expect((await service.collect({ sourceId: SOURCE_ID })).eventsStored).toBe(2)

    const reconcile = await service.collect({ sourceId: SOURCE_ID, mode: 'RECONCILE' })
    expect(reconcile.status).toBe('SUCCEEDED')
    expect(reconcile.tombstones).toBe(1)
    expect(reconcile.checkpointAdvanced).toBe(false)
    const events = await adapter.listEventsBySource(SOURCE_ID)
    expect(events).toHaveLength(3)
    const tombstone = events.find(event => (event.tags ?? []).includes('TOMBSTONE'))
    expect(tombstone?.status).toBe('ACCEPTED')
    expect(tombstone?.sourceVersion).toBe('TOMBSTONE:2026-01-01T00:00:05Z')
    const superseded = events.find(event => event.eventId === tombstone?.supersedesEventId)
    expect(superseded?.status).toBe('SUPERSEDED')
    expect(await adapter.listAuditRecords('collection.reconcile.tombstone')).toHaveLength(1)

    const repeated = await service.collect({ sourceId: SOURCE_ID, mode: 'RECONCILE' })
    expect(repeated.eventsStored).toBe(0)
    expect(repeated.eventsDuplicate).toBe(1)
    expect(repeated.tombstones).toBe(0)
    expect(await adapter.listEventsBySource(SOURCE_ID)).toHaveLength(3)
    expect(await adapter.listAuditRecords('collection.reconcile.tombstone')).toHaveLength(1)

    const noneAdapter = createAdapter(await tempDbPath())
    await noneAdapter.openAndMigrate()
    const none = makeService({
      adapter: noneAdapter,
      config: base,
      responder: (_request, index) => ({ rows: index === 1 ? rows : [rows[1] as Record<string, unknown>] }),
    })
    expect((await none.service.collect({ sourceId: SOURCE_ID })).eventsStored).toBe(2)
    const noneReconcile = await none.service.collect({ sourceId: SOURCE_ID, mode: 'RECONCILE' })
    expect(noneReconcile.tombstones).toBe(0)
    expect(await noneAdapter.listEventsBySource(SOURCE_ID)).toHaveLength(2)
    expect(await noneAdapter.listAuditRecords('collection.reconcile.tombstone')).toHaveLength(0)
  })

  it('converts a soft-deleted row into a tombstone event', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const base = sampleConfig()
    const config = withSource(base, {
      mapping: { ...mappingOf(base), deleteSemantics: 'SOFT_DELETE', deleteColumn: 'currency', deleteValue: 'DEL' },
    })
    const { service } = makeService({ adapter, config, responder: () => ({ rows: [transactionRow({ transaction_id: 'tx-9', currency: 'DEL' })] }) })
    const result = await service.collect({ sourceId: SOURCE_ID })
    expect(result.status).toBe('SUCCEEDED')
    expect(result.eventsStored).toBe(1)
    expect(result.tombstones).toBe(1)
    const events = await adapter.listEventsBySource(SOURCE_ID)
    expect(events).toHaveLength(1)
    expect(events[0]?.status).toBe('ACCEPTED')
    expect(events[0]?.tags).toContain('TOMBSTONE')
    expect(events[0]?.sourceVersion).toBe('TOMBSTONE:2026-01-01T00:00:05Z')
    expect(await adapter.listAuditRecords('collection.soft_delete.tombstone')).toHaveLength(1)
  })

  it('returns PARTIAL with ROW_LIMIT and only persists the accepted rows', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = withSource(sampleConfig(), { maxRows: 1 })
    const rows = [transactionRow(), transactionRow({ transaction_id: 'tx-2', updated_at: '2026-01-01T00:00:06Z' })]
    const { service } = makeService({ adapter, config, responder: () => ({ rows }) })
    const result = await service.collect({ sourceId: SOURCE_ID })
    expect(result.status).toBe('PARTIAL')
    expect(result.truncated).toBe(true)
    expect(result.reasons).toContain('ROW_LIMIT')
    expect(result.errorCode).toBe('ROW_LIMIT')
    expect(result.rowsFetched).toBe(2)
    expect(result.rowsProcessed).toBe(1)
    expect(result.eventsStored).toBe(1)
    expect(result.checkpointAdvanced).toBe(true)
    expect(result.checkpointAfter).toEqual({ watermarkValue: '2026-01-01T00:00:05Z', primaryKeyValues: ['tx-1'] })
    expect(await adapter.listEventsBySource(SOURCE_ID)).toHaveLength(1)
    const health = await adapter.listAuditRecords('collection.source.health')
    expect(afterStateOf(health.at(-1))).toMatchObject({ status: 'DEGRADED', message: 'ROW_LIMIT' })
  })

  it('returns PARTIAL with BYTE_LIMIT and does not persist or advance when the first row exceeds maxBytes', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = withSource(sampleConfig(), { maxBytes: 50 })
    const { service } = makeService({ adapter, config, responder: () => ({ rows: [transactionRow()] }) })
    const result = await service.collect({ sourceId: SOURCE_ID })
    expect(result.status).toBe('PARTIAL')
    expect(result.truncated).toBe(true)
    expect(result.reasons).toContain('BYTE_LIMIT')
    expect(result.errorCode).toBe('BYTE_LIMIT')
    expect(result.rowsProcessed).toBe(0)
    expect(result.eventsStored).toBe(0)
    expect(result.checkpointAdvanced).toBe(false)
    expect(result.checkpointAfter).toEqual({ watermarkValue: '2026-01-01T00:00:00Z', primaryKeyValues: [] })
    expect(await adapter.listEventsBySource(SOURCE_ID)).toHaveLength(0)
    expect(await adapter.listAuditRecords('collection.checkpoint.advanced')).toHaveLength(0)
  })

  it('reports PARSE_FAILED as PARTIAL without treating the failed row as empty or advancing the checkpoint', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const rows = [transactionRow({ status: 'UNKNOWN_STATUS' }), transactionRow({ transaction_id: 'tx-2' })]
    const { service } = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows }) })
    const result = await service.collect({ sourceId: SOURCE_ID })
    expect(result.status).toBe('PARTIAL')
    expect(result.reasons).toContain('PARSE_FAILED')
    expect(result.errorCode).toBe('PARSE_FAILED')
    expect(result.rowsFetched).toBe(2)
    expect(result.rowsProcessed).toBe(1)
    expect(result.eventsStored).toBe(0)
    expect(result.eventsRejected + result.eventsQuarantined).toBe(1)
    expect(result.checkpointAdvanced).toBe(false)
    expect(await adapter.listEventsBySource(SOURCE_ID)).toHaveLength(0)
    expect(await adapter.listAuditRecords('collection.row.rejected')).toHaveLength(1)
    const completed = await adapter.listAuditRecords('collection.completed')
    expect(afterStateOf(completed.at(-1))).toMatchObject({ status: 'PARTIAL', rowsProcessed: 1, eventsStored: 0 })
    expect(await adapter.listAuditRecords('collection.checkpoint.advanced')).toHaveLength(0)
  })

  it('maps connection, query timeout, and credential failures to secret-free errors with failed audits', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()

    const unreachableFactory: MySqlSourceClientFactory = {
      async create() { throw new MySqlSourceClientError('DATA_SOURCE_UNAVAILABLE', 'Source is unavailable') },
    }
    const unreachable = new CollectionService({
      persistence: adapter,
      businessConfig: { loadAndValidate: async () => config },
      credentials: { resolveForAccess: async () => ({ value: CREDENTIAL_VALUE }) },
      clientFactory: unreachableFactory,
      clock: createClock('2026-01-01T00:00:10.000Z'),
      idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
    })
    const connectionError = await expectCollectionError(() => unreachable.collect({ sourceId: SOURCE_ID }), 'DATA_SOURCE_UNAVAILABLE')
    expect(connectionError.message).not.toContain('ro:secret')
    expect(await adapter.listAuditRecords('collection.failed')).toHaveLength(1)
    const unhealthy = await adapter.listAuditRecords('collection.source.health')
    expect(afterStateOf(unhealthy.at(-1))).toMatchObject({ status: 'UNHEALTHY', lastErrorCode: 'DATA_SOURCE_UNAVAILABLE' })

    const timedOut = makeService({
      adapter,
      config,
      responder: () => { throw new MySqlSourceClientError('QUERY_TIMEOUT', 'Source query timed out') },
    })
    const timeoutError = await expectCollectionError(() => timedOut.service.collect({ sourceId: SOURCE_ID }), 'QUERY_TIMEOUT')
    expect(timeoutError.message).not.toContain('ro:secret')
    expect(timedOut.state.closes).toBe(1)
    const failed = await adapter.listAuditRecords('collection.failed')
    expect(afterStateOf(failed.at(-1))).toMatchObject({ errorCode: 'QUERY_TIMEOUT' })

    const missingCredential = makeService({
      adapter,
      config,
      responder: () => ({ rows: [] }),
      credentials: { resolveForAccess: async () => { throw new Error('credential ro:secret missing') } },
    })
    const credentialError = await expectCollectionError(() => missingCredential.service.collect({ sourceId: SOURCE_ID }), 'CREDENTIAL_UNAVAILABLE')
    expect(credentialError.message).not.toContain('ro:secret')
    expect(missingCredential.state.specs).toHaveLength(0)
    const auditText = JSON.stringify(await adapter.listAuditRecords())
    expect(auditText).not.toContain('ro:secret')
  })

  it('rejects unauthorized templates before opening a source connection and records the failure', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const cases: { readonly template: string; readonly code: string }[] = [
      { template: 'SELECT transaction_id FROM users WHERE created_at >= ?', code: 'TABLE_NOT_AUTHORIZED' },
      { template: 'SELECT password FROM transactions WHERE created_at >= ?', code: 'COLUMN_NOT_AUTHORIZED' },
      { template: 'SELECT transaction_id FROM transactions; DROP TABLE transactions', code: 'QUERY_REJECTED' },
      { template: 'SELECT transaction_id FROM transactions UNION SELECT password FROM users', code: 'QUERY_REJECTED' },
    ]
    for (const entry of cases) {
      const { service, state } = makeService({
        adapter,
        config: withTemplate(sampleConfig(), entry.template),
        responder: () => ({ rows: [] }),
      })
      await expectCollectionError(() => service.collect({ sourceId: SOURCE_ID }), entry.code)
      expect(state.specs).toHaveLength(0)
      expect(state.requests).toHaveLength(0)
    }
    const failed = await adapter.listAuditRecords('collection.failed')
    expect(failed).toHaveLength(cases.length)
    expect(afterStateOf(failed[0])).toMatchObject({ errorCode: 'TABLE_NOT_AUTHORIZED' })
  })

  it('rejects collection from a disabled source, audits the toggle, and resumes after enabling', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const { service, state } = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows: [transactionRow()] }) })
    await service.disableSource(SOURCE_ID, 'admin-1')
    expect((await service.getSourceState(SOURCE_ID)).enabled).toBe(false)
    await expectCollectionError(() => service.collect({ sourceId: SOURCE_ID }), 'SOURCE_DISABLED')
    expect(state.specs).toHaveLength(0)
    const rejected = await adapter.listAuditRecords('collection.failed')
    expect(rejected).toHaveLength(1)
    expect(rejected[0]?.resultStatus).toBe('REJECTED')
    expect(afterStateOf(rejected[0])).toMatchObject({ errorCode: 'SOURCE_DISABLED' })
    expect((await service.getSourceState(SOURCE_ID)).health).toBeNull()

    await service.enableSource(SOURCE_ID, 'admin-2')
    const toggles = await adapter.listAuditRecords('collection.source.status_changed')
    expect(toggles).toHaveLength(2)
    expect(afterStateOf(toggles[0])).toMatchObject({ sourceId: SOURCE_ID, enabled: false, actor: 'admin-1' })
    expect(afterStateOf(toggles[1])).toMatchObject({ sourceId: SOURCE_ID, enabled: true, actor: 'admin-2' })
    const result = await service.collect({ sourceId: SOURCE_ID })
    expect(result.eventsStored).toBe(1)
    expect(JSON.stringify(await adapter.listAuditRecords())).not.toContain('ro:secret')
  })

  it('drops events beyond the late-data threshold and recalculates events within it using the C3 lifecycle', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const dropped = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows: [transactionRow()] }), clockStart: '2026-01-01T03:00:00.000Z' })
    const droppedResult = await dropped.service.collect({ sourceId: SOURCE_ID })
    expect(droppedResult.eventsStored).toBe(0)
    expect(droppedResult.eventsDropped).toBe(1)
    expect(droppedResult.checkpointAdvanced).toBe(true)
    const droppedEvents = await adapter.listEventsBySource(SOURCE_ID)
    expect(droppedEvents).toHaveLength(1)
    expect(droppedEvents[0]?.status).toBe('REJECTED')
    expect(droppedEvents[0]?.statusReason).toBe('LATE_DATA_BEYOND_THRESHOLD')
    expect(await adapter.listAuditRecords('event.late_data.dropped')).toHaveLength(1)

    const lateAdapter = createAdapter(await tempDbPath())
    await lateAdapter.openAndMigrate()
    const recalculated = makeService({ adapter: lateAdapter, config: sampleConfig(), responder: () => ({ rows: [transactionRow()] }), clockStart: '2026-01-01T00:10:00.000Z' })
    const recalculatedResult = await recalculated.service.collect({ sourceId: SOURCE_ID })
    expect(recalculatedResult.eventsStored).toBe(1)
    const stored = await lateAdapter.listEventsBySource(SOURCE_ID)
    expect(stored).toHaveLength(1)
    expect(stored[0]?.tags).toContain('LATE_DATA_RECALCULATION')
    expect(await lateAdapter.listAuditRecords('event.late_data.recalculation')).toHaveLength(1)
  })
})
