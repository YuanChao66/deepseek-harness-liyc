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
  type RiskMonitorEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  ApplicationLogCollectionService,
  RiskMonitorCollectionError,
  type ApplicationLogCollectionCredentialResolver,
  type ClockPort,
  type MySqlConnectionSpec,
  type MySqlQueryRequest,
  type MySqlQueryResult,
  type MySqlSourceClientFactory,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const MYSQL_SOURCE = 'src-mysql-app-log'
const SSH_SOURCE = 'log-ssh-app-1'
const CREDENTIAL_VALUE = 'ro:secret'
const WINDOW = { start: '2026-01-01T00:00:00Z', end: '2026-01-01T00:05:00Z' }

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c8-collection-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

async function createAdapter(): Promise<SqlitePersistenceAdapter> {
  const adapter = new SqlitePersistenceAdapter(await tempDbPath(), () => '2026-01-01T00:00:20Z')
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function sampleConfig(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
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
  adapter: SqlitePersistenceAdapter
  config: BusinessConfig
  responder: Responder
  credentials?: ApplicationLogCollectionCredentialResolver
}): { service: ApplicationLogCollectionService; state: FakeFactoryState } {
  const { factory, state } = fakeFactory(options.responder)
  const service = new ApplicationLogCollectionService({
    persistence: options.adapter,
    businessConfig: { loadAndValidate: async () => options.config },
    credentials: options.credentials ?? { resolveForAccess: async () => ({ value: CREDENTIAL_VALUE }) },
    clientFactory: factory,
    clock: createClock('2026-01-01T00:00:10.000Z'),
    idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
  })
  return { service, state }
}

function logRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    log_id: 'log-1',
    app_id: 'app-payments',
    logged_at: '2026-01-01 00:00:05',
    level: 'INFO',
    logger: 'com.acme.app',
    message: 'started',
    trace_id: 'trace-1',
    ...overrides,
  }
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
  return state
}

function findApplicationLog(events: readonly RiskMonitorEvent[], traceId: string) {
  return events.find(
    (event): event is Extract<RiskMonitorEvent, { eventType: 'APPLICATION_LOG' }> =>
      event.eventType === 'APPLICATION_LOG' && event.payload.traceId === traceId,
  )
}

describe('C8 MySQL application-log collection integration', () => {
  it('collects whitelisted rows, maps errorClass, registers APP_LOG_ERROR inputs, and dedups retries', async () => {
    const adapter = await createAdapter()
    const rows = [
      logRow(),
      logRow({ log_id: 'log-2', logged_at: '2026-01-01 00:00:06', level: 'ERROR', logger: 'com.acme.payments', message: 'payment declined for customerId=CUST-9 contact alice@example.com', trace_id: 'trace-2' }),
      logRow({ log_id: 'log-3', logged_at: '2026-01-01 00:00:07', level: 'ERROR', logger: 'com.acme.db', message: 'SQLTimeoutException on query', trace_id: 'trace-3' }),
    ]
    const { service, state } = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows }) })

    const first = await service.collect({ logSourceId: MYSQL_SOURCE, mode: 'WINDOW', window: WINDOW })
    expect(first.status).toBe('SUCCEEDED')
    expect(first.rowsFetched).toBe(3)
    expect(first.rowsProcessed).toBe(3)
    expect(first.eventsStored).toBe(3)
    expect(first.riskInputs).toBe(2)
    expect(first.checkpointAdvanced).toBe(true)
    expect(state.specs[0]).toMatchObject({ sourceId: MYSQL_SOURCE, readOnly: true, credentialRef: 'RISK_MONITOR_MYSQL_RO', credentialValue: CREDENTIAL_VALUE })
    expect(state.closes).toBe(1)
    expect(state.requests[0]?.sql).toContain('FROM `application_logs`')
    expect(state.requests[0]?.sql).toContain('`log_id`')
    expect(state.requests[0]?.sql).not.toContain(';')

    const events = await adapter.listEventsBySource(MYSQL_SOURCE)
    expect(events).toHaveLength(3)
    const declined = findApplicationLog(events, 'trace-2')
    expect(declined?.payload.errorClass).toBe('PAYMENT_DECLINED')
    expect(String(declined?.payload.message)).toContain('customerId=[REDACTED]')
    expect(String(declined?.payload.message)).toContain('[REDACTED]')
    expect(String(declined?.payload.message)).not.toContain('alice@example.com')
    expect(findApplicationLog(events, 'trace-3')?.payload.errorClass).toBe('DATABASE_TIMEOUT')
    expect(findApplicationLog(events, 'trace-1')?.payload.errorClass).toBeUndefined()

    const riskInputs = await adapter.listAuditRecords('risk_input.application_log.registered')
    expect(riskInputs).toHaveLength(2)
    expect(afterStateOf(riskInputs[0])).toMatchObject({ riskInputType: 'APP_LOG_ERROR', logSourceId: MYSQL_SOURCE })
    const checkpoints = await adapter.listAuditRecords('collection.checkpoint.advanced')
    expect(checkpoints).toHaveLength(1)
    expect(afterStateOf(checkpoints[0]).watermark).toMatchObject({ column: 'logged_at', primaryKey: ['log-3'] })

    const second = await service.collect({ logSourceId: MYSQL_SOURCE, mode: 'WINDOW', window: WINDOW })
    expect(second.eventsStored).toBe(0)
    expect(second.eventsDuplicate).toBe(3)
    expect(second.riskInputs).toBe(0)
    expect(second.checkpointAdvanced).toBe(false)
    expect(await adapter.listEventsBySource(MYSQL_SOURCE)).toHaveLength(3)
    expect(await adapter.listAuditRecords('risk_input.application_log.registered')).toHaveLength(2)
  })

  it('marks partial collection when the row limit is hit and reports the truncation reason', async () => {
    const adapter = await createAdapter()
    const config = sampleConfig()
    const mysql = config.logSources.find(source => source.logSourceId === MYSQL_SOURCE)!
    mysql.maxRows = 1
    const rows = [
      logRow(),
      logRow({ log_id: 'log-2', logged_at: '2026-01-01 00:00:06' }),
    ]
    const { service } = makeService({ adapter, config, responder: () => ({ rows }) })
    const result = await service.collect({ logSourceId: MYSQL_SOURCE, mode: 'WINDOW', window: WINDOW })
    expect(result.status).toBe('PARTIAL')
    expect(result.truncated).toBe(true)
    expect(result.reasons).toContain('ROW_LIMIT')
    expect(result.eventsStored).toBe(1)
    const health = await adapter.listAuditRecords('collection.source.health')
    expect(afterStateOf(health.at(-1)).status).toBe('DEGRADED')
  })

  it('returns PARTIAL and DATA_QUALITY when an optional field is missing', async () => {
    const adapter = await createAdapter()
    const rows = [logRow({ trace_id: null })]
    const { service } = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows }) })
    const result = await service.collect({ logSourceId: MYSQL_SOURCE, mode: 'WINDOW', window: WINDOW })
    expect(result.status).toBe('PARTIAL')
    expect(result.reasons).toContain('DATA_QUALITY')
    expect(result.eventsQuarantined).toBe(1)
    expect(result.riskInputs).toBe(0)
  })

  it('does not advance a checkpoint for BACKFILL collections', async () => {
    const adapter = await createAdapter()
    const rows = [logRow()]
    const { service } = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows }) })
    const result = await service.collect({ logSourceId: MYSQL_SOURCE, mode: 'BACKFILL', window: WINDOW })
    expect(result.eventsStored).toBe(1)
    expect(result.checkpointBefore).toBeNull()
    expect(result.checkpointAfter).toBeNull()
    expect(result.checkpointAdvanced).toBe(false)
    expect(await adapter.listAuditRecords('collection.checkpoint.advanced')).toHaveLength(0)
  })

  it('rejects SSH_FILE log sources from the scheduled collection service without connecting', async () => {
    const adapter = await createAdapter()
    const { service, state } = makeService({ adapter, config: sampleConfig(), responder: () => ({ rows: [] }) })
    const error = await expectCollectionError(() => service.collect({ logSourceId: SSH_SOURCE, mode: 'WINDOW', window: WINDOW }), 'SOURCE_NOT_MYSQL')
    expect(error.message).toContain('query-only')
    expect(state.specs).toHaveLength(0)
    expect(await adapter.listAuditRecords('collection.checkpoint.advanced')).toHaveLength(0)
  })

  it('rejects a query template that is not a read-only whitelisted SELECT', async () => {
    const adapter = await createAdapter()
    const config = sampleConfig()
    config.queries.templates = config.queries.templates.map(template => template.queryTemplateId === 'qtpl-app-log'
      ? { ...template, template: `${template.template}; DROP TABLE application_logs` }
      : template)
    const { service, state } = makeService({ adapter, config, responder: () => ({ rows: [] }) })
    await expectCollectionError(() => service.collect({ logSourceId: MYSQL_SOURCE, mode: 'WINDOW', window: WINDOW }), 'QUERY_REJECTED')
    expect(state.requests).toHaveLength(0)
  })

  it('reports a credential failure without leaking credential material', async () => {
    const adapter = await createAdapter()
    const { service } = makeService({
      adapter,
      config: sampleConfig(),
      responder: () => ({ rows: [] }),
      credentials: { resolveForAccess: async () => { throw new Error('missing secret-value-123') } },
    })
    const error = await expectCollectionError(() => service.collect({ logSourceId: MYSQL_SOURCE, mode: 'WINDOW', window: WINDOW }), 'CREDENTIAL_UNAVAILABLE')
    expect(error.message).not.toContain('secret-value-123')
    const failed = await adapter.listAuditRecords('collection.failed')
    expect(failed.length).toBeGreaterThan(0)
    expect(JSON.stringify(failed)).not.toContain('secret-value-123')
  })
})
