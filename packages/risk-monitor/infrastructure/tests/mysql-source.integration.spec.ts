import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { load } from 'js-yaml'
import { createConnection, type Connection } from 'mysql2/promise'
import {
  businessConfigSchema,
  type BusinessConfig,
  type SourceConfig,
  type SourceMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  CollectionService,
  RiskMonitorCollectionError,
  type MySqlSourceClientFactory,
  type PersistencePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  MySql2SourceClientFactory,
  SqlitePersistenceAdapter,
  type MySqlConnectionProfile,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'

// Gated real MySQL integration. Set RISK_MONITOR_MYSQL_TEST_URL to a dedicated
// TEST_FIXTURE database (mysql://user:password@host:port/database). When the
// variable is absent the suite is skipped explicitly; no Docker or MySQL client
// is available in the default developer environment.
const MYSQL_TEST_URL = process.env.RISK_MONITOR_MYSQL_TEST_URL
const SKIP_REASON = 'RISK_MONITOR_MYSQL_TEST_URL is not set; real MySQL TEST_FIXTURE integration skipped'
const SOURCE_ID = 'src-mysql-tx'
const FIXTURE_TABLE = 'risk_monitor_c4_fixture_transactions'
const FIXTURE_SELECT = `SELECT transaction_id, customer_id, account_id, amount, currency, scale, status, type, created_at, updated_at FROM ${FIXTURE_TABLE} WHERE created_at >= ? AND created_at < ?`

interface ParsedUrl {
  readonly user: string
  readonly password: string
  readonly profile: MySqlConnectionProfile
}

function parseMysqlUrl(url: string): ParsedUrl {
  const parsed = new URL(url)
  const database = parsed.pathname.replace(/^\//u, '')
  if (database.length === 0) throw new Error('RISK_MONITOR_MYSQL_TEST_URL must include a dedicated test database name')
  const port = parsed.port.length > 0 ? Number(parsed.port) : 3306
  return {
    user: decodeURIComponent(parsed.username),
    password: decodeURIComponent(parsed.password),
    profile: { host: parsed.hostname, port, database },
  }
}

function fixtureConfig(): BusinessConfig {
  const base = businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
  return {
    ...base,
    queries: {
      ...base.queries,
      templates: base.queries.templates.map(template => template.queryTemplateId === 'qtpl-tx' ? { ...template, template: FIXTURE_SELECT } : template),
    },
    sources: base.sources.map(source => source.sourceId === SOURCE_ID && source.mapping && source.sourceSchema
      ? { ...source, sourceSchema: { ...source.sourceSchema, table: FIXTURE_TABLE }, mapping: { ...source.mapping, table: FIXTURE_TABLE } }
      : source),
  }
}

function withSource(config: BusinessConfig, patch: Partial<SourceConfig>): BusinessConfig {
  return { ...config, sources: config.sources.map(source => source.sourceId === SOURCE_ID ? { ...source, ...patch } : source) }
}

function withMapping(config: BusinessConfig, patch: Partial<SourceMappingManifest>): BusinessConfig {
  const source = config.sources.find(candidate => candidate.sourceId === SOURCE_ID)
  if (!source?.mapping) throw new Error('fixture source mapping is missing')
  return withSource(config, { mapping: { ...source.mapping, ...patch } })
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

describe.skipIf(MYSQL_TEST_URL === undefined)(`C4 MySQL TEST_FIXTURE integration (${SKIP_REASON})`, () => {
  let connection: Connection | undefined
  let adapter: SqlitePersistenceAdapter | undefined
  let dir: string | undefined
  let config: BusinessConfig
  let parsed: ParsedUrl

  beforeAll(async () => {
    if (MYSQL_TEST_URL === undefined) return
    parsed = parseMysqlUrl(MYSQL_TEST_URL)
    config = fixtureConfig()
    connection = await createConnection({
      host: parsed.profile.host,
      port: parsed.profile.port ?? 3306,
      database: parsed.profile.database,
      user: parsed.user,
      password: parsed.password,
      multipleStatements: false,
    })
    await connection.query(`DROP TABLE IF EXISTS \`${FIXTURE_TABLE}\``)
    await connection.query([
      `CREATE TABLE \`${FIXTURE_TABLE}\` (`,
      '  `transaction_id` VARCHAR(64) NOT NULL,',
      '  `customer_id` VARCHAR(64) NOT NULL,',
      '  `account_id` VARCHAR(64) NOT NULL,',
      '  `amount` DECIMAL(18,2) NOT NULL,',
      '  `currency` CHAR(3) NOT NULL,',
      '  `scale` INT NOT NULL,',
      '  `status` VARCHAR(32) NOT NULL,',
      '  `type` VARCHAR(32) NOT NULL,',
      '  `created_at` DATETIME NOT NULL,',
      '  `updated_at` DATETIME(3) NOT NULL,',
      '  PRIMARY KEY (`transaction_id`)',
      ') ENGINE=InnoDB',
    ].join(' '))
    await connection.execute(
      `INSERT INTO \`${FIXTURE_TABLE}\` (transaction_id, customer_id, account_id, amount, currency, scale, status, type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ['tx-1', 'cust-1', 'acct-1', 100.5, 'CNY', 2, 'SUCCESS', 'DEBIT', '2026-01-01 00:00:00', '2026-01-01 00:00:05.000'],
    )
    await connection.execute(
      `INSERT INTO \`${FIXTURE_TABLE}\` (transaction_id, customer_id, account_id, amount, currency, scale, status, type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ['tx-2', 'cust-2', 'acct-2', 20, 'CNY', 2, 'SUCCESS', 'CREDIT', '2026-01-01 00:00:00', '2026-01-01 00:00:06.000'],
    )
    dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c4-mysql-'))
    adapter = new SqlitePersistenceAdapter(join(dir, 'risk-monitor.sqlite'), () => '2026-01-01T00:00:10.000Z')
    await adapter.openAndMigrate()
  }, 60000)

  afterAll(async () => {
    if (connection !== undefined) {
      try {
        await connection.query(`DROP TABLE IF EXISTS \`${FIXTURE_TABLE}\``)
      } finally {
        await connection.end()
      }
    }
    if (adapter !== undefined) await adapter.close()
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  }, 60000)

  function makeService(current: BusinessConfig, persistence: PersistencePort): CollectionService {
    const clientFactory: MySqlSourceClientFactory = new MySql2SourceClientFactory({ resolveProfile: () => parsed.profile })
    let id = 0
    return new CollectionService({
      persistence,
      businessConfig: { loadAndValidate: async () => current },
      credentials: { resolveForAccess: async () => ({ value: JSON.stringify({ user: parsed.user, password: parsed.password }) }) },
      clientFactory,
      clock: { now: () => '2026-01-01T00:00:10.000Z' },
      idGenerator: { nextId: prefix => `${prefix}-${++id}` },
    })
  }

  it('collects incrementally, reconciles tombstones, returns PARTIAL, audits, and honors source disable', async () => {
    if (adapter === undefined || connection === undefined) throw new Error('fixture was not initialized')
    const service = makeService(config, adapter)

    const first = await service.collect({ sourceId: SOURCE_ID })
    expect(first.status).toBe('SUCCEEDED')
    expect(first.rowsProcessed).toBe(2)
    expect(first.eventsStored).toBe(2)
    expect(first.checkpointAdvanced).toBe(true)
    expect(first.checkpointAfter).toEqual({ watermarkValue: '2026-01-01 00:00:06.000', primaryKeyValues: ['tx-2'] })

    await connection.execute(
      `UPDATE \`${FIXTURE_TABLE}\` SET updated_at = ? WHERE transaction_id = ?`,
      ['2026-01-01 00:00:07.000', 'tx-2'],
    )
    await connection.execute(
      `INSERT INTO \`${FIXTURE_TABLE}\` (transaction_id, customer_id, account_id, amount, currency, scale, status, type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ['tx-3', 'cust-3', 'acct-3', 30, 'CNY', 2, 'SUCCESS', 'CREDIT', '2026-01-01 00:00:00', '2026-01-01 00:00:08.000'],
    )
    const second = await service.collect({ sourceId: SOURCE_ID })
    expect(second.status).toBe('SUCCEEDED')
    expect(second.rowsProcessed).toBe(2)
    expect(second.eventsStored).toBe(2)
    expect(second.checkpointAfter).toEqual({ watermarkValue: '2026-01-01 00:00:08.000', primaryKeyValues: ['tx-3'] })
    const afterIncremental = await adapter.listEventsBySource(SOURCE_ID)
    expect(afterIncremental.filter(event => event.status === 'ACCEPTED')).toHaveLength(3)
    expect(afterIncremental.filter(event => event.status === 'SUPERSEDED')).toHaveLength(1)

    await connection.execute(`DELETE FROM \`${FIXTURE_TABLE}\` WHERE transaction_id = ?`, ['tx-1'])
    const reconcileConfig = withMapping(config, { deleteSemantics: 'TOMBSTONE', deleteColumn: 'type', deleteValue: 'DELETE' })
    const reconcile = await makeService(reconcileConfig, adapter).collect({ sourceId: SOURCE_ID, mode: 'RECONCILE' })
    expect(reconcile.status).toBe('SUCCEEDED')
    expect(reconcile.tombstones).toBe(1)
    expect(reconcile.eventsStored).toBe(1)
    expect(reconcile.checkpointAdvanced).toBe(false)
    const afterReconcile = await adapter.listEventsBySource(SOURCE_ID)
    const tombstone = afterReconcile.find(event => event.tags?.includes('TOMBSTONE') === true)
    expect(tombstone).toBeDefined()
    expect(tombstone?.status).toBe('ACCEPTED')
    expect(tombstone?.sourceVersion).toBe('TOMBSTONE:2026-01-01 00:00:05.000')
    expect(await adapter.listAuditRecords('collection.reconcile.tombstone')).toHaveLength(1)

    const partialConfig = withSource(config, { maxRows: 1 })
    const partial = await makeService(partialConfig, adapter).collect({ sourceId: SOURCE_ID, mode: 'RECONCILE' })
    expect(partial.status).toBe('PARTIAL')
    expect(partial.truncated).toBe(true)
    expect(partial.reasons).toContain('ROW_LIMIT')
    expect(partial.rowsProcessed).toBe(1)

    const audits = await adapter.listAuditRecords()
    expect(audits.some(record => record.action === 'collection.started')).toBe(true)
    expect(audits.some(record => record.action === 'collection.completed')).toBe(true)
    expect(audits.some(record => record.action === 'collection.checkpoint.advanced')).toBe(true)
    const auditText = JSON.stringify(audits)
    const eventText = JSON.stringify(await adapter.listEventsBySource(SOURCE_ID))
    if (parsed.password.length > 0) {
      expect(auditText).not.toContain(parsed.password)
      expect(eventText).not.toContain(parsed.password)
    }

    await service.disableSource(SOURCE_ID, 'fixture-admin')
    await expectCollectionError(() => service.collect({ sourceId: SOURCE_ID }), 'SOURCE_DISABLED')
    expect(await adapter.listAuditRecords('collection.source.status_changed')).toHaveLength(1)
  }, 60000)
})
