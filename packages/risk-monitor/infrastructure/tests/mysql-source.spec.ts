import { describe, expect, it } from 'vitest'
import type { MySqlConnectionSpec } from '@deepseek-ai/dsh-risk-monitor-application'
import { MySqlSourceClientError } from '@deepseek-ai/dsh-risk-monitor-application'
import { MySql2SourceClientFactory, type MySql2ConnectionOptions, type MySql2RawConnection, type MySql2RawQueryResult } from '../src/index.ts'

interface RecordedQuery {
  readonly sql: string
  readonly values?: readonly unknown[] | undefined
  readonly timeout?: number | undefined
}

function spec(overrides: Partial<MySqlConnectionSpec> = {}): MySqlConnectionSpec {
  return {
    sourceId: 'src-mysql-tx',
    endpointRef: 'endpoint-ref/mysql-test',
    credentialRef: 'RISK_MONITOR_MYSQL_RO',
    credentialValue: 'ro-user:ro-secret',
    timeoutMs: 1000,
    maxRows: 10,
    maxBytes: 10000,
    readOnly: true,
    ...overrides,
  }
}

function harness(handler?: (query: RecordedQuery) => Promise<MySql2RawQueryResult> | MySql2RawQueryResult): {
  factory: MySql2SourceClientFactory
  calls: RecordedQuery[]
  options: () => MySql2ConnectionOptions | undefined
  ended: () => boolean
} {
  const calls: RecordedQuery[] = []
  let captured: MySql2ConnectionOptions | undefined
  let ended = false
  const connection: MySql2RawConnection = {
    query: async (query) => {
      calls.push(query)
      if (handler) return handler(query)
      return { rows: [], fields: [] }
    },
    end: async () => { ended = true },
  }
  const factory = new MySql2SourceClientFactory({
    resolveProfile: () => ({ host: 'db.test', port: 3307, database: 'biz' }),
    connect: async (options) => {
      captured = options
      return connection
    },
  })
  return { factory, calls, options: () => captured, ended: () => ended }
}

async function expectClientError(run: () => Promise<unknown>, code: string): Promise<MySqlSourceClientError> {
  try {
    await run()
  } catch (error) {
    expect(error).toBeInstanceOf(MySqlSourceClientError)
    const clientError = error as MySqlSourceClientError
    expect(clientError.code).toBe(code)
    return clientError
  }
  throw new Error(`expected ${code}`)
}

describe('MySql2SourceClientFactory', () => {
  it('opens a read-only connection with safe driver options and parsed credentials', async () => {
    const h = harness()
    const client = await h.factory.create(spec())
    expect(h.options()).toMatchObject({
      host: 'db.test',
      port: 3307,
      database: 'biz',
      user: 'ro-user',
      password: 'ro-secret',
      multipleStatements: false,
      dateStrings: true,
      connectTimeout: 1000,
    })
    expect(h.calls.map(call => call.sql)).toEqual(['SET SESSION TRANSACTION READ ONLY'])
    await client.query({
      sql: 'SELECT `transaction_id` FROM `transactions` WHERE `updated_at` > ? LIMIT ?',
      params: ['2026-01-01 00:00:00.000', 11],
      timeoutMs: 1000,
      maxRows: 11,
      maxBytes: 10000,
    })
    expect(h.calls.map(call => call.sql)).toEqual([
      'SET SESSION TRANSACTION READ ONLY',
      'START TRANSACTION READ ONLY',
      'SELECT `transaction_id` FROM `transactions` WHERE `updated_at` > ? LIMIT ?',
      'ROLLBACK',
    ])
    expect(h.calls[2]?.values).toEqual(['2026-01-01 00:00:00.000', 11])
    await client.close()
    expect(h.ended()).toBe(true)
  })

  it('parses JSON credentials without exposing them in errors', async () => {
    const h = harness()
    const client = await h.factory.create(spec({ credentialValue: '{"user":"ro","password":"p@ss:secret"}' }))
    expect(h.options()).toMatchObject({ user: 'ro', password: 'p@ss:secret' })
    await client.close()
  })

  it('rejects a non-read-only connection specification before connecting', async () => {
    const h = harness()
    const bad = JSON.parse(JSON.stringify({ ...spec(), readOnly: false })) as MySqlConnectionSpec
    const error = await expectClientError(() => h.factory.create(bad), 'READ_ONLY_REQUIRED')
    expect(error.message).not.toContain('ro-secret')
  })

  it('rejects malformed credentials without echoing the value', async () => {
    const h = harness()
    const error = await expectClientError(() => h.factory.create(spec({ credentialValue: 'plain-secret-without-colon' })), 'AUTHENTICATION_FAILED')
    expect(error.message).not.toContain('plain-secret-without-colon')
  })

  it('maps connection refusal to DATA_SOURCE_UNAVAILABLE without leaking the password', async () => {
    const factory = new MySql2SourceClientFactory({
      resolveProfile: () => ({ host: 'db.test', database: 'biz' }),
      connect: async () => {
        throw Object.assign(new Error('connect ECONNREFUSED with ro-secret'), { code: 'ECONNREFUSED' })
      },
    })
    const error = await expectClientError(() => factory.create(spec()), 'DATA_SOURCE_UNAVAILABLE')
    expect(error.message).not.toContain('ro-secret')
    expect(error.cause).toBeInstanceOf(Error)
  })

  it('maps access denied to AUTHENTICATION_FAILED without leaking the password', async () => {
    const factory = new MySql2SourceClientFactory({
      resolveProfile: () => ({ host: 'db.test', database: 'biz' }),
      connect: async () => {
        throw Object.assign(new Error('Access denied for ro-user using ro-secret'), { code: 'ER_ACCESS_DENIED_ERROR' })
      },
    })
    const error = await expectClientError(() => factory.create(spec()), 'AUTHENTICATION_FAILED')
    expect(error.message).not.toContain('ro-secret')
  })

  it('fails when the session cannot be made read-only and closes the connection', async () => {
    const h = harness((query) => {
      if (query.sql === 'SET SESSION TRANSACTION READ ONLY') {
        throw Object.assign(new Error('SET denied'), { code: 'ER_SPECIFIC_ACCESS_DENIED_ERROR' })
      }
      return { rows: [], fields: [] }
    })
    await expectClientError(() => h.factory.create(spec()), 'READ_ONLY_REQUIRED')
    expect(h.ended()).toBe(true)
  })

  it('rejects arbitrary SQL, comments, literals, and multi-statement text before execution', async () => {
    const h = harness()
    const client = await h.factory.create(spec())
    const badSql = [
      'SELECT `transaction_id` FROM `transactions`; DROP TABLE `transactions`',
      'SELECT `transaction_id` FROM `transactions` -- comment',
      'SELECT `transaction_id` FROM `transactions` /* comment */',
      'SELECT `transaction_id` FROM `transactions` # comment',
      'DELETE FROM `transactions`',
      'SELECT `transaction_id` FROM `transactions` WHERE `status` = \'SUCCESS\'',
      'SELECT `transaction_id` FROM `transactions` INTO OUTFILE \'/tmp/x\'',
    ]
    for (const sql of badSql) {
      await expectClientError(() => client.query({ sql, params: [], timeoutMs: 1000, maxRows: 10, maxBytes: 10000 }), 'QUERY_REJECTED')
    }
    expect(h.calls.map(call => call.sql)).toEqual(['SET SESSION TRANSACTION READ ONLY'])
    await client.close()
  })

  it('maps query timeout errors and still rolls back the read-only transaction', async () => {
    const h = harness((query) => {
      if (query.sql.startsWith('SELECT')) {
        throw Object.assign(new Error('Query inactivity timeout'), { code: 'PROTOCOL_SEQUENCE_TIMEOUT' })
      }
      return { rows: [], fields: [] }
    })
    const client = await h.factory.create(spec())
    const error = await expectClientError(() => client.query({
      sql: 'SELECT `transaction_id` FROM `transactions` LIMIT ?',
      params: [11],
      timeoutMs: 1000,
      maxRows: 11,
      maxBytes: 10000,
    }), 'QUERY_TIMEOUT')
    expect(error.message).not.toContain('inactivity')
    expect(h.calls.map(call => call.sql)).toContain('ROLLBACK')
    await client.close()
  })

  it('maps server errors to QUERY_REJECTED without leaking driver details', async () => {
    const h = harness((query) => {
      if (query.sql.startsWith('SELECT')) {
        throw Object.assign(new Error('Unknown column secret_col'), { code: 'ER_BAD_FIELD_ERROR' })
      }
      return { rows: [], fields: [] }
    })
    const client = await h.factory.create(spec())
    const error = await expectClientError(() => client.query({
      sql: 'SELECT `transaction_id` FROM `transactions` LIMIT ?',
      params: [11],
      timeoutMs: 1000,
      maxRows: 11,
      maxBytes: 10000,
    }), 'QUERY_REJECTED')
    expect(error.message).not.toContain('secret_col')
    await client.close()
  })

  it('truncates rows at maxRows and reports ROW_LIMIT', async () => {
    const h = harness(() => ({ rows: [{ id: 1 }, { id: 2 }, { id: 3 }], fields: [] }))
    const client = await h.factory.create(spec())
    const result = await client.query({
      sql: 'SELECT `id` FROM `transactions` LIMIT ?',
      params: [3],
      timeoutMs: 1000,
      maxRows: 2,
      maxBytes: 10000,
    })
    expect(result.rows).toEqual([{ id: 1 }, { id: 2 }])
    expect(result.truncated).toBe(true)
    expect(result.truncatedReason).toBe('ROW_LIMIT')
    await client.close()
  })

  it('truncates rows at maxBytes and reports BYTE_LIMIT', async () => {
    const h = harness(() => ({ rows: [{ id: 1 }, { id: 2 }, { id: 3 }], fields: [] }))
    const client = await h.factory.create(spec())
    const result = await client.query({
      sql: 'SELECT `id` FROM `transactions` LIMIT ?',
      params: [3],
      timeoutMs: 1000,
      maxRows: 10,
      maxBytes: 12,
    })
    expect(result.rows).toEqual([{ id: 1 }])
    expect(result.truncated).toBe(true)
    expect(result.truncatedReason).toBe('BYTE_LIMIT')
    await client.close()
  })
})
