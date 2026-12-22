/**
 * MySQL read-only source adapter built on mysql2. Only generated single SELECT
 * statements with positional parameters are executed; credentials never appear
 * in errors, audit, or logs.
 */
import { createConnection, type ConnectionOptions, type QueryOptions } from 'mysql2/promise'
import type {
  MySqlConnectionSpec,
  MySqlQueryRequest,
  MySqlQueryResult,
  MySqlSourceClient,
  MySqlSourceClientFactory,
  MySqlTruncationReason,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { MySqlSourceClientError } from '@deepseek-ai/dsh-risk-monitor-application'

/** Connection endpoint resolved from an endpoint reference. */
export interface MySqlConnectionProfile {
  /** Database host name or address. */
  readonly host: string
  /** Database port; defaults to 3306. */
  readonly port?: number | undefined
  /** Database name. */
  readonly database: string
  /** Optional TLS configuration passed through to mysql2. */
  readonly ssl?: ConnectionOptions['ssl']
}

/** Connection options handed to the connector; credentials are supplied here only. */
export interface MySql2ConnectionOptions {
  /** Database host name or address. */
  readonly host: string
  /** Database port. */
  readonly port: number
  /** Database name. */
  readonly database: string
  /** Database user. */
  readonly user: string
  /** Database password. */
  readonly password: string
  /** Always false: one statement per query. */
  readonly multipleStatements: false
  /** Always true: temporal columns are returned as strings. */
  readonly dateStrings: true
  /** Connection timeout in milliseconds. */
  readonly connectTimeout: number
  /** Optional TLS configuration. */
  readonly ssl?: ConnectionOptions['ssl']
}

/** Minimal query result returned by the connection abstraction. */
export interface MySql2RawQueryResult {
  /** Rows returned by the driver. */
  readonly rows: unknown
  /** Column metadata returned by the driver. */
  readonly fields: unknown
}

/** Minimal mysql2-compatible connection used by the adapter and test fakes. */
export interface MySql2RawConnection {
  /**
   * Execute one statement with optional bound values.
   * @param options - SQL text, positional values, and timeout.
   * @returns raw rows and field metadata.
   */
  query(options: {
    readonly sql: string
    readonly values?: readonly unknown[] | undefined
    readonly timeout?: number | undefined
  }): Promise<MySql2RawQueryResult>
  /**
   * Close the connection.
   * @returns completion when the connection has ended.
   */
  end(): Promise<void> | void
}

/** Opens a raw connection for the resolved options. */
export type MySql2Connector = (options: MySql2ConnectionOptions) => Promise<MySql2RawConnection>

/** Options of the mysql2 source client factory. */
export interface MySql2SourceClientFactoryOptions {
  /**
   * Resolve an endpoint reference to connection metadata.
   * @param endpointRef - configured endpoint reference name.
   * @returns connection profile, or undefined when unknown.
   */
  readonly resolveProfile: (endpointRef: string) => MySqlConnectionProfile | undefined
  /** Optional connector override used by tests; defaults to mysql2 createConnection. */
  readonly connect?: MySql2Connector | undefined
}

/** Validate and parse a source credential value into user and password. */
function parseCredential(value: string): { user: string; password: string } {
  const trimmed = value.trim()
  if (trimmed.startsWith('{')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch (error) {
      void error
      throw new MySqlSourceClientError('AUTHENTICATION_FAILED', 'Source credential could not be parsed')
    }
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      const record = parsed as Record<string, unknown>
      if (typeof record.user === 'string' && typeof record.password === 'string') {
        return { user: record.user, password: record.password }
      }
    }
    throw new MySqlSourceClientError('AUTHENTICATION_FAILED', 'Source credential is missing user or password')
  }
  const separator = trimmed.indexOf(':')
  if (separator <= 0) {
    throw new MySqlSourceClientError('AUTHENTICATION_FAILED', 'Source credential is not in a supported format')
  }
  return { user: trimmed.slice(0, separator), password: trimmed.slice(separator + 1) }
}

/** Extract a driver error code without exposing its message. */
function driverErrorCode(error: unknown): string {
  if (typeof error === 'object' && error !== null) {
    const code = (error as { code?: unknown }).code
    if (typeof code === 'string') return code
  }
  return ''
}

/** Map a connection failure to a secret-free client error. */
function mapConnectionError(error: unknown): MySqlSourceClientError {
  const code = driverErrorCode(error)
  if (code === 'ER_ACCESS_DENIED_ERROR' || code === 'ER_NOT_SUPPORTED_AUTH_MODE') {
    return new MySqlSourceClientError('AUTHENTICATION_FAILED', 'Source authentication failed', { cause: error })
  }
  return new MySqlSourceClientError('DATA_SOURCE_UNAVAILABLE', 'Source connection failed', { cause: error })
}

/** Map a query failure to a secret-free client error. */
function mapQueryError(error: unknown): MySqlSourceClientError {
  const code = driverErrorCode(error)
  if (code === 'PROTOCOL_SEQUENCE_TIMEOUT' || code === 'ETIMEDOUT' || code === 'ER_QUERY_INTERRUPTED') {
    return new MySqlSourceClientError('QUERY_TIMEOUT', 'Source query timed out', { cause: error })
  }
  if (code === 'ER_ACCESS_DENIED_ERROR') {
    return new MySqlSourceClientError('AUTHENTICATION_FAILED', 'Source authentication failed', { cause: error })
  }
  if (code.startsWith('ER_')) {
    return new MySqlSourceClientError('QUERY_REJECTED', 'Source query was rejected', { cause: error })
  }
  return new MySqlSourceClientError('DATA_SOURCE_UNAVAILABLE', 'Source query failed', { cause: error })
}

const FORBIDDEN_KEYWORDS = [
  'insert', 'update', 'delete', 'drop', 'alter', 'create', 'truncate', 'replace',
  'grant', 'revoke', 'call', 'execute', 'prepare', 'set', 'into', 'outfile',
  'dumpfile', 'load_file', 'sleep', 'benchmark', 'union', 'lock', 'unlock',
  'handler', 'do', 'use', 'show', 'describe', 'explain', 'with',
]

/** Reject anything except one generated SELECT with placeholders and backtick identifiers. */
function assertSafeSelect(sql: string): void {
  const trimmed = sql.trim()
  if (!/^select\b/i.test(trimmed)) {
    throw new MySqlSourceClientError('QUERY_REJECTED', 'Only a single SELECT statement is allowed')
  }
  if (trimmed.includes(';') || trimmed.includes('--') || trimmed.includes('/*') || trimmed.includes('*/') || trimmed.includes('#')
    || trimmed.includes('\'') || trimmed.includes('"') || trimmed.includes('\\') || trimmed.includes('@') || trimmed.includes('\u0000')) {
    throw new MySqlSourceClientError('QUERY_REJECTED', 'Query contains a forbidden statement, comment, literal, or variable')
  }
  for (const keyword of FORBIDDEN_KEYWORDS) {
    if (new RegExp(`\\b${keyword}\\b`, 'i').test(trimmed)) {
      throw new MySqlSourceClientError('QUERY_REJECTED', 'Query contains a forbidden keyword')
    }
  }
}

/** Convert raw driver rows into plain records. */
function toPlainRows(rawRows: unknown): Record<string, unknown>[] {
  if (!Array.isArray(rawRows)) {
    throw new MySqlSourceClientError('QUERY_REJECTED', 'Source query did not return rows')
  }
  const rows: Record<string, unknown>[] = []
  for (const raw of rawRows) {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new MySqlSourceClientError('QUERY_REJECTED', 'Source query returned a non-row value')
    }
    rows.push({ ...(raw as Record<string, unknown>) })
  }
  return rows
}

/** Read-only MySQL client executing one query per call. */
class MySql2SourceClient implements MySqlSourceClient {
  private readonly connection: MySql2RawConnection

  /**
   * Create the client around an open raw connection.
   * @param connection - raw connection in a read-only session.
   */
  constructor(connection: MySql2RawConnection) {
    this.connection = connection
  }

  /**
   * Execute one authorized SELECT inside a read-only transaction.
   * @param request - SQL, bound parameters, and limits.
   * @returns rows with truncation metadata.
   */
  async query(request: MySqlQueryRequest): Promise<MySqlQueryResult> {
    assertSafeSelect(request.sql)
    const started = Date.now()
    let rawRows: unknown
    try {
      await this.connection.query({ sql: 'START TRANSACTION READ ONLY', timeout: request.timeoutMs })
      try {
        const result = await this.connection.query({
          sql: request.sql,
          values: request.params,
          timeout: request.timeoutMs,
        })
        rawRows = result.rows
      } finally {
        try {
          await this.connection.query({ sql: 'ROLLBACK', timeout: request.timeoutMs })
        } catch (error) {
          void error
        }
      }
    } catch (error) {
      throw mapQueryError(error)
    }
    const elapsedMs = Date.now() - started
    if (elapsedMs > request.timeoutMs) {
      throw new MySqlSourceClientError('QUERY_TIMEOUT', 'Source query timed out')
    }
    let rows = toPlainRows(rawRows)
    let truncatedReason: MySqlTruncationReason | undefined
    if (rows.length > request.maxRows) {
      rows = rows.slice(0, request.maxRows)
      truncatedReason = 'ROW_LIMIT'
    }
    let bytesUsed = 0
    const bounded: Record<string, unknown>[] = []
    for (const row of rows) {
      const bytes = Buffer.byteLength(JSON.stringify(row), 'utf8')
      if (bytesUsed + bytes > request.maxBytes) {
        truncatedReason = 'BYTE_LIMIT'
        break
      }
      bytesUsed += bytes
      bounded.push(row)
    }
    const result: MySqlQueryResult = {
      rows: bounded,
      elapsedMs,
      ...(truncatedReason === undefined ? {} : { truncated: true, truncatedReason }),
    }
    return result
  }

  /** Close the underlying connection. */
  async close(): Promise<void> {
    await this.connection.end()
  }
}

/** Default connector using mysql2 promise connections. */
const defaultConnector: MySql2Connector = async (options) => {
  const connection = await createConnection({
    host: options.host,
    port: options.port,
    database: options.database,
    user: options.user,
    password: options.password,
    multipleStatements: false,
    dateStrings: true,
    connectTimeout: options.connectTimeout,
    ...(options.ssl === undefined ? {} : { ssl: options.ssl }),
  })
  return {
    query: async (queryOptions) => {
      const options: QueryOptions = {
        sql: queryOptions.sql,
        ...(queryOptions.values === undefined ? {} : { values: [...queryOptions.values] }),
        ...(queryOptions.timeout === undefined ? {} : { timeout: queryOptions.timeout }),
      }
      const [rows, fields] = await connection.query(options)
      return { rows, fields }
    },
    end: async () => {
      await connection.end()
    },
  }
}

/** Factory that opens read-only MySQL clients for configured sources. */
export class MySql2SourceClientFactory implements MySqlSourceClientFactory {
  private readonly options: MySql2SourceClientFactoryOptions

  /**
   * Create the factory.
   * @param options - endpoint profile resolver and optional connector override.
   */
  constructor(options: MySql2SourceClientFactoryOptions) {
    this.options = options
  }

  /**
   * Open a connection, enable a read-only session, and return a client.
   * @param spec - resolved source connection specification.
   * @returns read-only source client.
   */
  async create(spec: MySqlConnectionSpec): Promise<MySqlSourceClient> {
    if (spec.readOnly !== true) {
      throw new MySqlSourceClientError('READ_ONLY_REQUIRED', 'Source client must be read-only')
    }
    const profile = this.options.resolveProfile(spec.endpointRef)
    if (!profile) {
      throw new MySqlSourceClientError('DATA_SOURCE_UNAVAILABLE', 'Source endpoint profile is not configured')
    }
    const credential = parseCredential(spec.credentialValue)
    const connector = this.options.connect ?? defaultConnector
    const connectionOptions: MySql2ConnectionOptions = {
      host: profile.host,
      port: profile.port ?? 3306,
      database: profile.database,
      user: credential.user,
      password: credential.password,
      multipleStatements: false,
      dateStrings: true,
      connectTimeout: spec.timeoutMs,
      ...(profile.ssl === undefined ? {} : { ssl: profile.ssl }),
    }
    let connection: MySql2RawConnection
    try {
      connection = await connector(connectionOptions)
    } catch (error) {
      throw mapConnectionError(error)
    }
    try {
      await connection.query({ sql: 'SET SESSION TRANSACTION READ ONLY', timeout: spec.timeoutMs })
    } catch (error) {
      try {
        await connection.end()
      } catch (closeError) {
        void closeError
      }
      throw new MySqlSourceClientError('READ_ONLY_REQUIRED', 'Source session could not be set read-only', { cause: error })
    }
    return new MySql2SourceClient(connection)
  }
}
