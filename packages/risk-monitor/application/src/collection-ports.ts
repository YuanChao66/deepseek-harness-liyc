/**
 * MySQL source client ports used by the collection service. The application
 * layer plans read-only parameterized queries; infrastructure adapters open
 * connections and execute them against the approved source.
 */

/** Scalar value bound to a planned MySQL query parameter. */
export type MySqlParamValue = string | number | boolean | null | Date

/** Resolved connection coordinates and limits for one logical source. */
export interface MySqlConnectionSpec {
  /** Logical source identifier. */
  readonly sourceId: string
  /** Endpoint reference resolved by the adapter from its profile registry. */
  readonly endpointRef: string
  /** Credential reference used for auditing; never the credential value. */
  readonly credentialRef: string
  /** Resolved credential value supplied only to the adapter; never logged. */
  readonly credentialValue: string
  /** Per-query timeout in milliseconds. */
  readonly timeoutMs: number
  /** Maximum rows returned by one query. */
  readonly maxRows: number
  /** Maximum serialized bytes returned by one query. */
  readonly maxBytes: number
  /** Adapters must execute only inside a read-only transaction. */
  readonly readOnly: true
}

/** One planned read-only query with bound parameters and execution limits. */
export interface MySqlQueryRequest {
  /** Single parameterized SELECT statement; never interpolated with values. */
  readonly sql: string
  /** Positional parameter values for `?` placeholders. */
  readonly params: readonly MySqlParamValue[]
  /** Per-query timeout in milliseconds. */
  readonly timeoutMs: number
  /** Maximum rows to return. */
  readonly maxRows: number
  /** Maximum serialized bytes to return. */
  readonly maxBytes: number
}

/** Reason a query result was truncated by a configured limit. */
export type MySqlTruncationReason = 'ROW_LIMIT' | 'BYTE_LIMIT' | 'TIME_LIMIT'

/** Rows returned by a planned query and any truncation marker. */
export interface MySqlQueryResult {
  /** Returned rows keyed by selected source column. */
  readonly rows: readonly Readonly<Record<string, unknown>>[]
  /** True when a row, byte, or time limit cut the result short. */
  readonly truncated?: boolean | undefined
  /** Which limit truncated the result. */
  readonly truncatedReason?: MySqlTruncationReason | undefined
  /** Selected column names, when the adapter can report them. */
  readonly columns?: readonly string[] | undefined
  /** Elapsed query time reported by the adapter. */
  readonly elapsedMs?: number | undefined
}

/** Stable, secret-free failure codes raised by MySQL source clients. */
export type MySqlSourceClientErrorCode =
  | 'DATA_SOURCE_UNAVAILABLE'
  | 'QUERY_TIMEOUT'
  | 'QUERY_REJECTED'
  | 'AUTHENTICATION_FAILED'
  | 'READ_ONLY_REQUIRED'

/** Structured MySQL client failure whose message never contains secrets. */
export class MySqlSourceClientError extends Error {
  /** Stable failure code used for mapping to collection outcomes. */
  readonly code: MySqlSourceClientErrorCode

  /**
   * Create a MySQL client failure.
   * @param code - stable failure code.
   * @param message - secret-free diagnostic message.
   * @param options - optional error options.
   */
  constructor(code: MySqlSourceClientErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'MySqlSourceClientError'
    this.code = code
  }
}

/** One opened MySQL source client bound to a resolved connection spec. */
export interface MySqlSourceClient {
  /**
   * Execute one planned read-only parameterized query.
   * @param request - planned SQL, bound parameters, and limits.
   * @returns returned rows and truncation metadata.
   */
  query(request: MySqlQueryRequest): Promise<MySqlQueryResult>
  /** Release the underlying connection. */
  close(): Promise<void>
}

/** Factory opening source clients from resolved connection specs. */
export interface MySqlSourceClientFactory {
  /**
   * Open a client for one collection run.
   * @param spec - resolved endpoint and credential values.
   * @returns an opened client; the caller must close it.
   */
  create(spec: MySqlConnectionSpec): Promise<MySqlSourceClient>
}
