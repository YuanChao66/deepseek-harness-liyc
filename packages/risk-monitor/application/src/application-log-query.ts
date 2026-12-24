/**
 * Read-only application log query service: logical log source lookup, bounded
 * time range and limit resolution, keyword/level/logger/traceId filtering,
 * cursor pagination, SSH file or MySQL table execution, redaction, truncation
 * reporting, and audit. Query never writes log files, risk data, evidence, or
 * collection checkpoints.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  LOG_LEVELS,
  LOG_QUERY_MAX_RANGE_MS,
  canonicalizeJson,
  queryApplicationLogsInputSchema,
  queryApplicationLogsOutputSchema,
  type AuditRecord,
  type BusinessConfig,
  type LogSourceConfig,
  type QueryApplicationLogsInput,
  type QueryApplicationLogsOutput,
  type SshEndpointConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { createDataQuality } from './events.ts'
import {
  bindLogQueryCommand,
  parseSshLogOutput,
  redactApplicationLogMessage,
  truncateLogMessage,
} from './application-log.ts'
import { formatTimestampInZone } from './mysql-collection.ts'
import type { MySqlSourceClient, MySqlSourceClientFactory, MySqlParamValue } from './collection-ports.ts'
import { MySqlSourceClientError } from './collection-ports.ts'
import type { BusinessConfigPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { SshSourceClient, SshSourceClientFactory } from './ssh-collection-ports.ts'
import { SshSourceClientError } from './ssh-collection-ports.ts'

const AUDIT_ACTION = 'application_log.query'
const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/u

/** Credential resolver for log query access; resolves a fresh value per query. */
export interface ApplicationLogQueryCredentialResolver {
  /**
   * Resolve a configured credential reference for one access.
   * @param credentialRef - configured credential reference.
   * @param purpose - access purpose; `source` for MySQL, `target` for SSH.
   * @returns the resolved secret value, never logged or audited.
   */
  resolveForAccess(credentialRef: string, purpose: 'source' | 'target'): Promise<{ readonly value: string }>
}

/** Narrow persistence surface used only to append query audit records. */
export interface ApplicationLogQueryPersistence {
  /** Run one write transaction exposing audit insertion. */
  runWriteTransaction<T>(action: (tx: { insertAuditRecord(record: AuditRecord): void }) => T | Promise<T>): Promise<T>
}

/** Dependencies of the application log query service. */
export interface ApplicationLogQueryServiceDeps {
  /** Persistence used only to append query audit records. */
  readonly persistence: ApplicationLogQueryPersistence
  /** Business configuration loader. */
  readonly businessConfig: BusinessConfigPort
  /** Credential reference resolver. */
  readonly credentials: ApplicationLogQueryCredentialResolver
  /** MySQL source client factory. */
  readonly mysqlClientFactory: MySqlSourceClientFactory
  /** SSH source client factory. */
  readonly sshClientFactory: SshSourceClientFactory
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Optional structured logger. */
  readonly logger?: LoggerPort | undefined
}

/** Tool invocation context recorded in query audit. */
export interface ApplicationLogQueryContext {
  /** Agent session identifier. */
  readonly sessionId: string
  /** Request identifier. */
  readonly requestId: string
  /** Trace identifier. */
  readonly traceId: string
}

/** Opaque pagination cursor payload. */
interface QueryCursor {
  readonly v: 1
  readonly s: string
  readonly o?: number
  readonly t?: string
  readonly p?: (string | number)[]
}

/** Resolved query range and limits. */
interface ResolvedQueryLimits {
  readonly start: string
  readonly end: string
  readonly limit: number
  readonly timeoutMs: number
  readonly maxBytes: number
}

type LogLevel = QueryApplicationLogsOutput['entries'][number]['level']

/** Normalize a raw level token to a contract log level, or null when unknown. */
function toLogLevel(value: string | null): LogLevel | null {
  if (value === null) return null
  const upper = value.trim().toUpperCase()
  if (!(LOG_LEVELS as readonly string[]).includes(upper)) return null
  return upper as LogLevel
}

/** One normalized log entry before output mapping. */
interface NormalizedEntry {
  readonly timestamp: string
  readonly level: LogLevel
  readonly logger: string
  readonly message: string
  readonly traceId: string | null
  readonly applicationId: string
  readonly sourceReference: string
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Encode a cursor as base64url JSON. */
function encodeCursor(cursor: QueryCursor): string {
  return Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url')
}

/** Decode a cursor for one log source, rejecting malformed or foreign cursors. */
function decodeCursor(raw: string, logSourceId: string): QueryCursor {
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'))
  } catch (error) {
    if (error instanceof SyntaxError) throw new HarnessError('Query cursor is invalid', 'CURSOR_INVALID')
    throw error
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new HarnessError('Query cursor is invalid', 'CURSOR_INVALID')
  }
  const record = parsed as Record<string, unknown>
  if (record.v !== 1 || record.s !== logSourceId) {
    throw new HarnessError('Query cursor is invalid for this log source', 'CURSOR_INVALID')
  }
  const cursor: { v: 1; s: string; o?: number; t?: string; p?: (string | number)[] } = { v: 1, s: logSourceId }
  if (typeof record.o === 'number') cursor.o = record.o
  if (typeof record.t === 'string') cursor.t = record.t
  if (Array.isArray(record.p) && record.p.every(value => typeof value === 'string' || typeof value === 'number')) {
    cursor.p = record.p
  }
  return cursor
}

/** Convert an unknown row value to a UTC ISO timestamp, or null when invalid. */
function toIsoTimestamp(value: unknown): string | null {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value.toISOString()
  if (typeof value === 'number') {
    const date = new Date(value)
    return Number.isNaN(date.getTime()) ? null : date.toISOString()
  }
  if (typeof value !== 'string' || value.length === 0) return null
  let normalized = value.trim().replace(',', '.')
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/u.test(normalized)) normalized = normalized.replace(' ', 'T')
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/u.test(normalized)) normalized = `${normalized}Z`
  const parsed = Date.parse(normalized)
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString()
}

/** Convert an unknown row value to a string, or null when absent. */
function toStringValue(value: unknown): string | null {
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  if (value instanceof Date) return value.toISOString()
  return null
}

/** Map a MySQL client failure to a tool error code. */
function mapMySqlError(error: MySqlSourceClientError): HarnessError {
  switch (error.code) {
    case 'QUERY_TIMEOUT':
    case 'DATA_SOURCE_UNAVAILABLE':
      return new HarnessError('Application log query timed out or data source is unavailable', 'DEADLINE_EXCEEDED')
    case 'QUERY_REJECTED':
      return new HarnessError('Application log query was rejected', 'VALIDATION_ERROR')
    case 'AUTHENTICATION_FAILED':
    case 'READ_ONLY_REQUIRED':
      return new HarnessError('Application log query is not authorized', 'AUTHORIZATION_ERROR')
    default:
      return new HarnessError('Application log query failed', 'INTERNAL_ERROR')
  }
}

/** Map an SSH client failure to a tool error code. */
function mapSshError(error: SshSourceClientError): HarnessError {
  switch (error.code) {
    case 'TIMEOUT':
    case 'CONNECT_FAILED':
    case 'EXEC_FAILED':
    case 'CONCURRENCY_LIMIT':
      return new HarnessError('Application log query timed out or SSH source is unavailable', 'DEADLINE_EXCEEDED')
    case 'AUTHENTICATION_FAILED':
    case 'HOST_KEY_MISMATCH':
      return new HarnessError('Application log query is not authorized', 'AUTHORIZATION_ERROR')
    case 'COMMAND_REJECTED':
    case 'OUTPUT_LIMIT':
      return new HarnessError('Application log query was rejected', 'VALIDATION_ERROR')
    default:
      return new HarnessError('Application log query failed', 'INTERNAL_ERROR')
  }
}

/**
 * Read-only application log query service. All filters are logical values;
 * callers never supply hosts, paths, SQL, or shell commands.
 */
export class ApplicationLogQueryService {
  private readonly deps: ApplicationLogQueryServiceDeps

  /**
   * Create the service.
   * @param deps - persistence, configuration, credentials, client factories, clock, and ids.
   */
  constructor(deps: ApplicationLogQueryServiceDeps) {
    this.deps = deps
  }

  /**
   * Query one logical application log source.
   * @param rawInput - untrusted tool input matching queryApplicationLogsInputSchema.
   * @param context - tool invocation identifiers for audit.
   * @returns bounded log entries, truncation marker, cursor, and data quality.
   */
  async query(rawInput: unknown, context: ApplicationLogQueryContext): Promise<QueryApplicationLogsOutput> {
    const parsed = queryApplicationLogsInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      const overRange = parsed.error.issues.some(issue => issue.path[0] === 'range' && issue.message.includes('must not exceed 24 hours'))
      throw new HarnessError(
        parsed.error.issues.map(issue => issue.message).join('; '),
        overRange ? 'LIMIT_EXCEEDED' : 'VALIDATION_ERROR',
      )
    }
    const input = parsed.data
    let logSource: LogSourceConfig | null = null
    let configSnapshotId: string | null = null
    try {
      const config = await this.deps.businessConfig.loadAndValidate()
      const found = config.logSources.find(candidate => candidate.logSourceId === input.logSourceId)
      if (found === undefined) {
        throw new HarnessError(`Unknown log source ${input.logSourceId}`, 'NOT_FOUND')
      }
      logSource = found
      configSnapshotId = found.mapping?.configSnapshotId ?? null
      if (!found.enabled) {
        throw new HarnessError(`Log source ${found.logSourceId} is disabled`, 'AUTHORIZATION_ERROR')
      }
      const limits = this.resolveLimits(config, found, input)
      const cursor = input.cursor === undefined ? null : decodeCursor(input.cursor, found.logSourceId)
      const output = found.type === 'MYSQL_LOG_TABLE'
        ? await this.queryMySql(found, input, limits, cursor)
        : await this.querySshFile(config, found, input, limits, cursor)
      const validated = queryApplicationLogsOutputSchema.parse(output)
      await this.appendAudit(context, found, input, limits, validated, configSnapshotId, 'SUCCESS')
      return validated
    } catch (error) {
      const failure = error instanceof HarnessError
        ? error
        : new HarnessError('Application log query failed', 'INTERNAL_ERROR', { cause: error })
      if (logSource !== null) {
        try {
          await this.appendAudit(context, logSource, input, null, null, configSnapshotId, 'REJECTED', failure.code)
        } catch (auditError) {
          this.deps.logger?.warn('Application log query failure audit could not be written', { error: String(auditError) })
        }
      }
      throw failure
    }
  }

  /** Resolve effective range and limits, tightening by per-source configuration. */
  private resolveLimits(config: BusinessConfig, logSource: LogSourceConfig, input: QueryApplicationLogsInput): ResolvedQueryLimits {
    const globalMaxRangeMs = Math.min(config.queries.limits.logsMaxRangeSeconds * 1000, LOG_QUERY_MAX_RANGE_MS)
    const sourceMaxRangeMs = logSource.queryLimits?.maxRangeSeconds === undefined
      ? globalMaxRangeMs
      : Math.min(logSource.queryLimits.maxRangeSeconds * 1000, globalMaxRangeMs)
    const nowMs = Date.parse(this.deps.clock.now())
    let startMs: number
    let endMs: number
    if (input.range !== undefined) {
      startMs = Date.parse(input.range.start)
      endMs = Date.parse(input.range.end)
      if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) {
        throw new HarnessError('Log query range must have start before end', 'VALIDATION_ERROR')
      }
      if (endMs - startMs > sourceMaxRangeMs) {
        throw new HarnessError('Log query range exceeds the configured maximum', 'LIMIT_EXCEEDED')
      }
    } else {
      endMs = nowMs
      startMs = nowMs - Math.min(3_600_000, sourceMaxRangeMs)
    }
    const globalMaxLimit = Math.min(config.queries.limits.logsMax, 500)
    const maxLimit = Math.min(logSource.queryLimits?.maxLimit ?? globalMaxLimit, globalMaxLimit)
    const limit = input.limit
    if (limit > maxLimit) {
      throw new HarnessError(`Log query limit exceeds the configured maximum of ${maxLimit}`, 'LIMIT_EXCEEDED')
    }
    const timeoutMs = Math.min(
      logSource.queryLimits?.timeoutMs ?? config.queries.limits.logsSyncMs,
      config.queries.limits.logsSyncMs,
      60_000,
    )
    const maxBytes = Math.min(logSource.queryLimits?.maxBytes ?? config.queries.limits.logsMaxBytes, config.queries.limits.logsMaxBytes)
    return {
      start: new Date(startMs).toISOString(),
      end: new Date(endMs).toISOString(),
      limit,
      timeoutMs,
      maxBytes,
    }
  }

  /** Query a MySQL log table with parameterized filters and keyset pagination. */
  private async queryMySql(
    logSource: LogSourceConfig,
    input: QueryApplicationLogsInput,
    limits: ResolvedQueryLimits,
    cursor: QueryCursor | null,
  ): Promise<QueryApplicationLogsOutput> {
    const mapping = logSource.mapping ?? null
    const schema = logSource.sourceSchema ?? null
    if (mapping === null || schema === null) {
      throw new HarnessError(`Log source ${logSource.logSourceId} has no table mapping`, 'VALIDATION_ERROR')
    }
    const whitelist = new Set(logSource.fieldWhitelist)
    const schemaColumns = new Set(schema.columns.map(column => column.name))
    const columnFor = (targetField: string): string | null =>
      mapping.fieldMappings.find(field => field.targetField === targetField)?.sourceColumn ?? null
    const timeColumn = mapping.eventTimeColumn
    const levelColumn = columnFor('level')
    const loggerColumn = columnFor('logger')
    const messageColumn = columnFor('message')
    const traceColumn = columnFor('traceId')
    const applicationColumn = columnFor('applicationId')
    if (levelColumn === null || loggerColumn === null || messageColumn === null) {
      throw new HarnessError('Log source mapping must include level, logger, and message fields', 'VALIDATION_ERROR')
    }
    if (input.traceId !== undefined && traceColumn === null) {
      throw new HarnessError('Log source does not expose a traceId field', 'VALIDATION_ERROR')
    }
    const columns = [...new Set([
      timeColumn,
      levelColumn,
      loggerColumn,
      messageColumn,
      ...(traceColumn === null ? [] : [traceColumn]),
      ...(applicationColumn === null ? [] : [applicationColumn]),
      ...mapping.primaryKey,
    ])]
    for (const column of columns) {
      if (!IDENTIFIER_PATTERN.test(column) || !whitelist.has(column) || !schemaColumns.has(column)) {
        throw new HarnessError(`Log table column ${column} is not whitelisted`, 'VALIDATION_ERROR')
      }
    }
    if (!IDENTIFIER_PATTERN.test(mapping.table)) {
      throw new HarnessError('Log table identifier is invalid', 'VALIDATION_ERROR')
    }
    const quoted = (identifier: string): string => `\`${identifier}\``
    const timezone = mapping.timezone
    const selectList = columns.map(quoted).join(', ')
    const where: string[] = [`${quoted(timeColumn)} >= ?`, `${quoted(timeColumn)} < ?`]
    const params: MySqlParamValue[] = [
      formatTimestampInZone(new Date(limits.start), timezone),
      formatTimestampInZone(new Date(limits.end), timezone),
    ]
    if (input.levels !== undefined) {
      where.push(`${quoted(levelColumn)} IN (${input.levels.map(() => '?').join(', ')})`)
      params.push(...input.levels)
    }
    if (input.logger !== undefined) {
      where.push(`${quoted(loggerColumn)} = ?`)
      params.push(input.logger)
    }
    if (input.traceId !== undefined && traceColumn !== null) {
      where.push(`${quoted(traceColumn)} = ?`)
      params.push(input.traceId)
    }
    if (input.keyword !== undefined) {
      where.push(`LOCATE(?, ${quoted(messageColumn)}) > 0`)
      params.push(input.keyword)
    }
    if (cursor !== null) {
      if (cursor.t === undefined || cursor.p === undefined || cursor.p.length !== mapping.primaryKey.length) {
        throw new HarnessError('Query cursor is invalid for this log source', 'CURSOR_INVALID')
      }
      const cursorDate = new Date(cursor.t)
      if (Number.isNaN(cursorDate.getTime())) {
        throw new HarnessError('Query cursor is invalid for this log source', 'CURSOR_INVALID')
      }
      const cursorTime = formatTimestampInZone(cursorDate, timezone)
      const orParts: string[] = [`${quoted(timeColumn)} > ?`]
      params.push(cursorTime)
      for (let index = 0; index < mapping.primaryKey.length; index += 1) {
        const conditions: string[] = [`${quoted(timeColumn)} = ?`]
        const values: MySqlParamValue[] = [cursorTime]
        for (let earlier = 0; earlier < index; earlier += 1) {
          conditions.push(`${quoted(mapping.primaryKey[earlier] ?? '')} = ?`)
          values.push(cursor.p[earlier] ?? '')
        }
        conditions.push(`${quoted(mapping.primaryKey[index] ?? '')} > ?`)
        values.push(cursor.p[index] ?? '')
        orParts.push(`(${conditions.join(' AND ')})`)
        params.push(...values)
      }
      where.push(`(${orParts.join(' OR ')})`)
    }
    const orderBy = [timeColumn, ...mapping.primaryKey].map(quoted).join(', ')
    const sql = `SELECT ${selectList} FROM ${quoted(mapping.table)} WHERE ${where.join(' AND ')} ORDER BY ${orderBy} ASC LIMIT ?`
    params.push(limits.limit + 1)
    let credentialValue: string
    try {
      credentialValue = (await this.deps.credentials.resolveForAccess(logSource.credentialRef, 'source')).value
      if (credentialValue.length === 0) throw new Error('Empty credential value')
    } catch (error) {
      void error
      throw new HarnessError('Log source credential could not be resolved', 'AUTHORIZATION_ERROR')
    }
    let client: MySqlSourceClient | null = null
    try {
      client = await this.deps.mysqlClientFactory.create({
        sourceId: logSource.logSourceId,
        endpointRef: logSource.endpointRef,
        credentialRef: logSource.credentialRef,
        credentialValue,
        timeoutMs: limits.timeoutMs,
        maxRows: limits.limit + 1,
        maxBytes: limits.maxBytes,
        readOnly: true,
      })
      const result = await client.query({
        sql,
        params,
        timeoutMs: limits.timeoutMs,
        maxRows: limits.limit + 1,
        maxBytes: limits.maxBytes,
      })
      return this.mapMySqlRows(logSource, mapping, columns, result.rows, result.truncated === true, limits, input, cursor)
    } catch (error) {
      if (error instanceof HarnessError) throw error
      if (error instanceof MySqlSourceClientError) throw mapMySqlError(error)
      throw error
    } finally {
      if (client !== null) {
        try {
          await client.close()
        } catch (error) {
          void error
          this.deps.logger?.warn('MySQL log query client close failed', { logSourceId: logSource.logSourceId })
        }
      }
    }
  }

  /** Map MySQL rows to log entries, applying limit, cursor, redaction, and quality. */
  private mapMySqlRows(
    logSource: LogSourceConfig,
    mapping: NonNullable<LogSourceConfig['mapping']>,
    columns: readonly string[],
    rows: readonly Record<string, unknown>[],
    resultTruncated: boolean,
    limits: ResolvedQueryLimits,
    input: QueryApplicationLogsInput,
    cursor: QueryCursor | null,
  ): QueryApplicationLogsOutput {
    const timeColumn = mapping.eventTimeColumn
    const levelColumn = mapping.fieldMappings.find(field => field.targetField === 'level')?.sourceColumn ?? 'level'
    const loggerColumn = mapping.fieldMappings.find(field => field.targetField === 'logger')?.sourceColumn ?? 'logger'
    const messageColumn = mapping.fieldMappings.find(field => field.targetField === 'message')?.sourceColumn ?? 'message'
    const traceColumn = mapping.fieldMappings.find(field => field.targetField === 'traceId')?.sourceColumn ?? null
    const applicationColumn = mapping.fieldMappings.find(field => field.targetField === 'applicationId')?.sourceColumn ?? null
    const hasMore = rows.length > limits.limit
    const selected = hasMore ? rows.slice(0, limits.limit) : rows
    const entries: NormalizedEntry[] = []
    let parseErrors = 0
    let lastRow: Record<string, unknown> | null = null
    for (const row of selected) {
      const timestamp = toIsoTimestamp(row[timeColumn])
      const levelRaw = toStringValue(row[levelColumn])
      const logger = toStringValue(row[loggerColumn])
      const message = toStringValue(row[messageColumn])
      const level = toLogLevel(levelRaw)
      if (timestamp === null || level === null || logger === null || message === null) {
        parseErrors += 1
        continue
      }
      const traceId = traceColumn === null ? null : toStringValue(row[traceColumn])
      const applicationId = applicationColumn === null
        ? logSource.applicationId
        : (toStringValue(row[applicationColumn]) ?? logSource.applicationId)
      const pkValues = mapping.primaryKey.map(column => toStringValue(row[column]) ?? '')
      entries.push({
        timestamp,
        level,
        logger,
        message: truncateLogMessage(redactApplicationLogMessage(message, logSource.pii)),
        traceId,
        applicationId,
        sourceReference: `${logSource.logSourceId}:${pkValues.join(',')}`,
      })
      lastRow = row
    }
    const truncated = hasMore || resultTruncated || parseErrors > 0
    const reasons: string[] = []
    if (hasMore) reasons.push('ROW_LIMIT')
    if (resultTruncated) reasons.push('QUERY_TRUNCATED')
    if (parseErrors > 0) reasons.push('PARSE_ERROR')
    let nextCursor: string | null = null
    if (hasMore && lastRow !== null) {
      const timestamp = toIsoTimestamp(lastRow[timeColumn])
      if (timestamp !== null) {
        const pk = mapping.primaryKey.map(column => toStringValue(lastRow[column]) ?? '')
        nextCursor = encodeCursor({ v: 1, s: logSource.logSourceId, t: timestamp, p: pk })
      }
    }
    const scannedBytes = Buffer.byteLength(JSON.stringify(rows), 'utf8')
    const dataQuality = createDataQuality({
      status: truncated ? 'PARTIAL' : 'NORMAL',
      completeness: 1,
      parseErrorRate: selected.length === 0 ? 0 : parseErrors / selected.length,
      reasons,
      sampledAt: this.deps.clock.now(),
    })
    void columns
    void cursor
    void input
    return {
      entries: entries.map(entry => ({ ...entry, traceId: entry.traceId })),
      truncated,
      nextCursor,
      dataQuality,
      scannedBytes,
      matchedLines: selected.length,
    }
  }

  /** Query an SSH log file through a predefined command template. */
  private async querySshFile(
    config: BusinessConfig,
    logSource: LogSourceConfig,
    input: QueryApplicationLogsInput,
    limits: ResolvedQueryLimits,
    cursor: QueryCursor | null,
  ): Promise<QueryApplicationLogsOutput> {
    const template = (Array.isArray(config.commandTemplates) ? config.commandTemplates : [])
      .find(candidate => candidate.commandTemplateId === logSource.commandTemplateId)
    if (template === undefined) {
      throw new HarnessError(`Log source ${logSource.logSourceId} has no command template`, 'VALIDATION_ERROR')
    }
    const endpoint = (config.ssh?.endpoints ?? []).find(candidate => candidate.endpointRef === logSource.endpointRef)
    if (endpoint === undefined) {
      throw new HarnessError(`Log source ${logSource.logSourceId} has no SSH endpoint`, 'VALIDATION_ERROR')
    }
    let bound: ReturnType<typeof bindLogQueryCommand>
    try {
      bound = bindLogQueryCommand(template, input.keyword ?? '')
    } catch (error) {
      throw new HarnessError(error instanceof Error ? error.message : 'Log query template binding failed', 'VALIDATION_ERROR')
    }
    const timeoutMs = Math.min(bound.timeoutMs, limits.timeoutMs)
    const maxBytes = Math.min(bound.maxBytes, limits.maxBytes)
    const command = { ...bound, timeoutMs, maxBytes }
    let credentialValue: string
    try {
      credentialValue = (await this.deps.credentials.resolveForAccess(logSource.credentialRef, 'target')).value
      if (credentialValue.length === 0) throw new Error('Empty credential value')
    } catch (error) {
      void error
      throw new HarnessError('Log source credential could not be resolved', 'AUTHORIZATION_ERROR')
    }
    let client: SshSourceClient | null = null
    try {
      client = await this.deps.sshClientFactory.create(this.sshSpec(config, endpoint, logSource, credentialValue))
      let execution
      try {
        execution = await client.execute(command)
      } catch (error) {
        if (error instanceof SshSourceClientError) throw mapSshError(error)
        throw error
      }
      const matched = execution.matchedHostKeyFingerprint === null ? null : execution.matchedHostKeyFingerprint.replace(/=+$/u, '')
      const pinned = matched !== null
        && endpoint.hostKeyFingerprints.some(fingerprint => fingerprint.replace(/=+$/u, '') === matched)
      if (!execution.hostKeyVerified || !pinned) {
        throw new HarnessError('SSH host key verification failed', 'AUTHORIZATION_ERROR')
      }
      return this.mapSshOutput(logSource, input, limits, cursor, execution)
    } catch (error) {
      if (error instanceof HarnessError) throw error
      if (error instanceof SshSourceClientError) throw mapSshError(error)
      throw error
    } finally {
      if (client !== null) {
        try {
          await client.close()
        } catch (error) {
          void error
          this.deps.logger?.warn('SSH log query client close failed', { logSourceId: logSource.logSourceId })
        }
      }
    }
  }

  /** Build the SSH connection spec for a log query. */
  private sshSpec(config: BusinessConfig, endpoint: SshEndpointConfig, logSource: LogSourceConfig, credentialValue: string) {
    return {
      endpointRef: endpoint.endpointRef,
      host: endpoint.host,
      port: endpoint.port,
      ...(endpoint.username !== undefined ? { username: endpoint.username } : {}),
      hostKeyFingerprints: [...endpoint.hostKeyFingerprints],
      credentialRef: logSource.credentialRef,
      credentialValue,
      connectTimeoutMs: config.ssh?.connectTimeoutMs ?? 5000,
      maxConcurrentConnections: config.ssh?.maxConcurrentConnections ?? 4,
      maxAttempts: config.ssh?.maxAttempts ?? 2,
      retryBackoffMs: config.ssh?.retryBackoffMs ?? 200,
    }
  }

  /** Map SSH output to bounded, filtered, redacted entries with cursor and quality. */
  private mapSshOutput(
    logSource: LogSourceConfig,
    input: QueryApplicationLogsInput,
    limits: ResolvedQueryLimits,
    cursor: QueryCursor | null,
    execution: { readonly stdout: string; readonly truncated: boolean },
  ): QueryApplicationLogsOutput {
    const parsed = parseSshLogOutput(execution.stdout)
    const typedEntries = parsed.entries.flatMap((entry) => {
      const level = toLogLevel(entry.level)
      return level === null ? [] : [{ ...entry, level }]
    })
    const startMs = Date.parse(limits.start)
    const endMs = Date.parse(limits.end)
    const filtered = typedEntries.filter((entry) => {
      const at = Date.parse(entry.timestamp)
      if (at < startMs || at >= endMs) return false
      if (input.levels !== undefined && !input.levels.includes(entry.level)) return false
      if (input.logger !== undefined && entry.logger !== input.logger) return false
      if (input.traceId !== undefined && entry.traceId !== input.traceId) return false
      if (input.keyword !== undefined && !entry.message.includes(input.keyword)) return false
      return true
    })
    const offset = cursor?.o ?? 0
    if (!Number.isInteger(offset) || offset < 0 || offset > filtered.length) {
      throw new HarnessError('Query cursor is invalid for this log source', 'CURSOR_INVALID')
    }
    const page = filtered.slice(offset, offset + limits.limit)
    const hasMore = offset + page.length < filtered.length
    const reasons: string[] = []
    if (execution.truncated) reasons.push('BYTE_LIMIT')
    if (hasMore) reasons.push('ROW_LIMIT')
    if (parsed.truncatedHead) reasons.push('FILE_TRUNCATED_HEAD')
    if (parsed.rotationDetected) reasons.push('FILE_ROTATED')
    if (parsed.truncationMarker) reasons.push('FILE_TRUNCATED')
    if (parsed.encodingReplacement) reasons.push('ENCODING_REPLACEMENT')
    if (parsed.parseErrors > 0) reasons.push('PARSE_ERROR')
    const truncated = reasons.length > 0
    const nextCursor = hasMore && !execution.truncated
      ? encodeCursor({ v: 1, s: logSource.logSourceId, o: offset + page.length })
      : null
    const entries: NormalizedEntry[] = page.map(entry => ({
      timestamp: entry.timestamp,
      level: entry.level,
      logger: entry.logger,
      message: truncateLogMessage(redactApplicationLogMessage(entry.message, logSource.pii)),
      traceId: entry.traceId,
      applicationId: logSource.applicationId,
      sourceReference: logSource.logSourceId,
    }))
    const dataQuality = createDataQuality({
      status: truncated ? 'PARTIAL' : 'NORMAL',
      completeness: 1,
      parseErrorRate: parsed.totalLines === 0 ? 0 : parsed.parseErrors / parsed.totalLines,
      reasons,
      sampledAt: this.deps.clock.now(),
    })
    return {
      entries,
      truncated,
      nextCursor,
      dataQuality,
      scannedBytes: Buffer.byteLength(execution.stdout, 'utf8'),
      matchedLines: filtered.length,
    }
  }

  /** Append one query audit record without paths, commands, credentials, or raw logs. */
  private async appendAudit(
    context: ApplicationLogQueryContext,
    logSource: LogSourceConfig,
    input: QueryApplicationLogsInput,
    limits: ResolvedQueryLimits | null,
    output: QueryApplicationLogsOutput | null,
    configSnapshotId: string | null,
    resultStatus: 'SUCCESS' | 'REJECTED',
    errorCode?: string,
  ): Promise<void> {
    const at = this.deps.clock.now()
    const auditId = this.deps.idGenerator.nextId('audit')
    const params = {
      logSourceId: logSource.logSourceId,
      range: limits === null ? null : { start: limits.start, end: limits.end },
      levels: input.levels ?? null,
      keywordHash: input.keyword === undefined ? null : sha256Hex(input.keyword),
      logger: input.logger ?? null,
      traceId: input.traceId ?? null,
      limit: input.limit,
      cursorHash: input.cursor === undefined ? null : sha256Hex(input.cursor),
    }
    const afterState = {
      logSourceId: logSource.logSourceId,
      logSourceType: logSource.type,
      truncated: output?.truncated ?? null,
      matchedLines: output?.matchedLines ?? null,
      scannedBytes: output?.scannedBytes ?? null,
      errorCode: errorCode ?? null,
    }
    const record = buildAuditRecord({
      auditId,
      actorType: 'AGENT',
      actorId: context.sessionId,
      action: AUDIT_ACTION,
      objectRefs: [{ type: 'log_source', id: logSource.logSourceId }],
      paramsHash: sha256Hex(canonicalizeJson(params)),
      resultStatus,
      at,
      traceId: context.traceId,
      requestId: context.requestId,
      configSnapshotId,
      beforeState: null,
      afterState,
    })
    await this.deps.persistence.runWriteTransaction((tx) => {
      tx.insertAuditRecord(record)
    })
  }
}
