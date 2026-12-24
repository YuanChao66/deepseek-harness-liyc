/**
 * Application log table collection service: authorized MySQL log-table reads,
 * deterministic errorClass mapping, PII redaction, idempotent event ingestion,
 * APP_LOG_ERROR risk-input registration, checkpoint advancement after
 * persistence, health, and audit. SSH_FILE log sources are never collected on
 * the schedule and are rejected here.
 */
import { createHash } from 'node:crypto'
import {
  canonicalizeJson,
  eventSchema,
  referencedSourceColumns,
  type AuditRecord,
  type BusinessConfig,
  type LogSourceConfig,
  type RiskMonitorEvent,
  type SourceMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import type { MySqlParamValue, MySqlQueryResult, MySqlSourceClient, MySqlSourceClientFactory } from './collection-ports.ts'
import { MySqlSourceClientError as MySqlClientError } from './collection-ports.ts'
import type { BusinessConfigPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { PersistencePort } from './persistence.ts'
import { EventLifecycleService, type LateDataAlertSink } from './event-lifecycle.ts'
import { standardizeMappedRow } from './events.ts'
import { mapErrorClass, redactApplicationLogMessage, truncateLogMessage } from './application-log.ts'
import {
  RiskMonitorCollectionError,
  type CollectionCursor,
} from './mysql-collection.ts'
import { validateQueryTemplate } from './mysql-collection.ts'

const AUDIT_ACTOR = 'risk-monitor-collection'
const CHECKPOINT_ACTION = 'collection.checkpoint.advanced'
const HEALTH_ACTION = 'collection.source.health'
const RISK_INPUT_ACTION = 'risk_input.application_log.registered'
const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/u

/** Credential resolver used by log collection; only the resolved value reaches the client. */
export interface ApplicationLogCollectionCredentialResolver {
  /**
   * Resolve a credential reference for source access.
   * @param credentialRef - configured credential reference name.
   * @param purpose - access purpose, always `source` for collection.
   * @returns the resolved secret value.
   */
  resolveForAccess(credentialRef: string, purpose: 'source'): Promise<{ readonly value: string }>
}

/** Dependencies of the application log collection service. */
export interface ApplicationLogCollectionServiceDeps {
  /** Authoritative persistence port. */
  readonly persistence: PersistencePort
  /** Business configuration loader. */
  readonly businessConfig: BusinessConfigPort
  /** Credential reference resolver. */
  readonly credentials: ApplicationLogCollectionCredentialResolver
  /** MySQL source client factory. */
  readonly clientFactory: MySqlSourceClientFactory
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Optional structured logger. */
  readonly logger?: LoggerPort | undefined
  /** Optional injected event lifecycle service. */
  readonly lifecycle?: EventLifecycleService | undefined
  /** Optional alert sink forwarded to the default event lifecycle service. */
  readonly alertSink?: LateDataAlertSink | undefined
}

/** Input for one application log collection run. */
export interface CollectApplicationLogsInput {
  /** Logical log source identifier. */
  readonly logSourceId: string
  /** Collection mode: WINDOW advances the checkpoint, BACKFILL never does. */
  readonly mode: 'WINDOW' | 'BACKFILL'
  /** Half-open time window `[start, end)` in ISO timestamps. */
  readonly window: { readonly start: string; readonly end: string }
}

/** Outcome of one application log collection run. */
export interface ApplicationLogCollectionResult {
  /** Logical log source identifier. */
  readonly logSourceId: string
  /** Collection mode. */
  readonly mode: 'WINDOW' | 'BACKFILL'
  /** Run status; hard failures throw. */
  readonly status: 'SUCCEEDED' | 'PARTIAL' | 'FAILED'
  /** True when a row, byte, or query limit truncated the run. */
  readonly truncated: boolean
  /** Truncation or data-quality reasons. */
  readonly reasons: readonly string[]
  /** Rows returned by the source query. */
  readonly rowsFetched: number
  /** Rows examined by the service. */
  readonly rowsProcessed: number
  /** Events newly stored. */
  readonly eventsStored: number
  /** Events recognized as idempotent duplicates. */
  readonly eventsDuplicate: number
  /** Events stored in a quarantined state. */
  readonly eventsQuarantined: number
  /** Events rejected or dropped. */
  readonly eventsRejected: number
  /** APP_LOG_ERROR risk inputs registered for newly stored classified events. */
  readonly riskInputs: number
  /** Committed checkpoint before the run. */
  readonly checkpointBefore: CollectionCursor | null
  /** Committed checkpoint after the run. */
  readonly checkpointAfter: CollectionCursor | null
  /** True when the checkpoint advanced during this run. */
  readonly checkpointAdvanced: boolean
  /** Error code when the run was partial. */
  readonly errorCode?: string | undefined
  /** Human-readable partial reason. */
  readonly errorMessage?: string | undefined
  /** Run identifier used in audit records. */
  readonly runId: string
}

/** Planned read-only log-table query and its bound parameters. */
export interface ApplicationLogQueryPlan {
  readonly logSourceId: string
  readonly table: string
  readonly columns: readonly string[]
  readonly sql: string
  readonly params: readonly MySqlParamValue[]
  readonly timeoutMs: number
  readonly maxRows: number
  readonly maxBytes: number
}

/** Read an object field as a record. */
function recordOrNull(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : null
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Assert a configured identifier is a safe MySQL identifier. */
function assertIdentifier(value: string, code: 'TABLE_NOT_AUTHORIZED' | 'COLUMN_NOT_AUTHORIZED'): void {
  if (!IDENTIFIER_PATTERN.test(value)) {
    throw new RiskMonitorCollectionError(`Configured identifier is not allowed: ${code}`, code)
  }
}

/** Format an instant as a wall-clock timestamp in the business timezone. */
function formatTimestampInZone(instant: Date, timezone: string): string {
  let parts: Intl.DateTimeFormatPart[]
  try {
    parts = new Intl.DateTimeFormat('en-CA', {
      timeZone: timezone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    }).formatToParts(instant)
  } catch (error) {
    throw new RiskMonitorCollectionError('Configured timezone is invalid for watermark formatting', 'MAPPING_INVALID', { cause: error })
  }
  const pick = (type: Intl.DateTimeFormatPartTypes): string => parts.find(part => part.type === type)?.value ?? ''
  const millis = String(instant.getUTCMilliseconds()).padStart(3, '0')
  return `${pick('year')}-${pick('month')}-${pick('day')} ${pick('hour')}:${pick('minute')}:${pick('second')}.${millis}`
}

/** Return the source column mapped to a target application log field, or null. */
function mappedColumn(mapping: SourceMappingManifest, targetField: string): string | null {
  return mapping.fieldMappings.find(field => field.targetField === targetField)?.sourceColumn ?? null
}

/** Convert a scalar database value to text without object stringification. */
function scalarToString(value: unknown): string {
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value)
  if (value instanceof Date) return value.toISOString()
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

/** Build the cursor represented by one fetched row. */
function cursorFromRow(row: Readonly<Record<string, unknown>>, mapping: SourceMappingManifest): CollectionCursor | null {
  const rawWatermark = row[mapping.watermark.column]
  if (rawWatermark === undefined || rawWatermark === null) return null
  let watermarkValue: string | number
  if (rawWatermark instanceof Date) watermarkValue = rawWatermark.toISOString()
  else if (typeof rawWatermark === 'string' || typeof rawWatermark === 'number') watermarkValue = rawWatermark
  else return null
  const primaryKeyValues = mapping.primaryKey.map((column) => {
    const value = row[column]
    if (typeof value === 'string' || typeof value === 'number') return value
    return scalarToString(value)
  })
  return { watermarkValue, primaryKeyValues }
}

/** Compare two cursors for equality. */
function cursorsEqual(left: CollectionCursor | null, right: CollectionCursor | null): boolean {
  if (left === null || right === null) return left === right
  return String(left.watermarkValue) === String(right.watermarkValue)
    && left.primaryKeyValues.length === right.primaryKeyValues.length
    && left.primaryKeyValues.every((value, index) => String(value) === String(right.primaryKeyValues[index]))
}

/** Cursor shape stored in audit records. */
function checkpointStateOf(cursor: CollectionCursor, mapping: SourceMappingManifest): Record<string, unknown> {
  return {
    column: mapping.watermark.column,
    type: mapping.watermark.type,
    value: cursor.watermarkValue,
    primaryKey: [...cursor.primaryKeyValues],
  }
}

/** Return a cursor parsed from an audit afterState, or null. */
function cursorFromAfterState(afterState: Record<string, unknown> | null | undefined): CollectionCursor | null {
  const watermark = recordOrNull(afterState?.watermark)
  if (!watermark) return null
  const value = watermark.value
  if (typeof value !== 'string' && typeof value !== 'number') return null
  const rawPrimaryKey = watermark.primaryKey
  const primaryKeyValues = Array.isArray(rawPrimaryKey)
    ? rawPrimaryKey.filter((entry): entry is string | number => typeof entry === 'string' || typeof entry === 'number')
    : []
  return { watermarkValue: value, primaryKeyValues }
}

/**
 * Plan one authorized, parameterized MySQL application log table query.
 * @param input - log source, mapping, schema, template, mode, window, and cursor.
 * @returns the planned SQL, parameters, columns, and limits.
 */
export function planApplicationLogCollectionQuery(input: {
  readonly logSource: LogSourceConfig
  readonly mapping: SourceMappingManifest
  readonly template: string
  readonly templateFieldWhitelist: readonly string[]
  readonly templateTimeColumn: string | null
  readonly mode: 'WINDOW' | 'BACKFILL'
  readonly window: { readonly start: string; readonly end: string }
  readonly cursor?: CollectionCursor | null | undefined
  readonly maxRows: number
  readonly maxBytes: number
  readonly timeoutMs: number
}): ApplicationLogQueryPlan {
  const { logSource, mapping, mode, window } = input
  if (logSource.type !== 'MYSQL_LOG_TABLE') {
    throw new RiskMonitorCollectionError(`Log source ${logSource.logSourceId} is not a MYSQL_LOG_TABLE source`, 'SOURCE_NOT_MYSQL')
  }
  const schema = logSource.sourceSchema
  if (!schema) {
    throw new RiskMonitorCollectionError('Log source schema is required for table and column authorization', 'SOURCE_MAPPING_MISSING')
  }
  if (mapping.eventType !== 'APPLICATION_LOG' || mapping.sourceId !== logSource.logSourceId) {
    throw new RiskMonitorCollectionError('Log source mapping is not an APPLICATION_LOG mapping for this log source', 'MAPPING_INVALID')
  }
  assertIdentifier(mapping.table, 'TABLE_NOT_AUTHORIZED')
  if (schema.table !== mapping.table) {
    throw new RiskMonitorCollectionError('Mapping table is not authorized by the log source schema', 'TABLE_NOT_AUTHORIZED')
  }
  const schemaColumns = new Map(schema.columns.map(column => [column.name, column]))
  const whitelist = new Set<string>()
  for (const column of logSource.fieldWhitelist) {
    assertIdentifier(column, 'COLUMN_NOT_AUTHORIZED')
    if (!schemaColumns.has(column)) {
      throw new RiskMonitorCollectionError(`Column ${column} is not authorized by the log source schema`, 'COLUMN_NOT_AUTHORIZED')
    }
    whitelist.add(column)
  }
  for (const ref of referencedSourceColumns(mapping)) {
    if (!whitelist.has(ref.column)) {
      throw new RiskMonitorCollectionError(`Column ${ref.column} is not in the log source field whitelist`, 'COLUMN_NOT_AUTHORIZED')
    }
  }
  for (const column of input.templateFieldWhitelist) {
    if (!whitelist.has(column)) {
      throw new RiskMonitorCollectionError(`Template column ${column} is not in the log source field whitelist`, 'COLUMN_NOT_AUTHORIZED')
    }
  }
  if (input.templateTimeColumn !== null && !whitelist.has(input.templateTimeColumn)) {
    throw new RiskMonitorCollectionError('Template time column is not in the log source field whitelist', 'COLUMN_NOT_AUTHORIZED')
  }
  validateQueryTemplate(input.template, mapping.table, whitelist)
  const columns = [...logSource.fieldWhitelist]
  if (columns.length === 0) {
    throw new RiskMonitorCollectionError('Log source field whitelist is empty', 'COLUMN_NOT_AUTHORIZED')
  }
  for (const primaryKey of mapping.primaryKey) {
    assertIdentifier(primaryKey, 'COLUMN_NOT_AUTHORIZED')
    if (!whitelist.has(primaryKey)) {
      throw new RiskMonitorCollectionError(`Primary key column ${primaryKey} is not in the log source field whitelist`, 'COLUMN_NOT_AUTHORIZED')
    }
  }
  const timeColumn = mapping.watermark.column
  assertIdentifier(timeColumn, 'COLUMN_NOT_AUTHORIZED')
  if (!whitelist.has(timeColumn)) {
    throw new RiskMonitorCollectionError('Watermark column is not in the log source field whitelist', 'COLUMN_NOT_AUTHORIZED')
  }
  const startMs = Date.parse(window.start)
  const endMs = Date.parse(window.end)
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || startMs >= endMs) {
    throw new RiskMonitorCollectionError('Collection window is invalid', 'QUERY_REJECTED')
  }
  const timezone = mapping.timezone
  const startText = formatTimestampInZone(new Date(startMs), timezone)
  const endText = formatTimestampInZone(new Date(endMs), timezone)
  const whereParts = [`\`${timeColumn}\` >= ?`, `\`${timeColumn}\` < ?`]
  const params: MySqlParamValue[] = [startText, endText]
  if (mode === 'WINDOW' && input.cursor != null) {
    let lower: string | number
    if (mapping.watermark.type === 'TIMESTAMP') {
      const parsed = Date.parse(String(input.cursor.watermarkValue).includes('T')
        ? String(input.cursor.watermarkValue)
        : `${String(input.cursor.watermarkValue).replace(' ', 'T')}Z`)
      if (!Number.isFinite(parsed)) {
        throw new RiskMonitorCollectionError('Committed timestamp watermark is invalid', 'MAPPING_INVALID')
      }
      lower = formatTimestampInZone(new Date(parsed - mapping.watermark.overlapMs), timezone)
    } else {
      const numeric = Number(input.cursor.watermarkValue)
      if (!Number.isFinite(numeric)) {
        throw new RiskMonitorCollectionError('Committed numeric watermark is invalid', 'MAPPING_INVALID')
      }
      lower = numeric - mapping.watermark.overlapMs
    }
    const primaryKeyValues = mapping.primaryKey.map((_, index) => input.cursor?.primaryKeyValues[index] ?? '')
    const pkTuple = mapping.primaryKey.length === 1
      ? `\`${mapping.primaryKey[0]}\` > ?`
      : `(${mapping.primaryKey.map(column => `\`${column}\``).join(', ')}) > (${mapping.primaryKey.map(() => '?').join(', ')})`
    whereParts.push(`(\`${timeColumn}\` > ? OR (\`${timeColumn}\` = ? AND ${pkTuple}))`)
    params.push(lower, lower, ...primaryKeyValues)
  }
  const orderBy = [`\`${timeColumn}\``, ...mapping.primaryKey.map(column => `\`${column}\``)].join(', ')
  const selected = columns.map(column => `\`${column}\``).join(', ')
  params.push(input.maxRows + 1)
  return {
    logSourceId: logSource.logSourceId,
    table: mapping.table,
    columns,
    sql: `SELECT ${selected} FROM \`${mapping.table}\` WHERE ${whereParts.join(' AND ')} ORDER BY ${orderBy} ASC LIMIT ?`,
    params,
    timeoutMs: input.timeoutMs,
    maxRows: input.maxRows,
    maxBytes: input.maxBytes,
  }
}

/**
 * MySQL log-table collection service. One run resolves credentials, plans an
 * authorized query, persists standardized events with deterministic
 * errorClass classification, registers APP_LOG_ERROR risk inputs for newly
 * stored classified events, and only then advances the committed checkpoint.
 */
export class ApplicationLogCollectionService {
  private readonly deps: ApplicationLogCollectionServiceDeps

  /**
   * Create the service.
   * @param deps - persistence, configuration, credentials, client factory, clock, and ids.
   */
  constructor(deps: ApplicationLogCollectionServiceDeps) {
    this.deps = deps
  }

  /**
   * Run one WINDOW or BACKFILL collection for a MYSQL_LOG_TABLE log source.
   * @param input - log source identifier, mode, and window.
   * @returns collection result with counts, truncation, risk inputs, and checkpoint state.
   */
  async collect(input: CollectApplicationLogsInput): Promise<ApplicationLogCollectionResult> {
    const mode = input.mode
    const config = await this.deps.businessConfig.loadAndValidate()
    const logSource = config.logSources.find(candidate => candidate.logSourceId === input.logSourceId)
    if (!logSource) throw new RiskMonitorCollectionError(`Unknown log source ${input.logSourceId}`, 'SOURCE_NOT_FOUND')
    const runId = this.deps.idGenerator.nextId('collect-log')
    const startedAt = this.deps.clock.now()
    if (logSource.type !== 'MYSQL_LOG_TABLE') {
      throw new RiskMonitorCollectionError(
        `Log source ${logSource.logSourceId} is ${logSource.type}; SSH_FILE log sources are query-only and are not scheduled for collection`,
        'SOURCE_NOT_MYSQL',
      )
    }
    if (!logSource.enabled) {
      await this.recordFailure(logSource, runId, 'SOURCE_DISABLED', 'Log source is disabled')
      throw new RiskMonitorCollectionError(`Log source ${logSource.logSourceId} is disabled`, 'SOURCE_DISABLED')
    }
    const mapping = logSource.mapping
    if (!mapping) {
      throw new RiskMonitorCollectionError(`Log source ${logSource.logSourceId} has no mapping manifest`, 'SOURCE_MAPPING_MISSING')
    }
    const template = logSource.queryTemplateId
      ? config.queries.templates.find(candidate => candidate.queryTemplateId === logSource.queryTemplateId)
      : undefined
    if (!template || template.sourceId !== logSource.logSourceId) {
      throw new RiskMonitorCollectionError(`Log source ${logSource.logSourceId} has no authorized query template`, 'QUERY_REJECTED')
    }
    const limits = config.queries.limits
    const maxRows = Math.min(logSource.maxRows ?? limits.logsMax, limits.logsMax)
    const maxBytes = Math.min(logSource.maxBytes ?? limits.logsMaxBytes, limits.logsMaxBytes)
    const timeoutMs = Math.min(logSource.timeoutMs ?? limits.logsSyncMs, limits.logsSyncMs)
    const checkpointBefore = mode === 'WINDOW' ? await this.readCheckpoint(logSource, mapping) : null
    await this.appendAudit(this.auditRecord({
      action: 'collection.started',
      logSourceId: logSource.logSourceId,
      resultStatus: 'SUCCESS',
      at: startedAt,
      runId,
      beforeState: null,
      afterState: { logSourceId: logSource.logSourceId, mode, table: mapping.table, window: input.window, runId },
    }))
    let plan: ApplicationLogQueryPlan
    try {
      plan = planApplicationLogCollectionQuery({
        logSource,
        mapping,
        template: template.template,
        templateFieldWhitelist: template.fieldWhitelist,
        templateTimeColumn: template.timeColumn,
        mode,
        window: input.window,
        cursor: checkpointBefore,
        maxRows,
        maxBytes,
        timeoutMs,
      })
    } catch (error) {
      const failure = error instanceof RiskMonitorCollectionError
        ? error
        : new RiskMonitorCollectionError('Log collection query planning failed', 'QUERY_REJECTED')
      await this.recordFailure(logSource, runId, failure.code, failure.message)
      throw failure
    }
    let credentialValue: string
    try {
      const resolved = await this.deps.credentials.resolveForAccess(logSource.credentialRef, 'source')
      credentialValue = resolved.value
    } catch (error) {
      void error
      const failure = new RiskMonitorCollectionError('Log source credential could not be resolved', 'CREDENTIAL_UNAVAILABLE')
      await this.recordFailure(logSource, runId, failure.code, failure.message)
      throw failure
    }
    let client: MySqlSourceClient | null = null
    try {
      try {
        client = await this.deps.clientFactory.create({
          sourceId: logSource.logSourceId,
          endpointRef: logSource.endpointRef,
          credentialRef: logSource.credentialRef,
          credentialValue,
          timeoutMs: plan.timeoutMs,
          maxRows: plan.maxRows,
          maxBytes: plan.maxBytes,
          readOnly: true,
        })
      } catch (error) {
        throw this.mapClientError(error)
      }
      let queryResult: MySqlQueryResult
      try {
        queryResult = await client.query({
          sql: plan.sql,
          params: plan.params,
          timeoutMs: plan.timeoutMs,
          maxRows: plan.maxRows + 1,
          maxBytes: plan.maxBytes,
        })
      } catch (error) {
        throw this.mapClientError(error)
      }
      return await this.processRows({ config, logSource, mapping, plan, mode, runId, queryResult, checkpointBefore })
    } catch (error) {
      if (error instanceof RiskMonitorCollectionError) {
        await this.recordFailure(logSource, runId, error.code, error.message)
        throw error
      }
      const failure = new RiskMonitorCollectionError('Log collection run failed', 'PERSISTENCE_FAILED', { cause: error })
      await this.recordFailure(logSource, runId, failure.code, failure.message)
      throw failure
    } finally {
      if (client !== null) {
        try {
          await client.close()
        } catch (error) {
          void error
          this.deps.logger?.warn('MySQL log source client close failed', { logSourceId: logSource.logSourceId, runId })
        }
      }
    }
  }

  /** Process fetched rows, persist events, register risk inputs, and commit checkpoint/audit. */
  private async processRows(input: {
    readonly config: BusinessConfig
    readonly logSource: LogSourceConfig
    readonly mapping: SourceMappingManifest
    readonly plan: ApplicationLogQueryPlan
    readonly mode: 'WINDOW' | 'BACKFILL'
    readonly runId: string
    readonly queryResult: MySqlQueryResult
    readonly checkpointBefore: CollectionCursor | null
  }): Promise<ApplicationLogCollectionResult> {
    const { config, logSource, mapping, plan, mode, runId, queryResult, checkpointBefore } = input
    const reasons: string[] = []
    let truncated = false
    let rows = [...queryResult.rows]
    if (queryResult.truncatedReason === 'TIME_LIMIT') {
      truncated = true
      reasons.push('QUERY_TIMEOUT')
    } else if (queryResult.truncatedReason === 'ROW_LIMIT' || queryResult.truncatedReason === 'BYTE_LIMIT') {
      truncated = true
      reasons.push(queryResult.truncatedReason)
    }
    if (rows.length > plan.maxRows) {
      rows = rows.slice(0, plan.maxRows)
      truncated = true
      reasons.push('ROW_LIMIT')
    }
    const rowsFetched = queryResult.rows.length
    const levelColumn = mappedColumn(mapping, 'level')
    const loggerColumn = mappedColumn(mapping, 'logger')
    const messageColumn = mappedColumn(mapping, 'message')
    let eventsStored = 0
    let eventsDuplicate = 0
    let eventsQuarantined = 0
    let eventsRejected = 0
    let riskInputs = 0
    let rowsProcessed = 0
    let bytesUsed = 0
    let lastPersistedCursor: CollectionCursor | null = null
    const auditRecords: AuditRecord[] = []
    const lifecycle = this.deps.lifecycle ?? new EventLifecycleService(this.deps.persistence, {
      now: () => this.deps.clock.now(),
      lateData: config.lateData,
      businessSchedule: { timezone: config.schedule.timezone, window: config.schedule.window },
      alertSink: this.deps.alertSink,
    })
    for (const row of rows) {
      const rowBytes = Buffer.byteLength(JSON.stringify(row), 'utf8')
      if (bytesUsed + rowBytes > plan.maxBytes) {
        truncated = true
        reasons.push('BYTE_LIMIT')
        break
      }
      bytesUsed += rowBytes
      rowsProcessed += 1
      const now = this.deps.clock.now()
      const rawLevel = levelColumn ? scalarToString(row[levelColumn]).toUpperCase() : ''
      const rawLogger = loggerColumn ? scalarToString(row[loggerColumn]) : ''
      const rawMessage = messageColumn ? scalarToString(row[messageColumn]) : ''
      const errorClass = mapErrorClass(rawLevel, rawLogger, rawMessage, logSource.errorClassMapping)
      const preparedRow: Record<string, unknown> = { ...row }
      if (levelColumn) preparedRow[levelColumn] = rawLevel
      if (messageColumn) {
        preparedRow[messageColumn] = truncateLogMessage(redactApplicationLogMessage(rawMessage, logSource.pii))
      }
      const standardized = standardizeMappedRow({
        mapping,
        sourceType: 'MYSQL',
        row: preparedRow,
        collectedAt: now,
        ingestedAt: now,
        producer: AUDIT_ACTOR,
        configSnapshotId: mapping.configSnapshotId ?? null,
      })
      if (standardized.outcome !== 'EVENT') {
        reasons.push('PARSE_FAILED')
        if (standardized.outcome === 'REJECTED') eventsRejected += 1
        else eventsQuarantined += 1
        auditRecords.push(this.auditRecord({
          action: 'collection.row.rejected',
          logSourceId: logSource.logSourceId,
          resultStatus: 'REJECTED',
          at: now,
          runId,
          beforeState: null,
          afterState: {
            logSourceId: logSource.logSourceId,
            table: mapping.table,
            outcome: standardized.outcome,
            reason: standardized.reason,
            missingFields: [...standardized.missingFields],
            runId,
          },
        }))
        break
      }
      let event: RiskMonitorEvent = standardized.event
      const payloadRecord = recordOrNull(event.payload)
      const payloadErrorClass = payloadRecord?.errorClass
      if (errorClass !== null && (payloadErrorClass === null || payloadErrorClass === undefined)) {
        const nextPayload = { ...(payloadRecord ?? {}), errorClass }
        event = eventSchema.parse({
          ...event,
          payload: nextPayload,
          payloadHash: sha256Hex(canonicalizeJson(nextPayload)),
        })
      }
      let ingestResult: Awaited<ReturnType<EventLifecycleService['ingestEvent']>>
      try {
        ingestResult = await lifecycle.ingestEvent({ event, startedAt: now })
      } catch (error) {
        throw new RiskMonitorCollectionError('Log event persistence failed before checkpoint advancement', 'PERSISTENCE_FAILED', { cause: error })
      }
      switch (ingestResult.outcome) {
        case 'STORED': eventsStored += 1; break
        case 'DUPLICATE': eventsDuplicate += 1; break
        case 'QUARANTINED': eventsQuarantined += 1; reasons.push('DATA_QUALITY'); break
        case 'REJECTED': eventsRejected += 1; reasons.push('DATA_QUALITY'); break
        case 'DROPPED': eventsRejected += 1; break
        default: break
      }
      if (ingestResult.outcome === 'STORED' && typeof payloadRecord?.errorClass === 'string') {
        riskInputs += 1
        auditRecords.push(this.auditRecord({
          action: RISK_INPUT_ACTION,
          logSourceId: logSource.logSourceId,
          resultStatus: 'SUCCESS',
          at: now,
          runId,
          beforeState: null,
          afterState: {
            riskInputType: 'APP_LOG_ERROR',
            logSourceId: logSource.logSourceId,
            applicationId: logSource.applicationId,
            eventId: event.eventId,
            errorClass: payloadRecord.errorClass,
            timestamp: payloadRecord.timestamp ?? event.eventTime,
            traceId: payloadRecord.traceId ?? null,
            runId,
          },
        }))
      } else if (ingestResult.outcome === 'STORED' && errorClass !== null) {
        riskInputs += 1
        auditRecords.push(this.auditRecord({
          action: RISK_INPUT_ACTION,
          logSourceId: logSource.logSourceId,
          resultStatus: 'SUCCESS',
          at: now,
          runId,
          beforeState: null,
          afterState: {
            riskInputType: 'APP_LOG_ERROR',
            logSourceId: logSource.logSourceId,
            applicationId: logSource.applicationId,
            eventId: event.eventId,
            errorClass,
            timestamp: payloadRecord?.timestamp ?? event.eventTime,
            traceId: payloadRecord?.traceId ?? null,
            runId,
          },
        }))
      }
      const cursor = cursorFromRow(row, mapping)
      if (cursor !== null) lastPersistedCursor = cursor
    }
    const checkpointAfter = mode === 'WINDOW' && lastPersistedCursor !== null ? lastPersistedCursor : checkpointBefore
    const checkpointAdvanced = mode === 'WINDOW' && lastPersistedCursor !== null && !cursorsEqual(checkpointBefore, lastPersistedCursor)
    const uniqueReasons = [...new Set(reasons)]
    const partial = truncated || uniqueReasons.length > 0
    const status: ApplicationLogCollectionResult['status'] = partial ? 'PARTIAL' : 'SUCCEEDED'
    const completedAt = this.deps.clock.now()
    const healthStatus = partial ? 'DEGRADED' : 'HEALTHY'
    const checkpointState = checkpointAfter === null ? null : checkpointStateOf(checkpointAfter, mapping)
    try {
      await this.deps.persistence.runWriteTransaction((tx) => {
        if (checkpointAdvanced && checkpointAfter !== null) {
          tx.insertAuditRecord(this.auditRecord({
            action: CHECKPOINT_ACTION,
            logSourceId: logSource.logSourceId,
            resultStatus: 'SUCCESS',
            at: completedAt,
            runId,
            beforeState: {
              sourceId: logSource.logSourceId,
              table: mapping.table,
              watermark: checkpointBefore === null ? null : checkpointStateOf(checkpointBefore, mapping),
            },
            afterState: {
              sourceId: logSource.logSourceId,
              table: mapping.table,
              mode,
              watermark: checkpointState,
              rowsProcessed,
              runId,
              at: completedAt,
            },
          }))
        }
        for (const record of auditRecords) tx.insertAuditRecord(record)
        tx.insertAuditRecord(this.auditRecord({
          action: 'collection.completed',
          logSourceId: logSource.logSourceId,
          resultStatus: 'SUCCESS',
          at: completedAt,
          runId,
          beforeState: {
            logSourceId: logSource.logSourceId,
            mode,
            checkpoint: checkpointBefore === null ? null : checkpointStateOf(checkpointBefore, mapping),
          },
          afterState: {
            logSourceId: logSource.logSourceId,
            table: mapping.table,
            mode,
            status,
            truncated,
            reasons: uniqueReasons,
            rowsFetched,
            rowsProcessed,
            eventsStored,
            eventsDuplicate,
            eventsQuarantined,
            eventsRejected,
            riskInputs,
            checkpoint: checkpointState,
            runId,
          },
        }))
        tx.insertAuditRecord(this.auditRecord({
          action: HEALTH_ACTION,
          logSourceId: logSource.logSourceId,
          resultStatus: 'SUCCESS',
          at: completedAt,
          runId,
          beforeState: null,
          afterState: {
            sourceId: logSource.logSourceId,
            status: healthStatus,
            lastCheckedAt: completedAt,
            ...(partial ? { message: uniqueReasons.join(',') } : {}),
          },
        }))
      })
    } catch (error) {
      throw new RiskMonitorCollectionError('Log collection completion could not be persisted', 'PERSISTENCE_FAILED', { cause: error })
    }
    return {
      logSourceId: logSource.logSourceId,
      mode,
      status,
      truncated,
      reasons: uniqueReasons,
      rowsFetched,
      rowsProcessed,
      eventsStored,
      eventsDuplicate,
      eventsQuarantined,
      eventsRejected,
      riskInputs,
      checkpointBefore,
      checkpointAfter,
      checkpointAdvanced,
      ...(partial ? { errorCode: uniqueReasons[0], errorMessage: uniqueReasons.join(',') } : {}),
      runId,
    }
  }

  /** Read the latest committed checkpoint, falling back to mapping initial value. */
  private async readCheckpoint(logSource: LogSourceConfig, mapping: SourceMappingManifest): Promise<CollectionCursor | null> {
    const records = await this.deps.persistence.listAuditRecords(CHECKPOINT_ACTION)
    for (let index = records.length - 1; index >= 0; index -= 1) {
      const record = records[index]
      const after = recordOrNull(record?.afterState)
      if (!record || !after || after.sourceId !== logSource.logSourceId || after.table !== mapping.table) continue
      const cursor = cursorFromAfterState(after)
      if (cursor !== null) return cursor
    }
    if (mapping.watermark.initialValue !== null) {
      return { watermarkValue: mapping.watermark.initialValue, primaryKeyValues: [] }
    }
    return null
  }

  /** Map a MySQL client failure to a stable collection error. */
  private mapClientError(error: unknown): RiskMonitorCollectionError {
    if (error instanceof MySqlClientError) {
      switch (error.code) {
        case 'QUERY_TIMEOUT':
          return new RiskMonitorCollectionError('Log source query timed out', 'QUERY_TIMEOUT', { cause: error })
        case 'QUERY_REJECTED':
          return new RiskMonitorCollectionError('Log source query was rejected', 'QUERY_REJECTED', { cause: error })
        case 'AUTHENTICATION_FAILED':
          return new RiskMonitorCollectionError('Log source authentication failed', 'CREDENTIAL_UNAVAILABLE', { cause: error })
        case 'READ_ONLY_REQUIRED':
          return new RiskMonitorCollectionError('Log source client is not read-only', 'READ_ONLY_REQUIRED', { cause: error })
        case 'DATA_SOURCE_UNAVAILABLE':
        default:
          return new RiskMonitorCollectionError('Log data source is unavailable', 'DATA_SOURCE_UNAVAILABLE', { cause: error })
      }
    }
    return new RiskMonitorCollectionError('Log data source is unavailable', 'DATA_SOURCE_UNAVAILABLE', { cause: error })
  }

  /** Build one audit record for a log collection action. */
  private auditRecord(input: {
    readonly action: string
    readonly logSourceId: string
    readonly resultStatus: 'SUCCESS' | 'REJECTED' | 'FAILED' | 'UNKNOWN'
    readonly at: string
    readonly runId: string
    readonly beforeState: Record<string, unknown> | null
    readonly afterState: Record<string, unknown>
  }): AuditRecord {
    return buildAuditRecord({
      auditId: this.deps.idGenerator.nextId('audit'),
      actorType: 'SYSTEM',
      actorId: AUDIT_ACTOR,
      action: input.action,
      objectRefs: [{ type: 'log_source', id: input.logSourceId }],
      paramsHash: sha256Hex(canonicalizeJson({
        action: input.action,
        logSourceId: input.logSourceId,
        runId: input.runId,
      })),
      resultStatus: input.resultStatus,
      at: input.at,
      traceId: input.runId,
      requestId: input.runId,
      beforeState: input.beforeState,
      afterState: input.afterState,
    })
  }

  /** Append a single audit record. */
  private async appendAudit(record: AuditRecord): Promise<void> {
    try {
      await this.deps.persistence.runWriteTransaction((tx) => {
        tx.insertAuditRecord(record)
      })
    } catch (error) {
      throw new RiskMonitorCollectionError('Log collection audit could not be persisted', 'PERSISTENCE_FAILED', { cause: error })
    }
  }

  /** Record a failed log collection run. */
  private async recordFailure(logSource: LogSourceConfig, runId: string, code: string, message: string): Promise<void> {
    const now = this.deps.clock.now()
    try {
      await this.appendAudit(this.auditRecord({
        action: 'collection.failed',
        logSourceId: logSource.logSourceId,
        resultStatus: 'FAILED',
        at: now,
        runId,
        beforeState: null,
        afterState: { logSourceId: logSource.logSourceId, runId, errorCode: code, errorMessage: message },
      }))
    } catch (error) {
      void error
      this.deps.logger?.warn('Log collection failure audit could not be persisted', { logSourceId: logSource.logSourceId, runId })
    }
  }
}
