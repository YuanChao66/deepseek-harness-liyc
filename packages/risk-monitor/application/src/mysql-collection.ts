/**
 * MySQL business-table collection planning: authorization checks, watermark
 * cursor construction, parameter binding, and generated read-only SQL.
 */
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  referencedSourceColumns,
  type QueryTemplateConfig,
  type SourceConfig,
  type SourceMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { MySqlParamValue } from './collection-ports.ts'
import { normalizeToUtc } from './events.ts'

/** Stable failure codes raised by MySQL collection planning and execution. */
export type RiskMonitorCollectionErrorCode =
  | 'DATA_SOURCE_UNAVAILABLE'
  | 'QUERY_TIMEOUT'
  | 'DEADLINE_EXCEEDED'
  | 'ROW_LIMIT'
  | 'BYTE_LIMIT'
  | 'PARSE_FAILED'
  | 'PARTIAL_COVERAGE'
  | 'SOURCE_DISABLED'
  | 'SOURCE_NOT_FOUND'
  | 'SOURCE_NOT_MYSQL'
  | 'SOURCE_MAPPING_MISSING'
  | 'TARGET_NOT_FOUND'
  | 'TARGET_DISABLED'
  | 'TARGET_MAPPING_MISSING'
  | 'TARGET_NOT_SSH'
  | 'TARGET_NOT_HTTP'
  | 'MAPPING_INVALID'
  | 'QUERY_REJECTED'
  | 'READ_ONLY_REQUIRED'
  | 'HOST_KEY_MISMATCH'
  | 'TLS_VERIFICATION_FAILED'
  | 'REDIRECT_BLOCKED'
  | 'DATA_SOURCE_NOT_ALLOWED'
  | 'RATE_LIMITED'
  | 'HTTP_STATUS'
  | 'TABLE_NOT_AUTHORIZED'
  | 'COLUMN_NOT_AUTHORIZED'
  | 'CREDENTIAL_UNAVAILABLE'
  | 'PERSISTENCE_FAILED'

/** Structured collection failure whose message never contains credentials or raw rows. */
export class RiskMonitorCollectionError extends HarnessError {
  /** Stable collection failure code. */
  override readonly code: RiskMonitorCollectionErrorCode

  /**
   * Create a collection error.
   * @param message - secret-free diagnostic message.
   * @param code - stable failure code.
   * @param options - optional error options.
   */
  constructor(message: string, code: RiskMonitorCollectionErrorCode, options?: ErrorOptions) {
    super(message, code, options)
    this.name = 'RiskMonitorCollectionError'
    this.code = code
  }
}

/** Collection mode: incremental watermark read or full reconciliation scan. */
export type CollectionMode = 'INCREMENTAL' | 'RECONCILE'

/** Committed watermark position used to resume incremental collection. */
export interface CollectionCursor {
  /** Watermark column value at the last committed position. */
  readonly watermarkValue: string | number
  /** Primary-key values at the last committed position, in mapping order. */
  readonly primaryKeyValues: readonly (string | number)[]
}

/** Planned read-only query and its bound parameters. */
export interface CollectionQueryPlan {
  /** Collection mode that produced this plan. */
  readonly mode: CollectionMode
  /** Logical source identifier. */
  readonly sourceId: string
  /** Authorized table name. */
  readonly table: string
  /** Selected columns in whitelist order. */
  readonly columns: readonly string[]
  /** Single generated SELECT statement with `?` placeholders. */
  readonly sql: string
  /** Positional parameter values bound to the placeholders. */
  readonly params: readonly MySqlParamValue[]
  /** Per-query timeout in milliseconds. */
  readonly timeoutMs: number
  /** Maximum rows accepted by the caller; the query requests one extra row to detect truncation. */
  readonly maxRows: number
  /** Maximum serialized bytes accepted by the caller. */
  readonly maxBytes: number
}

/** Inputs for planning one collection query. */
export interface CollectionQueryPlanInput {
  /** Source configuration with mapping, schema, whitelist, and limits. */
  readonly source: SourceConfig
  /** Query template configuration referenced by the source. */
  readonly queryTemplate: QueryTemplateConfig
  /** Incremental or reconciliation mode. */
  readonly mode: CollectionMode
  /** Committed cursor; absent or null starts from the configured initial value. */
  readonly cursor?: CollectionCursor | null | undefined
}

const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/u
const TEMPLATE_KEYWORDS = new Set([
  'select', 'from', 'where', 'and', 'or', 'not', 'order', 'by', 'asc', 'desc',
  'limit', 'offset', 'as', 'in', 'is', 'null', 'like', 'between', 'distinct',
  'case', 'when', 'then', 'else', 'end', 'true', 'false', 'interval', 'day',
  'hour', 'minute', 'second', 'month', 'year', 'date', 'timestamp', 'count',
  'sum', 'avg', 'min', 'max', 'coalesce', 'cast', 'convert', 'concat', 'lower',
  'upper', 'substring', 'if', 'ifnull', 'now', 'current_timestamp', 'curdate',
  'unix_timestamp', 'floor', 'ceil', 'round', 'abs', 'mod', 'left', 'right',
  'inner', 'outer', 'on', 'group', 'having', 'exists',
])
const FORBIDDEN_TEMPLATE_KEYWORDS = new RegExp(
  '\\b(insert|update|delete|drop|alter|create|truncate|replace|grant|revoke|call|execute|prepare|set|into|outfile|dumpfile|load_file|' +
    'sleep|benchmark|union|lock|unlock|handler|do|use|show|describe|explain|with)\\b',
  'iu',
)

/** Assert that a configured identifier is a safe MySQL identifier. */
function assertIdentifier(value: string, code: 'TABLE_NOT_AUTHORIZED' | 'COLUMN_NOT_AUTHORIZED'): void {
  if (!IDENTIFIER_PATTERN.test(value)) {
    throw new RiskMonitorCollectionError(`Configured identifier is not allowed: ${code}`, code)
  }
}

/**
 * Format an instant as a wall-clock timestamp in the business timezone.
 * @param instant - UTC instant to format.
 * @param timezone - IANA timezone name.
 * @returns `YYYY-MM-DD HH:MM:SS.sss` wall-clock text.
 */
export function formatTimestampInZone(instant: Date, timezone: string): string {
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

/**
 * Validate that a configured query template is a single read-only SELECT over authorized identifiers.
 * @param template - configured SQL template text.
 * @param table - authorized table name.
 * @param whitelist - authorized column names.
 */
export function validateQueryTemplate(template: string, table: string, whitelist: ReadonlySet<string>): void {
  const text = template.trim()
  if (text.length === 0) {
    throw new RiskMonitorCollectionError('Query template is empty', 'QUERY_REJECTED')
  }
  if (text.includes(';') || text.includes('--') || text.includes('/*') || text.includes('*/') || text.includes('#')
    || text.includes("'") || text.includes('"') || text.includes('\\') || text.includes('@')) {
    throw new RiskMonitorCollectionError('Query template must be one parameterized SELECT statement', 'QUERY_REJECTED')
  }
  if (!/^select\b/iu.test(text) || FORBIDDEN_TEMPLATE_KEYWORDS.test(text)) {
    throw new RiskMonitorCollectionError('Query template contains a forbidden statement or keyword', 'QUERY_REJECTED')
  }
  const aliases = new Set<string>()
  let expectTable = false
  let expectAlias = false
  const tokenPattern = /`([^`]+)`|([A-Za-z_][A-Za-z0-9_]*)/gu
  let match: RegExpExecArray | null
  while ((match = tokenPattern.exec(text)) !== null) {
    const quoted = match[1]
    const raw = quoted ?? match[2] ?? ''
    if (raw.length === 0) continue
    if (quoted === undefined && expectTable) {
      if (raw !== table) {
        throw new RiskMonitorCollectionError('Query template references an unauthorized table', 'TABLE_NOT_AUTHORIZED')
      }
      expectTable = false
      continue
    }
    if (quoted === undefined && expectAlias) {
      aliases.add(raw)
      expectAlias = false
      continue
    }
    const lower = raw.toLowerCase()
    if (quoted === undefined && TEMPLATE_KEYWORDS.has(lower)) {
      if (lower === 'from' || lower === 'on') expectTable = lower === 'from'
      if (lower === 'as') expectAlias = true
      continue
    }
    if (quoted === undefined && raw === table) {
      if (expectTable) expectTable = false
      continue
    }
    if (expectTable) {
      if (raw !== table) {
        throw new RiskMonitorCollectionError('Query template references an unauthorized table', 'TABLE_NOT_AUTHORIZED')
      }
      expectTable = false
      continue
    }
    if (!whitelist.has(raw) && !aliases.has(raw)) {
      throw new RiskMonitorCollectionError('Query template references an unauthorized column', 'COLUMN_NOT_AUTHORIZED')
    }
  }
}

/** Return the authorized columns referenced by a mapping in declaration order. */
function referencedColumns(mapping: SourceMappingManifest): string[] {
  return referencedSourceColumns(mapping).map(ref => ref.column)
}

/**
 * Plan one authorized, parameterized MySQL collection query. The query template
 * is validated but never executed; generated SQL selects only whitelisted
 * columns from the schema-approved table with bound parameters.
 * @param input - source configuration, template, mode, and optional cursor.
 * @returns the planned SQL, parameters, columns, and limits.
 */
export function planMySqlCollectionQuery(input: CollectionQueryPlanInput): CollectionQueryPlan {
  const { source, queryTemplate, mode } = input
  if (source.sourceType !== 'MYSQL') {
    throw new RiskMonitorCollectionError(`Source ${source.sourceId} is not a MYSQL source`, 'SOURCE_NOT_MYSQL')
  }
  const mapping = source.mapping
  if (!mapping) {
    throw new RiskMonitorCollectionError(`Source ${source.sourceId} has no mapping manifest`, 'SOURCE_MAPPING_MISSING')
  }
  if (mapping.sourceId !== source.sourceId) {
    throw new RiskMonitorCollectionError('Mapping manifest does not belong to this source', 'MAPPING_INVALID')
  }
  if (source.queryTemplateId !== queryTemplate.queryTemplateId || queryTemplate.sourceId !== source.sourceId) {
    throw new RiskMonitorCollectionError('Query template is not authorized for this source', 'QUERY_REJECTED')
  }
  const schema = source.sourceSchema
  if (!schema) {
    throw new RiskMonitorCollectionError('Source schema is required for table and column authorization', 'SOURCE_MAPPING_MISSING')
  }
  assertIdentifier(mapping.table, 'TABLE_NOT_AUTHORIZED')
  if (schema.table !== mapping.table) {
    throw new RiskMonitorCollectionError('Mapping table is not authorized by the source schema', 'TABLE_NOT_AUTHORIZED')
  }
  const schemaColumns = new Map(schema.columns.map(column => [column.name, column]))
  const whitelist = new Set<string>()
  for (const column of source.fieldWhitelist) {
    assertIdentifier(column, 'COLUMN_NOT_AUTHORIZED')
    if (!schemaColumns.has(column)) {
      throw new RiskMonitorCollectionError(`Column ${column} is not authorized by the source schema`, 'COLUMN_NOT_AUTHORIZED')
    }
    whitelist.add(column)
  }
  for (const column of referencedColumns(mapping)) {
    if (!whitelist.has(column)) {
      throw new RiskMonitorCollectionError(`Column ${column} is not in the source field whitelist`, 'COLUMN_NOT_AUTHORIZED')
    }
  }
  for (const column of queryTemplate.fieldWhitelist) {
    if (!whitelist.has(column)) {
      throw new RiskMonitorCollectionError(`Template column ${column} is not in the source field whitelist`, 'COLUMN_NOT_AUTHORIZED')
    }
  }
  if (queryTemplate.timeColumn !== null && !whitelist.has(queryTemplate.timeColumn)) {
    throw new RiskMonitorCollectionError('Template time column is not in the source field whitelist', 'COLUMN_NOT_AUTHORIZED')
  }
  validateQueryTemplate(queryTemplate.template, mapping.table, whitelist)
  const columns = [...source.fieldWhitelist]
  if (columns.length === 0) {
    throw new RiskMonitorCollectionError('Source field whitelist is empty', 'COLUMN_NOT_AUTHORIZED')
  }
  for (const primaryKey of mapping.primaryKey) {
    assertIdentifier(primaryKey, 'COLUMN_NOT_AUTHORIZED')
    if (!whitelist.has(primaryKey)) {
      throw new RiskMonitorCollectionError(`Primary key column ${primaryKey} is not in the source field whitelist`, 'COLUMN_NOT_AUTHORIZED')
    }
  }
  const selected = columns.map(column => `\`${column}\``).join(', ')
  const requestLimit = source.maxRows + 1
  if (mode === 'RECONCILE') {
    const orderBy = mapping.primaryKey.map(column => `\`${column}\``).join(', ')
    return {
      mode,
      sourceId: source.sourceId,
      table: mapping.table,
      columns,
      sql: `SELECT ${selected} FROM \`${mapping.table}\` ORDER BY ${orderBy} ASC LIMIT ?`,
      params: [requestLimit],
      timeoutMs: source.timeoutMs,
      maxRows: source.maxRows,
      maxBytes: source.maxBytes,
    }
  }
  const watermark = mapping.watermark
  assertIdentifier(watermark.column, 'COLUMN_NOT_AUTHORIZED')
  if (!whitelist.has(watermark.column)) {
    throw new RiskMonitorCollectionError('Watermark column is not in the source field whitelist', 'COLUMN_NOT_AUTHORIZED')
  }
  const orderBy = [`\`${watermark.column}\``, ...mapping.primaryKey.map(column => `\`${column}\``)].join(', ')
  const cursor = input.cursor ?? null
  if (cursor === null) {
    return {
      mode,
      sourceId: source.sourceId,
      table: mapping.table,
      columns,
      sql: `SELECT ${selected} FROM \`${mapping.table}\` ORDER BY ${orderBy} ASC LIMIT ?`,
      params: [requestLimit],
      timeoutMs: source.timeoutMs,
      maxRows: source.maxRows,
      maxBytes: source.maxBytes,
    }
  }
  let lower: string | number
  if (watermark.type === 'TIMESTAMP') {
    let parsed: number
    try {
      parsed = Date.parse(normalizeToUtc(String(cursor.watermarkValue), mapping.timezone))
    } catch (error) {
      throw new RiskMonitorCollectionError('Committed timestamp watermark is invalid', 'MAPPING_INVALID', { cause: error })
    }
    if (!Number.isFinite(parsed)) {
      throw new RiskMonitorCollectionError('Committed timestamp watermark is invalid', 'MAPPING_INVALID')
    }
    const lowered = new Date(parsed - watermark.overlapMs)
    lower = formatTimestampInZone(lowered, mapping.timezone)
  } else {
    const numeric = Number(cursor.watermarkValue)
    if (!Number.isFinite(numeric)) {
      throw new RiskMonitorCollectionError('Committed numeric watermark is invalid', 'MAPPING_INVALID')
    }
    lower = numeric - watermark.overlapMs
  }
  const primaryKeyValues = mapping.primaryKey.map((_, index) => cursor.primaryKeyValues[index] ?? '')
  const pkTuple = mapping.primaryKey.length === 1
    ? `\`${mapping.primaryKey[0]}\` > ?`
    : `(${mapping.primaryKey.map(column => `\`${column}\``).join(', ')}) > (${mapping.primaryKey.map(() => '?').join(', ')})`
  const where = `(\`${watermark.column}\` > ? OR (\`${watermark.column}\` = ? AND ${pkTuple}))`
  return {
    mode,
    sourceId: source.sourceId,
    table: mapping.table,
    columns,
    sql: `SELECT ${selected} FROM \`${mapping.table}\` WHERE ${where} ORDER BY ${orderBy} ASC LIMIT ?`,
    params: [lower, lower, ...primaryKeyValues, requestLimit],
    timeoutMs: source.timeoutMs,
    maxRows: source.maxRows,
    maxBytes: source.maxBytes,
  }
}
