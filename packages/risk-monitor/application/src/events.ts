/**
 * Event standardization and shared event-value helpers: timestamp layering and
 * ordering-deviation marks, UTC normalization with a business timezone, half-open
 * windows, DataQuality construction, collection-event idempotency, and builders
 * that standardize MySQL rows and SSH/HTTP metric samples into Event records.
 */
import { createHash } from 'node:crypto'
import {
  CONTRACT_SCHEMA_VERSION,
  EVENT_LIFECYCLE_TRANSITIONS,
  EVENT_TRANSITIONS,
  NEW_EVENT_TRANSITIONS,
  applicationLogEventSchema,
  apiAccessEventSchema,
  canonicalizeJson,
  computeIdempotencyKeyHash,
  decimalStringSchema,
  eventSchema,
  loginEventSchema,
  systemMetricSampleSchema,
  transactionEventSchema,
  windowSchema,
  type ApiAccessEvent,
  type ApplicationLogEvent,
  type ComponentMappingManifest,
  type DataQuality,
  type EventLifecycle,
  type EventLifecycleEvent,
  type EventLifecycleStatus,
  type EventStatus,
  type EventTransitionEvent,
  type EventType,
  type LoginEvent,
  type PiiLevel,
  type RiskMonitorEvent,
  type SourceMappingManifest,
  type SourceReference,
  type SourceType,
  type SystemMetricSample,
  type TransactionEvent,
  type TransitionResult,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { applyTransition } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { RiskMonitorEventError } from './errors.ts'

/** Tag added when eventTime/collectedAt/ingestedAt ordering is violated. */
export const EVENT_TIMESTAMP_DEVIATION_TAG = 'TIMESTAMP_ORDER_DEVIATION'

/** Tag added when a late event triggers a versioned recalculation request. */
export const EVENT_LATE_DATA_RECALCULATION_TAG = 'LATE_DATA_RECALCULATION'

/** Ordered timestamp triple carried by every Event. */
export interface TimestampLayering {
  /** Business event time in UTC. */
  readonly eventTime: string
  /** Collection time in UTC. */
  readonly collectedAt: string
  /** Persistence/ingestion time in UTC. */
  readonly ingestedAt: string
}

/** Pairwise timestamp ordering violations. */
export type TimestampOrderViolation =
  | 'EVENT_AFTER_COLLECTED'
  | 'COLLECTED_AFTER_INGESTED'
  | 'EVENT_AFTER_INGESTED'

/** Result of checking timestamp ordering; original values are never rewritten. */
export interface TimestampOrderDeviation {
  /** True when at least one ordering rule is violated. */
  readonly deviated: boolean
  /** Violated ordering pairs in check order. */
  readonly violations: readonly TimestampOrderViolation[]
}

/** Inputs for constructing a canonical DataQuality record. */
export interface DataQualityInput {
  /** Data-quality status; independent of task and collection status. */
  readonly status: DataQuality['status']
  /** Optional completeness ratio in [0, 1]. */
  readonly completeness?: number | null | undefined
  /** Optional freshness snapshot. */
  readonly freshness?: DataQuality['freshness'] | undefined
  /** Optional parse-error ratio in [0, 1]. */
  readonly parseErrorRate?: number | null | undefined
  /** Missing field names. */
  readonly missingFields?: readonly string[] | undefined
  /** Human-readable quality reasons. */
  readonly reasons?: readonly string[] | undefined
  /** UTC ISO sampling time. */
  readonly sampledAt: string
}

/** Inputs for computing a collection-event idempotency key. */
export interface CollectionEventIdempotencyInput {
  /** Source identifier included in the key. */
  readonly sourceId: string
  /** Source reference included in the key. */
  readonly sourceReference: SourceReference
  /** Source version included in the key. */
  readonly sourceVersion: string
  /** Explicit primary-key values; defaults to sourceReference.primaryKey. */
  readonly primaryKey?: readonly string[] | undefined
  /** Fallback primary-key value when sourceReference has no primaryKey. */
  readonly subjectId?: string | undefined
  /** Fallback source version when none is supplied. */
  readonly eventTime?: string | undefined
  /** Explicit table token overriding sourceReference table/logSourceId. */
  readonly table?: string | undefined
}

/** Collection-event idempotency key and its canonical hash. */
export interface CollectionEventIdempotency {
  /** Human-readable idempotency key in the collection_event format. */
  readonly idempotencyKey: string
  /** SHA-256 hash of the canonical preimage. */
  readonly idempotencyKeyHash: string
}

/** Envelope fields shared by all Event builders. */
export interface EventEnvelopeInput {
  /** Explicit event id; derived from the idempotency hash when omitted. */
  readonly eventId?: string | undefined
  /** Source identifier. */
  readonly sourceId: string
  /** Source type. */
  readonly sourceType: SourceType
  /** Subject type; must not be `tenant`. */
  readonly subjectType: string
  /** Subject identifier. */
  readonly subjectId: string
  /** Override event time; otherwise derived from the DTO. */
  readonly eventTime?: string | undefined
  /** Collection time; required unless the DTO carries collectedAt. */
  readonly collectedAt?: string | undefined
  /** Ingestion/persistence time. */
  readonly ingestedAt: string
  /** Lifecycle reference; defaults to `life-<eventId>`. */
  readonly lifecycleRef?: string | undefined
  /** Producer name. */
  readonly producer?: string | undefined
  /** Trace identifier. */
  readonly traceId?: string | null | undefined
  /** Correlation identifier. */
  readonly correlationId?: string | null | undefined
  /** Free-form tags. */
  readonly tags?: readonly string[] | undefined
  /** Initial event status; defaults to ACCEPTED. */
  readonly status?: EventStatus | undefined
  /** Reason for the initial status. */
  readonly statusReason?: string | null | undefined
  /** Explicit data quality; defaults to NORMAL. */
  readonly quality?: DataQuality | undefined
  /** Event id of the version this event supersedes. */
  readonly supersedesEventId?: string | null | undefined
  /** Audit reference; defaults to lifecycleRef. */
  readonly auditRef?: string | undefined
  /** Optional config snapshot identifier. */
  readonly configSnapshotId?: string | null | undefined
  /** PII level; defaults to NONE. */
  readonly piiLevel?: PiiLevel | undefined
  /** Explicit idempotency key; otherwise derived. */
  readonly idempotencyKey?: string | undefined
  /** Explicit idempotency key hash; otherwise derived. */
  readonly idempotencyKeyHash?: string | undefined
  /** Explicit source version; otherwise derived from the DTO. */
  readonly sourceVersion?: string | undefined
  /** Explicit primary-key values for idempotency derivation. */
  readonly primaryKey?: readonly string[] | undefined
  /** Explicit table token for idempotency derivation. */
  readonly idempotencyTable?: string | undefined
}

/** Input for standardizing a mapped MySQL-shaped source row. */
export interface MappedRowStandardizationInput {
  /** Source mapping manifest describing the row. */
  readonly mapping: SourceMappingManifest
  /** Source type of the row (for example MYSQL or MYSQL_LOG_TABLE). */
  readonly sourceType: SourceType
  /** Raw source row keyed by source column. */
  readonly row: Readonly<Record<string, unknown>>
  /** Collection time in UTC. */
  readonly collectedAt: string
  /** Ingestion time in UTC. */
  readonly ingestedAt: string
  /** Optional producer name. */
  readonly producer?: string | undefined
  /** Optional trace identifier. */
  readonly traceId?: string | null | undefined
  /** Optional correlation identifier. */
  readonly correlationId?: string | null | undefined
  /** Optional tags. */
  readonly tags?: readonly string[] | undefined
  /** Optional config snapshot identifier. */
  readonly configSnapshotId?: string | null | undefined
  /** Optional PII level; tokenized fields raise it to TOKENIZED. */
  readonly piiLevel?: PiiLevel | undefined
  /** Optional explicit event id. */
  readonly eventId?: string | undefined
  /** Optional explicit lifecycle reference. */
  readonly lifecycleRef?: string | undefined
  /** Optional explicit audit reference. */
  readonly auditRef?: string | undefined
}

/** Outcome of standardizing one raw event or metric sample. */
export type EventStandardizationResult =
  | { readonly outcome: 'EVENT'; readonly event: RiskMonitorEvent }
  | {
    readonly outcome: 'REJECTED'
    readonly reason: string
    readonly missingFields: readonly string[]
    readonly quality: DataQuality
  }
  | {
    readonly outcome: 'QUARANTINED'
    readonly reason: string
    readonly missingFields: readonly string[]
    readonly quality: DataQuality
  }

/** One metric sample parsed from an SSH or HTTP source. */
export interface SystemMetricSampleInput {
  /** Metric key matching a required metric of the component mapping. */
  readonly metricKey: string
  /** Raw value; missing or empty becomes null, never zero. */
  readonly value?: string | number | null | undefined
  /** Optional unit override. */
  readonly unit?: string | undefined
  /** Optional explicit sample window. */
  readonly window?: { readonly start: string; readonly end: string } | undefined
  /** Optional sample count. */
  readonly sampleCount?: number | undefined
}

/** Input for standardizing SSH/HTTP metric samples through a component mapping. */
export interface SystemMetricStandardizationInput {
  /** Component mapping manifest. */
  readonly mapping: ComponentMappingManifest
  /** Source identifier. */
  readonly sourceId: string
  /** Source type; defaults to the mapping collection mode. */
  readonly sourceType?: 'SSH' | 'HTTP' | undefined
  /** Parsed metric samples. */
  readonly samples: readonly SystemMetricSampleInput[]
  /** Collection time in UTC. */
  readonly collectedAt: string
  /** Ingestion time in UTC. */
  readonly ingestedAt: string
  /** Optional producer name. */
  readonly producer?: string | undefined
  /** Optional tags. */
  readonly tags?: readonly string[] | undefined
  /** Optional config snapshot identifier. */
  readonly configSnapshotId?: string | null | undefined
  /** Optional explicit audit reference. */
  readonly auditRef?: string | undefined
}

/** Mapping from an event type to its standalone DTO type. */
export interface EventDtoByType {
  /** Transaction event DTO. */
  TRANSACTION: TransactionEvent
  /** Login event DTO. */
  LOGIN: LoginEvent
  /** API access event DTO. */
  API_ACCESS: ApiAccessEvent
  /** System metric sample DTO. */
  SYSTEM_METRIC: SystemMetricSample
  /** Application log event DTO. */
  APPLICATION_LOG: ApplicationLogEvent
}

/** Any standalone event DTO. */
export type StandaloneEventDto = TransactionEvent | LoginEvent | ApiAccessEvent | SystemMetricSample | ApplicationLogEvent

const DURATION_PATTERN = /^([1-9]\d*)(s|m|h|d)$/u
const EXPLICIT_ZONE_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/u
const WALL_TIME_PATTERN = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/u

const PAYLOAD_FIELDS: Readonly<Record<SourceMappingManifest['eventType'], ReadonlySet<string>>> = {
  TRANSACTION: new Set(['transactionId', 'customerId', 'accountId', 'amount', 'currency', 'scale', 'transactionStatus', 'transactionType', 'transactionTime', 'refundOrReversalRef']),
  LOGIN: new Set(['subjectId', 'accountId', 'authResult', 'failureReason', 'sourceIp', 'deviceId', 'channel', 'applicationId', 'traceId']),
  API_ACCESS: new Set(['requestId', 'traceId', 'apiId', 'apiPath', 'httpMethod', 'apiCategory', 'requestStage', 'subjectId', 'accountId', 'sourceIp', 'deviceId', 'channel', 'authResult', 'responseStatus', 'businessResult', 'latencyMs', 'timeout']),
  APPLICATION_LOG: new Set(['applicationId', 'timestamp', 'level', 'logger', 'message', 'errorClass', 'traceId', 'correlationId']),
}

/** Compute a SHA-256 hex digest of UTF-8 text. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Convert an object to a plain string-keyed record without type casts. */
function toRecord(value: object): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value))
}

/** Format Zod issues into one message. */
function formatIssues(issues: readonly { readonly path: readonly PropertyKey[]; readonly message: string }[]): string {
  return issues.map(issue => `${issue.path.map(part => String(part)).join('.') || '$'}: ${issue.message}`).join('; ')
}

/** Extract issue paths as field names. */
function issueFields(issues: readonly { readonly path: readonly PropertyKey[] }[]): string[] {
  return issues.map(issue => issue.path.map(part => String(part)).join('.')).filter(path => path.length > 0)
}

/**
 * Parse a config duration token (`30s`, `5m`, `1h`, `7d`) into milliseconds.
 * @param duration - duration token validated by the config schema.
 * @returns duration in milliseconds.
 */
export function parseDurationMs(duration: string): number {
  const match = DURATION_PATTERN.exec(duration)
  if (match === null) {
    throw new RiskMonitorEventError(`Invalid duration: ${duration}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  const amount = Number(match[1])
  const unit = match[2]
  const multiplier = unit === 's' ? 1000 : unit === 'm' ? 60_000 : unit === 'h' ? 3_600_000 : 86_400_000
  return amount * multiplier
}

/** Compute the timezone offset in milliseconds at a UTC instant. */
function timezoneOffsetMs(timeZone: string, utcMs: number): number {
  let formatter: Intl.DateTimeFormat
  try {
    formatter = new Intl.DateTimeFormat('en-US', {
      timeZone,
      hourCycle: 'h23',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch (error) {
    throw new RiskMonitorEventError(`Invalid timezone: ${timeZone}`, 'RISK_MONITOR_EVENT_INVALID', { cause: error })
  }
  const values: Record<string, number> = {}
  for (const part of formatter.formatToParts(new Date(utcMs))) {
    if (part.type !== 'literal') values[part.type] = Number(part.value)
  }
  const asUtc = Date.UTC(
    values.year ?? 0,
    (values.month ?? 1) - 1,
    values.day ?? 1,
    values.hour ?? 0,
    values.minute ?? 0,
    values.second ?? 0,
  )
  return asUtc - utcMs
}

/**
 * Normalize a timestamp to a UTC ISO string. Timestamps with an explicit `Z` or
 * offset are converted directly; wall-clock timestamps without an offset are
 * interpreted in the supplied IANA timezone.
 * @param value - timestamp text to normalize.
 * @param timezone - IANA timezone used for wall-clock timestamps.
 * @returns UTC ISO timestamp.
 */
export function normalizeToUtc(value: string, timezone: string): string {
  const text = value.trim()
  if (text.length === 0) {
    throw new RiskMonitorEventError('Timestamp is empty', 'RISK_MONITOR_EVENT_INVALID')
  }
  if (EXPLICIT_ZONE_PATTERN.test(text)) {
    const parsed = new Date(text)
    if (Number.isNaN(parsed.getTime())) {
      throw new RiskMonitorEventError(`Invalid timestamp: ${value}`, 'RISK_MONITOR_EVENT_INVALID')
    }
    return parsed.toISOString()
  }
  const match = WALL_TIME_PATTERN.exec(text)
  if (match === null) {
    throw new RiskMonitorEventError(`Invalid timestamp: ${value}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  const year = Number(match[1])
  const month = Number(match[2])
  const day = Number(match[3])
  const hour = Number(match[4])
  const minute = Number(match[5])
  const second = match[6] === undefined ? 0 : Number(match[6])
  const millisecond = match[7] === undefined ? 0 : Number(match[7].padEnd(3, '0'))
  const localAsUtc = Date.UTC(year, month - 1, day, hour, minute, second, millisecond)
  const check = new Date(localAsUtc)
  if (
    check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day
    || check.getUTCHours() !== hour || check.getUTCMinutes() !== minute || check.getUTCSeconds() !== second
  ) {
    throw new RiskMonitorEventError(`Invalid timestamp: ${value}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  const offset = timezoneOffsetMs(timezone, localAsUtc)
  let utc = localAsUtc - offset
  const refined = timezoneOffsetMs(timezone, utc)
  if (refined !== offset) utc = localAsUtc - refined
  return new Date(utc).toISOString()
}

/**
 * Compute the half-open business window `[start, end)` containing an instant,
 * aligned to the local clock in the supplied timezone.
 * @param utcIso - instant in UTC.
 * @param timezone - IANA business timezone.
 * @param windowMs - window duration in milliseconds.
 * @returns window bounds as UTC ISO timestamps.
 */
export function businessWindowFor(utcIso: string, timezone: string, windowMs: number): { start: string; end: string } {
  if (!Number.isInteger(windowMs) || windowMs <= 0) {
    throw new RiskMonitorEventError('Window duration must be a positive integer', 'RISK_MONITOR_EVENT_INVALID')
  }
  const instant = Date.parse(utcIso)
  if (Number.isNaN(instant)) {
    throw new RiskMonitorEventError(`Invalid timestamp: ${utcIso}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  const offset = timezoneOffsetMs(timezone, instant)
  const local = instant + offset
  const flooredLocal = Math.floor(local / windowMs) * windowMs
  let start = flooredLocal - offset
  const refined = timezoneOffsetMs(timezone, start)
  if (refined !== offset) start = flooredLocal - refined
  return { start: new Date(start).toISOString(), end: new Date(start + windowMs).toISOString() }
}

/**
 * Test whether a timestamp lies in the half-open window `[start, end)`.
 * @param timestamp - instant to test.
 * @param window - window bounds; start is inclusive and end is exclusive.
 * @returns true when `start <= timestamp < end`.
 */
export function isWithinWindow(timestamp: string, window: { readonly start: string; readonly end: string }): boolean {
  const parsedWindow = windowSchema.safeParse(window)
  if (!parsedWindow.success) {
    throw new RiskMonitorEventError('Invalid window bounds', 'RISK_MONITOR_EVENT_INVALID')
  }
  const instant = Date.parse(timestamp)
  const start = Date.parse(window.start)
  const end = Date.parse(window.end)
  if (Number.isNaN(instant)) {
    throw new RiskMonitorEventError(`Invalid timestamp: ${timestamp}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  return instant >= start && instant < end
}

/**
 * Detect eventTime <= collectedAt <= ingestedAt ordering violations without
 * changing any timestamp value.
 * @param layering - timestamp triple to check.
 * @returns deviation flag and violated pairs.
 */
export function detectTimestampOrderDeviation(layering: TimestampLayering): TimestampOrderDeviation {
  const eventTime = Date.parse(layering.eventTime)
  const collectedAt = Date.parse(layering.collectedAt)
  const ingestedAt = Date.parse(layering.ingestedAt)
  if (Number.isNaN(eventTime) || Number.isNaN(collectedAt) || Number.isNaN(ingestedAt)) {
    throw new RiskMonitorEventError('Invalid timestamp in event layering', 'RISK_MONITOR_EVENT_INVALID')
  }
  const violations: TimestampOrderViolation[] = []
  if (eventTime > collectedAt) violations.push('EVENT_AFTER_COLLECTED')
  if (collectedAt > ingestedAt) violations.push('COLLECTED_AFTER_INGESTED')
  if (eventTime > ingestedAt) violations.push('EVENT_AFTER_INGESTED')
  return { deviated: violations.length > 0, violations }
}

/**
 * Build a canonical DataQuality record with all fields present.
 * @param input - quality status, counts, reasons, and sampling time.
 * @returns DataQuality with nullable fields explicitly null when absent.
 */
export function createDataQuality(input: DataQualityInput): DataQuality {
  return {
    status: input.status,
    completeness: input.completeness ?? null,
    freshness: input.freshness ?? null,
    parseErrorRate: input.parseErrorRate ?? 0,
    missingFields: [...(input.missingFields ?? [])],
    reasons: [...(input.reasons ?? [])],
    sampledAt: input.sampledAt,
  }
}

/**
 * Convert a finite number, bigint, or decimal string to a plain decimal string.
 * @param value - value to convert.
 * @returns decimal string without exponent, or null when not a decimal.
 */
export function numberToDecimalString(value: unknown): string | null {
  if (typeof value === 'bigint') return value.toString()
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return null
    if (Number.isInteger(value)) {
      if (Math.abs(value) < 1e21) return String(value)
      return BigInt(value).toString()
    }
    const plain = String(value)
    if (!/[eE]/u.test(plain)) return plain
    const fixed = value.toFixed(20).replace(/0+$/u, '').replace(/\.$/u, '')
    return fixed === '' || fixed === '-0' ? '0' : fixed
  }
  if (typeof value === 'string') {
    const trimmed = value.trim()
    return decimalStringSchema.safeParse(trimmed).success ? trimmed : null
  }
  return null
}

/**
 * Compute the collection-event idempotency key and hash from
 * source/table/primaryKey/sourceVersion.
 * @param input - idempotency components.
 * @returns idempotency key text and canonical hash.
 */
export function buildCollectionEventIdempotency(input: CollectionEventIdempotencyInput): CollectionEventIdempotency {
  const primaryKey = input.primaryKey ?? input.sourceReference.primaryKey ?? (input.subjectId !== undefined ? [input.subjectId] : undefined)
  if (primaryKey === undefined || primaryKey.length === 0) {
    throw new RiskMonitorEventError('Collection-event idempotency requires a primary key', 'RISK_MONITOR_EVENT_INVALID')
  }
  const table = input.table ?? input.sourceReference.table ?? input.sourceReference.logSourceId ?? 'event'
  const sourceVersion = input.sourceVersion.length > 0
    ? input.sourceVersion
    : input.sourceReference.sourceVersion ?? input.eventTime ?? ''
  if (sourceVersion.length === 0) {
    throw new RiskMonitorEventError('Collection-event idempotency requires a source version', 'RISK_MONITOR_EVENT_INVALID')
  }
  const firstPrimaryKey = primaryKey[0]
  const primaryKeyField: string | readonly string[] = primaryKey.length === 1 && firstPrimaryKey !== undefined
    ? firstPrimaryKey
    : primaryKey
  const idempotencyKeyHash = computeIdempotencyKeyHash('collection_event', {
    source: input.sourceId,
    table,
    primaryKey: primaryKeyField,
    sourceVersion,
  })
  const idempotencyKey = `collection_event:${input.sourceId}:${table}:${primaryKey.join(',')}:${sourceVersion}`
  return { idempotencyKey, idempotencyKeyHash }
}

/**
 * Derive a deterministic event id from an idempotency key hash.
 * @param idempotencyKeyHash - canonical idempotency hash.
 * @returns event identifier.
 */
export function deriveEventId(idempotencyKeyHash: string): string {
  return `evt-${idempotencyKeyHash.slice(0, 24)}`
}

/** Remove undefined entries so canonical JSON hashing never sees undefined. */
function stripUndefined(record: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const result: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(record)) {
    if (value !== undefined) result[key] = value
  }
  return result
}

/** Extract the payload fields of a standalone DTO. */
function payloadFromDto(eventType: EventType, dto: object): Record<string, unknown> {
  const record = stripUndefined(toRecord(dto))
  delete record.sourceReference
  if (eventType === 'LOGIN' || eventType === 'API_ACCESS') {
    delete record.eventTime
    delete record.collectedAt
  }
  return record
}

/** Derive the event time of a DTO when the envelope does not override it. */
function dtoEventTime(eventType: EventType, dto: object): string {
  const record = toRecord(dto)
  if (eventType === 'TRANSACTION') return String(record.transactionTime)
  if (eventType === 'APPLICATION_LOG') return String(record.timestamp)
  if (eventType === 'SYSTEM_METRIC') {
    const window = record.window
    if (typeof window === 'object' && window !== null) {
      const end = toRecord(window).end
      if (typeof end === 'string') return end
    }
    return ''
  }
  return String(record.eventTime)
}

/** Derive the subject identity from a validated DTO. */
function subjectFromDto(eventType: EventType, dto: object): { subjectType: string; subjectId: string } {
  const record = toRecord(dto)
  if (eventType === 'APPLICATION_LOG') {
    return { subjectType: 'APPLICATION', subjectId: String(record.applicationId) }
  }
  if (eventType === 'SYSTEM_METRIC') {
    return { subjectType: 'COMPONENT', subjectId: String(record.targetId) }
  }
  return { subjectType: 'ACCOUNT', subjectId: String(record.accountId) }
}

/** Parse a standalone DTO through the schema matching the event type. */
function parseStandaloneDto(eventType: EventType, dto: unknown):
  | { readonly ok: true; readonly data: StandaloneEventDto }
  | { readonly ok: false; readonly issues: readonly { readonly path: readonly PropertyKey[]; readonly message: string }[] } {
  if (eventType === 'TRANSACTION') {
    const parsed = transactionEventSchema.safeParse(dto)
    return parsed.success ? { ok: true, data: parsed.data } : { ok: false, issues: parsed.error.issues }
  }
  if (eventType === 'LOGIN') {
    const parsed = loginEventSchema.safeParse(dto)
    return parsed.success ? { ok: true, data: parsed.data } : { ok: false, issues: parsed.error.issues }
  }
  if (eventType === 'API_ACCESS') {
    const parsed = apiAccessEventSchema.safeParse(dto)
    return parsed.success ? { ok: true, data: parsed.data } : { ok: false, issues: parsed.error.issues }
  }
  if (eventType === 'SYSTEM_METRIC') {
    const parsed = systemMetricSampleSchema.safeParse(dto)
    return parsed.success ? { ok: true, data: parsed.data } : { ok: false, issues: parsed.error.issues }
  }
  const parsed = applicationLogEventSchema.safeParse(dto)
  return parsed.success ? { ok: true, data: parsed.data } : { ok: false, issues: parsed.error.issues }
}

/**
 * Build a validated Event from one of the five standalone DTOs.
 * @param eventType - event type matching the DTO.
 * @param dto - standalone DTO including sourceReference.
 * @param envelope - event identity, times, status, and quality fields.
 * @returns validated Event record.
 */
export function buildEventFromDto(eventType: EventType, dto: StandaloneEventDto, envelope: EventEnvelopeInput): RiskMonitorEvent {
  const parsed = parseStandaloneDto(eventType, dto)
  if (!parsed.ok) {
    throw new RiskMonitorEventError(`Invalid ${eventType} DTO: ${formatIssues(parsed.issues)}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  const validated = parsed.data
  const dtoRecord = toRecord(validated)
  const payload = payloadFromDto(eventType, validated)
  const payloadHash = sha256Hex(canonicalizeJson(payload))
  const eventTime = envelope.eventTime ?? dtoEventTime(eventType, validated)
  const dtoCollectedAt = typeof dtoRecord.collectedAt === 'string' ? dtoRecord.collectedAt : undefined
  const collectedAt = envelope.collectedAt ?? dtoCollectedAt
  if (collectedAt === undefined) {
    throw new RiskMonitorEventError('Event envelope requires collectedAt', 'RISK_MONITOR_EVENT_INVALID')
  }
  const sourceVersion = envelope.sourceVersion ?? validated.sourceReference.sourceVersion ?? eventTime
  const idempotency = envelope.idempotencyKey !== undefined && envelope.idempotencyKeyHash !== undefined
    ? { idempotencyKey: envelope.idempotencyKey, idempotencyKeyHash: envelope.idempotencyKeyHash }
    : buildCollectionEventIdempotency({
      sourceId: envelope.sourceId,
      sourceReference: validated.sourceReference,
      sourceVersion,
      primaryKey: envelope.primaryKey ?? validated.sourceReference.primaryKey,
      subjectId: envelope.subjectId,
      eventTime,
      table: envelope.idempotencyTable,
    })
  const eventId = envelope.eventId ?? deriveEventId(idempotency.idempotencyKeyHash)
  const lifecycleRef = envelope.lifecycleRef ?? `life-${eventId}`
  const quality = envelope.quality ?? createDataQuality({ status: 'NORMAL', completeness: 1, parseErrorRate: 0, sampledAt: envelope.ingestedAt })
  const deviation = detectTimestampOrderDeviation({ eventTime, collectedAt, ingestedAt: envelope.ingestedAt })
  const tags = [...(envelope.tags ?? [])]
  let finalQuality = quality
  if (deviation.deviated) {
    if (!tags.includes(EVENT_TIMESTAMP_DEVIATION_TAG)) tags.push(EVENT_TIMESTAMP_DEVIATION_TAG)
    if (!quality.reasons.includes(EVENT_TIMESTAMP_DEVIATION_TAG)) {
      finalQuality = createDataQuality({
        status: quality.status,
        completeness: quality.completeness,
        freshness: quality.freshness,
        parseErrorRate: quality.parseErrorRate,
        missingFields: quality.missingFields,
        reasons: [...quality.reasons, EVENT_TIMESTAMP_DEVIATION_TAG],
        sampledAt: quality.sampledAt,
      })
    }
  }
  const traceId = envelope.traceId !== undefined ? envelope.traceId : (typeof dtoRecord.traceId === 'string' ? dtoRecord.traceId : null)
  const correlationId = envelope.correlationId !== undefined ? envelope.correlationId : (typeof dtoRecord.correlationId === 'string' ? dtoRecord.correlationId : null)
  const base: Record<string, unknown> = {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: envelope.ingestedAt,
    updatedAt: envelope.ingestedAt,
    piiLevel: envelope.piiLevel ?? 'NONE',
    auditRef: envelope.auditRef ?? lifecycleRef,
    eventId,
    sourceId: envelope.sourceId,
    sourceType: envelope.sourceType,
    eventType,
    subjectType: envelope.subjectType,
    subjectId: envelope.subjectId,
    eventTime,
    collectedAt,
    ingestedAt: envelope.ingestedAt,
    producer: envelope.producer,
    traceId,
    correlationId,
    tags,
    payloadHash,
    sourceReference: validated.sourceReference,
    sourceVersion,
    idempotencyKey: idempotency.idempotencyKey,
    idempotencyKeyHash: idempotency.idempotencyKeyHash,
    quality: finalQuality,
    status: envelope.status ?? 'ACCEPTED',
    statusReason: envelope.statusReason ?? null,
    lifecycleRef,
    supersedesEventId: envelope.supersedesEventId ?? null,
    supersededByEventId: null,
    payload,
  }
  if (envelope.configSnapshotId !== undefined) base.configSnapshotId = envelope.configSnapshotId
  const parsedEvent = eventSchema.safeParse(stripUndefined(base))
  if (!parsedEvent.success) {
    throw new RiskMonitorEventError(`Invalid Event record: ${formatIssues(parsedEvent.error.issues)}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  return parsedEvent.data
}

/** Build a quality record for a standardization failure. */
function failureQuality(
  status: DataQuality['status'],
  sampledAt: string,
  missingFields: readonly string[],
  reasons: readonly string[],
  completeness: number,
  parseErrorRate: number,
): DataQuality {
  return createDataQuality({ status, sampledAt, missingFields, reasons, completeness, parseErrorRate })
}

/** Coerce a mapped value according to the mapping type. */
function coerceMappedValue(type: string, value: unknown, timezone: string): { ok: true; value: unknown } | { ok: false; reason: string } {
  if (type === 'string' || type === 'enum') return { ok: true, value: String(value).trim() }
  if (type === 'int') {
    const numeric = typeof value === 'number' ? value : Number(String(value).trim())
    if (!Number.isInteger(numeric)) return { ok: false, reason: 'INVALID_INT' }
    return { ok: true, value: numeric }
  }
  if (type === 'decimal') {
    const decimal = numberToDecimalString(value)
    if (decimal === null) return { ok: false, reason: 'INVALID_DECIMAL' }
    return { ok: true, value: decimal }
  }
  if (type === 'datetime') {
    try {
      return { ok: true, value: normalizeToUtc(String(value), timezone) }
    } catch (error) {
      if (error instanceof RiskMonitorEventError) return { ok: false, reason: 'INVALID_TIMESTAMP' }
      throw error
    }
  }
  if (type === 'boolean') {
    if (typeof value === 'boolean') return { ok: true, value }
    const text = String(value).trim().toLowerCase()
    if (text === 'true' || text === '1') return { ok: true, value: true }
    if (text === 'false' || text === '0') return { ok: true, value: false }
    return { ok: false, reason: 'INVALID_BOOLEAN' }
  }
  return { ok: true, value }
}

/**
 * Standardize one MySQL-shaped source row through a SourceMappingManifest.
 * Required-field and schema failures return REJECTED; parse/transform failures
 * return QUARANTINED; a row missing only optional fields yields a QUARANTINED
 * Event with PARTIAL quality; complete rows yield an ACCEPTED Event.
 * @param input - mapping, row, source type, and event times.
 * @returns EVENT, REJECTED, or QUARANTINED standardization result.
 */
export function standardizeMappedRow(input: MappedRowStandardizationInput): EventStandardizationResult {
  const { mapping, row, ingestedAt } = input
  const rawEventTime = row[mapping.eventTimeColumn]
  if (rawEventTime === undefined || rawEventTime === null || String(rawEventTime).trim() === '') {
    return {
      outcome: 'REJECTED',
      reason: `MISSING_EVENT_TIME:${mapping.eventTimeColumn}`,
      missingFields: [mapping.eventTimeColumn],
      quality: failureQuality('INVALID', ingestedAt, [mapping.eventTimeColumn], ['MISSING_EVENT_TIME'], 0, 0),
    }
  }
  let eventTime: string
  try {
    eventTime = normalizeToUtc(String(rawEventTime), mapping.timezone)
  } catch (error) {
    if (!(error instanceof RiskMonitorEventError)) throw error
    return {
      outcome: 'QUARANTINED',
      reason: `INVALID_EVENT_TIME:${mapping.eventTimeColumn}`,
      missingFields: [],
      quality: failureQuality('ERROR', ingestedAt, [], ['INVALID_EVENT_TIME'], 0, 1),
    }
  }
  const primaryKey: string[] = []
  const missingPrimaryKey: string[] = []
  for (const column of mapping.primaryKey) {
    const value = row[column]
    if (value === undefined || value === null || String(value).trim() === '') missingPrimaryKey.push(column)
    else primaryKey.push(String(value))
  }
  if (missingPrimaryKey.length > 0) {
    return {
      outcome: 'REJECTED',
      reason: `MISSING_PRIMARY_KEY:${missingPrimaryKey.join(',')}`,
      missingFields: missingPrimaryKey,
      quality: failureQuality('INVALID', ingestedAt, missingPrimaryKey, ['MISSING_PRIMARY_KEY'], 0, 0),
    }
  }
  const targetFields: Record<string, unknown> = {}
  const missingRequired: string[] = []
  const missingOptional: string[] = []
  const parseFailures: string[] = []
  let tokenized = false
  for (const fieldMapping of mapping.fieldMappings) {
    const raw = row[fieldMapping.sourceColumn]
    const missing = raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '')
    if (missing) {
      if (fieldMapping.required) missingRequired.push(fieldMapping.targetField)
      else missingOptional.push(fieldMapping.targetField)
      continue
    }
    const transform = fieldMapping.transform
    let transformed: unknown = raw
    if (transform === 'statusMapping') {
      const mapped = mapping.statusMapping.find(entry => entry.sourceValue === String(raw))
      if (mapped === undefined) {
        parseFailures.push(`UNMAPPED_STATUS_VALUE:${fieldMapping.sourceColumn}`)
        continue
      }
      transformed = mapped.normalizedValue
    } else if (transform === 'toDecimalString') {
      const decimal = numberToDecimalString(raw)
      if (decimal === null) {
        parseFailures.push(`INVALID_DECIMAL:${fieldMapping.sourceColumn}`)
        continue
      }
      transformed = decimal
    } else if (transform === 'toUtcIso') {
      try {
        transformed = normalizeToUtc(String(raw), mapping.timezone)
      } catch (error) {
        if (!(error instanceof RiskMonitorEventError)) throw error
        parseFailures.push(`INVALID_TIMESTAMP:${fieldMapping.sourceColumn}`)
        continue
      }
    } else if (transform === 'tokenize') {
      transformed = `tok_${sha256Hex(`${mapping.sourceId}:${fieldMapping.targetField}:${String(raw)}`)}`
      tokenized = true
    } else if (transform === 'trim') {
      transformed = String(raw).trim()
    } else if (transform !== 'none') {
      parseFailures.push(`UNSUPPORTED_TRANSFORM:${transform}`)
      continue
    }
    const coerced = coerceMappedValue(fieldMapping.type, transformed, mapping.timezone)
    if (!coerced.ok) {
      parseFailures.push(`${coerced.reason}:${fieldMapping.sourceColumn}`)
      continue
    }
    targetFields[fieldMapping.targetField] = coerced.value
  }
  const totalFields = mapping.fieldMappings.length
  if (missingRequired.length > 0) {
    return {
      outcome: 'REJECTED',
      reason: `MISSING_REQUIRED_FIELD:${missingRequired.join(',')}`,
      missingFields: missingRequired,
      quality: failureQuality('INVALID', ingestedAt, missingRequired, ['MISSING_REQUIRED_FIELD'], (totalFields - missingRequired.length - missingOptional.length) / totalFields, 0),
    }
  }
  if (parseFailures.length > 0) {
    return {
      outcome: 'QUARANTINED',
      reason: `PARSE_FAILED:${parseFailures.join('; ')}`,
      missingFields: missingOptional,
      quality: failureQuality('ERROR', ingestedAt, missingOptional, parseFailures, (totalFields - missingOptional.length - parseFailures.length) / totalFields, parseFailures.length / totalFields),
    }
  }
  const eventType = mapping.eventType
  const payload: Record<string, unknown> = {}
  const allowed = PAYLOAD_FIELDS[eventType]
  for (const [key, value] of Object.entries(targetFields)) {
    if (allowed.has(key)) payload[key] = value
  }
  if (eventType === 'TRANSACTION' && payload.transactionTime === undefined) payload.transactionTime = eventTime
  if (eventType === 'APPLICATION_LOG' && payload.timestamp === undefined) payload.timestamp = eventTime
  const sourceVersionColumn = mapping.sourceVersionColumn
  const rawSourceVersion = sourceVersionColumn !== null && sourceVersionColumn !== undefined ? row[sourceVersionColumn] : undefined
  const updatedAtColumn = row.updated_at
  const sourceVersion = rawSourceVersion !== undefined && rawSourceVersion !== null && String(rawSourceVersion).trim() !== ''
    ? String(rawSourceVersion)
    : updatedAtColumn !== undefined && updatedAtColumn !== null && String(updatedAtColumn).trim() !== ''
      ? String(updatedAtColumn)
      : `${primaryKey.join('|')}@${eventTime}`
  const sourceReference: SourceReference = { table: mapping.table, primaryKey, sourceVersion }
  const dto = eventType === 'LOGIN' || eventType === 'API_ACCESS'
    ? { ...payload, eventTime, collectedAt: input.collectedAt, sourceReference }
    : { ...payload, sourceReference }
  const parsedDto = parseStandaloneDto(eventType, dto)
  if (!parsedDto.ok) {
    const missingFields = issueFields(parsedDto.issues)
    return {
      outcome: 'REJECTED',
      reason: `EVENT_SCHEMA_INVALID:${formatIssues(parsedDto.issues)}`,
      missingFields,
      quality: failureQuality('INVALID', ingestedAt, missingFields, ['EVENT_SCHEMA_INVALID'], (totalFields - missingOptional.length) / totalFields, 0),
    }
  }
  const quality = createDataQuality({
    status: missingOptional.length > 0 ? 'PARTIAL' : 'NORMAL',
    completeness: (totalFields - missingOptional.length) / totalFields,
    parseErrorRate: 0,
    missingFields: missingOptional,
    reasons: missingOptional.length > 0 ? ['OPTIONAL_FIELD_MISSING'] : [],
    sampledAt: ingestedAt,
  })
  const subject = subjectFromDto(eventType, parsedDto.data)
  const event = buildEventFromDto(eventType, parsedDto.data, {
    eventId: input.eventId,
    sourceId: mapping.sourceId,
    sourceType: input.sourceType,
    subjectType: subject.subjectType,
    subjectId: subject.subjectId,
    eventTime,
    collectedAt: input.collectedAt,
    ingestedAt,
    producer: input.producer,
    traceId: input.traceId,
    correlationId: input.correlationId,
    tags: input.tags,
    status: missingOptional.length > 0 ? 'QUARANTINED' : 'ACCEPTED',
    statusReason: missingOptional.length > 0 ? 'OPTIONAL_FIELD_MISSING' : null,
    quality,
    auditRef: input.auditRef,
    configSnapshotId: input.configSnapshotId,
    piiLevel: tokenized ? 'TOKENIZED' : input.piiLevel,
    sourceVersion,
    primaryKey,
    lifecycleRef: input.lifecycleRef,
  })
  return { outcome: 'EVENT', event }
}

/**
 * Standardize SSH/HTTP metric samples through a ComponentMappingManifest. One
 * result is produced per required metric. A missing sample or value yields a
 * null-valued sample with PARTIAL quality and is never coerced to zero; an
 * unparseable value yields a QUARANTINED result.
 * @param input - mapping, source, samples, and event times.
 * @returns one standardization result per required metric.
 */
export function standardizeSystemMetrics(input: SystemMetricStandardizationInput): EventStandardizationResult[] {
  const { mapping, ingestedAt } = input
  const sourceType = input.sourceType ?? mapping.collectionMode
  if (sourceType !== mapping.collectionMode) {
    throw new RiskMonitorEventError(
      `Source type ${sourceType} does not match component mapping collection mode ${mapping.collectionMode}`,
      'RISK_MONITOR_EVENT_INVALID',
    )
  }
  const collectedAtMs = Date.parse(input.collectedAt)
  if (Number.isNaN(collectedAtMs)) {
    throw new RiskMonitorEventError(`Invalid timestamp: ${input.collectedAt}`, 'RISK_MONITOR_EVENT_INVALID')
  }
  const sampleMap = new Map<string, SystemMetricSampleInput>()
  for (const sample of input.samples) sampleMap.set(sample.metricKey, sample)
  const results: EventStandardizationResult[] = []
  const requiredMetrics = mapping.requiredMetrics
  const missingCount = requiredMetrics.filter((metric) => {
    const sample = sampleMap.get(metric.metricKey)
    return sample === undefined || sample.value === undefined || sample.value === null || (typeof sample.value === 'string' && sample.value.trim() === '')
  }).length
  const sourceVersion = `${mapping.version}:${mapping.parserId}@${mapping.parserVersion}`
  for (const metric of requiredMetrics) {
    const sample = sampleMap.get(metric.metricKey)
    const rawValue = sample?.value
    const valueMissing = sample === undefined || rawValue === undefined || rawValue === null || (typeof rawValue === 'string' && rawValue.trim() === '')
    let value: string | null = null
    let parseFailure: string | null = null
    if (!valueMissing) {
      value = numberToDecimalString(rawValue)
      if (value === null) {
        parseFailure = `INVALID_METRIC_VALUE:${metric.metricKey}`
      }
    }
    const window = sample?.window ?? {
      start: new Date(collectedAtMs - parseDurationMs(metric.window)).toISOString(),
      end: input.collectedAt,
    }
    if (!windowSchema.safeParse(window).success) {
      results.push({
        outcome: 'QUARANTINED',
        reason: `INVALID_METRIC_WINDOW:${metric.metricKey}`,
        missingFields: [],
        quality: failureQuality('INVALID', ingestedAt, [], ['INVALID_METRIC_WINDOW'], 0, 0),
      })
      continue
    }
    const missingFields = valueMissing ? [metric.metricKey] : []
    const reasons = valueMissing ? ['METRIC_MISSING'] : parseFailure !== null ? [parseFailure] : []
    const qualityStatus: DataQuality['status'] = parseFailure !== null ? 'INVALID' : valueMissing ? 'PARTIAL' : 'NORMAL'
    const quality = createDataQuality({
      status: qualityStatus,
      completeness: (requiredMetrics.length - missingCount) / requiredMetrics.length,
      parseErrorRate: parseFailure !== null ? 1 / requiredMetrics.length : 0,
      missingFields,
      reasons,
      sampledAt: ingestedAt,
    })
    const unit = sample?.unit ?? metric.unit
    const primaryKey = [mapping.targetId, metric.metricKey, window.start, window.end]
    const sourceReferenceId = typeof mapping.sourceReference === 'string'
      ? mapping.sourceReference
      : `${mapping.sourceReference.type}:${mapping.sourceReference.id}`
    const sourceReference: SourceReference = {
      logSourceId: sourceReferenceId,
      primaryKey,
      sourceVersion: mapping.version,
    }
    const dto: SystemMetricSample = {
      component: mapping.component,
      targetId: mapping.targetId,
      metricKey: metric.metricKey,
      value,
      unit,
      window,
      ...(sample?.sampleCount !== undefined ? { sampleCount: sample.sampleCount } : {}),
      dataQuality: quality,
      sourceReference,
    }
    const parsedDto = systemMetricSampleSchema.safeParse(dto)
    if (!parsedDto.success) {
      results.push({
        outcome: 'QUARANTINED',
        reason: `EVENT_SCHEMA_INVALID:${formatIssues(parsedDto.error.issues)}`,
        missingFields: issueFields(parsedDto.error.issues),
        quality: failureQuality('INVALID', ingestedAt, missingFields, ['EVENT_SCHEMA_INVALID'], 0, 0),
      })
      continue
    }
    const event = buildEventFromDto('SYSTEM_METRIC', parsedDto.data, {
      sourceId: input.sourceId,
      sourceType,
      subjectType: 'COMPONENT',
      subjectId: mapping.targetId,
      eventTime: window.end,
      collectedAt: input.collectedAt,
      ingestedAt,
      producer: input.producer,
      tags: input.tags,
      status: parseFailure !== null ? 'QUARANTINED' : 'ACCEPTED',
      statusReason: parseFailure,
      quality,
      auditRef: input.auditRef,
      configSnapshotId: input.configSnapshotId,
      sourceVersion,
      primaryKey,
      idempotencyTable: `metric:${mapping.component}`,
    })
    results.push({ outcome: 'EVENT', event })
  }
  return results
}

/**
 * Compute the initial Event status for a new event through the NEW transition table.
 * @param event - ACCEPT, DEDUPLICATE, REJECT, or QUARANTINE.
 * @returns resulting Event status.
 */
export function initialEventStatus(event: EventTransitionEvent): EventStatus {
  const row = NEW_EVENT_TRANSITIONS.find(candidate => candidate.event === event)
  if (row === undefined) {
    throw new RiskMonitorEventError(`Transition NEW --${event}--> is not allowed`, 'RISK_MONITOR_EVENT_TRANSITION')
  }
  return row.to
}

/**
 * Apply one Event status transition through the frozen EVENT_TRANSITIONS table.
 * @param from - current Event status.
 * @param event - requested Event transition event.
 * @returns transition result with resulting status or ILLEGAL_TRANSITION.
 */
export function transitionEventStatus(from: EventStatus, event: EventTransitionEvent): TransitionResult<EventStatus> {
  return applyTransition(EVENT_TRANSITIONS, from, event)
}

/**
 * Apply a sequence of lifecycle events to an EventLifecycle record using the
 * frozen EVENT_LIFECYCLE_TRANSITIONS table. Terminal statuses set finishedAt.
 * @param lifecycle - lifecycle record to advance.
 * @param events - lifecycle events to apply in order.
 * @param at - UTC ISO timestamp for the step.
 * @param options - optional reason, error payload, and attempt override.
 * @returns advanced lifecycle record.
 */
export function applyEventLifecycleEvents(
  lifecycle: EventLifecycle,
  events: readonly EventLifecycleEvent[],
  at: string,
  options: { readonly reason?: string | null; readonly lastError?: Record<string, unknown> | null; readonly attempt?: number } = {},
): EventLifecycle {
  let status: EventLifecycleStatus = lifecycle.status
  let next = lifecycle
  for (const event of events) {
    const result = applyTransition(EVENT_LIFECYCLE_TRANSITIONS, status, event)
    if (!result.ok) {
      throw new RiskMonitorEventError(result.message, 'RISK_MONITOR_EVENT_TRANSITION')
    }
    status = result.to
    const terminal = status === 'STORED' || status === 'DROPPED' || status === 'FAILED'
    next = {
      ...next,
      status,
      reason: options.reason !== undefined ? options.reason : next.reason,
      lastError: options.lastError !== undefined ? options.lastError : next.lastError,
      attempt: options.attempt ?? next.attempt,
      updatedAt: at,
      finishedAt: terminal ? at : null,
    }
  }
  return next
}

/** Result of assessing whether an event is late against a threshold. */
export interface LateDataAssessment {
  /** True when ingestedAt is later than eventTime by more than zero milliseconds. */
  readonly late: boolean
  /** Positive ingestion lateness in milliseconds, or 0 for on-time events. */
  readonly latenessMs: number
  /** Recalculation decision: ON_TIME, RECALCULATE (within threshold), or DROP. */
  readonly decision: 'ON_TIME' | 'RECALCULATE' | 'DROP'
}

/**
 * Assess ingestion lateness against a late-data threshold. Lateness is
 * `ingestedAt - eventTime`; values above the threshold are dropped and alerted,
 * positive values within the threshold trigger recalculation.
 * @param input - eventTime, ingestedAt, and threshold in milliseconds.
 * @returns lateness, decision, and boolean late flag.
 */
export function assessLateData(input: {
  readonly eventTime: string
  readonly ingestedAt: string
  readonly thresholdMs: number
}): LateDataAssessment {
  if (!Number.isFinite(input.thresholdMs) || input.thresholdMs < 0) {
    throw new RiskMonitorEventError('Late-data threshold must be non-negative', 'RISK_MONITOR_EVENT_INVALID')
  }
  const eventTime = Date.parse(input.eventTime)
  const ingestedAt = Date.parse(input.ingestedAt)
  if (Number.isNaN(eventTime) || Number.isNaN(ingestedAt)) {
    throw new RiskMonitorEventError('Invalid timestamp in late-data assessment', 'RISK_MONITOR_EVENT_INVALID')
  }
  const latenessMs = ingestedAt - eventTime
  if (latenessMs <= 0) return { late: false, latenessMs: 0, decision: 'ON_TIME' }
  if (latenessMs > input.thresholdMs) return { late: true, latenessMs, decision: 'DROP' }
  return { late: true, latenessMs, decision: 'RECALCULATE' }
}
