import { describe, expect, it } from 'vitest'
import {
  apiAccessEventSchema,
  applicationLogEventSchema,
  collectionStatusSchema,
  computeIdempotencyKeyHash,
  eventSchema,
  loginEventSchema,
  systemMetricSampleSchema,
  transactionEventSchema,
  type ApiAccessEvent,
  type ApplicationLogEvent,
  type ComponentMappingManifest,
  type LoginEvent,
  type RiskMonitorEvent,
  type SourceMappingManifest,
  type SystemMetricSample,
  type TransactionEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  EVENT_LATE_DATA_RECALCULATION_TAG,
  EVENT_TIMESTAMP_DEVIATION_TAG,
  RiskMonitorEventError,
  applyEventLifecycleEvents,
  assessLateData,
  buildCollectionEventIdempotency,
  buildEventFromDto,
  businessWindowFor,
  createDataQuality,
  createEventLifecycle,
  detectTimestampOrderDeviation,
  initialEventStatus,
  isWithinWindow,
  normalizeToUtc,
  standardizeMappedRow,
  standardizeSystemMetrics,
  transitionEventStatus,
  type EventEnvelopeInput,
  type EventStandardizationResult,
} from '@deepseek-ai/dsh-risk-monitor-application'

const TX_TIME = '2026-01-01T00:00:00Z'
const COLLECTED = '2026-01-01T00:00:05Z'
const INGESTED = '2026-01-01T00:00:06Z'

const transactionDto: TransactionEvent = {
  transactionId: 'tx-1',
  customerId: 'cust-1',
  accountId: 'acct-1',
  amount: '100.50',
  currency: 'CNY',
  scale: 2,
  transactionStatus: 'SUCCESS',
  transactionType: 'DEBIT',
  transactionTime: TX_TIME,
  refundOrReversalRef: null,
  sourceReference: { table: 'transactions', primaryKey: ['tx-1'], sourceVersion: 'v1' },
}

const loginDto: LoginEvent = {
  subjectId: 'subj-1',
  accountId: 'acct-1',
  authResult: 'SUCCESS',
  failureReason: null,
  sourceIp: '10.0.0.1',
  deviceId: null,
  channel: 'WEB',
  applicationId: 'app-1',
  traceId: null,
  eventTime: TX_TIME,
  collectedAt: COLLECTED,
  sourceReference: { table: 'logins', primaryKey: ['login-1'], sourceVersion: 'v1' },
}

const apiDto: ApiAccessEvent = {
  requestId: 'req-1',
  traceId: null,
  apiId: 'api-1',
  apiPath: '/transfer',
  httpMethod: 'POST',
  apiCategory: 'TRANSFER',
  requestStage: 'BUSINESS_COMPLETED',
  subjectId: 'subj-1',
  accountId: 'acct-1',
  sourceIp: '10.0.0.1',
  deviceId: null,
  channel: null,
  authResult: 'SUCCESS',
  responseStatus: 200,
  businessResult: 'SUCCESS',
  latencyMs: 42,
  timeout: false,
  eventTime: TX_TIME,
  collectedAt: COLLECTED,
  sourceReference: { table: 'api_access', primaryKey: ['req-1'], sourceVersion: 'v1' },
}

const metricDto: SystemMetricSample = {
  component: 'JAVA',
  targetId: 'target-app-1',
  metricKey: 'CPU',
  value: '42.5',
  unit: 'percent',
  window: { start: '2026-01-01T00:00:00Z', end: '2026-01-01T00:05:00Z' },
  sampleCount: 5,
  dataQuality: createDataQuality({ status: 'NORMAL', completeness: 1, parseErrorRate: 0, sampledAt: INGESTED }),
  sourceReference: { logSourceId: 'ssh://app-1/java', primaryKey: ['target-app-1', 'CPU'], sourceVersion: '1' },
}

const appLogDto: ApplicationLogEvent = {
  applicationId: 'app-1',
  timestamp: TX_TIME,
  level: 'ERROR',
  logger: 'com.example.Service',
  message: 'failed',
  errorClass: 'java.lang.IllegalStateException',
  traceId: null,
  correlationId: null,
  sourceReference: { table: 'application_logs', primaryKey: ['log-1'], sourceVersion: 'v1' },
}

function envelope(overrides: Partial<EventEnvelopeInput> = {}): EventEnvelopeInput {
  return {
    sourceId: 'src-1',
    sourceType: 'MYSQL',
    subjectType: 'ACCOUNT',
    subjectId: 'acct-1',
    collectedAt: COLLECTED,
    ingestedAt: INGESTED,
    ...overrides,
  }
}

function eventFrom(result: EventStandardizationResult): RiskMonitorEvent {
  if (result.outcome !== 'EVENT') throw new Error(`expected EVENT, got ${result.outcome}: ${result.reason}`)
  return result.event
}

function isEventOfType<T extends RiskMonitorEvent['eventType']>(
  event: RiskMonitorEvent,
  eventType: T,
): event is Extract<RiskMonitorEvent, { eventType: T }> {
  return event.eventType === eventType
}

function transactionMapping(extra: Partial<SourceMappingManifest> = {}): SourceMappingManifest {
  return {
    mappingId: 'map-tx',
    version: '1',
    sourceId: 'src-mysql-tx',
    eventType: 'TRANSACTION',
    table: 'transactions',
    primaryKey: ['transaction_id'],
    eventTimeColumn: 'created_at',
    eventTimeFormat: 'UTC timestamp',
    sourceVersionColumn: 'updated_at',
    watermark: { type: 'TIMESTAMP', column: 'updated_at', initialValue: TX_TIME, overlapMs: 60_000 },
    deleteSemantics: 'NONE',
    statusMapping: [
      { sourceValue: 'SUCCESS', normalizedValue: 'SUCCESS' },
      { sourceValue: 'FAILED', normalizedValue: 'FAILED' },
    ],
    fieldMappings: [
      { sourceColumn: 'transaction_id', targetField: 'transactionId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
      { sourceColumn: 'customer_id', targetField: 'customerId', type: 'string', transform: 'tokenize', required: true, piiClass: 'CUSTOMER_ID' },
      { sourceColumn: 'account_id', targetField: 'accountId', type: 'string', transform: 'tokenize', required: true, piiClass: 'CUSTOMER_ID' },
      { sourceColumn: 'amount', targetField: 'amount', type: 'decimal', transform: 'toDecimalString', required: true, piiClass: 'NONE' },
      { sourceColumn: 'currency', targetField: 'currency', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
      { sourceColumn: 'scale', targetField: 'scale', type: 'int', transform: 'none', required: true, piiClass: 'NONE' },
      { sourceColumn: 'status', targetField: 'transactionStatus', type: 'string', transform: 'statusMapping', required: true, piiClass: 'NONE' },
      { sourceColumn: 'type', targetField: 'transactionType', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
      { sourceColumn: 'created_at', targetField: 'transactionTime', type: 'datetime', transform: 'toUtcIso', required: true, piiClass: 'NONE' },
    ],
    piiFields: [],
    schemaDrift: { mode: 'FAIL', maxUnknownColumns: 0 },
    timezone: 'UTC',
    configSnapshotId: null,
    ...extra,
  }
}

const transactionRow: Record<string, unknown> = {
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
}

function componentMapping(overrides: Partial<ComponentMappingManifest> = {}): ComponentMappingManifest {
  return {
    mappingId: 'cm-java',
    version: '1',
    component: 'JAVA',
    targetId: 'target-app-1',
    collectionMode: 'SSH',
    endpointRef: 'endpoint-ref/ssh-app-1',
    credentialRef: 'credential-ref/ssh-ro',
    commandTemplateId: 'tpl-java-metrics',
    httpTemplateId: null,
    parserId: 'parser-java',
    parserVersion: '1',
    requiredMetrics: [
      { metricKey: 'CPU', unit: 'percent', aggregation: 'AVG', window: '1m', required: true },
      { metricKey: 'Heap', unit: 'bytes', aggregation: 'AVG', window: '1m', required: true },
    ],
    failureMapping: { TIMEOUT: 'QUERY_TIMEOUT' },
    sampleInterval: '60s',
    timeoutMs: 5000,
    maxBytes: 65536,
    sourceReference: 'ssh://app-1/java',
    configSnapshotId: null,
    ...overrides,
  }
}

describe('event time helpers', () => {
  it('normalizes wall-clock and offset timestamps to UTC using the business timezone', () => {
    expect(normalizeToUtc('2026-01-01 08:00:00', 'Asia/Shanghai')).toBe('2026-01-01T00:00:00.000Z')
    expect(normalizeToUtc('2026-01-01 00:00:00', 'UTC')).toBe('2026-01-01T00:00:00.000Z')
    expect(normalizeToUtc('2026-01-01T08:00:00+08:00', 'UTC')).toBe('2026-01-01T00:00:00.000Z')
    expect(normalizeToUtc('2026-01-01T00:00:00Z', 'Asia/Shanghai')).toBe('2026-01-01T00:00:00.000Z')
    expect(() => normalizeToUtc('2026-01-01 08:00:00', 'Not/AZone')).toThrow(RiskMonitorEventError)
  })

  it('uses half-open business windows and inclusive start / exclusive end membership', () => {
    const window = businessWindowFor('2026-01-01T00:03:00Z', 'Asia/Shanghai', 5 * 60_000)
    expect(window).toEqual({ start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T00:05:00.000Z' })
    expect(isWithinWindow('2026-01-01T00:00:00Z', window)).toBe(true)
    expect(isWithinWindow('2026-01-01T00:04:59.999Z', window)).toBe(true)
    expect(isWithinWindow('2026-01-01T00:05:00Z', window)).toBe(false)
    expect(isWithinWindow('2025-12-31T23:59:59Z', window)).toBe(false)
  })

  it('detects timestamp ordering deviation and marks events without rewriting timestamps', () => {
    expect(detectTimestampOrderDeviation({
      eventTime: TX_TIME,
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    })).toEqual({ deviated: false, violations: [] })
    const deviation = detectTimestampOrderDeviation({ eventTime: '2026-01-01T00:00:10Z', collectedAt: COLLECTED, ingestedAt: INGESTED })
    expect(deviation.deviated).toBe(true)
    expect(deviation.violations).toEqual(['EVENT_AFTER_COLLECTED', 'EVENT_AFTER_INGESTED'])
    const event = buildEventFromDto('TRANSACTION', transactionDto, envelope({
      eventTime: '2026-01-01T00:00:10Z',
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }))
    expect(event.eventTime).toBe('2026-01-01T00:00:10Z')
    expect(event.collectedAt).toBe(COLLECTED)
    expect(event.ingestedAt).toBe(INGESTED)
    expect(event.tags).toContain(EVENT_TIMESTAMP_DEVIATION_TAG)
    expect(event.quality.reasons).toContain(EVENT_TIMESTAMP_DEVIATION_TAG)
  })
})

describe('five DTO standardization', () => {
  it('builds validated events from all five standalone DTOs', () => {
    const transaction = buildEventFromDto('TRANSACTION', transactionDto, envelope())
    const login = buildEventFromDto('LOGIN', loginDto, envelope())
    const api = buildEventFromDto('API_ACCESS', apiDto, envelope())
    const metric = buildEventFromDto('SYSTEM_METRIC', metricDto, envelope({ subjectType: 'COMPONENT', subjectId: 'target-app-1', sourceType: 'SSH' }))
    const appLog = buildEventFromDto('APPLICATION_LOG', appLogDto, envelope({ subjectType: 'APPLICATION', subjectId: 'app-1' }))
    for (const [eventType, event] of [
      ['TRANSACTION', transaction],
      ['LOGIN', login],
      ['API_ACCESS', api],
      ['SYSTEM_METRIC', metric],
      ['APPLICATION_LOG', appLog],
    ] as const) {
      expect(event.eventType).toBe(eventType)
      expect(eventSchema.parse(event)).toEqual(event)
      expect(event.payloadHash).toMatch(/^[0-9a-f]{64}$/u)
      expect(event.idempotencyKeyHash).toMatch(/^[0-9a-f]{64}$/u)
      expect(event.status).toBe('ACCEPTED')
      expect(event.quality.status).toBe('NORMAL')
    }
    expect('sourceReference' in transaction.payload).toBe(false)
    expect('eventTime' in login.payload).toBe(false)
    expect('collectedAt' in login.payload).toBe(false)
    expect('eventTime' in api.payload).toBe(false)
    if (!isEventOfType(metric, 'SYSTEM_METRIC')) throw new Error('expected SYSTEM_METRIC event')
    expect(metric.payload.value).toBe('42.5')
    expect(metric.eventTime).toBe('2026-01-01T00:05:00Z')
    expect(appLog.subjectType).toBe('APPLICATION')
  })

  it('rejects DTOs with invalid enum values or missing required fields', () => {
    expect(transactionEventSchema.safeParse({ ...transactionDto, transactionStatus: 'COMPLETED' }).success).toBe(false)
    const missing: Record<string, unknown> = { ...transactionDto }
    delete missing.transactionId
    expect(transactionEventSchema.safeParse(missing).success).toBe(false)
    expect(loginEventSchema.safeParse({ ...loginDto, authResult: 'NOT_A_RESULT' }).success).toBe(false)
    expect(apiAccessEventSchema.safeParse({ ...apiDto, responseStatus: 99 }).success).toBe(false)
    expect(systemMetricSampleSchema.safeParse({ ...metricDto, value: 'NaN' }).success).toBe(false)
    expect(applicationLogEventSchema.safeParse({ ...appLogDto, level: 'VERBOSE' }).success).toBe(false)
  })
})

describe('collection-event idempotency', () => {
  it('computes the source/table/primaryKey/sourceVersion key and hash', () => {
    const key = buildCollectionEventIdempotency({
      sourceId: 'src-mysql-tx',
      sourceReference: { table: 'transactions', primaryKey: ['tx-1'], sourceVersion: 'v1' },
      sourceVersion: 'v1',
    })
    expect(key.idempotencyKey).toBe('collection_event:src-mysql-tx:transactions:tx-1:v1')
    expect(key.idempotencyKeyHash).toBe(computeIdempotencyKeyHash('collection_event', {
      source: 'src-mysql-tx',
      table: 'transactions',
      primaryKey: 'tx-1',
      sourceVersion: 'v1',
    }))
    const nextVersion = buildCollectionEventIdempotency({
      sourceId: 'src-mysql-tx',
      sourceReference: { table: 'transactions', primaryKey: ['tx-1'], sourceVersion: 'v2' },
      sourceVersion: 'v2',
    })
    expect(nextVersion.idempotencyKey).not.toBe(key.idempotencyKey)
    expect(nextVersion.idempotencyKeyHash).not.toBe(key.idempotencyKeyHash)
  })
})

describe('event and lifecycle state transitions', () => {
  it('maps NEW events to initial statuses and applies legal status transitions', () => {
    expect(initialEventStatus('ACCEPT')).toBe('ACCEPTED')
    expect(initialEventStatus('DEDUPLICATE')).toBe('DUPLICATE')
    expect(initialEventStatus('REJECT')).toBe('REJECTED')
    expect(initialEventStatus('QUARANTINE')).toBe('QUARANTINED')
    expect(transitionEventStatus('ACCEPTED', 'SUPERSEDE')).toMatchObject({ ok: true, to: 'SUPERSEDED' })
    expect(transitionEventStatus('QUARANTINED', 'ACCEPT')).toMatchObject({ ok: true, to: 'ACCEPTED' })
    expect(transitionEventStatus('QUARANTINED', 'REJECT')).toMatchObject({ ok: true, to: 'REJECTED' })
    const illegal = transitionEventStatus('ACCEPTED', 'ACCEPT')
    expect(illegal).toMatchObject({ ok: false, code: 'ILLEGAL_TRANSITION' })
    expect(transitionEventStatus('DUPLICATE', 'ACCEPT')).toMatchObject({ ok: false, code: 'ILLEGAL_TRANSITION' })
  })

  it('advances lifecycle records through RECEIVED to STORED, FAILED, and retry', () => {
    const event = buildEventFromDto('TRANSACTION', transactionDto, envelope())
    const initial = createEventLifecycle(event, { startedAt: COLLECTED })
    expect(initial.status).toBe('RECEIVED')
    expect(initial.attempt).toBe(1)
    const stored = applyEventLifecycleEvents(initial, ['PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'STORED'], INGESTED)
    expect(stored.status).toBe('STORED')
    expect(stored.finishedAt).toBe(INGESTED)
    const failed = applyEventLifecycleEvents(initial, ['PARSED', 'VALIDATED', 'FAIL'], INGESTED, { reason: 'INVALID' })
    expect(failed.status).toBe('FAILED')
    expect(failed.reason).toBe('INVALID')
    const retried = applyEventLifecycleEvents(failed, ['RETRY'], INGESTED, { attempt: 2 })
    expect(retried.status).toBe('RECEIVED')
    expect(retried.attempt).toBe(2)
    expect(() => applyEventLifecycleEvents(initial, ['STORED'], INGESTED)).toThrow(RiskMonitorEventError)
  })
})

describe('mapped-row standardization', () => {
  it('standardizes a MySQL transaction row with status mapping, tokenization, and UTC normalization', () => {
    const result = standardizeMappedRow({
      mapping: transactionMapping(),
      sourceType: 'MYSQL',
      row: transactionRow,
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    })
    const event = eventFrom(result)
    expect(event.eventType).toBe('TRANSACTION')
    expect(event.status).toBe('ACCEPTED')
    expect(event.sourceId).toBe('src-mysql-tx')
    expect(event.sourceType).toBe('MYSQL')
    expect(event.subjectType).toBe('ACCOUNT')
    expect(event.eventTime).toBe('2026-01-01T00:00:00.000Z')
    expect(event.sourceVersion).toBe('2026-01-01T00:00:05Z')
    expect(event.sourceReference).toEqual({ table: 'transactions', primaryKey: ['tx-1'], sourceVersion: '2026-01-01T00:00:05Z' })
    expect(event.idempotencyKey).toBe('collection_event:src-mysql-tx:transactions:tx-1:2026-01-01T00:00:05Z')
    expect(event.piiLevel).toBe('TOKENIZED')
    if (!isEventOfType(event, 'TRANSACTION')) throw new Error('expected TRANSACTION event')
    expect(event.payload.transactionStatus).toBe('SUCCESS')
    expect(event.payload.amount).toBe('100.5')
    expect(event.payload.customerId).toMatch(/^tok_[0-9a-f]{64}$/u)
    expect(event.payload.accountId).toMatch(/^tok_[0-9a-f]{64}$/u)
    expect(event.quality.status).toBe('NORMAL')
  })

  it('returns REJECTED for missing required fields and QUARANTINED for parse failures', () => {
    const missing = standardizeMappedRow({
      mapping: transactionMapping(),
      sourceType: 'MYSQL',
      row: { ...transactionRow, currency: undefined },
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    })
    expect(missing).toMatchObject({ outcome: 'REJECTED', missingFields: ['currency'] })
    if (missing.outcome === 'REJECTED') expect(missing.reason).toContain('MISSING_REQUIRED_FIELD')
    const unmapped = standardizeMappedRow({
      mapping: transactionMapping(),
      sourceType: 'MYSQL',
      row: { ...transactionRow, status: 'UNKNOWN_STATE' },
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    })
    expect(unmapped).toMatchObject({ outcome: 'QUARANTINED' })
    if (unmapped.outcome === 'QUARANTINED') expect(unmapped.reason).toContain('UNMAPPED_STATUS_VALUE')
    const badTime = standardizeMappedRow({
      mapping: transactionMapping(),
      sourceType: 'MYSQL',
      row: { ...transactionRow, created_at: 'not-a-time' },
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    })
    expect(badTime).toMatchObject({ outcome: 'QUARANTINED' })
  })

  it('yields a QUARANTINED event with PARTIAL quality when only an optional field is missing', () => {
    const mapping = transactionMapping({
      fieldMappings: [
        ...transactionMapping().fieldMappings,
        { sourceColumn: 'refund_ref', targetField: 'refundOrReversalRef', type: 'string', transform: 'none', required: false, piiClass: 'NONE' },
      ],
    })
    const event = eventFrom(standardizeMappedRow({
      mapping,
      sourceType: 'MYSQL',
      row: transactionRow,
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }))
    expect(event.status).toBe('QUARANTINED')
    expect(event.statusReason).toBe('OPTIONAL_FIELD_MISSING')
    expect(event.quality.status).toBe('PARTIAL')
    expect(event.quality.missingFields).toEqual(['refundOrReversalRef'])
    expect(event.quality.completeness).toBeLessThan(1)
  })

  it('standardizes LOGIN, API_ACCESS, and APPLICATION_LOG rows', () => {
    const loginMapping: SourceMappingManifest = {
      ...transactionMapping(),
      mappingId: 'map-login',
      eventType: 'LOGIN',
      table: 'logins',
      primaryKey: ['login_id'],
      eventTimeColumn: 'login_time',
      eventTimeFormat: 'Asia/Shanghai timestamp',
      sourceVersionColumn: null,
      timezone: 'Asia/Shanghai',
      watermark: { type: 'TIMESTAMP', column: 'login_time', initialValue: TX_TIME, overlapMs: 0 },
      statusMapping: [{ sourceValue: 'OK', normalizedValue: 'SUCCESS' }],
      fieldMappings: [
        { sourceColumn: 'login_id', targetField: 'subjectId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'account_id', targetField: 'accountId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'auth_result', targetField: 'authResult', type: 'string', transform: 'statusMapping', required: true, piiClass: 'NONE' },
        { sourceColumn: 'source_ip', targetField: 'sourceIp', type: 'string', transform: 'none', required: true, piiClass: 'SUBJECT' },
        { sourceColumn: 'channel', targetField: 'channel', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'application_id', targetField: 'applicationId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
      ],
    }
    const loginEvent = eventFrom(standardizeMappedRow({
      mapping: loginMapping,
      sourceType: 'MYSQL',
      row: { login_id: 'login-1', account_id: 'acct-1', auth_result: 'OK', source_ip: '10.0.0.1', channel: 'WEB', application_id: 'app-1', login_time: '2026-01-01 08:00:00' },
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }))
    expect(loginEvent.eventType).toBe('LOGIN')
    expect(loginEvent.payload).toMatchObject({ subjectId: 'login-1', accountId: 'acct-1', authResult: 'SUCCESS', sourceIp: '10.0.0.1', channel: 'WEB', applicationId: 'app-1' })
    expect('eventTime' in loginEvent.payload).toBe(false)
    expect('collectedAt' in loginEvent.payload).toBe(false)
    expect(loginEvent.eventTime).toBe('2026-01-01T00:00:00.000Z')

    const apiMapping: SourceMappingManifest = {
      ...loginMapping,
      mappingId: 'map-api',
      eventType: 'API_ACCESS',
      table: 'api_access',
      primaryKey: ['request_id'],
      eventTimeColumn: 'request_time',
      eventTimeFormat: 'UTC timestamp',
      fieldMappings: [
        { sourceColumn: 'request_id', targetField: 'requestId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'api_id', targetField: 'apiId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'api_path', targetField: 'apiPath', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'http_method', targetField: 'httpMethod', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'api_category', targetField: 'apiCategory', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'request_stage', targetField: 'requestStage', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'subject_id', targetField: 'subjectId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'account_id', targetField: 'accountId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'source_ip', targetField: 'sourceIp', type: 'string', transform: 'none', required: true, piiClass: 'SUBJECT' },
        { sourceColumn: 'auth_result', targetField: 'authResult', type: 'string', transform: 'statusMapping', required: true, piiClass: 'NONE' },
        { sourceColumn: 'response_status', targetField: 'responseStatus', type: 'int', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'business_result', targetField: 'businessResult', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'latency_ms', targetField: 'latencyMs', type: 'int', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'timeout', targetField: 'timeout', type: 'boolean', transform: 'none', required: true, piiClass: 'NONE' },
      ],
    }
    const apiEvent = eventFrom(standardizeMappedRow({
      mapping: apiMapping,
      sourceType: 'MYSQL',
      row: {
        request_id: 'req-1', api_id: 'api-1', api_path: '/transfer', http_method: 'POST', api_category: 'TRANSFER',
        request_stage: 'BUSINESS_COMPLETED', subject_id: 'subj-1', account_id: 'acct-1', source_ip: '10.0.0.1',
        auth_result: 'OK', response_status: 200, business_result: 'SUCCESS', latency_ms: 42, timeout: false,
        request_time: TX_TIME,
      },
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }))
    expect(apiEvent.eventType).toBe('API_ACCESS')
    expect(apiEvent.payload).toMatchObject({ responseStatus: 200, latencyMs: 42, timeout: false, authResult: 'SUCCESS' })

    const logMapping: SourceMappingManifest = {
      ...loginMapping,
      mappingId: 'map-log',
      eventType: 'APPLICATION_LOG',
      table: 'application_logs',
      primaryKey: ['log_id'],
      eventTimeColumn: 'log_time',
      eventTimeFormat: 'UTC timestamp',
      sourceVersionColumn: null,
      timezone: 'UTC',
      statusMapping: [],
      fieldMappings: [
        { sourceColumn: 'application_id', targetField: 'applicationId', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'log_time', targetField: 'timestamp', type: 'datetime', transform: 'toUtcIso', required: true, piiClass: 'NONE' },
        { sourceColumn: 'level', targetField: 'level', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'logger', targetField: 'logger', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
        { sourceColumn: 'message', targetField: 'message', type: 'string', transform: 'none', required: true, piiClass: 'NONE' },
      ],
    }
    const logEvent = eventFrom(standardizeMappedRow({
      mapping: logMapping,
      sourceType: 'MYSQL_LOG_TABLE',
      row: { application_id: 'app-1', log_time: '2026-01-01 00:00:00', level: 'ERROR', logger: 'com.example.Service', message: 'failed', log_id: 'log-1' },
      collectedAt: COLLECTED,
      ingestedAt: INGESTED,
    }))
    expect(logEvent.eventType).toBe('APPLICATION_LOG')
    expect(logEvent.subjectType).toBe('APPLICATION')
    expect(logEvent.subjectId).toBe('app-1')
    expect(logEvent.eventTime).toBe('2026-01-01T00:00:00.000Z')
    if (!isEventOfType(logEvent, 'APPLICATION_LOG')) throw new Error('expected APPLICATION_LOG event')
    expect(logEvent.payload.timestamp).toBe('2026-01-01T00:00:00.000Z')
  })
})

describe('system metric standardization', () => {
  it('standardizes SSH and HTTP samples, keeps missing values null, and flags invalid values', () => {
    const sshResults = standardizeSystemMetrics({
      mapping: componentMapping(),
      sourceId: 'src-ssh-app-1',
      sourceType: 'SSH',
      samples: [{ metricKey: 'CPU', value: 42.5 }, { metricKey: 'Heap', value: 1024 }],
      collectedAt: '2026-01-01T00:05:00Z',
      ingestedAt: INGESTED,
    })
    expect(sshResults).toHaveLength(2)
    const cpu = eventFrom(sshResults[0]!)
    expect(cpu.eventType).toBe('SYSTEM_METRIC')
    expect(cpu.sourceType).toBe('SSH')
    expect(cpu.subjectType).toBe('COMPONENT')
    expect(cpu.subjectId).toBe('target-app-1')
    expect(cpu.payload).toMatchObject({ component: 'JAVA', metricKey: 'CPU', value: '42.5', unit: 'percent' })
    if (!isEventOfType(cpu, 'SYSTEM_METRIC')) throw new Error('expected SYSTEM_METRIC event')
    expect(cpu.payload.window).toEqual({ start: '2026-01-01T00:04:00.000Z', end: '2026-01-01T00:05:00Z' })
    expect(cpu.eventTime).toBe('2026-01-01T00:05:00Z')
    expect(cpu.quality.status).toBe('NORMAL')
    expect(cpu.sourceReference.logSourceId).toBe('ssh://app-1/java')

    const missingResults = standardizeSystemMetrics({
      mapping: componentMapping(),
      sourceId: 'src-ssh-app-1',
      samples: [{ metricKey: 'CPU', value: 42.5 }],
      collectedAt: '2026-01-01T00:05:00Z',
      ingestedAt: INGESTED,
    })
    const heap = eventFrom(missingResults[1]!)
    if (!isEventOfType(heap, 'SYSTEM_METRIC')) throw new Error('expected SYSTEM_METRIC event')
    expect(heap.payload.value).toBeNull()
    expect(heap.quality.status).toBe('PARTIAL')
    expect(heap.quality.missingFields).toEqual(['Heap'])
    expect(heap.quality.reasons).toContain('METRIC_MISSING')
    expect(heap.status).toBe('ACCEPTED')

    const invalidResults = standardizeSystemMetrics({
      mapping: componentMapping(),
      sourceId: 'src-ssh-app-1',
      samples: [{ metricKey: 'CPU', value: 'not-a-number' }, { metricKey: 'Heap', value: 1 }],
      collectedAt: '2026-01-01T00:05:00Z',
      ingestedAt: INGESTED,
    })
    const invalidCpu = eventFrom(invalidResults[0]!)
    expect(invalidCpu.status).toBe('QUARANTINED')
    if (!isEventOfType(invalidCpu, 'SYSTEM_METRIC')) throw new Error('expected SYSTEM_METRIC event')
    expect(invalidCpu.payload.value).toBeNull()
    expect(invalidCpu.quality.status).toBe('INVALID')
    expect(invalidCpu.quality.reasons.join(' ')).toContain('INVALID_METRIC_VALUE')

    const httpResults = standardizeSystemMetrics({
      mapping: componentMapping({ collectionMode: 'HTTP', sourceReference: 'https://app-1:8443/metrics' }),
      sourceId: 'src-http-app-1',
      sourceType: 'HTTP',
      samples: [{ metricKey: 'CPU', value: '7' }, { metricKey: 'Heap', value: '2048' }],
      collectedAt: '2026-01-01T00:05:00Z',
      ingestedAt: INGESTED,
    })
    expect(httpResults.map(result => result.outcome)).toEqual(['EVENT', 'EVENT'])
    expect(eventFrom(httpResults[0]!).sourceType).toBe('HTTP')
    expect(() => standardizeSystemMetrics({
      mapping: componentMapping({ collectionMode: 'HTTP' }),
      sourceId: 'src-http-app-1',
      sourceType: 'SSH',
      samples: [],
      collectedAt: '2026-01-01T00:05:00Z',
      ingestedAt: INGESTED,
    })).toThrow(RiskMonitorEventError)
  })
})

describe('late data and data-quality separation', () => {
  it('classifies on-time, within-threshold, and beyond-threshold late data', () => {
    expect(assessLateData({ eventTime: TX_TIME, ingestedAt: TX_TIME, thresholdMs: 60_000 })).toEqual({ late: false, latenessMs: 0, decision: 'ON_TIME' })
    expect(assessLateData({ eventTime: TX_TIME, ingestedAt: '2026-01-01T00:00:30Z', thresholdMs: 60_000 })).toEqual({ late: true, latenessMs: 30_000, decision: 'RECALCULATE' })
    expect(assessLateData({ eventTime: TX_TIME, ingestedAt: '2026-01-01T00:02:00Z', thresholdMs: 60_000 })).toEqual({ late: true, latenessMs: 120_000, decision: 'DROP' })
    expect(assessLateData({ eventTime: TX_TIME, ingestedAt: '2026-01-01T00:01:00Z', thresholdMs: 60_000 }).decision).toBe('RECALCULATE')
  })

  it('keeps DataQuality independent from collection status and event status', () => {
    const quality = createDataQuality({ status: 'NORMAL', completeness: 1, parseErrorRate: 0, sampledAt: INGESTED })
    const collection = collectionStatusSchema.parse({
      status: 'PARTIAL',
      coveredCount: 1,
      expectedCount: 2,
      reasons: ['TABLE_UNCOVERED'],
      lastUpdatedAt: INGESTED,
    })
    expect(quality.status).toBe('NORMAL')
    expect(collection.status).toBe('PARTIAL')
    const event = buildEventFromDto('TRANSACTION', transactionDto, envelope())
    const lifecycle = createEventLifecycle(event, { startedAt: COLLECTED })
    const stored = applyEventLifecycleEvents(lifecycle, ['PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'STORED'], INGESTED)
    expect(stored.status).toBe('STORED')
    expect(event.quality.status).toBe('NORMAL')
    expect(event.status).toBe('ACCEPTED')
  })
})


describe('event tags', () => {
  it('exposes the late-data recalculation tag constant', () => {
    expect(EVENT_LATE_DATA_RECALCULATION_TAG).toBe('LATE_DATA_RECALCULATION')
  })
})
