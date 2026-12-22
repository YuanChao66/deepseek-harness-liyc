import { z } from 'zod'
import {
  AUTH_RESULTS,
  COMPONENTS,
  EVENT_LIFECYCLE_STATUSES,
  EVENT_STATUSES,
  EVENT_TYPES,
  LOG_LEVELS,
  REQUEST_STAGES,
  SOURCE_TYPES,
  TRANSACTION_STATUSES,
  TRANSACTION_TYPES,
} from '@deepseek-ai/dsh-risk-monitor-domain'
import {
  dataQualitySchema,
  decimalStringSchema,
  idSchema,
  isoDateTimeSchema,
  persistedCommonFields,
  persistedOptionalFields,
  schemaVersionSchema,
  sha256HexSchema,
  sourceReferenceSchema,
  windowSchema,
} from '@deepseek-ai/dsh-risk-monitor-domain'

/** Schema for a transaction event payload (standalone DTO). */
export const transactionEventSchema = z.strictObject({
  transactionId: idSchema,
  customerId: idSchema,
  accountId: idSchema,
  amount: decimalStringSchema,
  currency: z.string().regex(/^[A-Z]{3}$/u, 'Expected an ISO 4217 currency code'),
  scale: z.number().int().nonnegative(),
  transactionStatus: z.enum(TRANSACTION_STATUSES),
  transactionType: z.enum(TRANSACTION_TYPES),
  transactionTime: isoDateTimeSchema,
  refundOrReversalRef: idSchema.nullable().optional(),
  sourceReference: sourceReferenceSchema,
})

/** Transaction event DTO. */
export type TransactionEvent = z.infer<typeof transactionEventSchema>

/** Schema for a login event payload (standalone DTO). */
export const loginEventSchema = z.strictObject({
  subjectId: idSchema,
  accountId: idSchema,
  authResult: z.enum(AUTH_RESULTS),
  failureReason: z.string().min(1).nullable().optional(),
  sourceIp: z.string().min(1),
  deviceId: idSchema.nullable().optional(),
  channel: idSchema,
  applicationId: idSchema,
  traceId: idSchema.nullable().optional(),
  eventTime: isoDateTimeSchema,
  collectedAt: isoDateTimeSchema,
  sourceReference: sourceReferenceSchema,
})

/** Login event DTO. */
export type LoginEvent = z.infer<typeof loginEventSchema>

/** Schema for an API access event payload (standalone DTO). */
export const apiAccessEventSchema = z.strictObject({
  requestId: idSchema,
  traceId: idSchema.nullable().optional(),
  apiId: idSchema,
  apiPath: z.string().min(1),
  httpMethod: z.string().min(1),
  apiCategory: z.string().min(1),
  requestStage: z.enum(REQUEST_STAGES),
  subjectId: idSchema,
  accountId: idSchema,
  sourceIp: z.string().min(1),
  deviceId: idSchema.nullable().optional(),
  channel: z.string().min(1).nullable().optional(),
  authResult: z.string().min(1),
  responseStatus: z.number().int().min(100).max(599),
  businessResult: z.string().min(1),
  latencyMs: z.number().int().nonnegative(),
  timeout: z.boolean(),
  eventTime: isoDateTimeSchema,
  collectedAt: isoDateTimeSchema,
  sourceReference: sourceReferenceSchema,
})

/** API access event DTO. */
export type ApiAccessEvent = z.infer<typeof apiAccessEventSchema>

/** Schema for a system metric sample payload (standalone DTO). */
export const systemMetricSampleSchema = z.strictObject({
  component: z.enum(COMPONENTS),
  targetId: idSchema,
  metricKey: idSchema,
  value: decimalStringSchema.nullable(),
  unit: z.string().min(1),
  window: windowSchema,
  sampleCount: z.number().int().nonnegative().optional(),
  dataQuality: dataQualitySchema,
  sourceReference: sourceReferenceSchema,
})

/** System metric sample DTO. */
export type SystemMetricSample = z.infer<typeof systemMetricSampleSchema>

/** Schema for an application log event payload (standalone DTO). */
export const applicationLogEventSchema = z.strictObject({
  applicationId: idSchema,
  timestamp: isoDateTimeSchema,
  level: z.enum(LOG_LEVELS),
  logger: z.string().min(1),
  message: z.string().min(1),
  errorClass: z.string().min(1).nullable().optional(),
  traceId: idSchema.nullable().optional(),
  correlationId: idSchema.nullable().optional(),
  sourceReference: sourceReferenceSchema,
})

/** Application log event DTO. */
export type ApplicationLogEvent = z.infer<typeof applicationLogEventSchema>

/**
 * Payload schemas embedded in an Event. Outer Event fields carry the event
 * identity, times, and source reference, so the embedded payload omits them.
 */
const transactionEventPayloadSchema = transactionEventSchema.omit({ sourceReference: true })
const loginEventPayloadSchema = loginEventSchema.omit({
  eventTime: true,
  collectedAt: true,
  sourceReference: true,
})
const apiAccessEventPayloadSchema = apiAccessEventSchema.omit({
  eventTime: true,
  collectedAt: true,
  sourceReference: true,
})
const systemMetricSamplePayloadSchema = systemMetricSampleSchema.omit({ sourceReference: true })
const applicationLogEventPayloadSchema = applicationLogEventSchema.omit({ sourceReference: true })

const eventBaseFields = {
  ...persistedCommonFields,
  ...persistedOptionalFields,
  eventId: idSchema,
  schemaVersion: schemaVersionSchema,
  sourceId: idSchema,
  sourceType: z.enum(SOURCE_TYPES),
  subjectType: idSchema.refine(value => value !== 'tenant', { message: 'subjectType must not be tenant' }),
  subjectId: idSchema,
  eventTime: isoDateTimeSchema,
  collectedAt: isoDateTimeSchema,
  ingestedAt: isoDateTimeSchema,
  producer: z.string().min(1).optional(),
  traceId: idSchema.nullable().optional(),
  correlationId: idSchema.nullable().optional(),
  tags: z.array(z.string()).optional(),
  payloadHash: sha256HexSchema,
  sourceReference: sourceReferenceSchema,
  sourceVersion: z.string().min(1).nullable().optional(),
  idempotencyKey: z.string().min(1),
  idempotencyKeyHash: sha256HexSchema,
  quality: dataQualitySchema,
  status: z.enum(EVENT_STATUSES),
  statusReason: z.string().min(1).nullable().optional(),
  lifecycleRef: idSchema,
  supersedesEventId: idSchema.nullable().optional(),
  supersededByEventId: idSchema.nullable().optional(),
}

/** Schema for an Event carrying a transaction payload. */
export const transactionEventRecordSchema = z.strictObject({
  ...eventBaseFields,
  eventType: z.literal('TRANSACTION'),
  payload: transactionEventPayloadSchema,
})

/** Schema for an Event carrying a login payload. */
export const loginEventRecordSchema = z.strictObject({
  ...eventBaseFields,
  eventType: z.literal('LOGIN'),
  payload: loginEventPayloadSchema,
})

/** Schema for an Event carrying an API access payload. */
export const apiAccessEventRecordSchema = z.strictObject({
  ...eventBaseFields,
  eventType: z.literal('API_ACCESS'),
  payload: apiAccessEventPayloadSchema,
})

/** Schema for an Event carrying a system metric payload. */
export const systemMetricEventRecordSchema = z.strictObject({
  ...eventBaseFields,
  eventType: z.literal('SYSTEM_METRIC'),
  payload: systemMetricSamplePayloadSchema,
})

/** Schema for an Event carrying an application log payload. */
export const applicationLogEventRecordSchema = z.strictObject({
  ...eventBaseFields,
  eventType: z.literal('APPLICATION_LOG'),
  payload: applicationLogEventPayloadSchema,
})

/** Schema for any Event variant. */
export const eventSchema = z.discriminatedUnion('eventType', [
  transactionEventRecordSchema,
  loginEventRecordSchema,
  apiAccessEventRecordSchema,
  systemMetricEventRecordSchema,
  applicationLogEventRecordSchema,
])

/** Event record. */
export type RiskMonitorEvent = z.infer<typeof eventSchema>

/** Schema for an event lifecycle record. */
export const eventLifecycleSchema = z.strictObject({
  ...persistedCommonFields,
  ...persistedOptionalFields,
  eventId: idSchema,
  status: z.enum(EVENT_LIFECYCLE_STATUSES),
  reason: z.string().min(1).nullable().optional(),
  attempt: z.number().int().nonnegative(),
  startedAt: isoDateTimeSchema.nullable().optional(),
  finishedAt: isoDateTimeSchema.nullable().optional(),
  nextRetryAt: isoDateTimeSchema.nullable().optional(),
  lastError: z.record(z.string(), z.unknown()).nullable().optional(),
})

/** Event lifecycle record. */
export type EventLifecycle = z.infer<typeof eventLifecycleSchema>

/** Event type list re-exported for consumers that iterate the union. */
export const EVENT_TYPE_VALUES = EVENT_TYPES
