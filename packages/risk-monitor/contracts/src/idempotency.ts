import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { sha256HexSchema } from '@deepseek-ai/dsh-risk-monitor-domain'

/**
 * Idempotency key kinds frozen by 03 §2.4.
 */
export const IDEMPOTENCY_KINDS = [
  'collection_event',
  'periodic_task',
  'non_periodic_task',
  'inspection_cycle',
  'metric_calculation',
  'rule_evaluation',
  'proposal_operation',
  'proposal_create',
  'report',
  'notification_record',
  'notification_delivery',
  'admin_command',
] as const

/** Idempotency key kind. */
export type IdempotencyKind = (typeof IDEMPOTENCY_KINDS)[number]

/**
 * Field order for each idempotency key kind. Transport metadata such as
 * `requestId`, `traceId`, and `receivedAt` is never included.
 */
export const IDEMPOTENCY_FIELD_ORDER: Record<IdempotencyKind, readonly string[]> = {
  collection_event: ['source', 'table', 'primaryKey', 'sourceVersion'],
  periodic_task: ['scheduleId', 'windowStart', 'windowEnd', 'taskType', 'sourceId', 'mode'],
  non_periodic_task: ['triggerId', 'taskType', 'inputHash', 'configSnapshotId'],
  inspection_cycle: ['scheduleId', 'windowStart', 'windowEnd'],
  metric_calculation: ['metricDefinitionVersion', 'inputRefs', 'window', 'dimensions'],
  rule_evaluation: ['ruleSetVersion', 'metricResultVersions', 'entityScope', 'window'],
  proposal_operation: ['operationType', 'proposalId', 'expectedVersion', 'draftHash'],
  proposal_create: ['riskEventId', 'riskCycleId', 'category', 'proposalType', 'ruleId', 'ruleVersion', 'draftHash'],
  report: ['reportType', 'scope', 'dataCutoffVersion', 'configSnapshotId'],
  notification_record: ['notificationId', 'dedupeKey'],
  notification_delivery: ['notificationId', 'deliveryId'],
  admin_command: ['commandId'],
}

/** Error thrown when idempotency key input cannot be canonicalized. */
export class IdempotencyKeyInputError extends HarnessError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, 'IDEMPOTENCY_KEY_INPUT', options)
  }
}

/** JSON value accepted by the RFC 8785 canonicalizer. */
export type CanonicalJsonValue =
  | null
  | boolean
  | number
  | string
  | readonly CanonicalJsonValue[]
  | { readonly [key: string]: CanonicalJsonValue | undefined }

function canonicalizeValue(value: unknown): string {
  if (value === undefined) throw new IdempotencyKeyInputError('Undefined is not a JSON value')
  if (value === null) return 'null'
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new IdempotencyKeyInputError('Non-finite numbers are not valid JSON')
    return JSON.stringify(value)
  }
  if (typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalizeValue(item)).join(',')}]`
  }
  if (typeof value !== 'object') throw new IdempotencyKeyInputError(`${typeof value} is not a JSON value`)
  const prototype: unknown = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) {
    throw new IdempotencyKeyInputError('Only plain objects are JSON objects')
  }
  const record = value as Readonly<Record<string, unknown>>
  const keys = Object.keys(record)
  keys.sort((left, right) => {
    if (left < right) return -1
    if (left > right) return 1
    return 0
  })
  return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalizeValue(record[key])}`).join(',')}}`
}

/**
 * Serialize a JSON value using RFC 8785 canonical JSON: sorted object keys,
 * minimal string escaping, canonical numbers, and no extra whitespace.
 * @param value - JSON value to serialize.
 * @returns canonical JSON text.
 */
export function canonicalizeJson(value: unknown): string {
  return canonicalizeValue(value)
}

/**
 * Encode a JSON value as UTF-8 bytes of its RFC 8785 canonical JSON.
 * @param value - JSON value to serialize.
 * @returns UTF-8 canonical JSON bytes.
 */
export function canonicalJsonBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalizeJson(value))
}

/**
 * Build the canonical preimage text for an idempotency key. Fields are read in
 * the frozen order for the kind; unknown fields (such as transport metadata)
 * are ignored and nested object keys are sorted.
 * @param kind - idempotency key kind.
 * @param fields - field values keyed by field name.
 * @returns canonical JSON text.
 */
export function buildIdempotencyPreimage(kind: IdempotencyKind, fields: Readonly<Record<string, CanonicalJsonValue | undefined>>): string {
  const order = IDEMPOTENCY_FIELD_ORDER[kind]
  const parts: string[] = []
  for (const field of order) {
    if (!Object.hasOwn(fields, field) || fields[field] === undefined) {
      throw new IdempotencyKeyInputError(`Missing idempotency field ${field} for ${kind}`)
    }
    parts.push(`${JSON.stringify(field)}:${canonicalizeValue(fields[field])}`)
  }
  return `{${parts.join(',')}}`
}

/**
 * Compute the SHA-256 hex digest of an idempotency preimage.
 * @param preimage - canonical JSON text.
 * @returns lowercase SHA-256 hex digest.
 */
export function hashIdempotencyPreimage(preimage: string): string {
  return createHash('sha256').update(preimage, 'utf8').digest('hex')
}

/**
 * Compute the idempotency key hash for a kind and its field values.
 * @param kind - idempotency key kind.
 * @param fields - field values keyed by field name.
 * @returns lowercase SHA-256 hex digest.
 */
export function computeIdempotencyKeyHash(kind: IdempotencyKind, fields: Readonly<Record<string, CanonicalJsonValue | undefined>>): string {
  return sha256HexSchema.parse(hashIdempotencyPreimage(buildIdempotencyPreimage(kind, fields)))
}

/** Existing idempotency record consulted before executing a write. */
export interface IdempotencyRecord {
  hash: string
  state: 'COMPLETED' | 'IN_PROGRESS'
  resultRef?: string
  taskId?: string
  status?: string
}

/** Outcome of an idempotency check. */
export type IdempotencyDecision =
  | { kind: 'NEW' }
  | { kind: 'REPLAY'; resultRef: string }
  | { kind: 'IN_PROGRESS'; taskId: string; status: string }
  | { kind: 'IDEMPOTENCY_CONFLICT' }

/**
 * Decide how to handle a write given the existing idempotency record.
 * Same key and same hash returns the original result; a different hash is a
 * conflict; an in-progress record returns the current task status.
 * @param existing - existing idempotency record, if any.
 * @param incomingHash - hash of the incoming request.
 * @returns the idempotency decision.
 */
export function resolveIdempotency(existing: IdempotencyRecord | undefined, incomingHash: string): IdempotencyDecision {
  if (!existing) return { kind: 'NEW' }
  if (existing.hash !== incomingHash) return { kind: 'IDEMPOTENCY_CONFLICT' }
  if (existing.state === 'IN_PROGRESS') {
    if (existing.taskId === undefined || existing.status === undefined) {
      throw new IdempotencyKeyInputError('IN_PROGRESS idempotency record requires taskId and status')
    }
    return { kind: 'IN_PROGRESS', taskId: existing.taskId, status: existing.status }
  }
  if (existing.resultRef === undefined) {
    throw new IdempotencyKeyInputError('COMPLETED idempotency record requires resultRef')
  }
  return { kind: 'REPLAY', resultRef: existing.resultRef }
}
