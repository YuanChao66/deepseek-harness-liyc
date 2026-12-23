import { createHash } from 'node:crypto'
import type { AuditRecord } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { CONTRACT_SCHEMA_VERSION, auditRecordSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ObjectRef } from '@deepseek-ai/dsh-risk-monitor-contracts'

/** Input used to construct one contract-valid audit record. */
export interface AuditRecordInput {
  /** Unique audit identifier. */
  auditId: string
  /** Actor class. */
  actorType: 'AGENT' | 'ADMIN' | 'SYSTEM'
  /** Actor identifier, such as a session id. */
  actorId: string
  /** Action name, such as a tool name. */
  action: string
  /** Referenced objects. */
  objectRefs?: readonly ObjectRef[]
  /** SHA-256 hex digest of the canonicalized parameters. */
  paramsHash: string
  /** Outcome status. */
  resultStatus: 'SUCCESS' | 'REJECTED' | 'FAILED' | 'UNKNOWN'
  /** Event timestamp. */
  at: string
  /** Trace identifier. */
  traceId: string
  /** Request identifier. */
  requestId: string
  /** Config snapshot identifier, when known. */
  configSnapshotId?: string | null
  /** Structured state before the action, when known. */
  beforeState?: Record<string, unknown> | null
  /** Structured state after the action, when known. */
  afterState?: Record<string, unknown> | null
  /** PII level of the persisted audit payload. */
  piiLevel?: 'NONE' | 'MASKED' | 'TOKENIZED'
}

/** Serialize a value with sorted object keys for deterministic hashing. */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(item => canonicalJson(item)).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value).sort(([left], [right]) => left.localeCompare(right))
    return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`).join(',')}}`
  }
  if (value === undefined) return 'null'
  return JSON.stringify(value)
}

/**
 * Hash action parameters for audit paramsHash fields.
 * @param value - action parameters.
 * @returns SHA-256 hex digest of the canonical JSON.
 */
export function hashAuditParams(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value)).digest('hex')
}

/**
 * Build and validate an audit record with the common persisted fields filled.
 * @param input - audit fields.
 * @returns a contract-valid audit record.
 */
export function buildAuditRecord(input: AuditRecordInput): AuditRecord {
  const record: AuditRecord = {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: input.at,
    updatedAt: input.at,
    piiLevel: input.piiLevel ?? 'NONE',
    auditRef: input.auditId,
    auditId: input.auditId,
    actorType: input.actorType,
    actorId: input.actorId,
    action: input.action,
    objectRefs: [...(input.objectRefs ?? [])],
    paramsHash: input.paramsHash,
    resultStatus: input.resultStatus,
    at: input.at,
    traceId: input.traceId,
    requestId: input.requestId,
    configSnapshotId: input.configSnapshotId ?? null,
    beforeState: input.beforeState ?? null,
    afterState: input.afterState ?? null,
  }
  return auditRecordSchema.parse(record)
}
