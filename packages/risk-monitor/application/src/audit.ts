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
  /** State before the audited action, when the action records state. */
  beforeState?: Record<string, unknown> | null
  /** State after the audited action, when the action records state. */
  afterState?: Record<string, unknown> | null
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
    piiLevel: 'NONE',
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
    ...(input.beforeState !== undefined ? { beforeState: input.beforeState } : {}),
    ...(input.afterState !== undefined ? { afterState: input.afterState } : {}),
  }
  return auditRecordSchema.parse(record)
}
