import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto'
import { z } from 'zod'
import { ADMIN_OPERATION_TYPES, PROPOSAL_REVIEW_OUTCOMES } from '@deepseek-ai/dsh-risk-monitor-domain'
import { idSchema, isoDateTimeSchema, sha256HexSchema } from '@deepseek-ai/dsh-risk-monitor-domain'
import { canonicalJsonBytes } from './idempotency.ts'
import { adminCommandFileSchema, adminCommandUnsignedSchema } from '@deepseek-ai/dsh-risk-monitor-domain'

/** Payload of `PROPOSAL_REVIEW_RECORD`. */
export const proposalReviewRecordPayloadSchema = z.strictObject({
  proposalVersion: z.number().int().positive(),
  outcome: z.enum(PROPOSAL_REVIEW_OUTCOMES),
  note: z.string().min(1).optional(),
})

/** Payload of `RISK_CYCLE_CLOSE` and `RISK_CYCLE_REOPEN`. */
export const riskCycleReasonPayloadSchema = z.strictObject({
  reason: z.string().min(1),
  expectedVersion: z.number().int().nonnegative(),
})

/** Payload of `RISK_CYCLE_OBSERVE_START`. */
export const riskCycleObserveStartPayloadSchema = z.strictObject({
  initialStatus: z.enum(['PENDING', 'NORMAL']),
  reason: z.string().min(1),
  expectedVersion: z.number().int().nonnegative(),
})

/** Payload of `UNKNOWN_RESOLVE`. */
export const unknownResolvePayloadSchema = z.strictObject({
  resolution: z.enum(['TRIGGERED', 'ONGOING', 'RECOVERED']),
  basis: z.string().min(1),
  expectedVersion: z.number().int().nonnegative(),
})

/** Payload of `CYCLE_CATCHUP`. */
export const cycleCatchupPayloadSchema = z.strictObject({
  windowStart: isoDateTimeSchema,
  windowEnd: isoDateTimeSchema,
  reason: z.string().min(1),
})

/** Payload of `TASK_CANCEL`. */
export const taskCancelPayloadSchema = z.strictObject({
  reason: z.string().min(1),
  expectedVersion: z.number().int().nonnegative(),
})

/** Payload of `CONFIG_RELOAD`. */
export const configReloadPayloadSchema = z.strictObject({
  expectedVersion: z.number().int().nonnegative(),
  reason: z.string().min(1),
})

/** Payload of `CONFIG_ROLLBACK`. */
export const configRollbackPayloadSchema = z.strictObject({
  targetVersion: z.number().int().positive(),
  reason: z.string().min(1),
})

/** Payload schemas keyed by admin operation type (§8.2). */
export const ADMIN_COMMAND_PAYLOAD_SCHEMAS = {
  PROPOSAL_REVIEW_RECORD: proposalReviewRecordPayloadSchema,
  RISK_CYCLE_CLOSE: riskCycleReasonPayloadSchema,
  RISK_CYCLE_REOPEN: riskCycleReasonPayloadSchema,
  RISK_CYCLE_OBSERVE_START: riskCycleObserveStartPayloadSchema,
  UNKNOWN_RESOLVE: unknownResolvePayloadSchema,
  CYCLE_CATCHUP: cycleCatchupPayloadSchema,
  TASK_CANCEL: taskCancelPayloadSchema,
  CONFIG_RELOAD: configReloadPayloadSchema,
  CONFIG_ROLLBACK: configRollbackPayloadSchema,
} as const

/** Admin operation type. */
export type AdminOperationTypeValue = (typeof ADMIN_OPERATION_TYPES)[number]

/** Result of validating an admin command payload. */
export type AdminPayloadValidation =
  | { ok: true }
  | { ok: false; issues: { path: string; message: string }[] }

/**
 * Validate an admin command payload against its operation's closed schema.
 * @param operationType - admin operation type.
 * @param payload - payload object from the command file.
 * @returns validation result; unknown operations and fields are rejected.
 */
export function validateAdminCommandPayload(operationType: string, payload: unknown): AdminPayloadValidation {
  if (!ADMIN_OPERATION_TYPES.includes(operationType as AdminOperationTypeValue)) {
    return { ok: false, issues: [{ path: 'operationType', message: `Unknown admin operation ${operationType}` }] }
  }
  const schema = ADMIN_COMMAND_PAYLOAD_SCHEMAS[operationType as AdminOperationTypeValue]
  const parsed = schema.safeParse(payload)
  if (parsed.success) return { ok: true }
  return {
    ok: false,
    issues: parsed.error.issues.map(issue => ({ path: issue.path.join('.'), message: issue.message })),
  }
}

/**
 * Produce the signing bytes for an admin command: RFC 8785 canonical JSON of
 * the command after removing the top-level `signature` field, encoded UTF-8.
 * @param command - admin command object; its `signature` field is ignored.
 * @returns UTF-8 bytes to sign or verify.
 */
export function adminSigningBytes(command: unknown): Uint8Array {
  if (typeof command !== 'object' || command === null || Array.isArray(command)) {
    /* plain-error: signing input is untyped JSON; callers receive a TypeError for a non-object command. */
    throw new TypeError('Admin command must be an object')
  }
  const { signature: _signature, ...unsigned } = command as Record<string, unknown>
  return canonicalJsonBytes(adminCommandUnsignedSchema.parse(unsigned))
}

function resolvePrivateKey(privateKey: string | Uint8Array | KeyObject): KeyObject {
  if (typeof privateKey === 'string') return createPrivateKey(privateKey)
  if (privateKey instanceof Uint8Array) return createPrivateKey(Buffer.from(privateKey))
  return privateKey
}

function resolvePublicKey(publicKey: string | Uint8Array | KeyObject): KeyObject {
  if (typeof publicKey === 'string') return createPublicKey(publicKey)
  if (publicKey instanceof Uint8Array) return createPublicKey(Buffer.from(publicKey))
  return publicKey
}

/**
 * Sign an admin command with an Ed25519 private key. The returned signature
 * is base64-encoded.
 * @param command - admin command without a signature field.
 * @param privateKey - Ed25519 private key (PEM, DER, or KeyObject).
 * @returns base64-encoded Ed25519 signature.
 */
export function signAdminCommand(command: unknown, privateKey: string | Uint8Array | KeyObject): string {
  return sign(null, adminSigningBytes(command), resolvePrivateKey(privateKey)).toString('base64')
}

/**
 * Verify an admin command signature using an Ed25519 public key. The signature
 * is decoded from base64.
 * @param command - admin command carrying a base64 `signature` field.
 * @param publicKey - Ed25519 public key (PEM, DER, or KeyObject).
 * @returns true when the signature matches the signing bytes.
 */
export function verifyAdminCommandSignature(command: unknown, publicKey: string | Uint8Array | KeyObject): boolean {
  const parsed = adminCommandFileSchema.safeParse(command)
  if (!parsed.success) return false
  const signature = parsed.data.signature
  if (typeof signature !== 'string' || signature.length === 0) return false
  const key = resolvePublicKey(publicKey)
  try {
    return verify(null, adminSigningBytes(parsed.data), key, Buffer.from(signature, 'base64'))
  } catch {
    return false
  }
}

/** Replay check input for an admin command (§7.2.1). */
export interface AdminReplayCheckInput {
  issuedAt: string
  nonce: string
  operator: string
  commandId: string
  now: Date
  clockSkewSeconds: number
  nonceTtlSeconds: number
  existingNonce?: { operator: string; nonce: string; commandId: string; expiresAt: string }
}

/** Outcome of an admin replay check. */
export type AdminReplayDecision =
  | { kind: 'OK'; expiresAt: string }
  | { kind: 'CLOCK_SKEW' }
  | { kind: 'NONCE_REPLAY'; commandId: string }

/**
 * Check an admin command's `issuedAt` against the configured clock skew and
 * its `nonce` against the persisted `(operator, nonce)` record.
 * @param input - replay check inputs.
 * @returns OK with the nonce expiry, CLOCK_SKEW, or NONCE_REPLAY.
 */
export function checkAdminReplay(input: AdminReplayCheckInput): AdminReplayDecision {
  const issuedAtMs = Date.parse(input.issuedAt)
  if (!Number.isFinite(issuedAtMs)) return { kind: 'CLOCK_SKEW' }
  const skewMs = input.clockSkewSeconds * 1000
  if (Math.abs(input.now.getTime() - issuedAtMs) > skewMs) return { kind: 'CLOCK_SKEW' }
  if (input.existingNonce && input.existingNonce.operator === input.operator && input.existingNonce.nonce === input.nonce) {
    return { kind: 'NONCE_REPLAY', commandId: input.existingNonce.commandId }
  }
  return { kind: 'OK', expiresAt: new Date(issuedAtMs + input.nonceTtlSeconds * 1000).toISOString() }
}

/** Schema for an admin command's `payloadHash` field. */
export const adminPayloadHashSchema = sha256HexSchema

/** Schema for an admin command's `commandId` field. */
export const adminCommandIdSchema = idSchema
