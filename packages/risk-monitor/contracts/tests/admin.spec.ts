import { generateKeyPairSync } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  ADMIN_OPERATION_TYPES,
  adminSigningBytes,
  canonicalizeJson,
  checkAdminReplay,
  signAdminCommand,
  validateAdminCommandPayload,
  verifyAdminCommandSignature,
} from '../src/index.ts'

const { privateKey, publicKey } = generateKeyPairSync('ed25519')

const command = {
  commandId: 'cmd-1',
  schemaVersion: '1.0',
  operationType: 'RISK_CYCLE_CLOSE',
  targetId: 'rc-1',
  operator: 'admin-1',
  reason: 'manual close',
  expectedVersion: 1,
  payload: { reason: 'manual close', expectedVersion: 1 },
  issuedAt: '2026-01-01T00:00:00.000Z',
  nonce: 'nonce-1',
  payloadHash: 'c'.repeat(64),
  authMode: 'SIGNATURE',
  signature: 'placeholder',
  keyId: 'key-1',
}

describe('admin payload validation', () => {
  it('freezes nine admin operations', () => {
    expect(ADMIN_OPERATION_TYPES).toHaveLength(9)
  })

  it('validates each operation payload', () => {
    expect(validateAdminCommandPayload('PROPOSAL_REVIEW_RECORD', { proposalVersion: 1, outcome: 'DISMISSED' })).toEqual({ ok: true })
    expect(validateAdminCommandPayload('RISK_CYCLE_CLOSE', { reason: 'close', expectedVersion: 1 })).toEqual({ ok: true })
    expect(validateAdminCommandPayload('RISK_CYCLE_REOPEN', { reason: 'reopen', expectedVersion: 2 })).toEqual({ ok: true })
    expect(
      validateAdminCommandPayload('RISK_CYCLE_OBSERVE_START', { initialStatus: 'PENDING', reason: 'watch', expectedVersion: 1 }),
    ).toEqual({ ok: true })
    expect(
      validateAdminCommandPayload('UNKNOWN_RESOLVE', { resolution: 'TRIGGERED', basis: 'data recovered', expectedVersion: 1 }),
    ).toEqual({ ok: true })
    expect(
      validateAdminCommandPayload('CYCLE_CATCHUP', {
        windowStart: '2026-01-01T00:00:00.000Z',
        windowEnd: '2026-01-01T01:00:00.000Z',
        reason: 'missed',
      }),
    ).toEqual({ ok: true })
    expect(validateAdminCommandPayload('TASK_CANCEL', { reason: 'operator', expectedVersion: 1 })).toEqual({ ok: true })
    expect(validateAdminCommandPayload('CONFIG_RELOAD', { expectedVersion: 3, reason: 'hot fix' })).toEqual({ ok: true })
    expect(validateAdminCommandPayload('CONFIG_ROLLBACK', { targetVersion: 2, reason: 'regression' })).toEqual({ ok: true })
  })

  it('rejects unknown operations, unknown fields, and invalid payloads', () => {
    expect(validateAdminCommandPayload('DROP_TABLE', {}).ok).toBe(false)
    expect(validateAdminCommandPayload('RISK_CYCLE_CLOSE', { reason: 'x', expectedVersion: 1, extra: true }).ok).toBe(false)
    expect(validateAdminCommandPayload('RISK_CYCLE_CLOSE', { reason: 'x' }).ok).toBe(false)
    expect(validateAdminCommandPayload('PROPOSAL_REVIEW_RECORD', { proposalVersion: 1, outcome: 'APPROVED' }).ok).toBe(false)
    expect(validateAdminCommandPayload('UNKNOWN_RESOLVE', { resolution: 'NORMAL', basis: 'x', expectedVersion: 1 }).ok).toBe(false)
    expect(validateAdminCommandPayload('RISK_CYCLE_OBSERVE_START', { initialStatus: 'TRIGGERED', reason: 'x', expectedVersion: 1 }).ok).toBe(false)
  })
})

describe('admin command signing', () => {
  it('uses RFC 8785 canonical JSON without the signature field as UTF-8 bytes', () => {
    const { signature: _signature, ...unsigned } = { ...command, signature: 'ignored' }
    expect([...adminSigningBytes({ ...command, signature: 'ignored' })]).toEqual([
      ...Buffer.from(canonicalizeJson(unsigned), 'utf8'),
    ])
    expect([...adminSigningBytes({ ...command, signature: 'other' })]).toEqual([
      ...adminSigningBytes({ ...command, signature: 'x' }),
    ])
  })

  it('signs and verifies an Ed25519 admin command', () => {
    const signature = signAdminCommand(command, privateKey)
    expect(typeof signature).toBe('string')
    expect(signature.length).toBeGreaterThan(0)
    const signed = { ...command, signature }
    expect(verifyAdminCommandSignature(signed, publicKey)).toBe(true)
    expect(verifyAdminCommandSignature({ ...signed, reason: 'tampered' }, publicKey)).toBe(false)
    expect(verifyAdminCommandSignature(command, publicKey)).toBe(false)
  })

  it('rejects a malformed signature', () => {
    expect(verifyAdminCommandSignature({ ...command, signature: 'not-a-signature' }, publicKey)).toBe(false)
  })
})

describe('admin replay checks', () => {
  const now = new Date('2026-01-01T00:00:00.000Z')
  const base = {
    issuedAt: '2026-01-01T00:00:00.000Z',
    nonce: 'nonce-1',
    operator: 'admin-1',
    commandId: 'cmd-1',
    now,
    clockSkewSeconds: 300,
    nonceTtlSeconds: 600,
  }

  it('accepts a fresh command and computes nonce expiry', () => {
    expect(checkAdminReplay(base)).toEqual({ kind: 'OK', expiresAt: '2026-01-01T00:10:00.000Z' })
  })

  it('rejects commands outside the clock skew', () => {
    expect(checkAdminReplay({ ...base, issuedAt: '2025-12-31T23:50:00.000Z' })).toEqual({ kind: 'CLOCK_SKEW' })
    expect(checkAdminReplay({ ...base, issuedAt: '2026-01-01T00:10:00.000Z' })).toEqual({ kind: 'CLOCK_SKEW' })
    expect(checkAdminReplay({ ...base, issuedAt: 'not-a-date' })).toEqual({ kind: 'CLOCK_SKEW' })
  })

  it('rejects a duplicate operator and nonce', () => {
    expect(
      checkAdminReplay({
        ...base,
        existingNonce: {
          operator: 'admin-1',
          nonce: 'nonce-1',
          commandId: 'cmd-0',
          expiresAt: '2026-01-01T00:10:00.000Z',
        },
      }),
    ).toEqual({ kind: 'NONCE_REPLAY', commandId: 'cmd-0' })
  })

  it('allows the same nonce for a different operator', () => {
    expect(
      checkAdminReplay({
        ...base,
        existingNonce: {
          operator: 'admin-2',
          nonce: 'nonce-1',
          commandId: 'cmd-0',
          expiresAt: '2026-01-01T00:10:00.000Z',
        },
      }).kind,
    ).toBe('OK')
  })
})
