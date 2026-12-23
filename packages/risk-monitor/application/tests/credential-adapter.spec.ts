import { generateKeyPairSync } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { signAdminCommand, type AdminCommandFile } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  CredentialAdapter,
  RiskMonitorCredentialError,
  type CredentialProviderPort,
  type ResolvedCredentialValue,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

const SOURCE_REF = 'RISK_MONITOR_MYSQL_RO'
const WEBHOOK_REF = 'RISK_MONITOR_WEBHOOK'
const SSH_REF = 'RISK_MONITOR_SSH_RO'
const ADMIN_REF = 'RISK_MONITOR_ADMIN_SIGNING_KEY'
const SECRET_VALUE = 'test-only-secret-value'
const ROTATED_VALUE = 'test-only-rotated-value'

class MutableProvider implements CredentialProviderPort {
  readonly values = new Map<string, string>()
  readonly expiresAt = new Map<string, string>()
  readonly resolveDelays: number[] = []
  resolveCalls = 0
  describeCalls = 0
  failResolve: Error | null = null
  failDescribe: Error | null = null

  async resolve(credentialRef: string): Promise<ResolvedCredentialValue | undefined> {
    this.resolveCalls += 1
    if (this.failResolve !== null) throw this.failResolve
    const value = this.values.get(credentialRef)
    const delay = this.resolveDelays.shift()
    if (delay !== undefined && delay > 0) await new Promise(resolve => setTimeout(resolve, delay))
    if (value === undefined) return undefined
    const expiresAt = this.expiresAt.get(credentialRef)
    return expiresAt === undefined
      ? { value, source: 'memory' }
      : { value, source: 'memory', expiresAt }
  }

  describe(credentialRef: string) {
    this.describeCalls += 1
    if (this.failDescribe !== null) return Promise.reject(this.failDescribe)
    return Promise.resolve(this.values.has(credentialRef)
      ? { configured: true, source: 'memory', writable: true }
      : { configured: false, writable: true })
  }
}

function createAdapter(provider: CredentialProviderPort | null) {
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const adapter = new CredentialAdapter({
    provider: () => provider,
    audit,
    clock: new FixedClock(),
    idGenerator: new SequentialIdGenerator(),
    logger,
  })
  return { adapter, audit, logger }
}

describe('credential adapter', () => {
  it('resolves the current value on every access without caching across operations', async () => {
    const provider = new MutableProvider()
    provider.values.set(SOURCE_REF, SECRET_VALUE)
    const { adapter, audit, logger } = createAdapter(provider)
    expect(await adapter.resolveForAccess(SOURCE_REF, 'source')).toEqual({ value: SECRET_VALUE, source: 'memory' })
    provider.values.set(SOURCE_REF, ROTATED_VALUE)
    expect(await adapter.resolveForAccess(SOURCE_REF, 'source')).toEqual({ value: ROTATED_VALUE, source: 'memory' })
    expect(provider.resolveCalls).toBe(2)
    expect(audit.records).toHaveLength(0)
    const output = JSON.stringify({ audit: audit.records, logs: logger.entries })
    expect(output).not.toContain(SECRET_VALUE)
    expect(output).not.toContain(ROTATED_VALUE)
  })

  it('resolves source, target/SSH, and webhook references through the same adapter', async () => {
    const provider = new MutableProvider()
    provider.values.set(SOURCE_REF, SECRET_VALUE)
    provider.values.set(SSH_REF, 'test-only-ssh-value')
    provider.values.set(WEBHOOK_REF, 'test-only-webhook-value')
    const { adapter } = createAdapter(provider)
    expect((await adapter.resolveForAccess(SOURCE_REF, 'source')).value).toBe(SECRET_VALUE)
    expect((await adapter.resolveForAccess(SSH_REF, 'target')).value).toBe('test-only-ssh-value')
    expect((await adapter.resolveForAccess(WEBHOOK_REF, 'webhook')).value).toBe('test-only-webhook-value')
  })

  it('fails closed when the reference is missing, empty, invalid, or the service is unavailable', async () => {
    const provider = new MutableProvider()
    provider.values.set('RISK_MONITOR_EMPTY', '')
    const { adapter, audit } = createAdapter(provider)
    await expect(adapter.resolveForAccess('RISK_MONITOR_MISSING', 'source')).rejects.toMatchObject({
      code: 'CREDENTIAL_REF_NOT_CONFIGURED',
      credentialRef: 'RISK_MONITOR_MISSING',
    })
    await expect(adapter.resolveForAccess('RISK_MONITOR_EMPTY', 'source')).rejects.toMatchObject({
      code: 'CREDENTIAL_VALUE_INVALID',
    })
    await expect(adapter.resolveForAccess('plaintext-secret', 'source')).rejects.toMatchObject({
      code: 'CREDENTIAL_REF_INVALID',
    })
    const unavailable = createAdapter(null).adapter
    await expect(unavailable.resolveForAccess(SOURCE_REF, 'source')).rejects.toMatchObject({
      code: 'CREDENTIAL_SERVICE_UNAVAILABLE',
    })
    expect(audit.records.map(record => record.action)).toEqual([
      'credential.resolve', 'credential.resolve', 'credential.resolve',
    ])
    expect(audit.records.every(record => record.resultStatus === 'REJECTED')).toBe(true)
  })

  it('rejects expired credentials and revoked references without leaking values', async () => {
    const provider = new MutableProvider()
    provider.values.set(SOURCE_REF, SECRET_VALUE)
    provider.expiresAt.set(SOURCE_REF, '2025-12-31T23:59:59.999Z')
    const { adapter, audit, logger } = createAdapter(provider)
    await expect(adapter.resolveForAccess(SOURCE_REF, 'source')).rejects.toMatchObject({
      code: 'CREDENTIAL_EXPIRED',
      credentialRef: SOURCE_REF,
    })
    provider.expiresAt.set(SOURCE_REF, '2026-01-01T00:00:00.000Z')
    await expect(adapter.resolveForAccess(SOURCE_REF, 'source')).rejects.toMatchObject({ code: 'CREDENTIAL_EXPIRED' })
    provider.expiresAt.set(SOURCE_REF, 'not-a-timestamp')
    await expect(adapter.resolveForAccess(SOURCE_REF, 'source')).rejects.toMatchObject({ code: 'CREDENTIAL_VALUE_INVALID' })
    provider.expiresAt.set(SOURCE_REF, '2026-01-01T00:00:00.001Z')
    expect((await adapter.resolveForAccess(SOURCE_REF, 'source')).value).toBe(SECRET_VALUE)
    provider.values.delete(SOURCE_REF)
    await expect(adapter.resolveForAccess(SOURCE_REF, 'source')).rejects.toMatchObject({
      code: 'CREDENTIAL_REF_NOT_CONFIGURED',
      credentialRef: SOURCE_REF,
    })
    const rejected = audit.records.filter(record => record.action === 'credential.resolve')
    expect(rejected.map(record => record.resultStatus)).toEqual(['REJECTED', 'REJECTED', 'REJECTED', 'REJECTED'])
    expect(rejected.map(record => record.afterState)).toEqual([
      { credentialRef: SOURCE_REF, purpose: 'source', code: 'CREDENTIAL_EXPIRED' },
      { credentialRef: SOURCE_REF, purpose: 'source', code: 'CREDENTIAL_EXPIRED' },
      { credentialRef: SOURCE_REF, purpose: 'source', code: 'CREDENTIAL_VALUE_INVALID' },
      { credentialRef: SOURCE_REF, purpose: 'source', code: 'CREDENTIAL_REF_NOT_CONFIGURED' },
    ])
    expect(JSON.stringify({ audit: audit.records, logs: logger.entries })).not.toContain(SECRET_VALUE)
  })

  it('wraps provider failures without leaking secret text in errors, audit, or logs', async () => {
    const provider = new MutableProvider()
    provider.failResolve = new Error(`provider rejected ${SECRET_VALUE}`)
    const { adapter, audit, logger } = createAdapter(provider)
    let thrown: unknown
    try {
      await adapter.resolveForAccess(SOURCE_REF, 'source')
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeInstanceOf(RiskMonitorCredentialError)
    expect(thrown).toMatchObject({ code: 'CREDENTIAL_RESOLUTION_FAILED' })
    expect((thrown as Error).message).not.toContain(SECRET_VALUE)
    expect(JSON.stringify(audit.records)).not.toContain(SECRET_VALUE)
    expect(JSON.stringify(logger.entries)).not.toContain(SECRET_VALUE)
  })

  it('validates references with describe without resolving values', async () => {
    const provider = new MutableProvider()
    provider.values.set(SOURCE_REF, SECRET_VALUE)
    const { adapter } = createAdapter(provider)
    expect(await adapter.validateReference(SOURCE_REF)).toBeNull()
    expect(await adapter.isConfigured(SOURCE_REF)).toBe(true)
    expect(await adapter.validateReference('RISK_MONITOR_MISSING')).toMatchObject({ code: 'CREDENTIAL_REF_NOT_CONFIGURED' })
    expect(await adapter.validateReference('plaintext-secret')).toMatchObject({ code: 'CREDENTIAL_REF_INVALID' })
    expect(provider.resolveCalls).toBe(0)
    expect(provider.describeCalls).toBe(3)
    const unavailable = createAdapter(null).adapter
    expect(await unavailable.validateReference(SOURCE_REF)).toMatchObject({ code: 'CREDENTIAL_REF_NOT_CONFIGURED' })
  })

  it('audits rotation for tracked references only, with reference names and no values', async () => {
    const provider = new MutableProvider()
    provider.values.set(SOURCE_REF, ROTATED_VALUE)
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const adapter = new CredentialAdapter({
      provider: () => provider,
      audit,
      clock: new FixedClock(),
      idGenerator: new SequentialIdGenerator(),
      logger,
      configSnapshotIdProvider: () => 'snap-rotation',
    })
    await adapter.trackActiveCredentials([SOURCE_REF, WEBHOOK_REF], null)
    await adapter.handleReferenceUpdated(SOURCE_REF)
    await adapter.handleReferenceUpdated('RISK_MONITOR_UNTRACKED')
    expect(audit.records).toHaveLength(1)
    expect(audit.records[0]).toMatchObject({
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-host',
      action: 'credential.rotate',
      resultStatus: 'SUCCESS',
      at: '2026-01-01T00:00:00.000Z',
      configSnapshotId: 'snap-rotation',
      objectRefs: [{ type: 'credential_reference', id: SOURCE_REF }],
      afterState: { credentialRef: SOURCE_REF },
    })
    const output = JSON.stringify({ audit: audit.records, logs: logger.entries })
    expect(output).not.toContain(ROTATED_VALUE)
    expect(output).not.toContain(SECRET_VALUE)
  })

  it('resolves administrator signing keys by keyId and audits key-id rotation without key material', async () => {
    const first = generateKeyPairSync('ed25519')
    const second = generateKeyPairSync('ed25519')
    const firstPem = String(first.publicKey.export({ type: 'spki', format: 'pem' }))
    const secondPem = String(second.publicKey.export({ type: 'spki', format: 'pem' }))
    const firstPrivatePem = String(first.privateKey.export({ type: 'pkcs8', format: 'pem' }))
    const provider = new MutableProvider()
    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-1': firstPem } }))
    const { adapter, audit, logger } = createAdapter(provider)
    await adapter.trackActiveCredentials([ADMIN_REF], ADMIN_REF)
    const command: AdminCommandFile = {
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
      keyId: 'admin-key-1',
    }
    const signed = { ...command, signature: signAdminCommand(command, first.privateKey) }
    expect(await adapter.verifyAdminCommand(signed, ADMIN_REF)).toBe(true)
    expect(await adapter.verifyAdminCommand({ ...signed, reason: 'tampered' }, ADMIN_REF)).toBe(false)
    expect(await adapter.verifyAdminCommand({ ...signed, keyId: 'admin-key-2' }, ADMIN_REF)).toBe(false)

    await adapter.handleReferenceUpdated(ADMIN_REF)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate')).toHaveLength(0)

    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-1': firstPem, 'admin-key-2': secondPem } }))
    await adapter.handleReferenceUpdated(ADMIN_REF)
    const rotationAudit = audit.records.filter(record => record.action === 'admin.signing_key.rotate')
    expect(rotationAudit.map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'added' },
    ])
    expect(rotationAudit.every(record => record.resultStatus === 'SUCCESS')).toBe(true)
    expect(await adapter.verifyAdminCommand(signed, ADMIN_REF)).toBe(true)
    const secondSigned = { ...command, keyId: 'admin-key-2', signature: signAdminCommand({ ...command, keyId: 'admin-key-2' }, second.privateKey) }
    expect(await adapter.verifyAdminCommand(secondSigned, ADMIN_REF)).toBe(true)

    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-2': secondPem } }))
    await adapter.handleReferenceUpdated(ADMIN_REF)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate').map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'added' },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-1', change: 'removed', revoked: true },
    ])
    expect(await adapter.verifyAdminCommand(signed, ADMIN_REF)).toBe(false)
    await expect(adapter.resolveAdminSigningKey(ADMIN_REF, 'admin-key-1')).rejects.toMatchObject({
      code: 'SIGNING_KEY_NOT_FOUND',
    })
    await expect(adapter.resolveAdminSigningKey(ADMIN_REF, '')).rejects.toMatchObject({
      code: 'SIGNING_KEY_NOT_FOUND',
    })

    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-2': firstPem } }))
    await adapter.handleReferenceUpdated(ADMIN_REF)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate').map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'added' },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-1', change: 'removed', revoked: true },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'updated' },
    ])
    expect(await adapter.verifyAdminCommand(secondSigned, ADMIN_REF)).toBe(false)
    const rekeyedSecond = { ...command, keyId: 'admin-key-2', signature: signAdminCommand({ ...command, keyId: 'admin-key-2' }, first.privateKey) }
    expect(await adapter.verifyAdminCommand(rekeyedSecond, ADMIN_REF)).toBe(true)

    provider.values.set(ADMIN_REF, JSON.stringify({ keys: {} }))
    await adapter.handleReferenceUpdated(ADMIN_REF)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate').map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'added' },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-1', change: 'removed', revoked: true },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'updated' },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'removed', revoked: true },
    ])
    await expect(adapter.resolveAdminSigningKey(ADMIN_REF, 'admin-key-2')).rejects.toMatchObject({
      code: 'SIGNING_KEY_NOT_FOUND',
    })
    const output = JSON.stringify({ audit: audit.records, logs: logger.entries })
    expect(output).not.toContain(firstPem)
    expect(output).not.toContain(secondPem)
    expect(output).not.toContain(firstPrivatePem)
    expect(output).not.toContain('BEGIN PUBLIC KEY')
  })

  it('reports malformed signing keyrings with a structured failure and no key material', async () => {
    const provider = new MutableProvider()
    provider.values.set(ADMIN_REF, 'not-json-test-only')
    const { adapter, audit } = createAdapter(provider)
    await adapter.trackActiveCredentials([ADMIN_REF], ADMIN_REF)
    await expect(adapter.resolveAdminSigningKey(ADMIN_REF, 'admin-key-1')).rejects.toMatchObject({
      code: 'SIGNING_KEYRING_INVALID',
    })
    await adapter.handleReferenceUpdated(ADMIN_REF)
    const failure = audit.records.find(record => record.action === 'admin.signing_key.rotate')
    expect(failure).toMatchObject({ resultStatus: 'FAILED', afterState: { credentialRef: ADMIN_REF, code: 'SIGNING_KEYRING_INVALID' } })
    expect(JSON.stringify(audit.records)).not.toContain('not-json-test-only')
  })

  it('audits all current signing key ids on the first successful event after baseline resolution fails', async () => {
    const pair = generateKeyPairSync('ed25519')
    const pem = String(pair.publicKey.export({ type: 'spki', format: 'pem' }))
    const provider = new MutableProvider()
    provider.values.set(ADMIN_REF, 'not-json-test-only')
    const { adapter, audit, logger } = createAdapter(provider)
    await adapter.trackActiveCredentials([ADMIN_REF], ADMIN_REF)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate')).toHaveLength(0)
    expect(logger.entries.some(entry => entry.level === 'warn' && entry.message.includes('baseline unavailable'))).toBe(true)
    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-1': pem } }))
    await adapter.handleReferenceUpdated(ADMIN_REF)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate').map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-1', change: 'added' },
    ])
    await adapter.handleReferenceUpdated(ADMIN_REF)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate')).toHaveLength(1)
    expect(JSON.stringify({ audit: audit.records, logs: logger.entries })).not.toContain(pem)
  })

  it('rejects private key material in signing keyrings', async () => {
    const pair = generateKeyPairSync('ed25519')
    const privatePem = String(pair.privateKey.export({ type: 'pkcs8', format: 'pem' }))
    const provider = new MutableProvider()
    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-1': privatePem } }))
    const { adapter, audit, logger } = createAdapter(provider)
    await expect(adapter.resolveAdminSigningKey(ADMIN_REF, 'admin-key-1')).rejects.toMatchObject({
      code: 'SIGNING_KEYRING_INVALID',
      message: 'Administrator signing keyring entries must contain public keys only',
    })
    const output = JSON.stringify({ audit: audit.records, logs: logger.entries })
    expect(output).not.toContain('PRIVATE KEY')
    expect(output).not.toContain(privatePem)
  })

  it('serializes concurrent rotation events so keyring differences apply in order', async () => {
    const first = generateKeyPairSync('ed25519')
    const second = generateKeyPairSync('ed25519')
    const firstPem = String(first.publicKey.export({ type: 'spki', format: 'pem' }))
    const secondPem = String(second.publicKey.export({ type: 'spki', format: 'pem' }))
    const provider = new MutableProvider()
    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-1': firstPem } }))
    const { adapter, audit } = createAdapter(provider)
    await adapter.trackActiveCredentials([ADMIN_REF], ADMIN_REF)
    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-1': firstPem, 'admin-key-2': secondPem } }))
    provider.resolveDelays.push(20, 0)
    const firstEvent = adapter.handleReferenceUpdated(ADMIN_REF)
    await new Promise(resolve => setTimeout(resolve, 1))
    provider.values.set(ADMIN_REF, JSON.stringify({ keys: { 'admin-key-2': secondPem } }))
    const secondEvent = adapter.handleReferenceUpdated(ADMIN_REF)
    await Promise.all([firstEvent, secondEvent])
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate').map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'added' },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-1', change: 'removed', revoked: true },
    ])
  })
})
