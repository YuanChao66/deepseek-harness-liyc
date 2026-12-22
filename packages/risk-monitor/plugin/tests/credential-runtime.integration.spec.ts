import { createHash, generateKeyPairSync } from 'node:crypto'
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import { credentialRef, type CredentialProvider } from '@deepseek-ai/dsh-credentials'
import { RiskMonitorBusinessConfigError, type ToolRegistrarPort } from '@deepseek-ai/dsh-risk-monitor-application'
import { canonicalizeJson, signAdminCommand, type AdminCommandFile } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  RecordingToolUseCases,
  SequentialIdGenerator,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryCredentials } from '../../../credentials/credentials/tests/memory.ts'
import { createRiskMonitorRuntime } from '../src/runtime.ts'

const SAMPLE_BUSINESS_CONFIG = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const ISSUED_AT = '2026-01-01T00:00:00.000Z'
const MYSQL_REF = 'RISK_MONITOR_MYSQL_RO'
const MYSQL_V2_REF = 'RISK_MONITOR_MYSQL_RO_V2'
const WEBHOOK_REF = 'RISK_MONITOR_WEBHOOK'
const ADMIN_REF = 'RISK_MONITOR_ADMIN_SIGNING_KEY'
const MYSQL_VALUE = 'test-only-mysql-secret'
const MYSQL_ROTATED_VALUE = 'test-only-mysql-rotated-secret'
const MYSQL_OLD_REF_ROTATED_VALUE = 'test-only-mysql-old-ref-rotated-secret'
const MYSQL_V2_VALUE = 'test-only-mysql-v2-secret'
const WEBHOOK_VALUE = 'test-only-webhook-secret'
const tempDirs: string[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-credential-runtime-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function realConfig(dir: string, businessConfigPath: string, signingKeyRef: string | null) {
  return makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    businessConfigPath,
    admin: {
      authMode: 'OS_ACL',
      commandDir: join(dir, 'admin'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: ['CONFIG_RELOAD'],
      signingKeyRef,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
  })
}

function recordingRegistrar(calls: string[]): ToolRegistrarPort {
  return {
    registerAll: async () => { calls.push('tools.registerAll') },
    unregisterAll: async () => { calls.push('tools.unregisterAll') },
  }
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

function reloadCommand(expectedVersion: number) {
  const payload = { expectedVersion, reason: 'reload with changed reference' }
  return {
    commandId: 'cmd-credential-reload',
    schemaVersion: '1.0',
    operationType: 'CONFIG_RELOAD',
    targetId: 'business-config',
    operator: 'admin-1',
    reason: payload.reason,
    expectedVersion,
    payload,
    issuedAt: ISSUED_AT,
    nonce: 'nonce-credential-reload',
    payloadHash: sha256Json(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
  }
}

async function waitForAudit(audit: RecordingAuditPort, predicate: (record: RecordingAuditPort['records'][number]) => boolean, count: number): Promise<void> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (audit.records.filter(predicate).length >= count) return
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  throw new Error('Timed out waiting for credential audit record')
}

async function seededContext(seed: Record<string, string>): Promise<{ ctx: Context; credentials: CredentialProvider }> {
  const ctx = new Context()
  await ctx.plugin(MemoryCredentials, seed)
  const credentials = ctx.get('credentials')
  if (credentials === undefined) throw new Error('MemoryCredentials did not register')
  return { ctx, credentials }
}

function signingCommand(keyId: string, privateKey: Parameters<typeof signAdminCommand>[1]): AdminCommandFile {
  const unsigned = {
    commandId: `cmd-${keyId}`,
    schemaVersion: '1.0',
    operationType: 'RISK_CYCLE_CLOSE' as const,
    targetId: 'rc-1',
    operator: 'admin-1',
    reason: 'manual close',
    expectedVersion: 1,
    payload: { reason: 'manual close', expectedVersion: 1 },
    issuedAt: ISSUED_AT,
    nonce: `nonce-${keyId}`,
    payloadHash: 'c'.repeat(64),
    authMode: 'SIGNATURE' as const,
    signature: 'placeholder',
    keyId,
  }
  return { ...unsigned, signature: signAdminCommand(unsigned, privateKey) }
}

describe('risk-monitor credential runtime integration', () => {
  it('fails closed at startup when the optional credentials service is absent', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    await writeFile(configPath, await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8'), 'utf8')
    const runtime = createRiskMonitorRuntime(new Context(), {
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar([]),
      toolUseCases: new RecordingToolUseCases(),
      clock: new FixedClock(),
      idGenerator: new SequentialIdGenerator(),
    })
    let failure: unknown
    try {
      await runtime.start(realConfig(dir, configPath, null))
    } catch (error) {
      failure = error
    }
    expect(failure).toBeInstanceOf(RiskMonitorBusinessConfigError)
    const issues = (failure as RiskMonitorBusinessConfigError).issues
    expect(issues).toContainEqual(expect.objectContaining({
      code: 'CREDENTIAL_REF_NOT_CONFIGURED',
      path: 'sources.src-mysql-tx.credentialRef',
    }))
    expect(runtime.state).toBe('failed')
  })

  it('resolves current values per access, keeps references stable across rotation and reload, and audits without secrets', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    await writeFile(configPath, sample, 'utf8')
    const first = generateKeyPairSync('ed25519')
    const second = generateKeyPairSync('ed25519')
    const firstPem = String(first.publicKey.export({ type: 'spki', format: 'pem' }))
    const secondPem = String(second.publicKey.export({ type: 'spki', format: 'pem' }))
    const firstPrivatePem = String(first.privateKey.export({ type: 'pkcs8', format: 'pem' }))
    const initialKeyring = JSON.stringify({ keys: { 'admin-key-1': firstPem } })
    const { ctx, credentials } = await seededContext({
      [MYSQL_REF]: MYSQL_VALUE,
      [MYSQL_V2_REF]: MYSQL_V2_VALUE,
      [WEBHOOK_REF]: WEBHOOK_VALUE,
      [ADMIN_REF]: initialKeyring,
    })
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const runtime = createRiskMonitorRuntime(ctx, {
      audit,
      logger,
      tools: recordingRegistrar([]),
      toolUseCases: new RecordingToolUseCases(),
      clock: new FixedClock(),
      idGenerator: new SequentialIdGenerator(),
    })
    await runtime.start(realConfig(dir, configPath, ADMIN_REF))
    const v1 = await runtime.getActiveSnapshot()
    expect(v1).toMatchObject({ version: 1, status: 'ACTIVE' })
    expect(v1?.credentialRefs).toEqual([ADMIN_REF, MYSQL_REF, WEBHOOK_REF].sort())
    expect(JSON.stringify(v1)).not.toContain(MYSQL_VALUE)
    expect(JSON.stringify(v1)).not.toContain('BEGIN PUBLIC KEY')

    const taskBinding = await runtime.configService.bindNewWork()
    expect(taskBinding.snapshot.version).toBe(1)
    expect(taskBinding.config.sources[0]?.credentialRef).toBe(MYSQL_REF)
    expect((await runtime.credentialAdapter.resolveForAccess(MYSQL_REF, 'source')).value).toBe(MYSQL_VALUE)

    await credentials.set(credentialRef(MYSQL_REF), MYSQL_ROTATED_VALUE)
    await waitForAudit(audit, record => record.action === 'credential.rotate', 1)
    expect((await runtime.credentialAdapter.resolveForAccess(MYSQL_REF, 'source')).value).toBe(MYSQL_ROTATED_VALUE)
    const stillBound = await runtime.configService.resolveBinding(taskBinding.snapshot.configSnapshotId)
    expect(stillBound.snapshot.version).toBe(1)
    expect(stillBound.config.sources[0]?.credentialRef).toBe(MYSQL_REF)
    expect((await runtime.credentialAdapter.resolveForAccess(MYSQL_REF, 'source')).value).toBe(MYSQL_ROTATED_VALUE)

    await credentials.set(credentialRef(MYSQL_REF), `${MYSQL_ROTATED_VALUE}-next`)
    await waitForAudit(audit, record => record.action === 'credential.rotate', 2)
    expect((await runtime.credentialAdapter.resolveForAccess(MYSQL_REF, 'source')).value).toBe(`${MYSQL_ROTATED_VALUE}-next`)
    expect((await runtime.getActiveSnapshot())?.version).toBe(1)

    const rotatedConfig = sample.replace(`credentialRef: ${MYSQL_REF}`, `credentialRef: ${MYSQL_V2_REF}`)
    await writeFile(configPath, rotatedConfig, 'utf8')
    const reload = await runtime.adminCommands.handle(reloadCommand(1))
    expect(reload.status).toBe('COMPLETED')
    expect(reload.result).toMatchObject({ version: 2 })
    const resolvedTaskBinding = await runtime.configService.resolveBinding(taskBinding.snapshot.configSnapshotId)
    expect(resolvedTaskBinding.config.sources[0]?.credentialRef).toBe(MYSQL_REF)
    const v2Binding = await runtime.configService.bindNewWork()
    expect(v2Binding.snapshot.version).toBe(2)
    expect(v2Binding.config.sources[0]?.credentialRef).toBe(MYSQL_V2_REF)
    expect((await runtime.credentialAdapter.resolveForAccess(MYSQL_V2_REF, 'source')).value).toBe(MYSQL_V2_VALUE)

    await credentials.set(credentialRef(MYSQL_REF), MYSQL_OLD_REF_ROTATED_VALUE)
    await waitForAudit(audit, record => record.action === 'credential.rotate' && record.objectRefs[0]?.id === MYSQL_REF, 3)
    expect((await runtime.credentialAdapter.resolveForAccess(MYSQL_REF, 'source')).value).toBe(MYSQL_OLD_REF_ROTATED_VALUE)
    const oldBinding = await runtime.configService.resolveBinding(taskBinding.snapshot.configSnapshotId)
    expect(oldBinding.config.sources[0]?.credentialRef).toBe(MYSQL_REF)

    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate')).toHaveLength(0)
    await credentials.set(credentialRef(ADMIN_REF), JSON.stringify({ keys: { 'admin-key-1': firstPem, 'admin-key-2': secondPem } }))
    await waitForAudit(audit, record => record.action === 'admin.signing_key.rotate' && record.resultStatus === 'SUCCESS', 1)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate').map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'added' },
    ])
    const firstCommand = signingCommand('admin-key-1', first.privateKey)
    const secondCommand = signingCommand('admin-key-2', second.privateKey)
    expect(await runtime.credentialAdapter.verifyAdminCommand(firstCommand, ADMIN_REF)).toBe(true)
    expect(await runtime.credentialAdapter.verifyAdminCommand(secondCommand, ADMIN_REF)).toBe(true)
    expect((await runtime.credentialAdapter.resolveAdminSigningKey(ADMIN_REF, 'admin-key-2')).publicKeyPem).toBe(secondPem)

    await credentials.set(credentialRef(ADMIN_REF), JSON.stringify({ keys: { 'admin-key-2': secondPem } }))
    await waitForAudit(audit, record => record.action === 'admin.signing_key.rotate' && record.afterState?.change === 'removed', 1)
    expect(audit.records.filter(record => record.action === 'admin.signing_key.rotate').map(record => record.afterState)).toEqual([
      { credentialRef: ADMIN_REF, keyId: 'admin-key-2', change: 'added' },
      { credentialRef: ADMIN_REF, keyId: 'admin-key-1', change: 'removed', revoked: true },
    ])
    expect(await runtime.credentialAdapter.verifyAdminCommand(firstCommand, ADMIN_REF)).toBe(false)
    expect(await runtime.credentialAdapter.verifyAdminCommand(secondCommand, ADMIN_REF)).toBe(true)
    await expect(runtime.credentialAdapter.resolveAdminSigningKey(ADMIN_REF, 'admin-key-1')).rejects.toMatchObject({
      code: 'SIGNING_KEY_NOT_FOUND',
    })

    await credentials.unset(credentialRef(WEBHOOK_REF))
    await waitForAudit(audit, record => record.action === 'credential.rotate' && record.objectRefs[0]?.id === WEBHOOK_REF, 1)
    await expect(runtime.credentialAdapter.resolveForAccess(WEBHOOK_REF, 'webhook')).rejects.toMatchObject({
      code: 'CREDENTIAL_REF_NOT_CONFIGURED',
      credentialRef: WEBHOOK_REF,
    })
    const rejectedReload = await runtime.adminCommands.handle({
      ...reloadCommand(2),
      commandId: 'cmd-credential-reload-missing',
      nonce: 'nonce-credential-reload-missing',
    })
    expect(rejectedReload.status).toBe('REJECTED')
    expect(rejectedReload.error).toMatchObject({ code: 'VALIDATION_ERROR' })
    expect((await runtime.getActiveSnapshot())?.version).toBe(2)
    expect(audit.records.some(record => record.action === 'credential.resolve' && record.resultStatus === 'REJECTED')).toBe(true)
    await runtime.stop()

    const secrets = [
      MYSQL_VALUE, MYSQL_ROTATED_VALUE, MYSQL_OLD_REF_ROTATED_VALUE, MYSQL_V2_VALUE,
      WEBHOOK_VALUE, firstPem, secondPem, firstPrivatePem,
    ]
    const auditJson = JSON.stringify(audit.records)
    const logJson = JSON.stringify(logger.entries)
    const rotationAudit = audit.records.filter(record => record.action === 'credential.rotate')
    expect(rotationAudit.length).toBeGreaterThanOrEqual(4)
    expect(rotationAudit.every(record => record.afterState !== null && record.afterState !== undefined)).toBe(true)
    expect(audit.records.some(record => record.action === 'admin.signing_key.rotate' && record.resultStatus === 'SUCCESS')).toBe(true)
    for (const secret of secrets) {
      expect(auditJson).not.toContain(secret)
      expect(logJson).not.toContain(secret)
    }
    const snapshotDirectory = join(dir, 'config-snapshots')
    for (const name of await readdir(snapshotDirectory)) {
      const snapshotContent = await readFile(join(snapshotDirectory, name), 'utf8')
      for (const secret of secrets) expect(snapshotContent).not.toContain(secret)
    }
    const db = new DatabaseSync(join(dir, 'risk-monitor.sqlite'))
    try {
      const auditRows = JSON.stringify(db.prepare('SELECT * FROM audit_log').all())
      const snapshotRows = JSON.stringify(db.prepare('SELECT * FROM config_snapshot').all())
      for (const secret of secrets) {
        expect(auditRows).not.toContain(secret)
        expect(snapshotRows).not.toContain(secret)
      }
      const versions = db.prepare('SELECT version FROM config_snapshot ORDER BY version').all()
      expect(versions).toEqual([{ version: 1 }, { version: 2 }])
    } finally {
      db.close()
    }
  })
})
