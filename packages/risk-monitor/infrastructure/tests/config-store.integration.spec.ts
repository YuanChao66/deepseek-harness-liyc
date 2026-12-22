import { createHash } from 'node:crypto'
import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  AdminCommandService,
  ConfigService,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { bindConfigSnapshotId, canonicalizeJson, type BusinessConfig, type DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  FileConfigSnapshotContentAdapter,
  SqlitePersistenceAdapter,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-p3-config-'))
  dirs.push(dir)
  return dir
}

function createAdapter(sqlitePath: string): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, () => '2026-01-01T00:00:00.000Z')
  adapters.push(adapter)
  return adapter
}

function runtimeConfigWithBothCommands(): DshRuntimeConfig {
  const base = makeTestRuntimeConfig()
  return { ...base, admin: { ...base.admin, allowedCommands: ['CONFIG_RELOAD', 'CONFIG_ROLLBACK'] } }
}

async function createService(
  adapter: SqlitePersistenceAdapter,
  dataDir: string,
  loader: () => Promise<BusinessConfig>,
  runtimeConfig: DshRuntimeConfig = makeTestRuntimeConfig(),
  idGenerator: SequentialIdGenerator = new SequentialIdGenerator(),
) {
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const clock = new FixedClock()
  const content = new FileConfigSnapshotContentAdapter(dataDir)
  const configService = new ConfigService({
    loader: { loadAndValidate: loader },
    content,
    runtimeConfig: () => runtimeConfig,
    store: adapter,
    audit,
    clock,
    idGenerator,
    logger,
  })
  const admin = new AdminCommandService({
    configService,
    store: adapter,
    audit,
    clock,
    idGenerator,
    logger,
    runtimeConfig: () => runtimeConfig,
  })
  return { configService, admin, audit, logger, content }
}

function payloadHash(payload: Record<string, unknown>): string {
  return createHash('sha256').update(canonicalizeJson(payload), 'utf8').digest('hex')
}

function reloadCommand(expectedVersion: number, reason: string, commandId = 'cmd-1', nonce = 'nonce-1') {
  const payload = { expectedVersion, reason }
  return {
    commandId,
    schemaVersion: '1.0',
    operationType: 'CONFIG_RELOAD',
    targetId: 'business-config',
    operator: 'admin-1',
    reason,
    expectedVersion,
    payload,
    issuedAt: '2026-01-01T00:00:00.000Z',
    nonce,
    payloadHash: payloadHash(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
  }
}

function changedConfig(): BusinessConfig {
  const next = structuredClone(makeTestBusinessConfig())
  next.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
  return next
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

describe('risk-monitor P3 config persistence integration', () => {
  it('persists active snapshot and content across a store reopen', async () => {
    const dir = await tempDir()
    const dataDir = join(dir, 'data')
    const sqlitePath = join(dataDir, 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const first = await createService(adapter, dataDir, async () => makeTestBusinessConfig())
    await first.configService.loadAndValidate()
    await first.configService.activateInitialSnapshot()
    const active = await first.configService.getActiveSnapshot()
    expect(active?.version).toBe(1)
    await adapter.close()

    const reopened = createAdapter(sqlitePath)
    await reopened.openAndMigrate()
    const second = await createService(reopened, dataDir, async () => makeTestBusinessConfig())
    await second.configService.loadAndValidate()
    const reused = await second.configService.activateInitialSnapshot()
    expect(reused.configSnapshotId).toBe(active?.configSnapshotId)
    expect(reused.version).toBe(1)
    expect((await second.configService.getActiveSnapshot())?.configSnapshotId).toBe(active?.configSnapshotId)
    const binding = await second.configService.resolveBinding(active!.configSnapshotId)
    expect(binding.snapshot.version).toBe(1)
    expect(binding.config).toEqual(bindConfigSnapshotId(makeTestBusinessConfig(), active!.configSnapshotId))
    expect(await second.configService.listSnapshots()).toHaveLength(1)
  })

  it('persists reload and rollback history, audit records, and immutable snapshot content', async () => {
    const dir = await tempDir()
    const dataDir = join(dir, 'data')
    const sqlitePath = join(dataDir, 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    let current = makeTestBusinessConfig()
    const service = await createService(adapter, dataDir, async () => current, runtimeConfigWithBothCommands())
    await service.configService.loadAndValidate()
    await service.configService.activateInitialSnapshot()
    current = changedConfig()
    const reload = await service.admin.handle(reloadCommand(1, 'hot fix'))
    expect(reload.status).toBe('COMPLETED')
    expect(reload.result).toMatchObject({ version: 2 })
    const v1 = await service.configService.getSnapshotByVersion(1)
    const v2 = await service.configService.getSnapshotByVersion(2)
    const rollbackPayload = { targetVersion: 1, reason: 'regression' }
    const rollback = await service.admin.handle({
      ...reloadCommand(2, 'regression', 'cmd-2', 'nonce-2'),
      operationType: 'CONFIG_ROLLBACK',
      payload: rollbackPayload,
      payloadHash: payloadHash(rollbackPayload),
    })
    expect(rollback.status).toBe('COMPLETED')
    expect(rollback.result).toMatchObject({ version: 3 })
    expect(await service.configService.getSnapshotByVersion(1)).toEqual(v1)
    expect((await service.configService.getSnapshotByVersion(2))?.status).toBe('ROLLED_BACK')
    expect((await service.configService.getSnapshotByVersion(2))?.configSnapshotId).toBe(v2?.configSnapshotId)
    const v3 = await service.configService.getSnapshotByVersion(3)
    expect(v3).toMatchObject({ status: 'ACTIVE', rolledBackFrom: v2?.configSnapshotId, businessConfigHash: v1?.businessConfigHash })
    expect((await service.configService.resolveBinding(v3!.configSnapshotId)).config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO')
    expect((await service.configService.resolveBinding(v2!.configSnapshotId)).config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO_V2')
    expect((await adapter.getAdminCommand('cmd-1'))?.status).toBe('COMPLETED')
    expect((await adapter.getAdminCommand('cmd-2'))?.status).toBe('COMPLETED')
    expect(await adapter.getAdminNonce('admin-1', 'nonce-1')).not.toBeNull()

    const db = new DatabaseSync(sqlitePath, { readOnly: true })
    try {
      const auditRows = db.prepare('SELECT action, result_status, before_state_json, after_state_json, config_snapshot_id FROM audit_log ORDER BY rowid').all() as Array<Record<string, unknown>>
      expect(auditRows.map(row => row.action)).toEqual([
        'config.activate',
        'config.reload',
        'config.rollback',
      ])
      expect(auditRows.every(row => row.result_status === 'SUCCESS')).toBe(true)
      const auditJson = JSON.stringify(auditRows)
      expect(auditJson).not.toContain('SELECT transaction_id')
      expect(auditJson).not.toContain('RISK_MONITOR_')
      const snapshotRows = db.prepare('SELECT version, status, credential_refs_json FROM config_snapshot ORDER BY version').all() as Array<Record<string, unknown>>
      expect(snapshotRows.map(row => row.status)).toEqual(['SUPERSEDED', 'ROLLED_BACK', 'ACTIVE'])
      expect(JSON.stringify(snapshotRows)).not.toContain('SELECT transaction_id')
    } finally {
      db.close()
    }
  })

  it('serializes concurrent reloads with optimistic version checking', async () => {
    const dir = await tempDir()
    const dataDir = join(dir, 'data')
    const sqlitePath = join(dataDir, 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    let current = makeTestBusinessConfig()
    const idGenerator = new SequentialIdGenerator()
    const first = await createService(adapter, dataDir, async () => current, makeTestRuntimeConfig(), idGenerator)
    await first.configService.loadAndValidate()
    await first.configService.activateInitialSnapshot()
    current = changedConfig()
    const second = await createService(adapter, dataDir, async () => current, makeTestRuntimeConfig(), idGenerator)
    const [left, right] = await Promise.all([
      first.configService.reload({ expectedVersion: 1, reason: 'left', operator: 'admin-1' }),
      second.configService.reload({ expectedVersion: 1, reason: 'right', operator: 'admin-2' }),
    ])
    const errors = [left.error?.code ?? null, right.error?.code ?? null].sort()
    expect(errors).toEqual(['CONFLICT', null])
    const snapshots = await first.configService.listSnapshots()
    expect(snapshots.map(snapshot => snapshot.version)).toEqual([1, 2])
    expect(snapshots.filter(snapshot => snapshot.status === 'ACTIVE')).toHaveLength(1)
    expect(snapshots.filter(snapshot => snapshot.status === 'SUPERSEDED')).toHaveLength(1)
  })

  it('rejects configuration commits that violate active and version invariants', async () => {
    const dir = await tempDir()
    const dataDir = join(dir, 'data')
    const sqlitePath = join(dataDir, 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const service = await createService(adapter, dataDir, async () => makeTestBusinessConfig())
    await service.configService.loadAndValidate()
    await service.configService.activateInitialSnapshot()
    const active = await service.configService.getActiveSnapshot()
    const baseAudit = service.audit.records[0]
    if (active === null || baseAudit === undefined) throw new Error('expected an active snapshot and activation audit')
    const next = { ...active, configSnapshotId: 'config-invariant', version: 2 }
    const audit = { ...baseAudit, auditId: 'audit-invariant' }
    await expect(adapter.commitConfigSnapshot({
      next,
      expectedActiveVersion: 1,
      previousActiveStatus: null,
      audit,
    })).rejects.toMatchObject({ code: 'CONFLICT' })
    await expect(adapter.commitConfigSnapshot({
      next: { ...next, version: 1 },
      expectedActiveVersion: 1,
      previousActiveStatus: 'SUPERSEDED',
      audit,
    })).rejects.toMatchObject({ code: 'CONFLICT' })
    const emptyAdapter = createAdapter(join(await tempDir(), 'data', 'risk-monitor.sqlite'))
    await emptyAdapter.openAndMigrate()
    await expect(emptyAdapter.commitConfigSnapshot({
      next,
      expectedActiveVersion: null,
      previousActiveStatus: 'SUPERSEDED',
      audit,
    })).rejects.toMatchObject({ code: 'CONFLICT' })
    expect(await emptyAdapter.listConfigSnapshots()).toHaveLength(0)
    expect((await service.configService.getActiveSnapshot())?.version).toBe(1)
    expect(await service.configService.listSnapshots()).toHaveLength(1)
  })

  it('keeps administrator command idempotency and replay records in SQLite', async () => {
    const dir = await tempDir()
    const dataDir = join(dir, 'data')
    const sqlitePath = join(dataDir, 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    let current = makeTestBusinessConfig()
    const service = await createService(adapter, dataDir, async () => current)
    await service.configService.loadAndValidate()
    await service.configService.activateInitialSnapshot()
    current = changedConfig()
    const command = reloadCommand(1, 'hot fix')
    const first = await service.admin.handle(command)
    expect(first.status).toBe('COMPLETED')
    const repeated = await service.admin.handle(command)
    expect(repeated).toEqual(first)
    const replay = await service.admin.handle(reloadCommand(2, 'replay', 'cmd-2', 'nonce-1'))
    expect(replay.status).toBe('REJECTED')
    expect(replay.error?.code).toBe('REPLAY_DETECTED')
    expect((await service.configService.listSnapshots()).map(snapshot => snapshot.version)).toEqual([1, 2])
    await adapter.close()
    const reopened = createAdapter(sqlitePath)
    await reopened.openAndMigrate()
    expect((await reopened.getAdminCommand('cmd-1'))?.status).toBe('COMPLETED')
    expect(await reopened.getAdminNonce('admin-1', 'nonce-1')).not.toBeNull()
  })
})
