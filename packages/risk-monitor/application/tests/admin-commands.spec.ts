import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  AdminCommandService,
  ConfigService,
  InMemoryConfigStore,
  RiskMonitorBusinessConfigError,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { canonicalizeJson, type BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

const clock = new FixedClock()
const issuedAt = '2026-01-01T00:00:00.000Z'

function hashPayload(payload: Record<string, unknown>): string {
  return createHash('sha256').update(canonicalizeJson(payload), 'utf8').digest('hex')
}

function reloadPayload(expectedVersion: number, reason = 'hot fix'): Record<string, unknown> {
  return { expectedVersion, reason }
}

function rollbackPayload(targetVersion: number, reason = 'regression'): Record<string, unknown> {
  return { targetVersion, reason }
}

function command(
  operationType: 'CONFIG_RELOAD' | 'CONFIG_ROLLBACK',
  payload: Record<string, unknown>,
  overrides: Record<string, unknown> = {},
) {
  return {
    commandId: 'cmd-1',
    schemaVersion: '1.0',
    operationType,
    targetId: 'business-config',
    operator: 'admin-1',
    reason: String(payload.reason),
    expectedVersion: Number(payload.expectedVersion),
    payload,
    issuedAt,
    nonce: 'nonce-1',
    payloadHash: hashPayload(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
    ...overrides,
  }
}

function changedConfig(): BusinessConfig {
  const next = structuredClone(makeTestBusinessConfig())
  next.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
  return next
}

async function setup(options: {
  config?: () => BusinessConfig
  runtimeConfig?: ReturnType<typeof makeTestRuntimeConfig>
  omitAdminRuntimeConfig?: boolean
} = {}) {
  let current = options.config?.() ?? makeTestBusinessConfig()
  let loaderError: RiskMonitorBusinessConfigError | null = null
  const runtimeConfig = options.runtimeConfig ?? makeTestRuntimeConfig()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const store = new InMemoryConfigStore()
  const configService = new ConfigService({
    loader: {
      loadAndValidate: async () => {
        if (loaderError !== null) throw loaderError
        return current
      },
    },
    runtimeConfig: () => runtimeConfig,
    store,
    audit,
    clock,
    idGenerator: new SequentialIdGenerator(),
    logger,
  })
  await configService.loadAndValidate()
  await configService.activateInitialSnapshot()
  const admin = new AdminCommandService({
    configService,
    store,
    audit,
    clock,
    idGenerator: new SequentialIdGenerator(),
    logger,
    ...(options.omitAdminRuntimeConfig === true ? {} : { runtimeConfig: () => runtimeConfig }),
  })
  return {
    admin,
    configService,
    store,
    audit,
    logger,
    setConfig: (next: BusinessConfig) => { current = next },
    failLoader: (error: RiskMonitorBusinessConfigError | null) => { loaderError = error },
  }
}

function withBothCommands(): ReturnType<typeof makeTestRuntimeConfig> {
  const config = makeTestRuntimeConfig()
  return { ...config, admin: { ...config.admin, allowedCommands: ['CONFIG_RELOAD', 'CONFIG_ROLLBACK'] } }
}

describe('AdminCommandService CONFIG_RELOAD', () => {
  it('switches to a new snapshot version and records an administrator audit entry', async () => {
    const { admin, configService, store, audit, setConfig } = await setup()
    setConfig(changedConfig())
    const result = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    expect(result.status).toBe('COMPLETED')
    expect(result.error).toBeNull()
    expect(result.result).toMatchObject({ version: 2 })
    const active = await configService.getActiveSnapshot()
    expect(active?.version).toBe(2)
    expect(result.result?.configSnapshotId).toBe(active?.configSnapshotId)
    expect((await store.getAdminCommand('cmd-1'))?.status).toBe('COMPLETED')
    const entry = audit.records.at(-1)
    expect(entry).toMatchObject({
      action: 'config.reload',
      actorType: 'ADMIN',
      actorId: 'admin-1',
      requestId: 'cmd-1',
      resultStatus: 'SUCCESS',
      configSnapshotId: active?.configSnapshotId,
    })
  })

  it('returns the original result for a repeated commandId and payloadHash', async () => {
    const { admin, configService, setConfig } = await setup()
    setConfig(changedConfig())
    const first = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    const second = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    expect(second).toEqual(first)
    expect(await configService.listSnapshots()).toHaveLength(2)
  })

  it('rejects a repeated commandId with a different payloadHash', async () => {
    const { admin, configService, setConfig } = await setup()
    setConfig(changedConfig())
    await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    const conflict = await admin.handle(command('CONFIG_RELOAD', reloadPayload(2, 'other')))
    expect(conflict.status).toBe('REJECTED')
    expect(conflict.error?.code).toBe('IDEMPOTENCY_CONFLICT')
    expect(await configService.listSnapshots()).toHaveLength(2)
  })

  it('rejects a replayed nonce from another command', async () => {
    const { admin, configService, setConfig } = await setup()
    setConfig(changedConfig())
    await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    const replay = await admin.handle(command('CONFIG_RELOAD', reloadPayload(2, 'again'), { commandId: 'cmd-2' }))
    expect(replay.status).toBe('REJECTED')
    expect(replay.error?.code).toBe('REPLAY_DETECTED')
    expect(await configService.listSnapshots()).toHaveLength(2)
  })

  it('rejects a payload hash mismatch and persists the rejected command', async () => {
    const { admin, configService, store } = await setup()
    const result = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1), { payloadHash: '0'.repeat(64) }))
    expect(result.status).toBe('REJECTED')
    expect(result.error?.code).toBe('VALIDATION_ERROR')
    expect((await store.getAdminCommand('cmd-1'))?.status).toBe('REJECTED')
    expect(await configService.listSnapshots()).toHaveLength(1)
  })

  it('rejects an invalid payload with a validation error and keeps the active snapshot', async () => {
    const { admin, configService } = await setup()
    const invalidPayload = { expectedVersion: 1 }
    const result = await admin.handle(command('CONFIG_RELOAD', invalidPayload))
    expect(result.status).toBe('REJECTED')
    expect(result.error?.code).toBe('VALIDATION_ERROR')
    expect((await configService.getActiveSnapshot())?.version).toBe(1)
  })

  it('rejects a stale expectedVersion with CONFLICT', async () => {
    const { admin, configService, setConfig } = await setup()
    setConfig(changedConfig())
    await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    const stale = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1, 'stale'), { commandId: 'cmd-2', nonce: 'nonce-2' }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect(await configService.listSnapshots()).toHaveLength(2)
  })

  it('retains the previous snapshot and warns when reload validation fails', async () => {
    const { admin, configService, audit, logger, failLoader } = await setup()
    failLoader(new RiskMonitorBusinessConfigError([{ code: 'YAML_PARSE_ERROR', path: '$', message: 'bad yaml' }]))
    const result = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    expect(result.status).toBe('REJECTED')
    expect(result.error?.code).toBe('VALIDATION_ERROR')
    expect((await configService.getActiveSnapshot())?.version).toBe(1)
    expect(logger.entries.some(entry => entry.level === 'warn')).toBe(true)
    expect(audit.records.at(-1)).toMatchObject({ action: 'config.reload', resultStatus: 'REJECTED' })
  })

  it('records only the failure code in the audit when the config service throws during reload', async () => {
    const { admin, configService, audit, store } = await setup()
    configService.reload = async () => {
      throw new HarnessError('SQL failed at /srv/secret/path with token=SECRET', 'STORAGE_FAILURE')
    }
    const result = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    expect(result.status).toBe('UNKNOWN')
    expect(result.error).toMatchObject({ code: 'STORAGE_FAILURE', message: 'Administrator command failed' })
    const stored = await store.getAdminCommand('cmd-1')
    expect(stored?.status).toBe('UNKNOWN')
    expect(stored?.error).toMatchObject({ code: 'STORAGE_FAILURE', message: 'Administrator command failed' })
    expect(JSON.stringify(result)).not.toContain('/srv/secret/path')
    expect(JSON.stringify(result)).not.toContain('SECRET')
    expect(JSON.stringify(stored)).not.toContain('/srv/secret/path')
    expect(JSON.stringify(stored)).not.toContain('SECRET')
    const entry = audit.records.at(-1)
    expect(entry).toMatchObject({
      action: 'admin.command.failed',
      actorType: 'ADMIN',
      actorId: 'admin-1',
      resultStatus: 'FAILED',
      afterState: { result: 'UNKNOWN', code: 'STORAGE_FAILURE' },
    })
    expect(JSON.stringify(entry)).not.toContain('/srv/secret/path')
    expect(JSON.stringify(entry)).not.toContain('SECRET')
  })
})

describe('AdminCommandService CONFIG_ROLLBACK', () => {
  it('rolls back through the administrator command contract without overwriting history', async () => {
    const { admin, configService, audit, setConfig } = await setup({ runtimeConfig: withBothCommands() })
    setConfig(changedConfig())
    const reload = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    expect(reload.status).toBe('COMPLETED')
    const v1 = await configService.getSnapshotByVersion(1)
    const v2 = await configService.getSnapshotByVersion(2)
    const rollback = await admin.handle(command('CONFIG_ROLLBACK', rollbackPayload(1), {
      expectedVersion: 2,
      commandId: 'cmd-2',
      nonce: 'nonce-2',
    }))
    expect(rollback.status).toBe('COMPLETED')
    expect(rollback.result).toMatchObject({ version: 3 })
    expect((await configService.getActiveSnapshot())?.rolledBackFrom).toBe(v2?.configSnapshotId)
    expect((await configService.getSnapshotByVersion(2))?.status).toBe('ROLLED_BACK')
    expect(await configService.getSnapshotByVersion(1)).toEqual(v1)
    expect(audit.records.at(-1)).toMatchObject({ action: 'config.rollback', resultStatus: 'SUCCESS' })
  })

  it('rejects CONFIG_ROLLBACK when the command is not allowed by the runtime configuration', async () => {
    const { admin, configService } = await setup()
    const result = await admin.handle(command('CONFIG_ROLLBACK', rollbackPayload(1), { expectedVersion: 1 }))
    expect(result.status).toBe('REJECTED')
    expect(result.error?.code).toBe('AUTHORIZATION_ERROR')
    expect(await configService.listSnapshots()).toHaveLength(1)
  })

  it('rejects rollback to the active version with CONFLICT', async () => {
    const { admin, configService } = await setup({ runtimeConfig: withBothCommands() })
    const result = await admin.handle(command('CONFIG_ROLLBACK', rollbackPayload(1), { expectedVersion: 1 }))
    expect(result.status).toBe('REJECTED')
    expect(result.error?.code).toBe('CONFLICT')
    expect(await configService.listSnapshots()).toHaveLength(1)
  })
})

describe('AdminCommandService envelope validation', () => {
  it('rejects malformed command envelopes before touching configuration state', async () => {
    const { admin, configService, audit } = await setup()
    await expect(admin.handle(command('CONFIG_RELOAD', reloadPayload(1), {
      authMode: 'SIGNATURE',
      keyId: null,
      signature: null,
    }))).rejects.toMatchObject({ code: 'RISK_MONITOR_ADMIN_COMMAND_INVALID' })
    expect(await configService.listSnapshots()).toHaveLength(1)
    expect(audit.records.at(-1)).toMatchObject({
      action: 'admin.command.rejected',
      actorType: 'ADMIN',
      actorId: 'admin-1',
      resultStatus: 'REJECTED',
    })
  })

  it('fails closed and audits when the administrator runtime configuration is unavailable', async () => {
    const { admin, configService, audit, setConfig } = await setup({ omitAdminRuntimeConfig: true })
    setConfig(changedConfig())
    const result = await admin.handle(command('CONFIG_RELOAD', reloadPayload(1)))
    expect(result.status).toBe('REJECTED')
    expect(result.error?.code).toBe('AUTHORIZATION_ERROR')
    expect(result.error?.message).toContain('Administrator configuration is unavailable')
    expect((await configService.getActiveSnapshot())?.version).toBe(1)
    expect(await configService.listSnapshots()).toHaveLength(1)
    expect(audit.records.at(-1)).toMatchObject({
      action: 'admin.command.rejected',
      actorType: 'ADMIN',
      resultStatus: 'REJECTED',
    })
  })
})
