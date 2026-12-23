import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigSnapshotContentPort,
  InMemoryConfigStore,
  RiskMonitorBusinessConfigError,
  type ConfigSnapshotContentPort,
  type CredentialReferencePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfig, DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

const runtimeConfig = makeTestRuntimeConfig()

function createService(
  loader: () => Promise<BusinessConfig>,
  credentialReferences?: CredentialReferencePort,
  content?: ConfigSnapshotContentPort,
  config: DshRuntimeConfig = runtimeConfig,
) {
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const store = new InMemoryConfigStore()
  const service = new ConfigService({
    loader: { loadAndValidate: loader },
    runtimeConfig: () => config,
    store,
    audit,
    clock: new FixedClock(),
    idGenerator: new SequentialIdGenerator(),
    logger,
    ...(credentialReferences === undefined ? {} : { credentialReferences }),
    ...(content === undefined ? {} : { content }),
  })
  return { service, audit, logger, store }
}

async function activate(service: ConfigService): Promise<void> {
  await service.loadAndValidate()
  await service.activateInitialSnapshot()
}

async function expectBusinessConfigError(promise: Promise<unknown>): Promise<RiskMonitorBusinessConfigError> {
  const error = await promise.then(() => null, (reason: unknown) => reason)
  expect(error).toBeInstanceOf(RiskMonitorBusinessConfigError)
  if (!(error instanceof RiskMonitorBusinessConfigError)) throw new Error('expected RiskMonitorBusinessConfigError')
  return error
}

describe('ConfigService snapshots', () => {
  it('activates an immutable initial snapshot with hashes, credential references, and audit', async () => {
    const { service, audit } = createService(async () => makeTestBusinessConfig())
    await activate(service)
    const snapshot = await service.getActiveSnapshot()
    expect(snapshot).toMatchObject({
      version: 1,
      status: 'ACTIVE',
      credentialRefs: ['RISK_MONITOR_MYSQL_RO', 'RISK_MONITOR_WEBHOOK'],
      rolledBackFrom: null,
      validationErrors: [],
    })
    expect(snapshot?.dshConfigHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(snapshot?.businessConfigHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(snapshot?.scheduleSnapshotHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(await service.listSnapshots()).toHaveLength(1)
    expect(audit.records).toHaveLength(1)
    expect(audit.records[0]).toMatchObject({ action: 'config.activate', actorType: 'SYSTEM', resultStatus: 'SUCCESS' })
  })

  it('reuses an equivalent active snapshot on restart instead of creating a new version', async () => {
    const { service } = createService(async () => makeTestBusinessConfig())
    await activate(service)
    const first = await service.getActiveSnapshot()
    await activate(service)
    expect(await service.listSnapshots()).toHaveLength(1)
    expect((await service.getActiveSnapshot())?.configSnapshotId).toBe(first?.configSnapshotId)
  })

  it('keeps returned snapshots isolated from stored state', async () => {
    const { service } = createService(async () => makeTestBusinessConfig())
    await activate(service)
    const snapshot = await service.getActiveSnapshot()
    if (snapshot === null) throw new Error('expected active snapshot')
    snapshot.status = 'ROLLED_BACK'
    snapshot.credentialRefs.push('tampered')
    const reread = await service.getActiveSnapshot()
    expect(reread?.status).toBe('ACTIVE')
    expect(reread?.credentialRefs).toEqual(['RISK_MONITOR_MYSQL_RO', 'RISK_MONITOR_WEBHOOK'])
  })
})

describe('ConfigService hot reload', () => {
  it('creates a new version and only affects work bound after the switch', async () => {
    let current = makeTestBusinessConfig()
    const { service, audit } = createService(async () => current)
    await activate(service)
    const oldBinding = await service.bindNewWork()
    const next = structuredClone(current)
    next.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
    current = next
    const outcome = await service.reload({ expectedVersion: 1, reason: 'rotate source', operator: 'admin-1' })
    expect(outcome.error).toBeNull()
    expect(outcome.snapshot?.version).toBe(2)
    expect((await service.getActiveSnapshot())?.version).toBe(2)
    expect((await service.getSnapshotByVersion(1))?.status).toBe('SUPERSEDED')
    const oldResolved = await service.resolveBinding(oldBinding.snapshot.configSnapshotId)
    expect(oldResolved.snapshot.version).toBe(1)
    expect(oldResolved.config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO')
    const newBinding = await service.bindNewWork()
    expect(newBinding.snapshot.version).toBe(2)
    expect(newBinding.config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO_V2')
    expect(audit.records.map(record => record.action)).toEqual(['config.activate', 'config.reload'])
  })

  it('retains the previous active snapshot and warns when reload validation fails', async () => {
    let fail = false
    const { service, audit, logger } = createService(async () => {
      if (fail) {
        throw new RiskMonitorBusinessConfigError([{ code: 'YAML_PARSE_ERROR', path: '$', message: 'bad yaml' }])
      }
      return makeTestBusinessConfig()
    })
    await activate(service)
    const before = await service.getActiveSnapshot()
    fail = true
    const outcome = await service.reload({ expectedVersion: 1, reason: 'bad update', operator: 'admin-1' })
    expect(outcome.snapshot).toBeNull()
    expect(outcome.error).toMatchObject({ code: 'VALIDATION_ERROR' })
    expect((await service.getActiveSnapshot())?.configSnapshotId).toBe(before?.configSnapshotId)
    expect(await service.listSnapshots()).toHaveLength(1)
    expect(logger.entries.some(entry => entry.level === 'warn' && entry.message.includes('retaining active snapshot'))).toBe(true)
    expect(audit.records.at(-1)).toMatchObject({ action: 'config.reload', resultStatus: 'REJECTED' })
  })

  it('rejects stale expectedVersion with CONFLICT without creating a snapshot', async () => {
    const { service } = createService(async () => makeTestBusinessConfig())
    await activate(service)
    const outcome = await service.reload({ expectedVersion: 7, reason: 'stale', operator: 'admin-1' })
    expect(outcome.error?.code).toBe('CONFLICT')
    expect(await service.listSnapshots()).toHaveLength(1)
  })
})

describe('ConfigService rollback', () => {
  it('creates a new active version without overwriting historical snapshots', async () => {
    let current = makeTestBusinessConfig()
    const { service, audit } = createService(async () => current)
    await activate(service)
    const next = structuredClone(current)
    next.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
    current = next
    await service.reload({ expectedVersion: 1, reason: 'update', operator: 'admin-1' })
    const v1 = await service.getSnapshotByVersion(1)
    const v2 = await service.getSnapshotByVersion(2)
    const outcome = await service.rollback({ expectedVersion: 2, targetVersion: 1, reason: 'regression', operator: 'admin-1' })
    expect(outcome.error).toBeNull()
    expect(outcome.snapshot?.version).toBe(3)
    expect(outcome.snapshot?.rolledBackFrom).toBe(v2?.configSnapshotId)
    expect(outcome.snapshot?.businessConfigHash).toBe(v1?.businessConfigHash)
    expect((await service.getSnapshotByVersion(2))?.status).toBe('ROLLED_BACK')
    expect(await service.getSnapshotByVersion(1)).toEqual(v1)
    expect((await service.getSnapshotByVersion(1))?.status).toBe('SUPERSEDED')
    const binding = await service.bindNewWork()
    expect(binding.snapshot.version).toBe(3)
    expect(binding.config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO')
    expect(audit.records.at(-1)).toMatchObject({ action: 'config.rollback', resultStatus: 'SUCCESS' })
  })

  it('rejects rollback to a missing or already active version', async () => {
    const { service } = createService(async () => makeTestBusinessConfig())
    await activate(service)
    const missing = await service.rollback({ expectedVersion: 1, targetVersion: 9, reason: 'missing', operator: 'admin-1' })
    expect(missing.error?.code).toBe('NOT_FOUND')
    const active = await service.rollback({ expectedVersion: 1, targetVersion: 1, reason: 'same', operator: 'admin-1' })
    expect(active.error?.code).toBe('CONFLICT')
    expect(await service.listSnapshots()).toHaveLength(1)
  })

  it('rejects rollback when a target snapshot credential reference is no longer configured', async () => {
    const configured = new Set(['RISK_MONITOR_MYSQL_RO', 'RISK_MONITOR_WEBHOOK'])
    const credentialReferences: CredentialReferencePort = {
      isConfigured: async ref => configured.has(ref),
    }
    let current = makeTestBusinessConfig()
    const { service, audit } = createService(async () => current, credentialReferences)
    await activate(service)
    const next = structuredClone(current)
    next.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
    current = next
    configured.add('RISK_MONITOR_MYSQL_RO_V2')
    await service.reload({ expectedVersion: 1, reason: 'update', operator: 'admin-1' })
    configured.delete('RISK_MONITOR_MYSQL_RO')
    const outcome = await service.rollback({ expectedVersion: 2, targetVersion: 1, reason: 'regression', operator: 'admin-1' })
    expect(outcome.snapshot).toBeNull()
    expect(outcome.error).toMatchObject({ code: 'VALIDATION_ERROR' })
    expect(outcome.error?.issues).toEqual([
      expect.objectContaining({ code: 'CREDENTIAL_REF_NOT_CONFIGURED', path: 'sources.src-mysql.credentialRef' }),
    ])
    expect((await service.getActiveSnapshot())?.version).toBe(2)
    expect(await service.listSnapshots()).toHaveLength(2)
    expect(audit.records.at(-1)).toMatchObject({ action: 'config.rollback', resultStatus: 'REJECTED' })
  })
})

describe('ConfigService credential references', () => {
  it('rejects a missing credential reference without activating a snapshot', async () => {
    const credentialReferences: CredentialReferencePort = {
      isConfigured: async ref => ref !== 'RISK_MONITOR_WEBHOOK',
    }
    const { service } = createService(async () => makeTestBusinessConfig(), credentialReferences)
    await expect(service.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'CREDENTIAL_REF_NOT_CONFIGURED', path: 'notification.webhook.credentialRef' }],
    })
    await expect(service.activateInitialSnapshot()).rejects.toMatchObject({ code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID' })
    expect(await service.getActiveSnapshot()).toBeNull()
  })

  it('collects and validates target and admin signing key references', async () => {
    const config = makeTestRuntimeConfig({
      admin: { ...runtimeConfig.admin, signingKeyRef: 'RISK_MONITOR_ADMIN_SIGNING_KEY' },
    })
    const business = makeTestBusinessConfig()
    business.targets[0]!.credentialRef = 'RISK_MONITOR_SSH_RO'
    const missing = new Set(['RISK_MONITOR_SSH_RO'])
    const credentialReferences: CredentialReferencePort = {
      isConfigured: async ref => missing.has(ref) || ref === 'RISK_MONITOR_MYSQL_RO' || ref === 'RISK_MONITOR_WEBHOOK',
    }
    const rejected = createService(async () => business, credentialReferences, undefined, config)
    await expect(rejected.service.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'CREDENTIAL_REF_NOT_CONFIGURED', path: 'admin.signingKeyRef' }],
    })
    missing.add('RISK_MONITOR_ADMIN_SIGNING_KEY')
    missing.delete('RISK_MONITOR_SSH_RO')
    const rejectedTarget = createService(async () => business, credentialReferences, undefined, config)
    await expect(rejectedTarget.service.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'CREDENTIAL_REF_NOT_CONFIGURED', path: 'targets.target-app.credentialRef' }],
    })
    missing.add('RISK_MONITOR_SSH_RO')
    const accepted = createService(async () => business, credentialReferences, undefined, config)
    await activate(accepted.service)
    expect((await accepted.service.getActiveSnapshot())?.credentialRefs).toEqual([
      'RISK_MONITOR_ADMIN_SIGNING_KEY',
      'RISK_MONITOR_MYSQL_RO',
      'RISK_MONITOR_SSH_RO',
      'RISK_MONITOR_WEBHOOK',
    ])
  })

  it('records a changed credential reference in the new snapshot while old work keeps its original reference', async () => {
    const configured = new Set(['RISK_MONITOR_MYSQL_RO', 'RISK_MONITOR_WEBHOOK'])
    const credentialReferences: CredentialReferencePort = {
      isConfigured: async ref => configured.has(ref),
    }
    let current = makeTestBusinessConfig()
    const { service } = createService(async () => current, credentialReferences)
    await activate(service)
    const oldBinding = await service.bindNewWork()
    const next = structuredClone(current)
    next.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
    current = next
    configured.add('RISK_MONITOR_MYSQL_RO_V2')
    const outcome = await service.reload({ expectedVersion: 1, reason: 'change credential reference', operator: 'admin-1' })
    expect(outcome.snapshot?.credentialRefs).toContain('RISK_MONITOR_MYSQL_RO_V2')
    expect((await service.resolveBinding(oldBinding.snapshot.configSnapshotId)).config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO')
    expect((await service.bindNewWork()).config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO_V2')
  })

  it('rejects tampered snapshot content instead of serving cached configuration', async () => {
    const backing = new InMemoryConfigSnapshotContentPort()
    let tamper = false
    const content: ConfigSnapshotContentPort = {
      write: async (id, config) => backing.write(id, config),
      read: async (id) => {
        const config = await backing.read(id)
        if (tamper) config.sources[0]!.credentialRef = 'RISK_MONITOR_TAMPERED'
        return config
      },
    }
    const { service } = createService(async () => makeTestBusinessConfig(), undefined, content)
    await activate(service)
    const binding = await service.bindNewWork()
    expect(binding.config.sources[0]?.credentialRef).toBe('RISK_MONITOR_MYSQL_RO')
    tamper = true
    await expect(service.resolveBinding(binding.snapshot.configSnapshotId)).rejects.toMatchObject({
      code: 'CONFIG_SNAPSHOT_CONTENT_INVALID',
    })
    await expect(service.activateInitialSnapshot()).rejects.toMatchObject({
      code: 'CONFIG_SNAPSHOT_CONTENT_INVALID',
    })
  })

  it('does not persist configuration content or credential values in snapshots or audit', async () => {
    const { service, audit, logger } = createService(async () => makeTestBusinessConfig())
    await activate(service)
    await service.reload({ expectedVersion: 1, reason: 'update', operator: 'admin-1' })
    const snapshotJson = JSON.stringify(await service.listSnapshots())
    const auditJson = JSON.stringify(audit.records)
    const loggerJson = JSON.stringify(logger.entries)
    expect(snapshotJson).not.toContain('SELECT transaction_id')
    for (const text of [auditJson, loggerJson]) {
      expect(text).not.toContain('SELECT transaction_id')
      expect(text).not.toContain('RISK_MONITOR_MYSQL_RO')
      expect(text).not.toContain('RISK_MONITOR_WEBHOOK')
    }
  })

  it('binds source and component manifests to the committed snapshot id', async () => {
    const { service } = createService(async () => makeTestBusinessConfig())
    await activate(service)
    const snapshot = await service.getActiveSnapshot()
    if (snapshot === null) throw new Error('expected active snapshot')
    const binding = await service.resolveBinding(snapshot.configSnapshotId)
    expect(binding.config.sources[0]?.configSnapshotId).toBe(snapshot.configSnapshotId)
    expect(binding.config.sources[0]?.mapping?.configSnapshotId).toBe(snapshot.configSnapshotId)
    for (const manifest of binding.config.targets[0]?.mapping ?? []) {
      expect(manifest.configSnapshotId).toBe(snapshot.configSnapshotId)
    }

    const reloaded = await service.reload({ expectedVersion: 1, reason: 'rebind', operator: 'admin-1' })
    expect(reloaded.snapshot?.version).toBe(2)
    const nextBinding = await service.bindNewWork()
    expect(nextBinding.config.sources[0]?.mapping?.configSnapshotId).toBe(reloaded.snapshot?.configSnapshotId)
    expect(nextBinding.config.targets[0]?.mapping?.[0]?.configSnapshotId).toBe(reloaded.snapshot?.configSnapshotId)
  })

  it('rejects snapshot content whose mappings are not bound to the snapshot id', async () => {
    const backing = new InMemoryConfigSnapshotContentPort()
    let tamper = false
    const content: ConfigSnapshotContentPort = {
      write: async (id, config) => backing.write(id, config),
      read: async (id) => {
        const config = await backing.read(id)
        if (tamper) config.sources[0]!.mapping!.configSnapshotId = 'other-snapshot'
        return config
      },
    }
    const { service } = createService(async () => makeTestBusinessConfig(), undefined, content)
    await activate(service)
    const binding = await service.bindNewWork()
    tamper = true
    const error = await expectBusinessConfigError(service.resolveBinding(binding.snapshot.configSnapshotId))
    expect(error).toMatchObject({ code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID' })
    expect(error.issues).toEqual(expect.arrayContaining([
      expect.objectContaining({ code: 'CONFIG_SNAPSHOT_BINDING_MISMATCH', path: 'sources.src-mysql.mapping.configSnapshotId' }),
    ]))
  })

  it('rejects invalid mappings during load and activation without committing a snapshot', async () => {
    const invalid = makeTestBusinessConfig()
    invalid.targets[0]!.mapping = invalid.targets[0]!.mapping!.filter(manifest => manifest.component !== 'JAVA')
    const { service } = createService(async () => invalid)
    await expect(service.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [expect.objectContaining({ code: 'MISSING_COMPONENT_MAPPING' })],
    })
    expect(await service.getActiveSnapshot()).toBeNull()
    expect(await service.listSnapshots()).toEqual([])
  })

  it('requires all eight components for production configs but allows an explicit test fixture subset', async () => {
    const subset = makeTestBusinessConfig()
    subset.targets[0]!.components = ['JAVA']
    subset.targets[0]!.mapping = subset.targets[0]!.mapping!.filter(manifest => manifest.component === 'JAVA')
    const fixture = createService(async () => subset)
    await activate(fixture.service)
    expect((await fixture.service.getActiveSnapshot())?.status).toBe('ACTIVE')

    const production = structuredClone(subset)
    production.provenance = 'PRODUCTION'
    const rejected = createService(async () => production)
    const missing = await expectBusinessConfigError(rejected.service.loadAndValidate())
    expect(missing).toMatchObject({ code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID' })
    expect(missing.issues).toEqual(expect.arrayContaining([expect.objectContaining({ code: 'MISSING_COMPONENT_MAPPING' })]))
    expect(await rejected.service.listSnapshots()).toEqual([])
  })

  it('rejects production configurations whose mappings are still test fixtures', async () => {
    const production = makeTestBusinessConfig()
    production.provenance = 'PRODUCTION'
    const { service } = createService(async () => production)
    const error = await expectBusinessConfigError(service.loadAndValidate())
    expect(error).toMatchObject({ code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID' })
    expect(error.issues).toEqual(expect.arrayContaining([expect.objectContaining({ code: 'TEST_FIXTURE_COMPONENT_MAPPING' })]))
    expect(await service.listSnapshots()).toEqual([])
  })

  it('rejects persisted production content that still uses fixture mappings', async () => {
    const backing = new InMemoryConfigSnapshotContentPort()
    let tamper = false
    const content: ConfigSnapshotContentPort = {
      write: async (id, config) => backing.write(id, config),
      read: async (id) => {
        const config = await backing.read(id)
        if (tamper) config.provenance = 'PRODUCTION'
        return config
      },
    }
    const { service } = createService(async () => makeTestBusinessConfig(), undefined, content)
    await activate(service)
    const binding = await service.bindNewWork()
    tamper = true
    const error = await expectBusinessConfigError(service.resolveBinding(binding.snapshot.configSnapshotId))
    expect(error).toMatchObject({ code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID' })
    expect(error.issues).toEqual(expect.arrayContaining([expect.objectContaining({ code: 'TEST_FIXTURE_COMPONENT_MAPPING' })]))
  })

  it('allows a disabled source without mapping and schema while keeping it disabled', async () => {
    const config = makeTestBusinessConfig()
    config.sources[0] = { ...config.sources[0]!, enabled: false, mapping: null, sourceSchema: null }
    const { service } = createService(async () => config)
    await activate(service)
    const binding = await service.bindNewWork()
    expect(binding.config.sources[0]?.enabled).toBe(false)
    expect(binding.config.sources[0]?.mapping).toBeNull()
  })

  it('keeps the active snapshot when a reload config fails mapping validation', async () => {
    let current = makeTestBusinessConfig()
    const { service } = createService(async () => current)
    await activate(service)
    const before = await service.getActiveSnapshot()
    const invalid = structuredClone(current)
    invalid.targets[0]!.mapping = invalid.targets[0]!.mapping!.filter(manifest => manifest.component !== 'JAVA')
    current = invalid
    const outcome = await service.reload({ expectedVersion: 1, reason: 'bad mapping', operator: 'admin-1' })
    expect(outcome.snapshot).toBeNull()
    expect(outcome.error).toMatchObject({ code: 'VALIDATION_ERROR' })
    expect((await service.getActiveSnapshot())?.configSnapshotId).toBe(before?.configSnapshotId)
    expect(await service.listSnapshots()).toHaveLength(1)
  })
})
