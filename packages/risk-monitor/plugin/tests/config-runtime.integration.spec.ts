import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import {
  InspectionCycleBindingService,
  type ToolRegistrarPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { canonicalizeJson, toolEnvelopeSchema, type AdminOperationType } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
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
const HEALTH_OUTPUT = {
  health: 'HEALTHY',
  plugin: { status: 'HEALTHY', version: '0.3.0-rc.3', schedulerStatus: 'RUNNING', recoveryStatus: 'COMPLETE' },
  dataSources: [],
  coverage: { status: 'NORMAL', components: [], sources: [], ruleProfiles: [] },
  generatedAt: ISSUED_AT,
  reasons: [],
}

const tempDirs: string[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-config-runtime-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function realConfig(dir: string, businessConfigPath = SAMPLE_BUSINESS_CONFIG, allowedCommands: readonly AdminOperationType[] = ['CONFIG_RELOAD']) {
  return makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    businessConfigPath,
    admin: {
      authMode: 'OS_ACL',
      commandDir: join(dir, 'admin'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: [...allowedCommands],
      signingKeyRef: null,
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

async function createRuntime(options: {
  audit: RecordingAuditPort
  logger: RecordingLogger
  tools: ToolRegistrarPort
  toolUseCases?: RecordingToolUseCases
}) {
  const ctx = new Context()
  await ctx.plugin(MemoryCredentials, {
    RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
    RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
  })
  return createRiskMonitorRuntime(ctx, {
    audit: options.audit,
    logger: options.logger,
    tools: options.tools,
    toolUseCases: options.toolUseCases ?? new RecordingToolUseCases(),
    clock: new FixedClock(),
    idGenerator: new SequentialIdGenerator(),
  })
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

function reloadPayload(expectedVersion: number, reason: string): Record<string, unknown> {
  return { expectedVersion, reason }
}

function rollbackPayload(targetVersion: number, reason: string): Record<string, unknown> {
  return { targetVersion, reason }
}

function adminCommand(
  operationType: 'CONFIG_RELOAD' | 'CONFIG_ROLLBACK',
  payload: Record<string, unknown>,
  options: { commandId: string; nonce: string; expectedVersion: number; reason?: string },
) {
  return {
    commandId: options.commandId,
    schemaVersion: '1.0',
    operationType,
    targetId: 'business-config',
    operator: 'admin-1',
    reason: options.reason ?? String(payload.reason),
    expectedVersion: options.expectedVersion,
    payload,
    issuedAt: ISSUED_AT,
    nonce: options.nonce,
    payloadHash: sha256Json(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
  }
}

describe('risk-monitor configuration runtime integration', () => {
  it('fails startup on invalid YAML and on a missing required field before acquiring the lock', async () => {
    const dir = await makeTempDir()
    const badYamlPath = join(dir, 'bad.yaml')
    await writeFile(badYamlPath, 'schemaVersion: [unterminated', 'utf8')
    const toolsCalls: string[] = []
    const runtime = await createRuntime({
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar(toolsCalls),
    })
    await expect(runtime.start(realConfig(dir, badYamlPath))).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
    })
    expect(runtime.state).toBe('failed')
    expect(runtime.readiness.isReady()).toBe(false)
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
    expect(toolsCalls).toEqual([])

    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    const missingFieldPath = join(dir, 'missing-field.yaml')
    await writeFile(missingFieldPath, sample.replace('targets:\n', ''), 'utf8')
    const second = await createRuntime({
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar(toolsCalls),
    })
    await expect(second.start(realConfig(dir, missingFieldPath))).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
    })
    expect(second.state).toBe('failed')
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
    expect(toolsCalls).toEqual([])
  })

  it('fails startup on an invalid mapping or schema drift before acquiring the lock', async () => {
    const dir = await makeTempDir()
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    const invalidMappingPath = join(dir, 'invalid-mapping.yaml')
    await writeFile(
      invalidMappingPath,
      sample.replace(
        '- { metricKey: QPS, unit: count/s, aggregation: AVG, window: 1m, required: true }',
        '- { metricKey: Other, unit: count/s, aggregation: AVG, window: 1m, required: true }',
      ),
      'utf8',
    )
    const toolsCalls: string[] = []
    const runtime = await createRuntime({
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar(toolsCalls),
    })
    await expect(runtime.start(realConfig(dir, invalidMappingPath))).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: expect.arrayContaining([expect.objectContaining({ code: 'MISSING_COMPONENT_METRIC' })]),
    })
    expect(runtime.state).toBe('failed')
    expect(runtime.readiness.isReady()).toBe(false)
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
    expect(toolsCalls).toEqual([])

    const driftPath = join(dir, 'drift.yaml')
    await writeFile(
      driftPath,
      sample.replace(
        '- { name: created_at, type: datetime, nullable: false }',
        '- { name: created_at, type: datetime, nullable: false }\n        - { name: extra_col, type: string, nullable: true }',
      ),
      'utf8',
    )
    const second = await createRuntime({
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar(toolsCalls),
    })
    await expect(second.start(realConfig(dir, driftPath))).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: expect.arrayContaining([expect.objectContaining({ code: 'UNKNOWN_SOURCE_COLUMN' })]),
    })
    expect(second.state).toBe('failed')
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
    expect(toolsCalls).toEqual([])
  })

  it('retains the active snapshot and warns when a running reload is invalid', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    await writeFile(configPath, await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8'), 'utf8')
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const runtime = await createRuntime({
      audit,
      logger,
      tools: recordingRegistrar([]),
    })
    await runtime.start(realConfig(dir, configPath))
    const before = await runtime.getActiveSnapshot()
    expect(before).toMatchObject({ version: 1, status: 'ACTIVE' })
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    await writeFile(configPath, sample.replace('      sourceId: src-mysql-tx\n      template:', '      sourceId: src-missing\n      template:'), 'utf8')
    const result = await runtime.adminCommands.handle(adminCommand(
      'CONFIG_RELOAD',
      reloadPayload(1, 'invalid reload'),
      { commandId: 'cmd-invalid-reload', nonce: 'nonce-invalid-reload', expectedVersion: 1 },
    ))
    expect(result.status).toBe('REJECTED')
    expect(result.error).toMatchObject({ code: 'VALIDATION_ERROR' })
    const after = await runtime.getActiveSnapshot()
    expect(after).toEqual(before)
    expect(logger.entries.some(entry => entry.level === 'warn' && entry.message.includes('retaining active snapshot'))).toBe(true)
    expect(audit.records.some(record => record.action === 'config.reload' && record.resultStatus === 'REJECTED')).toBe(true)
    await runtime.stop()
  })

  it('applies CONFIG_RELOAD and CONFIG_ROLLBACK through the admin channel and audits each change', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    await writeFile(configPath, sample, 'utf8')
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const useCases = new RecordingToolUseCases()
    useCases.result = { output: HEALTH_OUTPUT, warnings: [], objectRefs: [] }
    const runtime = await createRuntime({
      audit,
      logger,
      tools: recordingRegistrar([]),
      toolUseCases: useCases,
    })
    await runtime.start(realConfig(dir, configPath, ['CONFIG_RELOAD', 'CONFIG_ROLLBACK']))
    const v1 = await runtime.getActiveSnapshot()
    expect(v1).toMatchObject({ version: 1, status: 'ACTIVE' })
    const firstHealth = toolEnvelopeSchema.parse(await runtime.toolService.invoke('get_monitor_health', {}, 'session-1'))
    expect(firstHealth.meta.configSnapshotId).toBe(v1?.configSnapshotId)
    expect(audit.records.find(record => record.action === 'get_monitor_health')?.configSnapshotId).toBe(v1?.configSnapshotId)

    await writeFile(configPath, sample.replace('value: 1000', 'value: 2000'), 'utf8')
    const reload = await runtime.adminCommands.handle(adminCommand(
      'CONFIG_RELOAD',
      reloadPayload(1, 'raise threshold'),
      { commandId: 'cmd-reload', nonce: 'nonce-reload', expectedVersion: 1 },
    ))
    expect(reload.status).toBe('COMPLETED')
    expect(reload.result).toMatchObject({ version: 2 })
    const v2 = await runtime.getActiveSnapshot()
    expect(v2).toMatchObject({ version: 2, status: 'ACTIVE' })
    const secondHealth = toolEnvelopeSchema.parse(await runtime.toolService.invoke('get_monitor_health', {}, 'session-1'))
    expect(secondHealth.meta.configSnapshotId).toBe(v2?.configSnapshotId)

    const rollback = await runtime.adminCommands.handle(adminCommand(
      'CONFIG_ROLLBACK',
      rollbackPayload(1, 'restore previous threshold'),
      { commandId: 'cmd-rollback', nonce: 'nonce-rollback', expectedVersion: 2, reason: 'restore previous threshold' },
    ))
    expect(rollback.status).toBe('COMPLETED')
    expect(rollback.result).toMatchObject({ version: 3 })
    const v3 = await runtime.getActiveSnapshot()
    expect(v3).toMatchObject({ version: 3, status: 'ACTIVE', rolledBackFrom: v2?.configSnapshotId })
    expect(await runtime.configService.getSnapshotByVersion(1)).toMatchObject({ version: 1, status: 'SUPERSEDED' })
    expect(await runtime.configService.getSnapshotByVersion(2)).toMatchObject({ version: 2, status: 'ROLLED_BACK' })
    expect(audit.records.filter(record => record.action === 'config.activate' || record.action === 'config.reload' || record.action === 'config.rollback').map(record => [record.action, record.actorType, record.resultStatus])).toEqual([
      ['config.activate', 'SYSTEM', 'SUCCESS'],
      ['config.reload', 'ADMIN', 'SUCCESS'],
      ['config.rollback', 'ADMIN', 'SUCCESS'],
    ])
    await runtime.stop()

    const db = new DatabaseSync(join(dir, 'risk-monitor.sqlite'))
    try {
      const auditRows = db.prepare("SELECT action, result_status FROM audit_log WHERE action IN ('config.activate', 'config.reload', 'config.rollback') ORDER BY rowid").all()
      expect(auditRows).toEqual([
        { action: 'config.activate', result_status: 'SUCCESS' },
        { action: 'config.reload', result_status: 'SUCCESS' },
        { action: 'config.rollback', result_status: 'SUCCESS' },
      ])
      const snapshotRows = db.prepare('SELECT * FROM config_snapshot ORDER BY version').all()
      expect(snapshotRows).toHaveLength(3)
      const auditRowsAll = db.prepare('SELECT * FROM audit_log').all()
      const serialized = JSON.stringify({ snapshotRows, auditRowsAll })
      expect(serialized).not.toContain('SELECT transaction_id')
      expect(serialized).not.toContain('password')
      expect(serialized).not.toContain('secret')
    } finally {
      db.close()
    }
    expect(JSON.stringify(logger.entries)).not.toContain('SELECT transaction_id')
    expect(JSON.stringify(logger.entries)).not.toContain('password')
  })

  it('pins a bound cycle and bound new work to their snapshot while later cycles use the new snapshot', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    await writeFile(configPath, sample, 'utf8')
    const runtime = await createRuntime({
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar([]),
    })
    await runtime.start({ ...realConfig(dir, configPath), scheduler: { enabled: false } })
    const v1 = await runtime.getActiveSnapshot()
    const adapter = runtime.persistence
    expect(adapter).toBeInstanceOf(SqlitePersistenceAdapter)
    if (!(adapter instanceof SqlitePersistenceAdapter)) throw new Error('expected sqlite persistence')
    const cycles = new InspectionCycleBindingService({
      configService: runtime.configService,
      store: adapter,
      clock: new FixedClock(),
      idGenerator: new SequentialIdGenerator(),
    })
    const first = await cycles.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T00:00:00.000Z',
      windowEnd: '2026-01-01T00:05:00.000Z',
    })
    expect(first.created).toBe(true)
    expect(first.cycle.snapshotId).toBe(v1?.configSnapshotId)
    const taskBinding = await runtime.configService.bindNewWork()
    expect(taskBinding.snapshot.version).toBe(1)

    await writeFile(configPath, sample.replace('value: 1000', 'value: 2000'), 'utf8')
    const reload = await runtime.adminCommands.handle(adminCommand(
      'CONFIG_RELOAD',
      reloadPayload(1, 'change rule threshold'),
      { commandId: 'cmd-reload-cycle', nonce: 'nonce-reload-cycle', expectedVersion: 1 },
    ))
    expect(reload.status).toBe('COMPLETED')
    const v2 = await runtime.getActiveSnapshot()
    expect(v2).toMatchObject({ version: 2, status: 'ACTIVE' })
    const repeated = await cycles.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T00:00:00.000Z',
      windowEnd: '2026-01-01T00:05:00.000Z',
    })
    expect(repeated.created).toBe(false)
    expect(repeated.cycle.cycleId).toBe(first.cycle.cycleId)
    expect(repeated.cycle.snapshotId).toBe(v1?.configSnapshotId)
    expect((await runtime.configService.resolveBinding(first.cycle.snapshotId)).snapshot.version).toBe(1)
    expect((await runtime.configService.resolveBinding(taskBinding.snapshot.configSnapshotId)).snapshot.version).toBe(1)

    const next = await cycles.bindWindow({
      scheduleId: 'sched-5m',
      windowStart: '2026-01-01T00:05:00.000Z',
      windowEnd: '2026-01-01T00:10:00.000Z',
    })
    expect(next.created).toBe(true)
    expect(next.cycle.cycleId).not.toBe(first.cycle.cycleId)
    expect(next.cycle.snapshotId).toBe(v2?.configSnapshotId)
    expect((await runtime.configService.resolveBinding(next.cycle.snapshotId)).snapshot.version).toBe(2)
    await runtime.stop()
  })

  it('serializes concurrent reloads so only one expected-version switch commits', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    await writeFile(configPath, sample, 'utf8')
    const runtime = await createRuntime({
      audit: new RecordingAuditPort(),
      logger: new RecordingLogger(),
      tools: recordingRegistrar([]),
    })
    await runtime.start(realConfig(dir, configPath))
    await writeFile(configPath, sample.replace('value: 1000', 'value: 2000'), 'utf8')
    const results = await Promise.all([
      runtime.adminCommands.handle(adminCommand(
        'CONFIG_RELOAD',
        reloadPayload(1, 'concurrent a'),
        { commandId: 'cmd-concurrent-a', nonce: 'nonce-concurrent-a', expectedVersion: 1 },
      )),
      runtime.adminCommands.handle(adminCommand(
        'CONFIG_RELOAD',
        reloadPayload(1, 'concurrent b'),
        { commandId: 'cmd-concurrent-b', nonce: 'nonce-concurrent-b', expectedVersion: 1 },
      )),
    ])
    expect(results.map(result => result.status).sort()).toEqual(['COMPLETED', 'REJECTED'])
    expect(results.find(result => result.status === 'REJECTED')?.error?.code).toBe('CONFLICT')
    expect((await runtime.getActiveSnapshot())?.version).toBe(2)
    expect(await runtime.configService.listSnapshots()).toHaveLength(2)
    await runtime.stop()
  })
})
