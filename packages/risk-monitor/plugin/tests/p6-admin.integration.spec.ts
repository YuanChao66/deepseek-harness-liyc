/** P6 administrator channel end-to-end tests over real runtime, SQLite, filesystem, and Loader composition. */
import { createHash, generateKeyPairSync } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import Loader from '@deepseek-ai/cordis-plugin-loader'
import Include from '@deepseek-ai/cordis-plugin-include'
import * as SessionDataPersisted from '@deepseek-ai/dsh-session-data-persisted'
import * as SessionProjection from '@deepseek-ai/dsh-session-projection'
import * as SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as ToolRuntime from '@deepseek-ai/dsh-tools'
import * as NativeToolRegistry from '@deepseek-ai/dsh-tool-registry-native'
import {
  ADMIN_OPERATION_TYPES,
  TOOL_NAMES,
  adminCommandSchema,
  canonicalizeJson,
  proposalSchema,
  riskCycleSchema,
  riskEventSchema,
  signAdminCommand,
  taskSchema,
  type AdminNonce,
  type RiskCycle,
  type RiskEvent,
  type Task,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ToolRegistrarPort } from '@deepseek-ai/dsh-risk-monitor-application'
import type { AdminAclPort, AdminIdentityPort, SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  FixedClock,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryCredentials } from '../../../credentials/credentials/tests/memory.ts'
import { RISK_MONITOR_ALLOWED_TOOLS } from '../../agent-profile/src/policy.ts'
import * as RiskMonitorPlugin from '../src/index.ts'
import { createRiskMonitorRuntime } from '../src/runtime.ts'

const SAMPLE_BUSINESS_CONFIG = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const AT = '2026-01-01T00:00:00.000Z'
const ALL_COMMANDS = [...ADMIN_OPERATION_TYPES]

const tempDirs: string[] = []
const contexts: Context[] = []
const runtimes: { stop(): Promise<void> }[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-p6-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  while (runtimes.length > 0) {
    try {
      await runtimes.pop()?.stop()
    } catch {
      // Stopping an already-stopped test runtime is harmless.
    }
  }
  while (contexts.length > 0) {
    const context = contexts.pop()
    try {
      await context?.fiber.dispose()
    } catch {
      // Disposing an already-failed test context is harmless.
    }
  }
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

const permitAcl: AdminAclPort = { check: async () => ({ ok: true }) }
const identityOf = (fileOwner: string, currentOperator = 'risk-monitor-host'): AdminIdentityPort => ({
  currentOperator: () => currentOperator,
  commandFileOwner: async () => fileOwner,
})

function recordingRegistrar(calls: string[]): ToolRegistrarPort {
  return {
    registerAll: async () => { calls.push('tools.registerAll') },
    unregisterAll: async () => { calls.push('tools.unregisterAll') },
  }
}

function realConfig(dir: string, options: {
  businessConfigPath?: string
  authMode?: 'SIGNATURE' | 'OS_ACL'
  signingKeyRef?: string | null
  pollIntervalMs?: number
} = {}) {
  return makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    businessConfigPath: options.businessConfigPath ?? SAMPLE_BUSINESS_CONFIG,
    admin: {
      authMode: options.authMode ?? 'OS_ACL',
      commandDir: join(dir, 'admin-commands'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: ALL_COMMANDS,
      signingKeyRef: options.signingKeyRef ?? null,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
  })
}

async function createRuntime(options: {
  dir: string
  identity?: string
  acl?: AdminAclPort
  pollIntervalMs?: number
  authMode?: 'SIGNATURE' | 'OS_ACL'
  signingKeyRef?: string | null
  credentials?: Record<string, string>
  businessConfigPath?: string
  toolsCalls?: string[]
}) {
  const ctx = new Context()
  contexts.push(ctx)
  await ctx.plugin(MemoryCredentials, {
    RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
    RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
    ...options.credentials,
  })
  const runtime = createRiskMonitorRuntime(ctx, {
    logger: new RecordingLogger(),
    tools: recordingRegistrar(options.toolsCalls ?? []),
    clock: new FixedClock(),
    idGenerator: new SequentialIdGenerator(),
    adminAcl: options.acl ?? permitAcl,
    adminIdentity: identityOf(options.identity ?? 'admin-1'),
    adminPollIntervalMs: options.pollIntervalMs ?? 10,
  })
  runtimes.push(runtime)
  return runtime
}

function baseCommon(id: string) {
  return { schemaVersion: '1.0', createdAt: AT, updatedAt: AT, piiLevel: 'NONE' as const, auditRef: id }
}

function makeRiskEvent(id: string, overrides: Record<string, unknown> = {}): RiskEvent {
  return riskEventSchema.parse({
    ...baseCommon(id),
    riskEventId: id,
    subjectType: 'APPLICATION',
    subjectId: `app-${id}`,
    riskType: 'BR-001',
    firstDetectedAt: AT,
    lastDetectedAt: AT,
    currentSeverity: 'HIGH',
    activeRiskCycleId: null,
    riskCycleIds: [],
    dataQuality: { status: 'NORMAL', missingFields: [], reasons: [], sampledAt: AT },
    sourceRefs: [],
    createdAt: AT,
    updatedAt: AT,
    ...overrides,
  })
}

function makeRiskCycle(id: string, eventId: string, snapshotId: string, overrides: Record<string, unknown> = {}): RiskCycle {
  return riskCycleSchema.parse({
    ...baseCommon(id),
    riskCycleId: id,
    riskEventId: eventId,
    windowStart: AT,
    windowEnd: '2026-01-01T00:05:00.000Z',
    status: 'TRIGGERED',
    score: 60,
    severity: 'HIGH',
    consecutiveNoHitWindows: 0,
    requiredNoHitWindows: 2,
    dataQualityStreak: [],
    snapshotId,
    createdAt: AT,
    closedAt: null,
    ...overrides,
  })
}

function makeProposal(snapshotId: string, eventId: string, cycleId: string) {
  return proposalSchema.parse({
    ...baseCommon('prop-1'),
    configSnapshotId: snapshotId,
    proposalId: 'prop-1',
    riskEventId: eventId,
    riskCycleId: cycleId,
    category: 'GENERAL',
    proposalType: 'ESCALATE',
    title: 'Escalate risk',
    summary: 'Summary',
    recommendation: 'Recommendation',
    reason: 'Rule hit',
    applicableTargets: [],
    ruleRefs: [],
    evidenceRefs: [],
    status: 'SUBMITTED',
    version: 1,
    createdBy: 'agent-1',
    createdAt: AT,
    submittedAt: AT,
    idempotencyKeyHash: 'a'.repeat(64),
  })
}

function makeTask(snapshotId: string): Task {
  return taskSchema.parse({
    ...baseCommon('task-1'),
    configSnapshotId: snapshotId,
    taskId: 'task-1',
    taskType: 'COLLECTION',
    status: 'QUEUED',
    cycleId: 'cycle-1',
    inputHash: 'a'.repeat(64),
    window: { start: AT, end: '2026-01-01T00:05:00.000Z' },
    mode: 'WINDOW',
    sourceId: 'src-mysql',
    idempotencyKeyHash: 'b'.repeat(64),
    attempt: 0,
    maxAttempts: 3,
    progress: 0,
    deadlineAt: '2026-01-01T01:00:00.000Z',
    createdAt: AT,
    version: 0,
  })
}

let sequence = 0

function makeCommand(
  operationType: string,
  targetId: string,
  payload: Record<string, unknown>,
  options: { expectedVersion?: number; reason?: string; issuedAt?: string; operator?: string; authMode?: 'OS_ACL' | 'SIGNATURE'; keyId?: string | null; nonce?: string; commandId?: string } = {},
) {
  sequence += 1
  const expectedVersion = options.expectedVersion ?? (typeof payload.expectedVersion === 'number' ? payload.expectedVersion : typeof payload.proposalVersion === 'number' ? payload.proposalVersion : 1)
  const reason = options.reason ?? (typeof payload.reason === 'string' ? payload.reason : typeof payload.basis === 'string' ? payload.basis : 'operator reason')
  return {
    commandId: options.commandId ?? `cmd-${sequence}`,
    schemaVersion: '1.0',
    operationType,
    targetId,
    operator: options.operator ?? 'admin-1',
    reason,
    expectedVersion,
    payload,
    issuedAt: options.issuedAt ?? AT,
    nonce: options.nonce ?? `nonce-${sequence}`,
    payloadHash: sha256Json(payload),
    authMode: options.authMode ?? 'OS_ACL',
    keyId: options.keyId ?? null,
    signature: null,
  }
}

async function waitForFile(path: string, timeoutMs = 8000): Promise<string> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) return readFile(path, 'utf8')
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  throw new Error(`Timed out waiting for ${path}`)
}

async function submit(commandDir: string, command: Record<string, unknown>, fileName?: string): Promise<Record<string, unknown>> {
  const name = fileName ?? `${String(command.commandId)}.json`
  await writeFile(join(commandDir, name), JSON.stringify(command), 'utf8')
  const text = await waitForFile(join(commandDir, 'outbox', `${String(command.commandId)}.json`))
  return JSON.parse(text) as Record<string, unknown>
}

describe('P6 administrator channel runtime integration', () => {
  it('routes all nine administrator commands end-to-end through the real filesystem, SQLite, and audit log', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    const sample = await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8')
    await writeFile(configPath, sample, 'utf8')
    const toolsCalls: string[] = []
    const runtime = await createRuntime({ dir, toolsCalls, businessConfigPath: configPath })
    await runtime.start(realConfig(dir, { businessConfigPath: configPath }))
    expect(runtime.state).toBe('ready')
    const persistence = runtime.persistence
    if (persistence === null) throw new Error('persistence missing')
    const snapshot = await runtime.getActiveSnapshot()
    if (snapshot === null) throw new Error('active snapshot missing')
    const snapshotId = snapshot.configSnapshotId
    await persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent('re-1', { activeRiskCycleId: 'rc-1', riskCycleIds: ['rc-1'] }))
      tx.putRiskCycle(makeRiskCycle('rc-1', 're-1', snapshotId))
      tx.putRiskEvent(makeRiskEvent('re-2', { activeRiskCycleId: null, riskCycleIds: ['rc-2'] }))
      tx.putRiskCycle(makeRiskCycle('rc-2', 're-2', snapshotId, { status: 'RECOVERED', closureSource: 'MANUAL_CLOSE', closedAt: AT }))
      tx.putRiskEvent(makeRiskEvent('re-3', { activeRiskCycleId: 'rc-3', riskCycleIds: ['rc-3'] }))
      tx.putRiskCycle(makeRiskCycle('rc-3', 're-3', snapshotId, { status: 'UNKNOWN' }))
      tx.putProposal(makeProposal(snapshotId, 're-1', 'rc-1'))
      tx.putTask(makeTask(snapshotId))
    })
    const commandDir = runtime.config?.admin.commandDir
    if (commandDir === undefined) throw new Error('commandDir missing')

    const close = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'manual close', expectedVersion: 0 })
    const closeResult = await submit(commandDir, close)
    expect(closeResult).toMatchObject({ commandId: close.commandId, status: 'COMPLETED', result: { riskCycleId: 'rc-1', status: 'RECOVERED' } })
    expect((await persistence.getRiskCycle('rc-1'))?.status).toBe('RECOVERED')

    const repeated = await submit(commandDir, close, 'close-again.json')
    expect(repeated).toEqual(closeResult)
    expect(await persistence.getRiskCycleVersion('rc-1')).toBe(1)

    const reopen = makeCommand('RISK_CYCLE_REOPEN', 're-1', { reason: 'reopen', expectedVersion: 1 })
    const reopenResult = await submit(commandDir, reopen)
    expect(reopenResult).toMatchObject({ status: 'COMPLETED', result: { riskEventId: 're-1', status: 'TRIGGERED', previousCycleId: 'rc-1' } })
    const newCycleId = String((reopenResult.result as Record<string, unknown>).riskCycleId)
    expect((await persistence.getRiskCycle(newCycleId))?.status).toBe('TRIGGERED')
    expect((await persistence.getRiskCycle('rc-1'))?.status).toBe('RECOVERED')

    const observe = makeCommand('RISK_CYCLE_OBSERVE_START', 're-2', { initialStatus: 'NORMAL', reason: 'observe', expectedVersion: 1 })
    const observeResult = await submit(commandDir, observe)
    expect(observeResult).toMatchObject({ status: 'COMPLETED', result: { riskEventId: 're-2', status: 'NORMAL' } })
    const observedCycleId = String((observeResult.result as Record<string, unknown>).riskCycleId)
    expect((await persistence.getRiskCycle(observedCycleId))?.status).toBe('NORMAL')

    const unknown = makeCommand('UNKNOWN_RESOLVE', 'rc-3', { resolution: 'RECOVERED', basis: 'data quality restored', expectedVersion: 0 })
    const unknownResult = await submit(commandDir, unknown)
    expect(unknownResult).toMatchObject({ status: 'COMPLETED', result: { riskCycleId: 'rc-3', status: 'RECOVERED' } })
    expect((await persistence.getRiskEvent('re-3'))?.activeRiskCycleId).toBeNull()

    const review = makeCommand('PROPOSAL_REVIEW_RECORD', 'prop-1', { proposalVersion: 1, outcome: 'ACKNOWLEDGED', note: 'reviewed' })
    const reviewResult = await submit(commandDir, review)
    expect(reviewResult).toMatchObject({ status: 'COMPLETED', result: { proposalId: 'prop-1', proposalVersion: 1, outcome: 'ACKNOWLEDGED' } })
    expect((await persistence.getProposal('prop-1'))?.status).toBe('SUBMITTED')
    expect(await persistence.listProposalReviews('prop-1')).toHaveLength(1)

    const catchup = makeCommand('CYCLE_CATCHUP', 'sched-5m', {
      windowStart: '2026-01-01T00:00:00.000Z',
      windowEnd: '2026-01-01T00:05:00.000Z',
      reason: 'missed window',
    }, { expectedVersion: 1 })
    const catchupResult = await submit(commandDir, catchup)
    expect(catchupResult).toMatchObject({ status: 'COMPLETED', result: { scheduleId: 'sched-5m', status: 'PENDING', snapshotId } })
    expect(await persistence.getInspectionCycle(String((catchupResult.result as Record<string, unknown>).cycleId))).toMatchObject({ catchUp: true, createdBy: 'ADMIN' })

    const cancel = makeCommand('TASK_CANCEL', 'task-1', { reason: 'operator cancel', expectedVersion: 0 })
    const cancelResult = await submit(commandDir, cancel)
    expect(cancelResult).toMatchObject({ status: 'COMPLETED', result: { taskId: 'task-1', status: 'QUEUED', version: 1 } })
    expect(await persistence.getTask('task-1')).toMatchObject({ status: 'QUEUED', cancelRequestedAt: AT, cancelReason: 'operator cancel', version: 1 })
    const cancelled = await persistence.checkpointTaskCancellation({ taskId: 'task-1', finishedAt: AT })
    expect(cancelled).toMatchObject({ status: 'CANCELLED', version: 2 })

    await writeFile(configPath, sample.replace('value: 1000', 'value: 2000'), 'utf8')
    const reload = makeCommand('CONFIG_RELOAD', 'business-config', { expectedVersion: 1, reason: 'raise threshold' })
    const reloadResult = await submit(commandDir, reload)
    expect(reloadResult).toMatchObject({ status: 'COMPLETED', result: { version: 2 } })
    const rollback = makeCommand('CONFIG_ROLLBACK', 'business-config', { targetVersion: 1, reason: 'restore threshold' }, { expectedVersion: 2 })
    const rollbackResult = await submit(commandDir, rollback)
    expect(rollbackResult).toMatchObject({ status: 'COMPLETED', result: { version: 3 } })
    expect((await runtime.getActiveSnapshot())?.version).toBe(3)

    const actions = [
      'risk_cycle.close',
      'risk_cycle.reopen',
      'risk_cycle.observe_start',
      'risk_cycle.unknown_resolve',
      'proposal.review_record',
      'inspection_cycle.catchup',
      'task.cancel',
      'config.reload',
      'config.rollback',
    ]
    for (const action of actions) {
      const records = await persistence.queryAuditRecords({ action })
      expect(records.some(record => record.resultStatus === 'SUCCESS' && record.actorType === 'ADMIN'), `missing admin audit for ${action}`).toBe(true)
    }
    const exported = await persistence.exportData()
    expect(JSON.stringify(exported.tables)).not.toContain('tenantId')
    expect(JSON.stringify(exported.tables)).not.toContain('tenant_id')
    expect(await readdir(join(commandDir, 'processed')).then(entries => entries.length)).toBeGreaterThanOrEqual(9)
    expect(toolsCalls).toContain('tools.registerAll')
    await runtime.stop()
  })

  it('boots through the real Loader, authenticates a signed command file, and exposes only the eleven business tools', async () => {
    const dir = await makeTempDir()
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    const publicKeyPem = String(publicKey.export({ type: 'spki', format: 'pem' }))
    const keyring = JSON.stringify({ keys: { 'admin-key-1': publicKeyPem } })
    const dataDir = join(dir, 'data')
    const commandDir = join(dataDir, 'admin', 'commands')
    const sqlitePath = join(dataDir, 'risk-monitor.sqlite')
    const configPath = join(dir, 'cordis.yml')
    const yaml = [
      "- name: '@deepseek-ai/dsh-session-data-persisted'",
      "- name: '@deepseek-ai/dsh-session-projection'",
      "- name: '@deepseek-ai/dsh-system-prompt'",
      '  config: {}',
      "- name: '@deepseek-ai/dsh-tools'",
      "- name: '@deepseek-ai/dsh-tool-registry-native'",
      '- id: risk-monitor',
      "  name: '@deepseek-ai/dsh-risk-monitor-plugin'",
      '  config:',
      '    enabled: true',
      `    dataDir: ${JSON.stringify(dataDir)}`,
      `    sqlitePath: ${JSON.stringify(sqlitePath)}`,
      `    businessConfigPath: ${JSON.stringify(SAMPLE_BUSINESS_CONFIG)}`,
      '    scheduler:',
      '      enabled: true',
      '    admin:',
      '      authMode: SIGNATURE',
      `      commandDir: ${JSON.stringify(commandDir)}`,
      `      acl: ${JSON.stringify(join(dataDir, 'admin', 'acl'))}`,
      '      allowedCommands:',
      ...ALL_COMMANDS.map(command => `        - ${command}`),
      '      signingKeyRef: RISK_MONITOR_ADMIN_SIGNING_KEY',
      '      clockSkewSeconds: 300',
      '      nonceTtlSeconds: 600',
      '    notification:',
      '      agentTarget:',
      '        sessionId: session-1',
      '    logLevel: INFO',
      '    logging:',
      '      maxFileBytes: 1048576',
      '      maxFiles: 5',
      '',
    ].join('\n')
    await writeFile(configPath, yaml)
    const context = new Context()
    contexts.push(context)
    context.baseUrl = pathToFileURL(dir).href + '/'
    await context.plugin(MemoryCredentials, {
      RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
      RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
      RISK_MONITOR_ADMIN_SIGNING_KEY: keyring,
    })
    await context.plugin(Loader)
    context.loader.builtins.include = Include
    const modules = new Map<string, unknown>([
      ['@deepseek-ai/dsh-session-data-persisted', SessionDataPersisted],
      ['@deepseek-ai/dsh-session-projection', SessionProjection],
      ['@deepseek-ai/dsh-system-prompt', SystemPrompt],
      ['@deepseek-ai/dsh-tools', ToolRuntime],
      ['@deepseek-ai/dsh-tool-registry-native', NativeToolRegistry],
      ['@deepseek-ai/dsh-risk-monitor-plugin', RiskMonitorPlugin],
    ])
    context.loader.internal = {
      version: 'v2',
      async import(specifier: string) {
        if (!modules.has(specifier)) throw new Error(`unexpected Loader import: ${specifier}`)
        return modules.get(specifier)
      },
    } as never
    await context.loader.create({ name: 'cordis:include', config: { path: pathToFileURL(configPath).href } })
    await context.loader.await()

    const registered = context.tools.getAll().map(tool => tool.name).filter(name => (TOOL_NAMES as readonly string[]).includes(name)).sort()
    expect(registered).toEqual([...TOOL_NAMES].sort())
    expect(TOOL_NAMES).toHaveLength(11)
    for (const operation of ADMIN_OPERATION_TYPES) {
      expect(context.tools.getAll().map(tool => tool.name)).not.toContain(operation)
      expect(RISK_MONITOR_ALLOWED_TOOLS).not.toContain(operation)
    }
    expect(RISK_MONITOR_ALLOWED_TOOLS).toHaveLength(12)

    const payload = { windowStart: '2026-01-01T00:00:00.000Z', windowEnd: '2026-01-01T00:05:00.000Z', reason: 'signed catchup' }
    const unsigned = makeCommand('CYCLE_CATCHUP', 'sched-5m', payload, {
      expectedVersion: 1,
      issuedAt: new Date().toISOString(),
      authMode: 'SIGNATURE',
      keyId: 'admin-key-1',
    })
    const signed = { ...unsigned, signature: signAdminCommand(unsigned, privateKey) }
    await writeFile(join(commandDir, `${signed.commandId}.json`), JSON.stringify(signed), 'utf8')
    const resultText = await waitForFile(join(commandDir, 'outbox', `${signed.commandId}.json`), 10000)
    const result = JSON.parse(resultText) as Record<string, unknown>
    expect(result).toMatchObject({ commandId: signed.commandId, status: 'COMPLETED', result: { scheduleId: 'sched-5m', status: 'PENDING' } })
    await context.fiber.dispose()
    const db = new DatabaseSync(sqlitePath)
    try {
      const row = db.prepare('SELECT schedule_id, status, created_by FROM inspection_cycle WHERE cycle_id = ?').get(String((result.result as Record<string, unknown>).cycleId))
      expect(row).toEqual({ schedule_id: 'sched-5m', status: 'PENDING', created_by: 'ADMIN' })
    } finally {
      db.close()
    }
  })

  it('recovers a claimed PROCESSING command as UNKNOWN on the next runtime start without re-executing it', async () => {
    const dir = await makeTempDir()
    const configPath = join(dir, 'business-config.yaml')
    await writeFile(configPath, await readFile(SAMPLE_BUSINESS_CONFIG, 'utf8'), 'utf8')
    const first = await createRuntime({ dir, businessConfigPath: configPath, pollIntervalMs: 0 })
    await first.start(realConfig(dir, { businessConfigPath: configPath }))
    const persistence = first.persistence as SqlitePersistenceAdapter | null
    if (persistence === null) throw new Error('persistence missing')
    const snapshot = await first.getActiveSnapshot()
    if (snapshot === null) throw new Error('active snapshot missing')
    await persistence.runWriteTransaction((tx) => {
      tx.putTask(makeTask(snapshot.configSnapshotId))
    })
    const command = makeCommand('TASK_CANCEL', 'task-1', { reason: 'interrupted', expectedVersion: 0 })
    const processing = adminCommandSchema.parse({
      ...command,
      schemaVersion: '1.0',
      createdAt: AT,
      updatedAt: AT,
      piiLevel: 'NONE',
      auditRef: command.commandId,
      status: 'PROCESSING',
      result: null,
      error: null,
      completedAt: null,
    })
    const nonce: AdminNonce = {
      schemaVersion: '1.0',
      createdAt: AT,
      updatedAt: AT,
      piiLevel: 'NONE',
      auditRef: command.commandId,
      operator: command.operator,
      nonce: command.nonce,
      commandId: command.commandId,
      issuedAt: AT,
      expiresAt: '2026-01-01T00:10:00.000Z',
    }
    await persistence.claimAdminCommand(processing, nonce)
    await first.stop()

    const second = await createRuntime({ dir, businessConfigPath: configPath, pollIntervalMs: 0 })
    await second.start(realConfig(dir, { businessConfigPath: configPath }))
    const commandDir = second.config?.admin.commandDir
    if (commandDir === undefined) throw new Error('commandDir missing')
    const result = JSON.parse(await waitForFile(join(commandDir, 'outbox', `${command.commandId}.json`))) as Record<string, unknown>
    expect(result).toMatchObject({ commandId: command.commandId, status: 'UNKNOWN', error: { code: 'UNKNOWN' } })
    const secondPersistence = second.persistence as SqlitePersistenceAdapter | null
    if (secondPersistence === null) throw new Error('persistence missing')
    expect((await secondPersistence.getAdminCommand(command.commandId))?.status).toBe('UNKNOWN')
    expect((await secondPersistence.getTask('task-1'))?.status).toBe('QUEUED')
    const recovered = await secondPersistence.queryAuditRecords({ action: 'admin.command.recovered' })
    expect(recovered).toHaveLength(1)
    expect(recovered[0]).toMatchObject({ actorType: 'SYSTEM', resultStatus: 'UNKNOWN', requestId: command.commandId })
    await second.stop()
  })

  it('fails closed when the administrator directory ACL check fails during runtime start', async () => {
    const dir = await makeTempDir()
    const failingAcl: AdminAclPort = { check: async () => ({ ok: false, reason: 'broad write principal' }) }
    const runtime = await createRuntime({ dir, acl: failingAcl })
    await expect(runtime.start(realConfig(dir))).rejects.toMatchObject({ code: 'RISK_MONITOR_ADMIN_ACL_DENIED' })
    expect(runtime.state).toBe('failed')
    expect(runtime.readiness.isReady()).toBe(false)
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
  })
})
