import { execFileSync } from 'node:child_process'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { existsSync } from 'node:fs'
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import {
  AdminCommandService,
  ConfigService,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  adminCommandSchema,
  auditRecordSchema,
  canonicalizeJson,
  proposalSchema,
  riskCycleSchema,
  riskEventSchema,
  signAdminCommand,
  taskSchema,
  verifyAdminCommandSignature,
  type AdminOperationType,
  type AdminNonce,
  type RiskCycle,
  type RiskEvent,
  type Task,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import {
  AdminCommandAdapter,
  PlatformAdminAclAdapter,
  hasBroadWriteGrant,
  isPosixDirectoryOwnerOnly,
  isSafeCommandId,
  type AdminAclPort,
  type AdminIdentityPort,
  type AdminSignatureVerifierPort,
} from '../src/admin-watcher.ts'
import { SqlitePersistenceAdapter } from '../src/persistence.ts'

const AT = '2026-01-01T00:00:00.000Z'
const ALL_COMMANDS: AdminOperationType[] = [
  'PROPOSAL_REVIEW_RECORD',
  'RISK_CYCLE_CLOSE',
  'RISK_CYCLE_REOPEN',
  'RISK_CYCLE_OBSERVE_START',
  'UNKNOWN_RESOLVE',
  'CYCLE_CATCHUP',
  'TASK_CANCEL',
  'CONFIG_RELOAD',
  'CONFIG_ROLLBACK',
]

const tempDirs: string[] = []
const openHarnesses: { persistence: SqlitePersistenceAdapter }[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-admin-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const harness of openHarnesses.splice(0)) {
    try {
      await harness.persistence.close()
    } catch {
      // Closing an already-closed test database is harmless.
    }
  }
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

function baseCommon(id: string) {
  return { schemaVersion: '1.0', createdAt: AT, updatedAt: AT, piiLevel: 'NONE' as const, auditRef: id }
}

function makeRiskEvent(overrides: Record<string, unknown> = {}): RiskEvent {
  return riskEventSchema.parse({
    ...baseCommon('re-1'),
    riskEventId: 're-1',
    subjectType: 'APPLICATION',
    subjectId: 'app-1',
    riskType: 'BR-001',
    firstDetectedAt: AT,
    lastDetectedAt: AT,
    currentSeverity: 'HIGH',
    activeRiskCycleId: 'rc-1',
    riskCycleIds: ['rc-1'],
    dataQuality: { status: 'NORMAL', missingFields: [], reasons: [], sampledAt: AT },
    sourceRefs: [],
    createdAt: AT,
    updatedAt: AT,
    ...overrides,
  })
}

function makeRiskCycle(snapshotId: string, overrides: Record<string, unknown> = {}): RiskCycle {
  return riskCycleSchema.parse({
    ...baseCommon('rc-1'),
    riskCycleId: 'rc-1',
    riskEventId: 're-1',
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

function makeProposal(overrides: Record<string, unknown> = {}) {
  return proposalSchema.parse({
    ...baseCommon('prop-1'),
    proposalId: 'prop-1',
    riskEventId: 're-1',
    riskCycleId: 'rc-1',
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
    withdrawnAt: null,
    supersededBy: null,
    expiresAt: null,
    idempotencyKeyHash: 'a'.repeat(64),
    ...overrides,
  })
}

function makeTask(snapshotId: string, overrides: Record<string, unknown> = {}): Task {
  return taskSchema.parse({
    ...baseCommon('task-1'),
    taskId: 'task-1',
    taskType: 'COLLECTION',
    status: 'QUEUED',
    cycleId: 'cycle-1',
    inputHash: 'a'.repeat(64),
    window: { start: AT, end: '2026-01-01T00:05:00.000Z' },
    mode: 'WINDOW',
    sourceId: 'src-mysql',
    configSnapshotId: snapshotId,
    idempotencyKeyHash: 'b'.repeat(64),
    attempt: 0,
    maxAttempts: 3,
    progress: 0,
    deadlineAt: '2026-01-01T01:00:00.000Z',
    createdAt: AT,
    version: 0,
    ...overrides,
  })
}

let commandSequence = 0

function makeCommand(
  operationType: AdminOperationType,
  targetId: string,
  payload: Record<string, unknown>,
  overrides: Record<string, unknown> = {},
) {
  commandSequence += 1
  const expectedVersion = typeof overrides.expectedVersion === 'number'
    ? overrides.expectedVersion
    : typeof payload.expectedVersion === 'number'
      ? payload.expectedVersion
      : typeof payload.proposalVersion === 'number'
        ? payload.proposalVersion
        : 1
  const reason = typeof payload.reason === 'string'
    ? payload.reason
    : typeof payload.basis === 'string'
      ? payload.basis
      : 'operator reason'
  return {
    commandId: `cmd-${commandSequence}`,
    schemaVersion: '1.0',
    operationType,
    targetId,
    operator: 'admin-1',
    reason,
    expectedVersion,
    payload,
    issuedAt: AT,
    nonce: `nonce-${commandSequence}`,
    payloadHash: sha256Json(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
    ...overrides,
  }
}

interface HarnessOptions {
  readonly authMode?: 'SIGNATURE' | 'OS_ACL'
  readonly acl?: AdminAclPort
  readonly identity?: AdminIdentityPort
  readonly verifier?: AdminSignatureVerifierPort
  readonly pollIntervalMs?: number
  readonly signingKeyRef?: string | null
}

async function createHarness(options: HarnessOptions = {}) {
  const dir = await makeTempDir()
  const clock = new FixedClock()
  const idGenerator = new SequentialIdGenerator()
  const logger = new RecordingLogger()
  const audit = new RecordingAuditPort()
  const persistence = new SqlitePersistenceAdapter(join(dir, 'risk-monitor.sqlite'), () => clock.now())
  await persistence.openAndMigrate()
  openHarnesses.push({ persistence })
  const authMode = options.authMode ?? 'OS_ACL'
  const runtimeConfig = makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    admin: {
      authMode,
      commandDir: join(dir, 'admin-commands'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: ALL_COMMANDS,
      signingKeyRef: options.signingKeyRef ?? null,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
  })
  const configService = new ConfigService({
    loader: { loadAndValidate: async () => makeTestBusinessConfig() },
    runtimeConfig: () => runtimeConfig,
    store: persistence,
    audit,
    clock,
    idGenerator,
    logger,
  })
  await configService.loadAndValidate()
  await configService.activateInitialSnapshot()
  const snapshot = await configService.getActiveSnapshot()
  if (snapshot === null) throw new Error('active snapshot missing')
  const admin = new AdminCommandService({
    configService,
    store: persistence,
    audit,
    clock,
    idGenerator,
    logger,
    runtimeConfig: () => runtimeConfig,
    persistence: () => persistence,
  })
  const verifier: AdminSignatureVerifierPort = options.verifier ?? {
    verifyAdminCommand: async () => false,
  }
  const adapter = new AdminCommandAdapter({
    adminCommands: admin,
    store: persistence,
    verifier,
    audit,
    clock,
    idGenerator,
    logger,
    runtimeConfig: () => runtimeConfig,
    ...(options.acl === undefined ? {} : { acl: options.acl }),
    ...(options.identity === undefined ? {} : { identity: options.identity }),
    ...(options.pollIntervalMs === undefined ? {} : { pollIntervalMs: options.pollIntervalMs }),
  })
  return { dir, clock, idGenerator, logger, audit, persistence, configService, admin, adapter, runtimeConfig, snapshot }
}

const permitAcl: AdminAclPort = { check: async () => ({ ok: true }) }
const identityOf = (fileOwner: string, currentOperator = 'risk-monitor-host'): AdminIdentityPort => ({
  currentOperator: () => currentOperator,
  commandFileOwner: async () => fileOwner,
})

async function waitForFile(path: string, timeoutMs = 5000): Promise<string> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(path)) return readFile(path, 'utf8')
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  throw new Error(`Timed out waiting for ${path}`)
}

describe('administrator use cases over SQLite', () => {
  it('closes a risk cycle, clears the active cycle, preserves related objects, and audits the transition', async () => {
    const h = await createHarness()
    const proposal = makeProposal()
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
      tx.putProposal(proposal)
    })
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'manual close', expectedVersion: 0 })
    const result = await h.admin.handle(command)
    expect(result.status).toBe('COMPLETED')
    expect(result.error).toBeNull()
    expect(result.result).toMatchObject({ riskCycleId: 'rc-1', status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    const cycle = await h.persistence.getRiskCycle('rc-1')
    expect(cycle?.status).toBe('RECOVERED')
    expect(cycle?.closureSource).toBe('MANUAL_CLOSE')
    expect(cycle?.closedAt).toBe(AT)
    expect(cycle?.score).toBe(60)
    expect(cycle?.severity).toBe('HIGH')
    expect(await h.persistence.getRiskCycleVersion('rc-1')).toBe(1)
    const event = await h.persistence.getRiskEvent('re-1')
    expect(event?.activeRiskCycleId).toBeNull()
    expect(event?.riskCycleIds).toEqual(['rc-1'])
    expect(await h.persistence.getProposal('prop-1')).toEqual(proposal)
    const transitions = await h.persistence.listRiskCycleTransitions('rc-1')
    expect(transitions).toHaveLength(1)
    expect(transitions[0]).toMatchObject({
      fromStatus: 'TRIGGERED',
      toStatus: 'RECOVERED',
      trigger: 'MANUAL_CLOSE',
      closureSource: 'MANUAL_CLOSE',
      reason: 'manual close',
      actor: 'admin-1',
      auditRef: result.auditRef,
    })
    const audits = await h.persistence.queryAuditRecords({ action: 'risk_cycle.close' })
    expect(audits).toHaveLength(1)
    expect(audits[0]).toMatchObject({
      actorType: 'ADMIN',
      actorId: 'admin-1',
      requestId: command.commandId,
      resultStatus: 'SUCCESS',
      objectRefs: [{ type: 'risk_cycle', id: 'rc-1' }],
    })
  })

  it('returns the original result for a repeated commandId and rejects a different payloadHash', async () => {
    const h = await createHarness()
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'manual close', expectedVersion: 0 })
    const first = await h.admin.handle(command)
    const second = await h.admin.handle(command)
    expect(second).toEqual(first)
    expect(await h.persistence.getRiskCycleVersion('rc-1')).toBe(1)
    const conflict = await h.admin.handle(makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'other', expectedVersion: 0 }, {
      commandId: command.commandId,
      nonce: 'nonce-conflict',
    }))
    expect(conflict.status).toBe('REJECTED')
    expect(conflict.error?.code).toBe('IDEMPOTENCY_CONFLICT')
    expect(await h.persistence.getRiskCycleVersion('rc-1')).toBe(1)
  })

  it('rejects a stale expectedVersion and an illegal transition with audited CONFLICT errors and no state change', async () => {
    const h = await createHarness()
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    const stale = await h.admin.handle(makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'close', expectedVersion: 4 }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect((await h.persistence.getRiskCycle('rc-1'))?.status).toBe('TRIGGERED')
    const missing = await h.admin.handle(makeCommand('RISK_CYCLE_CLOSE', 'missing', { reason: 'close', expectedVersion: 0 }))
    expect(missing.error?.code).toBe('NOT_FOUND')
    const first = await h.admin.handle(makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'close', expectedVersion: 0 }))
    expect(first.status).toBe('COMPLETED')
    const illegal = await h.admin.handle(makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'close again', expectedVersion: 1 }))
    expect(illegal.status).toBe('REJECTED')
    expect(illegal.error?.code).toBe('CONFLICT')
    expect(illegal.error?.message).toContain('Illegal risk cycle transition')
    const rejectedAudits = await h.persistence.queryAuditRecords({ action: 'risk_cycle.close' })
    expect(rejectedAudits.filter(record => record.resultStatus === 'REJECTED').length).toBe(3)
    expect((await h.persistence.getRiskCycle('rc-1'))?.status).toBe('RECOVERED')
  })

  it('reopens a recovered cycle by creating a new TRIGGERED cycle without mutating the historical cycle', async () => {
    const h = await createHarness()
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    const closed = await h.admin.handle(makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'close', expectedVersion: 0 }))
    expect(closed.status).toBe('COMPLETED')
    const reopen = await h.admin.handle(makeCommand('RISK_CYCLE_REOPEN', 're-1', { reason: 'reopen', expectedVersion: 1 }))
    expect(reopen.status).toBe('COMPLETED')
    const newCycleId = String(reopen.result?.riskCycleId)
    expect(newCycleId).not.toBe('rc-1')
    expect(reopen.result).toMatchObject({ riskEventId: 're-1', status: 'TRIGGERED', previousCycleId: 'rc-1' })
    const oldCycle = await h.persistence.getRiskCycle('rc-1')
    expect(oldCycle?.status).toBe('RECOVERED')
    expect(oldCycle?.closedAt).toBe(AT)
    const newCycle = await h.persistence.getRiskCycle(newCycleId)
    expect(newCycle).toMatchObject({ status: 'TRIGGERED', reopenSource: 'MANUAL_REOPEN', previousCycleId: 'rc-1', score: null, severity: null })
    const event = await h.persistence.getRiskEvent('re-1')
    expect(event?.activeRiskCycleId).toBe(newCycleId)
    expect(event?.riskCycleIds).toEqual(['rc-1', newCycleId])
    const again = await h.admin.handle(makeCommand('RISK_CYCLE_REOPEN', 're-1', { reason: 'reopen again', expectedVersion: 2 }))
    expect(again.status).toBe('REJECTED')
    expect(again.error?.code).toBe('CONFLICT')
    const transitions = await h.persistence.listRiskCycleTransitions(newCycleId)
    expect(transitions[0]).toMatchObject({ fromStatus: 'RECOVERED', toStatus: 'TRIGGERED', trigger: 'MANUAL_REOPEN', reopenSource: 'MANUAL_REOPEN' })
  })

  it('starts an observation cycle only when no active cycle exists and never creates a risk event', async () => {
    const h = await createHarness()
    const recovered = makeRiskCycle(h.snapshot.configSnapshotId, { status: 'RECOVERED', closureSource: 'MANUAL_CLOSE', closedAt: AT })
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent({ activeRiskCycleId: null }))
      tx.putRiskCycle(recovered)
    })
    const result = await h.admin.handle(makeCommand('RISK_CYCLE_OBSERVE_START', 're-1', {
      initialStatus: 'NORMAL',
      reason: 'watch closely',
      expectedVersion: 1,
    }))
    expect(result.status).toBe('COMPLETED')
    const cycleId = String(result.result?.riskCycleId)
    expect(result.result).toMatchObject({ riskEventId: 're-1', status: 'NORMAL' })
    const cycle = await h.persistence.getRiskCycle(cycleId)
    expect(cycle).toMatchObject({ status: 'NORMAL', riskEventId: 're-1', score: null, severity: null })
    expect(await h.persistence.getRiskEvent('re-1')).toMatchObject({ activeRiskCycleId: cycleId, riskCycleIds: ['rc-1', cycleId] })
    expect(await h.persistence.getRiskEvent('re-2')).toBeNull()
    const second = await h.admin.handle(makeCommand('RISK_CYCLE_OBSERVE_START', 're-1', {
      initialStatus: 'PENDING',
      reason: 'another',
      expectedVersion: 2,
    }))
    expect(second.status).toBe('REJECTED')
    expect(second.error?.code).toBe('CONFLICT')
    const missing = await h.admin.handle(makeCommand('RISK_CYCLE_OBSERVE_START', 'missing', {
      initialStatus: 'PENDING',
      reason: 'another',
      expectedVersion: 0,
    }))
    expect(missing.error?.code).toBe('NOT_FOUND')
  })

  it('resolves UNKNOWN cycles through the state machine and rejects other resolutions', async () => {
    const h = await createHarness()
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId, { status: 'UNKNOWN' }))
    })
    const resolved = await h.admin.handle(makeCommand('UNKNOWN_RESOLVE', 'rc-1', {
      resolution: 'ONGOING',
      basis: 'data quality recovered',
      expectedVersion: 0,
    }))
    expect(resolved.status).toBe('COMPLETED')
    expect(resolved.result).toMatchObject({ riskCycleId: 'rc-1', status: 'ONGOING', resolution: 'ONGOING' })
    const cycle = await h.persistence.getRiskCycle('rc-1')
    expect(cycle?.status).toBe('ONGOING')
    expect(cycle?.closureSource).toBeNull()
    expect((await h.persistence.getRiskEvent('re-1'))?.activeRiskCycleId).toBe('rc-1')
    const transition = (await h.persistence.listRiskCycleTransitions('rc-1'))[0]
    expect(transition).toMatchObject({
      fromStatus: 'UNKNOWN',
      toStatus: 'ONGOING',
      trigger: 'UNKNOWN_RESOLVE_ONGOING',
      reason: 'data quality recovered',
    })
    const illegal = await h.admin.handle(makeCommand('UNKNOWN_RESOLVE', 'rc-1', {
      resolution: 'RECOVERED',
      basis: 'try close',
      expectedVersion: 1,
    }))
    expect(illegal.status).toBe('REJECTED')
    expect(illegal.error?.code).toBe('CONFLICT')
    expect((await h.persistence.getRiskCycle('rc-1'))?.status).toBe('ONGOING')
  })

  it('appends a proposal review record without changing the proposal and rejects version or status conflicts', async () => {
    const h = await createHarness()
    const proposal = makeProposal()
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
      tx.putProposal(proposal)
    })
    const result = await h.admin.handle(makeCommand('PROPOSAL_REVIEW_RECORD', 'prop-1', {
      proposalVersion: 1,
      outcome: 'ACKNOWLEDGED',
      note: 'reviewed by operator',
    }))
    expect(result.status).toBe('COMPLETED')
    expect(result.result).toMatchObject({ proposalId: 'prop-1', proposalVersion: 1, outcome: 'ACKNOWLEDGED' })
    expect(await h.persistence.getProposal('prop-1')).toEqual(proposal)
    const reviews = await h.persistence.listProposalReviews('prop-1')
    expect(reviews).toHaveLength(1)
    expect(reviews[0]).toMatchObject({ proposalId: 'prop-1', proposalVersion: 1, reviewer: 'admin-1', outcome: 'ACKNOWLEDGED', note: 'reviewed by operator' })
    const stale = await h.admin.handle(makeCommand('PROPOSAL_REVIEW_RECORD', 'prop-1', { proposalVersion: 2, outcome: 'DISMISSED' }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    const missing = await h.admin.handle(makeCommand('PROPOSAL_REVIEW_RECORD', 'missing', { proposalVersion: 1, outcome: 'DISMISSED' }))
    expect(missing.error?.code).toBe('NOT_FOUND')
    await h.persistence.runWriteTransaction((tx) => {
      tx.putProposal(makeProposal({ proposalId: 'prop-2', status: 'GENERATED' }))
    })
    const generated = await h.admin.handle(makeCommand('PROPOSAL_REVIEW_RECORD', 'prop-2', { proposalVersion: 1, outcome: 'DISMISSED' }))
    expect(generated.status).toBe('REJECTED')
    expect(generated.error?.code).toBe('CONFLICT')
  })

  it('creates catch-up inspection cycles idempotently per schedule window and binds the original snapshot', async () => {
    const h = await createHarness()
    const payload = { windowStart: '2026-01-01T00:00:00.000Z', windowEnd: '2026-01-01T00:05:00.000Z', reason: 'missed window' }
    const first = await h.admin.handle(makeCommand('CYCLE_CATCHUP', 'sched-5m', payload, { expectedVersion: 1 }))
    expect(first.status).toBe('COMPLETED')
    expect(first.result).toMatchObject({
      scheduleId: 'sched-5m',
      status: 'PENDING',
      snapshotId: h.snapshot.configSnapshotId,
      created: true,
    })
    const cycleId = String(first.result?.cycleId)
    const stored = await h.persistence.getInspectionCycle(cycleId)
    expect(stored).toMatchObject({
      scheduleId: 'sched-5m',
      triggerType: 'BACKFILL',
      status: 'PENDING',
      createdBy: 'ADMIN',
      catchUp: true,
      missedReason: 'missed window',
      snapshotId: h.snapshot.configSnapshotId,
      expectedComponents: ['JAVA'],
    })
    const second = await h.admin.handle(makeCommand('CYCLE_CATCHUP', 'sched-5m', payload, { expectedVersion: 1 }))
    expect(second.status).toBe('COMPLETED')
    expect(second.result).toMatchObject({ cycleId, created: false, snapshotId: h.snapshot.configSnapshotId })
    const otherWindow = await h.admin.handle(makeCommand('CYCLE_CATCHUP', 'sched-5m', {
      windowStart: '2026-01-01T00:05:00.000Z',
      windowEnd: '2026-01-01T00:10:00.000Z',
      reason: 'next window',
    }, { expectedVersion: 1 }))
    expect(otherWindow.result?.cycleId).not.toBe(cycleId)
    const stale = await h.admin.handle(makeCommand('CYCLE_CATCHUP', 'sched-5m', payload, { expectedVersion: 9 }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    const unknownSchedule = await h.admin.handle(makeCommand('CYCLE_CATCHUP', 'sched-other', payload, { expectedVersion: 1 }))
    expect(unknownSchedule.error?.code).toBe('NOT_FOUND')
    const badWindow = await h.admin.handle(makeCommand('CYCLE_CATCHUP', 'sched-5m', {
      windowStart: '2026-01-01T00:10:00.000Z',
      windowEnd: '2026-01-01T00:05:00.000Z',
      reason: 'bad',
    }, { expectedVersion: 1 }))
    expect(badWindow.error?.code).toBe('VALIDATION_ERROR')
  })

  it('requests cooperative cancellation for QUEUED and RUNNING tasks and lets the worker checkpoint reach CANCELLED', async () => {
    const h = await createHarness()
    const queued = makeTask(h.snapshot.configSnapshotId)
    const running = makeTask(h.snapshot.configSnapshotId, {
      taskId: 'task-2',
      status: 'RUNNING',
      leaseOwner: 'worker-1',
      idempotencyKeyHash: 'c'.repeat(64),
    })
    const succeeded = makeTask(h.snapshot.configSnapshotId, { taskId: 'task-3', status: 'SUCCEEDED', idempotencyKeyHash: 'd'.repeat(64) })
    await h.persistence.runWriteTransaction((tx) => {
      tx.putTask(queued)
      tx.putTask(running)
      tx.putTask(succeeded)
    })
    const cancelQueued = await h.admin.handle(makeCommand('TASK_CANCEL', 'task-1', { reason: 'operator cancel', expectedVersion: 0 }))
    expect(cancelQueued.status).toBe('COMPLETED')
    expect(cancelQueued.result).toMatchObject({ taskId: 'task-1', status: 'QUEUED', cancelReason: 'operator cancel', version: 1 })
    const storedQueued = await h.persistence.getTask('task-1')
    expect(storedQueued).toMatchObject({
      status: 'QUEUED',
      cancelRequestedAt: AT,
      cancelReason: 'operator cancel',
      finishedAt: null,
      version: 1,
    })
    expect(storedQueued?.error).toBeNull()
    const cancelRunning = await h.admin.handle(makeCommand('TASK_CANCEL', 'task-2', { reason: 'operator cancel', expectedVersion: 0 }))
    expect(cancelRunning.status).toBe('COMPLETED')
    expect(cancelRunning.result).toMatchObject({ taskId: 'task-2', status: 'RUNNING', version: 1 })
    const storedRunning = await h.persistence.getTask('task-2')
    expect(storedRunning).toMatchObject({
      status: 'RUNNING',
      cancelRequestedAt: AT,
      cancelReason: 'operator cancel',
      leaseOwner: 'worker-1',
      finishedAt: null,
      version: 1,
    })
    const terminal = await h.admin.handle(makeCommand('TASK_CANCEL', 'task-3', { reason: 'too late', expectedVersion: 0 }))
    expect(terminal.status).toBe('REJECTED')
    expect(terminal.error?.code).toBe('CONFLICT')
    const stale = await h.admin.handle(makeCommand('TASK_CANCEL', 'task-1', { reason: 'stale', expectedVersion: 0 }))
    expect(stale.error?.code).toBe('CONFLICT')
    const beforeCheckpoint = await h.persistence.queryAuditRecords()
    expect(beforeCheckpoint.filter(record => record.action === 'task.cancel' && record.resultStatus === 'SUCCESS')).toHaveLength(2)
    expect(beforeCheckpoint.filter(record => record.action === 'task.cancel_requested')).toHaveLength(2)
    expect(beforeCheckpoint.filter(record => record.action === 'task.cancelled')).toHaveLength(0)
    const cancelledQueued = await h.persistence.checkpointTaskCancellation({ taskId: 'task-1', finishedAt: AT })
    expect(cancelledQueued).toMatchObject({ status: 'CANCELLED', version: 2, finishedAt: AT })
    const cancelledRunning = await h.persistence.checkpointTaskCancellation({ taskId: 'task-2', owner: 'worker-1', finishedAt: AT })
    expect(cancelledRunning).toMatchObject({ status: 'CANCELLED', version: 2, finishedAt: AT, leaseOwner: null })
    expect(cancelledRunning.error).toMatchObject({ code: 'CANCELLED_BY_OPERATOR' })
    const audits = await h.persistence.queryAuditRecords()
    expect(audits.filter(record => record.action === 'task.cancelled')).toHaveLength(2)
  })

  it('leaves no partial effect when a use-case transaction fails and finalizes the command UNKNOWN', async () => {
    const h = await createHarness()
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    const db = new DatabaseSync(join(h.dir, 'risk-monitor.sqlite'))
    db.exec("CREATE TRIGGER fail_close_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'risk_cycle.close' BEGIN SELECT RAISE(ABORT, 'audit write failed'); END")
    db.close()
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'manual close', expectedVersion: 0 })
    const result = await h.admin.handle(command)
    expect(result.status).toBe('UNKNOWN')
    expect(result.error?.message).toBe('Administrator command failed')
    expect((await h.persistence.getRiskCycle('rc-1'))?.status).toBe('TRIGGERED')
    expect(await h.persistence.listRiskCycleTransitions('rc-1')).toHaveLength(0)
    expect((await h.persistence.getAdminCommand(command.commandId))?.status).toBe('UNKNOWN')
    expect(h.audit.records.some(record => record.action === 'admin.command.failed' && record.resultStatus === 'FAILED')).toBe(true)
    expect(await h.persistence.queryAuditRecords({ action: 'risk_cycle.close' })).toHaveLength(0)
  })

  it('rejects unknown fields and mismatched envelope values before claiming a command', async () => {
    const h = await createHarness()
    await expect(h.admin.handle({ ...makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0 }), extra: true }))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_ADMIN_COMMAND_INVALID' })
    await expect(h.admin.handle({ ...makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0 }), operationType: 'DELETE_ALL' }))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_ADMIN_COMMAND_INVALID' })
    expect(h.audit.records.some(record => record.action === 'admin.command.rejected')).toBe(true)
    const mismatched = await h.admin.handle(makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0 }, { expectedVersion: 5 }))
    expect(mismatched.status).toBe('REJECTED')
    expect(mismatched.error?.code).toBe('VALIDATION_ERROR')
    const unknownPayloadField = await h.admin.handle(makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0, extra: 1 }))
    expect(unknownPayloadField.status).toBe('REJECTED')
    expect(unknownPayloadField.error?.code).toBe('VALIDATION_ERROR')
  })
})

describe('AdminCommandAdapter', () => {
  it('validates directory ACL on start, fails closed, and supports start/stop/dispose lifecycle', async () => {
    const failingAcl: AdminAclPort = { check: async () => ({ ok: false, reason: 'broad write principal' }) }
    const denied = await createHarness({ acl: failingAcl })
    await expect(denied.adapter.start()).rejects.toMatchObject({ code: 'RISK_MONITOR_ADMIN_ACL_DENIED' })
    expect(denied.adapter.isStarted).toBe(false)

    const h = await createHarness({ acl: permitAcl, pollIntervalMs: 0 })
    await h.adapter.start()
    expect(h.adapter.isStarted).toBe(true)
    await expect(h.adapter.start()).rejects.toMatchObject({ code: 'RISK_MONITOR_LIFECYCLE_FAILED' })
    await h.adapter.stop()
    expect(h.adapter.isStarted).toBe(false)
    await h.adapter.dispose()
    await expect(h.adapter.start()).rejects.toMatchObject({ code: 'RISK_MONITOR_LIFECYCLE_FAILED' })
  })

  it('processes OS_ACL command files, writes result files, and archives consumed inputs', async () => {
    const h = await createHarness({ acl: permitAcl, identity: identityOf('admin-1'), pollIntervalMs: 0 })
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    await h.adapter.start()
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'manual close', expectedVersion: 0 })
    const commandDir = h.runtimeConfig.admin.commandDir
    await writeFile(join(commandDir, 'close.json'), JSON.stringify(command), 'utf8')
    await h.adapter.pollOnce()
    const resultText = await waitForFile(join(commandDir, 'outbox', `${command.commandId}.json`))
    const result = JSON.parse(resultText) as Record<string, unknown>
    expect(result).toMatchObject({ commandId: command.commandId, status: 'COMPLETED' })
    expect((await h.persistence.getRiskCycle('rc-1'))?.status).toBe('RECOVERED')
    expect(await readdir(join(commandDir, 'processed'))).toHaveLength(1)
    expect((await readdir(commandDir)).filter(name => name.endsWith('.json'))).toHaveLength(0)
    await h.adapter.stop()
  })

  it('rejects a command whose operator matches the host OS account instead of an independent account', async () => {
    const h = await createHarness({ acl: permitAcl, identity: identityOf('admin-1', 'admin-1'), pollIntervalMs: 0 })
    await h.adapter.start()
    const command = makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0 })
    await writeFile(join(h.runtimeConfig.admin.commandDir, 'cmd.json'), JSON.stringify(command), 'utf8')
    await h.adapter.pollOnce()
    const result = JSON.parse(await waitForFile(join(h.runtimeConfig.admin.commandDir, 'outbox', `${command.commandId}.json`))) as Record<string, unknown>
    expect(result).toMatchObject({ status: 'REJECTED', error: { code: 'AUTHORIZATION_ERROR' } })
    expect(h.audit.records.some(record => record.action === 'admin.command.rejected' && record.resultStatus === 'REJECTED')).toBe(true)
    await h.adapter.stop()
  })

  it('rejects a command whose operator does not match the command file owner and audits it', async () => {
    const h = await createHarness({ acl: permitAcl, identity: identityOf('other-user'), pollIntervalMs: 0 })
    await h.adapter.start()
    const command = makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0 })
    await writeFile(join(h.runtimeConfig.admin.commandDir, 'cmd.json'), JSON.stringify(command), 'utf8')
    await h.adapter.pollOnce()
    const result = JSON.parse(await waitForFile(join(h.runtimeConfig.admin.commandDir, 'outbox', `${command.commandId}.json`))) as Record<string, unknown>
    expect(result).toMatchObject({ status: 'REJECTED', error: { code: 'AUTHORIZATION_ERROR' } })
    expect(h.audit.records.some(record => record.action === 'admin.command.rejected' && record.resultStatus === 'REJECTED')).toBe(true)
    await h.adapter.stop()
  })

  it('rejects a command whose qualified operator differs from the qualified file owner', async () => {
    const h = await createHarness({ acl: permitAcl, identity: identityOf('CORP\\admin', 'risk-monitor-host'), pollIntervalMs: 0 })
    await h.adapter.start()
    const command = makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0 }, { operator: 'EVIL\\admin' })
    await writeFile(join(h.runtimeConfig.admin.commandDir, 'cmd.json'), JSON.stringify(command), 'utf8')
    await h.adapter.pollOnce()
    const result = JSON.parse(await waitForFile(join(h.runtimeConfig.admin.commandDir, 'outbox', `${command.commandId}.json`))) as Record<string, unknown>
    expect(result).toMatchObject({ status: 'REJECTED', error: { code: 'AUTHORIZATION_ERROR' } })
    await h.adapter.stop()
  })

  it('authenticates SIGNATURE commands, rejects forged or tampered commands, and detects clock skew and nonce replay', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    const publicKeyPem = String(publicKey.export({ type: 'spki', format: 'pem' }))
    const verifier: AdminSignatureVerifierPort = {
      verifyAdminCommand: async command => verifyAdminCommandSignature(command, publicKeyPem),
    }
    const h = await createHarness({
      authMode: 'SIGNATURE',
      signingKeyRef: 'RISK_MONITOR_ADMIN_SIGNING_KEY',
      verifier,
      acl: permitAcl,
      pollIntervalMs: 0,
    })
    const commandDir = h.runtimeConfig.admin.commandDir
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    await h.adapter.start()
    const payload = { reason: 'signed close', expectedVersion: 0 }
    const unsigned = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', payload, { authMode: 'SIGNATURE', keyId: 'admin-key-1' })
    const signature = signAdminCommand(unsigned, privateKey)
    const signed = { ...unsigned, signature }
    await writeFile(join(commandDir, 'signed.json'), JSON.stringify(signed), 'utf8')
    await h.adapter.pollOnce()
    const result = JSON.parse(await waitForFile(join(commandDir, 'outbox', `${signed.commandId}.json`))) as Record<string, unknown>
    expect(result).toMatchObject({ commandId: signed.commandId, status: 'COMPLETED' })
    expect((await h.persistence.getRiskCycle('rc-1'))?.status).toBe('RECOVERED')

    const tamperedPayload = { reason: 'tampered', expectedVersion: 0 }
    const tampered = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', tamperedPayload, {
      authMode: 'SIGNATURE',
      keyId: 'admin-key-1',
      signature,
    })
    await writeFile(join(commandDir, 'tampered.json'), JSON.stringify(tampered), 'utf8')
    await h.adapter.pollOnce()
    const tamperedResult = JSON.parse(await waitForFile(join(commandDir, 'outbox', `${tampered.commandId}.json`))) as Record<string, unknown>
    expect(tamperedResult).toMatchObject({ status: 'REJECTED', error: { code: 'AUTHORIZATION_ERROR' } })

    const forgedUnsigned = makeCommand('RISK_CYCLE_REOPEN', 're-1', { reason: 'forged', expectedVersion: 1 }, { authMode: 'SIGNATURE', keyId: 'admin-key-1' })
    const forged = { ...forgedUnsigned, signature: Buffer.from('forged-signature').toString('base64') }
    await writeFile(join(commandDir, 'forged.json'), JSON.stringify(forged), 'utf8')
    await h.adapter.pollOnce()
    const forgedResult = JSON.parse(await waitForFile(join(commandDir, 'outbox', `${forged.commandId}.json`))) as Record<string, unknown>
    expect(forgedResult).toMatchObject({ status: 'REJECTED', error: { code: 'AUTHORIZATION_ERROR' } })

    const expiredUnsigned = makeCommand('RISK_CYCLE_REOPEN', 're-1', { reason: 'expired', expectedVersion: 1 }, {
      authMode: 'SIGNATURE',
      keyId: 'admin-key-1',
      issuedAt: '2025-12-31T23:00:00.000Z',
    })
    const expired = { ...expiredUnsigned, signature: signAdminCommand(expiredUnsigned, privateKey) }
    await writeFile(join(commandDir, 'expired.json'), JSON.stringify(expired), 'utf8')
    await h.adapter.pollOnce()
    const expiredResult = JSON.parse(await waitForFile(join(commandDir, 'outbox', `${expired.commandId}.json`))) as Record<string, unknown>
    expect(expiredResult).toMatchObject({ status: 'REJECTED', error: { code: 'VALIDATION_ERROR' } })

    const futureUnsigned = makeCommand('RISK_CYCLE_REOPEN', 're-1', { reason: 'future', expectedVersion: 1 }, {
      authMode: 'SIGNATURE',
      keyId: 'admin-key-1',
      issuedAt: '2026-01-01T00:10:00.000Z',
    })
    const future = { ...futureUnsigned, signature: signAdminCommand(futureUnsigned, privateKey) }
    await writeFile(join(commandDir, 'future.json'), JSON.stringify(future), 'utf8')
    await h.adapter.pollOnce()
    const futureResult = JSON.parse(await waitForFile(join(commandDir, 'outbox', `${future.commandId}.json`))) as Record<string, unknown>
    expect(futureResult).toMatchObject({ status: 'REJECTED', error: { code: 'VALIDATION_ERROR' } })

    const replayUnsigned = makeCommand('RISK_CYCLE_REOPEN', 're-1', { reason: 'replay', expectedVersion: 1 }, {
      authMode: 'SIGNATURE',
      keyId: 'admin-key-1',
      nonce: unsigned.nonce,
    })
    const replay = { ...replayUnsigned, signature: signAdminCommand(replayUnsigned, privateKey) }
    await writeFile(join(commandDir, 'replay.json'), JSON.stringify(replay), 'utf8')
    await h.adapter.pollOnce()
    const replayResult = JSON.parse(await waitForFile(join(commandDir, 'outbox', `${replay.commandId}.json`))) as Record<string, unknown>
    expect(replayResult).toMatchObject({ status: 'REJECTED', error: { code: 'REPLAY_DETECTED' } })
    expect((await h.persistence.getRiskEvent('re-1'))?.riskCycleIds).toEqual(['rc-1'])
    await h.adapter.stop()
  })

  it('recovers interrupted commands as UNKNOWN without re-executing them and restores missing result files', async () => {
    const h = await createHarness({ acl: permitAcl, pollIntervalMs: 0 })
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'interrupted', expectedVersion: 0 })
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
    await h.persistence.claimAdminCommand(processing, nonce)
    await h.adapter.start()
    const resultText = await waitForFile(join(h.runtimeConfig.admin.commandDir, 'outbox', `${command.commandId}.json`))
    const result = JSON.parse(resultText) as Record<string, unknown>
    expect(result).toMatchObject({ commandId: command.commandId, status: 'UNKNOWN', error: { code: 'UNKNOWN' } })
    expect((await h.persistence.getAdminCommand(command.commandId))?.status).toBe('UNKNOWN')
    expect((await h.persistence.getRiskCycle('rc-1'))?.status).toBe('TRIGGERED')
    expect(await h.persistence.listRiskCycleTransitions('rc-1')).toHaveLength(0)
    const recoveredAudits = await h.persistence.queryAuditRecords({ action: 'admin.command.recovered' })
    expect(recoveredAudits).toHaveLength(1)
    expect(recoveredAudits[0]).toMatchObject({ actorType: 'SYSTEM', actorId: 'risk-monitor-admin-watcher', resultStatus: 'UNKNOWN' })
    expect(h.audit.records.some(record => record.action === 'admin.command.recovered' && record.resultStatus === 'UNKNOWN')).toBe(true)
    await h.adapter.stop()
  })

  it('restores a rejected command result with its original auditRef after a restart', async () => {
    const h = await createHarness({ acl: permitAcl, identity: identityOf('admin-1'), pollIntervalMs: 0 })
    const command = makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0, extra: 1 })
    const result = await h.admin.handle(command)
    expect(result).toMatchObject({ commandId: command.commandId, status: 'REJECTED' })
    expect(await h.persistence.getAdminCommand(command.commandId)).not.toBeNull()
    await h.adapter.start()
    const resultText = await waitForFile(join(h.runtimeConfig.admin.commandDir, 'outbox', `${command.commandId}.json`))
    const restored = JSON.parse(resultText) as Record<string, unknown>
    expect(restored).toMatchObject({ commandId: command.commandId, status: 'REJECTED', auditRef: result.auditRef })
    expect(restored.auditRef).not.toBe(`audit-${command.commandId}`)
    await h.adapter.stop()
  })

  it('moves malformed JSON files to rejected and audits them without stopping the watcher', async () => {
    const h = await createHarness({ acl: permitAcl, pollIntervalMs: 0 })
    await h.adapter.start()
    await writeFile(join(h.runtimeConfig.admin.commandDir, 'broken.json'), '{not-json', 'utf8')
    await h.adapter.pollOnce()
    expect(await readdir(join(h.runtimeConfig.admin.commandDir, 'rejected'))).toHaveLength(1)
    expect(h.audit.records.some(record => record.action === 'admin.command.rejected' && record.resultStatus === 'REJECTED')).toBe(true)
    await h.adapter.stop()
  })

  it('rejects command ids that would escape the result directory', async () => {
    const h = await createHarness({ acl: permitAcl, identity: identityOf('admin-1'), pollIntervalMs: 0 })
    await h.adapter.start()
    const commandDir = h.runtimeConfig.admin.commandDir
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'escape', expectedVersion: 0 }, { commandId: '../../evil' })
    await writeFile(join(commandDir, 'evil.json'), JSON.stringify(command), 'utf8')
    await h.adapter.pollOnce()
    const rejectedFiles = await readdir(join(commandDir, 'rejected'))
    expect(rejectedFiles.some(name => name.endsWith('-evil.json'))).toBe(true)
    expect(existsSync(join(h.dir, 'evil.json'))).toBe(false)
    expect(existsSync(join(h.dir, 'admin', 'evil.json'))).toBe(false)
    expect(existsSync(join(commandDir, 'outbox', 'evil.json'))).toBe(false)
    expect(await h.persistence.getAdminCommand('../../evil')).toBeNull()
    expect(h.audit.records.some(record => record.action === 'admin.command.rejected' && record.resultStatus === 'REJECTED')).toBe(true)
    await h.adapter.stop()
  })

  it('writes idempotency conflicts to rejected without overwriting the original result file', async () => {
    const h = await createHarness({ acl: permitAcl, identity: identityOf('admin-1'), pollIntervalMs: 0 })
    await h.persistence.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle(h.snapshot.configSnapshotId))
    })
    await h.adapter.start()
    const commandDir = h.runtimeConfig.admin.commandDir
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'manual close', expectedVersion: 0 })
    await writeFile(join(commandDir, 'first.json'), JSON.stringify(command), 'utf8')
    await h.adapter.pollOnce()
    const originalText = await waitForFile(join(commandDir, 'outbox', `${command.commandId}.json`))
    expect(JSON.parse(originalText)).toMatchObject({ commandId: command.commandId, status: 'COMPLETED' })
    const conflictCommand = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'other', expectedVersion: 0 }, {
      commandId: command.commandId,
      nonce: 'nonce-conflict',
    })
    await writeFile(join(commandDir, 'conflict.json'), JSON.stringify(conflictCommand), 'utf8')
    await h.adapter.pollOnce()
    expect(await readFile(join(commandDir, 'outbox', `${command.commandId}.json`), 'utf8')).toBe(originalText)
    const rejectedFiles = await readdir(join(commandDir, 'rejected'))
    const conflictFile = rejectedFiles.find(name => name.startsWith(`${command.commandId}-conflict-`))
    expect(conflictFile).toBeDefined()
    const conflictResult = JSON.parse(await readFile(join(commandDir, 'rejected', conflictFile ?? ''), 'utf8')) as Record<string, unknown>
    expect(conflictResult).toMatchObject({
      commandId: command.commandId,
      status: 'REJECTED',
      error: { code: 'IDEMPOTENCY_CONFLICT' },
    })
    expect(await readdir(join(commandDir, 'processed'))).toHaveLength(1)
    expect((await h.persistence.getAdminCommand(command.commandId))?.status).toBe('COMPLETED')
    expect(await h.persistence.queryAuditRecords({ action: 'admin.command.idempotency_conflict' })).toHaveLength(1)
    await h.adapter.stop()
  })

  it('persists rejected commands and their audits atomically', async () => {
    const h = await createHarness()
    const command = makeCommand('TASK_CANCEL', 'task-1', { reason: 'x', expectedVersion: 0, extra: 1 })
    const db = new DatabaseSync(join(h.dir, 'risk-monitor.sqlite'))
    db.exec("CREATE TRIGGER fail_reject_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'admin.command.rejected' BEGIN SELECT RAISE(ABORT, 'audit write failed'); END")
    db.close()
    await expect(h.admin.handle(command)).rejects.toThrow()
    expect(await h.persistence.getAdminCommand(command.commandId)).toBeNull()
    expect(await h.persistence.queryAuditRecords({ action: 'admin.command.rejected' })).toHaveLength(0)
  })

  it('finalizes recovered commands and their audits atomically', async () => {
    const h = await createHarness()
    const command = makeCommand('RISK_CYCLE_CLOSE', 'rc-1', { reason: 'interrupted', expectedVersion: 0 })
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
    await h.persistence.claimAdminCommand(processing, nonce)
    const record = auditRecordSchema.parse({
      ...baseCommon('audit-1'),
      auditId: 'audit-1',
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-admin-watcher',
      action: 'admin.command.recovered',
      objectRefs: [{ type: 'admin_command', id: command.commandId }],
      paramsHash: command.payloadHash,
      resultStatus: 'UNKNOWN',
      at: AT,
      traceId: command.commandId,
      requestId: command.commandId,
      piiLevel: 'NONE',
    })
    const db = new DatabaseSync(join(h.dir, 'risk-monitor.sqlite'))
    db.exec("CREATE TRIGGER fail_recover_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'admin.command.recovered' BEGIN SELECT RAISE(ABORT, 'audit write failed'); END")
    db.close()
    await expect(h.persistence.recoverAdminCommand({
      commandId: command.commandId,
      status: 'UNKNOWN',
      result: null,
      error: { code: 'UNKNOWN', message: 'interrupted', reasons: [] },
      completedAt: AT,
    }, record)).rejects.toThrow()
    expect((await h.persistence.getAdminCommand(command.commandId))?.status).toBe('PROCESSING')
    expect(await h.persistence.queryAuditRecords({ action: 'admin.command.recovered' })).toHaveLength(0)
  })

  it('detects owner-only POSIX modes, broad Windows grants, and unsafe command ids', () => {
    expect(isPosixDirectoryOwnerOnly(0o700)).toBe(true)
    expect(isPosixDirectoryOwnerOnly(0o750)).toBe(false)
    expect(isPosixDirectoryOwnerOnly(0o704)).toBe(false)
    expect(hasBroadWriteGrant('C:\\admin Everyone:(OI)(CI)(W)\r\n BUILTIN\\Administrators:(F)')).toBe(true)
    expect(hasBroadWriteGrant('C:\\admin Everyone:(OI)(CI)(WD)')).toBe(true)
    expect(hasBroadWriteGrant('C:\\admin Everyone:(OI)(CI)(AD)')).toBe(true)
    expect(hasBroadWriteGrant('C:\\admin Everyone:(OI)(CI)(GA)')).toBe(true)
    expect(hasBroadWriteGrant('*S-1-1-0:(OI)(CI)(F)')).toBe(true)
    expect(hasBroadWriteGrant('Jeder:(OI)(CI)(F)')).toBe(true)
    expect(hasBroadWriteGrant('C:\\admin Everyone:(OI)(CI)(RX,W)')).toBe(true)
    expect(hasBroadWriteGrant('C:\\admin *S-1-5-11:(OI)(CI)(WD)')).toBe(true)
    expect(hasBroadWriteGrant('C:\\admin Tout le monde:(OI)(CI)(F)')).toBe(true)
    expect(hasBroadWriteGrant('Everyone:(DENY)(W)')).toBe(false)
    expect(hasBroadWriteGrant('C:\\admin NT AUTHORITY\\SYSTEM:(F)\n LIYC\\user:(F)')).toBe(false)
    expect(hasBroadWriteGrant('C:\\admin Everyone:(OI)(CI)(W)', ['NT AUTHORITY\\SYSTEM', 'BUILTIN\\Administrators'])).toBe(true)
    expect(hasBroadWriteGrant('C:\\admin NT AUTHORITY\\SYSTEM:(F)\n LIYC\\user:(F)', ['NT AUTHORITY\\SYSTEM', 'LIYC\\user'])).toBe(false)
    expect(isSafeCommandId('cmd-1')).toBe(true)
    expect(isSafeCommandId('..')).toBe(false)
    expect(isSafeCommandId('../../evil')).toBe(false)
    expect(isSafeCommandId('a/b')).toBe(false)
  })

  it.skipIf(process.platform === 'win32')('rejects group- or world-accessible POSIX administrator directories without changing their mode', async () => {
    const dir = await makeTempDir()
    const commandDir = join(dir, 'commands')
    await mkdir(commandDir, { recursive: true, mode: 0o755 })
    await chmod(commandDir, 0o755)
    const result = await new PlatformAdminAclAdapter().check({ directory: commandDir, acl: commandDir, authMode: 'OS_ACL' })
    expect(result.ok).toBe(false)
    if (result.ok) throw new Error('expected a POSIX ACL rejection')
    expect(result.reason).toContain('grants group or other permissions')
    expect((await stat(commandDir)).mode & 0o777).toBe(0o755)
    await chmod(commandDir, 0o700)
    expect(await new PlatformAdminAclAdapter().check({ directory: commandDir, acl: commandDir, authMode: 'OS_ACL' })).toEqual({ ok: true })
  })

  it.skipIf(process.platform !== 'win32')('rejects a Windows administrator directory that grants broad write access', async () => {
    const dir = await makeTempDir()
    const commandDir = join(dir, 'commands')
    await mkdir(commandDir, { recursive: true })
    execFileSync('icacls', [commandDir, '/grant', '*S-1-1-0:(OI)(CI)(W)', '/Q'])
    const result = await new PlatformAdminAclAdapter().check({ directory: commandDir, acl: commandDir, authMode: 'OS_ACL' })
    expect(result.ok).toBe(false)
    if (result.ok) throw new Error('expected a Windows ACL rejection')
    expect(result.reason).toContain('broad principal')
  })
})
