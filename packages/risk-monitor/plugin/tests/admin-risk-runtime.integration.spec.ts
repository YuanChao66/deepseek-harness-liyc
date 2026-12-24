import { createHash } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import type {
  AdminOperationTypeValue,
  RiskEvaluationInput,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { canonicalizeJson } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  AttackEventService,
  ProposalService,
  RiskLifecycleService,
  type ClockPort,
  type SchedulerTimers,
  type ToolUseCasePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryCredentials } from '../../../credentials/credentials/tests/memory.ts'
import { createRiskMonitorRuntime } from '../src/runtime.ts'

const SAMPLE_BUSINESS_CONFIG = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const T0 = '2026-01-01T00:00:00.000Z'
const T_PLUS_5M = '2026-01-01T00:05:00.000Z'
const ADMIN_OPERATIONS: AdminOperationTypeValue[] = [
  'RISK_CYCLE_CLOSE',
  'RISK_CYCLE_REOPEN',
  'RISK_CYCLE_OBSERVE_START',
  'UNKNOWN_RESOLVE',
  'PROPOSAL_REVIEW_RECORD',
]

const tempDirs: string[] = []
const stops: (() => Promise<void>)[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-admin-risk-runtime-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const stop of stops.splice(0)) {
    try {
      await stop()
    } catch (error) {
      void error
    }
  }
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

class MutableClock implements ClockPort {
  private value: string

  constructor(value: string) {
    this.value = value
  }

  now(): string {
    return this.value
  }

  set(value: string): void {
    this.value = value
  }
}

class ManualTimers implements SchedulerTimers {
  private nextHandle = 1
  private readonly scheduled = new Map<number, { callback: () => void; delayMs: number }>()

  schedule(callback: () => void, delayMs: number): unknown {
    const handle = this.nextHandle
    this.nextHandle += 1
    this.scheduled.set(handle, { callback, delayMs })
    return handle
  }

  cancel(handle: unknown): void {
    if (typeof handle === 'number') this.scheduled.delete(handle)
  }

  get count(): number {
    return this.scheduled.size
  }

  runAll(): void {
    for (const [handle, entry] of [...this.scheduled.entries()]) {
      if (!this.scheduled.has(handle)) continue
      this.scheduled.delete(handle)
      entry.callback()
    }
  }

  runDelay(delayMs: number): void {
    for (const [handle, entry] of [...this.scheduled.entries()]) {
      if (!this.scheduled.has(handle) || entry.delayMs !== delayMs) continue
      this.scheduled.delete(handle)
      entry.callback()
    }
  }
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

function adminCommand(
  operationType: AdminOperationTypeValue,
  payload: Record<string, unknown>,
  options: {
    commandId: string
    nonce: string
    targetId: string
    reason: string
    expectedVersion: number
    issuedAt?: string
  },
) {
  return {
    commandId: options.commandId,
    schemaVersion: '1.0',
    operationType,
    targetId: options.targetId,
    operator: 'admin-1',
    reason: options.reason,
    expectedVersion: options.expectedVersion,
    payload,
    issuedAt: options.issuedAt ?? T0,
    nonce: options.nonce,
    payloadHash: sha256Json(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
  }
}

function realConfig(dir: string, options: { schedulerEnabled?: boolean } = {}) {
  return makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    businessConfigPath: SAMPLE_BUSINESS_CONFIG,
    scheduler: { enabled: options.schedulerEnabled ?? false },
    admin: {
      authMode: 'OS_ACL',
      commandDir: join(dir, 'admin'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: [...ADMIN_OPERATIONS],
      signingKeyRef: null,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
  })
}

function recordingRegistrar() {
  return {
    registerAll: async () => {},
    unregisterAll: async () => {},
  }
}

async function startRuntime(options: {
  dir: string
  clock: MutableClock
  ids: SequentialIdGenerator
  audit: RecordingAuditPort
  logger: RecordingLogger
  timers?: SchedulerTimers
  toolUseCases?: ToolUseCasePort
  schedulerEnabled?: boolean
}) {
  const ctx = new Context()
  await ctx.plugin(MemoryCredentials, {
    RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
    RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
  })
  const runtime = createRiskMonitorRuntime(ctx, {
    audit: options.audit,
    logger: options.logger,
    tools: recordingRegistrar(),
    ...(options.toolUseCases === undefined
      ? {}
      : { toolUseCases: options.toolUseCases }),
    ...(options.timers === undefined ? {} : { schedulerTimers: options.timers }),
    clock: options.clock,
    idGenerator: options.ids,
  })
  await runtime.start(realConfig(options.dir, options.schedulerEnabled === undefined ? {} : { schedulerEnabled: options.schedulerEnabled }))
  let stopped = false
  const stop = async () => {
    if (stopped) return
    stopped = true
    await runtime.stop()
  }
  stops.push(stop)
  return { runtime, stop }
}

function evaluation(configSnapshotId: string): RiskEvaluationInput {
  return {
    subjectType: 'SERVICE',
    subjectId: 'svc-1',
    riskType: 'BR-001',
    windowStart: T0,
    windowEnd: T_PLUS_5M,
    evaluationStatus: 'HIT',
    dataQuality: { status: 'NORMAL', missingFields: [], reasons: [], sampledAt: T0 },
    score: 60,
    severity: 'HIGH',
    matchedRules: [{
      ruleId: 'rule-high-tx-count',
      ruleVersion: '1',
      score: 60,
      severity: 'HIGH',
      priority: 50,
      proposalType: 'ESCALATE',
    }],
    snapshotId: 'snap-1',
    configSnapshotId,
    sourceRefs: ['src-1'],
  }
}

async function seedRisk(options: {
  runtime: ReturnType<typeof createRiskMonitorRuntime>
  clock: MutableClock
  ids: SequentialIdGenerator
  audit: RecordingAuditPort
  logger: RecordingLogger
}) {
  const persistence = options.runtime.persistence
  const transactions = options.runtime.transactions
  if (persistence === null || transactions === null) throw new Error('expected opened persistence')
  const proposals = new ProposalService({
    persistence: transactions,
    clock: options.clock,
    idGenerator: options.ids,
    audit: options.audit,
    config: options.runtime.configService,
    logger: options.logger,
  })
  const service = new RiskLifecycleService({
    persistence: transactions,
    clock: options.clock,
    idGenerator: options.ids,
    audit: options.audit,
    config: options.runtime.configService,
    attackEvents: new AttackEventService({
      persistence: transactions,
      clock: options.clock,
      idGenerator: options.ids,
      audit: options.audit,
      logger: options.logger,
    }),
    proposals,
    logger: options.logger,
  })
  const snapshot = await options.runtime.configService.getActiveSnapshot()
  if (snapshot === null) throw new Error('expected active configuration snapshot')
  const result = await service.applyEvaluation(evaluation(snapshot.configSnapshotId))
  if (result.riskEvent === null || result.riskCycle === null) throw new Error('expected risk aggregate')
  const generated = await persistence.listProposalsByRiskCycle(result.riskCycle.riskCycleId)
  const proposal = generated[0]
  if (proposal === undefined) throw new Error('expected generated proposal')
  return { persistence, service, proposals, event: result.riskEvent, cycle: result.riskCycle, proposal }
}

function readAdminCommand(sqlitePath: string, commandId: string): Record<string, unknown> | undefined {
  const db = new DatabaseSync(sqlitePath, { readOnly: true })
  try {
    return db.prepare('SELECT status, result_json, error_json, completed_at FROM admin_command WHERE command_id = ?').get(commandId)
  } finally {
    db.close()
  }
}

function countRows(sqlitePath: string, table: string): number {
  const db = new DatabaseSync(sqlitePath, { readOnly: true })
  try {
    const row = db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get() as { count?: number } | undefined
    return row?.count ?? 0
  } finally {
    db.close()
  }
}

describe('risk-monitor administrator risk commands through runtime', () => {
  it('closes and reopens a cycle through the persisted admin channel, replays idempotently, and survives restart', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const first = await startRuntime({ dir, clock, ids, audit, logger })
    const seeded = await seedRisk({ runtime: first.runtime, clock, ids, audit, logger })
    const eventId = seeded.event.riskEventId
    const cycleId = seeded.cycle.riskCycleId
    const proposalId = seeded.proposal.proposalId

    const closeCommand = adminCommand('RISK_CYCLE_CLOSE', { reason: 'manual close', expectedVersion: 1 }, {
      commandId: 'cmd-close',
      nonce: 'nonce-close',
      targetId: cycleId,
      reason: 'manual close',
      expectedVersion: 1,
    })
    const closed = await first.runtime.adminCommands.handle(closeCommand)
    expect(closed.status).toBe('COMPLETED')
    expect(closed.error).toBeNull()
    expect(closed.result).toMatchObject({
      riskEventId: eventId,
      riskCycleId: cycleId,
      status: 'RECOVERED',
      closureSource: 'MANUAL_CLOSE',
      activeRiskCycleId: null,
      previousCycleId: null,
    })
    expect(await seeded.persistence.getRiskCycle(cycleId)).toMatchObject({
      status: 'RECOVERED',
      score: 60,
      severity: 'HIGH',
      closureSource: 'MANUAL_CLOSE',
    })
    expect(await seeded.persistence.getRiskEvent(eventId)).toMatchObject({ activeRiskCycleId: null, currentSeverity: null })
    expect(await seeded.persistence.listEvidence(eventId)).toHaveLength(1)
    expect(await seeded.persistence.getProposal(proposalId)).toMatchObject({ status: 'GENERATED', version: 1 })
    expect(await seeded.persistence.listAuditRecords('risk.cycle.close')).toHaveLength(1)
    expect(await seeded.persistence.listAuditRecords('admin.command.completed')).toHaveLength(1)
    expect(readAdminCommand(sqlitePath, 'cmd-close')).toMatchObject({ status: 'COMPLETED' })

    const duplicate = await first.runtime.adminCommands.handle(closeCommand)
    expect(duplicate).toEqual(closed)
    expect(countRows(sqlitePath, 'risk_cycle')).toBe(1)
    expect(await seeded.persistence.listAuditRecords('risk.cycle.close')).toHaveLength(1)

    const reopenCommand = adminCommand('RISK_CYCLE_REOPEN', { reason: 'manual reopen', expectedVersion: 2 }, {
      commandId: 'cmd-reopen',
      nonce: 'nonce-reopen',
      targetId: eventId,
      reason: 'manual reopen',
      expectedVersion: 2,
    })
    const reopened = await first.runtime.adminCommands.handle(reopenCommand)
    expect(reopened.status).toBe('COMPLETED')
    expect(reopened.result).toMatchObject({
      riskEventId: eventId,
      status: 'TRIGGERED',
      reopenSource: 'MANUAL_REOPEN',
      previousCycleId: cycleId,
    })
    const reopenedCycleId = String((reopened.result as { riskCycleId?: unknown }).riskCycleId)
    expect(reopenedCycleId).not.toBe(cycleId)
    expect(await seeded.persistence.getRiskCycle(cycleId)).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    expect(await seeded.persistence.getRiskEvent(eventId)).toMatchObject({ activeRiskCycleId: reopenedCycleId, currentSeverity: null })
    expect(await seeded.persistence.listRiskCycles(eventId)).toHaveLength(2)
    expect(await seeded.persistence.listEvidence(eventId)).toHaveLength(1)
    expect(await seeded.persistence.getProposal(proposalId)).toMatchObject({ status: 'GENERATED', version: 1 })

    const illegalClose = await first.runtime.adminCommands.handle(adminCommand('RISK_CYCLE_CLOSE', { reason: 'close old cycle', expectedVersion: 3 }, {
      commandId: 'cmd-close-old',
      nonce: 'nonce-close-old',
      targetId: cycleId,
      reason: 'close old cycle',
      expectedVersion: 3,
    }))
    expect(illegalClose.status).toBe('REJECTED')
    expect(illegalClose.error?.code).toBe('CONFLICT')
    expect(illegalClose.result).toMatchObject({ reason: 'RISK_MONITOR_ILLEGAL_TRANSITION' })
    expect(countRows(sqlitePath, 'risk_cycle')).toBe(2)

    await first.stop()

    const second = await startRuntime({ dir, clock, ids, audit, logger })
    const replayed = await second.runtime.adminCommands.handle(closeCommand)
    expect(replayed).toEqual(closed)
    expect(countRows(sqlitePath, 'risk_cycle')).toBe(2)
    const secondPersistence = second.runtime.persistence
    if (secondPersistence === null) throw new Error('expected reopened persistence')
    expect(await secondPersistence.listAuditRecords('risk.cycle.close')).toHaveLength(1)
    expect(readAdminCommand(sqlitePath, 'cmd-close')).toMatchObject({ status: 'COMPLETED' })
    await second.stop()
  })

  it('starts observation cycles and resolves UNKNOWN through the persisted admin channel', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const { runtime, stop } = await startRuntime({ dir, clock, ids, audit, logger })
    const seeded = await seedRisk({ runtime, clock, ids, audit, logger })
    const eventId = seeded.event.riskEventId
    const cycleId = seeded.cycle.riskCycleId

    const prematureObserve = await runtime.adminCommands.handle(adminCommand('RISK_CYCLE_OBSERVE_START', {
      initialStatus: 'PENDING',
      reason: 'observe while active',
      expectedVersion: 1,
    }, {
      commandId: 'cmd-observe-active',
      nonce: 'nonce-observe-active',
      targetId: eventId,
      reason: 'observe while active',
      expectedVersion: 1,
    }))
    expect(prematureObserve.status).toBe('REJECTED')
    expect(prematureObserve.error?.code).toBe('CONFLICT')
    expect(prematureObserve.result).toMatchObject({ reason: 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS' })
    expect(await seeded.persistence.listRiskCycles(eventId)).toHaveLength(1)

    const closed = await runtime.adminCommands.handle(adminCommand('RISK_CYCLE_CLOSE', {
      reason: 'manual close',
      expectedVersion: 1,
    }, {
      commandId: 'cmd-close',
      nonce: 'nonce-close',
      targetId: cycleId,
      reason: 'manual close',
      expectedVersion: 1,
    }))
    expect(closed.status).toBe('COMPLETED')

    const observed = await runtime.adminCommands.handle(adminCommand('RISK_CYCLE_OBSERVE_START', {
      initialStatus: 'PENDING',
      reason: 'start observation',
      expectedVersion: 2,
    }, {
      commandId: 'cmd-observe',
      nonce: 'nonce-observe',
      targetId: eventId,
      reason: 'start observation',
      expectedVersion: 2,
    }))
    expect(observed.status).toBe('COMPLETED')
    expect(observed.result).toMatchObject({
      riskEventId: eventId,
      status: 'PENDING',
      previousCycleId: cycleId,
      closureSource: null,
      reopenSource: null,
    })
    const observedCycleId = String((observed.result as { riskCycleId?: unknown }).riskCycleId)
    expect(observedCycleId).not.toBe(cycleId)
    expect(countRows(sqlitePath, 'risk_event')).toBe(1)
    expect(await seeded.persistence.listRiskCycles(eventId)).toHaveLength(2)
    expect(await seeded.persistence.listEvidence(eventId)).toHaveLength(1)
    expect(await seeded.persistence.getProposal(seeded.proposal.proposalId)).toMatchObject({ status: 'GENERATED', version: 1 })

    await seeded.service.markUnknown({
      riskCycleId: observedCycleId,
      operator: 'admin-1',
      reason: 'state unknown',
    })
    expect(await seeded.persistence.getRiskCycle(observedCycleId)).toMatchObject({ status: 'UNKNOWN' })
    const transactions = runtime.transactions
    if (transactions === null) throw new Error('expected opened persistence')
    const version = await transactions.runWriteTransaction(tx => tx.listJournalRecords(eventId).length)
    const resolved = await runtime.adminCommands.handle(adminCommand('UNKNOWN_RESOLVE', {
      resolution: 'ONGOING',
      basis: 'operator confirmed the incident is ongoing',
      expectedVersion: version,
    }, {
      commandId: 'cmd-resolve',
      nonce: 'nonce-resolve',
      targetId: observedCycleId,
      reason: 'resolve unknown state',
      expectedVersion: version,
    }))
    expect(resolved.status).toBe('COMPLETED')
    expect(resolved.result).toMatchObject({
      riskEventId: eventId,
      riskCycleId: observedCycleId,
      status: 'ONGOING',
      activeRiskCycleId: observedCycleId,
    })
    const cycle = await seeded.persistence.getRiskCycle(observedCycleId)
    expect(cycle).toMatchObject({ status: 'ONGOING', score: null, severity: null })
    expect(await seeded.persistence.getRiskEvent(eventId)).toMatchObject({ activeRiskCycleId: observedCycleId })
    expect(await seeded.persistence.listEvidence(eventId)).toHaveLength(1)
    expect(await seeded.persistence.getProposal(seeded.proposal.proposalId)).toMatchObject({ status: 'GENERATED', version: 1 })
    const resolveAudit = await seeded.persistence.listAuditRecords('risk.cycle.resolve_unknown')
    expect(resolveAudit).toHaveLength(1)
    expect(resolveAudit[0]).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'SUCCESS' })
    expect(resolveAudit[0]?.afterState).toMatchObject({ riskCycleId: observedCycleId, status: 'ONGOING' })
    expect(resolveAudit[0]?.afterState).toMatchObject({ basis: 'operator confirmed the incident is ongoing' })
    await stop()
  })

  it('appends proposal review records through the admin channel and rejects stale proposal versions', async () => {
    const dir = await makeTempDir()
    const sqlitePath = join(dir, 'risk-monitor.sqlite')
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const { runtime, stop } = await startRuntime({ dir, clock, ids, audit, logger })
    const seeded = await seedRisk({ runtime, clock, ids, audit, logger })
    const eventId = seeded.event.riskEventId
    const proposalId = seeded.proposal.proposalId
    const cycleBefore = await seeded.persistence.getRiskCycle(seeded.cycle.riskCycleId)
    const evidenceBefore = await seeded.persistence.listEvidence(eventId)

    const reviewCommand = adminCommand('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 1,
      outcome: 'ACKNOWLEDGED',
      note: 'reviewed by administrator',
    }, {
      commandId: 'cmd-review',
      nonce: 'nonce-review',
      targetId: proposalId,
      reason: 'record review',
      expectedVersion: 1,
    })
    const reviewed = await runtime.adminCommands.handle(reviewCommand)
    expect(reviewed.status).toBe('COMPLETED')
    expect(reviewed.result).toMatchObject({
      proposalId,
      proposalVersion: 1,
      outcome: 'ACKNOWLEDGED',
      reviewer: 'admin-1',
    })
    expect(await seeded.persistence.getProposal(proposalId)).toMatchObject({ status: 'GENERATED', version: 1 })
    expect(await seeded.persistence.getRiskCycle(seeded.cycle.riskCycleId)).toEqual(cycleBefore)
    expect(await seeded.persistence.listEvidence(eventId)).toEqual(evidenceBefore)
    expect(await seeded.persistence.listProposalReviews(proposalId)).toHaveLength(1)
    expect(readAdminCommand(sqlitePath, 'cmd-review')).toMatchObject({ status: 'COMPLETED' })

    const duplicate = await runtime.adminCommands.handle(reviewCommand)
    expect(duplicate).toEqual(reviewed)
    expect(await seeded.persistence.listProposalReviews(proposalId)).toHaveLength(1)

    const stale = await runtime.adminCommands.handle(adminCommand('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 2,
      outcome: 'DISMISSED',
      note: 'stale version',
    }, {
      commandId: 'cmd-review-stale',
      nonce: 'nonce-review-stale',
      targetId: proposalId,
      reason: 'record stale review',
      expectedVersion: 2,
    }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect(stale.result).toMatchObject({ reason: 'RISK_MONITOR_VERSION_CONFLICT' })
    expect(await seeded.persistence.listProposalReviews(proposalId)).toHaveLength(1)
    expect(await seeded.persistence.getProposal(proposalId)).toMatchObject({ status: 'GENERATED', version: 1 })
    expect(await seeded.persistence.listAuditRecords('admin.command.rejected')).toHaveLength(1)
    const rejectedAudit = (await seeded.persistence.listAuditRecords('admin.command.rejected'))[0]
    expect(rejectedAudit).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'REJECTED' })
    expect(rejectedAudit?.afterState).toMatchObject({ code: 'RISK_MONITOR_VERSION_CONFLICT', toolCode: 'CONFLICT' })
    await stop()
  })

  it('expires due submitted proposals through the runtime expiry scheduler', async () => {
    const dir = await makeTempDir()
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const timers = new ManualTimers()
    const { runtime, stop } = await startRuntime({ dir, clock, ids, audit, logger, timers, schedulerEnabled: true })
    const seeded = await seedRisk({ runtime, clock, ids, audit, logger })
    const proposalId = seeded.proposal.proposalId
    const submitted = await seeded.proposals.manageProposal({
      operationType: 'SUBMIT',
      proposalId,
      expectedVersion: 1,
    }, { actorType: 'AGENT', actorId: 'session-1' })
    expect(submitted.status).toBe('SUBMITTED')
    expect(timers.count).toBe(2)

    clock.set('2026-01-09T00:00:00.000Z')
    timers.runDelay(60_000)
    await vi.waitFor(async () => {
      expect(await seeded.persistence.getProposal(proposalId)).toMatchObject({ status: 'EXPIRED' })
    })
    expect(await seeded.persistence.listAuditRecords('proposal.expire')).toHaveLength(1)
    await stop()
    expect(timers.count).toBe(0)
  })

  it('serves query_risks through the runtime tool service', async () => {
    const dir = await makeTempDir()
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const { runtime, stop } = await startRuntime({ dir, clock, ids, audit, logger })
    const seeded = await seedRisk({ runtime, clock, ids, audit, logger })
    const envelope = await runtime.toolService.invoke('query_risks', { queryType: 'RISK_EVENT' }, 'session-1')
    expect(envelope.ok).toBe(true)
    const data = envelope.data as { items: unknown[]; redactionLevel: string }
    expect(data.items).toHaveLength(1)
    expect(data.items[0]).toMatchObject({ riskEventId: seeded.event.riskEventId })
    expect(data.redactionLevel).toBe('NONE')

    const evidenceEnvelope = await runtime.toolService.invoke('query_risks', { queryType: 'EVIDENCE_REF' }, 'session-1')
    expect(evidenceEnvelope.ok).toBe(true)
    const evidenceData = evidenceEnvelope.data as { items: unknown[]; evidenceSummaries: unknown[] }
    expect(evidenceData.items).toHaveLength(1)
    expect(evidenceData.evidenceSummaries[0]).toMatchObject({ riskEventId: seeded.event.riskEventId })
    expect(await seeded.persistence.listAuditRecords('risk.query')).toHaveLength(2)
    await stop()
  })

  it('serves manage_action_proposals through the runtime tool service with idempotent replay and conflict', async () => {
    const dir = await makeTempDir()
    const clock = new MutableClock(T0)
    const ids = new SequentialIdGenerator()
    const audit = new RecordingAuditPort()
    const logger = new RecordingLogger()
    const { runtime, stop } = await startRuntime({ dir, clock, ids, audit, logger })
    const seeded = await seedRisk({ runtime, clock, ids, audit, logger })
    const proposalId = seeded.proposal.proposalId
    const draft = {
      riskEventId: seeded.proposal.riskEventId,
      riskCycleId: seeded.proposal.riskCycleId,
      category: seeded.proposal.category,
      proposalType: seeded.proposal.proposalType,
      title: seeded.proposal.title,
      summary: seeded.proposal.summary,
      recommendation: seeded.proposal.recommendation,
      reason: seeded.proposal.reason,
      applicableTargets: seeded.proposal.applicableTargets,
      evidenceRefs: seeded.proposal.evidenceRefs,
    }
    const appendInput = { operationType: 'APPEND_VERSION', proposalId, expectedVersion: 1, draft }
    const first = await runtime.toolService.invoke('manage_action_proposals', appendInput, 'session-1')
    expect(first.ok).toBe(true)
    expect(first.meta.reused).toBe(false)
    expect(first.meta.idempotencyKeyHash).toMatch(/^[0-9a-f]{64}$/u)
    const firstData = first.data as { proposalId: string; version: number; status: string }
    expect(firstData).toMatchObject({ version: 2, status: 'GENERATED' })

    const replay = await runtime.toolService.invoke('manage_action_proposals', appendInput, 'session-1')
    expect(replay.ok).toBe(true)
    expect(replay.meta.reused).toBe(true)
    expect(replay.meta.idempotencyKeyHash).toBe(first.meta.idempotencyKeyHash)
    expect(replay.data).toEqual(first.data)

    const conflict = await runtime.toolService.invoke('manage_action_proposals', {
      ...appendInput,
      draft: { ...draft, title: 'A different proposal title' },
    }, 'session-1')
    expect(conflict.ok).toBe(false)
    expect(conflict.error).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT', retryable: false })

    const submitInput = { operationType: 'SUBMIT', proposalId: firstData.proposalId, expectedVersion: 2 }
    const submitted = await runtime.toolService.invoke('manage_action_proposals', submitInput, 'session-1')
    expect(submitted.ok).toBe(true)
    expect(submitted.meta.reused).toBe(false)
    expect(submitted.data).toMatchObject({ proposalId: firstData.proposalId, version: 2, status: 'SUBMITTED' })
    const submittedReplay = await runtime.toolService.invoke('manage_action_proposals', submitInput, 'session-1')
    expect(submittedReplay.ok).toBe(true)
    expect(submittedReplay.meta.reused).toBe(true)
    expect(submittedReplay.data).toEqual(submitted.data)

    expect(await seeded.persistence.getProposal(proposalId)).toMatchObject({ status: 'SUPERSEDED', supersededBy: firstData.proposalId })
    expect(await seeded.persistence.getProposal(firstData.proposalId)).toMatchObject({ status: 'SUBMITTED', version: 2 })
    const audits = audit.records.filter(record => record.action === 'manage_action_proposals')
    expect(audits).toHaveLength(5)
    expect(audits[0]).toMatchObject({ resultStatus: 'SUCCESS', afterState: { idempotencyKeyHash: first.meta.idempotencyKeyHash, reused: false, taskId: null } })
    expect(audits[1]).toMatchObject({ resultStatus: 'SUCCESS', afterState: { idempotencyKeyHash: first.meta.idempotencyKeyHash, reused: true } })
    expect(audits[2]).toMatchObject({ resultStatus: 'FAILED' })
    expect(audits[3]).toMatchObject({ resultStatus: 'SUCCESS', afterState: { reused: false } })
    expect(audits[4]).toMatchObject({ resultStatus: 'SUCCESS', afterState: { reused: true } })
    expect(await seeded.persistence.listAuditRecords('proposal.manage.idempotency')).toHaveLength(2)
    await stop()
  })
})
