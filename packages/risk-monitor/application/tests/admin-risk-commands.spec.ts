/**
 * Administrator risk and proposal commands through the P6 AdminCommandService
 * channel: close, reopen, observe, UNKNOWN resolve, and proposal review.
 */
import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  AdminCommandService,
  ConfigService,
  InMemoryConfigStore,
  PersistenceTransactionCoordinator,
  ProposalService,
  RiskLifecycleService,
  type ConfigBinding,
  type RiskLifecycleConfigPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { TOOL_NAMES, canonicalizeJson, type BusinessConfig, type RiskEvaluationInput } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryRiskPersistence } from './support/memory-persistence.ts'

class MutableClock {
  value = '2026-01-01T00:00:00.000Z'
  now(): string {
    return this.value
  }
}

const issuedAt = '2026-01-01T00:00:00.000Z'
const ADMIN_OPERATIONS = [
  'RISK_CYCLE_CLOSE',
  'RISK_CYCLE_REOPEN',
  'RISK_CYCLE_OBSERVE_START',
  'UNKNOWN_RESOLVE',
  'PROPOSAL_REVIEW_RECORD',
] as const
type AdminOperation = typeof ADMIN_OPERATIONS[number]

function hashPayload(payload: Record<string, unknown>): string {
  return createHash('sha256').update(canonicalizeJson(payload), 'utf8').digest('hex')
}

function command(
  operationType: AdminOperation,
  payload: Record<string, unknown>,
  overrides: Record<string, unknown> = {},
) {
  const commandId = typeof overrides.commandId === 'string' ? overrides.commandId : 'cmd-1'
  return {
    commandId,
    schemaVersion: '1.0',
    operationType,
    targetId: 'target-1',
    operator: 'admin-1',
    reason: typeof payload.reason === 'string' ? payload.reason : 'administrator action',
    expectedVersion: typeof payload.expectedVersion === 'number'
      ? payload.expectedVersion
      : typeof payload.proposalVersion === 'number' ? payload.proposalVersion : 0,
    payload,
    issuedAt,
    nonce: `nonce-${commandId}`,
    payloadHash: hashPayload(payload),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
    ...overrides,
  }
}

async function setup(options: { handlers?: boolean } = {}) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const store = new InMemoryConfigStore()
  const persistence = new MemoryRiskPersistence()
  const businessConfig: BusinessConfig = makeTestBusinessConfig()
  const baseRuntime = makeTestRuntimeConfig()
  const runtimeConfig = makeTestRuntimeConfig({
    admin: { ...baseRuntime.admin, allowedCommands: [...ADMIN_OPERATIONS] },
  })
  const configService = new ConfigService({
    loader: { loadAndValidate: async () => businessConfig },
    runtimeConfig: () => runtimeConfig,
    store,
    audit,
    clock,
    idGenerator,
    logger,
  })
  await configService.loadAndValidate()
  await configService.activateInitialSnapshot()
  const snapshot = await configService.getActiveSnapshot()
  if (snapshot === null) throw new Error('expected active snapshot')
  const binding: ConfigBinding = { snapshot, config: businessConfig }
  const config: RiskLifecycleConfigPort = {
    resolveBinding: async () => binding,
    bindNewWork: async () => binding,
  }
  const coordinator = new PersistenceTransactionCoordinator(persistence)
  const proposals = new ProposalService({ persistence: coordinator, clock, idGenerator, audit, config, logger })
  const service = new RiskLifecycleService({ persistence: coordinator, clock, idGenerator, audit, config, logger, proposals })
  const admin = new AdminCommandService({
    configService,
    store,
    audit,
    clock,
    idGenerator,
    logger,
    runtimeConfig: () => runtimeConfig,
    ...(options.handlers === false ? {} : { riskLifecycle: service, proposalReviews: proposals }),
  })
  return { admin, service, proposals, persistence, store, audit, clock }
}

let windowCounter = 0
function evaluation(overrides: Record<string, unknown> = {}): RiskEvaluationInput {
  windowCounter += 1
  const start = new Date(Date.UTC(2026, 0, 1, 0, windowCounter, 0)).toISOString()
  const end = new Date(Date.UTC(2026, 0, 1, 0, windowCounter + 1, 0)).toISOString()
  return {
    subjectType: 'SERVICE',
    subjectId: 'svc-1',
    riskType: 'BR-001',
    windowStart: start,
    windowEnd: end,
    evaluationStatus: 'HIT',
    dataQuality: { status: 'NORMAL', missingFields: [], reasons: [], sampledAt: start },
    score: 80,
    severity: 'HIGH',
    matchedRules: [{
      ruleId: 'rule-high-tx-count',
      ruleVersion: '1',
      score: 80,
      severity: 'HIGH',
      priority: 50,
      proposalType: 'ESCALATE',
    }],
    snapshotId: `snap-${windowCounter}`,
    configSnapshotId: 'cfg-1',
    sourceRefs: ['src-1'],
    ...overrides,
  }
}

async function applyHit(ctx: Awaited<ReturnType<typeof setup>>) {
  const result = await ctx.service.applyEvaluation(evaluation())
  if (result.riskEvent === null || result.riskCycle === null || result.evidence === null) {
    throw new Error('expected risk aggregate')
  }
  const proposals = await ctx.persistence.listProposalsByRiskEvent(result.riskEvent.riskEventId)
  const proposal = proposals[0]
  if (proposal === undefined) throw new Error('expected generated proposal')
  return { event: result.riskEvent, cycle: result.riskCycle, evidence: result.evidence, proposal }
}

describe('Administrator risk lifecycle commands through AdminCommandService', () => {
  it('does not expose administrator operations as agent tools', () => {
    expect(TOOL_NAMES).toHaveLength(11)
    for (const operation of ADMIN_OPERATIONS) {
      expect(TOOL_NAMES as readonly string[]).not.toContain(operation)
    }
  })

  it('closes only the active cycle and keeps the RiskEvent, score, severity, evidence, and proposals', async () => {
    const ctx = await setup()
    const { event, cycle, proposal } = await applyHit(ctx)
    const beforeEvent = await ctx.persistence.getRiskEvent(event.riskEventId)
    const beforeCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    const beforeEvidence = await ctx.persistence.listEvidence(event.riskEventId)
    const beforeProposals = await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)
    const payload = { reason: 'manual close', expectedVersion: 1 }
    const result = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', payload, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-close',
    }))
    expect(result.status).toBe('COMPLETED')
    expect(result.result).toMatchObject({
      riskEventId: event.riskEventId,
      riskCycleId: cycle.riskCycleId,
      status: 'RECOVERED',
      closureSource: 'MANUAL_CLOSE',
      activeRiskCycleId: null,
      transition: { fromStatus: 'TRIGGERED', toStatus: 'RECOVERED', trigger: 'MANUAL_CLOSE' },
    })
    const storedCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    expect(storedCycle).toMatchObject({
      status: 'RECOVERED',
      closureSource: 'MANUAL_CLOSE',
      score: beforeCycle?.score,
      severity: beforeCycle?.severity,
      closedAt: ctx.clock.now(),
    })
    const storedEvent = await ctx.persistence.getRiskEvent(event.riskEventId)
    expect(storedEvent).toMatchObject({ activeRiskCycleId: null, riskCycleIds: [cycle.riskCycleId] })
    expect(await ctx.persistence.listRiskCycles(event.riskEventId)).toHaveLength(1)
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toEqual(beforeEvidence)
    expect(await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)).toEqual(beforeProposals)
    expect(proposal.riskCycleId).toBe(cycle.riskCycleId)
    expect(storedEvent?.riskEventId).toBe(beforeEvent?.riskEventId)
    const closeAudit = ctx.persistence.state.audits.find(record => record.action === 'risk.cycle.close')
    expect(closeAudit).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'SUCCESS' })
    const completed = ctx.audit.records.find(record => record.action === 'admin.command.completed')
    expect(completed).toMatchObject({
      actorType: 'ADMIN',
      actorId: 'admin-1',
      resultStatus: 'SUCCESS',
      beforeState: { riskCycleId: cycle.riskCycleId, status: 'TRIGGERED' },
      afterState: { result: 'COMPLETED', reason: 'manual close', status: 'RECOVERED' },
    })
    expect(completed?.objectRefs).toEqual(expect.arrayContaining([
      { type: 'admin_command', id: 'cmd-close' },
      { type: 'RiskEvent', id: event.riskEventId },
      { type: 'RiskCycle', id: cycle.riskCycleId },
    ]))
    expect(completed?.at).toBe(ctx.clock.now())
    expect(await ctx.store.getAdminCommand('cmd-close')).toMatchObject({
      status: 'COMPLETED',
      result: result.result,
      error: null,
      completedAt: result.completedAt,
    })
  })

  it('rejects stale versions, illegal states, and envelope mismatches, and returns stored results for duplicate commandIds', async () => {
    const ctx = await setup()
    const { cycle } = await applyHit(ctx)
    const stale = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'close', expectedVersion: 0 }, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-stale',
    }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect(stale.result).toEqual({ reason: 'RISK_MONITOR_VERSION_CONFLICT' })
    expect(await ctx.persistence.getRiskCycle(cycle.riskCycleId)).toMatchObject({ status: 'TRIGGERED' })
    const mismatch = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'payload reason', expectedVersion: 1 }, {
      targetId: cycle.riskCycleId,
      reason: 'envelope reason',
      commandId: 'cmd-mismatch',
    }))
    expect(mismatch.status).toBe('REJECTED')
    expect(mismatch.error?.code).toBe('VALIDATION_ERROR')
    expect(mismatch.error?.message).toContain('does not match')
    expect(await ctx.persistence.getRiskCycle(cycle.riskCycleId)).toMatchObject({ status: 'TRIGGERED' })
    const payload = { reason: 'manual close', expectedVersion: 1 }
    const first = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', payload, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-close',
    }))
    expect(first.status).toBe('COMPLETED')
    const duplicate = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', payload, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-close',
    }))
    expect(duplicate).toEqual(first)
    expect(ctx.audit.records.filter(record => record.action === 'admin.command.completed')).toHaveLength(1)
    const conflict = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'different', expectedVersion: 1 }, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-close',
    }))
    expect(conflict.status).toBe('REJECTED')
    expect(conflict.error?.code).toBe('IDEMPOTENCY_CONFLICT')
    const illegal = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'close again', expectedVersion: 2 }, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-illegal',
    }))
    expect(illegal.status).toBe('REJECTED')
    expect(illegal.error?.code).toBe('CONFLICT')
    expect(illegal.result).toEqual({ reason: 'RISK_MONITOR_ILLEGAL_TRANSITION' })
    const rejected = ctx.audit.records.find(record => record.action === 'admin.command.rejected' && record.requestId === 'cmd-illegal')
    expect(rejected).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'REJECTED' })
    expect(rejected?.afterState).toMatchObject({ result: 'REJECTED', code: 'RISK_MONITOR_ILLEGAL_TRANSITION', reason: 'close again' })
  })

  it('reopens a recovered event as a new TRIGGERED cycle and rejects a second active cycle', async () => {
    const ctx = await setup()
    const { event, cycle, evidence, proposal } = await applyHit(ctx)
    const mismatches = [
      command('RISK_CYCLE_CLOSE', { reason: 'close', expectedVersion: 1 }, {
        targetId: cycle.riskCycleId,
        commandId: 'cmd-mm-close',
        expectedVersion: 2,
      }),
      command('RISK_CYCLE_REOPEN', { reason: 'reopen', expectedVersion: 1 }, {
        targetId: event.riskEventId,
        commandId: 'cmd-mm-reopen',
        reason: 'different reopen',
      }),
      command('RISK_CYCLE_OBSERVE_START', { initialStatus: 'PENDING', reason: 'observe', expectedVersion: 1 }, {
        targetId: event.riskEventId,
        commandId: 'cmd-mm-observe',
        reason: 'different observe',
      }),
      command('UNKNOWN_RESOLVE', { resolution: 'ONGOING', basis: 'basis', expectedVersion: 1 }, {
        targetId: cycle.riskCycleId,
        commandId: 'cmd-mm-unknown',
        reason: 'resolve',
        expectedVersion: 2,
      }),
    ]
    for (const mismatched of mismatches) {
      const rejected = await ctx.admin.handle(mismatched)
      expect(rejected.status).toBe('REJECTED')
      expect(rejected.error?.code).toBe('VALIDATION_ERROR')
      expect(rejected.error?.message).toContain('does not match')
    }
    expect(await ctx.persistence.getRiskCycle(cycle.riskCycleId)).toMatchObject({ status: 'TRIGGERED' })
    expect(await ctx.persistence.listRiskCycles(event.riskEventId)).toHaveLength(1)
    const closed = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'manual close', expectedVersion: 1 }, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-close',
    }))
    expect(closed.status).toBe('COMPLETED')
    const oldCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    const stale = await ctx.admin.handle(command('RISK_CYCLE_REOPEN', { reason: 'stale reopen', expectedVersion: 1 }, {
      targetId: event.riskEventId,
      commandId: 'cmd-reopen-stale',
    }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect(stale.result).toEqual({ reason: 'RISK_MONITOR_VERSION_CONFLICT' })
    const result = await ctx.admin.handle(command('RISK_CYCLE_REOPEN', { reason: 'new evidence', expectedVersion: 2 }, {
      targetId: event.riskEventId,
      commandId: 'cmd-reopen',
    }))
    expect(result.status).toBe('COMPLETED')
    const reopened = result.result as Record<string, unknown>
    expect(reopened).toMatchObject({
      riskEventId: event.riskEventId,
      status: 'TRIGGERED',
      reopenSource: 'MANUAL_REOPEN',
      previousCycleId: cycle.riskCycleId,
      activeRiskCycleId: reopened.riskCycleId,
      closureSource: null,
    })
    expect(reopened.riskCycleId).not.toBe(cycle.riskCycleId)
    expect(await ctx.persistence.getRiskCycle(cycle.riskCycleId)).toEqual(oldCycle)
    const cycles = await ctx.persistence.listRiskCycles(event.riskEventId)
    expect(cycles.map(item => item.riskCycleId)).toEqual([cycle.riskCycleId, reopened.riskCycleId])
    expect(cycles[1]).toMatchObject({ status: 'TRIGGERED', score: null, severity: null, previousCycleId: cycle.riskCycleId })
    expect(await ctx.persistence.getRiskEvent(event.riskEventId)).toMatchObject({
      activeRiskCycleId: reopened.riskCycleId,
      riskCycleIds: [cycle.riskCycleId, reopened.riskCycleId],
    })
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toHaveLength(1)
    expect(await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)).toEqual([proposal])
    expect(evidence.riskCycleId).toBe(cycle.riskCycleId)
    const duplicate = await ctx.admin.handle(command('RISK_CYCLE_REOPEN', { reason: 'new evidence', expectedVersion: 2 }, {
      targetId: event.riskEventId,
      commandId: 'cmd-reopen',
    }))
    expect(duplicate).toEqual(result)
    expect(await ctx.persistence.listRiskCycles(event.riskEventId)).toHaveLength(2)
    const again = await ctx.admin.handle(command('RISK_CYCLE_REOPEN', { reason: 'reopen again', expectedVersion: 3 }, {
      targetId: event.riskEventId,
      commandId: 'cmd-reopen-again',
    }))
    expect(again.status).toBe('REJECTED')
    expect(again.error?.code).toBe('CONFLICT')
    expect(again.result).toEqual({ reason: 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS' })
  })

  it('starts an observation cycle for an existing event without creating a RiskEvent and enforces one active cycle', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyHit(ctx)
    const eventCount = ctx.persistence.state.events.size
    const active = await ctx.admin.handle(command('RISK_CYCLE_OBSERVE_START', {
      initialStatus: 'NORMAL',
      reason: 'observe while active',
      expectedVersion: 1,
    }, { targetId: event.riskEventId, commandId: 'cmd-observe-active' }))
    expect(active.status).toBe('REJECTED')
    expect(active.error?.code).toBe('CONFLICT')
    expect(active.result).toEqual({ reason: 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS' })
    const closed = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'manual close', expectedVersion: 1 }, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-close',
    }))
    expect(closed.status).toBe('COMPLETED')
    const stale = await ctx.admin.handle(command('RISK_CYCLE_OBSERVE_START', {
      initialStatus: 'NORMAL',
      reason: 'stale observe',
      expectedVersion: 1,
    }, { targetId: event.riskEventId, commandId: 'cmd-observe-stale' }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect(stale.result).toEqual({ reason: 'RISK_MONITOR_VERSION_CONFLICT' })
    const result = await ctx.admin.handle(command('RISK_CYCLE_OBSERVE_START', {
      initialStatus: 'NORMAL',
      reason: 'observe after close',
      expectedVersion: 2,
    }, { targetId: event.riskEventId, commandId: 'cmd-observe' }))
    expect(result.status).toBe('COMPLETED')
    const observed = result.result as Record<string, unknown>
    expect(observed).toMatchObject({
      riskEventId: event.riskEventId,
      status: 'NORMAL',
      previousCycleId: cycle.riskCycleId,
      activeRiskCycleId: observed.riskCycleId,
      closureSource: null,
      reopenSource: null,
      transition: null,
    })
    expect(observed.riskCycleId).not.toBe(cycle.riskCycleId)
    expect(ctx.persistence.state.events.size).toBe(eventCount)
    expect(await ctx.persistence.listRiskCycles(event.riskEventId)).toHaveLength(2)
    expect(await ctx.persistence.getRiskCycle(observed.riskCycleId as string)).toMatchObject({
      status: 'NORMAL',
      score: null,
      severity: null,
      previousCycleId: cycle.riskCycleId,
      closureSource: null,
      reopenSource: null,
    })
    expect(await ctx.persistence.getRiskEvent(event.riskEventId)).toMatchObject({
      activeRiskCycleId: observed.riskCycleId,
      riskCycleIds: [cycle.riskCycleId, observed.riskCycleId],
    })
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toHaveLength(1)
    expect(evidence.riskCycleId).toBe(cycle.riskCycleId)
    const observeAudit = ctx.persistence.state.audits.find(record => record.action === 'risk.cycle.observe')
    expect(observeAudit).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'SUCCESS' })
    const completed = ctx.audit.records.find(record => record.action === 'admin.command.completed' && record.requestId === 'cmd-observe')
    expect(completed).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'SUCCESS' })
    expect(completed?.afterState).toMatchObject({ result: 'COMPLETED', reason: 'observe after close', status: 'NORMAL' })
    const duplicate = await ctx.admin.handle(command('RISK_CYCLE_OBSERVE_START', {
      initialStatus: 'NORMAL',
      reason: 'observe after close',
      expectedVersion: 2,
    }, { targetId: event.riskEventId, commandId: 'cmd-observe' }))
    expect(duplicate).toEqual(result)
    expect(await ctx.persistence.listRiskCycles(event.riskEventId)).toHaveLength(2)
  })

  it('resolves an UNKNOWN cycle through the channel and records the basis without changing score, severity, or evidence', async () => {
    const ctx = await setup()
    const { event, cycle } = await applyHit(ctx)
    const marked = await ctx.service.markUnknown({ riskCycleId: cycle.riskCycleId, operator: 'admin-1', reason: 'ambiguous signal' })
    expect(marked.riskCycle.status).toBe('UNKNOWN')
    const beforeCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    const beforeEvidence = await ctx.persistence.listEvidence(event.riskEventId)
    const beforeProposals = await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)
    const stale = await ctx.admin.handle(command('UNKNOWN_RESOLVE', {
      resolution: 'ONGOING',
      basis: 'stale basis',
      expectedVersion: 1,
    }, { targetId: cycle.riskCycleId, commandId: 'cmd-unknown-stale', reason: 'resolve unknown' }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect(stale.result).toEqual({ reason: 'RISK_MONITOR_VERSION_CONFLICT' })
    const result = await ctx.admin.handle(command('UNKNOWN_RESOLVE', {
      resolution: 'ONGOING',
      basis: 'operator verified the transaction pattern',
      expectedVersion: 2,
    }, { targetId: cycle.riskCycleId, commandId: 'cmd-unknown', reason: 'resolve unknown' }))
    expect(result.status).toBe('COMPLETED')
    expect(result.result).toMatchObject({
      riskEventId: event.riskEventId,
      riskCycleId: cycle.riskCycleId,
      status: 'ONGOING',
      activeRiskCycleId: cycle.riskCycleId,
      closureSource: null,
      transition: {
        fromStatus: 'UNKNOWN',
        toStatus: 'ONGOING',
        trigger: 'UNKNOWN_RESOLVE_ONGOING',
        reason: 'resolve unknown; basis: operator verified the transaction pattern',
      },
    })
    const storedCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    expect(storedCycle).toMatchObject({ status: 'ONGOING', score: beforeCycle?.score, severity: beforeCycle?.severity, closedAt: null })
    expect(storedCycle?.score).toBe(80)
    expect(storedCycle?.severity).toBe('HIGH')
    expect(await ctx.persistence.getRiskEvent(event.riskEventId)).toMatchObject({
      activeRiskCycleId: cycle.riskCycleId,
      currentSeverity: beforeCycle?.severity ?? null,
    })
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toEqual(beforeEvidence)
    expect(await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)).toEqual(beforeProposals)
    const resolveAudit = ctx.persistence.state.audits.find(record => record.action === 'risk.cycle.resolve_unknown')
    expect(resolveAudit).toMatchObject({
      actorType: 'ADMIN',
      actorId: 'admin-1',
      resultStatus: 'SUCCESS',
      afterState: { status: 'ONGOING', basis: 'operator verified the transaction pattern' },
    })
    const duplicate = await ctx.admin.handle(command('UNKNOWN_RESOLVE', {
      resolution: 'ONGOING',
      basis: 'operator verified the transaction pattern',
      expectedVersion: 2,
    }, { targetId: cycle.riskCycleId, commandId: 'cmd-unknown', reason: 'resolve unknown' }))
    expect(duplicate).toEqual(result)
    const illegal = await ctx.admin.handle(command('UNKNOWN_RESOLVE', {
      resolution: 'ONGOING',
      basis: 'already resolved',
      expectedVersion: 3,
    }, { targetId: cycle.riskCycleId, commandId: 'cmd-unknown-illegal', reason: 'resolve unknown again' }))
    expect(illegal.status).toBe('REJECTED')
    expect(illegal.error?.code).toBe('CONFLICT')
    expect(illegal.result).toEqual({ reason: 'RISK_MONITOR_ILLEGAL_TRANSITION' })
  })

  it('resolves an UNKNOWN cycle to RECOVERED and closes only the active cycle', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyHit(ctx)
    await ctx.service.markUnknown({ riskCycleId: cycle.riskCycleId, operator: 'admin-1', reason: 'ambiguous signal' })
    const beforeCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    const result = await ctx.admin.handle(command('UNKNOWN_RESOLVE', {
      resolution: 'RECOVERED',
      basis: 'false positive confirmed',
      expectedVersion: 2,
    }, { targetId: cycle.riskCycleId, commandId: 'cmd-unknown-recovered', reason: 'resolve unknown' }))
    expect(result.status).toBe('COMPLETED')
    expect(result.result).toMatchObject({
      status: 'RECOVERED',
      activeRiskCycleId: null,
      closureSource: 'UNKNOWN_RESOLVE',
      transition: { fromStatus: 'UNKNOWN', toStatus: 'RECOVERED', trigger: 'UNKNOWN_RESOLVE_RECOVERED' },
    })
    expect(await ctx.persistence.getRiskCycle(cycle.riskCycleId)).toMatchObject({
      status: 'RECOVERED',
      closureSource: 'UNKNOWN_RESOLVE',
      score: beforeCycle?.score,
      severity: beforeCycle?.severity,
      closedAt: ctx.clock.now(),
    })
    expect(await ctx.persistence.getRiskEvent(event.riskEventId)).toMatchObject({
      activeRiskCycleId: null,
      currentSeverity: null,
      riskCycleIds: [cycle.riskCycleId],
    })
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toHaveLength(1)
    expect(evidence.riskCycleId).toBe(cycle.riskCycleId)
  })

  it('records proposal reviews through the channel without changing proposal status, cycle, score, severity, or evidence, and rejects stale versions', async () => {
    const ctx = await setup()
    const { event, cycle, proposal } = await applyHit(ctx)
    await ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: proposal.proposalId, expectedVersion: 1 }, { actorType: 'AGENT', actorId: 'agent-1' })
    const beforeProposal = await ctx.persistence.getProposal(proposal.proposalId)
    const beforeCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    const beforeEvidence = await ctx.persistence.listEvidence(event.riskEventId)
    const result = await ctx.admin.handle(command('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 1,
      outcome: 'ACKNOWLEDGED',
      note: 'triage started',
    }, { targetId: proposal.proposalId, commandId: 'cmd-review', reason: 'review proposal' }))
    expect(result.status).toBe('COMPLETED')
    expect(result.result).toMatchObject({
      proposalId: proposal.proposalId,
      proposalVersion: 1,
      outcome: 'ACKNOWLEDGED',
      reviewer: 'admin-1',
    })
    const reviews = await ctx.persistence.listProposalReviews(proposal.proposalId)
    expect(reviews).toHaveLength(1)
    expect(reviews[0]).toMatchObject({
      proposalId: proposal.proposalId,
      proposalVersion: 1,
      reviewer: 'admin-1',
      outcome: 'ACKNOWLEDGED',
      note: 'triage started',
    })
    expect(await ctx.persistence.getProposal(proposal.proposalId)).toEqual(beforeProposal)
    expect(await ctx.persistence.getProposal(proposal.proposalId)).toMatchObject({ status: 'SUBMITTED', version: 1 })
    expect(await ctx.persistence.getRiskCycle(cycle.riskCycleId)).toEqual(beforeCycle)
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toEqual(beforeEvidence)
    const reviewAudit = ctx.persistence.state.audits.find(record => record.action === 'proposal.review.record')
    expect(reviewAudit).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'SUCCESS' })
    const completed = ctx.audit.records.find(record => record.action === 'admin.command.completed' && record.requestId === 'cmd-review')
    expect(completed).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'SUCCESS' })
    expect(completed?.objectRefs).toEqual(expect.arrayContaining([
      { type: 'admin_command', id: 'cmd-review' },
      { type: 'Proposal', id: proposal.proposalId, version: 1 },
    ]))
    const stale = await ctx.admin.handle(command('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 2,
      outcome: 'DISMISSED',
    }, { targetId: proposal.proposalId, commandId: 'cmd-review-stale', reason: 'review proposal' }))
    expect(stale.status).toBe('REJECTED')
    expect(stale.error?.code).toBe('CONFLICT')
    expect(stale.result).toEqual({ reason: 'RISK_MONITOR_VERSION_CONFLICT' })
    expect(await ctx.persistence.listProposalReviews(proposal.proposalId)).toHaveLength(1)
    expect(await ctx.persistence.getProposal(proposal.proposalId)).toEqual(beforeProposal)
    const missing = await ctx.admin.handle(command('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 1,
      outcome: 'DISMISSED',
    }, { targetId: 'prop-missing', commandId: 'cmd-review-missing', reason: 'review proposal' }))
    expect(missing.status).toBe('REJECTED')
    expect(missing.error?.code).toBe('NOT_FOUND')
    expect(missing.result).toEqual({ reason: 'RISK_MONITOR_PROPOSAL_NOT_FOUND' })
    const duplicate = await ctx.admin.handle(command('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 1,
      outcome: 'ACKNOWLEDGED',
      note: 'triage started',
    }, { targetId: proposal.proposalId, commandId: 'cmd-review', reason: 'review proposal' }))
    expect(duplicate).toEqual(result)
    expect(await ctx.persistence.listProposalReviews(proposal.proposalId)).toHaveLength(1)
    const invalidOutcome = await ctx.admin.handle(command('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 1,
      outcome: 'APPROVED',
    }, { targetId: proposal.proposalId, commandId: 'cmd-review-invalid', reason: 'review proposal' }))
    expect(invalidOutcome.status).toBe('REJECTED')
    expect(invalidOutcome.error?.code).toBe('VALIDATION_ERROR')
    expect(await ctx.persistence.listProposalReviews(proposal.proposalId)).toHaveLength(1)
  })

  it('does not let automatic recovery overwrite a manual close', async () => {
    const ctx = await setup()
    const { event, cycle } = await applyHit(ctx)
    const closed = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'manual close', expectedVersion: 1 }, {
      targetId: cycle.riskCycleId,
      commandId: 'cmd-close',
    }))
    expect(closed.status).toBe('COMPLETED')
    const beforeClose = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    for (let index = 0; index < 2; index += 1) {
      const noHit = await ctx.service.applyEvaluation(evaluation({
        evaluationStatus: 'NO_HIT',
        score: 0,
        severity: 'INFO',
        matchedRules: [],
      }))
      expect(noHit.kind).toBe('NO_RISK_EVENT')
    }
    const after = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    expect(after).toEqual(beforeClose)
    expect(after).toMatchObject({ status: 'RECOVERED', closureSource: 'MANUAL_CLOSE' })
    expect(await ctx.persistence.listRiskCycles(event.riskEventId)).toHaveLength(1)
    expect(ctx.persistence.state.events.size).toBe(1)
    expect(await ctx.persistence.getRiskEvent(event.riskEventId)).toMatchObject({ activeRiskCycleId: null })
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toHaveLength(1)
  })

  it('fails closed when the risk lifecycle handler is not configured', async () => {
    const ctx = await setup({ handlers: false })
    const result = await ctx.admin.handle(command('RISK_CYCLE_CLOSE', { reason: 'manual close', expectedVersion: 1 }, {
      targetId: 'rc-missing',
      commandId: 'cmd-no-handler',
    }))
    expect(result.status).toBe('REJECTED')
    expect(result.error?.code).toBe('VALIDATION_ERROR')
    expect(result.error?.message).toContain('Unsupported administrator operation')
    expect(await ctx.store.getAdminCommand('cmd-no-handler')).toMatchObject({ status: 'REJECTED' })
    const review = await ctx.admin.handle(command('PROPOSAL_REVIEW_RECORD', {
      proposalVersion: 1,
      outcome: 'DISMISSED',
    }, { targetId: 'prop-1', commandId: 'cmd-no-review', reason: 'review proposal' }))
    expect(review.status).toBe('REJECTED')
    expect(review.error?.code).toBe('VALIDATION_ERROR')
  })
})
