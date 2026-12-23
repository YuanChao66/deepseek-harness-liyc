/**
 * Proposal lifecycle unit tests: generation from rule hits, closed type enum,
 * transitions, versioning, dedupe, expiry, review records, and audit.
 */
import { describe, expect, it } from 'vitest'
import {
  ConfigService,
  InMemoryConfigStore,
  PersistenceTransactionCoordinator,
  ProposalService,
  RiskLifecycleService,
  RiskMonitorRiskError,
  type ConfigBinding,
  type RiskLifecycleConfigPort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfig, RiskEvaluationInput } from '@deepseek-ai/dsh-risk-monitor-contracts'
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

function proposalConfig(): BusinessConfig {
  const base = makeTestBusinessConfig()
  const profile = base.ruleProfiles[0]
  if (profile === undefined) throw new Error('expected rule profile')
  const template = profile.rules[0]
  if (template === undefined) throw new Error('expected rule')
  return {
    ...base,
    ruleProfiles: [{
      ...profile,
      rules: [
        ...profile.rules,
        { ...template, ruleId: 'rule-notify', name: 'Notify', priority: 10, proposalType: 'NOTIFY' },
        { ...template, ruleId: 'rule-escalate-low', name: 'Low escalate', priority: 20, proposalType: 'ESCALATE' },
      ],
    }],
    proposalCatalog: [
      ...base.proposalCatalog,
      { category: 'ACCOUNT', proposalTypes: ['ACCOUNT_REVIEW', 'ACCOUNT_LOCK'], allowedTargets: ['ACCOUNT'] },
      { category: 'NETWORK', proposalTypes: ['IP_BLOCK'], allowedTargets: ['IP'] },
    ],
  }
}

async function setup() {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const persistence = new MemoryRiskPersistence()
  const businessConfig = proposalConfig()
  const configService = new ConfigService({
    loader: { loadAndValidate: async () => businessConfig },
    runtimeConfig: () => makeTestRuntimeConfig(),
    store: new InMemoryConfigStore(),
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
  return { service, proposals, persistence, audit, clock, idGenerator, coordinator }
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

const AGENT = { actorType: 'AGENT' as const, actorId: 'agent-1' }
const ADMIN = { actorType: 'ADMIN' as const, actorId: 'admin-1' }

async function expectRiskError(promise: Promise<unknown>, code: string): Promise<RiskMonitorRiskError> {
  const error = await promise.then(() => null, (reason: unknown) => reason)
  expect(error).toBeInstanceOf(RiskMonitorRiskError)
  if (!(error instanceof RiskMonitorRiskError)) throw new Error('expected RiskMonitorRiskError')
  expect(error.riskCode).toBe(code)
  return error
}

async function applyHit(ctx: Awaited<ReturnType<typeof setup>>, overrides: Record<string, unknown> = {}) {
  const result = await ctx.service.applyEvaluation(evaluation(overrides))
  if (result.riskEvent === null || result.riskCycle === null || result.evidence === null) throw new Error('expected aggregate')
  return { event: result.riskEvent, cycle: result.riskCycle, evidence: result.evidence }
}

/** A rule hit without a proposal type, so no proposal is generated by the evaluation itself. */
async function applyPlainHit(ctx: Awaited<ReturnType<typeof setup>>, overrides: Record<string, unknown> = {}) {
  return applyHit(ctx, {
    matchedRules: [{ ruleId: 'rule-high-tx-count', ruleVersion: '1', score: 80, severity: 'HIGH' }],
    ...overrides,
  })
}

function draftFor(eventId: string, cycleId: string, evidenceId: string, overrides: Record<string, unknown> = {}) {
  return {
    riskEventId: eventId,
    riskCycleId: cycleId,
    category: 'GENERAL' as const,
    proposalType: 'ESCALATE' as const,
    title: 'Escalate the risk',
    summary: 'A high-priority rule matched the risk cycle',
    recommendation: 'Escalate to the security team',
    reason: 'The highest-priority rule selects escalation',
    applicableTargets: [{ targetType: 'SERVICE', targetId: 'svc-1' }],
    evidenceRefs: [evidenceId],
    ...overrides,
  }
}

async function createDraft(
  ctx: Awaited<ReturnType<typeof setup>>,
  eventId: string,
  cycleId: string,
  evidenceId: string,
  overrides: Record<string, unknown> = {},
) {
  return ctx.proposals.manageProposal(
    { operationType: 'CREATE_DRAFT', draft: draftFor(eventId, cycleId, evidenceId, overrides) },
    AGENT,
  )
}

describe('Proposal generation from evaluations', () => {
  it('creates a GENERATED proposal with server rule refs, target, and audit on a rule hit', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyHit(ctx)
    const proposals = await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)
    expect(proposals).toHaveLength(1)
    const proposal = proposals[0]
    if (proposal === undefined) throw new Error('expected proposal')
    expect(proposal).toMatchObject({
      riskEventId: event.riskEventId,
      riskCycleId: cycle.riskCycleId,
      category: 'GENERAL',
      proposalType: 'ESCALATE',
      status: 'GENERATED',
      version: 1,
      createdBy: 'risk-monitor-evaluator',
      ruleRefs: [{ ruleId: 'rule-high-tx-count', ruleVersion: '1' }],
      applicableTargets: [{ targetType: 'SERVICE', targetId: 'svc-1' }],
      evidenceRefs: [evidence.evidenceId],
      createdAt: ctx.clock.now(),
    })
    expect(proposal.idempotencyKeyHash).toMatch(/^[0-9a-f]{64}$/)
    const audits = ctx.persistence.state.audits.filter(record => record.action === 'proposal.generate')
    expect(audits).toHaveLength(1)
    expect(audits[0]).toMatchObject({ actorType: 'SYSTEM', actorId: 'risk-monitor-evaluator', resultStatus: 'SUCCESS' })
  })

  it('creates no proposal for NO_HIT or a hit without a proposal type', async () => {
    const ctx = await setup()
    const noHit = await ctx.service.applyEvaluation(evaluation({ evaluationStatus: 'NO_HIT', score: 0, severity: 'INFO', matchedRules: [] }))
    expect(noHit.riskEvent).toBeNull()
    const { event } = await applyHit(ctx, {
      subjectId: 'svc-no-type',
      matchedRules: [{ ruleId: 'rule-plain', ruleVersion: '1', score: 80, severity: 'HIGH' }],
    })
    expect(await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)).toHaveLength(0)
    expect(ctx.persistence.state.audits.filter(record => record.action === 'proposal.generate')).toHaveLength(0)
  })

  it('selects the highest-priority matched rule and orders rule refs by priority', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyHit(ctx, {
      matchedRules: [
        { ruleId: 'rule-escalate-low', ruleVersion: '1', score: 40, severity: 'MEDIUM', priority: 20, proposalType: 'ESCALATE' },
        { ruleId: 'rule-notify', ruleVersion: '1', score: 30, severity: 'LOW', priority: 10, proposalType: 'NOTIFY' },
        { ruleId: 'rule-high-tx-count', ruleVersion: '1', score: 80, severity: 'HIGH', priority: 50, proposalType: 'ESCALATE' },
      ],
    })
    const [generated] = await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)
    expect(generated).toMatchObject({
      proposalType: 'ESCALATE',
      ruleRefs: [
        { ruleId: 'rule-high-tx-count', ruleVersion: '1' },
        { ruleId: 'rule-escalate-low', ruleVersion: '1' },
      ],
    })
    const created = await ctx.proposals.manageProposal({
      operationType: 'CREATE_DRAFT',
      draft: draftFor(event.riskEventId, cycle.riskCycleId, evidence.evidenceId, { proposalType: 'ESCALATE', title: 'Draft escalation' }),
    }, AGENT)
    const draft = await ctx.persistence.getProposal(created.proposalId)
    expect(draft?.ruleRefs).toEqual([
      { ruleId: 'rule-high-tx-count', ruleVersion: '1' },
      { ruleId: 'rule-escalate-low', ruleVersion: '1' },
    ])
    expect(draft?.ruleRefs.some(ref => ref.ruleId === 'rule-notify')).toBe(false)
  })

  it('falls back to configured enabled rules when the latest evaluation has no matching rule', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyHit(ctx)
    const created = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId, {
      proposalType: 'NOTIFY',
      title: 'Notify the owner',
    })
    const draft = await ctx.persistence.getProposal(created.proposalId)
    expect(draft?.ruleRefs).toEqual([{ ruleId: 'rule-notify', ruleVersion: '1' }])
  })
})

describe('Proposal closed enum and input rejection', () => {
  it('rejects unlisted category/type combinations, agent rule refs, and APPROVED/REJECTED operations', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyHit(ctx)
    const base = draftFor(event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'CREATE_DRAFT', draft: { ...base, category: 'ACCOUNT', proposalType: 'IP_BLOCK' } }, AGENT),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'CREATE_DRAFT', draft: { ...base, ruleRefs: [{ ruleId: 'rule-high-tx-count', ruleVersion: '1' }] } }, AGENT),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'APPROVE', proposalId: 'prop_1', expectedVersion: 1 }, AGENT),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'EXECUTE', proposalId: 'prop_1', expectedVersion: 1 }, AGENT),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: 'prop_1', expectedVersion: 1, status: 'APPROVED' }, AGENT),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    const rejected = ctx.audit.records.filter(record => record.resultStatus === 'REJECTED')
    expect(rejected.length).toBeGreaterThanOrEqual(5)
    expect(rejected.every(record => record.action === 'proposal.manage')).toBe(true)
  })

  it('rejects a closed category/type that the catalog does not configure and disallowed target types', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    await expectRiskError(
      createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId, {
        category: 'INVESTIGATION',
        proposalType: 'SECURITY_INVESTIGATION',
        applicableTargets: [{ targetType: 'SERVICE', targetId: 'svc-1' }],
      }),
      'RISK_MONITOR_PROPOSAL_TYPE_NOT_ALLOWED',
    )
    await expectRiskError(
      createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId, {
        category: 'NETWORK',
        proposalType: 'IP_BLOCK',
        applicableTargets: [{ targetType: 'ACCOUNT', targetId: 'acct-1' }],
      }),
      'RISK_MONITOR_PROPOSAL_TARGET_NOT_ALLOWED',
    )
  })
})

describe('Proposal transitions and versioning', () => {
  it('submits, withdraws, and rejects illegal transitions', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const created = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    expect(created).toMatchObject({
      version: 1,
      status: 'GENERATED',
      allowedNextOperations: ['SUBMIT', 'WITHDRAW', 'APPEND_VERSION'],
    })
    const submitted = await ctx.proposals.manageProposal({
      operationType: 'SUBMIT',
      proposalId: created.proposalId,
      expectedVersion: 1,
    }, AGENT)
    expect(submitted).toMatchObject({
      version: 1,
      status: 'SUBMITTED',
      allowedNextOperations: ['WITHDRAW', 'APPEND_VERSION'],
    })
    const afterSubmit = await ctx.persistence.getProposal(created.proposalId)
    expect(afterSubmit).toMatchObject({
      submittedAt: ctx.clock.now(),
      expiresAt: '2026-01-08T00:00:00.000Z',
    })
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: created.proposalId, expectedVersion: 1 }, AGENT),
      'RISK_MONITOR_PROPOSAL_STATE_INVALID',
    )
    const withdrawn = await ctx.proposals.manageProposal({
      operationType: 'WITHDRAW',
      proposalId: created.proposalId,
      expectedVersion: 1,
    }, AGENT)
    expect(withdrawn).toMatchObject({ version: 1, status: 'WITHDRAWN', allowedNextOperations: [] })
    expect((await ctx.persistence.getProposal(created.proposalId))?.withdrawnAt).toBe(ctx.clock.now())
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: created.proposalId, expectedVersion: 1 }, AGENT),
      'RISK_MONITOR_PROPOSAL_STATE_INVALID',
    )
    await expectRiskError(
      ctx.proposals.manageProposal({ operationType: 'WITHDRAW', proposalId: created.proposalId, expectedVersion: 1 }, AGENT),
      'RISK_MONITOR_PROPOSAL_STATE_INVALID',
    )
  })

  it('APPEND_VERSION supersedes the prior same-intent version and never mutates it in place', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const first = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    const second = await ctx.proposals.manageProposal({
      operationType: 'APPEND_VERSION',
      proposalId: first.proposalId,
      expectedVersion: 1,
      draft: draftFor(event.riskEventId, cycle.riskCycleId, evidence.evidenceId, { title: 'Escalate the risk v2' }),
    }, AGENT)
    expect(second.proposalId).not.toBe(first.proposalId)
    expect(second).toMatchObject({ version: 2, status: 'GENERATED', allowedNextOperations: ['SUBMIT', 'WITHDRAW', 'APPEND_VERSION'] })
    const prior = await ctx.persistence.getProposal(first.proposalId)
    expect(prior).toMatchObject({ status: 'SUPERSEDED', version: 1, supersededBy: second.proposalId, title: 'Escalate the risk' })
    const next = await ctx.persistence.getProposal(second.proposalId)
    expect(next?.title).toBe('Escalate the risk v2')
    await expectRiskError(
      ctx.proposals.manageProposal({
        operationType: 'APPEND_VERSION',
        proposalId: first.proposalId,
        expectedVersion: 1,
        draft: draftFor(event.riskEventId, cycle.riskCycleId, evidence.evidenceId, { title: 'Third' }),
      }, AGENT),
      'RISK_MONITOR_PROPOSAL_STATE_INVALID',
    )
    expect(ctx.persistence.state.audits.filter(record => record.action === 'proposal.append_version')).toHaveLength(1)
  })

  it('creates a new version-1 proposal for a different intent without superseding the prior one', async () => {
    const ctx = await setup()
    const first = await applyPlainHit(ctx)
    const other = await applyPlainHit(ctx, { subjectId: 'svc-2' })
    const prior = await createDraft(ctx, first.event.riskEventId, first.cycle.riskCycleId, first.evidence.evidenceId)
    const created = await ctx.proposals.manageProposal({
      operationType: 'APPEND_VERSION',
      proposalId: prior.proposalId,
      expectedVersion: 1,
      draft: draftFor(other.event.riskEventId, other.cycle.riskCycleId, other.evidence.evidenceId, {
        applicableTargets: [{ targetType: 'SERVICE', targetId: 'svc-2' }],
        title: 'Escalate svc-2',
      }),
    }, AGENT)
    expect(created).toMatchObject({ version: 1, status: 'GENERATED' })
    expect(created.proposalId).not.toBe(prior.proposalId)
    expect((await ctx.persistence.getProposal(prior.proposalId))?.status).toBe('GENERATED')
    expect((await ctx.persistence.getProposal(created.proposalId))?.riskCycleId).toBe(other.cycle.riskCycleId)
  })

  it('deduplicates CREATE_DRAFT for the same cycle, subject, and proposal type', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const first = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    const second = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId, {
      title: 'Duplicate intent with different text',
    })
    expect(second.proposalId).toBe(first.proposalId)
    expect(second.version).toBe(1)
    expect(await ctx.persistence.listProposalsByRiskCycle(cycle.riskCycleId)).toHaveLength(1)
    expect(ctx.persistence.state.audits.filter(record => record.action === 'proposal.create')).toHaveLength(1)
  })

  it('never silently overwrites a submitted proposal', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const first = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    await ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: first.proposalId, expectedVersion: 1 }, AGENT)
    const duplicate = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId, {
      title: 'Attempted overwrite',
    })
    expect(duplicate).toMatchObject({ proposalId: first.proposalId, version: 1, status: 'SUBMITTED' })
    expect((await ctx.persistence.getProposal(first.proposalId))?.title).toBe('Escalate the risk')
    await expectRiskError(
      ctx.proposals.manageProposal({
        operationType: 'APPEND_VERSION',
        proposalId: first.proposalId,
        expectedVersion: 0,
        draft: draftFor(event.riskEventId, cycle.riskCycleId, evidence.evidenceId, { title: 'Stale version' }),
      }, AGENT),
      'RISK_MONITOR_VERSION_CONFLICT',
    )
    const appended = await ctx.proposals.manageProposal({
      operationType: 'APPEND_VERSION',
      proposalId: first.proposalId,
      expectedVersion: 1,
      draft: draftFor(event.riskEventId, cycle.riskCycleId, evidence.evidenceId, { title: 'Submitted v2' }),
    }, AGENT)
    expect(appended).toMatchObject({ version: 2, status: 'GENERATED' })
    expect(await ctx.persistence.getProposal(first.proposalId)).toMatchObject({
      status: 'SUPERSEDED',
      title: 'Escalate the risk',
      supersededBy: appended.proposalId,
    })
  })
})

describe('Proposal expiry and review records', () => {
  it('expires due SUBMITTED proposals deterministically and idempotently', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const due = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    await ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: due.proposalId, expectedVersion: 1 }, AGENT)
    const generated = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId, { proposalType: 'NOTIFY', title: 'Notify' })
    expect((await ctx.proposals.expireDueProposals('2026-01-07T23:59:59.999Z')).expired).toHaveLength(0)
    const first = await ctx.proposals.expireDueProposals('2026-01-08T00:00:00.000Z')
    expect(first.expired.map(proposal => proposal.proposalId)).toEqual([due.proposalId])
    expect(first.expired[0]).toMatchObject({ status: 'EXPIRED', version: 1 })
    expect(first.auditRefs).toHaveLength(1)
    expect((await ctx.persistence.getProposal(generated.proposalId))?.status).toBe('GENERATED')
    const second = await ctx.proposals.expireDueProposals('2026-01-08T00:00:00.000Z')
    expect(second.expired).toHaveLength(0)
    expect(second.auditRefs).toHaveLength(0)
    expect(ctx.persistence.state.audits.filter(record => record.action === 'proposal.expire')).toHaveLength(1)
    const audit = ctx.persistence.state.audits.find(record => record.action === 'proposal.expire')
    expect(audit).toMatchObject({ actorType: 'SYSTEM', actorId: 'risk-monitor-expiry', resultStatus: 'SUCCESS' })
  })

  it('appends review records without changing the proposal, risk cycle, score, severity, or evidence', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const created = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    await ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: created.proposalId, expectedVersion: 1 }, AGENT)
    const beforeProposal = await ctx.persistence.getProposal(created.proposalId)
    const beforeCycle = await ctx.persistence.getRiskCycle(cycle.riskCycleId)
    const beforeEvidence = await ctx.persistence.listEvidence(event.riskEventId)
    const outcomes = ['ACKNOWLEDGED', 'DISMISSED', 'NEEDS_MORE_INFO'] as const
    for (const outcome of outcomes) {
      const result = await ctx.proposals.recordReview({
        proposalId: created.proposalId,
        proposalVersion: 1,
        outcome,
        ...(outcome === 'NEEDS_MORE_INFO' ? { note: 'Need the raw event sample' } : {}),
      }, ADMIN)
      expect(result.record).toMatchObject({
        proposalId: created.proposalId,
        proposalVersion: 1,
        reviewer: 'admin-1',
        outcome,
        recordedAt: ctx.clock.now(),
      })
    }
    const reviews = await ctx.persistence.listProposalReviews(created.proposalId)
    expect(reviews.map(review => review.outcome)).toEqual(['ACKNOWLEDGED', 'DISMISSED', 'NEEDS_MORE_INFO'])
    expect(reviews[2]?.note).toBe('Need the raw event sample')
    expect(await ctx.persistence.getProposal(created.proposalId)).toEqual(beforeProposal)
    expect(await ctx.persistence.getRiskCycle(cycle.riskCycleId)).toEqual(beforeCycle)
    expect(await ctx.persistence.listEvidence(event.riskEventId)).toEqual(beforeEvidence)
    const reviewAudits = ctx.persistence.state.audits.filter(record => record.action === 'proposal.review.record')
    expect(reviewAudits).toHaveLength(3)
    expect(reviewAudits.every(record => record.actorType === 'ADMIN' && record.actorId === 'admin-1')).toBe(true)
    expect(reviewAudits[0]?.beforeState).toMatchObject({ proposalStatus: 'SUBMITTED' })
    expect(reviewAudits[0]?.afterState).toMatchObject({ proposalStatus: 'SUBMITTED', outcome: 'ACKNOWLEDGED' })
  })

  it('rejects review outcomes outside the append-only enum and unknown proposals', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const created = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    await expectRiskError(
      ctx.proposals.recordReview({ proposalId: created.proposalId, proposalVersion: 1, outcome: 'APPROVED' }, ADMIN),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    await expectRiskError(
      ctx.proposals.recordReview({ proposalId: created.proposalId, proposalVersion: 1, outcome: 'ACKNOWLEDGED', status: 'APPROVED' }, ADMIN),
      'RISK_MONITOR_RISK_INPUT_INVALID',
    )
    await expectRiskError(
      ctx.proposals.recordReview({ proposalId: 'prop-missing', proposalVersion: 1, outcome: 'ACKNOWLEDGED' }, ADMIN),
      'RISK_MONITOR_PROPOSAL_NOT_FOUND',
    )
    expect(await ctx.persistence.listProposalReviews(created.proposalId)).toHaveLength(0)
  })

  it('rejects a stale proposalVersion review with a version conflict and audit', async () => {
    const ctx = await setup()
    const { event, cycle, evidence } = await applyPlainHit(ctx)
    const created = await createDraft(ctx, event.riskEventId, cycle.riskCycleId, evidence.evidenceId)
    await ctx.proposals.manageProposal({ operationType: 'SUBMIT', proposalId: created.proposalId, expectedVersion: 1 }, AGENT)
    const beforeProposal = await ctx.persistence.getProposal(created.proposalId)
    await expectRiskError(
      ctx.proposals.recordReview({ proposalId: created.proposalId, proposalVersion: 2, outcome: 'ACKNOWLEDGED' }, ADMIN),
      'RISK_MONITOR_VERSION_CONFLICT',
    )
    expect(await ctx.persistence.listProposalReviews(created.proposalId)).toHaveLength(0)
    expect(await ctx.persistence.getProposal(created.proposalId)).toEqual(beforeProposal)
    const rejected = ctx.audit.records.filter(record => record.action === 'proposal.review.record')
    expect(rejected).toHaveLength(1)
    expect(rejected[0]).toMatchObject({ actorType: 'ADMIN', actorId: 'admin-1', resultStatus: 'REJECTED' })
  })

  it('treats NOTIFY as a suggestion only without executing actions or triggering notifications', async () => {
    const ctx = await setup()
    const { event, cycle } = await applyHit(ctx, {
      matchedRules: [{ ruleId: 'rule-notify', ruleVersion: '1', score: 30, severity: 'LOW', priority: 10, proposalType: 'NOTIFY' }],
    })
    const [proposal] = await ctx.persistence.listProposalsByRiskEvent(event.riskEventId)
    expect(proposal).toMatchObject({
      proposalType: 'NOTIFY',
      category: 'GENERAL',
      status: 'GENERATED',
      ruleRefs: [{ ruleId: 'rule-notify', ruleVersion: '1' }],
    })
    const actions = ctx.persistence.state.audits.map(record => record.action)
    expect(actions.filter(action => action.includes('notify') || action.includes('execute') || action.includes('delivery'))).toEqual([])
    expect((await ctx.persistence.getRiskCycle(cycle.riskCycleId))?.status).toBe('TRIGGERED')
  })
})
