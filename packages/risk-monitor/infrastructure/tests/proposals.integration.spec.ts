/**
 * Proposal lifecycle SQLite integration tests: evaluation-driven generation,
 * tool operations, deterministic expiry sweep, admin review records, audit,
 * transaction atomicity, and persistence across reopen.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { BusinessConfig, RiskEvaluationInput } from '@deepseek-ai/dsh-risk-monitor-contracts'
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
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  RecordingAuditPort,
  RecordingLogger,
  SequentialIdGenerator,
  makeTestBusinessConfig,
  makeTestRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-testkit'

class MutableClock {
  value = '2026-01-01T00:00:00.000Z'
  now(): string {
    return this.value
  }
}

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-l3-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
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
      { category: 'NETWORK', proposalTypes: ['IP_BLOCK'], allowedTargets: ['IP'] },
    ],
  }
}

async function setup(sqlitePath: string) {
  const clock = new MutableClock()
  const idGenerator = new SequentialIdGenerator()
  const audit = new RecordingAuditPort()
  const logger = new RecordingLogger()
  const adapter = new SqlitePersistenceAdapter(sqlitePath, () => clock.now())
  adapters.push(adapter)
  await adapter.openAndMigrate()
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
  const coordinator = new PersistenceTransactionCoordinator(adapter)
  const proposals = new ProposalService({ persistence: coordinator, clock, idGenerator, audit, config, logger })
  const service = new RiskLifecycleService({ persistence: coordinator, clock, idGenerator, audit, config, logger, proposals })
  return { adapter, service, proposals, coordinator, audit, clock, idGenerator }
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

function plainHit(overrides: Record<string, unknown> = {}): RiskEvaluationInput {
  return evaluation({
    matchedRules: [{ ruleId: 'rule-high-tx-count', ruleVersion: '1', score: 80, severity: 'HIGH' }],
    ...overrides,
  })
}

async function expectRiskError(promise: Promise<unknown>, code: string): Promise<void> {
  const error = await promise.then(() => null, (reason: unknown) => reason)
  expect(error).toBeInstanceOf(RiskMonitorRiskError)
  if (!(error instanceof RiskMonitorRiskError)) throw new Error('expected RiskMonitorRiskError')
  expect(error.riskCode).toBe(code)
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

afterEach(async () => {
  for (const adapter of adapters.splice(0)) {
    await adapter.close()
  }
  for (const dir of dirs.splice(0)) {
    await rm(dir, { recursive: true, force: true })
  }
})

describe('risk-monitor L3 Proposal integration', () => {
  it('persists a Proposal created from a rule-hit evaluation atomically and reads it back after reopen', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service } = await setup(sqlitePath)
    const result = await service.applyEvaluation(evaluation())
    if (result.riskEvent === null || result.riskCycle === null || result.evidence === null) throw new Error('expected aggregate')
    const proposals = await adapter.listProposalsByRiskEvent(result.riskEvent.riskEventId)
    expect(proposals).toHaveLength(1)
    const proposal = proposals[0]
    if (proposal === undefined) throw new Error('expected proposal')
    expect(proposal).toMatchObject({
      riskEventId: result.riskEvent.riskEventId,
      riskCycleId: result.riskCycle.riskCycleId,
      category: 'GENERAL',
      proposalType: 'ESCALATE',
      status: 'GENERATED',
      version: 1,
      ruleRefs: [{ ruleId: 'rule-high-tx-count', ruleVersion: '1' }],
      applicableTargets: [{ targetType: 'SERVICE', targetId: 'svc-1' }],
      evidenceRefs: [result.evidence.evidenceId],
    })
    const audits = await adapter.listAuditRecords('proposal.generate')
    expect(audits).toHaveLength(1)
    expect(audits[0]).toMatchObject({ actorType: 'SYSTEM', actorId: 'risk-monitor-evaluator', resultStatus: 'SUCCESS' })
    const db = new DatabaseSync(sqlitePath)
    try {
      const row = db.prepare('SELECT status, proposal_type, version FROM proposal WHERE proposal_id = ?').get(proposal.proposalId)
      expect(row).toEqual({ status: 'GENERATED', proposal_type: 'ESCALATE', version: 1 })
    } finally {
      db.close()
    }
    const reopened = new SqlitePersistenceAdapter(sqlitePath)
    adapters.push(reopened)
    await reopened.openAndMigrate()
    expect(await reopened.getProposal(proposal.proposalId)).toMatchObject({
      proposalId: proposal.proposalId,
      status: 'GENERATED',
      version: 1,
    })
  })

  it('runs Agent tool operations and expires submitted proposals through the deterministic sweep', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service, proposals, clock } = await setup(sqlitePath)
    const hit = await service.applyEvaluation(plainHit())
    if (hit.riskEvent === null || hit.riskCycle === null || hit.evidence === null) throw new Error('expected aggregate')
    const created = await proposals.manageProposal({
      operationType: 'CREATE_DRAFT',
      draft: draftFor(hit.riskEvent.riskEventId, hit.riskCycle.riskCycleId, hit.evidence.evidenceId),
    }, AGENT)
    expect(created).toMatchObject({ version: 1, status: 'GENERATED', allowedNextOperations: ['SUBMIT', 'WITHDRAW', 'APPEND_VERSION'] })
    const submitted = await proposals.manageProposal({
      operationType: 'SUBMIT',
      proposalId: created.proposalId,
      expectedVersion: 1,
    }, AGENT)
    expect(submitted).toMatchObject({ status: 'SUBMITTED', allowedNextOperations: ['WITHDRAW', 'APPEND_VERSION'] })
    clock.value = '2026-01-07T23:59:59.999Z'
    expect((await proposals.expireDueProposals()).expired).toHaveLength(0)
    clock.value = '2026-01-08T00:00:00.000Z'
    const swept = await proposals.expireDueProposals()
    expect(swept.expired.map(proposal => proposal.proposalId)).toEqual([created.proposalId])
    expect(swept.expired[0]).toMatchObject({ status: 'EXPIRED', version: 1 })
    expect((await proposals.expireDueProposals()).expired).toHaveLength(0)
    expect(await adapter.getProposal(created.proposalId)).toMatchObject({ status: 'EXPIRED', expiresAt: '2026-01-08T00:00:00.000Z' })
    expect(await adapter.listExpirableProposals(clock.now())).toHaveLength(0)
    const audits = await adapter.listAuditRecords('proposal.expire')
    expect(audits).toHaveLength(1)
    expect(audits[0]).toMatchObject({ actorType: 'SYSTEM', actorId: 'risk-monitor-expiry' })
  })

  it('appends administrator review records without changing the Proposal or RiskCycle rows', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service, proposals } = await setup(sqlitePath)
    const hit = await service.applyEvaluation(plainHit())
    if (hit.riskEvent === null || hit.riskCycle === null || hit.evidence === null) throw new Error('expected aggregate')
    const created = await proposals.manageProposal({
      operationType: 'CREATE_DRAFT',
      draft: draftFor(hit.riskEvent.riskEventId, hit.riskCycle.riskCycleId, hit.evidence.evidenceId),
    }, AGENT)
    await proposals.manageProposal({ operationType: 'SUBMIT', proposalId: created.proposalId, expectedVersion: 1 }, AGENT)
    const beforeProposal = await adapter.getProposal(created.proposalId)
    const beforeCycle = await adapter.getRiskCycle(hit.riskCycle.riskCycleId)
    const beforeEvidence = await adapter.listEvidence(hit.riskEvent.riskEventId)
    for (const outcome of ['ACKNOWLEDGED', 'DISMISSED', 'NEEDS_MORE_INFO'] as const) {
      await proposals.recordReview({
        proposalId: created.proposalId,
        proposalVersion: 1,
        outcome,
        ...(outcome === 'DISMISSED' ? { note: 'Handled by the on-call owner' } : {}),
      }, ADMIN)
    }
    const reviews = await adapter.listProposalReviews(created.proposalId)
    expect(reviews.map(review => review.outcome)).toEqual(['ACKNOWLEDGED', 'DISMISSED', 'NEEDS_MORE_INFO'])
    expect(reviews[1]).toMatchObject({ reviewer: 'admin-1', note: 'Handled by the on-call owner' })
    expect(await adapter.getProposal(created.proposalId)).toEqual(beforeProposal)
    expect(await adapter.getRiskCycle(hit.riskCycle.riskCycleId)).toEqual(beforeCycle)
    expect(await adapter.listEvidence(hit.riskEvent.riskEventId)).toEqual(beforeEvidence)
    const audits = await adapter.listAuditRecords('proposal.review.record')
    expect(audits).toHaveLength(3)
    expect(audits.every(record => record.actorType === 'ADMIN' && record.actorId === 'admin-1')).toBe(true)
    const db = new DatabaseSync(sqlitePath)
    try {
      const proposalRow = db.prepare('SELECT status, version FROM proposal WHERE proposal_id = ?').get(created.proposalId)
      expect(proposalRow).toEqual({ status: 'SUBMITTED', version: 1 })
      const reviewCount = db.prepare('SELECT COUNT(*) AS count FROM proposal_review WHERE proposal_id = ?').get(created.proposalId)
      expect(reviewCount).toEqual({ count: 3 })
    } finally {
      db.close()
    }
  })

  it('rolls back a failed proposal operation without partial proposal or audit rows', async () => {
    const sqlitePath = await tempDbPath()
    const { adapter, service, proposals, audit } = await setup(sqlitePath)
    const hit = await service.applyEvaluation(plainHit())
    if (hit.riskEvent === null || hit.riskCycle === null || hit.evidence === null) throw new Error('expected aggregate')
    const created = await proposals.manageProposal({
      operationType: 'CREATE_DRAFT',
      draft: draftFor(hit.riskEvent.riskEventId, hit.riskCycle.riskCycleId, hit.evidence.evidenceId),
    }, AGENT)
    await expectRiskError(
      proposals.manageProposal({
        operationType: 'APPEND_VERSION',
        proposalId: created.proposalId,
        expectedVersion: 1,
        draft: draftFor(hit.riskEvent.riskEventId, hit.riskCycle.riskCycleId, hit.evidence.evidenceId, {
          category: 'NETWORK',
          proposalType: 'IP_BLOCK',
          applicableTargets: [{ targetType: 'ACCOUNT', targetId: 'acct-1' }],
        }),
      }, AGENT),
      'RISK_MONITOR_PROPOSAL_TARGET_NOT_ALLOWED',
    )
    expect(await adapter.listProposalsByRiskCycle(hit.riskCycle.riskCycleId)).toHaveLength(1)
    expect(await adapter.getProposal(created.proposalId)).toMatchObject({ status: 'GENERATED', version: 1 })
    expect(await adapter.listAuditRecords('proposal.append_version')).toHaveLength(0)
    expect(await adapter.listAuditRecords('proposal.create')).toHaveLength(1)
    const rejected = audit.records.filter(record => record.action === 'proposal.manage' && record.resultStatus === 'REJECTED')
    expect(rejected).toHaveLength(1)
  })
})
