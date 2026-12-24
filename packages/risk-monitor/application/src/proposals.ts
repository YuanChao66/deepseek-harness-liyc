/**
 * Proposal lifecycle service: generates Proposals from rule-hit evaluations,
 * handles Agent draft/version/submit/withdraw operations, expires submitted
 * proposals through a deterministic sweep, and appends manual review records.
 * Proposals are advisory: no operation executes a real action, and a NOTIFY
 * proposal is a suggestion that never triggers a notification.
 */
import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  PROPOSAL_REVIEW_OUTCOMES,
  PROPOSAL_TRANSITIONS,
  applyTransition,
  canonicalizeJson,
  computeIdempotencyKeyHash,
  isProposalTypeInCategory,
  manageActionProposalsInputSchema,
  manageActionProposalsOutputSchema,
  proposalCatalogAllows,
  proposalCatalogEntryFor,
  proposalCategoryOf,
  proposalNextOperations,
  proposalReviewRecordSchema,
  proposalSchema,
  sameProposalIntent,
  selectProposalRule,
  type AuditRecord,
  type BusinessConfig,
  type Evidence,
  type ManageActionProposalsInput,
  type ManageActionProposalsOutput,
  type Proposal,
  type ProposalDraft,
  type ProposalReviewRecord,
  type ProposalType,
  type RiskCycle,
  type RiskEvaluationInput,
  type RiskEvent,
  type RuleConfig,
  type RuleRef,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { z } from 'zod'
import { buildAuditRecord } from './audit.ts'
import type { ConfigBinding } from './config-service.ts'
import { RiskMonitorRiskError } from './errors.ts'
import { parseDurationMs } from './events.ts'
import type { PersistenceTransactionCoordinator, PersistenceWriteTransaction } from './persistence.ts'
import type { AuditPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { RiskLifecycleConfigPort } from './risk-lifecycle.ts'

type ProposalRuleCandidate = { ruleId: string; ruleVersion: string; priority: number; proposalType: ProposalType | null }

const PROPOSAL_TOOL_IDEMPOTENCY_ACTION = 'proposal.manage.idempotency'

/** Actor performing a proposal operation. */
export interface ProposalActor {
  /** Actor class recorded on audit records. */
  readonly actorType: 'AGENT' | 'ADMIN' | 'SYSTEM'
  /** Actor identifier, such as a session or operator id. */
  readonly actorId: string
}

/** Result of an idempotent Agent proposal tool operation. */
export interface ProposalToolResult {
  /** Contract-valid proposal operation output. */
  readonly output: ManageActionProposalsOutput
  /** Deterministic idempotency key hash for the operation. */
  readonly idempotencyKeyHash: string
  /** True when an identical earlier operation was replayed. */
  readonly reused: boolean
}

/** Dependencies of the proposal service. */
export interface ProposalServiceDeps {
  /** Transactional persistence coordinator. */
  readonly persistence: PersistenceTransactionCoordinator
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Durable audit sink for rejected operations. */
  readonly audit: AuditPort
  /** Business configuration source. */
  readonly config: RiskLifecycleConfigPort
  /** Structured logger. */
  readonly logger?: LoggerPort
}

/** Input for planning rule-hit proposal generation inside an evaluation commit. */
export interface RuleHitProposalInput {
  /** Risk event created or updated by the evaluation. */
  readonly riskEvent: RiskEvent
  /** Risk cycle created or updated by the evaluation. */
  readonly riskCycle: RiskCycle
  /** Normalized evaluation input with matched rules. */
  readonly input: RiskEvaluationInput
  /** Config binding pinned to the evaluation. */
  readonly binding: ConfigBinding
  /** Evaluation timestamp. */
  readonly now: string
  /** Evidence created by the evaluation. */
  readonly evidence: Evidence
}

/** Planned proposal generation: at most one proposal and its audit record. */
export interface RuleHitProposalPlan {
  /** Proposal to write in the risk aggregate commit; empty when no rule selects a type or one already exists. */
  readonly proposals: readonly Proposal[]
  /** Audit records to append after the aggregate commit. */
  readonly audits: readonly AuditRecord[]
}

/** Result of a deterministic expiry sweep. */
export interface ProposalExpiryResult {
  /** Proposals transitioned to EXPIRED in this sweep. */
  readonly expired: readonly Proposal[]
  /** Audit references for the expired proposals. */
  readonly auditRefs: readonly string[]
}

/** Result of appending a manual review record. */
export interface ProposalReviewResult {
  /** Appended review record. */
  readonly record: ProposalReviewRecord
  /** Audit reference for the review record. */
  readonly auditRef: string
}

const proposalReviewInputSchema = z.strictObject({
  proposalId: z.string().min(1),
  proposalVersion: z.number().int().positive(),
  outcome: z.enum(PROPOSAL_REVIEW_OUTCOMES),
  note: z.string().min(1).optional(),
})

interface ParsedIssueSource {
  readonly issues: readonly { readonly path: readonly PropertyKey[]; readonly message: string }[]
}

function formatIssues(error: ParsedIssueSource): string {
  return error.issues.map(issue => `${issue.path.map(part => String(part)).join('.') || '$'}: ${issue.message}`).join('; ')
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value)).digest('hex')
}

function draftHash(draft: ProposalDraft): string {
  return sha256Json({
    title: draft.title,
    summary: draft.summary,
    recommendation: draft.recommendation,
    reason: draft.reason,
    applicableTargets: draft.applicableTargets,
    evidenceRefs: draft.evidenceRefs,
  })
}

function uniqueRuleRefs(refs: readonly RuleRef[]): RuleRef[] {
  const seen = new Set<string>()
  const result: RuleRef[] = []
  for (const ref of refs) {
    const key = `${ref.ruleId}@${ref.ruleVersion}`
    if (seen.has(key)) continue
    seen.add(key)
    result.push({ ruleId: ref.ruleId, ruleVersion: ref.ruleVersion })
  }
  return result
}

/**
 * Manage Proposal generation, Agent operations, deterministic expiry, and
 * append-only review records. Proposal state changes are transactional and
 * audited; review records never change Proposal or RiskCycle state.
 */
export class ProposalService {
  private readonly persistence: PersistenceTransactionCoordinator
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort
  private readonly audit: AuditPort
  private readonly config: RiskLifecycleConfigPort
  private readonly logger: LoggerPort | undefined

  /**
   * Create the proposal service.
   * @param deps - service dependencies.
   */
  constructor(deps: ProposalServiceDeps) {
    this.persistence = deps.persistence
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
    this.audit = deps.audit
    this.config = deps.config
    this.logger = deps.logger
  }

  /**
   * Plan proposal generation for one rule-hit evaluation inside the caller's
   * write transaction. The highest-priority matched rule that names a
   * proposal type selects the type; the catalog must allow the type and the
   * risk-event subject type. One proposal per risk cycle, subject, and type.
   * @param tx - write transaction shared with the risk aggregate commit.
   * @param input - evaluation facts and config binding.
   * @returns planned proposal and audit, or an empty plan.
   */
  planRuleHitProposal(tx: PersistenceWriteTransaction, input: RuleHitProposalInput): RuleHitProposalPlan {
    const selected = selectProposalRule(
      input.input.matchedRules.map(rule => ({
        ruleId: rule.ruleId,
        ruleVersion: rule.ruleVersion,
        priority: rule.priority ?? 0,
        proposalType: rule.proposalType ?? null,
      })),
    )
    if (selected === null || selected.proposalType === null) return { proposals: [], audits: [] }
    const proposalType = selected.proposalType
    const category = proposalCategoryOf(proposalType)
    const intent = {
      riskEventId: input.riskEvent.riskEventId,
      riskCycleId: input.riskCycle.riskCycleId,
      category,
      proposalType,
    }
    const existing = tx
      .listProposalsByRiskCycle(input.riskCycle.riskCycleId)
      .find(proposal => sameProposalIntent(proposal, intent))
    if (existing !== undefined) return { proposals: [], audits: [] }
    const entry = proposalCatalogEntryFor(input.binding.config.proposalCatalog, category)
    if (entry === null || !proposalCatalogAllows(entry, proposalType, input.riskEvent.subjectType)) {
      return { proposals: [], audits: [] }
    }
    const ruleRefs = uniqueRuleRefs(
      input.input.matchedRules
        .filter(rule => (rule.proposalType ?? null) === proposalType)
        .map(rule => ({ ruleId: rule.ruleId, ruleVersion: rule.ruleVersion, priority: rule.priority ?? 0 }))
        .sort((left, right) => right.priority - left.priority || left.ruleId.localeCompare(right.ruleId)),
    )
    const applicableTargets = [{ targetType: input.riskEvent.subjectType, targetId: input.riskEvent.subjectId }]
    const title = `${proposalType} proposal for ${input.riskEvent.subjectType} ${input.riskEvent.subjectId}`
    const summary = `Rule ${selected.ruleId}@${selected.ruleVersion} matched risk cycle ${input.riskCycle.riskCycleId} with score `
      + `${input.riskCycle.score ?? 'unknown'} and severity ${input.riskCycle.severity ?? 'unknown'}.`
    const recommendation = `Review whether to apply ${proposalType} to ${input.riskEvent.subjectType} ${input.riskEvent.subjectId}.`
    const reason = `Highest-priority matched rule ${selected.ruleId}@${selected.ruleVersion} (priority ${selected.priority}) `
      + `selected proposal type ${proposalType}.`
    const proposalId = this.idGenerator.nextId('prop')
    const auditId = this.idGenerator.nextId('audit')
    const idempotencyKeyHash = computeIdempotencyKeyHash('proposal_create', {
      riskEventId: input.riskEvent.riskEventId,
      riskCycleId: input.riskCycle.riskCycleId,
      category,
      proposalType,
      ruleId: selected.ruleId,
      ruleVersion: selected.ruleVersion,
      draftHash: sha256Json({ title, summary, recommendation, reason, applicableTargets, evidenceRefs: [input.evidence.evidenceId] }),
    })
    const fields = {
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: input.now,
      updatedAt: input.now,
      piiLevel: 'NONE' as const,
      auditRef: auditId,
      proposalId,
      riskEventId: input.riskEvent.riskEventId,
      riskCycleId: input.riskCycle.riskCycleId,
      category,
      proposalType,
      title,
      summary,
      recommendation,
      reason,
      applicableTargets,
      ruleRefs,
      evidenceRefs: [input.evidence.evidenceId],
      status: 'GENERATED' as const,
      version: 1,
      createdBy: 'risk-monitor-evaluator',
      idempotencyKeyHash,
    }
    const snapshotId = input.binding.snapshot.configSnapshotId
    const proposal = proposalSchema.parse({ ...fields, configSnapshotId: snapshotId })
    const audit = this.auditRecord({
      action: 'proposal.generate',
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-evaluator',
      auditId,
      at: input.now,
      paramsHash: idempotencyKeyHash,
      configSnapshotId: snapshotId,
      objectRefs: [{ type: 'Proposal', id: proposalId, version: 1 }],
      beforeState: null,
      afterState: {
        proposalId,
        riskEventId: input.riskEvent.riskEventId,
        riskCycleId: input.riskCycle.riskCycleId,
        category,
        proposalType,
        status: proposal.status,
        ruleRefs,
      },
    })
    return { proposals: [proposal], audits: [audit] }
  }

  /**
   * Execute one Agent proposal operation: CREATE_DRAFT, APPEND_VERSION, SUBMIT,
   * or WITHDRAW. Draft rule references are selected by the server; agents
   * cannot submit APPROVED/REJECTED states, execute actions, or append review
   * records. A submitted proposal is never silently overwritten.
   * @param rawInput - tool input validated against the strict tool schema.
   * @param actor - acting Agent.
   * @returns proposal id, version, status, legal next operations, and audit reference.
   */
  async manageProposal(rawInput: unknown, actor: ProposalActor): Promise<ManageActionProposalsOutput> {
    const parsed = manageActionProposalsInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      const message = `Invalid proposal operation input: ${formatIssues(parsed.error)}`
      await this.writeRejectedAudit('proposal.manage', actor, this.clock.now(), sha256Json(rawInput ?? null), message)
      throw new RiskMonitorRiskError(message, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const input = parsed.data
    let binding: ConfigBinding | undefined
    try {
      if (input.operationType !== 'WITHDRAW') {
        binding = await this.config.bindNewWork()
      }
      return await this.persistence.runWriteTransaction(tx => this.executeManage(tx, input, actor, binding))
    } catch (error) {
      if (error instanceof HarnessError && error.code.startsWith('RISK_MONITOR_')) {
        await this.writeRejectedAudit(
          'proposal.manage',
          actor,
          this.clock.now(),
          sha256Json(input),
          error.message,
          binding?.snapshot.configSnapshotId ?? null,
        )
      }
      throw error
    }
  }

  /**
   * Execute one Agent proposal operation with deterministic idempotency: the
   * same logical operation key and canonical key hash replays the stored
   * result with `reused=true`; the same logical key with a different hash is
   * rejected with IDEMPOTENCY_CONFLICT. The idempotency marker is written in
   * the same transaction as the proposal mutation.
   * @param rawInput - tool input validated against the strict tool schema.
   * @param actor - acting Agent.
   * @returns proposal operation output, idempotency key hash, and replay flag.
   */
  async manageProposalTool(rawInput: unknown, actor: ProposalActor): Promise<ProposalToolResult> {
    const parsed = manageActionProposalsInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      const message = `Invalid proposal operation input: ${formatIssues(parsed.error)}`
      await this.writeRejectedAudit('proposal.manage', actor, this.clock.now(), sha256Json(rawInput ?? null), message)
      throw new RiskMonitorRiskError(message, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const input = parsed.data
    let binding: ConfigBinding | undefined
    try {
      if (input.operationType !== 'WITHDRAW') {
        binding = await this.config.bindNewWork()
      }
      return await this.persistence.runWriteTransaction((tx) => {
        const keys = this.deriveToolIdempotency(tx, input, binding)
        const marker = this.findIdempotencyMarker(tx, keys.logicalKeyHash)
        if (marker !== null) {
          if (marker.paramsHash !== keys.idempotencyKeyHash) {
            throw new HarnessError(
              `Idempotency conflict for proposal operation ${input.operationType}: the same operation key was used with different parameters`,
              'IDEMPOTENCY_CONFLICT',
            )
          }
          return { output: markerResult(marker), idempotencyKeyHash: keys.idempotencyKeyHash, reused: true }
        }
        const output = this.executeManage(tx, input, actor, binding)
        this.writeToolIdempotencyMarker(tx, input, actor, binding, keys, output)
        return { output, idempotencyKeyHash: keys.idempotencyKeyHash, reused: false }
      })
    } catch (error) {
      if (error instanceof HarnessError && (error.code.startsWith('RISK_MONITOR_') || error.code === 'IDEMPOTENCY_CONFLICT')) {
        await this.writeRejectedAudit(
          'proposal.manage',
          actor,
          this.clock.now(),
          sha256Json(input),
          error.message,
          binding?.snapshot.configSnapshotId ?? null,
        )
      }
      throw error
    }
  }

  /**
   * Expire SUBMITTED proposals whose expiry instant is at or before the given
   * time. The sweep is deterministic and idempotent: it can be invoked by a
   * scheduler at any cadence without duplicating transitions or audits.
   * @param now - expiry instant in ISO-8601 form; defaults to the current clock time.
   * @returns expired proposals and their audit references.
   */
  async expireDueProposals(now?: string): Promise<ProposalExpiryResult> {
    const at = now ?? this.clock.now()
    return this.persistence.runWriteTransaction((tx) => {
      const expired: Proposal[] = []
      const auditRefs: string[] = []
      for (const proposal of tx.listExpirableProposals(at)) {
        const applied = applyTransition(PROPOSAL_TRANSITIONS, proposal.status, 'EXPIRE')
        if (!applied.ok) continue
        const auditId = this.idGenerator.nextId('audit')
        const updated = proposalSchema.parse({
          ...proposal,
          status: applied.to,
          updatedAt: at,
          auditRef: auditId,
        })
        tx.putProposal(updated)
        const audit = this.auditRecord({
          action: 'proposal.expire',
          actorType: 'SYSTEM',
          actorId: 'risk-monitor-expiry',
          auditId,
          at,
          paramsHash: sha256Json({ proposalId: proposal.proposalId, expiresAt: proposal.expiresAt ?? null }),
          configSnapshotId: proposal.configSnapshotId ?? null,
          objectRefs: [{ type: 'Proposal', id: proposal.proposalId, version: proposal.version }],
          beforeState: { proposalId: proposal.proposalId, status: proposal.status, expiresAt: proposal.expiresAt ?? null },
          afterState: { proposalId: proposal.proposalId, status: updated.status, version: updated.version },
        })
        tx.insertAuditRecord(audit)
        expired.push(updated)
        auditRefs.push(auditId)
      }
      return { expired, auditRefs }
    })
  }

  /**
   * Append a manual review record (ACKNOWLEDGED, DISMISSED, or NEEDS_MORE_INFO).
   * Review records are append-only and never change the Proposal status, the
   * RiskCycle status, score, severity, or evidence; they are not an approval or
   * an execution.
   * @param rawInput - review payload validated against the strict review schema.
   * @param actor - reviewing operator.
   * @returns appended review record and its audit reference.
   */
  async recordReview(rawInput: unknown, actor: ProposalActor): Promise<ProposalReviewResult> {
    const parsed = proposalReviewInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      const message = `Invalid proposal review input: ${formatIssues(parsed.error)}`
      await this.writeRejectedAudit('proposal.review.record', actor, this.clock.now(), sha256Json(rawInput ?? null), message)
      throw new RiskMonitorRiskError(message, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const input = parsed.data
    try {
      return await this.persistence.runWriteTransaction((tx) => {
        const proposal = tx.getProposal(input.proposalId)
        if (proposal === null) {
          throw new RiskMonitorRiskError(`Proposal ${input.proposalId} not found`, 'RISK_MONITOR_PROPOSAL_NOT_FOUND')
        }
        if (proposal.version !== input.proposalVersion) {
          throw new RiskMonitorRiskError(
            `Proposal ${proposal.proposalId} version conflict: expected ${input.proposalVersion}, current ${proposal.version}`,
            'RISK_MONITOR_VERSION_CONFLICT',
          )
        }
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        const reviewId = this.idGenerator.nextId('review')
        const fields = {
          schemaVersion: CONTRACT_SCHEMA_VERSION,
          createdAt: at,
          updatedAt: at,
          piiLevel: 'NONE' as const,
          auditRef: auditId,
          reviewId,
          proposalId: proposal.proposalId,
          proposalVersion: input.proposalVersion,
          reviewer: actor.actorId,
          outcome: input.outcome,
          recordedAt: at,
        }
        const record = proposalReviewRecordSchema.parse(
          input.note === undefined ? fields : { ...fields, note: input.note },
        )
        tx.insertProposalReview(record)
        const audit = this.auditRecord({
          action: 'proposal.review.record',
          actorType: actor.actorType,
          actorId: actor.actorId,
          auditId,
          at,
          paramsHash: sha256Json(input),
          configSnapshotId: proposal.configSnapshotId ?? null,
          objectRefs: [
            { type: 'Proposal', id: proposal.proposalId, version: proposal.version },
            { type: 'ProposalReviewRecord', id: reviewId },
          ],
          beforeState: { proposalId: proposal.proposalId, proposalStatus: proposal.status, proposalVersion: proposal.version },
          afterState: {
            proposalId: proposal.proposalId,
            proposalStatus: proposal.status,
            proposalVersion: proposal.version,
            reviewId,
            outcome: input.outcome,
          },
        })
        tx.insertAuditRecord(audit)
        return { record, auditRef: auditId }
      })
    } catch (error) {
      if (error instanceof HarnessError && error.code.startsWith('RISK_MONITOR_')) {
        await this.writeRejectedAudit('proposal.review.record', actor, this.clock.now(), sha256Json(input), error.message)
      }
      throw error
    }
  }

  private executeManage(
    tx: PersistenceWriteTransaction,
    input: ManageActionProposalsInput,
    actor: ProposalActor,
    binding: ConfigBinding | undefined,
  ): ManageActionProposalsOutput {
    if (input.operationType === 'CREATE_DRAFT') {
      if (binding === undefined || input.draft === undefined) {
        throw new RiskMonitorRiskError('CREATE_DRAFT requires draft and business config', 'RISK_MONITOR_RISK_INPUT_INVALID')
      }
      return this.createDraft(tx, input.draft, actor, binding)
    }
    if (input.proposalId === undefined || input.expectedVersion === undefined) {
      throw new RiskMonitorRiskError(`${input.operationType} requires proposalId and expectedVersion`, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const proposal = tx.getProposal(input.proposalId)
    if (proposal === null) {
      throw new RiskMonitorRiskError(`Proposal ${input.proposalId} not found`, 'RISK_MONITOR_PROPOSAL_NOT_FOUND')
    }
    if (proposal.version !== input.expectedVersion) {
      throw new RiskMonitorRiskError(
        `Proposal ${proposal.proposalId} version conflict: expected ${input.expectedVersion}, current ${proposal.version}`,
        'RISK_MONITOR_VERSION_CONFLICT',
      )
    }
    if (input.operationType === 'APPEND_VERSION') {
      if (binding === undefined || input.draft === undefined) {
        throw new RiskMonitorRiskError('APPEND_VERSION requires draft and business config', 'RISK_MONITOR_RISK_INPUT_INVALID')
      }
      return this.appendVersion(tx, proposal, input.draft, actor, binding)
    }
    if (input.operationType === 'SUBMIT') {
      return this.submitProposal(tx, proposal, actor, binding)
    }
    return this.withdrawProposal(tx, proposal, actor)
  }

  private createDraft(
    tx: PersistenceWriteTransaction,
    draft: ProposalDraft,
    actor: ProposalActor,
    binding: ConfigBinding,
  ): ManageActionProposalsOutput {
    const ruleRefs = this.validateDraft(tx, draft, binding)
    const existing = this.findIntentProposal(tx, draft)
    if (existing !== null) return this.toOutput(existing)
    const at = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const proposal = this.buildDraftProposal(draft, ruleRefs, actor, binding, at, auditId, 1)
    tx.putProposal(proposal)
    const audit = this.auditRecord({
      action: 'proposal.create',
      actorType: actor.actorType,
      actorId: actor.actorId,
      auditId,
      at,
      paramsHash: sha256Json({ operation: 'CREATE_DRAFT', draft, ruleRefs }),
      configSnapshotId: binding.snapshot.configSnapshotId,
      objectRefs: [{ type: 'Proposal', id: proposal.proposalId, version: proposal.version }],
      beforeState: null,
      afterState: this.proposalAuditState(proposal),
    })
    tx.insertAuditRecord(audit)
    return this.toOutput(proposal)
  }

  private appendVersion(
    tx: PersistenceWriteTransaction,
    prior: Proposal,
    draft: ProposalDraft,
    actor: ProposalActor,
    binding: ConfigBinding,
  ): ManageActionProposalsOutput {
    const applied = applyTransition(PROPOSAL_TRANSITIONS, prior.status, 'APPEND_VERSION')
    if (!applied.ok) {
      throw new RiskMonitorRiskError(
        `Proposal ${prior.proposalId} in status ${prior.status} cannot append a version: ${applied.message}`,
        'RISK_MONITOR_PROPOSAL_STATE_INVALID',
      )
    }
    const ruleRefs = this.validateDraft(tx, draft, binding)
    const sameIntent = sameProposalIntent(prior, draft)
    const existing = this.findIntentProposal(tx, draft, sameIntent ? prior.proposalId : undefined)
    if (existing !== null) return this.toOutput(existing)
    const at = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const nextVersion = sameIntent ? prior.version + 1 : 1
    const proposal = this.buildDraftProposal(
      draft,
      ruleRefs,
      actor,
      binding,
      at,
      auditId,
      nextVersion,
      {
        operationType: 'APPEND_VERSION',
        proposalId: prior.proposalId,
        expectedVersion: prior.version,
        draftHash: draftHash(draft),
      },
    )
    tx.putProposal(proposal)
    if (sameIntent) {
      const superseded = proposalSchema.parse({
        ...prior,
        status: applied.to,
        supersededBy: proposal.proposalId,
        updatedAt: at,
        auditRef: auditId,
      })
      tx.putProposal(superseded)
    }
    const audit = this.auditRecord({
      action: 'proposal.append_version',
      actorType: actor.actorType,
      actorId: actor.actorId,
      auditId,
      at,
      paramsHash: sha256Json({ operation: 'APPEND_VERSION', priorProposalId: prior.proposalId, expectedVersion: prior.version, draft, ruleRefs }),
      configSnapshotId: binding.snapshot.configSnapshotId,
      objectRefs: [
        { type: 'Proposal', id: prior.proposalId, version: prior.version },
        { type: 'Proposal', id: proposal.proposalId, version: proposal.version },
      ],
      beforeState: { ...this.proposalAuditState(prior) },
      afterState: {
        previous: this.proposalAuditState(prior),
        superseded: sameIntent,
        proposal: this.proposalAuditState(proposal),
      },
    })
    tx.insertAuditRecord(audit)
    return this.toOutput(proposal)
  }

  private submitProposal(
    tx: PersistenceWriteTransaction,
    proposal: Proposal,
    actor: ProposalActor,
    binding: ConfigBinding | undefined,
  ): ManageActionProposalsOutput {
    if (binding === undefined) {
      throw new RiskMonitorRiskError('SUBMIT requires business config for the expiry policy', 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const applied = applyTransition(PROPOSAL_TRANSITIONS, proposal.status, 'SUBMIT')
    if (!applied.ok) {
      throw new RiskMonitorRiskError(
        `Proposal ${proposal.proposalId} in status ${proposal.status} cannot be submitted: ${applied.message}`,
        'RISK_MONITOR_PROPOSAL_STATE_INVALID',
      )
    }
    const at = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const ttlMs = parseDurationMs(binding.config.proposalExpiry.submittedTtl)
    const expiresAt = new Date(Date.parse(at) + ttlMs).toISOString()
    const updated = proposalSchema.parse({
      ...proposal,
      status: applied.to,
      submittedAt: at,
      expiresAt,
      updatedAt: at,
      auditRef: auditId,
    })
    tx.putProposal(updated)
    const audit = this.auditRecord({
      action: 'proposal.submit',
      actorType: actor.actorType,
      actorId: actor.actorId,
      auditId,
      at,
      paramsHash: sha256Json({ operation: 'SUBMIT', proposalId: proposal.proposalId, expectedVersion: proposal.version }),
      configSnapshotId: binding.snapshot.configSnapshotId,
      objectRefs: [{ type: 'Proposal', id: proposal.proposalId, version: proposal.version }],
      beforeState: this.proposalAuditState(proposal),
      afterState: { ...this.proposalAuditState(updated), expiresAt },
    })
    tx.insertAuditRecord(audit)
    return this.toOutput(updated)
  }

  private withdrawProposal(
    tx: PersistenceWriteTransaction,
    proposal: Proposal,
    actor: ProposalActor,
  ): ManageActionProposalsOutput {
    const applied = applyTransition(PROPOSAL_TRANSITIONS, proposal.status, 'WITHDRAW')
    if (!applied.ok) {
      throw new RiskMonitorRiskError(
        `Proposal ${proposal.proposalId} in status ${proposal.status} cannot be withdrawn: ${applied.message}`,
        'RISK_MONITOR_PROPOSAL_STATE_INVALID',
      )
    }
    const at = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const updated = proposalSchema.parse({
      ...proposal,
      status: applied.to,
      withdrawnAt: at,
      updatedAt: at,
      auditRef: auditId,
    })
    tx.putProposal(updated)
    const audit = this.auditRecord({
      action: 'proposal.withdraw',
      actorType: actor.actorType,
      actorId: actor.actorId,
      auditId,
      at,
      paramsHash: sha256Json({ operation: 'WITHDRAW', proposalId: proposal.proposalId, expectedVersion: proposal.version }),
      configSnapshotId: proposal.configSnapshotId ?? null,
      objectRefs: [{ type: 'Proposal', id: proposal.proposalId, version: proposal.version }],
      beforeState: this.proposalAuditState(proposal),
      afterState: this.proposalAuditState(updated),
    })
    tx.insertAuditRecord(audit)
    return this.toOutput(updated)
  }

  private buildDraftProposal(
    draft: ProposalDraft,
    ruleRefs: readonly RuleRef[],
    actor: ProposalActor,
    binding: ConfigBinding,
    at: string,
    auditId: string,
    version: number,
    idempotencyFields?: { operationType: string; proposalId: string; expectedVersion: number; draftHash: string },
  ): Proposal {
    const proposalId = this.idGenerator.nextId('prop')
    const idempotencyKeyHash = idempotencyFields === undefined
      ? computeIdempotencyKeyHash('proposal_create', {
        riskEventId: draft.riskEventId,
        riskCycleId: draft.riskCycleId,
        category: draft.category,
        proposalType: draft.proposalType,
        ruleId: ruleRefs[0]?.ruleId ?? '',
        ruleVersion: ruleRefs[0]?.ruleVersion ?? '',
        draftHash: draftHash(draft),
      })
      : computeIdempotencyKeyHash('proposal_operation', {
        operationType: idempotencyFields.operationType,
        proposalId: idempotencyFields.proposalId,
        expectedVersion: idempotencyFields.expectedVersion,
        draftHash: idempotencyFields.draftHash,
      })
    const fields = {
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE' as const,
      auditRef: auditId,
      proposalId,
      riskEventId: draft.riskEventId,
      riskCycleId: draft.riskCycleId,
      category: draft.category,
      proposalType: draft.proposalType,
      title: draft.title,
      summary: draft.summary,
      recommendation: draft.recommendation,
      reason: draft.reason,
      applicableTargets: draft.applicableTargets,
      ruleRefs: [...ruleRefs],
      evidenceRefs: draft.evidenceRefs,
      status: 'GENERATED' as const,
      version,
      createdBy: actor.actorId,
      idempotencyKeyHash,
    }
    const snapshotId = binding.snapshot.configSnapshotId
    return proposalSchema.parse({ ...fields, configSnapshotId: snapshotId })
  }

  private validateDraft(
    tx: PersistenceWriteTransaction,
    draft: ProposalDraft,
    binding: ConfigBinding,
  ): RuleRef[] {
    const event = tx.getRiskEvent(draft.riskEventId)
    if (event === null) {
      throw new RiskMonitorRiskError(`Risk event ${draft.riskEventId} not found`, 'RISK_MONITOR_RISK_EVENT_NOT_FOUND')
    }
    const cycle = tx.getRiskCycle(draft.riskCycleId)
    if (cycle === null) {
      throw new RiskMonitorRiskError(`Risk cycle ${draft.riskCycleId} not found`, 'RISK_MONITOR_RISK_CYCLE_NOT_FOUND')
    }
    if (cycle.riskEventId !== event.riskEventId) {
      throw new RiskMonitorRiskError(
        `Risk cycle ${cycle.riskCycleId} does not belong to risk event ${event.riskEventId}`,
        'RISK_MONITOR_RISK_STATE_INVALID',
      )
    }
    if (!isProposalTypeInCategory(draft.category, draft.proposalType)) {
      throw new RiskMonitorRiskError(
        `Proposal type ${draft.proposalType} is not allowed for category ${draft.category}`,
        'RISK_MONITOR_PROPOSAL_TYPE_NOT_ALLOWED',
      )
    }
    const entry = proposalCatalogEntryFor(binding.config.proposalCatalog, draft.category)
    if (entry === null || !entry.proposalTypes.includes(draft.proposalType)) {
      throw new RiskMonitorRiskError(
        `Proposal type ${draft.proposalType} is not configured for category ${draft.category}`,
        'RISK_MONITOR_PROPOSAL_TYPE_NOT_ALLOWED',
      )
    }
    for (const target of draft.applicableTargets) {
      if (!proposalCatalogAllows(entry, draft.proposalType, target.targetType)) {
        throw new RiskMonitorRiskError(
          `Target type ${target.targetType} is not allowed for ${draft.category}/${draft.proposalType}`,
          'RISK_MONITOR_PROPOSAL_TARGET_NOT_ALLOWED',
        )
      }
    }
    return this.selectRuleRefs(tx, draft, binding.config)
  }

  private selectRuleRefs(
    tx: PersistenceWriteTransaction,
    draft: ProposalDraft,
    config: BusinessConfig,
  ): RuleRef[] {
    const history = tx.listRiskEventHistory(draft.riskEventId)
    const latestRefs = history.length === 0 ? [] : history[history.length - 1]?.ruleRefs ?? []
    const rules = config.ruleProfiles.flatMap(profile => profile.rules)
    const candidates = latestRefs
      .map((ref) => {
        const rule = rules.find(candidate => candidate.ruleId === ref.ruleId && candidate.version === ref.ruleVersion)
        return rule === undefined ? null : this.ruleCandidate(rule)
      })
      .filter((candidate): candidate is ProposalRuleCandidate => candidate !== null)
      .filter(candidate => candidate.proposalType === draft.proposalType)
    if (candidates.length === 0) {
      for (const rule of rules) {
        if (!rule.enabled) continue
        const candidate = this.ruleCandidate(rule)
        if (candidate.proposalType === draft.proposalType) candidates.push(candidate)
      }
    }
    if (candidates.length === 0) {
      throw new RiskMonitorRiskError(
        `No configured rule selects proposal type ${draft.proposalType} for risk event ${draft.riskEventId}`,
        'RISK_MONITOR_PROPOSAL_RULE_UNAVAILABLE',
      )
    }
    candidates.sort((left, right) => right.priority - left.priority || left.ruleId.localeCompare(right.ruleId))
    return uniqueRuleRefs(candidates.map(candidate => ({ ruleId: candidate.ruleId, ruleVersion: candidate.ruleVersion })))
  }

  private ruleCandidate(rule: RuleConfig): ProposalRuleCandidate {
    return {
      ruleId: rule.ruleId,
      ruleVersion: rule.version,
      priority: rule.priority,
      proposalType: rule.proposalType ?? null,
    }
  }

  private findIntentProposal(
    tx: PersistenceWriteTransaction,
    draft: ProposalDraft,
    excludeProposalId?: string,
  ): Proposal | null {
    const found = tx
      .listProposalsByRiskCycle(draft.riskCycleId)
      .find(proposal => proposal.proposalId !== excludeProposalId && sameProposalIntent(proposal, draft))
    return found ?? null
  }

  private deriveToolIdempotency(
    tx: PersistenceWriteTransaction,
    input: ManageActionProposalsInput,
    binding: ConfigBinding | undefined,
  ): { logicalKeyHash: string; idempotencyKeyHash: string } {
    if (input.operationType === 'CREATE_DRAFT') {
      if (binding === undefined || input.draft === undefined) {
        throw new RiskMonitorRiskError('CREATE_DRAFT requires draft and business config', 'RISK_MONITOR_RISK_INPUT_INVALID')
      }
      const ruleRefs = this.validateDraft(tx, input.draft, binding)
      const ruleId = ruleRefs[0]?.ruleId ?? ''
      const ruleVersion = ruleRefs[0]?.ruleVersion ?? ''
      return {
        logicalKeyHash: sha256Json({
          kind: 'proposal_create',
          riskEventId: input.draft.riskEventId,
          riskCycleId: input.draft.riskCycleId,
          category: input.draft.category,
          proposalType: input.draft.proposalType,
          ruleId,
          ruleVersion,
        }),
        idempotencyKeyHash: computeIdempotencyKeyHash('proposal_create', {
          riskEventId: input.draft.riskEventId,
          riskCycleId: input.draft.riskCycleId,
          category: input.draft.category,
          proposalType: input.draft.proposalType,
          ruleId,
          ruleVersion,
          draftHash: draftHash(input.draft),
        }),
      }
    }
    if (input.proposalId === undefined || input.expectedVersion === undefined) {
      throw new RiskMonitorRiskError(`${input.operationType} requires proposalId and expectedVersion`, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    return {
      logicalKeyHash: sha256Json({
        kind: 'proposal_operation',
        operationType: input.operationType,
        proposalId: input.proposalId,
        expectedVersion: input.expectedVersion,
      }),
      idempotencyKeyHash: computeIdempotencyKeyHash('proposal_operation', {
        operationType: input.operationType,
        proposalId: input.proposalId,
        expectedVersion: input.expectedVersion,
        draftHash: input.draft === undefined ? '' : draftHash(input.draft),
      }),
    }
  }

  private findIdempotencyMarker(tx: PersistenceWriteTransaction, logicalKeyHash: string): AuditRecord | null {
    const marker = tx
      .listAuditRecords(PROPOSAL_TOOL_IDEMPOTENCY_ACTION)
      .find(record => markerString(record, 'logicalKeyHash') === logicalKeyHash)
    return marker ?? null
  }

  private writeToolIdempotencyMarker(
    tx: PersistenceWriteTransaction,
    input: ManageActionProposalsInput,
    actor: ProposalActor,
    binding: ConfigBinding | undefined,
    keys: { logicalKeyHash: string; idempotencyKeyHash: string },
    output: ManageActionProposalsOutput,
  ): void {
    const auditId = this.idGenerator.nextId('audit')
    const marker = this.auditRecord({
      action: PROPOSAL_TOOL_IDEMPOTENCY_ACTION,
      actorType: actor.actorType,
      actorId: actor.actorId,
      auditId,
      at: this.clock.now(),
      paramsHash: keys.idempotencyKeyHash,
      configSnapshotId: binding?.snapshot.configSnapshotId ?? null,
      objectRefs: [{ type: 'Proposal', id: output.proposalId, version: output.version }],
      beforeState: null,
      afterState: {
        logicalKeyHash: keys.logicalKeyHash,
        idempotencyKeyHash: keys.idempotencyKeyHash,
        operationType: input.operationType,
        result: output,
      },
    })
    tx.insertAuditRecord(marker)
  }

  private toOutput(proposal: Proposal): ManageActionProposalsOutput {
    return manageActionProposalsOutputSchema.parse({
      proposalId: proposal.proposalId,
      version: proposal.version,
      status: proposal.status,
      allowedNextOperations: proposalNextOperations(proposal.status),
      auditRef: proposal.auditRef,
    })
  }

  private proposalAuditState(proposal: Proposal): Record<string, unknown> {
    return {
      proposalId: proposal.proposalId,
      riskEventId: proposal.riskEventId,
      riskCycleId: proposal.riskCycleId,
      category: proposal.category,
      proposalType: proposal.proposalType,
      status: proposal.status,
      version: proposal.version,
      submittedAt: proposal.submittedAt ?? null,
      withdrawnAt: proposal.withdrawnAt ?? null,
      supersededBy: proposal.supersededBy ?? null,
      expiresAt: proposal.expiresAt ?? null,
    }
  }

  private auditRecord(input: {
    readonly action: string
    readonly actorType: 'AGENT' | 'ADMIN' | 'SYSTEM'
    readonly actorId: string
    readonly auditId: string
    readonly at: string
    readonly paramsHash: string
    readonly resultStatus?: 'SUCCESS' | 'REJECTED' | 'FAILED' | 'UNKNOWN'
    readonly configSnapshotId?: string | null
    readonly objectRefs?: readonly { type: string; id: string; version?: number }[]
    readonly beforeState?: Record<string, unknown> | null
    readonly afterState?: Record<string, unknown> | null
  }): AuditRecord {
    return buildAuditRecord({
      auditId: input.auditId,
      actorType: input.actorType,
      actorId: input.actorId,
      action: input.action,
      objectRefs: input.objectRefs ?? [],
      paramsHash: input.paramsHash,
      resultStatus: input.resultStatus ?? 'SUCCESS',
      at: input.at,
      traceId: input.auditId,
      requestId: input.auditId,
      configSnapshotId: input.configSnapshotId ?? null,
      beforeState: input.beforeState ?? null,
      afterState: input.afterState ?? null,
    })
  }

  private async writeRejectedAudit(
    action: string,
    actor: ProposalActor,
    at: string,
    paramsHash: string,
    message: string,
    configSnapshotId?: string | null,
  ): Promise<void> {
    try {
      const auditId = this.idGenerator.nextId('audit')
      const record = this.auditRecord({
        action,
        actorType: actor.actorType,
        actorId: actor.actorId,
        auditId,
        at,
        paramsHash,
        resultStatus: 'REJECTED',
        configSnapshotId: configSnapshotId ?? null,
        beforeState: null,
        afterState: { error: message },
      })
      await this.audit.write(record)
    } catch (auditError) {
      this.logger?.error('Failed to write rejected proposal audit', { action, error: errorMessage(auditError) })
    }
  }
}

function markerString(record: AuditRecord, key: string): string | null {
  const state = record.afterState
  if (state === null || typeof state !== 'object') return null
  const value = state[key]
  return typeof value === 'string' ? value : null
}

function markerResult(record: AuditRecord): ManageActionProposalsOutput {
  const state = record.afterState
  const result = state !== null && typeof state === 'object' ? state.result : undefined
  return manageActionProposalsOutputSchema.parse(result)
}
