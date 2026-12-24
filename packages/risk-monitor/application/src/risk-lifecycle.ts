/**
 * Risk lifecycle application service: maps evaluation facts onto RiskEvent and
 * RiskCycle state, records history and evidence atomically, and exposes
 * administrator cycle operations without wiring them to the admin command
 * channel.
 */
import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  RISK_CYCLE_TRANSITIONS,
  applyTransition,
  canonicalizeJson,
  closeRiskCycleInputSchema,
  confirmPendingAbnormalInputSchema,
  evidenceSchema,
  markUnknownInputSchema,
  observeRiskEventInputSchema,
  outboxSchema,
  reopenRiskCycleInputSchema,
  reportTriggerConfigSchema,
  resolveUnknownInputSchema,
  riskCycleSchema,
  riskEventHistorySchema,
  riskEventSchema,
  riskEvaluationInputSchema,
  updateRecoveryStreak,
  attackEventSchema,
  deriveLinkedAttackEventState,
  linkedRiskEventIds,
  type AttackEvent,
  type AttackEventLink,
  type AuditRecord,
  type DataQuality,
  type Evidence,
  type Outbox,
  type Proposal,
  type RiskCycle,
  type RiskCycleEvent,
  type RiskCycleStatus,
  type RiskEvent,
  type RiskEventHistory,
  type RiskEvaluationInput,
  type RuleRef,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import type { AttackEventService } from './attack-association.ts'
import type { ConfigBinding } from './config-service.ts'
import { RiskMonitorRiskError } from './errors.ts'
import { parseDurationMs } from './events.ts'
import {
  ACTIVE_RISK_CYCLE_STATUSES,
  PersistenceTransactionCoordinator,
  type PersistenceWriteTransaction,
  type RiskCycleTransitionRecord,
} from './persistence.ts'
import type { AuditPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { ProposalService } from './proposals.ts'

/** Configuration source supplying the validated risk recovery settings. */
export interface RiskLifecycleConfigPort {
  /** Resolve the configuration snapshot fixed by an evaluation. */
  resolveBinding(configSnapshotId: string): Promise<ConfigBinding>
  /** Resolve the active configuration for a newly created cycle. */
  bindNewWork(): Promise<ConfigBinding>
}

/** Dependencies of the risk lifecycle service. */
export interface RiskLifecycleDeps {
  /** Transactional risk-aggregate persistence. */
  readonly persistence: PersistenceTransactionCoordinator
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Durable audit sink for rejected administrator operations. */
  readonly audit: AuditPort
  /** Business configuration source. */
  readonly config: RiskLifecycleConfigPort
  /** Attack-event association service required when attack association is configured. */
  readonly attackEvents?: AttackEventService
  /** Proposal lifecycle service; when absent no proposals are generated from rule hits. */
  readonly proposals?: ProposalService
  /** Structured logger. */
  readonly logger?: LoggerPort
}

/** Outcome kind of one risk evaluation. */
export type RiskEvaluationKind = 'CREATED' | 'UPDATED' | 'NO_RISK_EVENT'

/** Result of applying one risk evaluation. */
export interface RiskEvaluationResult {
  /** Whether a cycle was created, updated, or no risk event exists. */
  readonly kind: RiskEvaluationKind
  /** Risk event after the evaluation, or null when none exists. */
  readonly riskEvent: RiskEvent | null
  /** Risk cycle after the evaluation, or null when none exists. */
  readonly riskCycle: RiskCycle | null
  /** Recorded status transition, or null when status did not change. */
  readonly transition: RiskCycleTransitionRecord | null
  /** Recorded history entry, or null when status did not change. */
  readonly history: RiskEventHistory | null
  /** Evidence appended by this evaluation, or null. */
  readonly evidence: Evidence | null
  /** True when an identical evaluation was replayed without new writes. */
  readonly replayed: boolean
}

/** Result of an administrator risk-cycle operation. */
export interface RiskCycleOperationResult {
  /** Risk event after the operation. */
  readonly riskEvent: RiskEvent
  /** Risk cycle after the operation. */
  readonly riskCycle: RiskCycle
  /** Status transition recorded by the operation. */
  readonly transition: RiskCycleTransitionRecord | null
  /** History entry recorded by the operation. */
  readonly history: RiskEventHistory
  /** Audit reference for the operation. */
  readonly auditRef: string
}

interface AdminInput {
  readonly operator: string
}

interface InputParser<I> {
  safeParse(input: unknown):
    | { success: true; data: I }
    | { success: false; error: { issues: readonly { path: readonly PropertyKey[]; message: string }[] } }
}

interface AdminContext {
  readonly at: string
  readonly auditId: string
  readonly paramsHash: string
}

interface AdminOutcome<T> {
  readonly result: T
  readonly audit: AuditRecord
}

const EMPTY_RESULT: RiskEvaluationResult = {
  kind: 'NO_RISK_EVENT',
  riskEvent: null,
  riskCycle: null,
  transition: null,
  history: null,
  evidence: null,
  replayed: false,
}

/** Hash a JSON value with the repository canonicalization. */
function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

/** Lifecycle triggers that may request a report through the outbox. */
type ReportTriggerKind = 'newRisk' | 'cycleCompleted' | 'recovery' | 'manualClose'

/**
 * Build the report-requested outbox row for one lifecycle event, or return null
 * when disabled, not selected, or already emitted. The first enabled candidate
 * in precedence order wins, so one transition emits at most one request.
 */
function planReportTriggerOutbox(
  tx: PersistenceWriteTransaction,
  args: {
    readonly binding: ConfigBinding | null
    readonly riskEvent: RiskEvent
    readonly riskCycle: RiskCycle
    readonly evidence: Evidence | null
    readonly now: string
    readonly closureSource: string | null
    readonly candidates: readonly ReportTriggerKind[]
  },
): Outbox | null {
  const reportTrigger = args.binding === null
    ? reportTriggerConfigSchema.parse({})
    : args.binding.config.reportTrigger
  if (!reportTrigger.enabled) return null
  const trigger = args.candidates.find(candidate => reportTrigger.triggers[candidate])
  if (trigger === undefined) return null
  const outboxId = `outbox-report-${trigger}-${args.riskEvent.riskEventId}-${args.riskCycle.riskCycleId}`
  if (tx.getOutbox(outboxId) !== null) return null
  const snapshot = args.binding?.snapshot ?? null
  const sourceVersions: Record<string, string> = {}
  if (snapshot !== null) {
    sourceVersions.configSnapshotVersion = String(snapshot.version)
    sourceVersions.businessConfigHash = snapshot.businessConfigHash
    sourceVersions.scheduleSnapshotHash = snapshot.scheduleSnapshotHash
  }
  if (args.evidence !== null) {
    sourceVersions.ruleSetVersion = args.evidence.ruleSetVersion
    sourceVersions.scoreFormulaVersion = args.evidence.scoreFormulaVersion
    sourceVersions.calculationVersion = args.evidence.calculationVersion
  }
  const configSnapshotId = snapshot?.configSnapshotId ?? null
  const payload = {
    trigger,
    riskEventId: args.riskEvent.riskEventId,
    riskCycleId: args.riskCycle.riskCycleId,
    cycleStatus: args.riskCycle.status,
    closureSource: args.closureSource,
    snapshotId: args.riskCycle.snapshotId,
    configSnapshotId,
    sourceVersions,
    occurredAt: args.now,
  }
  return outboxSchema.parse({
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: args.now,
    updatedAt: args.now,
    piiLevel: 'NONE',
    auditRef: outboxId,
    ...(configSnapshotId === null ? {} : { configSnapshotId }),
    ...(Object.keys(sourceVersions).length === 0 ? {} : { sourceVersions }),
    outboxId,
    aggregateType: 'RISK_EVENT',
    aggregateId: args.riskEvent.riskEventId,
    eventType: 'report-requested',
    payloadRef: `report-request:${args.riskEvent.riskEventId}:${args.riskCycle.riskCycleId}:${trigger}`,
    payloadHash: sha256Json(payload),
    status: 'PENDING',
    attempts: 0,
    nextAttemptAt: args.now,
  })
}

/** Format validation issues for an error message. */
function formatIssues(error: { issues: readonly { path: readonly PropertyKey[]; message: string }[] }): string {
  return error.issues.map(issue => `${issue.path.map(String).join('.') || '(root)'}: ${issue.message}`).join('; ')
}

/** Merge source references without duplicates. */
function mergeRefs(left: readonly string[], right: readonly string[]): string[] {
  return [...new Set([...left, ...right])]
}

/** Check whether a cycle status keeps the cycle active. */
function isActiveStatus(status: RiskCycleStatus): boolean {
  return ACTIVE_RISK_CYCLE_STATUSES.includes(status)
}

/** Apply one legal cycle transition or fail with a structured error. */
function applyCycleTransition(
  from: RiskCycleStatus,
  event: RiskCycleEvent,
): Extract<ReturnType<typeof applyTransition<RiskCycleStatus, RiskCycleEvent>>, { ok: true }> {
  const result = applyTransition(RISK_CYCLE_TRANSITIONS, from, event)
  if (!result.ok) throw new RiskMonitorRiskError(result.message, 'RISK_MONITOR_ILLEGAL_TRANSITION')
  return result
}

/** Load a risk cycle or fail with a structured error. */
function requireCycle(tx: PersistenceWriteTransaction, riskCycleId: string): RiskCycle {
  const cycle = tx.getRiskCycle(riskCycleId)
  if (cycle === null) throw new RiskMonitorRiskError(`Risk cycle not found: ${riskCycleId}`, 'RISK_MONITOR_RISK_CYCLE_NOT_FOUND')
  return cycle
}

/** Load a risk event or fail with a structured error. */
function requireEvent(tx: PersistenceWriteTransaction, riskEventId: string): RiskEvent {
  const event = tx.getRiskEvent(riskEventId)
  if (event === null) throw new RiskMonitorRiskError(`Risk event not found: ${riskEventId}`, 'RISK_MONITOR_RISK_EVENT_NOT_FOUND')
  return event
}

/** Enforce optimistic concurrency against the risk-event journal version. */
function checkExpectedVersion(tx: PersistenceWriteTransaction, riskEventId: string, expectedVersion: number | undefined): void {
  if (expectedVersion === undefined) return
  const actual = tx.listJournalRecords(riskEventId).length
  if (actual !== expectedVersion) {
    throw new RiskMonitorRiskError(
      `Risk event ${riskEventId} version conflict: expected ${expectedVersion}, actual ${actual}`,
      'RISK_MONITOR_VERSION_CONFLICT',
    )
  }
}

/** Find the single active cycle of a risk event, rejecting duplicates. */
function activeCycleOf(tx: PersistenceWriteTransaction, riskEventId: string): RiskCycle | null {
  const active = tx.listRiskCycles(riskEventId).filter(cycle => isActiveStatus(cycle.status))
  if (active.length > 1) {
    throw new RiskMonitorRiskError(`Risk event ${riskEventId} has multiple active risk cycles`, 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS')
  }
  return active[0] ?? null
}

/**
 * Risk lifecycle service. Evaluation inputs carry only assessment facts;
 * administrators close, reopen, observe, and resolve cycles through explicit
 * methods that are not exposed to Agents.
 */
export class RiskLifecycleService {
  private readonly persistence: PersistenceTransactionCoordinator
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort
  private readonly audit: AuditPort
  private readonly config: RiskLifecycleConfigPort
  private readonly attackEvents: AttackEventService | undefined
  private readonly proposals: ProposalService | undefined
  private readonly logger: LoggerPort | undefined

  /**
   * Create a risk lifecycle service.
   * @param deps - lifecycle dependencies.
   */
  constructor(deps: RiskLifecycleDeps) {
    this.persistence = deps.persistence
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
    this.audit = deps.audit
    this.config = deps.config
    this.attackEvents = deps.attackEvents
    this.proposals = deps.proposals
    this.logger = deps.logger
  }

  /**
   * Apply assessment facts to the risk aggregate for one subject and risk type.
   * Inputs are strict: target status and entity-relationship fields are rejected.
   * @param rawInput - evaluation facts supplied by the evaluation pipeline.
   * @returns the resulting risk event, cycle, transition, history, and evidence.
   */
  async applyEvaluation(rawInput: unknown): Promise<RiskEvaluationResult> {
    const parsed = riskEvaluationInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      throw new RiskMonitorRiskError(`Invalid risk evaluation input: ${formatIssues(parsed.error)}`, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const input = parsed.data
    if (input.evaluationStatus === 'HIT' && input.matchedRules.length === 0) {
      throw new RiskMonitorRiskError('HIT evaluation requires at least one matched rule', 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const binding = await this.config.resolveBinding(input.configSnapshotId)
    const requiredNoHitWindows = binding.config.risk.requiredNoHitWindows
    const dataQualityRequired = binding.config.risk.dataQualityRequired
    const now = this.clock.now()
    const computedAt = input.computedAt ?? now
    const evaluationKey = sha256Json(input)
    const ruleRefs: RuleRef[] = input.matchedRules.map(rule => ({ ruleId: rule.ruleId, ruleVersion: rule.ruleVersion }))

    return this.persistence.runWriteTransaction(async (tx) => {
      const existing = tx.findRiskEventByScope(input.subjectType, input.subjectId, input.riskType)
      if (existing === null) {
        if (input.evaluationStatus !== 'HIT') return EMPTY_RESULT
        const riskEventId = this.idGenerator.nextId('re')
        const riskCycleId = this.idGenerator.nextId('rc')
        const auditId = this.idGenerator.nextId('audit')
        const evidence = this.buildEvidence(input, riskEventId, riskCycleId, auditId, now, computedAt)
        const riskEvent = riskEventSchema.parse({
          schemaVersion: CONTRACT_SCHEMA_VERSION,
          createdAt: now,
          updatedAt: now,
          piiLevel: 'NONE',
          auditRef: auditId,
          configSnapshotId: input.configSnapshotId,
          riskEventId,
          subjectType: input.subjectType,
          subjectId: input.subjectId,
          riskType: input.riskType,
          firstDetectedAt: now,
          lastDetectedAt: now,
          currentSeverity: input.severity,
          activeRiskCycleId: riskCycleId,
          riskCycleIds: [riskCycleId],
          dataQuality: input.dataQuality,
          sourceRefs: [...input.sourceRefs],
        })
        const riskCycle = riskCycleSchema.parse({
          schemaVersion: CONTRACT_SCHEMA_VERSION,
          createdAt: now,
          updatedAt: now,
          piiLevel: 'NONE',
          auditRef: auditId,
          configSnapshotId: input.configSnapshotId,
          riskCycleId,
          riskEventId,
          windowStart: input.windowStart,
          windowEnd: input.windowEnd,
          status: 'TRIGGERED',
          score: input.score,
          severity: input.severity,
          closureSource: null,
          reopenSource: null,
          previousCycleId: null,
          consecutiveNoHitWindows: 0,
          requiredNoHitWindows,
          dataQualityStreak: [],
          snapshotId: input.snapshotId,
          closedAt: null,
        })
        const history = this.historyRecord({
          riskEventId,
          riskCycleId,
          fromStatus: null,
          toStatus: 'TRIGGERED',
          trigger: 'DETECTED_ABNORMAL',
          ruleRefs,
          operator: 'SYSTEM',
          at: now,
          auditRef: auditId,
        })
        const audit = this.buildAuditRecord({
          action: 'risk.evaluation',
          actorType: 'SYSTEM',
          actorId: 'risk-monitor-evaluator',
          auditId,
          at: now,
          paramsHash: evaluationKey,
          configSnapshotId: input.configSnapshotId,
          beforeState: null,
          afterState: {
            riskEventId,
            riskCycleId,
            status: 'TRIGGERED',
            evaluationStatus: input.evaluationStatus,
            score: input.score,
            severity: input.severity,
          },
        })
        const planned = this.planAttackEventChanges(tx, {
          riskEvent,
          riskCycle,
          input,
          binding,
          now,
          auditId,
          evaluationKey,
          evidence,
          linkedRiskEventId: null,
        })
        const plannedProposals = this.planProposalChanges(tx, {
          riskEvent, riskCycle, input, binding, now, evidence,
        })
        const reportOutbox = planReportTriggerOutbox(tx, {
          binding,
          riskEvent,
          riskCycle,
          evidence,
          now,
          closureSource: null,
          candidates: ['newRisk'],
        })
        const result = await this.persistence.commitRiskAggregate({
          riskEvent,
          riskCycle,
          transitions: [],
          evidence: [evidence],
          history: [history],
          attackEvents: planned.attackEvents,
          attackEventLinks: planned.attackEventLinks,
          proposals: plannedProposals.proposals,
          outbox: reportOutbox === null ? [] : [reportOutbox],
          journal: { actor: 'risk-monitor-evaluator', at: now },
          idempotencyKey: evaluationKey,
        }, tx)
        if (!result.replayed) tx.insertAuditRecord(audit)
        if (!result.replayed) for (const record of planned.audits) tx.insertAuditRecord(record)
        if (!result.replayed) for (const record of plannedProposals.audits) tx.insertAuditRecord(record)
        if (result.replayed) return this.replayedEvaluation(tx, 'CREATED', riskEventId, riskCycleId)
        return { kind: 'CREATED', riskEvent, riskCycle, transition: null, history, evidence, replayed: false }
      }

      const cycles = tx.listRiskCycles(existing.riskEventId)
      const active = activeCycleOf(tx, existing.riskEventId)
      const lastCycle = cycles.length > 0 ? cycles[cycles.length - 1] ?? null : null

      if (active === null) {
        if (input.evaluationStatus !== 'HIT') return EMPTY_RESULT
        if (lastCycle !== null && lastCycle.status !== 'RECOVERED') {
          throw new RiskMonitorRiskError(
            `Risk event ${existing.riskEventId} has no active cycle and its latest cycle is ${lastCycle.status}`,
            'RISK_MONITOR_RISK_STATE_INVALID',
          )
        }
        const riskCycleId = this.idGenerator.nextId('rc')
        const auditId = this.idGenerator.nextId('audit')
        const evidence = this.buildEvidence(input, existing.riskEventId, riskCycleId, auditId, now, computedAt)
        const applied = applyCycleTransition('RECOVERED', 'ABNORMAL_AGAIN')
        const riskCycle = riskCycleSchema.parse({
          schemaVersion: CONTRACT_SCHEMA_VERSION,
          createdAt: now,
          updatedAt: now,
          piiLevel: 'NONE',
          auditRef: auditId,
          configSnapshotId: input.configSnapshotId,
          riskCycleId,
          riskEventId: existing.riskEventId,
          windowStart: input.windowStart,
          windowEnd: input.windowEnd,
          status: applied.to,
          score: input.score,
          severity: input.severity,
          closureSource: null,
          reopenSource: applied.row.reopenSource ?? 'AUTO_DETECTION',
          previousCycleId: lastCycle?.riskCycleId ?? null,
          consecutiveNoHitWindows: 0,
          requiredNoHitWindows,
          dataQualityStreak: [],
          snapshotId: input.snapshotId,
          closedAt: null,
        })
        const riskEvent = riskEventSchema.parse({
          ...existing,
          updatedAt: now,
          auditRef: auditId,
          lastDetectedAt: now,
          currentSeverity: input.severity,
          activeRiskCycleId: riskCycleId,
          riskCycleIds: [...existing.riskCycleIds, riskCycleId],
          dataQuality: input.dataQuality,
          sourceRefs: mergeRefs(existing.sourceRefs, input.sourceRefs),
        })
        const transition = this.transitionRecord({
          riskCycleId,
          fromStatus: 'RECOVERED',
          toStatus: applied.to,
          trigger: 'ABNORMAL_AGAIN',
          closureSource: null,
          reopenSource: riskCycle.reopenSource ?? 'AUTO_DETECTION',
          reason: 'Risk detected again after recovery',
          actor: 'SYSTEM',
          auditRef: auditId,
          at: now,
        })
        const history = this.historyRecord({
          riskEventId: existing.riskEventId,
          riskCycleId,
          fromStatus: 'RECOVERED',
          toStatus: applied.to,
          trigger: 'ABNORMAL_AGAIN',
          ruleRefs,
          operator: 'SYSTEM',
          at: now,
          auditRef: auditId,
        })
        const audit = this.buildAuditRecord({
          action: 'risk.evaluation',
          actorType: 'SYSTEM',
          actorId: 'risk-monitor-evaluator',
          auditId,
          at: now,
          paramsHash: evaluationKey,
          configSnapshotId: input.configSnapshotId,
          beforeState: { riskEventId: existing.riskEventId, status: lastCycle?.status ?? null, activeRiskCycleId: null },
          afterState: { riskEventId: existing.riskEventId, riskCycleId, status: applied.to, reopenSource: riskCycle.reopenSource ?? 'AUTO_DETECTION' },
        })
        const planned = this.planAttackEventChanges(tx, {
          riskEvent,
          riskCycle,
          input,
          binding,
          now,
          auditId,
          evaluationKey,
          evidence,
          linkedRiskEventId: existing.riskEventId,
        })
        const plannedProposals = this.planProposalChanges(tx, {
          riskEvent, riskCycle, input, binding, now, evidence,
        })
        const result = await this.persistence.commitRiskAggregate({
          riskEvent,
          riskCycle,
          transitions: [transition],
          evidence: [evidence],
          history: [history],
          attackEvents: planned.attackEvents,
          attackEventLinks: planned.attackEventLinks,
          proposals: plannedProposals.proposals,
          journal: { actor: 'risk-monitor-evaluator', at: now },
          idempotencyKey: evaluationKey,
        }, tx)
        if (!result.replayed) tx.insertAuditRecord(audit)
        if (!result.replayed) for (const record of planned.audits) tx.insertAuditRecord(record)
        if (!result.replayed) for (const record of plannedProposals.audits) tx.insertAuditRecord(record)
        if (result.replayed) return this.replayedEvaluation(tx, 'CREATED', existing.riskEventId, riskCycleId)
        return { kind: 'CREATED', riskEvent, riskCycle, transition, history, evidence, replayed: false }
      }

      const fromStatus = active.status
      const auditId = this.idGenerator.nextId('audit')
      let nextStatus: RiskCycleStatus = fromStatus
      let nextScore = active.score ?? null
      let nextSeverity = active.severity ?? null
      let streak = active.consecutiveNoHitWindows
      let dqStreak: RiskCycle['dataQualityStreak'] = [...active.dataQualityStreak]
      let closureSource: RiskCycle['closureSource'] = active.closureSource ?? null
      let closedAt = active.closedAt ?? null
      let currentSeverity = existing.currentSeverity ?? null
      let lastDetectedAt = existing.lastDetectedAt
      let transitionEvent: RiskCycleEvent | null = null
      let transitionTrigger: string | null = null
      let transitionReason = ''
      let transitionClosureSource: RiskCycle['closureSource'] = null
      let transitionReopenSource: RiskCycle['reopenSource'] = null

      if (input.evaluationStatus === 'HIT') {
        nextScore = input.score
        nextSeverity = input.severity
        streak = 0
        lastDetectedAt = now
        currentSeverity = input.severity
        if (fromStatus === 'NORMAL') {
          transitionEvent = 'DETECTED_ABNORMAL'
          transitionTrigger = 'DETECTED_ABNORMAL'
          transitionReason = 'Abnormal condition detected'
        } else if (fromStatus === 'TRIGGERED') {
          transitionEvent = 'CONTINUED_HIT'
          transitionTrigger = 'CONTINUED_HIT'
          transitionReason = 'Continued hit while triggered'
        } else if (fromStatus === 'UNKNOWN') {
          transitionEvent = 'DATA_QUALITY_RECOVERED_TRIGGERED'
          transitionTrigger = 'DATA_QUALITY_RECOVERED_TRIGGERED'
          transitionReason = 'Data quality recovered while abnormal'
        }
      } else if (input.evaluationStatus === 'NO_HIT') {
        const qualityOk = input.dataQuality.status === dataQualityRequired
        const updated = updateRecoveryStreakSafe({
          consecutiveNoHitWindows: streak,
          requiredNoHitWindows: active.requiredNoHitWindows,
          evaluationStatus: 'NO_HIT',
          dataQualityStatus: qualityOk ? 'NORMAL' : input.dataQuality.status,
        })
        streak = updated.consecutiveNoHitWindows
        if (qualityOk) dqStreak = [...dqStreak, 'NORMAL' as const].slice(-active.requiredNoHitWindows)
        if (updated.recovered) {
          if (fromStatus === 'TRIGGERED' || fromStatus === 'ONGOING') {
            transitionEvent = 'RECOVERY_CONDITIONS_MET'
            transitionTrigger = 'RECOVERY_CONDITIONS_MET'
            transitionReason = 'Recovery conditions met'
          } else if (fromStatus === 'UNKNOWN') {
            transitionEvent = 'DATA_QUALITY_RECOVERED_RECOVERED'
            transitionTrigger = 'DATA_QUALITY_RECOVERED_RECOVERED'
            transitionReason = 'Recovery conditions met after unknown data quality'
          }
        }
        if (transitionEvent === null && (fromStatus === 'PENDING' || fromStatus === 'NORMAL')) {
          streak = Math.min(streak, active.requiredNoHitWindows)
        }
      } else {
        if (fromStatus === 'PENDING' || fromStatus === 'NORMAL' || fromStatus === 'TRIGGERED' || fromStatus === 'ONGOING') {
          transitionEvent = 'INSUFFICIENT_DATA'
          transitionTrigger = 'INSUFFICIENT_DATA'
          transitionReason = 'Insufficient data quality'
        }
      }

      let transition: RiskCycleTransitionRecord | null = null
      let history: RiskEventHistory | null = null
      if (transitionEvent !== null && transitionTrigger !== null) {
        const applied = applyCycleTransition(fromStatus, transitionEvent)
        nextStatus = applied.to
        transitionClosureSource = applied.row.closureSource ?? null
        transitionReopenSource = applied.row.reopenSource ?? null
        if (nextStatus === 'RECOVERED') {
          closureSource = transitionClosureSource ?? 'AUTO_RECOVERY'
          transitionClosureSource = closureSource
          closedAt = now
          currentSeverity = null
        }
        transition = this.transitionRecord({
          riskCycleId: active.riskCycleId,
          fromStatus,
          toStatus: nextStatus,
          trigger: transitionTrigger,
          closureSource: transitionClosureSource ?? null,
          reopenSource: transitionReopenSource ?? null,
          reason: transitionReason,
          actor: 'SYSTEM',
          auditRef: auditId,
          at: now,
        })
        history = this.historyRecord({
          riskEventId: existing.riskEventId,
          riskCycleId: active.riskCycleId,
          fromStatus,
          toStatus: nextStatus,
          trigger: transitionTrigger,
          ruleRefs,
          operator: 'SYSTEM',
          at: now,
          auditRef: auditId,
        })
      }

      const closing = nextStatus === 'RECOVERED'
      const riskCycle = riskCycleSchema.parse({
        ...active,
        status: nextStatus,
        score: nextScore,
        severity: nextSeverity,
        closureSource: closing ? closureSource : null,
        reopenSource: active.reopenSource ?? null,
        consecutiveNoHitWindows: streak,
        dataQualityStreak: dqStreak,
        closedAt: closing ? closedAt : null,
        updatedAt: now,
        auditRef: auditId,
      })
      const riskEvent = riskEventSchema.parse({
        ...existing,
        updatedAt: now,
        auditRef: auditId,
        lastDetectedAt,
        currentSeverity,
        activeRiskCycleId: closing ? null : active.riskCycleId,
        dataQuality: input.dataQuality,
        sourceRefs: mergeRefs(existing.sourceRefs, input.sourceRefs),
      })
      const evidence = input.evaluationStatus === 'HIT' || input.evidence !== undefined
        ? this.buildEvidence(input, existing.riskEventId, active.riskCycleId, auditId, now, computedAt)
        : null
      const audit = this.buildAuditRecord({
        action: 'risk.evaluation',
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-evaluator',
        auditId,
        at: now,
        paramsHash: evaluationKey,
        configSnapshotId: input.configSnapshotId,
        beforeState: {
          riskEventId: existing.riskEventId,
          riskCycleId: active.riskCycleId,
          status: fromStatus,
          score: active.score ?? null,
          consecutiveNoHitWindows: active.consecutiveNoHitWindows,
        },
        afterState: {
          riskEventId: existing.riskEventId,
          riskCycleId: active.riskCycleId,
          status: nextStatus,
          score: nextScore,
          severity: nextSeverity,
          consecutiveNoHitWindows: streak,
          trigger: transitionTrigger,
        },
      })
      const planned = this.planAttackEventChanges(tx, {
        riskEvent,
        riskCycle,
        input,
        binding,
        now,
        auditId,
        evaluationKey,
        evidence,
        linkedRiskEventId: existing.riskEventId,
      })
      const plannedProposals = this.planProposalChanges(tx, {
        riskEvent, riskCycle, input, binding, now, evidence,
      })
      const reportOutbox = closing
        ? planReportTriggerOutbox(tx, {
          binding,
          riskEvent,
          riskCycle,
          evidence,
          now,
          closureSource: riskCycle.closureSource ?? null,
          candidates: ['recovery', 'cycleCompleted'],
        })
        : null
      const result = await this.persistence.commitRiskAggregate({
        riskEvent,
        riskCycle,
        transitions: transition === null ? [] : [transition],
        evidence: evidence === null ? [] : [evidence],
        history: history === null ? [] : [history],
        attackEvents: planned.attackEvents,
        attackEventLinks: planned.attackEventLinks,
        proposals: plannedProposals.proposals,
        outbox: reportOutbox === null ? [] : [reportOutbox],
        journal: { actor: 'risk-monitor-evaluator', at: now },
        idempotencyKey: evaluationKey,
      }, tx)
      if (!result.replayed) tx.insertAuditRecord(audit)
      if (!result.replayed) for (const record of planned.audits) tx.insertAuditRecord(record)
      if (!result.replayed) for (const record of plannedProposals.audits) tx.insertAuditRecord(record)
      if (result.replayed) return this.replayedEvaluation(tx, 'UPDATED', existing.riskEventId, active.riskCycleId)
      return { kind: 'UPDATED', riskEvent, riskCycle, transition, history, evidence, replayed: false }
    })
  }

  /**
   * Plan attack-event writes for one evaluation: automatic association on a
   * configured rule hit, plus state re-derivation for attack events linked to
   * the evaluated risk event. Planning performs no writes; the caller includes
   * the returned rows in the risk-aggregate commit so both commit atomically.
   */
  private planAttackEventChanges(
    tx: PersistenceWriteTransaction,
    args: {
      readonly riskEvent: RiskEvent
      readonly riskCycle: RiskCycle
      readonly input: RiskEvaluationInput
      readonly binding: ConfigBinding
      readonly now: string
      readonly auditId: string
      readonly evaluationKey: string
      readonly evidence: Evidence | null
      readonly linkedRiskEventId: string | null
    },
  ): { readonly attackEvents: AttackEvent[]; readonly attackEventLinks: AttackEventLink[]; readonly audits: AuditRecord[] } {
    const attackEvents: AttackEvent[] = []
    const attackEventLinks: AttackEventLink[] = []
    const audits: AuditRecord[] = []
    const plannedIds = new Set<string>()
    const association = args.binding.config.attackAssociation
    if (args.input.evaluationStatus === 'HIT' && association !== undefined) {
      if (this.attackEvents === undefined) {
        throw new RiskMonitorRiskError(
          'Attack association is configured but no AttackEventService is available',
          'RISK_MONITOR_ATTACK_ASSOCIATION_UNAVAILABLE',
        )
      }
      const plan = this.attackEvents.planRuleHitAssociation(tx, {
        riskEvent: args.riskEvent,
        riskCycle: args.riskCycle,
        attackType: association.attackType,
        basis: association.basis,
        confidence: association.confidence,
        windowMs: parseDurationMs(association.window),
        evidenceRef: args.evidence?.evidenceId ?? null,
        at: args.now,
        paramsHash: args.evaluationKey,
        configSnapshotId: args.input.configSnapshotId,
      })
      plannedIds.add(plan.attackEvent.attackEventId)
      attackEvents.push(plan.attackEvent)
      if (plan.link !== null) attackEventLinks.push(plan.link)
      audits.push(plan.audit)
    }
    if (args.linkedRiskEventId !== null) {
      const derived = this.deriveAttackEventsForRiskEvent(tx, {
        riskEvent: args.riskEvent,
        riskCycle: args.riskCycle,
        now: args.now,
        auditId: args.auditId,
        paramsHash: args.evaluationKey,
        configSnapshotId: args.input.configSnapshotId,
        excludeAttackEventIds: plannedIds,
      })
      attackEvents.push(...derived.attackEvents)
      audits.push(...derived.audits)
    }
    return { attackEvents, attackEventLinks, audits }
  }

  /**
   * Plan rule-hit proposal generation inside the caller's write transaction.
   * Only HIT evaluations with evidence and a configured ProposalService can
   * generate a proposal; the returned rows join the risk-aggregate commit.
   */
  private planProposalChanges(
    tx: PersistenceWriteTransaction,
    args: {
      readonly riskEvent: RiskEvent
      readonly riskCycle: RiskCycle
      readonly input: RiskEvaluationInput
      readonly binding: ConfigBinding
      readonly now: string
      readonly evidence: Evidence | null
    },
  ): { readonly proposals: Proposal[]; readonly audits: AuditRecord[] } {
    if (this.proposals === undefined || args.evidence === null || args.input.evaluationStatus !== 'HIT') {
      return { proposals: [], audits: [] }
    }
    const plan = this.proposals.planRuleHitProposal(tx, {
      riskEvent: args.riskEvent,
      riskCycle: args.riskCycle,
      input: args.input,
      binding: args.binding,
      now: args.now,
      evidence: args.evidence,
    })
    return { proposals: [...plan.proposals], audits: [...plan.audits] }
  }

  /**
   * Re-derive every attack event linked to a risk event after that risk event
   * or one of its cycles changed. Planning performs no writes; the caller
   * includes the returned attack events in the risk-aggregate commit.
   */
  private deriveAttackEventsForRiskEvent(
    tx: PersistenceWriteTransaction,
    args: {
      readonly riskEvent: RiskEvent
      readonly riskCycle: RiskCycle
      readonly now: string
      readonly auditId: string
      readonly paramsHash: string
      readonly configSnapshotId?: string | null
      readonly excludeAttackEventIds?: ReadonlySet<string>
    },
  ): { readonly attackEvents: AttackEvent[]; readonly audits: AuditRecord[] } {
    const attackEvents: AttackEvent[] = []
    const audits: AuditRecord[] = []
    const linked = tx.listAttackEventLinksForRiskEvent(args.riskEvent.riskEventId)
    const attackEventIds = [...new Set(linked.map(link => link.attackEventId))]
      .filter(id => args.excludeAttackEventIds?.has(id) !== true)
    for (const attackEventId of attackEventIds) {
      const attackEvent = tx.getAttackEvent(attackEventId)
      if (attackEvent === null) {
        throw new RiskMonitorRiskError(`Attack event ${attackEventId} not found`, 'RISK_MONITOR_ATTACK_EVENT_NOT_FOUND')
      }
      const links = tx.listAttackEventLinks(attackEventId)
      const riskEventIds = linkedRiskEventIds(links)
      const riskEvents = riskEventIds
        .map(id => id === args.riskEvent.riskEventId ? args.riskEvent : tx.getRiskEvent(id))
        .filter((event): event is RiskEvent => event !== null)
      const cycles = riskEventIds.flatMap((id) => {
        const stored = tx.listRiskCycles(id).filter(cycle => cycle.riskCycleId !== args.riskCycle.riskCycleId)
        if (id === args.riskEvent.riskEventId) stored.push(args.riskCycle)
        return stored
      })
      const state = deriveLinkedAttackEventState(links, riskEvents, cycles)
      const updated = attackEventSchema.parse({
        ...attackEvent,
        riskEventIds: [...state.riskEventIds],
        severity: state.severity,
        status: state.status,
        closedAt: state.closedAt,
        updatedAt: args.now,
        auditRef: args.auditId,
      })
      attackEvents.push(updated)
      const changed = attackEvent.status !== updated.status
        || (attackEvent.severity ?? null) !== (updated.severity ?? null)
        || (attackEvent.closedAt ?? null) !== (updated.closedAt ?? null)
        || canonicalizeJson(attackEvent.riskEventIds) !== canonicalizeJson(updated.riskEventIds)
      if (changed) {
        audits.push(this.buildAuditRecord({
          action: 'attack.derivation',
          actorType: 'SYSTEM',
          actorId: 'risk-monitor-evaluator',
          auditId: this.idGenerator.nextId('audit'),
          at: args.now,
          paramsHash: args.paramsHash,
          configSnapshotId: args.configSnapshotId ?? null,
          beforeState: {
            attackEventId: attackEvent.attackEventId,
            status: attackEvent.status,
            severity: attackEvent.severity ?? null,
            riskEventIds: attackEvent.riskEventIds,
            closedAt: attackEvent.closedAt ?? null,
          },
          afterState: {
            attackEventId: updated.attackEventId,
            status: updated.status,
            severity: updated.severity ?? null,
            riskEventIds: updated.riskEventIds,
            closedAt: updated.closedAt ?? null,
            riskEventId: args.riskEvent.riskEventId,
            riskCycleStatus: args.riskCycle.status,
          },
        }))
      }
    }
    return { attackEvents, audits }
  }

  /** Return persisted aggregate rows for an idempotent replay without phantom transition records. */
  private replayedEvaluation(
    tx: PersistenceWriteTransaction,
    kind: RiskEvaluationKind,
    riskEventId: string,
    riskCycleId: string,
  ): RiskEvaluationResult {
    const riskEvent = tx.getRiskEvent(riskEventId)
    const riskCycle = tx.getRiskCycle(riskCycleId)
    if (riskEvent === null || riskCycle === null) {
      throw new RiskMonitorRiskError(
        `Replayed evaluation references missing risk event ${riskEventId} or cycle ${riskCycleId}`,
        'RISK_MONITOR_RISK_STATE_INVALID',
      )
    }
    return { kind, riskEvent, riskCycle, transition: null, history: null, evidence: null, replayed: true }
  }

  /**
   * Close the active risk cycle manually. Historical cycles, evidence, and
   * proposals remain stored; automatic evaluations do not overwrite the close.
   * @param rawInput - cycle id, operator, reason, optional expected version.
   * @returns the closed cycle and updated risk event.
   */
  async closeRiskCycle(rawInput: unknown): Promise<RiskCycleOperationResult> {
    return this.runAdmin('risk.cycle.close', rawInput, closeRiskCycleInputSchema, async (tx, input, ctx) => {
      const cycle = requireCycle(tx, input.riskCycleId)
      const event = requireEvent(tx, cycle.riskEventId)
      checkExpectedVersion(tx, event.riskEventId, input.expectedVersion)
      if (!isActiveStatus(cycle.status)) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not active (status ${cycle.status})`, 'RISK_MONITOR_ILLEGAL_TRANSITION')
      }
      if (event.activeRiskCycleId !== cycle.riskCycleId) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not the active cycle of risk event ${event.riskEventId}`, 'RISK_MONITOR_RISK_STATE_INVALID')
      }
      const applied = applyCycleTransition(cycle.status, 'MANUAL_CLOSE')
      const now = ctx.at
      const riskCycle = riskCycleSchema.parse({
        ...cycle,
        status: applied.to,
        closureSource: applied.row.closureSource ?? 'MANUAL_CLOSE',
        closedAt: now,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const riskEvent = riskEventSchema.parse({
        ...event,
        activeRiskCycleId: null,
        currentSeverity: null,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const transition = this.transitionRecord({
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: 'MANUAL_CLOSE',
        closureSource: riskCycle.closureSource ?? 'MANUAL_CLOSE',
        reopenSource: null,
        reason: input.reason,
        actor: input.operator,
        auditRef: ctx.auditId,
        at: now,
      })
      const history = this.historyRecord({
        riskEventId: event.riskEventId,
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: 'MANUAL_CLOSE',
        ruleRefs: [],
        operator: input.operator,
        at: now,
        auditRef: ctx.auditId,
      })
      const derived = this.deriveAttackEventsForRiskEvent(tx, {
        riskEvent,
        riskCycle,
        now,
        auditId: ctx.auditId,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
      })
      const triggerBinding = event.configSnapshotId == null
        ? null
        : await this.config.resolveBinding(event.configSnapshotId)
      const reportOutbox = planReportTriggerOutbox(tx, {
        binding: triggerBinding,
        riskEvent,
        riskCycle,
        evidence: null,
        now,
        closureSource: riskCycle.closureSource ?? 'MANUAL_CLOSE',
        candidates: ['manualClose', 'cycleCompleted'],
      })
      await this.persistence.commitRiskAggregate({
        riskEvent,
        riskCycle,
        transitions: [transition],
        history: [history],
        attackEvents: derived.attackEvents,
        outbox: reportOutbox === null ? [] : [reportOutbox],
        journal: { actor: input.operator, at: now },
      }, tx)
      for (const record of derived.audits) tx.insertAuditRecord(record)
      const audit = this.buildAuditRecord({
        action: 'risk.cycle.close',
        actorType: 'ADMIN',
        actorId: input.operator,
        auditId: ctx.auditId,
        at: now,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
        beforeState: {
          riskEventId: event.riskEventId,
          riskCycleId: cycle.riskCycleId,
          status: cycle.status,
          activeRiskCycleId: event.activeRiskCycleId ?? null,
          currentSeverity: event.currentSeverity ?? null,
        },
        afterState: { riskEventId: event.riskEventId, riskCycleId: cycle.riskCycleId, status: applied.to, closureSource: 'MANUAL_CLOSE', activeRiskCycleId: null, currentSeverity: null },
      })
      return { result: { riskEvent, riskCycle, transition, history, auditRef: ctx.auditId }, audit }
    })
  }

  /**
   * Reopen a recovered risk event by creating a new TRIGGERED cycle; the
   * historical cycle stays RECOVERED.
   * @param rawInput - risk event id, operator, reason, optional expected version.
   * @returns the new cycle and updated risk event.
   */
  async reopenRiskCycle(rawInput: unknown): Promise<RiskCycleOperationResult> {
    return this.runAdmin('risk.cycle.reopen', rawInput, reopenRiskCycleInputSchema, async (tx, input, ctx) => {
      const event = requireEvent(tx, input.riskEventId)
      checkExpectedVersion(tx, event.riskEventId, input.expectedVersion)
      const active = activeCycleOf(tx, event.riskEventId)
      if (active !== null) {
        throw new RiskMonitorRiskError(`Risk event ${event.riskEventId} already has an active risk cycle: ${active.riskCycleId}`, 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS')
      }
      const cycles = tx.listRiskCycles(event.riskEventId)
      const lastCycle = cycles.length > 0 ? cycles[cycles.length - 1] ?? null : null
      if (lastCycle === null || lastCycle.status !== 'RECOVERED') {
        throw new RiskMonitorRiskError(`Risk event ${event.riskEventId} has no recovered cycle to reopen`, 'RISK_MONITOR_RISK_STATE_INVALID')
      }
      const binding = await this.config.bindNewWork()
      const now = ctx.at
      const riskCycleId = this.idGenerator.nextId('rc')
      const applied = applyCycleTransition('RECOVERED', 'MANUAL_REOPEN')
      const riskCycle = riskCycleSchema.parse({
        schemaVersion: CONTRACT_SCHEMA_VERSION,
        createdAt: now,
        updatedAt: now,
        piiLevel: 'NONE',
        auditRef: ctx.auditId,
        configSnapshotId: event.configSnapshotId ?? binding.snapshot.configSnapshotId,
        riskCycleId,
        riskEventId: event.riskEventId,
        windowStart: now,
        windowEnd: now,
        status: applied.to,
        score: null,
        severity: null,
        closureSource: null,
        reopenSource: applied.row.reopenSource ?? 'MANUAL_REOPEN',
        previousCycleId: lastCycle.riskCycleId,
        consecutiveNoHitWindows: 0,
        requiredNoHitWindows: binding.config.risk.requiredNoHitWindows,
        dataQualityStreak: [],
        snapshotId: binding.snapshot.configSnapshotId,
        closedAt: null,
      })
      const riskEvent = riskEventSchema.parse({
        ...event,
        activeRiskCycleId: riskCycleId,
        riskCycleIds: [...event.riskCycleIds, riskCycleId],
        currentSeverity: null,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const transition = this.transitionRecord({
        riskCycleId,
        fromStatus: 'RECOVERED',
        toStatus: applied.to,
        trigger: 'MANUAL_REOPEN',
        closureSource: null,
        reopenSource: riskCycle.reopenSource ?? 'MANUAL_REOPEN',
        reason: input.reason,
        actor: input.operator,
        auditRef: ctx.auditId,
        at: now,
      })
      const history = this.historyRecord({
        riskEventId: event.riskEventId,
        riskCycleId,
        fromStatus: 'RECOVERED',
        toStatus: applied.to,
        trigger: 'MANUAL_REOPEN',
        ruleRefs: [],
        operator: input.operator,
        at: now,
        auditRef: ctx.auditId,
      })
      const derived = this.deriveAttackEventsForRiskEvent(tx, {
        riskEvent,
        riskCycle,
        now,
        auditId: ctx.auditId,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
      })
      await this.persistence.commitRiskAggregate({
        riskEvent,
        riskCycle,
        transitions: [transition],
        history: [history],
        attackEvents: derived.attackEvents,
        journal: { actor: input.operator, at: now },
      }, tx)
      for (const record of derived.audits) tx.insertAuditRecord(record)
      const audit = this.buildAuditRecord({
        action: 'risk.cycle.reopen',
        actorType: 'ADMIN',
        actorId: input.operator,
        auditId: ctx.auditId,
        at: now,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
        beforeState: {
          riskEventId: event.riskEventId,
          activeRiskCycleId: null,
          previousCycleId: lastCycle.riskCycleId,
          previousStatus: lastCycle.status,
        },
        afterState: { riskEventId: event.riskEventId, riskCycleId, status: applied.to, reopenSource: riskCycle.reopenSource ?? 'MANUAL_REOPEN', previousCycleId: lastCycle.riskCycleId },
      })
      return { result: { riskEvent, riskCycle, transition, history, auditRef: ctx.auditId }, audit }
    })
  }

  /**
   * Create an observation cycle (PENDING or NORMAL) for an existing risk event
   * without creating a risk event or reopening a historical cycle.
   * @param rawInput - risk event id, initial status, operator, reason, optional expected version.
   * @returns the observation cycle and updated risk event.
   */
  async observeRiskEvent(rawInput: unknown): Promise<RiskCycleOperationResult> {
    return this.runAdmin('risk.cycle.observe', rawInput, observeRiskEventInputSchema, async (tx, input, ctx) => {
      const event = requireEvent(tx, input.riskEventId)
      checkExpectedVersion(tx, event.riskEventId, input.expectedVersion)
      const active = activeCycleOf(tx, event.riskEventId)
      if (active !== null) {
        throw new RiskMonitorRiskError(`Risk event ${event.riskEventId} already has an active risk cycle: ${active.riskCycleId}`, 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS')
      }
      const binding = await this.config.bindNewWork()
      const cycles = tx.listRiskCycles(event.riskEventId)
      const lastCycle = cycles.length > 0 ? cycles[cycles.length - 1] ?? null : null
      const now = ctx.at
      const riskCycleId = this.idGenerator.nextId('rc')
      const riskCycle = riskCycleSchema.parse({
        schemaVersion: CONTRACT_SCHEMA_VERSION,
        createdAt: now,
        updatedAt: now,
        piiLevel: 'NONE',
        auditRef: ctx.auditId,
        configSnapshotId: event.configSnapshotId ?? binding.snapshot.configSnapshotId,
        riskCycleId,
        riskEventId: event.riskEventId,
        windowStart: now,
        windowEnd: now,
        status: input.initialStatus,
        score: null,
        severity: null,
        closureSource: null,
        reopenSource: null,
        previousCycleId: lastCycle?.riskCycleId ?? null,
        consecutiveNoHitWindows: 0,
        requiredNoHitWindows: binding.config.risk.requiredNoHitWindows,
        dataQualityStreak: [],
        snapshotId: binding.snapshot.configSnapshotId,
        closedAt: null,
      })
      const riskEvent = riskEventSchema.parse({
        ...event,
        activeRiskCycleId: riskCycleId,
        riskCycleIds: [...event.riskCycleIds, riskCycleId],
        currentSeverity: null,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const history = this.historyRecord({
        riskEventId: event.riskEventId,
        riskCycleId,
        fromStatus: null,
        toStatus: input.initialStatus,
        trigger: 'MANUAL_OBSERVE',
        ruleRefs: [],
        operator: input.operator,
        at: now,
        auditRef: ctx.auditId,
      })
      const derived = this.deriveAttackEventsForRiskEvent(tx, {
        riskEvent,
        riskCycle,
        now,
        auditId: ctx.auditId,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
      })
      await this.persistence.commitRiskAggregate({
        riskEvent,
        riskCycle,
        transitions: [],
        history: [history],
        attackEvents: derived.attackEvents,
        journal: { actor: input.operator, at: now },
      }, tx)
      for (const record of derived.audits) tx.insertAuditRecord(record)
      const audit = this.buildAuditRecord({
        action: 'risk.cycle.observe',
        actorType: 'ADMIN',
        actorId: input.operator,
        auditId: ctx.auditId,
        at: now,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
        beforeState: { riskEventId: event.riskEventId, activeRiskCycleId: null, previousCycleId: lastCycle?.riskCycleId ?? null },
        afterState: {
          riskEventId: event.riskEventId,
          riskCycleId,
          status: input.initialStatus,
          previousCycleId: lastCycle?.riskCycleId ?? null,
        },
      })
      return { result: { riskEvent, riskCycle, transition: null, history, auditRef: ctx.auditId }, audit }
    })
  }

  /**
   * Resolve an UNKNOWN active cycle to TRIGGERED, ONGOING, or RECOVERED.
   * Score, severity, and evidence are unchanged.
   * @param rawInput - cycle id, resolution, basis, operator, reason, optional expected version.
   * @returns the resolved cycle and updated risk event.
   */
  async resolveUnknown(rawInput: unknown): Promise<RiskCycleOperationResult> {
    return this.runAdmin('risk.cycle.resolve_unknown', rawInput, resolveUnknownInputSchema, async (tx, input, ctx) => {
      const cycle = requireCycle(tx, input.riskCycleId)
      const event = requireEvent(tx, cycle.riskEventId)
      checkExpectedVersion(tx, event.riskEventId, input.expectedVersion)
      if (!isActiveStatus(cycle.status)) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not active (status ${cycle.status})`, 'RISK_MONITOR_ILLEGAL_TRANSITION')
      }
      if (event.activeRiskCycleId !== cycle.riskCycleId) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not the active cycle of risk event ${event.riskEventId}`, 'RISK_MONITOR_RISK_STATE_INVALID')
      }
      const transitionEvent = `UNKNOWN_RESOLVE_${input.resolution}` as RiskCycleEvent
      const applied = applyCycleTransition(cycle.status, transitionEvent)
      const now = ctx.at
      const closing = applied.to === 'RECOVERED'
      const riskCycle = riskCycleSchema.parse({
        ...cycle,
        status: applied.to,
        closureSource: closing ? applied.row.closureSource ?? 'UNKNOWN_RESOLVE' : null,
        closedAt: closing ? now : null,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const riskEvent = riskEventSchema.parse({
        ...event,
        activeRiskCycleId: closing ? null : cycle.riskCycleId,
        currentSeverity: closing ? null : event.currentSeverity ?? null,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const reason = `${input.reason}; basis: ${input.basis}`
      const transition = this.transitionRecord({
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: transitionEvent,
        closureSource: closing ? riskCycle.closureSource ?? 'UNKNOWN_RESOLVE' : null,
        reopenSource: null,
        reason,
        actor: input.operator,
        auditRef: ctx.auditId,
        at: now,
      })
      const history = this.historyRecord({
        riskEventId: event.riskEventId,
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: transitionEvent,
        ruleRefs: [],
        operator: input.operator,
        at: now,
        auditRef: ctx.auditId,
      })
      const derived = this.deriveAttackEventsForRiskEvent(tx, {
        riskEvent,
        riskCycle,
        now,
        auditId: ctx.auditId,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
      })
      const triggerBinding = closing && event.configSnapshotId != null
        ? await this.config.resolveBinding(event.configSnapshotId)
        : null
      const reportOutbox = closing
        ? planReportTriggerOutbox(tx, {
          binding: triggerBinding,
          riskEvent,
          riskCycle,
          evidence: null,
          now,
          closureSource: riskCycle.closureSource ?? 'UNKNOWN_RESOLVE',
          candidates: ['cycleCompleted'],
        })
        : null
      await this.persistence.commitRiskAggregate({
        riskEvent,
        riskCycle,
        transitions: [transition],
        history: [history],
        attackEvents: derived.attackEvents,
        outbox: reportOutbox === null ? [] : [reportOutbox],
        journal: { actor: input.operator, at: now },
      }, tx)
      for (const record of derived.audits) tx.insertAuditRecord(record)
      const audit = this.buildAuditRecord({
        action: 'risk.cycle.resolve_unknown',
        actorType: 'ADMIN',
        actorId: input.operator,
        auditId: ctx.auditId,
        at: now,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
        beforeState: { riskEventId: event.riskEventId, riskCycleId: cycle.riskCycleId, status: cycle.status },
        afterState: {
          riskEventId: event.riskEventId,
          riskCycleId: cycle.riskCycleId,
          status: applied.to,
          basis: input.basis,
          closureSource: riskCycle.closureSource ?? null,
        },
      })
      return { result: { riskEvent, riskCycle, transition, history, auditRef: ctx.auditId }, audit }
    })
  }

  /**
   * Confirm an abnormal condition on a PENDING cycle, moving it to TRIGGERED.
   * @param rawInput - cycle id, operator, reason, optional expected version.
   * @returns the triggered cycle and updated risk event.
   */
  async confirmPendingAbnormal(rawInput: unknown): Promise<RiskCycleOperationResult> {
    return this.runAdmin('risk.cycle.confirm_abnormal', rawInput, confirmPendingAbnormalInputSchema, async (tx, input, ctx) => {
      const cycle = requireCycle(tx, input.riskCycleId)
      const event = requireEvent(tx, cycle.riskEventId)
      checkExpectedVersion(tx, event.riskEventId, input.expectedVersion)
      if (!isActiveStatus(cycle.status)) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not active (status ${cycle.status})`, 'RISK_MONITOR_ILLEGAL_TRANSITION')
      }
      if (event.activeRiskCycleId !== cycle.riskCycleId) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not the active cycle of risk event ${event.riskEventId}`, 'RISK_MONITOR_RISK_STATE_INVALID')
      }
      const applied = applyCycleTransition(cycle.status, 'MANUAL_CONFIRM_ABNORMAL')
      const now = ctx.at
      const riskCycle = riskCycleSchema.parse({
        ...cycle,
        status: applied.to,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const riskEvent = riskEventSchema.parse({ ...event, updatedAt: now, auditRef: ctx.auditId })
      const transition = this.transitionRecord({
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: 'MANUAL_CONFIRM_ABNORMAL',
        closureSource: null,
        reopenSource: null,
        reason: input.reason,
        actor: input.operator,
        auditRef: ctx.auditId,
        at: now,
      })
      const history = this.historyRecord({
        riskEventId: event.riskEventId,
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: 'MANUAL_CONFIRM_ABNORMAL',
        ruleRefs: [],
        operator: input.operator,
        at: now,
        auditRef: ctx.auditId,
      })
      const derived = this.deriveAttackEventsForRiskEvent(tx, {
        riskEvent,
        riskCycle,
        now,
        auditId: ctx.auditId,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
      })
      await this.persistence.commitRiskAggregate({
        riskEvent,
        riskCycle,
        transitions: [transition],
        history: [history],
        attackEvents: derived.attackEvents,
        journal: { actor: input.operator, at: now },
      }, tx)
      for (const record of derived.audits) tx.insertAuditRecord(record)
      const audit = this.buildAuditRecord({
        action: 'risk.cycle.confirm_abnormal',
        actorType: 'ADMIN',
        actorId: input.operator,
        auditId: ctx.auditId,
        at: now,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
        beforeState: { riskEventId: event.riskEventId, riskCycleId: cycle.riskCycleId, status: cycle.status },
        afterState: { riskEventId: event.riskEventId, riskCycleId: cycle.riskCycleId, status: applied.to },
      })
      return { result: { riskEvent, riskCycle, transition, history, auditRef: ctx.auditId }, audit }
    })
  }

  /**
   * Mark an active cycle UNKNOWN manually.
   * @param rawInput - cycle id, operator, reason, optional expected version.
   * @returns the unknown cycle and updated risk event.
   */
  async markUnknown(rawInput: unknown): Promise<RiskCycleOperationResult> {
    return this.runAdmin('risk.cycle.mark_unknown', rawInput, markUnknownInputSchema, async (tx, input, ctx) => {
      const cycle = requireCycle(tx, input.riskCycleId)
      const event = requireEvent(tx, cycle.riskEventId)
      checkExpectedVersion(tx, event.riskEventId, input.expectedVersion)
      if (!isActiveStatus(cycle.status)) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not active (status ${cycle.status})`, 'RISK_MONITOR_ILLEGAL_TRANSITION')
      }
      if (event.activeRiskCycleId !== cycle.riskCycleId) {
        throw new RiskMonitorRiskError(`Risk cycle ${cycle.riskCycleId} is not the active cycle of risk event ${event.riskEventId}`, 'RISK_MONITOR_RISK_STATE_INVALID')
      }
      const applied = applyCycleTransition(cycle.status, 'MANUAL_MARK_UNKNOWN')
      const now = ctx.at
      const riskCycle = riskCycleSchema.parse({
        ...cycle,
        status: applied.to,
        updatedAt: now,
        auditRef: ctx.auditId,
      })
      const riskEvent = riskEventSchema.parse({ ...event, updatedAt: now, auditRef: ctx.auditId })
      const transition = this.transitionRecord({
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: 'MANUAL_MARK_UNKNOWN',
        closureSource: null,
        reopenSource: null,
        reason: input.reason,
        actor: input.operator,
        auditRef: ctx.auditId,
        at: now,
      })
      const history = this.historyRecord({
        riskEventId: event.riskEventId,
        riskCycleId: cycle.riskCycleId,
        fromStatus: cycle.status,
        toStatus: applied.to,
        trigger: 'MANUAL_MARK_UNKNOWN',
        ruleRefs: [],
        operator: input.operator,
        at: now,
        auditRef: ctx.auditId,
      })
      const derived = this.deriveAttackEventsForRiskEvent(tx, {
        riskEvent,
        riskCycle,
        now,
        auditId: ctx.auditId,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
      })
      await this.persistence.commitRiskAggregate({
        riskEvent,
        riskCycle,
        transitions: [transition],
        history: [history],
        attackEvents: derived.attackEvents,
        journal: { actor: input.operator, at: now },
      }, tx)
      for (const record of derived.audits) tx.insertAuditRecord(record)
      const audit = this.buildAuditRecord({
        action: 'risk.cycle.mark_unknown',
        actorType: 'ADMIN',
        actorId: input.operator,
        auditId: ctx.auditId,
        at: now,
        paramsHash: ctx.paramsHash,
        configSnapshotId: event.configSnapshotId ?? null,
        beforeState: { riskEventId: event.riskEventId, riskCycleId: cycle.riskCycleId, status: cycle.status },
        afterState: { riskEventId: event.riskEventId, riskCycleId: cycle.riskCycleId, status: applied.to },
      })
      return { result: { riskEvent, riskCycle, transition, history, auditRef: ctx.auditId }, audit }
    })
  }

  /** Run one validated administrator operation inside a transaction and audit rejections. */
  private async runAdmin<T, I extends AdminInput>(
    action: string,
    rawInput: unknown,
    schema: InputParser<I>,
    body: (tx: PersistenceWriteTransaction, input: I, context: AdminContext) => Promise<AdminOutcome<T>> | AdminOutcome<T>,
  ): Promise<T> {
    const parsed = schema.safeParse(rawInput)
    if (!parsed.success) {
      const at = this.clock.now()
      const auditId = this.idGenerator.nextId('audit')
      const message = formatIssues(parsed.error)
      await this.writeRejectedAudit(action, 'unknown', at, auditId, rawInput, message)
      throw new RiskMonitorRiskError(`Invalid ${action} input: ${message}`, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const input = parsed.data
    const paramsHash = sha256Json(input)
    try {
      return await this.persistence.runWriteTransaction(async (tx) => {
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        const outcome = await body(tx, input, { at, auditId, paramsHash })
        tx.insertAuditRecord(outcome.audit)
        return outcome.result
      })
    } catch (error) {
      if (error instanceof HarnessError && error.code.startsWith('RISK_MONITOR_')) {
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        await this.writeRejectedAudit(action, input.operator, at, auditId, input, error.message)
      }
      throw error
    }
  }

  /** Write a rejected-operation audit record without masking the rejection. */
  private async writeRejectedAudit(
    action: string,
    operator: string,
    at: string,
    auditId: string,
    params: unknown,
    message: string,
  ): Promise<void> {
    try {
      const record = this.buildAuditRecord({
        action,
        actorType: 'ADMIN',
        actorId: operator,
        auditId,
        at,
        paramsHash: sha256Json(params ?? null),
        resultStatus: 'REJECTED',
        beforeState: null,
        afterState: { error: message },
      })
      await this.audit.write(record)
    } catch (auditError) {
      this.logger?.error('Failed to write rejected risk operation audit', { action, error: errorMessage(auditError) })
    }
  }

  /** Build and validate a contract audit record. */
  private buildAuditRecord(input: {
    action: string
    actorType: 'AGENT' | 'ADMIN' | 'SYSTEM'
    actorId: string
    auditId: string
    at: string
    paramsHash: string
    configSnapshotId?: string | null
    beforeState?: Record<string, unknown> | null
    afterState?: Record<string, unknown> | null
    resultStatus?: 'SUCCESS' | 'REJECTED' | 'FAILED' | 'UNKNOWN'
    objectRefs?: readonly { type: string; id: string; version?: number }[]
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

  /** Build one transition record. */
  private transitionRecord(input: {
    riskCycleId: string
    fromStatus: RiskCycleStatus
    toStatus: RiskCycleStatus
    trigger: string
    closureSource: string | null
    reopenSource: string | null
    reason: string | null
    actor: string
    auditRef: string
    at: string
  }): RiskCycleTransitionRecord {
    return {
      transitionId: this.idGenerator.nextId('transition'),
      riskCycleId: input.riskCycleId,
      fromStatus: input.fromStatus,
      toStatus: input.toStatus,
      trigger: input.trigger,
      closureSource: input.closureSource,
      reopenSource: input.reopenSource,
      reason: input.reason,
      actor: input.actor,
      auditRef: input.auditRef,
      occurredAt: input.at,
    }
  }

  /** Build and validate one risk-event history record. */
  private historyRecord(input: {
    riskEventId: string
    riskCycleId: string
    fromStatus: RiskCycleStatus | null
    toStatus: RiskCycleStatus
    trigger: string
    ruleRefs: readonly RuleRef[]
    operator: string
    at: string
    auditRef: string
  }): RiskEventHistory {
    return riskEventHistorySchema.parse({
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: input.at,
      updatedAt: input.at,
      piiLevel: 'NONE',
      auditRef: input.auditRef,
      historyId: this.idGenerator.nextId('reh'),
      riskEventId: input.riskEventId,
      riskCycleId: input.riskCycleId,
      fromStatus: input.fromStatus,
      toStatus: input.toStatus,
      trigger: input.trigger,
      ruleRefs: [...input.ruleRefs],
      operator: input.operator,
      occurredAt: input.at,
    })
  }

  /** Build and validate the evidence row for one evaluation. */
  private buildEvidence(
    input: RiskEvaluationInput,
    riskEventId: string,
    riskCycleId: string,
    auditRef: string,
    now: string,
    computedAt: string,
  ): Evidence {
    const provided = input.evidence
    const evidenceId = provided?.evidenceId ?? this.idGenerator.nextId('ev')
    const summary = provided?.summary ?? `Risk evaluation ${input.evaluationStatus} for ${input.riskType}`
    const contentHash = provided?.contentHash ?? sha256Json({
      riskType: input.riskType,
      evaluationStatus: input.evaluationStatus,
      score: input.score,
      severity: input.severity,
      windowStart: input.windowStart,
      windowEnd: input.windowEnd,
      matchedRules: input.matchedRules,
      snapshotId: input.snapshotId,
    })
    return evidenceSchema.parse({
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: now,
      updatedAt: now,
      piiLevel: provided?.piiLevel ?? 'NONE',
      auditRef,
      configSnapshotId: input.configSnapshotId,
      riskEventId,
      riskCycleId,
      evidenceId,
      evidenceType: provided?.evidenceType ?? (input.matchedRules.length > 0 ? 'RULE_HIT' : 'METRIC_SNAPSHOT'),
      ruleRefs: provided?.ruleRefs ?? input.matchedRules.map(rule => ({ ruleId: rule.ruleId, ruleVersion: rule.ruleVersion })),
      metricRefs: provided?.metricRefs ?? [],
      calculationVersion: provided?.calculationVersion ?? '1',
      keyInputSnapshotRef: provided?.keyInputSnapshotRef ?? input.snapshotId,
      relationRefs: provided?.relationRefs ?? [],
      sourceRefs: provided?.sourceRefs ?? [...input.sourceRefs],
      summary,
      contentRef: provided?.contentRef ?? `content-${evidenceId}`,
      contentHash,
      dataQuality: input.dataQuality,
      computedAt,
      ruleSetVersion: provided?.ruleSetVersion ?? '1',
      scoreFormulaVersion: provided?.scoreFormulaVersion ?? '1',
      version: provided?.version ?? 1,
      appendedAt: now,
      supersedes: provided?.supersedes ?? null,
    })
  }
}

/** Run updateRecoveryStreak with structured failure on invalid inputs. */
function updateRecoveryStreakSafe(input: {
  consecutiveNoHitWindows: number
  requiredNoHitWindows: number
  evaluationStatus: 'NO_HIT'
  dataQualityStatus: DataQuality['status']
}): { consecutiveNoHitWindows: number; recovered: boolean } {
  try {
    return updateRecoveryStreak({
      consecutiveNoHitWindows: input.consecutiveNoHitWindows,
      requiredNoHitWindows: input.requiredNoHitWindows,
      evaluationStatus: input.evaluationStatus,
      dataQualityStatus: input.dataQualityStatus,
    })
  } catch (error) {
    throw new RiskMonitorRiskError(`Invalid recovery streak input: ${errorMessage(error)}`, 'RISK_MONITOR_RISK_STATE_INVALID', { cause: error })
  }
}
