/**
 * Rule-profile evaluation service: selects the configuration snapshot that
 * governs an evaluation, evaluates one rule profile against persisted metric
 * results, persists the evaluation, and commits risk events, risk cycles,
 * transitions, and evidence in the same persistence transaction.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  RISK_CYCLE_TRANSITIONS,
  applyTransition,
  canonicalizeJson,
  computeIdempotencyKeyHash,
  ruleAstMetricReferences,
  updateRecoveryStreak,
  validateRuleSet,
  type AuditRecord,
  type BusinessConfig,
  type DataQualityStatus,
  type EntityScope,
  type Evaluation,
  type Evidence,
  type InspectionCycle,
  type Metric,
  type MetricRef,
  type ObjectRef,
  type Outbox,
  type PiiConfig,
  type RiskCycle,
  type RiskCycleEvent,
  type RiskEvent,
  type RiskMonitorEvent,
  type RiskType,
  type RuleAst,
  type RuleConfig,
  type RuleMetricDefinitionView,
  type RuleProfileConfig,
  type RuleRef,
  type Severity,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import type { ConfigBinding } from './config-service.ts'
import { parseDurationMs } from './events.ts'
import { prepareEvidence, type EvidenceDraft, type EvidenceVault, type PreparedEvidence } from './evidence.ts'
import {
  type RiskAggregateCommit,
  type RiskCycleTransitionRecord,
} from './persistence.ts'
import type { ClockPort } from './ports.ts'
import {
  RuleEngineError,
  computeRuleSetVersion,
  evaluateRuleSet,
  parseRuleEvaluationRequest,
  ruleAstUsesEventsOrOperations,
  type RuleEvaluationRequest,
} from './rule-engine.ts'
import { evaluateRiskScoring, type RiskTypeScoreResult } from './scoring.ts'
import { DEFAULT_METRIC_SUBJECT_ID, METRIC_SUBJECT_TYPE } from './metric-tools.ts'

/** Minimal write-transaction surface used by rule evaluation. */
export interface EvaluationWriteTransaction {
  /** Insert or replace one rule evaluation. */
  putEvaluation(evaluation: Evaluation): void
  /** Insert one audit record. */
  insertAuditRecord(audit: AuditRecord): void
  /** Insert or replace one inspection cycle. */
  putInspectionCycle(cycle: InspectionCycle): void
}

/** Minimal persistence surface used by rule evaluation. */
export interface EvaluationPersistencePort {
  /** Run one write callback inside a serialized transaction. */
  runWriteTransaction<T>(action: (tx: EvaluationWriteTransaction) => T | Promise<T>): Promise<T>
  /** Read a rule evaluation. */
  getEvaluation(evaluationId: string): Promise<Evaluation | null>
  /** Read an inspection cycle. */
  getInspectionCycle(cycleId: string): Promise<InspectionCycle | null>
  /** Read a risk event. */
  getRiskEvent(riskEventId: string): Promise<RiskEvent | null>
  /** List every risk cycle recorded for the subject. */
  listRiskCyclesForSubject(subjectType: string, subjectId: string): Promise<RiskCycle[]>
  /** List metric versions whose windows lie fully inside the half-open range. */
  listMetricsInWindowRange(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    range: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Promise<Metric[]>
  /** List standardized events whose event time falls in the half-open window. */
  listEventsInWindow(window: Window): Promise<RiskMonitorEvent[]>
  /** List evidence rows for a risk event. */
  listEvidence(riskEventId: string, riskCycleId?: string): Promise<Evidence[]>
}

/** Minimal risk-aggregate commit surface used by rule evaluation. */
export interface EvaluationCommitPort {
  /** Commit one risk aggregate, replaying an identical journal record when present. */
  commitRiskAggregate(commit: RiskAggregateCommit): Promise<unknown>
  /**
   * Commit several risk aggregates in one write transaction. When any commit
   * fails, none of the batch's facts, Evidence, audit records, or Journal
   * records are kept.
   */
  commitRiskAggregates(commits: readonly RiskAggregateCommit[]): Promise<unknown>
}

/** Audit action recorded for every persisted rule evaluation. */
export const RULE_EVALUATION_AUDIT_ACTION = 'rule_evaluation.completed'

/** System actor identifier used for automatic evaluation audit records. */
export const RULE_EVALUATION_ACTOR_ID = 'risk-monitor.rule-evaluation'

/** Prefix used for derived evaluation identifiers. */
export const EVALUATION_ID_PREFIX = 'eval-'

/** Active risk-cycle statuses; at most one cycle per risk event may be active. */
const ACTIVE_RISK_CYCLE_STATUSES: ReadonlySet<RiskCycle['status']> = new Set([
  'PENDING',
  'NORMAL',
  'TRIGGERED',
  'ONGOING',
  'UNKNOWN',
])

/** Configuration source used to select the evaluation snapshot. */
export interface EvaluationConfigPort {
  /**
   * Resolve the currently active snapshot for new work.
   * @returns the active snapshot and its parsed configuration.
   */
  bindNewWork(): Promise<ConfigBinding>
  /**
   * Resolve one immutable snapshot by identifier.
   * @param configSnapshotId - snapshot identifier.
   * @returns the snapshot and its parsed configuration.
   */
  resolveBinding(configSnapshotId: string): Promise<ConfigBinding>
}

/** Dependencies of the rule-profile evaluation service. */
export interface EvaluationServiceDeps {
  /** Configuration snapshots; the active snapshot is used when no cycle is supplied. */
  readonly config: EvaluationConfigPort
  /** Authoritative persistence port, or null when storage is not ready. */
  readonly getPersistence: () => EvaluationPersistencePort | null
  /** Clock source for evaluation and audit timestamps. */
  readonly clock: ClockPort
  /** Vault used to prepare evidence content hashes. */
  readonly vault: EvidenceVault
  /** PII configuration applied when preparing evidence. */
  readonly pii: PiiConfig
  /** Risk-aggregate commit coordinator. */
  readonly coordinator: EvaluationCommitPort
}

/**
 * Derive the deterministic evaluation identifier for one rule-profile evaluation.
 * @param input - rule-set version, input metric versions, entity scope, and window.
 * @returns a stable evaluation identifier.
 */
export function deriveEvaluationId(input: {
  readonly ruleSetVersion: string
  readonly metricResultVersions: Readonly<Record<string, string>>
  readonly entityScope: EntityScope
  readonly window: Window
}): string {
  const hash = computeIdempotencyKeyHash('rule_evaluation', {
    ruleSetVersion: input.ruleSetVersion,
    metricResultVersions: input.metricResultVersions,
    entityScope: input.entityScope,
    window: input.window,
  })
  return `${EVALUATION_ID_PREFIX}${hash.slice(0, 32)}`
}

/** Subject selected for one evaluation, derived from the optional entity scope. */
interface EvaluationSubject {
  readonly subjectType: string
  readonly subjectId: string
  readonly scope: EntityScope
}

/** Risk aggregate planned for one HIT risk type, before evidence preparation. */
interface HitPlan {
  readonly riskEvent: RiskEvent
  readonly riskCycle: RiskCycle
  readonly transitions: readonly RiskCycleTransitionRecord[]
  readonly evidenceDraft: EvidenceDraft
}

/** Risk aggregate planned for one NO_HIT window that advances an active cycle. */
interface RecoveryPlan {
  readonly riskEvent: RiskEvent
  readonly riskCycle: RiskCycle
  readonly transitions: readonly RiskCycleTransitionRecord[]
}

/** Window bounds used to load historical metrics and events for a rule set. */
interface LookbackBounds {
  metricStartMs: number
  eventStartMs: number
}

/**
 * Evaluate one rule profile for a window and persist the evaluation together
 * with any resulting risk events, risk cycles, transitions, and evidence.
 * Re-evaluating identical inputs returns the previously persisted evaluation
 * without writing duplicate facts.
 */
export class EvaluationService {
  private readonly deps: EvaluationServiceDeps

  /**
   * Create an evaluation service over its configuration, persistence, and
   * evidence dependencies.
   * @param deps - service dependencies.
   */
  constructor(deps: EvaluationServiceDeps) {
    this.deps = deps
  }

  /**
   * Validate and evaluate one rule-profile request, then commit the results.
   * @param rawInput - untrusted tool input.
   * @returns the persisted evaluation.
   */
  async evaluate(rawInput: unknown): Promise<Evaluation> {
    let request: RuleEvaluationRequest
    try {
      request = parseRuleEvaluationRequest(rawInput)
    } catch (error) {
      if (error instanceof RuleEngineError) {
        const details = error.issues.map(issue => `${issue.path}: ${issue.message}`).join('; ')
        throw new HarnessError(
          details.length === 0 ? error.message : `${error.message}: ${details}`,
          'VALIDATION_ERROR',
          { cause: error },
        )
      }
      throw error
    }
    const persistence = this.deps.getPersistence()
    if (persistence === null) {
      throw new HarnessError('Risk-monitor persistence is not available', 'PERSISTENCE_ERROR')
    }
    const now = this.deps.clock.now()
    const subject = resolveSubject(request.entityScope)
    const cycle = await resolveInspectionCycle(persistence, request.input.cycleId)
    if (cycle !== null) assertCycleWindow(cycle, request.window)

    const binding = cycle === null
      ? await this.deps.config.bindNewWork()
      : await this.deps.config.resolveBinding(cycle.snapshotId)
    const configSnapshotId = binding.snapshot.configSnapshotId
    const profile = selectRuleProfile(binding.config, request.ruleProfileId, request.window)
    const rules = profile.rules
    const metricDefinitions = buildMetricDefinitions(binding.config)
    const registeredOperations = (binding.config.operationCatalog ?? []).map(entry => entry.operationId)
    const issues = validateRuleSet(rules, {
      metricDefinitions,
      registeredOperations,
      skipMetricDefinitionValidation: true,
    })
    if (issues.length > 0) {
      throw new HarnessError(
        `Rule profile ${profile.ruleProfileId} is invalid: ${issues.map(issue => `${issue.path}: ${issue.message}`).join('; ')}`,
        'VALIDATION_ERROR',
      )
    }

    const ruleSetVersion = computeRuleSetVersion(rules)
    const metrics = await loadMetrics(persistence, rules, subject, request.window)
    const events = await loadEvents(persistence, rules, request.window)
    const inputMetricVersions: Record<string, string> = {}
    for (const metric of metrics) inputMetricVersions[metric.metricId] = metric.calculationVersion
    const evaluationId = deriveEvaluationId({
      ruleSetVersion,
      metricResultVersions: inputMetricVersions,
      entityScope: subject.scope,
      window: request.window,
    })
    if (cycle !== null && cycle.evaluationId !== undefined && cycle.evaluationId !== null && cycle.evaluationId !== evaluationId) {
      throw new HarnessError(
        `Inspection cycle ${cycle.cycleId} is already bound to evaluation ${cycle.evaluationId}`,
        'VALIDATION_ERROR',
      )
    }

    const existingEvaluation = await persistence.getEvaluation(evaluationId)
    if (existingEvaluation !== null) {
      await bindInspectionCycle(persistence, cycle, evaluationId, now)
      return existingEvaluation
    }

    const ruleEvaluation = evaluateRuleSet({
      rules,
      metricDefinitions,
      registeredOperations,
      window: request.window,
      metricResults: metrics,
      ...(events === undefined ? {} : { events }),
      entityScope: subject.scope,
      computedAt: now,
    })
    const scoring = evaluateRiskScoring({
      rules,
      evaluation: ruleEvaluation,
      scoring: binding.config.scoring,
      window: request.window,
      entityScope: subject.scope,
      configSnapshotId,
      computedAt: now,
    })
    const auditId = `audit-${evaluationId}`
    const rulesById = new Map(rules.map(rule => [rule.ruleId, rule]))
    const cyclesByEvent = groupCyclesByEvent(await persistence.listRiskCyclesForSubject(subject.subjectType, subject.subjectId))
    const hitPlans: HitPlan[] = []
    const recoveryPlans: RecoveryPlan[] = []
    for (const result of scoring.riskTypes) {
      const riskType = result.riskType
      const riskEventId = riskEventIdFor(subject.subjectType, subject.subjectId, riskType)
      const existingEvent = await persistence.getRiskEvent(riskEventId)
      const eventCycles = cyclesByEvent.get(riskEventId) ?? []
      if (result.evaluationStatus === 'HIT') {
        hitPlans.push(buildHitPlan({
          riskType,
          result,
          request,
          subject,
          configSnapshotId,
          scoreFormulaVersion: binding.config.scoring.scoreFormulaVersion,
          evaluationId,
          auditId,
          now,
          existingEvent,
          eventCycles,
          hitRules: result.matchedRules.flatMap((hit) => {
            const rule = rulesById.get(hit.ruleId)
            return rule === undefined ? [] : [rule]
          }),
          metrics,
          ruleSetVersion,
          evaluationVersion: scoring.evaluationVersion,
          requiredNoHitWindows: binding.config.recovery.requiredNoHitWindows,
        }))
      } else if (result.evaluationStatus === 'NO_HIT') {
        const activeCycle = findActiveCycle(existingEvent, eventCycles)
        if (existingEvent !== null && activeCycle !== null) {
          recoveryPlans.push(buildRecoveryPlan({
            riskType,
            result,
            request,
            configSnapshotId,
            evaluationId,
            auditId,
            now,
            existingEvent,
            activeCycle,
          }))
        }
      }
    }

    const preparedHits: { readonly plan: HitPlan; readonly prepared: PreparedEvidence }[] = []
    for (const plan of hitPlans) {
      const existingEvidence = await persistence.listEvidence(plan.riskEvent.riskEventId)
      const prepared = await prepareEvidence(plan.evidenceDraft, {
        pii: this.deps.pii,
        vault: this.deps.vault,
        existing: existingEvidence,
        now,
        actorId: RULE_EVALUATION_ACTOR_ID,
        actorType: 'SYSTEM',
        traceId: evaluationId,
        requestId: evaluationId,
      })
      preparedHits.push({ plan, prepared })
    }

    const matchedRules = scoring.matchedRules.map(hit => ({
      ruleId: hit.ruleId,
      ruleVersion: hit.ruleVersion,
      score: hit.score,
      severity: hit.severity,
      proposalType: hit.proposalType,
      priority: hit.priority,
    }))
    const overall = selectOverallScore(scoring.riskTypes)
    const riskRefs: string[] = []
    const evidenceRefs: string[] = []
    for (const hit of preparedHits) {
      riskRefs.push(hit.plan.riskEvent.riskEventId, hit.plan.riskCycle.riskCycleId)
      evidenceRefs.push(hit.prepared.evidence.evidenceId)
    }
    for (const recovery of recoveryPlans) {
      riskRefs.push(recovery.riskEvent.riskEventId, recovery.riskCycle.riskCycleId)
    }
    const evaluation: Evaluation = {
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: now,
      updatedAt: now,
      piiLevel: 'NONE',
      auditRef: auditId,
      configSnapshotId,
      evaluationId,
      ruleSetVersion,
      scoreFormulaVersion: binding.config.scoring.scoreFormulaVersion,
      window: request.window,
      inputRefs: buildInputRefs(metrics, request.input.cycleId, request.input.metricResultRef),
      inputMetricVersions,
      entityScope: subject.scope,
      evaluationStatus: scoring.evaluationStatus,
      matchedRules,
      riskRefs,
      evidenceRefs,
      dataQuality: scoring.dataQuality,
      score: overall?.score ?? null,
      severity: overall?.severity ?? null,
      computedAt: now,
    }

    const objectRefs: ObjectRef[] = [{ type: 'evaluation', id: evaluationId }]
    for (const hit of preparedHits) {
      objectRefs.push(
        { type: 'risk_event', id: hit.plan.riskEvent.riskEventId },
        { type: 'risk_cycle', id: hit.plan.riskCycle.riskCycleId },
        { type: 'evidence', id: hit.prepared.evidence.evidenceId },
      )
    }
    for (const recovery of recoveryPlans) {
      objectRefs.push(
        { type: 'risk_event', id: recovery.riskEvent.riskEventId },
        { type: 'risk_cycle', id: recovery.riskCycle.riskCycleId },
      )
    }
    const audit = buildAuditRecord({
      auditId,
      actorType: 'SYSTEM',
      actorId: RULE_EVALUATION_ACTOR_ID,
      action: RULE_EVALUATION_AUDIT_ACTION,
      objectRefs,
      paramsHash: sha256Hex(canonicalizeJson({
        ruleProfileId: request.ruleProfileId,
        window: request.window,
        input: request.input,
        entityScope: request.entityScope ?? null,
      })),
      resultStatus: 'SUCCESS',
      at: now,
      traceId: evaluationId,
      requestId: evaluationId,
      configSnapshotId,
      beforeState: null,
      afterState: {
        evaluationId,
        evaluationStatus: scoring.evaluationStatus,
        ruleSetVersion,
        scoreFormulaVersion: binding.config.scoring.scoreFormulaVersion,
        matchedRuleIds: matchedRules.map(rule => rule.ruleId),
        riskRefs,
        evidenceRefs,
        score: overall?.score ?? null,
        severity: overall?.severity ?? null,
      },
    })

    const commits: RiskAggregateCommit[] = []
    for (const hit of preparedHits) {
      const evidence: Evidence[] = []
      const auditRecords: AuditRecord[] = []
      const outbox: Outbox[] = []
      if (!hit.prepared.replay) {
        evidence.push(hit.prepared.evidence)
        auditRecords.push(hit.prepared.audit)
        if (hit.prepared.outbox !== null) outbox.push(hit.prepared.outbox)
      }
      commits.push({
        riskEvent: hit.plan.riskEvent,
        riskCycle: hit.plan.riskCycle,
        ...(hit.plan.transitions.length === 0 ? {} : { transitions: hit.plan.transitions }),
        ...(evidence.length === 0 ? {} : { evidence }),
        ...(outbox.length === 0 ? {} : { outbox }),
        ...(auditRecords.length === 0 ? {} : { auditRecords }),
        journal: { actor: RULE_EVALUATION_ACTOR_ID, at: now },
      })
    }
    for (const recovery of recoveryPlans) {
      commits.push({
        riskEvent: recovery.riskEvent,
        riskCycle: recovery.riskCycle,
        ...(recovery.transitions.length === 0 ? {} : { transitions: recovery.transitions }),
        journal: { actor: RULE_EVALUATION_ACTOR_ID, at: now },
      })
    }

    if (commits.length === 0) {
      await persistence.runWriteTransaction((tx) => {
        tx.putEvaluation(evaluation)
        tx.insertAuditRecord(audit)
        if (cycle !== null && cycle.evaluationId !== evaluationId) {
          tx.putInspectionCycle({ ...cycle, evaluationId, updatedAt: now })
        }
      })
      return evaluation
    }

    const tail = commits[commits.length - 1]
    if (tail !== undefined) {
      commits[commits.length - 1] = {
        ...tail,
        evaluation,
        auditRecords: [...(tail.auditRecords ?? []), audit],
      }
    }
    const coordinator = this.deps.coordinator
    await coordinator.commitRiskAggregates(commits)
    await bindInspectionCycle(persistence, cycle, evaluationId, now)
    return evaluation
  }
}

/** Resolve the evaluation subject from an optional entity scope. */
function resolveSubject(scope: EntityScope | undefined): EvaluationSubject {
  const normalized: EntityScope = scope === undefined ? {} : { ...scope }
  const subjectType = normalized.subjectType ?? METRIC_SUBJECT_TYPE
  const ids = normalized.subjectIds ?? []
  if (ids.length > 1) {
    throw new HarnessError('Risk evaluation supports at most one subject id per request', 'VALIDATION_ERROR')
  }
  const subjectId = ids[0] ?? DEFAULT_METRIC_SUBJECT_ID
  return { subjectType, subjectId, scope: normalized }
}

/** Load the inspection cycle named by a request, or null when absent. */
async function resolveInspectionCycle(
  persistence: EvaluationPersistencePort,
  cycleId: string | undefined,
): Promise<InspectionCycle | null> {
  if (cycleId === undefined) return null
  const cycle = await persistence.getInspectionCycle(cycleId)
  if (cycle === null) throw new HarnessError(`Inspection cycle not found: ${cycleId}`, 'NOT_FOUND')
  return cycle
}

/** Reject a request whose window differs from the named inspection cycle window. */
function assertCycleWindow(cycle: InspectionCycle, window: Window): void {
  if (ms(cycle.windowStart) !== ms(window.start) || ms(cycle.windowEnd) !== ms(window.end)) {
    throw new HarnessError(
      `Evaluation window ${window.start}..${window.end} does not match inspection cycle ${cycle.cycleId} window ${cycle.windowStart}..${cycle.windowEnd}`,
      'VALIDATION_ERROR',
    )
  }
}

/** Select one evaluable rule profile and check its effective interval against the window. */
function selectRuleProfile(config: BusinessConfig, ruleProfileId: string, window: Window): RuleProfileConfig {
  const profile = config.ruleProfiles.find(candidate => candidate.ruleProfileId === ruleProfileId)
  if (profile === undefined) throw new HarnessError(`Rule profile not found: ${ruleProfileId}`, 'NOT_FOUND')
  if (profile.status === 'DRAFT' || profile.status === 'RETIRED') {
    throw new HarnessError(`Rule profile ${ruleProfileId} is ${profile.status} and cannot be evaluated`, 'VALIDATION_ERROR')
  }
  const windowStart = ms(window.start)
  const windowEnd = ms(window.end)
  if (profile.effectiveFrom !== undefined && profile.effectiveFrom !== null && windowStart < ms(profile.effectiveFrom)) {
    throw new HarnessError(`Rule profile ${ruleProfileId} is not effective before ${profile.effectiveFrom}`, 'VALIDATION_ERROR')
  }
  if (profile.effectiveTo !== undefined && profile.effectiveTo !== null && windowEnd > ms(profile.effectiveTo)) {
    throw new HarnessError(`Rule profile ${ruleProfileId} is not effective after ${profile.effectiveTo}`, 'VALIDATION_ERROR')
  }
  return profile
}

/** Project configured metric definitions into the view required by rule validation. */
function buildMetricDefinitions(config: BusinessConfig): RuleMetricDefinitionView[] {
  const definitions: RuleMetricDefinitionView[] = []
  for (const profile of config.metricProfiles) {
    for (const metric of profile.metrics) {
      definitions.push({
        metricKey: metric.metricKey,
        version: metric.version,
        type: metric.type,
        unit: metric.unit,
        aggregation: metric.aggregation,
        inputRefs: metric.inputRefs,
        formulaRef: metric.formulaRef ?? null,
      })
    }
  }
  return definitions
}

/** Load persisted metric results needed by the evaluation window and rule lookbacks. */
async function loadMetrics(
  persistence: EvaluationPersistencePort,
  rules: readonly RuleConfig[],
  subject: EvaluationSubject,
  window: Window,
): Promise<Metric[]> {
  const keys = new Set<string>()
  for (const rule of rules) {
    if (!rule.enabled) continue
    for (const reference of ruleAstMetricReferences(rule.when)) keys.add(reference.metric)
  }
  if (keys.size === 0) return []
  const lookbacks = collectLookbacks(rules, window)
  const endMs = ms(window.end)
  const startMs = lookbacks.metricStartMs
  const range: Window = { start: new Date(startMs - 1).toISOString(), end: new Date(endMs + 1).toISOString() }
  const metrics: Metric[] = []
  const seen = new Set<string>()
  for (const key of [...keys].sort(compareIds)) {
    const rows = await persistence.listMetricsInWindowRange(key, subject.subjectType, subject.subjectId, range, {})
    for (const row of rows) {
      if (seen.has(row.metricId)) continue
      seen.add(row.metricId)
      metrics.push(row)
    }
  }
  metrics.sort((left, right) => compareIds(left.metricId, right.metricId))
  return metrics
}

/** Load standardized events when any enabled rule uses event or operation nodes. */
async function loadEvents(
  persistence: EvaluationPersistencePort,
  rules: readonly RuleConfig[],
  window: Window,
): Promise<Awaited<ReturnType<EvaluationPersistencePort['listEventsInWindow']>> | undefined> {
  const usesEvents = rules.some(rule => rule.enabled && ruleAstUsesEventsOrOperations(rule.when))
  if (!usesEvents) return undefined
  const lookbacks = collectLookbacks(rules, window)
  const endMs = ms(window.end)
  const startMs = lookbacks.eventStartMs
  const range: Window = { start: new Date(startMs - 1).toISOString(), end: new Date(endMs + 1).toISOString() }
  return persistence.listEventsInWindow(range)
}

/** Compute the earliest metric and event window start needed by enabled rules. */
function collectLookbacks(rules: readonly RuleConfig[], window: Window): LookbackBounds {
  const startMs = ms(window.start)
  const endMs = ms(window.end)
  const bounds: LookbackBounds = { metricStartMs: startMs, eventStartMs: startMs }
  for (const rule of rules) {
    if (rule.enabled) accumulateLookbacks(rule.when, startMs, endMs, bounds)
  }
  return bounds
}

/** Walk one rule AST and record the earliest lookback window start per input family. */
function accumulateLookbacks(
  node: RuleAst,
  startMs: number,
  endMs: number,
  bounds: LookbackBounds,
): void {
  switch (node.kind) {
    case 'all':
    case 'any':
      for (const child of node.nodes) accumulateLookbacks(child, startMs, endMs, bounds)
      return
    case 'not':
      accumulateLookbacks(node.node, startMs, endMs, bounds)
      return
    case 'windowAggregate':
      bounds.metricStartMs = Math.min(bounds.metricStartMs, endMs - parseDurationMs(node.window))
      return
    case 'historicalMean':
      bounds.metricStartMs = Math.min(bounds.metricStartMs, startMs - parseDurationMs(node.baselineWindow))
      return
    case 'movingAverage':
      bounds.metricStartMs = Math.min(
        bounds.metricStartMs,
        startMs - parseDurationMs(node.window) * node.samples,
      )
      return
    case 'sequence':
    case 'interval':
    case 'operationCombination':
    case 'operationFlow':
      bounds.eventStartMs = Math.min(bounds.eventStartMs, endMs - parseDurationMs(node.window))
      return
    default:
      return
  }
}

/** Build the input references recorded on an evaluation for traceability. */
function buildInputRefs(
  metrics: readonly Metric[],
  cycleId: string | undefined,
  metricResultRef: string | undefined,
): string[] {
  const refs = metrics.map(metric => `metric:${metric.metricId}`)
  if (cycleId !== undefined) refs.push(`inspection-cycle:${cycleId}`)
  if (metricResultRef !== undefined) refs.push(`metric-result:${metricResultRef}`)
  return mergeStringLists(refs, [])
}

/** Group risk cycles by owning risk event identifier. */
function groupCyclesByEvent(cycles: readonly RiskCycle[]): Map<string, RiskCycle[]> {
  const grouped = new Map<string, RiskCycle[]>()
  for (const cycle of cycles) {
    const list = grouped.get(cycle.riskEventId)
    if (list === undefined) grouped.set(cycle.riskEventId, [cycle])
    else list.push(cycle)
  }
  return grouped
}

/** Find the active cycle of a risk event, if any. */
function findActiveCycle(event: RiskEvent | null, cycles: readonly RiskCycle[]): RiskCycle | null {
  if (event === null) return null
  const activeId = event.activeRiskCycleId ?? null
  if (activeId !== null) {
    const byId = cycles.find(cycle => cycle.riskCycleId === activeId)
    if (byId !== undefined && ACTIVE_RISK_CYCLE_STATUSES.has(byId.status)) return byId
  }
  return cycles.find(cycle => ACTIVE_RISK_CYCLE_STATUSES.has(cycle.status)) ?? null
}

/**
 * Select the highest HIT score across risk types; ties keep the first risk type.
 * The Evaluation score and severity are this maximum, not a weighted aggregate
 * across risk types.
 */
function selectOverallScore(results: readonly RiskTypeScoreResult[]): { readonly score: number; readonly severity: Severity } | null {
  let best: { score: number; severity: Severity } | null = null
  for (const result of results) {
    if (result.evaluationStatus !== 'HIT' || result.score === null || result.severity === null) continue
    if (best === null || result.score > best.score) best = { score: result.score, severity: result.severity }
  }
  return best
}

/** Plan the risk-event and risk-cycle update for one HIT risk type. */
function buildHitPlan(input: {
  readonly riskType: RiskType
  readonly result: RiskTypeScoreResult
  readonly request: RuleEvaluationRequest
  readonly subject: EvaluationSubject
  readonly configSnapshotId: string
  readonly scoreFormulaVersion: string
  readonly evaluationId: string
  readonly auditId: string
  readonly now: string
  readonly existingEvent: RiskEvent | null
  readonly eventCycles: readonly RiskCycle[]
  readonly hitRules: readonly RuleConfig[]
  readonly metrics: readonly Metric[]
  readonly ruleSetVersion: string
  readonly evaluationVersion: string
  readonly requiredNoHitWindows: number
}): HitPlan {
  const { riskType, result, request, subject, configSnapshotId, evaluationId, auditId, now } = input
  const score = result.score
  const severity = result.severity
  if (score === null || severity === null) {
    throw new HarnessError('Rule scoring returned a HIT without a score or severity', 'VALIDATION_ERROR')
  }
  const riskEventId = riskEventIdFor(subject.subjectType, subject.subjectId, riskType)
  const existingEvent = input.existingEvent
  const activeCycle = findActiveCycle(existingEvent, input.eventCycles)
  const metricRefs = buildMetricRefs(input.hitRules, input.metrics)
  const ruleRefs: RuleRef[] = input.hitRules.map(rule => ({ ruleId: rule.ruleId, ruleVersion: rule.version }))
  const sourceRefs = mergeStringLists(existingEvent?.sourceRefs ?? [], [`rule-evaluation:${evaluationId}`])
  const sourceVersions: Record<string, string> = {}
  for (const ref of metricRefs) sourceVersions[ref.metricId] = ref.calculationVersion
  const evidenceId = evidenceIdFor(evaluationId, riskType)
  const evidenceDraft: EvidenceDraft = {
    evidenceId,
    riskEventId,
    riskCycleId: activeCycle === null ? riskCycleIdFor(riskEventId, evaluationId) : activeCycle.riskCycleId,
    evidenceType: 'RULE_HIT',
    ruleRefs,
    metricRefs,
    calculationVersion: input.evaluationVersion,
    keyInputSnapshotRef: `metric-result:${evaluationId}`,
    relationRefs: [],
    sourceRefs,
    summary: buildHitSummary(riskType, result, input.hitRules),
    contentRef: `evidence/${evidenceId}`,
    content: canonicalizeJson({
      evaluationId,
      riskType,
      ruleSetVersion: input.ruleSetVersion,
      scoreFormulaVersion: input.scoreFormulaVersion,
      window: request.window,
      ruleRefs,
      metricRefs,
    }),
    dataQuality: result.dataQuality,
    computedAt: now,
    ruleSetVersion: input.ruleSetVersion,
    scoreFormulaVersion: input.scoreFormulaVersion,
    configSnapshotId,
    sourceVersions,
  }

  if (existingEvent !== null && activeCycle !== null) {
    const transitionEvent = hitTransitionEvent(activeCycle, result.dataQuality.status)
    let nextStatus = activeCycle.status
    let transitions: RiskCycleTransitionRecord[] = []
    let closureSource = activeCycle.closureSource ?? null
    let reopenSource = activeCycle.reopenSource ?? null
    if (transitionEvent !== null) {
      const transition = applyTransition(RISK_CYCLE_TRANSITIONS, activeCycle.status, transitionEvent)
      if (!transition.ok) throw new HarnessError(transition.message, 'ILLEGAL_TRANSITION')
      nextStatus = transition.to
      closureSource = transition.row.closureSource ?? null
      reopenSource = transition.row.reopenSource ?? null
      transitions = [{
        transitionId: transitionIdFor(activeCycle.riskCycleId, evaluationId, 'hit'),
        riskCycleId: activeCycle.riskCycleId,
        fromStatus: activeCycle.status,
        toStatus: transition.to,
        trigger: transitionEvent,
        closureSource: transition.row.closureSource ?? null,
        reopenSource: transition.row.reopenSource ?? null,
        reason: `Rule evaluation ${evaluationId} hit ${riskType}`,
        actor: RULE_EVALUATION_ACTOR_ID,
        auditRef: auditId,
        occurredAt: now,
      }]
    }
    const riskCycle: RiskCycle = {
      ...activeCycle,
      windowStart: request.window.start,
      windowEnd: request.window.end,
      status: nextStatus,
      score,
      severity,
      closureSource,
      reopenSource,
      consecutiveNoHitWindows: 0,
      dataQualityStreak: appendQualityStreak(activeCycle.dataQualityStreak, result.dataQuality.status, activeCycle.requiredNoHitWindows),
      updatedAt: now,
      configSnapshotId,
      auditRef: auditId,
      closedAt: null,
    }
    const riskEvent: RiskEvent = {
      ...existingEvent,
      lastDetectedAt: now,
      currentSeverity: severity,
      activeRiskCycleId: activeCycle.riskCycleId,
      dataQuality: result.dataQuality,
      sourceRefs,
      updatedAt: now,
      configSnapshotId,
      auditRef: auditId,
    }
    return { riskEvent, riskCycle, transitions, evidenceDraft }
  }

  const riskCycleId = riskCycleIdFor(riskEventId, evaluationId)
  const previousCycleId = latestCycleId(input.eventCycles)
  const riskCycle: RiskCycle = {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: now,
    updatedAt: now,
    piiLevel: 'NONE',
    auditRef: auditId,
    configSnapshotId,
    riskCycleId,
    riskEventId,
    windowStart: request.window.start,
    windowEnd: request.window.end,
    status: 'TRIGGERED',
    score,
    severity,
    closureSource: null,
    reopenSource: null,
    previousCycleId,
    consecutiveNoHitWindows: 0,
    requiredNoHitWindows: input.requiredNoHitWindows,
    dataQualityStreak: [result.dataQuality.status],
    snapshotId: configSnapshotId,
    closedAt: null,
  }
  const riskEvent: RiskEvent = {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: now,
    updatedAt: now,
    piiLevel: 'NONE',
    auditRef: auditId,
    configSnapshotId,
    riskEventId,
    subjectType: subject.subjectType,
    subjectId: subject.subjectId,
    riskType,
    firstDetectedAt: existingEvent?.firstDetectedAt ?? now,
    lastDetectedAt: now,
    currentSeverity: severity,
    activeRiskCycleId: riskCycleId,
    riskCycleIds: mergeStringLists(existingEvent?.riskCycleIds ?? [], [riskCycleId]),
    dataQuality: result.dataQuality,
    sourceRefs,
  }
  return { riskEvent, riskCycle, transitions: [], evidenceDraft }
}

/** Plan the risk-event and risk-cycle update for one NO_HIT window on an active cycle. */
function buildRecoveryPlan(input: {
  readonly riskType: RiskType
  readonly result: RiskTypeScoreResult
  readonly request: RuleEvaluationRequest
  readonly configSnapshotId: string
  readonly evaluationId: string
  readonly auditId: string
  readonly now: string
  readonly existingEvent: RiskEvent
  readonly activeCycle: RiskCycle
}): RecoveryPlan {
  const { riskType, result, request, configSnapshotId, evaluationId, auditId, now, existingEvent, activeCycle } = input
  const streak = updateRecoveryStreak({
    consecutiveNoHitWindows: activeCycle.consecutiveNoHitWindows,
    requiredNoHitWindows: activeCycle.requiredNoHitWindows,
    evaluationStatus: 'NO_HIT',
    dataQualityStatus: result.dataQuality.status,
  })
  const dataQualityStreak = appendQualityStreak(
    activeCycle.dataQualityStreak,
    result.dataQuality.status,
    activeCycle.requiredNoHitWindows,
  )
  const transitionEvent = streak.recovered ? recoveryTransitionEvent(activeCycle.status) : null
  let nextStatus = activeCycle.status
  let closureSource = activeCycle.closureSource ?? null
  let transitions: RiskCycleTransitionRecord[] = []
  if (transitionEvent !== null) {
    const transition = applyTransition(RISK_CYCLE_TRANSITIONS, activeCycle.status, transitionEvent)
    if (!transition.ok) throw new HarnessError(transition.message, 'ILLEGAL_TRANSITION')
    nextStatus = transition.to
    closureSource = transition.row.closureSource ?? null
    transitions = [{
      transitionId: transitionIdFor(activeCycle.riskCycleId, evaluationId, 'recovery'),
      riskCycleId: activeCycle.riskCycleId,
      fromStatus: activeCycle.status,
      toStatus: transition.to,
      trigger: transitionEvent,
      closureSource: transition.row.closureSource ?? null,
      reopenSource: transition.row.reopenSource ?? null,
      reason: `Rule evaluation ${evaluationId} satisfied recovery conditions for ${riskType}`,
      actor: RULE_EVALUATION_ACTOR_ID,
      auditRef: auditId,
      occurredAt: now,
    }]
  }
  const recovered = nextStatus === 'RECOVERED'
  const riskCycle: RiskCycle = {
    ...activeCycle,
    windowStart: request.window.start,
    windowEnd: request.window.end,
    status: nextStatus,
    score: null,
    severity: null,
    closureSource,
    reopenSource: activeCycle.reopenSource ?? null,
    consecutiveNoHitWindows: streak.consecutiveNoHitWindows,
    dataQualityStreak,
    updatedAt: now,
    configSnapshotId,
    auditRef: auditId,
    ...(recovered ? { closedAt: now } : {}),
  }
  const riskEvent: RiskEvent = {
    ...existingEvent,
    currentSeverity: null,
    activeRiskCycleId: recovered ? null : activeCycle.riskCycleId,
    dataQuality: result.dataQuality,
    sourceRefs: mergeStringLists(existingEvent.sourceRefs, [`rule-evaluation:${evaluationId}`]),
    updatedAt: now,
    configSnapshotId,
    auditRef: auditId,
  }
  return { riskEvent, riskCycle, transitions }
}

/** Pick the transition event that records a HIT on an active cycle. */
function hitTransitionEvent(cycle: RiskCycle, quality: DataQualityStatus): RiskCycleEvent | null {
  switch (cycle.status) {
    case 'NORMAL':
      return 'DETECTED_ABNORMAL'
    case 'TRIGGERED':
      return 'CONTINUED_HIT'
    case 'UNKNOWN':
      return quality === 'NORMAL' ? 'DATA_QUALITY_RECOVERED_TRIGGERED' : null
    default:
      return null
  }
}

/** Pick the transition event that records a satisfied recovery on an active cycle. */
function recoveryTransitionEvent(status: RiskCycle['status']): RiskCycleEvent | null {
  switch (status) {
    case 'TRIGGERED':
    case 'ONGOING':
      return 'RECOVERY_CONDITIONS_MET'
    case 'UNKNOWN':
      return 'DATA_QUALITY_RECOVERED_RECOVERED'
    default:
      return null
  }
}

/** Build evidence metric references for the metrics referenced by hit rules. */
function buildMetricRefs(rules: readonly RuleConfig[], metrics: readonly Metric[]): MetricRef[] {
  const keys = new Set<string>()
  for (const rule of rules) {
    for (const reference of ruleAstMetricReferences(rule.when)) keys.add(reference.metric)
  }
  const refs: MetricRef[] = []
  const seen = new Set<string>()
  for (const metric of metrics) {
    if (!keys.has(metric.metricKey) || seen.has(metric.metricId)) continue
    seen.add(metric.metricId)
    refs.push({
      metricId: metric.metricId,
      metricVersion: metric.metricVersion,
      calculationVersion: metric.calculationVersion,
    })
  }
  refs.sort((left, right) => compareIds(left.metricId, right.metricId))
  return refs
}

/** Build the bounded single-line evidence summary for one HIT risk type. */
function buildHitSummary(riskType: RiskType, result: RiskTypeScoreResult, hitRules: readonly RuleConfig[]): string {
  const ids = hitRules.slice(0, 8).map(rule => rule.ruleId)
  const suffix = hitRules.length > ids.length ? ` (+${hitRules.length - ids.length} more)` : ''
  return `Rule hit for ${riskType}: ${ids.join(', ')}${suffix}; score ${result.score ?? 'n/a'}; severity ${result.severity ?? 'n/a'}`
}

/** Append a window's data-quality status and keep only the newest required entries. */
function appendQualityStreak(
  streak: readonly DataQualityStatus[],
  quality: DataQualityStatus,
  required: number,
): DataQualityStatus[] {
  const next = [...streak, quality]
  return next.length > required ? next.slice(next.length - required) : next
}

/** Return the identifier of the newest cycle in creation order. */
function latestCycleId(cycles: readonly RiskCycle[]): string | null {
  let latest: RiskCycle | null = null
  for (const cycle of cycles) {
    if (latest === null || ms(cycle.createdAt) >= ms(latest.createdAt)) latest = cycle
  }
  return latest === null ? null : latest.riskCycleId
}

/** Bind an inspection cycle to the persisted evaluation, when one was supplied. */
async function bindInspectionCycle(
  persistence: EvaluationPersistencePort,
  cycle: InspectionCycle | null,
  evaluationId: string,
  now: string,
): Promise<void> {
  if (cycle === null || cycle.evaluationId === evaluationId) return
  await persistence.runWriteTransaction((tx) => {
    tx.putInspectionCycle({ ...cycle, evaluationId, updatedAt: now })
  })
}

/** Derive the deterministic risk-event identifier for a subject and risk type. */
function riskEventIdFor(subjectType: string, subjectId: string, riskType: RiskType): string {
  const digest = sha256Hex(canonicalizeJson({ subjectType, subjectId, riskType })).slice(0, 24)
  return `risk-${digest}`
}

/** Derive the deterministic risk-cycle identifier for a HIT evaluation. */
function riskCycleIdFor(riskEventId: string, evaluationId: string): string {
  const digest = sha256Hex(canonicalizeJson({ riskEventId, evaluationId })).slice(0, 24)
  return `cycle-${digest}`
}

/** Derive the deterministic evidence identifier for a HIT risk type. */
function evidenceIdFor(evaluationId: string, riskType: RiskType): string {
  const digest = sha256Hex(canonicalizeJson({ evaluationId, riskType })).slice(0, 24)
  return `evidence-${digest}`
}

/** Derive the deterministic transition identifier for one evaluation transition. */
function transitionIdFor(riskCycleId: string, evaluationId: string, kind: 'hit' | 'recovery'): string {
  const digest = sha256Hex(canonicalizeJson({ riskCycleId, evaluationId, kind })).slice(0, 24)
  return `transition-${digest}`
}

/** Compute a lowercase hex SHA-256 digest of UTF-8 text. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Convert an ISO-8601 timestamp to epoch milliseconds. */
function ms(value: string): number {
  return Date.parse(value)
}

/** Deterministic ascending identifier comparison. */
function compareIds(left: string, right: string): number {
  if (left < right) return -1
  if (left > right) return 1
  return 0
}

/** Merge two string lists, dropping duplicates while preserving first-seen order. */
function mergeStringLists(left: readonly string[], right: readonly string[]): string[] {
  const seen = new Set<string>()
  const merged: string[] = []
  for (const value of [...left, ...right]) {
    if (seen.has(value)) continue
    seen.add(value)
    merged.push(value)
  }
  return merged
}
