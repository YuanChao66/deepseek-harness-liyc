import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  canonicalizeJson,
  computeScore,
  evaluateRuleOutcomes,
  resolveMultiHitBonus,
  RISK_TYPES,
  scoreToSeverity,
  selectProposalRules,
  type DataQuality,
  type EntityScope,
  type EvaluationStatus,
  type ProposalType,
  type RiskType,
  type RuleConfig,
  type ScoringConfig,
  type Severity,
  type TriValue,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  aggregateDataQuality,
  computeRuleSetVersion,
  type RuleEvaluationResult,
  type RuleSetEvaluationResult,
} from './rule-engine.ts'

/** Structured failure raised by scoring aggregation. */
export class RiskScoringError extends HarnessError {
  /**
   * Create a scoring failure.
   * @param message - human-readable failure message.
   * @param options - optional error options.
   */
  constructor(message: string, options?: ErrorOptions) {
    super(message, 'RISK_MONITOR_SCORING_INVALID', options)
  }
}

/** One hit rule with its mapped severity and proposal attributes. */
export interface ScoredRuleHit {
  /** Rule identifier. */
  readonly ruleId: string
  /** Rule version from the rule set. */
  readonly ruleVersion: string
  /** Rule-set version the hit was evaluated under. */
  readonly ruleSetVersion: string
  /** Risk type the rule belongs to. */
  readonly riskType: RiskType
  /** Rule score 1-100. */
  readonly score: number
  /** Severity mapped from the rule score. */
  readonly severity: Severity
  /** Rule priority for proposal selection. */
  readonly priority: number
  /** Proposal type produced by the rule, or null when the rule proposes nothing. */
  readonly proposalType: ProposalType | null
  /** Human-readable hit reasons from the rule engine. */
  readonly reasons: readonly string[]
  /** Metric versions consumed by the hit rule. */
  readonly inputMetricVersions: Readonly<Record<string, string>>
  /** Data quality for the hit rule. */
  readonly dataQuality: DataQuality
}

/** Scoring result for one risk type; HIT carries score/severity, other statuses do not. */
export interface RiskTypeScoreResult {
  /** Risk type scored. */
  readonly riskType: RiskType
  /** Three-valued evaluation status for this risk type. */
  readonly evaluationStatus: EvaluationStatus
  /** Aggregated score 1-100, or null when the risk type did not hit. */
  readonly score: number | null
  /** Severity mapped from the aggregated score, or null when the risk type did not hit. */
  readonly severity: Severity | null
  /** Multi-hit bonus used for this risk type. */
  readonly multiHitBonus: number
  /** Hit rule IDs counted for the score, deduplicated and sorted. */
  readonly hitRuleIds: readonly string[]
  /** All hit rules for this risk type, sorted by rule ID. */
  readonly matchedRules: readonly ScoredRuleHit[]
  /** Selected proposal rules for this risk type, one per non-null proposalType, ordered by proposalType. */
  readonly proposals: readonly ScoredRuleHit[]
  /** Data quality aggregated from the rule evaluations for this risk type. */
  readonly dataQuality: DataQuality
  /** Metric versions consumed by the rule evaluations for this risk type. */
  readonly inputMetricVersions: Readonly<Record<string, string>>
}

/** Inputs for scoring a rule-set evaluation. */
export interface RiskScoringInput {
  /** Rules that produced the evaluation. */
  readonly rules: readonly RuleConfig[]
  /** Rule-set evaluation from the rule engine. */
  readonly evaluation: RuleSetEvaluationResult
  /** Validated scoring config. */
  readonly scoring: ScoringConfig
  /** Evaluation window. */
  readonly window: Window
  /** Entity scope evaluated. */
  readonly entityScope: EntityScope
  /** Config snapshot the scoring config was loaded from. */
  readonly configSnapshotId: string | null
  /** UTC ISO evaluation time recorded on aggregated data quality. */
  readonly computedAt: string
}

/** Scoring, severity, and proposal aggregation result. */
export interface RiskScoringResult {
  /** Deterministic version of the evaluated rule set. */
  readonly ruleSetVersion: string
  /** Scoring formula version. */
  readonly scoreFormulaVersion: string
  /** Config snapshot the scoring config was loaded from. */
  readonly configSnapshotId: string | null
  /** Deterministic version of the scoring evaluation. */
  readonly evaluationVersion: string
  /** Evaluation window. */
  readonly window: Window
  /** Entity scope evaluated. */
  readonly entityScope: EntityScope
  /** Metric versions referenced by the whole evaluation. */
  readonly inputMetricVersions: Readonly<Record<string, string>>
  /** Overall three-valued evaluation status across all rules. */
  readonly evaluationStatus: EvaluationStatus
  /** Aggregated data quality across the whole evaluation. */
  readonly dataQuality: DataQuality
  /** Per-risk-type results in risk-type order. */
  readonly riskTypes: readonly RiskTypeScoreResult[]
  /** All hit rules across risk types, in risk-type then rule-ID order. */
  readonly matchedRules: readonly ScoredRuleHit[]
  /** Selected proposal rules, one per non-null proposalType across the evaluated subject. */
  readonly proposals: readonly ScoredRuleHit[]
  /** UTC ISO evaluation time. */
  readonly computedAt: string
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function compareIds(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0
}

function triValue(status: EvaluationStatus): TriValue {
  switch (status) {
    case 'HIT':
      return 'TRUE'
    case 'NO_HIT':
      return 'FALSE'
    case 'INSUFFICIENT_DATA':
      return 'UNKNOWN'
  }
}

function mergeMetricVersions(
  evaluations: readonly RuleEvaluationResult[],
): Readonly<Record<string, string>> {
  const merged = new Map<string, string>()
  for (const evaluation of evaluations) {
    for (const [key, version] of Object.entries(evaluation.inputMetricVersions)) {
      merged.set(key, version)
    }
  }
  return Object.fromEntries([...merged.entries()].sort(([left], [right]) => compareIds(left, right)))
}

function qualityFingerprint(quality: DataQuality): unknown {
  return {
    status: quality.status,
    completeness: quality.completeness ?? null,
    parseErrorRate: quality.parseErrorRate ?? null,
    freshness: quality.freshness ?? null,
    missingFields: quality.missingFields,
    reasons: quality.reasons,
  }
}

function bonusFingerprint(
  byRiskType: Readonly<Partial<Record<RiskType, number>>>,
): Readonly<Record<string, number>> {
  return Object.fromEntries(
    Object.entries(byRiskType)
      .filter((entry): entry is [string, number] => entry[1] !== undefined)
      .sort(([left], [right]) => compareIds(left, right)),
  )
}

function ruleFor(
  ruleById: ReadonlyMap<string, RuleConfig>,
  evaluation: RuleEvaluationResult,
): RuleConfig {
  const rule = ruleById.get(evaluation.ruleId)
  if (rule === undefined) {
    throw /* plain-error: cross-module guard when an evaluation references a rule outside the supplied rule set. */ new RiskScoringError(
      `Rule evaluation references unknown rule ${evaluation.ruleId}`,
    )
  }
  return rule
}

function scoreRiskType(
  riskType: RiskType,
  evaluations: readonly RuleEvaluationResult[],
  ruleById: ReadonlyMap<string, RuleConfig>,
  scoring: ScoringConfig,
  computedAt: string,
): RiskTypeScoreResult {
  const deduped = new Map<string, RuleEvaluationResult>()
  for (const evaluation of [...evaluations].sort((left, right) => compareIds(left.ruleId, right.ruleId))) {
    if (!deduped.has(evaluation.ruleId)) deduped.set(evaluation.ruleId, evaluation)
  }
  const unique = [...deduped.values()]
  const evaluationStatus = evaluateRuleOutcomes(unique.map(evaluation => triValue(evaluation.status)))
  const multiHitBonus = resolveMultiHitBonus(scoring.multiHitBonus.byRiskType, riskType)
  const hitEvaluations = unique.filter(evaluation => evaluation.status === 'HIT')
  const matchedRules: ScoredRuleHit[] = hitEvaluations.map((evaluation) => {
    const rule = ruleFor(ruleById, evaluation)
    const score = evaluation.score
    return {
      ruleId: rule.ruleId,
      ruleVersion: rule.version,
      ruleSetVersion: evaluation.ruleSetVersion,
      riskType,
      score,
      severity: scoreToSeverity(score, scoring.severityBands),
      priority: rule.priority,
      proposalType: rule.proposalType ?? null,
      reasons: evaluation.reasons,
      inputMetricVersions: evaluation.inputMetricVersions,
      dataQuality: evaluation.dataQuality,
    }
  })
  const score = computeScore(matchedRules.map(hit => hit.score), multiHitBonus)
  const severity = score === null ? null : scoreToSeverity(score, scoring.severityBands)
  return {
    riskType,
    evaluationStatus,
    score,
    severity,
    multiHitBonus,
    hitRuleIds: matchedRules.map(hit => hit.ruleId),
    matchedRules,
    proposals: selectProposalRules(matchedRules),
    dataQuality: aggregateDataQuality(unique.map(evaluation => evaluation.dataQuality), computedAt),
    inputMetricVersions: mergeMetricVersions(unique),
  }
}

/**
 * Score a rule-set evaluation by risk type, map severities, and select at most
 * one Proposal rule per non-null proposalType for the evaluated subject. Risk
 * types are scored independently; no score is produced for NO_HIT or
 * INSUFFICIENT_DATA. When several risk types hit the same proposalType, the
 * highest priority (ties by ascending ruleId) wins for the whole subject and
 * the losing risk type drops that proposal.
 * @param input - rules, rule-set evaluation, scoring config, and evaluation identity.
 * @returns per-risk-type scores, all hit rules, selected proposals, and version fields.
 */
export function evaluateRiskScoring(input: RiskScoringInput): RiskScoringResult {
  const expectedRuleSetVersion = computeRuleSetVersion(input.rules)
  if (expectedRuleSetVersion !== input.evaluation.ruleSetVersion) {
    throw /* plain-error: cross-module guard when the evaluation was produced from a different rule set. */ new RiskScoringError(
      `Rule evaluation version ${input.evaluation.ruleSetVersion} does not match rule set version ${expectedRuleSetVersion}`,
    )
  }
  const ruleById = new Map(input.rules.map(rule => [rule.ruleId, rule]))
  const grouped = new Map<RiskType, RuleEvaluationResult[]>()
  for (const evaluation of input.evaluation.evaluations) {
    const rule = ruleFor(ruleById, evaluation)
    const group = grouped.get(rule.category)
    if (group === undefined) grouped.set(rule.category, [evaluation])
    else group.push(evaluation)
  }
  const perRiskType = [...grouped.keys()]
    .sort((left, right) => RISK_TYPES.indexOf(left) - RISK_TYPES.indexOf(right))
    .map(riskType =>
      scoreRiskType(
        riskType,
        grouped.get(riskType) ?? [],
        ruleById,
        input.scoring,
        input.computedAt,
      ),
    )
  const proposals = selectProposalRules(perRiskType.flatMap(result => result.proposals))
  const riskTypes = perRiskType.map(result => ({
    ...result,
    proposals: proposals.filter(proposal => proposal.riskType === result.riskType),
  }))
  const evaluationStatus = evaluateRuleOutcomes(
    input.evaluation.evaluations.map(evaluation => triValue(evaluation.status)),
  )
  const matchedRules = riskTypes.flatMap(result => result.matchedRules)
  const evaluationVersion = sha256Hex(
    canonicalizeJson({
      ruleSetVersion: input.evaluation.ruleSetVersion,
      scoreFormulaVersion: input.scoring.scoreFormulaVersion,
      configSnapshotId: input.configSnapshotId,
      window: input.window,
      entityScope: {
        subjectType: input.entityScope.subjectType ?? null,
        subjectIds: input.entityScope.subjectIds ?? null,
      },
      inputMetricVersions: input.evaluation.inputMetricVersions,
      multiHitBonus: bonusFingerprint(input.scoring.multiHitBonus.byRiskType),
      severityBands: input.scoring.severityBands,
      evaluationStatus,
      dataQuality: qualityFingerprint(input.evaluation.dataQuality),
      riskTypes: riskTypes.map(result => ({
        riskType: result.riskType,
        evaluationStatus: result.evaluationStatus,
        score: result.score,
        severity: result.severity,
        multiHitBonus: result.multiHitBonus,
        hitRuleIds: result.hitRuleIds,
        matchedRules: result.matchedRules.map(hit => ({
          ruleId: hit.ruleId,
          ruleVersion: hit.ruleVersion,
          ruleSetVersion: hit.ruleSetVersion,
          score: hit.score,
          severity: hit.severity,
          priority: hit.priority,
          proposalType: hit.proposalType,
        })),
        proposalRuleIds: result.proposals.map(proposal => proposal.ruleId),
        dataQuality: qualityFingerprint(result.dataQuality),
      })),
    }),
  )
  return {
    ruleSetVersion: input.evaluation.ruleSetVersion,
    scoreFormulaVersion: input.scoring.scoreFormulaVersion,
    configSnapshotId: input.configSnapshotId,
    evaluationVersion,
    window: input.window,
    entityScope: input.entityScope,
    inputMetricVersions: input.evaluation.inputMetricVersions,
    evaluationStatus,
    dataQuality: input.evaluation.dataQuality,
    riskTypes,
    matchedRules,
    proposals,
    computedAt: input.computedAt,
  }
}
