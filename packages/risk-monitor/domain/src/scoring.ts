import type { DataQualityStatus, EvaluationStatus, ProposalType, RiskType, Severity } from './enums.ts'

/** Three-valued rule result (03 §5.2). */
export type TriValue = 'TRUE' | 'FALSE' | 'UNKNOWN'

/** Default severity bands from 03 §5.3. */
export const DEFAULT_SEVERITY_BANDS: readonly { minScore: number; severity: Severity }[] = [
  { minScore: 0, severity: 'INFO' },
  { minScore: 20, severity: 'LOW' },
  { minScore: 40, severity: 'MEDIUM' },
  { minScore: 60, severity: 'HIGH' },
  { minScore: 80, severity: 'CRITICAL' },
]

/** Lowest valid multi-hit bonus (03 §5.3). */
export const MIN_MULTI_HIT_BONUS = 0

/** Highest valid multi-hit bonus (03 §5.3). */
export const MAX_MULTI_HIT_BONUS = 20

/** Default multi-hit bonus when a risk type has no configured override (03 §5.3). */
export const DEFAULT_MULTI_HIT_BONUS = 10

/**
 * Resolve the multi-hit bonus for one risk type. Unconfigured risk types use
 * the default; configured values must be integers in 0-20.
 * @param byRiskType - configured bonuses keyed by risk type.
 * @param riskType - risk type being scored.
 * @returns bonus per extra hit rule.
 */
export function resolveMultiHitBonus(
  byRiskType: Readonly<Partial<Record<RiskType, number>>>,
  riskType: RiskType,
): number {
  const configured = byRiskType[riskType]
  const bonus = configured ?? DEFAULT_MULTI_HIT_BONUS
  if (!Number.isInteger(bonus) || bonus < MIN_MULTI_HIT_BONUS || bonus > MAX_MULTI_HIT_BONUS) {
    throw /* plain-error: contract guard on caller-supplied scoring config; callers validate config first. */ new RangeError(`multiHitBonus for ${riskType} must be an integer between ${MIN_MULTI_HIT_BONUS} and ${MAX_MULTI_HIT_BONUS}`)
  }
  return bonus
}

/**
 * Combine per-rule three-valued outcomes into the evaluation status
 * (03 §5.2): HIT if any rule is TRUE; else INSUFFICIENT_DATA if any is
 * UNKNOWN; else NO_HIT.
 * @param outcomes - per-rule outcomes.
 * @returns evaluation status.
 */
export function evaluateRuleOutcomes(outcomes: readonly TriValue[]): EvaluationStatus {
  if (outcomes.some(outcome => outcome === 'TRUE')) return 'HIT'
  if (outcomes.some(outcome => outcome === 'UNKNOWN')) return 'INSUFFICIENT_DATA'
  return 'NO_HIT'
}

/**
 * Compute the risk score from hit-rule scores (03 §5.3):
 * `min(100, max(rule.score) + multiHitBonus * (n - 1))`. The same rule is
 * counted once per window/subject/riskType; callers deduplicate rule IDs.
 * @param hitRuleScores - scores of hit rules (1-100 each).
 * @param multiHitBonus - configured bonus per extra hit rule (0-20).
 * @returns integer score 1-100, or null when no rule hit.
 */
export function computeScore(hitRuleScores: readonly number[], multiHitBonus: number): number | null {
  if (hitRuleScores.length === 0) return null
  if (!Number.isInteger(multiHitBonus) || multiHitBonus < MIN_MULTI_HIT_BONUS || multiHitBonus > MAX_MULTI_HIT_BONUS) {
    throw /* plain-error: contract guard on caller-supplied scoring config; callers validate config first. */ new RangeError('multiHitBonus must be an integer between 0 and 20')
  }
  let max = 0
  for (const score of hitRuleScores) {
    if (!Number.isInteger(score) || score < 1 || score > 100) {
      throw /* plain-error: contract guard on caller-supplied rule scores; callers validate rules first. */ new RangeError('rule scores must be integers between 1 and 100')
    }
    if (score > max) max = score
  }
  return Math.min(100, max + multiHitBonus * (hitRuleScores.length - 1))
}

/**
 * Map a score to severity using configured bands; a score below every band's
 * minimum falls back to INFO.
 * @param score - risk score 1-100.
 * @param bands - configured severity bands.
 * @returns severity level.
 */
export function scoreToSeverity(
  score: number,
  bands: readonly { minScore: number; severity: Severity }[],
): Severity {
  const sorted = [...bands].sort((left, right) => right.minScore - left.minScore)
  for (const band of sorted) {
    if (score >= band.minScore) return band.severity
  }
  return 'INFO'
}

/** Candidate rule for proposal selection. */
export interface ProposalCandidateRule {
  ruleId: string
  priority: number
  proposalType: ProposalType | null
}

/**
 * Select the single Proposal rule among hit rules (03 §5.3): only rules with a
 * non-null proposalType qualify; highest priority wins; ties break by ruleId
 * ascending lexicographic order.
 * @param hitRules - hit rules with priorities and proposal types.
 * @returns the selected rule or null when none qualifies.
 */
export function selectProposalRule<T extends ProposalCandidateRule>(hitRules: readonly T[]): T | null {
  let selected: T | null = null
  for (const rule of hitRules) {
    if (rule.proposalType === null) continue
    if (
      !selected ||
      rule.priority > selected.priority ||
      (rule.priority === selected.priority && rule.ruleId < selected.ruleId)
    ) {
      selected = rule
    }
  }
  return selected
}

/**
 * Select one Proposal rule per distinct non-null proposalType among hit rules
 * (03 §5.3): each group applies `selectProposalRule` (highest priority, ties
 * broken by ascending ruleId). Rules with a null proposalType produce nothing.
 * @param hitRules - hit rules with priorities and proposal types.
 * @returns one rule per proposalType, ordered by proposalType then ruleId ascending.
 */
export function selectProposalRules<T extends ProposalCandidateRule>(hitRules: readonly T[]): T[] {
  const byProposalType = new Map<ProposalType, T[]>()
  for (const rule of hitRules) {
    if (rule.proposalType === null) continue
    const group = byProposalType.get(rule.proposalType)
    if (group === undefined) byProposalType.set(rule.proposalType, [rule])
    else group.push(rule)
  }
  const compareText = (left: string, right: string): number => (left < right ? -1 : left > right ? 1 : 0)
  const selected: T[] = []
  for (const proposalType of [...byProposalType.keys()].sort(compareText)) {
    const winner = selectProposalRule(byProposalType.get(proposalType) ?? [])
    if (winner !== null) selected.push(winner)
  }
  return selected.sort((left, right) => {
    const byType = compareText(left.proposalType ?? '', right.proposalType ?? '')
    return byType !== 0 ? byType : compareText(left.ruleId, right.ruleId)
  })
}

/** Input for updating the consecutive no-hit recovery streak. */
export interface RecoveryStreakInput {
  consecutiveNoHitWindows: number
  requiredNoHitWindows: number
  evaluationStatus: EvaluationStatus
  dataQualityStatus: DataQualityStatus
}

/** Result of updating the recovery streak. */
export interface RecoveryStreakResult {
  consecutiveNoHitWindows: number
  recovered: boolean
}

/**
 * Update the consecutive NO_HIT window count (01 FR-RISK-006): only a NO_HIT
 * window with NORMAL data quality increments the streak; a HIT resets it;
 * INSUFFICIENT_DATA or non-NORMAL quality leaves it unchanged. Recovery is
 * satisfied only when the current window is a qualifying NO_HIT window and
 * the streak reaches requiredNoHitWindows.
 * @param input - current streak and window evaluation.
 * @returns updated streak and whether this evaluation satisfies recovery.
 */
export function updateRecoveryStreak(input: RecoveryStreakInput): RecoveryStreakResult {
  if (!Number.isInteger(input.requiredNoHitWindows) || input.requiredNoHitWindows < 1) {
    throw /* plain-error: contract guard on caller-supplied recovery window count; callers validate config first. */ new RangeError('requiredNoHitWindows must be a positive integer')
  }
  if (!Number.isInteger(input.consecutiveNoHitWindows) || input.consecutiveNoHitWindows < 0) {
    throw /* plain-error: contract guard on caller-supplied recovery streak; persisted streaks are validated before use. */ new RangeError('consecutiveNoHitWindows must be a non-negative integer')
  }
  const required = input.requiredNoHitWindows
  const qualifying = input.evaluationStatus === 'NO_HIT' && input.dataQualityStatus === 'NORMAL'
  let next = input.consecutiveNoHitWindows
  if (qualifying) {
    next += 1
  } else if (input.evaluationStatus === 'HIT') {
    next = 0
  }
  return { consecutiveNoHitWindows: next, recovered: qualifying && next >= required }
}
