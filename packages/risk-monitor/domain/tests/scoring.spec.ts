import { describe, expect, it } from 'vitest'
import {
  DEFAULT_MULTI_HIT_BONUS,
  DEFAULT_SEVERITY_BANDS,
  computeScore,
  evaluateRuleOutcomes,
  resolveMultiHitBonus,
  scoreToSeverity,
  selectProposalRule,
  updateRecoveryStreak,
} from '../src/index.ts'

describe('rule outcome aggregation', () => {
  it('maps TRUE to HIT, then UNKNOWN to INSUFFICIENT_DATA, then NO_HIT', () => {
    expect(evaluateRuleOutcomes([])).toBe('NO_HIT')
    expect(evaluateRuleOutcomes(['FALSE', 'FALSE'])).toBe('NO_HIT')
    expect(evaluateRuleOutcomes(['FALSE', 'UNKNOWN'])).toBe('INSUFFICIENT_DATA')
    expect(evaluateRuleOutcomes(['UNKNOWN', 'FALSE', 'UNKNOWN'])).toBe('INSUFFICIENT_DATA')
    expect(evaluateRuleOutcomes(['FALSE', 'TRUE'])).toBe('HIT')
    expect(evaluateRuleOutcomes(['UNKNOWN', 'TRUE'])).toBe('HIT')
  })
})

describe('scoring', () => {
  it('computes max hit score plus multi-hit bonus capped at 100', () => {
    expect(computeScore([], 10)).toBeNull()
    expect(computeScore([40], 10)).toBe(40)
    expect(computeScore([40, 50, 30], 10)).toBe(70)
    expect(computeScore([95, 90], 10)).toBe(100)
    expect(computeScore([40, 50], 0)).toBe(50)
    expect(computeScore([40, 50], 20)).toBe(70)
  })

  it('rejects out-of-range scores and bonuses', () => {
    expect(() => computeScore([0], 10)).toThrow(RangeError)
    expect(() => computeScore([101], 10)).toThrow(RangeError)
    expect(() => computeScore([40.5], 10)).toThrow(RangeError)
    expect(() => computeScore([40, 50], 21)).toThrow(RangeError)
    expect(() => computeScore([40, 50], -1)).toThrow(RangeError)
    expect(() => computeScore([40, 50], 1.5)).toThrow(RangeError)
  })

  it('resolves per-risk-type bonuses with a default of 10 and 0-20 bounds', () => {
    expect(DEFAULT_MULTI_HIT_BONUS).toBe(10)
    expect(resolveMultiHitBonus({}, 'BR-001')).toBe(10)
    expect(resolveMultiHitBonus({ 'BR-001': 0, 'BR-002': 20 }, 'BR-001')).toBe(0)
    expect(resolveMultiHitBonus({ 'BR-001': 0, 'BR-002': 20 }, 'BR-002')).toBe(20)
    expect(() => resolveMultiHitBonus({ 'BR-001': 21 }, 'BR-001')).toThrow(RangeError)
    expect(() => resolveMultiHitBonus({ 'BR-001': -1 }, 'BR-001')).toThrow(RangeError)
    expect(() => resolveMultiHitBonus({ 'BR-001': 1.5 }, 'BR-001')).toThrow(RangeError)
  })

  it('maps scores to the default severity bands', () => {
    expect(DEFAULT_SEVERITY_BANDS.map(band => band.minScore)).toEqual([0, 20, 40, 60, 80])
    expect(scoreToSeverity(0, DEFAULT_SEVERITY_BANDS)).toBe('INFO')
    expect(scoreToSeverity(19, DEFAULT_SEVERITY_BANDS)).toBe('INFO')
    expect(scoreToSeverity(20, DEFAULT_SEVERITY_BANDS)).toBe('LOW')
    expect(scoreToSeverity(39, DEFAULT_SEVERITY_BANDS)).toBe('LOW')
    expect(scoreToSeverity(40, DEFAULT_SEVERITY_BANDS)).toBe('MEDIUM')
    expect(scoreToSeverity(59, DEFAULT_SEVERITY_BANDS)).toBe('MEDIUM')
    expect(scoreToSeverity(60, DEFAULT_SEVERITY_BANDS)).toBe('HIGH')
    expect(scoreToSeverity(79, DEFAULT_SEVERITY_BANDS)).toBe('HIGH')
    expect(scoreToSeverity(80, DEFAULT_SEVERITY_BANDS)).toBe('CRITICAL')
    expect(scoreToSeverity(100, DEFAULT_SEVERITY_BANDS)).toBe('CRITICAL')
  })

  it('maps scores with custom bands in ascending order', () => {
    expect(scoreToSeverity(50, [
      { minScore: 0, severity: 'LOW' },
      { minScore: 50, severity: 'HIGH' },
    ])).toBe('HIGH')
    expect(scoreToSeverity(10, [
      { minScore: 0, severity: 'LOW' },
      { minScore: 50, severity: 'HIGH' },
    ])).toBe('LOW')
  })
})

describe('Proposal rule selection', () => {
  it('selects the highest-priority hit rule with a proposal type', () => {
    const selected = selectProposalRule([
      { ruleId: 'r-1', priority: 10, proposalType: 'ESCALATE' },
      { ruleId: 'r-2', priority: 50, proposalType: 'ACCOUNT_REVIEW' },
      { ruleId: 'r-3', priority: 90, proposalType: null },
    ])
    expect(selected?.ruleId).toBe('r-2')
  })

  it('breaks priority ties by ascending ruleId and ignores null proposal types', () => {
    const selected = selectProposalRule([
      { ruleId: 'r-b', priority: 50, proposalType: 'ESCALATE' },
      { ruleId: 'r-a', priority: 50, proposalType: 'NOTIFY' },
      { ruleId: 'r-c', priority: 50, proposalType: null },
    ])
    expect(selected?.ruleId).toBe('r-a')
    expect(selectProposalRule([{ ruleId: 'r-1', priority: 10, proposalType: null }])).toBeNull()
    expect(selectProposalRule([])).toBeNull()
  })
})

describe('recovery streak', () => {
  it('increments only on NO_HIT with NORMAL data quality', () => {
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 0,
      requiredNoHitWindows: 2,
      evaluationStatus: 'NO_HIT',
      dataQualityStatus: 'NORMAL',
    })).toEqual({ consecutiveNoHitWindows: 1, recovered: false })
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 1,
      requiredNoHitWindows: 2,
      evaluationStatus: 'NO_HIT',
      dataQualityStatus: 'NORMAL',
    })).toEqual({ consecutiveNoHitWindows: 2, recovered: true })
  })

  it('resets on HIT and leaves the streak unchanged otherwise', () => {
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 1,
      requiredNoHitWindows: 2,
      evaluationStatus: 'HIT',
      dataQualityStatus: 'NORMAL',
    })).toEqual({ consecutiveNoHitWindows: 0, recovered: false })
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 1,
      requiredNoHitWindows: 2,
      evaluationStatus: 'NO_HIT',
      dataQualityStatus: 'STALE',
    })).toEqual({ consecutiveNoHitWindows: 1, recovered: false })
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 1,
      requiredNoHitWindows: 2,
      evaluationStatus: 'INSUFFICIENT_DATA',
      dataQualityStatus: 'NORMAL',
    })).toEqual({ consecutiveNoHitWindows: 1, recovered: false })
  })

  it('does not report recovery when a retained streak meets the threshold on a non-qualifying window', () => {
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 2,
      requiredNoHitWindows: 2,
      evaluationStatus: 'NO_HIT',
      dataQualityStatus: 'STALE',
    })).toEqual({ consecutiveNoHitWindows: 2, recovered: false })
    expect(updateRecoveryStreak({
      consecutiveNoHitWindows: 2,
      requiredNoHitWindows: 2,
      evaluationStatus: 'INSUFFICIENT_DATA',
      dataQualityStatus: 'NORMAL',
    })).toEqual({ consecutiveNoHitWindows: 2, recovered: false })
  })
})
