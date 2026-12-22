import { describe, expect, it } from 'vitest'
import {
  DEFAULT_SEVERITY_BANDS,
  computeScore,
  evaluateRuleOutcomes,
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
    expect(computeScore([])).toBeNull()
    expect(computeScore([40])).toBe(40)
    expect(computeScore([40, 50, 30])).toBe(70)
    expect(computeScore([95, 90])).toBe(100)
    expect(computeScore([40, 50], 0)).toBe(50)
    expect(computeScore([40, 50], 20)).toBe(70)
  })

  it('rejects out-of-range scores and bonuses', () => {
    expect(() => computeScore([0])).toThrow(RangeError)
    expect(() => computeScore([101])).toThrow(RangeError)
    expect(() => computeScore([40.5])).toThrow(RangeError)
    expect(() => computeScore([40, 50], 21)).toThrow(RangeError)
    expect(() => computeScore([40, 50], -1)).toThrow(RangeError)
    expect(() => computeScore([40, 50], 1.5)).toThrow(RangeError)
  })

  it('maps scores to the default severity bands', () => {
    expect(DEFAULT_SEVERITY_BANDS.map(band => band.minScore)).toEqual([0, 20, 40, 60, 80])
    expect(scoreToSeverity(0)).toBe('INFO')
    expect(scoreToSeverity(19)).toBe('INFO')
    expect(scoreToSeverity(20)).toBe('LOW')
    expect(scoreToSeverity(39)).toBe('LOW')
    expect(scoreToSeverity(40)).toBe('MEDIUM')
    expect(scoreToSeverity(59)).toBe('MEDIUM')
    expect(scoreToSeverity(60)).toBe('HIGH')
    expect(scoreToSeverity(79)).toBe('HIGH')
    expect(scoreToSeverity(80)).toBe('CRITICAL')
    expect(scoreToSeverity(100)).toBe('CRITICAL')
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
})
