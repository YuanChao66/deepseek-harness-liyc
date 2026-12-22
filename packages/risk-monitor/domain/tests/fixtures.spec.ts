import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import type { DataQualityStatus, EvaluationStatus, RuleAst } from '../src/index.ts'
import {
  DEFAULT_SEVERITY_BANDS,
  DELIVERY_TRANSITIONS,
  EVENT_LIFECYCLE_TRANSITIONS,
  EVENT_TRANSITIONS,
  INSPECTION_CYCLE_TRANSITIONS,
  OUTBOX_TRANSITIONS,
  PROPOSAL_TRANSITIONS,
  RISK_CYCLE_TRANSITIONS,
  TASK_TRANSITIONS,
  applyTransition,
  configSnapshotSchema,
  computeScore,
  evaluateRuleAst,
  evaluateRuleOutcomes,
  scoreToSeverity,
  selectProposalRule,
  updateRecoveryStreak,
  type MetricObservation,
  type ProposalCandidateRule,
  type TransitionRow,
} from '../src/index.ts'

const fixturesDir = fileURLToPath(new URL('../../contracts/fixtures/', import.meta.url))

interface Fixture {
  kind: string
  description: string
  ast?: RuleAst
  metrics?: Record<string, MetricObservation>
  expectedTri?: string
  expectedEvaluation?: EvaluationStatus
  hitRules?: (ProposalCandidateRule & { score: number })[]
  multiHitBonus?: number
  expectedRuleId?: string
  expectedScore?: number
  expectedSeverity?: string
  requiredNoHitWindows?: number
  steps?: { evaluationStatus: EvaluationStatus; dataQualityStatus: DataQualityStatus }[]
  expectedStreak?: number
  expectedRecovered?: boolean
  resetStep?: { evaluationStatus: EvaluationStatus; dataQualityStatus: DataQualityStatus }
  expectedResetStreak?: number
  table?: string
  cases?: { from: string; event: string; valid: boolean; to?: string }[]
}

function fixture(name: string): Fixture {
  return JSON.parse(readFileSync(join(fixturesDir, `${name}.json`), 'utf8')) as Fixture
}

const TRANSITION_TABLES: Record<string, readonly TransitionRow<string, string>[]> = {
  RISK_CYCLE: RISK_CYCLE_TRANSITIONS,
  PROPOSAL: PROPOSAL_TRANSITIONS,
  INSPECTION_CYCLE: INSPECTION_CYCLE_TRANSITIONS,
  TASK: TASK_TRANSITIONS,
  EVENT: EVENT_TRANSITIONS,
  EVENT_LIFECYCLE: EVENT_LIFECYCLE_TRANSITIONS,
  DELIVERY: DELIVERY_TRANSITIONS,
  OUTBOX: OUTBOX_TRANSITIONS,
}

describe('risk-monitor domain fixtures', () => {
  it('evaluates a missing metric to UNKNOWN and INSUFFICIENT_DATA', () => {
    const data = fixture('rule-unknown')
    const metrics = data.metrics ?? {}
    const tri = evaluateRuleAst(data.ast as RuleAst, {
      getMetric: key => metrics[key],
    })
    expect(tri).toBe(data.expectedTri)
    expect(evaluateRuleOutcomes([tri])).toBe(data.expectedEvaluation)
  })

  it('selects one proposal by priority, then ruleId, and computes score and severity', () => {
    const data = fixture('proposal-single')
    const selected = selectProposalRule(data.hitRules ?? [])
    expect(selected?.ruleId).toBe(data.expectedRuleId)
    const scores = (data.hitRules ?? []).map(rule => rule.score)
    const score = computeScore(scores, data.multiHitBonus ?? 10)
    expect(score).toBe(data.expectedScore)
    expect(scoreToSeverity(score ?? 0, DEFAULT_SEVERITY_BANDS)).toBe(data.expectedSeverity)
  })

  it('counts consecutive NO_HIT NORMAL windows and resets on HIT', () => {
    const data = fixture('recovery')
    const requiredNoHitWindows = data.requiredNoHitWindows ?? 2
    let consecutiveNoHitWindows = 0
    let recovered = false
    for (const step of data.steps ?? []) {
      const result = updateRecoveryStreak({ consecutiveNoHitWindows, requiredNoHitWindows, ...step })
      consecutiveNoHitWindows = result.consecutiveNoHitWindows
      recovered = result.recovered
    }
    expect(consecutiveNoHitWindows).toBe(data.expectedStreak)
    expect(recovered).toBe(data.expectedRecovered)
    const reset = updateRecoveryStreak({
      consecutiveNoHitWindows,
      requiredNoHitWindows,
      ...(data.resetStep as { evaluationStatus: EvaluationStatus; dataQualityStatus: DataQualityStatus }),
    })
    expect(reset.consecutiveNoHitWindows).toBe(data.expectedResetStreak)
    expect(reset.recovered).toBe(false)
  })

  it('applies the notification retry transition fixture', () => {
    const data = fixture('notification-retry')
    const table = TRANSITION_TABLES[data.table ?? '']
    expect(table).toBeDefined()
    for (const entry of data.cases ?? []) {
      const result = applyTransition(table ?? [], entry.from, entry.event)
      expect(result.ok, `${entry.from} --${entry.event}-->`).toBe(entry.valid)
      if (entry.valid && result.ok) {
        expect(result.to).toBe(entry.to)
      }
    }
  })

  it('rejects non-POSIX credential reference names in configuration snapshots', () => {
    const timestamp = '2026-01-01T00:00:00.000Z'
    const snapshot = {
      schemaVersion: '1.0',
      createdAt: timestamp,
      updatedAt: timestamp,
      piiLevel: 'NONE',
      auditRef: 'audit-1',
      configSnapshotId: 'config-1',
      version: 1,
      dshConfigHash: 'a'.repeat(64),
      businessConfigHash: 'b'.repeat(64),
      scheduleSnapshotHash: 'c'.repeat(64),
      credentialRefs: ['RISK_MONITOR_MYSQL_RO'],
      loadedAt: timestamp,
      effectiveAt: timestamp,
      validatedAt: timestamp,
      status: 'ACTIVE',
      validationErrors: [],
    }
    expect(configSnapshotSchema.safeParse(snapshot).success).toBe(true)
    for (const credentialRef of ['credential-ref/mysql-ro', 'plaintext-secret', 'sk-live-test', '']) {
      expect(configSnapshotSchema.safeParse({ ...snapshot, credentialRefs: [credentialRef] }).success).toBe(false)
    }
  })
})
