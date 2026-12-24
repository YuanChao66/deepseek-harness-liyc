import { describe, expect, it } from 'vitest'
import {
  RISK_CYCLE_STATUSES,
  RISK_CYCLE_TRANSITIONS,
  applyTransition,
  riskEventHistorySchema,
  type RiskCycleEvent,
  type RiskCycleStatus,
} from '../src/index.ts'

const HISTORY_BASE = {
  schemaVersion: '1.0',
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
  piiLevel: 'NONE',
  auditRef: 'audit-1',
  historyId: 'history-1',
  riskEventId: 'event-1',
  riskCycleId: 'cycle-1',
  fromStatus: null,
  toStatus: 'TRIGGERED',
  trigger: 'DETECTED_ABNORMAL',
  ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
  operator: 'SYSTEM',
  occurredAt: '2026-01-01T00:00:00Z',
}

describe('RiskEventHistory schema', () => {
  it('accepts a complete history record with nullable fromStatus', () => {
    expect(riskEventHistorySchema.parse(HISTORY_BASE)).toMatchObject({ historyId: 'history-1', fromStatus: null })
    expect(
      riskEventHistorySchema.parse({ ...HISTORY_BASE, fromStatus: 'TRIGGERED', toStatus: 'ONGOING', trigger: 'CONTINUED_HIT' }),
    ).toMatchObject({ fromStatus: 'TRIGGERED', toStatus: 'ONGOING' })
  })

  it('rejects missing required fields, unknown keys, and invalid enums', () => {
    const { auditRef: _auditRef, ...withoutAuditRef } = HISTORY_BASE
    expect(riskEventHistorySchema.safeParse(withoutAuditRef).success).toBe(false)
    expect(riskEventHistorySchema.safeParse({ ...HISTORY_BASE, extra: true }).success).toBe(false)
    expect(riskEventHistorySchema.safeParse({ ...HISTORY_BASE, toStatus: 'BOGUS' }).success).toBe(false)
    expect(riskEventHistorySchema.safeParse({ ...HISTORY_BASE, fromStatus: 'BOGUS' }).success).toBe(false)
    expect(riskEventHistorySchema.safeParse({ ...HISTORY_BASE, trigger: '' }).success).toBe(false)
    expect(riskEventHistorySchema.safeParse({ ...HISTORY_BASE, operator: '' }).success).toBe(false)
    expect(riskEventHistorySchema.safeParse({ ...HISTORY_BASE, occurredAt: 'not-a-date' }).success).toBe(false)
    expect(riskEventHistorySchema.safeParse({ ...HISTORY_BASE, ruleRefs: [{ ruleId: 'rule-1' }] }).success).toBe(false)
  })
})

const ALL_EVENTS: readonly RiskCycleEvent[] = [
  'MANUAL_CONFIRM_ABNORMAL',
  'MANUAL_CLOSE',
  'DETECTED_ABNORMAL',
  'CONTINUED_HIT',
  'RECOVERY_CONDITIONS_MET',
  'ABNORMAL_AGAIN',
  'MANUAL_REOPEN',
  'INSUFFICIENT_DATA',
  'MANUAL_MARK_UNKNOWN',
  'UNKNOWN_RESOLVE_TRIGGERED',
  'UNKNOWN_RESOLVE_ONGOING',
  'UNKNOWN_RESOLVE_RECOVERED',
  'DATA_QUALITY_RECOVERED_TRIGGERED',
  'DATA_QUALITY_RECOVERED_ONGOING',
  'DATA_QUALITY_RECOVERED_RECOVERED',
]

const LEGAL: Readonly<Record<RiskCycleStatus, Partial<Record<RiskCycleEvent, RiskCycleStatus>>>> = {
  PENDING: {
    MANUAL_CONFIRM_ABNORMAL: 'TRIGGERED',
    MANUAL_CLOSE: 'RECOVERED',
    INSUFFICIENT_DATA: 'UNKNOWN',
    MANUAL_MARK_UNKNOWN: 'UNKNOWN',
  },
  NORMAL: {
    DETECTED_ABNORMAL: 'TRIGGERED',
    MANUAL_CLOSE: 'RECOVERED',
    INSUFFICIENT_DATA: 'UNKNOWN',
    MANUAL_MARK_UNKNOWN: 'UNKNOWN',
  },
  TRIGGERED: {
    CONTINUED_HIT: 'ONGOING',
    RECOVERY_CONDITIONS_MET: 'RECOVERED',
    MANUAL_CLOSE: 'RECOVERED',
    INSUFFICIENT_DATA: 'UNKNOWN',
    MANUAL_MARK_UNKNOWN: 'UNKNOWN',
  },
  ONGOING: {
    RECOVERY_CONDITIONS_MET: 'RECOVERED',
    MANUAL_CLOSE: 'RECOVERED',
    INSUFFICIENT_DATA: 'UNKNOWN',
    MANUAL_MARK_UNKNOWN: 'UNKNOWN',
  },
  RECOVERED: {
    ABNORMAL_AGAIN: 'TRIGGERED',
    MANUAL_REOPEN: 'TRIGGERED',
  },
  UNKNOWN: {
    UNKNOWN_RESOLVE_TRIGGERED: 'TRIGGERED',
    UNKNOWN_RESOLVE_ONGOING: 'ONGOING',
    UNKNOWN_RESOLVE_RECOVERED: 'RECOVERED',
    DATA_QUALITY_RECOVERED_TRIGGERED: 'TRIGGERED',
    DATA_QUALITY_RECOVERED_ONGOING: 'ONGOING',
    DATA_QUALITY_RECOVERED_RECOVERED: 'RECOVERED',
  },
}

describe('RiskCycle transition table exhaustiveness (01 §5.5)', () => {
  it('accepts every listed transition and rejects every unlisted one', () => {
    for (const from of RISK_CYCLE_STATUSES) {
      for (const event of ALL_EVENTS) {
        const expected = LEGAL[from][event]
        const result = applyTransition(RISK_CYCLE_TRANSITIONS, from, event)
        if (expected === undefined) {
          expect(result, `${from} --${event}--> must be rejected`).toMatchObject({ ok: false, code: 'ILLEGAL_TRANSITION' })
        } else {
          expect(result, `${from} --${event}--> must be legal`).toMatchObject({ ok: true, to: expected })
        }
      }
    }
  })

  it('never auto-triggers PENDING and never mutates RECOVERED in place', () => {
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'PENDING', 'DETECTED_ABNORMAL').ok).toBe(false)
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'PENDING', 'CONTINUED_HIT').ok).toBe(false)
    for (const row of RISK_CYCLE_TRANSITIONS) {
      if (row.from !== 'RECOVERED') continue
      expect(row.createsNewCycle).toBe(true)
      expect(row.reopenSource).toBeDefined()
    }
  })

  it('sets closure and reopen sources only on the transitions that close or reopen a cycle', () => {
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'TRIGGERED', 'RECOVERY_CONDITIONS_MET')).toMatchObject({
      ok: true,
      row: { closureSource: 'AUTO_RECOVERY' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'ONGOING', 'RECOVERY_CONDITIONS_MET')).toMatchObject({
      ok: true,
      row: { closureSource: 'AUTO_RECOVERY' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'UNKNOWN', 'UNKNOWN_RESOLVE_RECOVERED')).toMatchObject({
      ok: true,
      row: { closureSource: 'UNKNOWN_RESOLVE' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'UNKNOWN', 'DATA_QUALITY_RECOVERED_RECOVERED')).toMatchObject({
      ok: true,
      row: { closureSource: 'AUTO_RECOVERY' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'PENDING', 'MANUAL_CLOSE')).toMatchObject({
      ok: true,
      row: { closureSource: 'MANUAL_CLOSE' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'RECOVERED', 'ABNORMAL_AGAIN')).toMatchObject({
      ok: true,
      row: { reopenSource: 'AUTO_DETECTION' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'RECOVERED', 'MANUAL_REOPEN')).toMatchObject({
      ok: true,
      row: { reopenSource: 'MANUAL_REOPEN' },
    })
    for (const row of RISK_CYCLE_TRANSITIONS) {
      if (row.event === 'UNKNOWN_RESOLVE_TRIGGERED' || row.event === 'UNKNOWN_RESOLVE_ONGOING') {
        expect(row.closureSource).toBeUndefined()
      }
    }
  })
})
