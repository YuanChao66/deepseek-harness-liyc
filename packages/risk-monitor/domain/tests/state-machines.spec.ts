import { describe, expect, it } from 'vitest'
import {
  ADMIN_OPERATIONS_BY_TARGET,
  DELIVERY_TRANSITIONS,
  EVENT_LIFECYCLE_TRANSITIONS,
  EVENT_TRANSITIONS,
  INSPECTION_CYCLE_TRANSITIONS,
  NEW_EVENT_TRANSITIONS,
  OUTBOX_TRANSITIONS,
  PROPOSAL_TRANSITIONS,
  RISK_CYCLE_TRANSITIONS,
  TASK_TRANSITIONS,
  allowedEvents,
  applyTransition,
  deriveAttackEventSeverity,
  deriveAttackEventStatus,
  taskStatusToCollectionStatus,
} from '../src/index.ts'

describe('RiskCycle state machine', () => {
  it('applies the frozen legal transitions', () => {
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'PENDING', 'MANUAL_CONFIRM_ABNORMAL')).toMatchObject({ ok: true, to: 'TRIGGERED' })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'PENDING', 'MANUAL_CLOSE')).toMatchObject({
      ok: true,
      to: 'RECOVERED',
      row: { closureSource: 'MANUAL_CLOSE' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'NORMAL', 'DETECTED_ABNORMAL')).toMatchObject({ ok: true, to: 'TRIGGERED' })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'TRIGGERED', 'CONTINUED_HIT')).toMatchObject({ ok: true, to: 'ONGOING' })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'TRIGGERED', 'RECOVERY_CONDITIONS_MET')).toMatchObject({
      ok: true,
      to: 'RECOVERED',
      row: { closureSource: 'AUTO_RECOVERY' },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'ONGOING', 'RECOVERY_CONDITIONS_MET')).toMatchObject({ ok: true, to: 'RECOVERED' })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'ONGOING', 'MANUAL_CLOSE')).toMatchObject({ ok: true, to: 'RECOVERED' })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'RECOVERED', 'ABNORMAL_AGAIN')).toMatchObject({
      ok: true,
      to: 'TRIGGERED',
      row: { reopenSource: 'AUTO_DETECTION', createsNewCycle: true },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'RECOVERED', 'MANUAL_REOPEN')).toMatchObject({
      ok: true,
      to: 'TRIGGERED',
      row: { reopenSource: 'MANUAL_REOPEN', createsNewCycle: true },
    })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'TRIGGERED', 'INSUFFICIENT_DATA')).toMatchObject({ ok: true, to: 'UNKNOWN' })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'NORMAL', 'MANUAL_MARK_UNKNOWN')).toMatchObject({ ok: true, to: 'UNKNOWN' })
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'UNKNOWN', 'UNKNOWN_RESOLVE_RECOVERED')).toMatchObject({
      ok: true,
      to: 'RECOVERED',
      row: { closureSource: 'UNKNOWN_RESOLVE' },
    })
  })

  it('rejects every unlisted transition with ILLEGAL_TRANSITION', () => {
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'RECOVERED', 'MANUAL_CLOSE').ok).toBe(false)
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'UNKNOWN', 'MANUAL_CLOSE').ok).toBe(false)
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'PENDING', 'DETECTED_ABNORMAL').ok).toBe(false)
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'NORMAL', 'MANUAL_REOPEN').ok).toBe(false)
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'UNKNOWN', 'INSUFFICIENT_DATA').ok).toBe(false)
    expect(applyTransition(RISK_CYCLE_TRANSITIONS, 'RECOVERED', 'CONTINUED_HIT').ok).toBe(false)
    const result = applyTransition(RISK_CYCLE_TRANSITIONS, 'RECOVERED', 'MANUAL_CLOSE')
    expect(result).toMatchObject({ ok: false, code: 'ILLEGAL_TRANSITION' })
    if (!result.ok) expect(result.message).toContain('RECOVERED')
  })

  it('lists allowed events per state', () => {
    expect(allowedEvents(RISK_CYCLE_TRANSITIONS, 'PENDING')).toEqual(
      expect.arrayContaining(['MANUAL_CONFIRM_ABNORMAL', 'MANUAL_CLOSE', 'INSUFFICIENT_DATA', 'MANUAL_MARK_UNKNOWN']),
    )
    expect(allowedEvents(RISK_CYCLE_TRANSITIONS, 'RECOVERED')).toEqual(['ABNORMAL_AGAIN', 'MANUAL_REOPEN'])
  })
})

describe('Proposal state machine', () => {
  it('applies legal transitions and rejects terminal states', () => {
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'GENERATED', 'SUBMIT')).toMatchObject({ ok: true, to: 'SUBMITTED' })
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'GENERATED', 'WITHDRAW')).toMatchObject({ ok: true, to: 'WITHDRAWN' })
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'GENERATED', 'APPEND_VERSION')).toMatchObject({ ok: true, to: 'SUPERSEDED' })
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'SUBMITTED', 'WITHDRAW')).toMatchObject({ ok: true, to: 'WITHDRAWN' })
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'SUBMITTED', 'EXPIRE')).toMatchObject({ ok: true, to: 'EXPIRED' })
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'SUBMITTED', 'APPEND_VERSION')).toMatchObject({ ok: true, to: 'SUPERSEDED' })
    for (const terminal of ['EXPIRED', 'WITHDRAWN', 'SUPERSEDED'] as const) {
      expect(applyTransition(PROPOSAL_TRANSITIONS, terminal, 'SUBMIT').ok).toBe(false)
      expect(applyTransition(PROPOSAL_TRANSITIONS, terminal, 'WITHDRAW').ok).toBe(false)
      expect(applyTransition(PROPOSAL_TRANSITIONS, terminal, 'APPEND_VERSION').ok).toBe(false)
    }
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'GENERATED', 'EXPIRE').ok).toBe(false)
    expect(applyTransition(PROPOSAL_TRANSITIONS, 'SUBMITTED', 'SUBMIT').ok).toBe(false)
  })
})

describe('InspectionCycle, Task, Event, Lifecycle, Delivery and Outbox state machines', () => {
  it('runs inspection cycles and tasks through legal transitions', () => {
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'PENDING', 'START')).toMatchObject({ ok: true, to: 'RUNNING' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'RUNNING', 'PARTIAL')).toMatchObject({ ok: true, to: 'PARTIAL' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'PENDING', 'MARK_MISSED')).toMatchObject({ ok: true, to: 'MISSED' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'UNKNOWN', 'RECOVER')).toMatchObject({ ok: true, to: 'RUNNING' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'UNKNOWN', 'FAIL')).toMatchObject({ ok: true, to: 'FAILED' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'PARTIAL', 'RETRY')).toMatchObject({ ok: true, to: 'RUNNING' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'FAILED', 'RETRY')).toMatchObject({ ok: true, to: 'RUNNING' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'MISSED', 'CATCHUP')).toMatchObject({ ok: true, to: 'RUNNING' })
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'SUCCEEDED', 'START').ok).toBe(false)
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'RUNNING', 'MARK_MISSED').ok).toBe(false)
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'UNKNOWN', 'SUCCEED').ok).toBe(false)
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'UNKNOWN', 'MARK_MISSED').ok).toBe(false)
    expect(applyTransition(INSPECTION_CYCLE_TRANSITIONS, 'PENDING', 'MARK_UNKNOWN').ok).toBe(false)

    expect(applyTransition(TASK_TRANSITIONS, 'QUEUED', 'START')).toMatchObject({ ok: true, to: 'RUNNING' })
    expect(applyTransition(TASK_TRANSITIONS, 'RUNNING', 'PARTIAL')).toMatchObject({ ok: true, to: 'PARTIAL' })
    expect(applyTransition(TASK_TRANSITIONS, 'RUNNING', 'CANCEL')).toMatchObject({ ok: true, to: 'CANCELLED' })
    expect(applyTransition(TASK_TRANSITIONS, 'UNKNOWN', 'RECOVER')).toMatchObject({ ok: true, to: 'SUCCEEDED' })
    expect(applyTransition(TASK_TRANSITIONS, 'QUEUED', 'CANCEL')).toMatchObject({ ok: true, to: 'CANCELLED' })
    expect(applyTransition(TASK_TRANSITIONS, 'SUCCEEDED', 'START').ok).toBe(false)
    expect(applyTransition(TASK_TRANSITIONS, 'QUEUED', 'SUCCEED').ok).toBe(false)
  })

  it('validates event status and lifecycle transitions', () => {
    expect(applyTransition(EVENT_TRANSITIONS, 'ACCEPTED', 'SUPERSEDE')).toMatchObject({ ok: true, to: 'SUPERSEDED' })
    expect(applyTransition(EVENT_TRANSITIONS, 'QUARANTINED', 'ACCEPT')).toMatchObject({ ok: true, to: 'ACCEPTED' })
    expect(applyTransition(EVENT_TRANSITIONS, 'QUARANTINED', 'REJECT')).toMatchObject({ ok: true, to: 'REJECTED' })
    expect(applyTransition(EVENT_TRANSITIONS, 'DUPLICATE', 'ACCEPT').ok).toBe(false)
    expect(applyTransition(EVENT_TRANSITIONS, 'REJECTED', 'ACCEPT').ok).toBe(false)
    expect(applyTransition(EVENT_TRANSITIONS, 'SUPERSEDED', 'SUPERSEDE').ok).toBe(false)
    expect(applyTransition(NEW_EVENT_TRANSITIONS, 'NEW', 'DEDUPLICATE')).toMatchObject({ ok: true, to: 'DUPLICATE' })
    expect(applyTransition(NEW_EVENT_TRANSITIONS, 'NEW', 'QUARANTINE')).toMatchObject({ ok: true, to: 'QUARANTINED' })

    expect(applyTransition(EVENT_LIFECYCLE_TRANSITIONS, 'RECEIVED', 'PARSED')).toMatchObject({ ok: true, to: 'PARSED' })
    expect(applyTransition(EVENT_LIFECYCLE_TRANSITIONS, 'DEDUPED', 'STORED')).toMatchObject({ ok: true, to: 'STORED' })
    expect(applyTransition(EVENT_LIFECYCLE_TRANSITIONS, 'RECEIVED', 'FAIL')).toMatchObject({ ok: true, to: 'FAILED' })
    expect(applyTransition(EVENT_LIFECYCLE_TRANSITIONS, 'FAILED', 'RETRY')).toMatchObject({ ok: true, to: 'RECEIVED' })
    expect(applyTransition(EVENT_LIFECYCLE_TRANSITIONS, 'STORED', 'PARSED').ok).toBe(false)
  })

  it('validates delivery and outbox transitions with UNKNOWN coordination', () => {
    expect(applyTransition(DELIVERY_TRANSITIONS, 'PENDING', 'BEGIN_SEND')).toMatchObject({ ok: true, to: 'SENDING' })
    expect(applyTransition(DELIVERY_TRANSITIONS, 'SENDING', 'SENT')).toMatchObject({ ok: true, to: 'SENT' })
    expect(applyTransition(DELIVERY_TRANSITIONS, 'SENDING', 'UNKNOWN')).toMatchObject({ ok: true, to: 'UNKNOWN' })
    expect(applyTransition(DELIVERY_TRANSITIONS, 'UNKNOWN', 'SENT')).toMatchObject({ ok: true, to: 'SENT' })
    expect(applyTransition(DELIVERY_TRANSITIONS, 'FAILED', 'RETRY')).toMatchObject({ ok: true, to: 'SENDING' })
    expect(applyTransition(DELIVERY_TRANSITIONS, 'FAILED', 'DEAD_LETTER')).toMatchObject({ ok: true, to: 'DEAD_LETTER' })
    expect(applyTransition(DELIVERY_TRANSITIONS, 'SENT', 'RETRY').ok).toBe(false)

    expect(applyTransition(OUTBOX_TRANSITIONS, 'PENDING', 'BEGIN_PROCESS')).toMatchObject({ ok: true, to: 'PROCESSING' })
    expect(applyTransition(OUTBOX_TRANSITIONS, 'PROCESSING', 'SENT')).toMatchObject({ ok: true, to: 'SENT' })
    expect(applyTransition(OUTBOX_TRANSITIONS, 'PROCESSING', 'UNKNOWN')).toMatchObject({ ok: true, to: 'UNKNOWN' })
    expect(applyTransition(OUTBOX_TRANSITIONS, 'FAILED', 'RETRY')).toMatchObject({ ok: true, to: 'PROCESSING' })
    expect(applyTransition(OUTBOX_TRANSITIONS, 'SENT', 'BEGIN_PROCESS').ok).toBe(false)
  })
})

describe('derived values', () => {
  it('maps terminal task statuses to collection statuses', () => {
    expect(taskStatusToCollectionStatus('SUCCEEDED')).toBe('SUCCEEDED')
    expect(taskStatusToCollectionStatus('PARTIAL')).toBe('PARTIAL')
    expect(taskStatusToCollectionStatus('FAILED')).toBe('FAILED')
    expect(taskStatusToCollectionStatus('CANCELLED')).toBe('CANCELLED')
    expect(taskStatusToCollectionStatus('TIMED_OUT')).toBe('TIMED_OUT')
    expect(taskStatusToCollectionStatus('UNKNOWN')).toBe('UNKNOWN')
    expect(taskStatusToCollectionStatus('QUEUED')).toBeNull()
    expect(taskStatusToCollectionStatus('RUNNING')).toBeNull()
  })

  it('derives AttackEvent status from linked RiskCycle statuses', () => {
    expect(deriveAttackEventStatus([])).toBe('UNKNOWN')
    expect(deriveAttackEventStatus([{ status: 'RECOVERED' }, { status: 'RECOVERED' }])).toBe('RESOLVED')
    expect(deriveAttackEventStatus([{ status: 'RECOVERED' }, { status: 'TRIGGERED' }])).toBe('ACTIVE')
    expect(deriveAttackEventStatus([{ status: 'UNKNOWN' }, { status: 'RECOVERED' }])).toBe('UNKNOWN')
    expect(deriveAttackEventStatus([{ status: 'UNKNOWN' }, { status: 'TRIGGERED' }])).toBe('ACTIVE')
    expect(deriveAttackEventStatus([{ status: 'RECOVERED', recoverySatisfied: false }])).toBe('UNKNOWN')
  })

  it('derives AttackEvent severity as the maximum linked RiskEvent severity', () => {
    expect(deriveAttackEventSeverity([])).toBeNull()
    expect(deriveAttackEventSeverity([null, undefined])).toBeNull()
    expect(deriveAttackEventSeverity(['LOW', 'CRITICAL', 'MEDIUM'])).toBe('CRITICAL')
    expect(deriveAttackEventSeverity(['INFO', 'LOW'])).toBe('LOW')
  })

  it('maps admin operations to targets', () => {
    expect(ADMIN_OPERATIONS_BY_TARGET.RISK_CYCLE).toContain('RISK_CYCLE_CLOSE')
    expect(ADMIN_OPERATIONS_BY_TARGET.RISK_EVENT).toContain('RISK_CYCLE_REOPEN')
    expect(ADMIN_OPERATIONS_BY_TARGET.PROPOSAL).toContain('PROPOSAL_REVIEW_RECORD')
    expect(ADMIN_OPERATIONS_BY_TARGET.BUSINESS_CONFIG).toContain('CONFIG_ROLLBACK')
  })
})
