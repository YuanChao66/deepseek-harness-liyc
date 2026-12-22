import type {
  AdminOperationType,
  AttackEventStatus,
  CollectionStatus,
  EventStatus,
  InspectionCycleStatus,
  ProposalStatus,
  RiskCycleStatus,
  Severity,
  TaskStatus,
} from './enums.ts'
import { assertNever } from '@deepseek-ai/dsh-util-values'

/** A single legal transition row. */
export interface TransitionRow<State extends string, Event extends string> {
  from: State | '*'
  event: Event
  to: State
  closureSource?: 'AUTO_RECOVERY' | 'MANUAL_CLOSE' | 'UNKNOWN_RESOLVE'
  reopenSource?: 'MANUAL_REOPEN' | 'AUTO_DETECTION'
  createsNewCycle?: boolean
}

/** Result of a state-machine transition attempt. */
export type TransitionResult<State extends string> =
  | { ok: true; to: State; row: TransitionRow<State, string> }
  | { ok: false; code: 'ILLEGAL_TRANSITION'; message: string }

/**
 * Apply a legal transition. Unlisted transitions are rejected with
 * ILLEGAL_TRANSITION; `*` rows match any state.
 * @param table - frozen transition table.
 * @param from - current state.
 * @param event - requested event.
 * @returns the resulting state or a structured rejection.
 */
export function applyTransition<State extends string, Event extends string>(
  table: readonly TransitionRow<State, Event>[],
  from: State,
  event: Event,
): TransitionResult<State> {
  const row = table.find(candidate => (candidate.from === from || candidate.from === '*') && candidate.event === event)
  if (!row) {
    return { ok: false, code: 'ILLEGAL_TRANSITION', message: `Transition ${from} --${event}--> is not allowed` }
  }
  return { ok: true, to: row.to, row }
}

/**
 * List every legal transition from a state, for schema/UI hints.
 * @param table - frozen transition table.
 * @param from - current state.
 * @returns legal event names.
 */
export function allowedEvents<State extends string, Event extends string>(
  table: readonly TransitionRow<State, Event>[],
  from: State,
): Event[] {
  return table.filter(row => row.from === from || row.from === '*').map(row => row.event)
}

/** Risk-cycle events derived from 01 §5.5 and 03 §4.8. */
export type RiskCycleEvent =
  | 'MANUAL_CONFIRM_ABNORMAL'
  | 'MANUAL_CLOSE'
  | 'DETECTED_ABNORMAL'
  | 'CONTINUED_HIT'
  | 'RECOVERY_CONDITIONS_MET'
  | 'ABNORMAL_AGAIN'
  | 'MANUAL_REOPEN'
  | 'INSUFFICIENT_DATA'
  | 'MANUAL_MARK_UNKNOWN'
  | 'UNKNOWN_RESOLVE_TRIGGERED'
  | 'UNKNOWN_RESOLVE_ONGOING'
  | 'UNKNOWN_RESOLVE_RECOVERED'
  | 'DATA_QUALITY_RECOVERED_TRIGGERED'
  | 'DATA_QUALITY_RECOVERED_ONGOING'
  | 'DATA_QUALITY_RECOVERED_RECOVERED'

/**
 * Risk-cycle transition table frozen by 01 §5.5. Recovery transitions require
 * consecutive NO_HIT windows with NORMAL data quality; manual close keeps the
 * RiskEvent, Evidence, and Proposals. Reopening never mutates the old cycle: it
 * creates a new TRIGGERED cycle with `previousCycleId` set.
 */
export const RISK_CYCLE_TRANSITIONS: readonly TransitionRow<RiskCycleStatus, RiskCycleEvent>[] = [
  { from: 'PENDING', event: 'MANUAL_CONFIRM_ABNORMAL', to: 'TRIGGERED' },
  { from: 'PENDING', event: 'MANUAL_CLOSE', to: 'RECOVERED', closureSource: 'MANUAL_CLOSE' },
  { from: 'NORMAL', event: 'DETECTED_ABNORMAL', to: 'TRIGGERED' },
  { from: 'NORMAL', event: 'MANUAL_CLOSE', to: 'RECOVERED', closureSource: 'MANUAL_CLOSE' },
  { from: 'TRIGGERED', event: 'CONTINUED_HIT', to: 'ONGOING' },
  { from: 'TRIGGERED', event: 'RECOVERY_CONDITIONS_MET', to: 'RECOVERED', closureSource: 'AUTO_RECOVERY' },
  { from: 'ONGOING', event: 'RECOVERY_CONDITIONS_MET', to: 'RECOVERED', closureSource: 'AUTO_RECOVERY' },
  { from: 'TRIGGERED', event: 'MANUAL_CLOSE', to: 'RECOVERED', closureSource: 'MANUAL_CLOSE' },
  { from: 'ONGOING', event: 'MANUAL_CLOSE', to: 'RECOVERED', closureSource: 'MANUAL_CLOSE' },
  { from: 'RECOVERED', event: 'ABNORMAL_AGAIN', to: 'TRIGGERED', reopenSource: 'AUTO_DETECTION', createsNewCycle: true },
  { from: 'RECOVERED', event: 'MANUAL_REOPEN', to: 'TRIGGERED', reopenSource: 'MANUAL_REOPEN', createsNewCycle: true },
  { from: 'PENDING', event: 'INSUFFICIENT_DATA', to: 'UNKNOWN' },
  { from: 'NORMAL', event: 'INSUFFICIENT_DATA', to: 'UNKNOWN' },
  { from: 'TRIGGERED', event: 'INSUFFICIENT_DATA', to: 'UNKNOWN' },
  { from: 'ONGOING', event: 'INSUFFICIENT_DATA', to: 'UNKNOWN' },
  { from: 'PENDING', event: 'MANUAL_MARK_UNKNOWN', to: 'UNKNOWN' },
  { from: 'NORMAL', event: 'MANUAL_MARK_UNKNOWN', to: 'UNKNOWN' },
  { from: 'TRIGGERED', event: 'MANUAL_MARK_UNKNOWN', to: 'UNKNOWN' },
  { from: 'ONGOING', event: 'MANUAL_MARK_UNKNOWN', to: 'UNKNOWN' },
  { from: 'UNKNOWN', event: 'UNKNOWN_RESOLVE_TRIGGERED', to: 'TRIGGERED', closureSource: 'UNKNOWN_RESOLVE' },
  { from: 'UNKNOWN', event: 'UNKNOWN_RESOLVE_ONGOING', to: 'ONGOING', closureSource: 'UNKNOWN_RESOLVE' },
  { from: 'UNKNOWN', event: 'UNKNOWN_RESOLVE_RECOVERED', to: 'RECOVERED', closureSource: 'UNKNOWN_RESOLVE' },
  { from: 'UNKNOWN', event: 'DATA_QUALITY_RECOVERED_TRIGGERED', to: 'TRIGGERED' },
  { from: 'UNKNOWN', event: 'DATA_QUALITY_RECOVERED_ONGOING', to: 'ONGOING' },
  { from: 'UNKNOWN', event: 'DATA_QUALITY_RECOVERED_RECOVERED', to: 'RECOVERED', closureSource: 'AUTO_RECOVERY' },
]

/** Proposal events from 01 §5.7. */
export type ProposalEvent = 'SUBMIT' | 'WITHDRAW' | 'APPEND_VERSION' | 'EXPIRE'

/** Proposal transition table frozen by 01 §5.7. */
export const PROPOSAL_TRANSITIONS: readonly TransitionRow<ProposalStatus, ProposalEvent>[] = [
  { from: 'GENERATED', event: 'SUBMIT', to: 'SUBMITTED' },
  { from: 'GENERATED', event: 'WITHDRAW', to: 'WITHDRAWN' },
  { from: 'GENERATED', event: 'APPEND_VERSION', to: 'SUPERSEDED' },
  { from: 'SUBMITTED', event: 'WITHDRAW', to: 'WITHDRAWN' },
  { from: 'SUBMITTED', event: 'APPEND_VERSION', to: 'SUPERSEDED' },
  { from: 'SUBMITTED', event: 'EXPIRE', to: 'EXPIRED' },
]

/** Inspection-cycle events derived from 01 §5.1.1. */
export type InspectionCycleEvent =
  | 'START'
  | 'SUCCEED'
  | 'PARTIAL'
  | 'FAIL'
  | 'CANCEL'
  | 'MARK_MISSED'
  | 'MARK_UNKNOWN'
  | 'RECOVER'
  | 'RETRY'
  | 'CATCHUP'

/** Inspection-cycle transition table frozen by 01 §5.1.1. */
export const INSPECTION_CYCLE_TRANSITIONS: readonly TransitionRow<InspectionCycleStatus, InspectionCycleEvent>[] = [
  { from: 'PENDING', event: 'START', to: 'RUNNING' },
  { from: 'PENDING', event: 'MARK_MISSED', to: 'MISSED' },
  { from: 'PENDING', event: 'CANCEL', to: 'CANCELLED' },
  { from: 'RUNNING', event: 'SUCCEED', to: 'SUCCEEDED' },
  { from: 'RUNNING', event: 'PARTIAL', to: 'PARTIAL' },
  { from: 'RUNNING', event: 'FAIL', to: 'FAILED' },
  { from: 'RUNNING', event: 'MARK_UNKNOWN', to: 'UNKNOWN' },
  { from: 'RUNNING', event: 'CANCEL', to: 'CANCELLED' },
  { from: 'UNKNOWN', event: 'RECOVER', to: 'RUNNING' },
  { from: 'UNKNOWN', event: 'FAIL', to: 'FAILED' },
  { from: 'UNKNOWN', event: 'PARTIAL', to: 'PARTIAL' },
  { from: 'UNKNOWN', event: 'CANCEL', to: 'CANCELLED' },
  { from: 'PARTIAL', event: 'RETRY', to: 'RUNNING' },
  { from: 'FAILED', event: 'RETRY', to: 'RUNNING' },
  { from: 'MISSED', event: 'CATCHUP', to: 'RUNNING' },
]

/** Task events. */
export type TaskEvent = 'START' | 'SUCCEED' | 'PARTIAL' | 'FAIL' | 'CANCEL' | 'TIMEOUT' | 'MARK_UNKNOWN' | 'RECOVER'

/** Task transition table (QUEUED/RUNNING/terminal/UNKNOWN). */
export const TASK_TRANSITIONS: readonly TransitionRow<TaskStatus, TaskEvent>[] = [
  { from: 'QUEUED', event: 'START', to: 'RUNNING' },
  { from: 'QUEUED', event: 'CANCEL', to: 'CANCELLED' },
  { from: 'QUEUED', event: 'MARK_UNKNOWN', to: 'UNKNOWN' },
  { from: 'RUNNING', event: 'SUCCEED', to: 'SUCCEEDED' },
  { from: 'RUNNING', event: 'PARTIAL', to: 'PARTIAL' },
  { from: 'RUNNING', event: 'FAIL', to: 'FAILED' },
  { from: 'RUNNING', event: 'CANCEL', to: 'CANCELLED' },
  { from: 'RUNNING', event: 'TIMEOUT', to: 'TIMED_OUT' },
  { from: 'RUNNING', event: 'MARK_UNKNOWN', to: 'UNKNOWN' },
  { from: 'UNKNOWN', event: 'RECOVER', to: 'SUCCEEDED' },
  { from: 'UNKNOWN', event: 'PARTIAL', to: 'PARTIAL' },
  { from: 'UNKNOWN', event: 'FAIL', to: 'FAILED' },
  { from: 'UNKNOWN', event: 'CANCEL', to: 'CANCELLED' },
  { from: 'UNKNOWN', event: 'TIMEOUT', to: 'TIMED_OUT' },
]

/** Event-status events from 03 §4.2. */
export type EventTransitionEvent = 'ACCEPT' | 'DEDUPLICATE' | 'REJECT' | 'QUARANTINE' | 'SUPERSEDE'

/** Event-status transition table frozen by 03 §4.2. */
export const EVENT_TRANSITIONS: readonly TransitionRow<EventStatus, EventTransitionEvent>[] = [
  { from: 'ACCEPTED', event: 'SUPERSEDE', to: 'SUPERSEDED' },
  { from: 'QUARANTINED', event: 'ACCEPT', to: 'ACCEPTED' },
  { from: 'QUARANTINED', event: 'REJECT', to: 'REJECTED' },
]

/** Row of the initial-event transition table. */
export interface NewEventTransitionRow {
  from: 'NEW'
  event: EventTransitionEvent
  to: EventStatus
}

/** Initial event statuses produced for a new event; only a new event may use this table. */
export const NEW_EVENT_TRANSITIONS: readonly NewEventTransitionRow[] = [
  { from: 'NEW', event: 'ACCEPT', to: 'ACCEPTED' },
  { from: 'NEW', event: 'DEDUPLICATE', to: 'DUPLICATE' },
  { from: 'NEW', event: 'REJECT', to: 'REJECTED' },
  { from: 'NEW', event: 'QUARANTINE', to: 'QUARANTINED' },
]

/** Event-lifecycle events. */
export type EventLifecycleEvent = 'PARSED' | 'VALIDATED' | 'NORMALIZED' | 'DEDUPED' | 'STORED' | 'DROP' | 'FAIL' | 'RETRY'

/** Event-lifecycle transition table from 03 §4.2. */
export const EVENT_LIFECYCLE_TRANSITIONS: readonly TransitionRow<
  'RECEIVED' | 'PARSED' | 'VALIDATED' | 'NORMALIZED' | 'DEDUPED' | 'STORED' | 'DROPPED' | 'FAILED',
  EventLifecycleEvent
>[] = [
  { from: 'RECEIVED', event: 'PARSED', to: 'PARSED' },
  { from: 'PARSED', event: 'VALIDATED', to: 'VALIDATED' },
  { from: 'VALIDATED', event: 'NORMALIZED', to: 'NORMALIZED' },
  { from: 'NORMALIZED', event: 'DEDUPED', to: 'DEDUPED' },
  { from: 'DEDUPED', event: 'STORED', to: 'STORED' },
  { from: 'RECEIVED', event: 'FAIL', to: 'FAILED' },
  { from: 'PARSED', event: 'FAIL', to: 'FAILED' },
  { from: 'VALIDATED', event: 'FAIL', to: 'FAILED' },
  { from: 'NORMALIZED', event: 'FAIL', to: 'FAILED' },
  { from: 'DEDUPED', event: 'FAIL', to: 'FAILED' },
  { from: 'RECEIVED', event: 'DROP', to: 'DROPPED' },
  { from: 'PARSED', event: 'DROP', to: 'DROPPED' },
  { from: 'VALIDATED', event: 'DROP', to: 'DROPPED' },
  { from: 'NORMALIZED', event: 'DROP', to: 'DROPPED' },
  { from: 'DEDUPED', event: 'DROP', to: 'DROPPED' },
  { from: 'FAILED', event: 'RETRY', to: 'RECEIVED' },
  { from: 'FAILED', event: 'DROP', to: 'DROPPED' },
]

/** Delivery events. */
export type DeliveryEvent = 'BEGIN_SEND' | 'SENT' | 'FAILED' | 'UNKNOWN' | 'RETRY' | 'DEAD_LETTER'

/** Delivery transition table (PENDING/SENDING/SENT/FAILED/UNKNOWN/DEAD_LETTER). */
export const DELIVERY_TRANSITIONS: readonly TransitionRow<
  'PENDING' | 'SENDING' | 'SENT' | 'FAILED' | 'UNKNOWN' | 'DEAD_LETTER',
  DeliveryEvent
>[] = [
  { from: 'PENDING', event: 'BEGIN_SEND', to: 'SENDING' },
  { from: 'PENDING', event: 'FAILED', to: 'FAILED' },
  { from: 'SENDING', event: 'SENT', to: 'SENT' },
  { from: 'SENDING', event: 'FAILED', to: 'FAILED' },
  { from: 'SENDING', event: 'UNKNOWN', to: 'UNKNOWN' },
  { from: 'FAILED', event: 'RETRY', to: 'SENDING' },
  { from: 'FAILED', event: 'DEAD_LETTER', to: 'DEAD_LETTER' },
  { from: 'FAILED', event: 'UNKNOWN', to: 'UNKNOWN' },
  { from: 'UNKNOWN', event: 'SENT', to: 'SENT' },
  { from: 'UNKNOWN', event: 'FAILED', to: 'FAILED' },
  { from: 'UNKNOWN', event: 'DEAD_LETTER', to: 'DEAD_LETTER' },
]

/** Outbox events. */
export type OutboxEvent = 'BEGIN_PROCESS' | 'SENT' | 'FAILED' | 'UNKNOWN' | 'RETRY'

/** Outbox transition table (PENDING/PROCESSING/SENT/FAILED/UNKNOWN). */
export const OUTBOX_TRANSITIONS: readonly TransitionRow<'PENDING' | 'PROCESSING' | 'SENT' | 'FAILED' | 'UNKNOWN', OutboxEvent>[] = [
  { from: 'PENDING', event: 'BEGIN_PROCESS', to: 'PROCESSING' },
  { from: 'PENDING', event: 'FAILED', to: 'FAILED' },
  { from: 'PROCESSING', event: 'SENT', to: 'SENT' },
  { from: 'PROCESSING', event: 'FAILED', to: 'FAILED' },
  { from: 'PROCESSING', event: 'UNKNOWN', to: 'UNKNOWN' },
  { from: 'FAILED', event: 'RETRY', to: 'PROCESSING' },
  { from: 'FAILED', event: 'UNKNOWN', to: 'UNKNOWN' },
  { from: 'UNKNOWN', event: 'SENT', to: 'SENT' },
  { from: 'UNKNOWN', event: 'FAILED', to: 'FAILED' },
]

/** Admin operations that target each object kind, for admin-channel routing. */
export const ADMIN_OPERATIONS_BY_TARGET = {
  PROPOSAL: ['PROPOSAL_REVIEW_RECORD'],
  RISK_CYCLE: ['RISK_CYCLE_CLOSE', 'UNKNOWN_RESOLVE'],
  RISK_EVENT: ['RISK_CYCLE_REOPEN', 'RISK_CYCLE_OBSERVE_START'],
  SCHEDULE: ['CYCLE_CATCHUP'],
  TASK: ['TASK_CANCEL'],
  BUSINESS_CONFIG: ['CONFIG_RELOAD', 'CONFIG_ROLLBACK'],
} as const satisfies Record<string, readonly AdminOperationType[]>

/**
 * Map a terminal task status to its collection status; QUEUED and RUNNING are
 * undecided and return null (01 §5.2).
 * @param status - task status.
 * @returns collection status or null while undecided.
 */
export function taskStatusToCollectionStatus(status: TaskStatus): CollectionStatus | null {
  switch (status) {
    case 'SUCCEEDED':
      return 'SUCCEEDED'
    case 'PARTIAL':
      return 'PARTIAL'
    case 'FAILED':
      return 'FAILED'
    case 'CANCELLED':
      return 'CANCELLED'
    case 'TIMED_OUT':
      return 'TIMED_OUT'
    case 'UNKNOWN':
      return 'UNKNOWN'
    case 'QUEUED':
    case 'RUNNING':
      return null
    default:
      return assertNever(status)
  }
}

/**
 * Derive the AttackEvent status from its linked risk cycles (01 §5.5). Any
 * active linked cycle (PENDING, NORMAL, TRIGGERED, ONGOING) makes it ACTIVE;
 * all linked cycles RECOVERED with satisfied recovery makes it RESOLVED; no
 * links or mixed/incomplete states yield UNKNOWN.
 * @param cycles - linked cycles with their statuses.
 * @returns derived attack-event status.
 */
export function deriveAttackEventStatus(
  cycles: readonly { status: RiskCycleStatus; recoverySatisfied?: boolean }[],
): AttackEventStatus {
  if (cycles.length === 0) return 'UNKNOWN'
  const active = new Set<RiskCycleStatus>(['PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING'])
  if (cycles.some(cycle => active.has(cycle.status))) return 'ACTIVE'
  if (cycles.every(cycle => cycle.status === 'RECOVERED' && cycle.recoverySatisfied !== false)) return 'RESOLVED'
  return 'UNKNOWN'
}

/**
 * Derive AttackEvent severity as the maximum linked RiskEvent severity.
 * @param severities - linked risk-event severities.
 * @returns highest severity or null when none is known.
 */
export function deriveAttackEventSeverity(severities: readonly (Severity | null | undefined)[]): Severity | null {
  const order: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
  let highest: Severity | null = null
  for (const severity of severities) {
    if (!severity) continue
    if (!highest || order.indexOf(severity) > order.indexOf(highest)) highest = severity
  }
  return highest
}
