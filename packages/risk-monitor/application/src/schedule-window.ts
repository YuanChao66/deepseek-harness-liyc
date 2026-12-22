/** Business-time-zone schedule window arithmetic for deterministic inspection scheduling. */
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  Cron,
  RRule,
  canonicalizeTimeZone,
  resolveLocalInstant,
} from '@deepseek-ai/dsh-util-time'
import type { BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'

/** A scheduled inspection window in UTC instants. */
export interface ScheduleWindow {
  /** Inclusive window start. */
  readonly start: string
  /** Exclusive window end. */
  readonly end: string
  /** Occurrence that opened the window. */
  readonly occurrence: string
}

const DURATION_PATTERN = /^([1-9]\d*)(s|m|h|d)$/
const DURATION_UNIT_MS: Record<string, number> = {
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
}
const WEEKDAY_INDEX: Record<string, number> = {
  SUN: 0,
  MON: 1,
  TUE: 2,
  WED: 3,
  THU: 4,
  FRI: 5,
  SAT: 6,
}
/** Lower bound before any local 1970-01-01 wall time in any zone. */
const RECURRENCE_FLOOR_MS = -86_400_000
const MAX_WINDOWS_PER_RANGE = 100_000

/**
 * Parse one duration token such as 5m, 2h, or 1d into milliseconds.
 * @param value - duration token.
 * @returns span in milliseconds.
 */
export function parseScheduleDuration(value: string): number {
  const match = DURATION_PATTERN.exec(value)
  if (match === null) {
    throw new HarnessError(`Invalid schedule duration: ${value}`, 'RISK_MONITOR_SCHEDULE_INVALID')
  }
  const amount = Number(match[1])
  const unit = DURATION_UNIT_MS[match[2] ?? '']
  if (!Number.isSafeInteger(amount) || unit === undefined) {
    throw new HarnessError(`Invalid schedule duration: ${value}`, 'RISK_MONITOR_SCHEDULE_INVALID')
  }
  return amount * unit
}

interface Recurrence {
  latest(nowMs: number): number | null
  next(afterMs: number): number | null
  isOccurrence(ms: number): boolean
}

function iso(epochMs: number): string {
  return new Date(epochMs).toISOString()
}

function parseTimeOfDay(value: string): { hour: number; minute: number } {
  const match = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(value)
  if (match === null) {
    throw new HarnessError(`Invalid schedule time: ${value}`, 'RISK_MONITOR_SCHEDULE_INVALID')
  }
  return { hour: Number(match[1]), minute: Number(match[2]) }
}

function everyRecurrence(intervalMs: number, timeZone: string): Recurrence {
  const anchor = resolveLocalInstant({
    year: 1970,
    month: 1,
    day: 1,
    hour: 0,
    minute: 0,
    second: 0,
    millisecond: 0,
  }, timeZone)
  if (anchor === undefined) {
    throw new HarnessError('Schedule time zone cannot anchor the every interval', 'RISK_MONITOR_SCHEDULE_INVALID')
  }
  return {
    latest: nowMs => nowMs < anchor ? null : anchor + Math.floor((nowMs - anchor) / intervalMs) * intervalMs,
    next: (afterMs) => {
      if (afterMs < anchor) return anchor
      return anchor + (Math.floor((afterMs - anchor) / intervalMs) + 1) * intervalMs
    },
    isOccurrence: ms => ms >= anchor && (ms - anchor) % intervalMs === 0,
  }
}

function ruleRecurrence(rule: Cron | RRule): Recurrence {
  const firstText = rule.next(RECURRENCE_FLOOR_MS)
  const first = firstText === undefined ? null : Date.parse(firstText)
  return {
    latest: (nowMs) => {
      if (first === null || nowMs < first) return null
      const occurrenceAt = rule.resolve(iso(first), nowMs).occurrenceAt
      return Date.parse(occurrenceAt)
    },
    next: (afterMs) => {
      const next = rule.next(afterMs)
      return next === undefined ? null : Date.parse(next)
    },
    isOccurrence: (ms) => {
      if (first === null || ms < first) return false
      return rule.next(ms - 1) === iso(ms)
    },
  }
}

/**
 * Computes occurrences and windows for one business schedule in its business time zone.
 * Cron and RRULE use the bounded recurrence engines from `@deepseek-ai/dsh-util-time`.
 */
export class ScheduleWindowCalculator {
  /** Schedule configuration used by this calculator. */
  readonly schedule: BusinessConfig['schedule']
  /** Window length in milliseconds. */
  readonly windowMs: number
  private readonly recurrence: Recurrence

  /**
   * Validate the schedule and build its recurrence.
   * @param schedule - business schedule configuration.
   */
  constructor(schedule: BusinessConfig['schedule']) {
    this.schedule = schedule
    this.windowMs = parseScheduleDuration(schedule.window)
    const zone = canonicalizeTimeZone(schedule.timezone)
    if (zone.kind === 'rejected') {
      throw new HarnessError(`Invalid schedule time zone: ${schedule.timezone}`, 'RISK_MONITOR_SCHEDULE_INVALID')
    }
    const timeZone = zone.timeZone
    const trigger = schedule.trigger
    switch (trigger.mode) {
      case 'every':
        this.recurrence = everyRecurrence(parseScheduleDuration(trigger.interval), timeZone)
        return
      case 'daily': {
        const { hour, minute } = parseTimeOfDay(trigger.time)
        this.recurrence = ruleRecurrence(this.parseCron(`${minute} ${hour} * * *`, timeZone))
        return
      }
      case 'weekly': {
        const { hour, minute } = parseTimeOfDay(trigger.time)
        const days = trigger.days.map((day) => {
          const index = WEEKDAY_INDEX[day]
          if (index === undefined) {
            throw new HarnessError(`Invalid schedule weekday: ${day}`, 'RISK_MONITOR_SCHEDULE_INVALID')
          }
          return index
        })
        if (days.length === 0) {
          throw new HarnessError('Weekly schedule requires at least one weekday', 'RISK_MONITOR_SCHEDULE_INVALID')
        }
        this.recurrence = ruleRecurrence(this.parseCron(`${minute} ${hour} * * ${[...new Set(days)].sort((a, b) => a - b).join(',')}`, timeZone))
        return
      }
      case 'cron':
        this.recurrence = ruleRecurrence(this.parseCron(trigger.expression, timeZone))
        return
      case 'rrule': {
        const trimmed = trigger.rrule.trim()
        let expression: string
        if (trimmed.startsWith('DTSTART')) {
          expression = trimmed
        } else if (timeZone === 'UTC') {
          expression = `DTSTART:19700101T000000Z\nRRULE:${trimmed}`
        } else {
          expression = `DTSTART;TZID=${timeZone}:19700101T000000\nRRULE:${trimmed}`
        }
        const parsed = RRule.parse(expression)
        if (parsed.kind === 'rejected') {
          throw new HarnessError(`Invalid schedule rrule: ${parsed.detail}`, 'RISK_MONITOR_SCHEDULE_INVALID')
        }
        this.recurrence = ruleRecurrence(parsed.rule)
        return
      }
      default: {
        const unknown: never = trigger
        throw new HarnessError(`Unsupported schedule trigger: ${JSON.stringify(unknown)}`, 'RISK_MONITOR_SCHEDULE_INVALID')
      }
    }
  }

  private parseCron(expression: string, timeZone: string): Cron {
    const parsed = Cron.parse(expression, timeZone)
    if (parsed.kind === 'rejected') {
      throw new HarnessError(`Invalid schedule cron expression: ${parsed.detail}`, 'RISK_MONITOR_SCHEDULE_INVALID')
    }
    return parsed.rule
  }

  /**
   * Latest occurrence at or before an instant.
   * @param nowMs - decision instant in epoch milliseconds.
   * @returns occurrence epoch milliseconds, or null when none exists yet.
   */
  latestOccurrence(nowMs: number): number | null {
    return this.recurrence.latest(nowMs)
  }

  /**
   * First occurrence strictly after an instant.
   * @param afterMs - exclusive lower bound in epoch milliseconds.
   * @returns occurrence epoch milliseconds, or null at exhaustion.
   */
  nextOccurrence(afterMs: number): number | null {
    return this.recurrence.next(afterMs)
  }

  /**
   * Whether an instant is an occurrence of this schedule.
   * @param ms - candidate instant in epoch milliseconds.
   * @returns true when the schedule occurs exactly at the instant.
   */
  isOccurrence(ms: number): boolean {
    return this.recurrence.isOccurrence(ms)
  }

  /**
   * Build the [start, end) window opened by an occurrence.
   * @param occurrenceMs - occurrence in epoch milliseconds.
   * @returns UTC window boundaries and occurrence.
   */
  windowOf(occurrenceMs: number): ScheduleWindow {
    return {
      start: iso(occurrenceMs),
      end: iso(occurrenceMs + this.windowMs),
      occurrence: iso(occurrenceMs),
    }
  }

  /**
   * Occurrences in (afterExclusiveMs, untilInclusiveMs].
   * @param afterExclusiveMs - exclusive lower bound.
   * @param untilInclusiveMs - inclusive upper bound.
   * @returns ascending occurrence instants in epoch milliseconds.
   */
  occurrencesBetween(afterExclusiveMs: number, untilInclusiveMs: number): number[] {
    const result: number[] = []
    let cursor = this.nextOccurrence(afterExclusiveMs)
    while (cursor !== null && cursor <= untilInclusiveMs) {
      result.push(cursor)
      if (result.length > MAX_WINDOWS_PER_RANGE) {
        throw new HarnessError('Too many scheduled windows in the requested range', 'RISK_MONITOR_SCHEDULE_INVALID')
      }
      const following = this.nextOccurrence(cursor)
      if (following === null || following <= cursor) break
      cursor = following
    }
    return result
  }
}
