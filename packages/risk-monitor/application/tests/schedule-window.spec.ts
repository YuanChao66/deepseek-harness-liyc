import { describe, expect, it } from 'vitest'
import { ScheduleWindowCalculator } from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { makeTestBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'

function schedule(overrides: Partial<BusinessConfig['schedule']>): BusinessConfig['schedule'] {
  return { ...makeTestBusinessConfig().schedule, ...overrides }
}

const at = (iso: string): number => Date.parse(iso)

describe('ScheduleWindowCalculator', () => {
  it('computes every-interval windows in the business time zone and persists UTC instants', () => {
    const calc = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'every', interval: '5m' },
      timezone: 'Asia/Shanghai',
      window: '5m',
    }))
    expect(calc.latestOccurrence(at('2026-01-01T00:07:00.000Z'))).toBe(at('2026-01-01T00:05:00.000Z'))
    expect(calc.nextOccurrence(at('2026-01-01T00:07:00.000Z'))).toBe(at('2026-01-01T00:10:00.000Z'))
    expect(calc.windowOf(at('2026-01-01T00:05:00.000Z'))).toEqual({
      start: '2026-01-01T00:05:00.000Z',
      end: '2026-01-01T00:10:00.000Z',
      occurrence: '2026-01-01T00:05:00.000Z',
    })
    expect(calc.isOccurrence(at('2026-01-01T00:05:00.000Z'))).toBe(true)
    expect(calc.isOccurrence(at('2026-01-01T00:06:00.000Z'))).toBe(false)
    expect(calc.occurrencesBetween(at('2026-01-01T00:00:00.000Z'), at('2026-01-01T00:12:00.000Z')))
      .toEqual([at('2026-01-01T00:05:00.000Z'), at('2026-01-01T00:10:00.000Z')])
  })

  it('treats a window as [start, end) so the boundary instant belongs to the next window', () => {
    const calc = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'every', interval: '5m' },
      timezone: 'UTC',
      window: '5m',
    }))
    expect(calc.latestOccurrence(at('2026-01-01T00:05:00.000Z'))).toBe(at('2026-01-01T00:05:00.000Z'))
    expect(calc.windowOf(at('2026-01-01T00:05:00.000Z')).start).toBe('2026-01-01T00:05:00.000Z')
    expect(calc.occurrencesBetween(at('2026-01-01T00:00:00.000Z'), at('2026-01-01T00:05:00.000Z')))
      .toEqual([at('2026-01-01T00:05:00.000Z')])
  })

  it('computes daily and weekly triggers in the business time zone', () => {
    const daily = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'daily', time: '09:30' },
      timezone: 'Asia/Shanghai',
      window: '5m',
    }))
    expect(daily.latestOccurrence(at('2026-01-01T02:00:00.000Z'))).toBe(at('2026-01-01T01:30:00.000Z'))
    expect(daily.nextOccurrence(at('2026-01-01T01:30:00.000Z'))).toBe(at('2026-01-02T01:30:00.000Z'))

    const weekly = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'weekly', days: ['MON', 'WED'], time: '08:00' },
      timezone: 'Asia/Shanghai',
      window: '10m',
    }))
    expect(weekly.latestOccurrence(at('2026-01-05T00:05:00.000Z'))).toBe(at('2026-01-05T00:00:00.000Z'))
    expect(weekly.nextOccurrence(at('2026-01-05T00:00:00.000Z'))).toBe(at('2026-01-07T00:00:00.000Z'))
  })

  it('computes cron and rrule triggers', () => {
    const cron = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'cron', expression: '*/15 * * * *' },
      timezone: 'UTC',
      window: '1m',
    }))
    expect(cron.latestOccurrence(at('2026-01-01T00:07:00.000Z'))).toBe(at('2026-01-01T00:00:00.000Z'))
    expect(cron.nextOccurrence(at('2026-01-01T00:00:00.000Z'))).toBe(at('2026-01-01T00:15:00.000Z'))

    const rrule = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'rrule', rrule: 'FREQ=HOURLY;INTERVAL=2' },
      timezone: 'UTC',
      window: '1m',
    }))
    expect(rrule.latestOccurrence(at('2026-01-01T05:30:00.000Z'))).toBe(at('2026-01-01T04:00:00.000Z'))
    expect(rrule.nextOccurrence(at('2026-01-01T04:00:00.000Z'))).toBe(at('2026-01-01T06:00:00.000Z'))
  })

  it('skips a nonexistent local time during a DST spring-forward gap', () => {
    const calc = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'daily', time: '02:30' },
      timezone: 'America/New_York',
      window: '5m',
    }))
    // 2026-03-08 02:30 does not exist; the previous occurrence is 2026-03-07 02:30 EST.
    expect(calc.latestOccurrence(at('2026-03-08T12:00:00.000Z'))).toBe(at('2026-03-07T07:30:00.000Z'))
    expect(calc.nextOccurrence(at('2026-03-07T07:30:00.000Z'))).toBe(at('2026-03-09T06:30:00.000Z'))
  })

  it('takes the earlier instant for a repeated local time during a DST fall-back overlap', () => {
    const calc = new ScheduleWindowCalculator(schedule({
      trigger: { mode: 'daily', time: '01:30' },
      timezone: 'America/New_York',
      window: '5m',
    }))
    // 2026-11-01 01:30 occurs at 05:30Z (EDT) and 06:30Z (EST); the earlier one wins.
    expect(calc.latestOccurrence(at('2026-11-01T07:00:00.000Z'))).toBe(at('2026-11-01T05:30:00.000Z'))
    expect(calc.nextOccurrence(at('2026-11-01T05:30:00.000Z'))).toBe(at('2026-11-02T06:30:00.000Z'))
  })

  it('rejects an invalid time zone and malformed recurrence expression', () => {
    expect(() => new ScheduleWindowCalculator(schedule({ timezone: 'Not/A_Zone' })))
      .toThrowError(expect.objectContaining({ code: 'RISK_MONITOR_SCHEDULE_INVALID' }))
    expect(() => new ScheduleWindowCalculator(schedule({ trigger: { mode: 'cron', expression: 'not a cron' } })))
      .toThrowError(expect.objectContaining({ code: 'RISK_MONITOR_SCHEDULE_INVALID' }))
  })
})
