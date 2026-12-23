/** Tests for the shared risk-monitor test doubles. */

import { describe, expect, it } from 'vitest'
import { RiskMonitorLockConflictError } from '@deepseek-ai/dsh-risk-monitor-application'
import type { ToolUseCaseContext } from '@deepseek-ai/dsh-risk-monitor-application'
import { dshRuntimeConfigSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  EMPTY_RECOVERY_SUMMARY,
  FixedClock,
  RecordingAuditPort,
  RecordingLifecyclePorts,
  RecordingLogger,
  RecordingToolUseCases,
  SequentialIdGenerator,
  TestReadiness,
  makeTestRuntimeConfig,
} from '../src/index.ts'

describe('risk-monitor testkit', () => {
  it('builds a valid runtime config and applies overrides', () => {
    const config = makeTestRuntimeConfig({ logLevel: 'DEBUG' })
    expect(dshRuntimeConfigSchema.parse(config)).toEqual(config)
    expect(config.logLevel).toBe('DEBUG')
    expect(config.admin.clockSkewSeconds).toBe(300)
    expect(config.notification.agentTarget.sessionId).toBe('session-1')
  })

  it('records lifecycle calls and resolves default runtime config', async () => {
    const ports = new RecordingLifecyclePorts()
    expect(ports.isLockHeld).toBe(false)
    const resolved = await ports.config.resolve(undefined)
    expect(resolved.dataDir).toBe('/tmp/risk-monitor-test/data')
    await ports.lock.acquire()
    expect(ports.isLockHeld).toBe(true)
    await ports.lock.release()
    expect(ports.isLockHeld).toBe(false)
    expect(ports.calls).toEqual(['config.resolve', 'lock.acquire', 'lock.release'])
    expect(ports.recovery).toEqual(EMPTY_RECOVERY_SUMMARY)
  })

  it('validates raw config supplied to the recording config port', async () => {
    const ports = new RecordingLifecyclePorts()
    const raw = makeTestRuntimeConfig()
    await expect(ports.config.resolve(raw)).resolves.toEqual(raw)
    await expect(ports.config.resolve({ ...raw, ruleProfiles: [] })).rejects.toThrow()
  })

  it('throws a structured lock conflict when configured', async () => {
    const ports = new RecordingLifecyclePorts({
      lockConflict: true,
      lockConflictOwner: {
        pid: 42,
        instanceId: 'instance-9',
        acquiredAt: '2026-01-01T00:00:00.000Z',
        heartbeatAt: '2026-01-01T00:00:00.000Z',
        leaseExpiresAt: '2026-01-01T00:01:00.000Z',
      },
    })
    const error = await ports.lock.acquire().catch((caught: unknown) => caught)
    expect(error).toBeInstanceOf(RiskMonitorLockConflictError)
    expect(error).toMatchObject({ code: 'RISK_MONITOR_LOCK_CONFLICT' })
    expect(ports.isLockHeld).toBe(false)
  })

  it('records tool use case invocations and supports configured errors', async () => {
    const useCases = new RecordingToolUseCases()
    const context: ToolUseCaseContext = {
      toolName: 'get_monitor_health',
      input: {},
      requestId: 'request-1',
      sessionId: 'session-1',
    }
    await expect(useCases.execute(context)).resolves.toEqual({ output: {}, warnings: [], objectRefs: [] })
    expect(useCases.contexts).toEqual([context])
    useCases.error = new Error('boom')
    await expect(useCases.execute(context)).rejects.toThrow('boom')
  })

  it('provides deterministic readiness, clock, identifiers, logger, and audit doubles', async () => {
    const readiness = new TestReadiness()
    expect(readiness.isReady()).toBe(false)
    readiness.markReady()
    expect(readiness.isReady()).toBe(true)
    readiness.markNotReady()
    expect(readiness.isReady()).toBe(false)

    expect(new FixedClock().now()).toBe('2026-01-01T00:00:00.000Z')
    const ids = new SequentialIdGenerator()
    expect(ids.nextId('task')).toBe('task_1')
    expect(ids.nextId('task')).toBe('task_2')

    const logger = new RecordingLogger()
    logger.info('hello', { a: 1 })
    logger.warn('careful')
    expect(logger.entries).toEqual([
      { level: 'info', message: 'hello', meta: { a: 1 } },
      { level: 'warn', message: 'careful' },
    ])

    const audit = new RecordingAuditPort()
    expect(audit.records).toEqual([])
  })
})
