import { describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  ToolService,
  type AuditPort,
  type ClockPort,
  type IdGeneratorPort,
  type LoggerPort,
  type ReadinessPort,
  type ToolUseCasePort,
  type ToolUseCaseResult,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  CONTRACT_SCHEMA_VERSION,
  TOOL_ERROR_CODE_VALUES,
  toolEnvelopeSchema,
  type AuditRecord,
  type ToolEnvelope,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

const HEALTH_OUTPUT = {
  health: 'HEALTHY',
  plugin: {
    status: 'HEALTHY',
    version: '0.3.0-rc.3',
    schedulerStatus: 'RUNNING',
    recoveryStatus: 'COMPLETE',
  },
  dataSources: [],
  coverage: { status: 'NORMAL', components: [], sources: [], ruleProfiles: [] },
  generatedAt: '2026-01-01T00:00:00.000Z',
  reasons: [],
}

class Readiness implements ReadinessPort {
  ready = false
  isReady(): boolean { return this.ready }
  markReady(): void { this.ready = true }
  markNotReady(): void { this.ready = false }
}

class Audit implements AuditPort {
  readonly records: AuditRecord[] = []
  fail = false
  async write(record: AuditRecord): Promise<void> {
    if (this.fail) throw new Error('audit sink unavailable')
    this.records.push(record)
  }
}

class Logger implements LoggerPort {
  readonly entries: { level: string; message: string }[] = []
  debug(message: string): void { this.entries.push({ level: 'debug', message }) }
  info(message: string): void { this.entries.push({ level: 'info', message }) }
  warn(message: string): void { this.entries.push({ level: 'warn', message }) }
  error(message: string): void { this.entries.push({ level: 'error', message }) }
}

class UseCases implements ToolUseCasePort {
  readonly calls: string[] = []
  result: ToolUseCaseResult = { output: HEALTH_OUTPUT }
  error: Error | null = null
  async execute(context: { toolName: string }): Promise<ToolUseCaseResult> {
    this.calls.push(context.toolName)
    if (this.error !== null) throw this.error
    return this.result
  }
}

function makeService() {
  const readiness = new Readiness()
  const audit = new Audit()
  const logger = new Logger()
  const useCases = new UseCases()
  const clock: ClockPort = { now: () => '2026-01-01T00:00:00.000Z' }
  let counter = 0
  const idGenerator: IdGeneratorPort = {
    nextId: (prefix) => {
      counter += 1
      return `${prefix}_${counter}`
    },
  }
  const service = new ToolService({ readiness, useCases, audit, clock, idGenerator, logger })
  return { service, readiness, audit, logger, useCases }
}

function expectEnvelope(envelope: ToolEnvelope): void {
  expect(toolEnvelopeSchema.safeParse(envelope).success).toBe(true)
}

describe('ToolService', () => {
  it('returns PLUGIN_NOT_READY and audits the rejected call before recovery completes', async () => {
    const { service, audit, useCases } = makeService()
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(false)
    expect(envelope.data).toBeNull()
    expect(envelope.error).toMatchObject({
      code: 'PLUGIN_NOT_READY',
      retryable: true,
      message: 'risk-monitor host is not ready; recovery is not complete',
      field: null,
      details: null,
    })
    expect(envelope.meta).toMatchObject({
      toolName: 'get_monitor_health',
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      idempotencyKeyHash: null,
      reused: false,
      configSnapshotId: null,
      warnings: [],
    })
    expect(useCases.calls).toEqual([])
    expect(audit.records).toHaveLength(1)
    expect(audit.records[0]).toMatchObject({
      actorType: 'AGENT',
      actorId: 'session-1',
      action: 'get_monitor_health',
      resultStatus: 'REJECTED',
      auditId: envelope.meta.auditRef,
      requestId: envelope.meta.requestId,
      piiLevel: 'NONE',
    })
    expect(audit.records[0]?.paramsHash).toMatch(/^[0-9a-f]{64}$/u)
  })

  it('keeps PLUGIN_NOT_READY retryable in the frozen error-code baseline', () => {
    expect(TOOL_ERROR_CODE_VALUES).toContain('PLUGIN_NOT_READY')
  })

  it('returns VALIDATION_ERROR for invalid input after ready without calling the use case', async () => {
    const { service, readiness, audit, useCases } = makeService()
    readiness.markReady()
    const envelope = await service.invoke('query_task_status', {}, 'session-2')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(false)
    expect(envelope.error).toMatchObject({ code: 'VALIDATION_ERROR', retryable: false })
    expect(envelope.error?.details).toBeTruthy()
    expect(useCases.calls).toEqual([])
    expect(audit.records).toHaveLength(1)
    expect(audit.records[0]).toMatchObject({ action: 'query_task_status', resultStatus: 'REJECTED' })
  })

  it('returns LIMIT_EXCEEDED when a log query range exceeds 24 hours', async () => {
    const { service, readiness, audit, useCases } = makeService()
    readiness.markReady()
    const envelope = await service.invoke('query_application_logs', {
      logSourceId: 'log-1',
      range: { start: '2026-01-01T00:00:00Z', end: '2026-01-02T00:00:01Z' },
    }, 'session-2')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(false)
    expect(envelope.error).toMatchObject({ code: 'LIMIT_EXCEEDED', retryable: false })
    expect(useCases.calls).toEqual([])
    expect(audit.records[0]).toMatchObject({ action: 'query_application_logs', resultStatus: 'REJECTED' })
  })

  it('executes a valid invocation, validates output, and audits success', async () => {
    const { service, readiness, audit, useCases } = makeService()
    readiness.markReady()
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(true)
    expect(envelope.error).toBeNull()
    expect(envelope.data).toEqual(HEALTH_OUTPUT)
    expect(envelope.meta).toMatchObject({
      toolName: 'get_monitor_health',
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      auditRef: 'audit_3',
      warnings: [],
    })
    expect(useCases.calls).toEqual(['get_monitor_health'])
    expect(audit.records).toHaveLength(1)
    expect(audit.records[0]).toMatchObject({
      actorType: 'AGENT',
      actorId: 'session-1',
      action: 'get_monitor_health',
      resultStatus: 'SUCCESS',
      auditId: 'audit_3',
    })
  })

  it('returns INTERNAL_ERROR and audits failure when output violates the contract', async () => {
    const { service, readiness, audit, useCases } = makeService()
    readiness.markReady()
    useCases.result = { output: { unexpected: true } }
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(false)
    expect(envelope.error).toMatchObject({
      code: 'INTERNAL_ERROR',
      retryable: true,
      message: 'Tool output failed contract validation',
    })
    expect(Array.isArray(envelope.error?.details?.issues)).toBe(true)
    expect(audit.records[0]?.resultStatus).toBe('FAILED')
  })

  it('maps a coded use-case failure into the tool error code', async () => {
    const { service, readiness, audit, useCases } = makeService()
    readiness.markReady()
    useCases.error = new HarnessError('task does not exist', 'NOT_FOUND')
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.error).toMatchObject({
      code: 'NOT_FOUND',
      retryable: false,
      message: 'task does not exist',
      details: { causeCode: 'NOT_FOUND' },
    })
    expect(audit.records[0]?.resultStatus).toBe('FAILED')
  })

  it('maps an unknown HarnessError code to INTERNAL_ERROR with causeCode details', async () => {
    const { service, readiness, useCases } = makeService()
    readiness.markReady()
    useCases.error = new HarnessError('unexpected failure', 'CUSTOM_FAILURE')
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.error).toMatchObject({
      code: 'INTERNAL_ERROR',
      retryable: true,
      details: { causeCode: 'CUSTOM_FAILURE' },
    })
  })

  it('maps an uncoded failure to a generic INTERNAL_ERROR and logs it', async () => {
    const { service, readiness, useCases, logger } = makeService()
    readiness.markReady()
    useCases.error = new Error('boom')
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.error).toMatchObject({
      code: 'INTERNAL_ERROR',
      retryable: true,
      message: 'Internal risk-monitor error',
      details: null,
    })
    expect(logger.entries.some(entry => entry.message === 'risk-monitor tool use case failed')).toBe(true)
  })

  it('still returns the envelope when the audit sink fails', async () => {
    const { service, readiness, audit, logger } = makeService()
    readiness.markReady()
    audit.fail = true
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(true)
    expect(logger.entries.some(entry => entry.message === 'risk-monitor audit write failed')).toBe(true)
  })
})
