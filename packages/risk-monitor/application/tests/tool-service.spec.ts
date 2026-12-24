import { describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  ToolService,
  type AuditPort,
  type ClockPort,
  type IdGeneratorPort,
  type LoggerPort,
  type PiiFieldPolicy,
  type PiiRedactorPort,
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
  readonly entries: { level: string; message: string; meta?: unknown }[] = []
  debug(message: string, meta?: unknown): void { this.entries.push({ level: 'debug', message, meta }) }
  info(message: string, meta?: unknown): void { this.entries.push({ level: 'info', message, meta }) }
  warn(message: string, meta?: unknown): void { this.entries.push({ level: 'warn', message, meta }) }
  error(message: string, meta?: unknown): void { this.entries.push({ level: 'error', message, meta }) }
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

class Redactor implements PiiRedactorPort {
  leak = false
  policyFor(field: string): PiiFieldPolicy | null {
    return field === 'subjectId' ? { piiClass: 'SUBJECT', redaction: 'TOKENIZE', retentionDays: null } : null
  }
  redactValue(value: unknown): unknown {
    if (this.leak) return value
    if (Array.isArray(value)) return value.map(item => this.redactValue(item))
    if (value !== null && typeof value === 'object') {
      const output: Record<string, unknown> = {}
      for (const [key, entry] of Object.entries(value)) {
        if (key === 'subjectId' && typeof entry === 'string') output[key] = 'pii_' + '0'.repeat(32)
        else if (typeof entry === 'string') output[key] = this.redactText(entry)
        else output[key] = this.redactValue(entry)
      }
      return output
    }
    return value
  }
  redactText(text: string): string {
    if (this.leak) return text
    return text.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[REDACTED]')
  }
  mask(value: string): string { return `${value.slice(0, 1)}***` }
  hash(_value: string): string { return 'h_' + '0'.repeat(32) }
  tokenize(): string { return 'pii_' + '0'.repeat(32) }
  assertSafe(value: unknown, context: string): void {
    if (Array.isArray(value)) {
      for (const item of value) this.assertSafe(item, context)
      return
    }
    if (value !== null && typeof value === 'object') {
      for (const [key, entry] of Object.entries(value)) {
        if (key === 'subjectId' && typeof entry === 'string' && !/^pii_/u.test(entry)) {
          throw new HarnessError(`Plaintext PII field '${key}' is not allowed in ${context}`, 'RISK_MONITOR_PII_PLAINTEXT')
        }
        this.assertSafe(entry, context)
      }
      return
    }
    if (typeof value === 'string' && this.redactText(value) !== value) {
      throw new HarnessError(`Plaintext PII or credential pattern is not allowed in ${context}`, 'RISK_MONITOR_PII_PLAINTEXT')
    }
  }
}

const EVALUATE_INPUT = {
  ruleProfileId: 'rp-1',
  window: { start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T00:05:00.000Z' },
  input: { cycleId: 'cycle-1' },
}

const EVALUATE_OUTPUT = {
  evaluationId: 'eval-1',
  evaluationStatus: 'HIT',
  matchedRules: [{ subjectId: 'customer-12345', note: 'contact alice@example.com' }],
  riskRefs: [],
  evidenceRefs: [],
  score: 60,
  severity: 'HIGH',
  dataQuality: {
    status: 'NORMAL',
    completeness: 1,
    freshness: null,
    parseErrorRate: 0,
    missingFields: [],
    reasons: [],
    sampledAt: '2026-01-01T00:00:00.000Z',
  },
}

function makeService(redactor?: PiiRedactorPort) {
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
  const service = new ToolService({
    readiness,
    useCases,
    audit,
    clock,
    idGenerator,
    logger,
    ...(redactor === undefined ? {} : { redactor }),
  })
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

  it('redacts tool output, warnings, and error text and logs correlated structured fields', async () => {
    const redactor = new Redactor()
    const { service, readiness, audit, logger, useCases } = makeService(redactor)
    readiness.markReady()
    useCases.result = { output: EVALUATE_OUTPUT, warnings: ['contact alice@example.com'] }
    const envelope = await service.invoke('evaluate_risk_rules', EVALUATE_INPUT, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(true)
    const data = envelope.data as Record<string, unknown>
    const matched = data.matchedRules as Record<string, unknown>[]
    expect(matched[0]?.subjectId).toBe('pii_' + '0'.repeat(32))
    expect(matched[0]?.note).toBe('contact [REDACTED]')
    expect(envelope.meta.warnings).toEqual(['contact [REDACTED]'])
    expect(JSON.stringify(envelope)).not.toContain('alice@example.com')
    expect(JSON.stringify(envelope)).not.toContain('customer-12345')
    const record = audit.records[0]
    expect(record).toMatchObject({ action: 'evaluate_risk_rules', resultStatus: 'SUCCESS' })
    const completed = logger.entries.find(entry => entry.message === 'risk-monitor tool invocation completed')
    expect(completed?.meta).toMatchObject({
      traceId: record?.traceId,
      correlationId: record?.requestId,
      taskId: null,
      cycleId: null,
      configSnapshotId: null,
      toolName: 'evaluate_risk_rules',
      auditId: envelope.meta.auditRef,
      resultStatus: 'SUCCESS',
    })
    expect(JSON.stringify(logger.entries)).not.toContain('alice@example.com')
    expect(JSON.stringify(logger.entries)).not.toContain('customer-12345')
  })

  it('redacts plaintext PII in coded error messages before returning the envelope', async () => {
    const { service, readiness, useCases, logger } = makeService(new Redactor())
    readiness.markReady()
    useCases.error = new HarnessError('failed for alice@example.com', 'CUSTOM_FAILURE')
    const envelope = await service.invoke('get_monitor_health', {}, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(false)
    expect(envelope.error?.message).toBe('failed for [REDACTED]')
    expect(JSON.stringify(envelope)).not.toContain('alice@example.com')
    expect(JSON.stringify(logger.entries)).not.toContain('alice@example.com')
  })

  it('rejects unredacted plaintext output without leaking it into the envelope, logs, or audit', async () => {
    const redactor = new Redactor()
    redactor.leak = true
    const { service, readiness, useCases, logger, audit } = makeService(redactor)
    readiness.markReady()
    useCases.result = { output: EVALUATE_OUTPUT }
    const envelope = await service.invoke('evaluate_risk_rules', EVALUATE_INPUT, 'session-1')
    expectEnvelope(envelope)
    expect(envelope.ok).toBe(false)
    expect(envelope.error).toMatchObject({ code: 'INTERNAL_ERROR', details: { causeCode: 'RISK_MONITOR_PII_PLAINTEXT' } })
    expect(JSON.stringify(envelope)).not.toContain('alice@example.com')
    expect(JSON.stringify(envelope)).not.toContain('customer-12345')
    expect(JSON.stringify(logger.entries)).not.toContain('alice@example.com')
    expect(JSON.stringify(logger.entries)).not.toContain('customer-12345')
    expect(audit.records[0]?.resultStatus).toBe('FAILED')
    expect(JSON.stringify(audit.records)).not.toContain('alice@example.com')
  })
})
