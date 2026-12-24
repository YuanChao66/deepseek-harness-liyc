import { describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  attackEventSchema,
  evidenceSchema,
  riskCycleSchema,
  riskEventSchema,
  type AttackEvent,
  type AuditRecord,
  type BusinessConfig,
  type Evidence,
  type QueryRisksOutput,
  type RiskCycle,
  type RiskEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { makeTestBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'
import { RiskQueryService } from '../src/risk-query.ts'
import type { LoggerPort } from '../src/ports.ts'

const NOW = '2026-01-01T12:00:00.000Z'
const CONTEXT = { sessionId: 'session-1', requestId: 'req-1', traceId: 'trace-1' }
const silentLogger: LoggerPort = { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} }

function ids(items: QueryRisksOutput['items']): string[] {
  return items.map((item) => {
    if ('evidenceId' in item) return item.evidenceId
    if ('riskCycleId' in item) return item.riskCycleId
    if ('attackEventId' in item) return item.attackEventId
    return item.riskEventId
  })
}

function dataQuality(at = NOW) {
  return { status: 'NORMAL' as const, missingFields: [], reasons: [], sampledAt: at }
}

function makeEvent(id: string, overrides: Partial<RiskEvent> = {}): RiskEvent {
  return riskEventSchema.parse({
    schemaVersion: '1.0',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    riskEventId: id,
    subjectType: 'SERVICE',
    subjectId: 'svc-1',
    riskType: 'BR-001',
    firstDetectedAt: '2026-01-01T00:00:00.000Z',
    lastDetectedAt: '2026-01-01T00:00:00.000Z',
    currentSeverity: 'HIGH',
    activeRiskCycleId: `cycle-${id}`,
    riskCycleIds: [`cycle-${id}`],
    dataQuality: dataQuality(),
    sourceRefs: ['src-1'],
    ...overrides,
  })
}

function makeCycle(id: string, eventId: string, overrides: Partial<RiskCycle> = {}): RiskCycle {
  return riskCycleSchema.parse({
    schemaVersion: '1.0',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    riskCycleId: id,
    riskEventId: eventId,
    windowStart: '2026-01-01T00:00:00.000Z',
    windowEnd: '2026-01-01T00:05:00.000Z',
    status: 'TRIGGERED',
    score: 80,
    severity: 'HIGH',
    closureSource: null,
    reopenSource: null,
    previousCycleId: null,
    consecutiveNoHitWindows: 0,
    requiredNoHitWindows: 2,
    dataQualityStreak: [],
    snapshotId: 'snap-1',
    closedAt: null,
    ...overrides,
  })
}

function makeAttackEvent(id: string, riskEventIds: string[], overrides: Partial<AttackEvent> = {}): AttackEvent {
  return attackEventSchema.parse({
    schemaVersion: '1.0',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    attackEventId: id,
    attackType: 'CREDENTIAL_STUFFING',
    riskEventIds,
    firstSeenAt: '2026-01-01T00:00:00.000Z',
    lastSeenAt: '2026-01-01T00:00:00.000Z',
    severity: 'HIGH',
    evidenceRefs: ['evidence-1@1'],
    status: 'ACTIVE',
    closedAt: null,
    ...overrides,
  })
}

function makeEvidence(id: string, eventId: string, cycleId: string, overrides: Partial<Evidence> = {}): Evidence {
  return evidenceSchema.parse({
    schemaVersion: '1.0',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    evidenceId: id,
    riskEventId: eventId,
    riskCycleId: cycleId,
    evidenceType: 'RULE_HIT',
    ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
    metricRefs: [],
    calculationVersion: '1',
    keyInputSnapshotRef: 'snapshot-input-1',
    relationRefs: [],
    sourceRefs: ['src-1'],
    summary: 'Rule hit summary',
    contentRef: `content-${id}`,
    contentHash: 'a'.repeat(64),
    dataQuality: dataQuality(),
    computedAt: '2026-01-01T10:00:00.000Z',
    ruleSetVersion: '1',
    scoreFormulaVersion: '1',
    version: 1,
    appendedAt: '2026-01-01T10:00:00.000Z',
    supersedes: null,
    ...overrides,
  })
}

interface Dataset {
  events: RiskEvent[]
  cycles: RiskCycle[]
  attackEvents: AttackEvent[]
  evidence: Evidence[]
}

class MemoryQueryPersistence {
  readonly audits: AuditRecord[] = []
  readCalls = 0
  writeCalls = 0
  constructor(readonly data: Dataset) {}
  async runReadSnapshot<T>(action: (reader: {
    listAllRiskEvents(): RiskEvent[]
    listAllRiskCycles(): RiskCycle[]
    listAllAttackEvents(): AttackEvent[]
    listAllEvidence(): Evidence[]
  }) => T | Promise<T>): Promise<T> {
    this.readCalls += 1
    return await action({
      listAllRiskEvents: () => [...this.data.events],
      listAllRiskCycles: () => [...this.data.cycles],
      listAllAttackEvents: () => [...this.data.attackEvents],
      listAllEvidence: () => [...this.data.evidence],
    })
  }
  async runWriteTransaction<T>(action: (tx: { insertAuditRecord(record: AuditRecord): void }) => T | Promise<T>): Promise<T> {
    this.writeCalls += 1
    return await action({ insertAuditRecord: (record) => { this.audits.push(record) } })
  }
}

function setup(configure?: (config: BusinessConfig) => void) {
  const config = structuredClone(makeTestBusinessConfig())
  configure?.(config)
  const data: Dataset = {
    events: [
      makeEvent('re-1', { updatedAt: '2026-01-01T10:00:00.000Z', currentSeverity: 'HIGH' }),
      makeEvent('re-2', { subjectId: 'svc-2', updatedAt: '2026-01-01T12:00:00.000Z', currentSeverity: 'MEDIUM' }),
    ],
    cycles: [
      makeCycle('cycle-re-1', 're-1', { status: 'TRIGGERED', severity: 'HIGH', updatedAt: '2026-01-01T10:00:00.000Z' }),
      makeCycle('cycle-re-2', 're-2', { status: 'RECOVERED', severity: 'MEDIUM', updatedAt: '2026-01-01T12:00:00.000Z', closedAt: '2026-01-01T12:00:00.000Z', closureSource: 'AUTO_RECOVERY' }),
    ],
    attackEvents: [
      makeAttackEvent('ae-1', ['re-1'], { updatedAt: '2026-01-01T11:00:00.000Z', severity: 'HIGH' }),
    ],
    evidence: [
      makeEvidence('ev-1', 're-1', 'cycle-re-1', {
        summary: 'customerId=cust-123 email alice@example.com',
        piiLevel: 'MASKED',
        computedAt: '2026-01-01T10:30:00.000Z',
      }),
      makeEvidence('ev-2', 're-2', 'cycle-re-2', {
        summary: 'clean summary',
        piiLevel: 'NONE',
        computedAt: '2026-01-01T11:30:00.000Z',
      }),
    ],
  }
  const persistence = new MemoryQueryPersistence(data)
  let auditSeq = 0
  const service = new RiskQueryService({
    persistence,
    businessConfig: { loadAndValidate: async () => config },
    clock: { now: () => NOW },
    idGenerator: { nextId: prefix => `${prefix}-${++auditSeq}` },
    logger: silentLogger,
  })
  return { service, persistence, data, config }
}

async function expectHarnessError(promise: Promise<unknown>, code: string): Promise<HarnessError> {
  try {
    await promise
  } catch (error) {
    expect(error).toBeInstanceOf(HarnessError)
    const harness = error as HarnessError
    expect(harness.code).toBe(code)
    return harness
  }
  throw new Error(`Expected HarnessError ${code}`)
}

describe('RiskQueryService filtering and sorting', () => {
  it('queries risk events with status, severity, subject, and time-range filters', async () => {
    const { service } = setup()
    const all = await service.query({ queryType: 'RISK_EVENT' }, CONTEXT)
    expect(ids(all.items)).toEqual(['re-2', 're-1'])
    expect(all.nextCursor).toBeNull()
    expect(all.redactionLevel).toBe('NONE')
    const byStatus = await service.query({ queryType: 'RISK_EVENT', status: ['TRIGGERED'] }, CONTEXT)
    expect(ids(byStatus.items)).toEqual(['re-1'])
    const bySeverity = await service.query({ queryType: 'RISK_EVENT', severity: ['MEDIUM'] }, CONTEXT)
    expect(ids(bySeverity.items)).toEqual(['re-2'])
    const bySubject = await service.query({ queryType: 'RISK_EVENT', subjectType: 'SERVICE', subjectId: 'svc-1' }, CONTEXT)
    expect(ids(bySubject.items)).toEqual(['re-1'])
    const byRange = await service.query({
      queryType: 'RISK_EVENT',
      timeRange: { start: '2026-01-01T11:00:00.000Z', end: '2026-01-01T13:00:00.000Z' },
    }, CONTEXT)
    expect(ids(byRange.items)).toEqual(['re-2'])
  })

  it('queries risk cycles, attack events, and evidence references with the same logical filters', async () => {
    const { service } = setup()
    const cycles = await service.query({ queryType: 'RISK_CYCLE', status: ['RECOVERED'] }, CONTEXT)
    expect(ids(cycles.items)).toEqual(['cycle-re-2'])
    const attacks = await service.query({ queryType: 'ATTACK_EVENT', subjectId: 'svc-1', severity: ['HIGH'] }, CONTEXT)
    expect(ids(attacks.items)).toEqual(['ae-1'])
    const evidence = await service.query({ queryType: 'EVIDENCE_REF', subjectId: 'svc-1', severity: ['HIGH'] }, CONTEXT)
    expect(evidence.items).toHaveLength(1)
    expect(evidence.evidenceSummaries).toEqual(evidence.items)
    expect(evidence.evidenceSummaries?.[0]).toMatchObject({
      evidenceId: 'ev-1',
      riskEventId: 're-1',
      riskCycleId: 'cycle-re-1',
      severity: 'HIGH',
      piiTokenized: false,
    })
  })

  it('derives a closed risk event status and severity from its latest cycle', async () => {
    const { service, data } = setup()
    data.events = [
      makeEvent('re-closed', {
        activeRiskCycleId: null,
        currentSeverity: null,
        riskCycleIds: ['cycle-old', 'cycle-closed'],
        updatedAt: '2026-01-01T12:00:00.000Z',
      }),
    ]
    data.cycles = [
      makeCycle('cycle-old', 're-closed', { status: 'RECOVERED', severity: 'LOW', closedAt: '2026-01-01T10:00:00.000Z' }),
      makeCycle('cycle-closed', 're-closed', {
        status: 'RECOVERED',
        severity: 'HIGH',
        closureSource: 'MANUAL_CLOSE',
        closedAt: '2026-01-01T12:00:00.000Z',
      }),
    ]
    const byStatus = await service.query({ queryType: 'RISK_EVENT', status: ['RECOVERED'] }, CONTEXT)
    expect(ids(byStatus.items)).toEqual(['re-closed'])
    const bySeverity = await service.query({ queryType: 'RISK_EVENT', severity: ['HIGH'] }, CONTEXT)
    expect(ids(bySeverity.items)).toEqual(['re-closed'])
  })

  it('sorts by created, updated, and severity with deterministic tie-breaks', async () => {
    const { service, data } = setup()
    data.events = [
      makeEvent('re-low', { createdAt: '2026-01-01T01:00:00.000Z', updatedAt: '2026-01-01T09:00:00.000Z', currentSeverity: 'LOW' }),
      makeEvent('re-critical', { createdAt: '2026-01-01T02:00:00.000Z', updatedAt: '2026-01-01T08:00:00.000Z', currentSeverity: 'CRITICAL' }),
      makeEvent('re-high', { createdAt: '2026-01-01T03:00:00.000Z', updatedAt: '2026-01-01T09:00:00.000Z', currentSeverity: 'HIGH' }),
    ]
    data.cycles = []
    const created = await service.query({ queryType: 'RISK_EVENT', sort: 'CREATED_DESC' }, CONTEXT)
    expect(ids(created.items)).toEqual(['re-high', 're-critical', 're-low'])
    const severity = await service.query({ queryType: 'RISK_EVENT', sort: 'SEVERITY_DESC' }, CONTEXT)
    expect(ids(severity.items)).toEqual(['re-critical', 're-high', 're-low'])
  })

  it('rejects a sort outside the configured whitelist', async () => {
    const { service } = setup((config) => {
      config.queries.sortWhitelist = ['UPDATED_DESC']
    })
    await expectHarnessError(service.query({ queryType: 'RISK_EVENT', sort: 'CREATED_DESC' }, CONTEXT), 'VALIDATION_ERROR')
  })
})

describe('RiskQueryService pagination and limits', () => {
  it('defaults to configured risksDefault and honors explicit limits', async () => {
    const { service, data } = setup((config) => {
      config.queries.limits.risksDefault = 3
      config.queries.limits.risksMax = 5
    })
    data.events = Array.from({ length: 7 }, (_, index) => makeEvent(`re-${index + 1}`, {
      updatedAt: new Date(Date.UTC(2026, 0, 1, 0, index, 0)).toISOString(),
    }))
    data.cycles = []
    const defaults = await service.query({ queryType: 'RISK_EVENT' }, CONTEXT)
    expect(defaults.items).toHaveLength(3)
    expect(defaults.nextCursor).not.toBeNull()
    const explicit = await service.query({ queryType: 'RISK_EVENT', limit: 5 }, CONTEXT)
    expect(explicit.items).toHaveLength(5)
    await expectHarnessError(service.query({ queryType: 'RISK_EVENT', limit: 6 }, CONTEXT), 'LIMIT_EXCEEDED')
    await expectHarnessError(service.query({ queryType: 'RISK_EVENT', limit: 201 }, CONTEXT), 'LIMIT_EXCEEDED')
  })

  it('pages with a keyset cursor and rejects cursors from another query scope', async () => {
    const { service, data } = setup()
    data.events = Array.from({ length: 5 }, (_, index) => makeEvent(`re-${index + 1}`, {
      updatedAt: new Date(Date.UTC(2026, 0, 1, 0, index, 0)).toISOString(),
    }))
    data.cycles = []
    const first = await service.query({ queryType: 'RISK_EVENT', limit: 2 }, CONTEXT)
    expect(ids(first.items)).toEqual(['re-5', 're-4'])
    if (first.nextCursor === null) throw new Error('expected cursor')
    const second = await service.query({ queryType: 'RISK_EVENT', limit: 2, cursor: first.nextCursor }, CONTEXT)
    expect(ids(second.items)).toEqual(['re-3', 're-2'])
    if (second.nextCursor === null) throw new Error('expected cursor')
    const third = await service.query({ queryType: 'RISK_EVENT', limit: 2, cursor: second.nextCursor }, CONTEXT)
    expect(ids(third.items)).toEqual(['re-1'])
    expect(third.nextCursor).toBeNull()
    await expectHarnessError(service.query({
      queryType: 'RISK_EVENT',
      limit: 2,
      cursor: first.nextCursor,
      status: ['TRIGGERED'],
    }, CONTEXT), 'CURSOR_INVALID')
    await expectHarnessError(service.query({ queryType: 'RISK_EVENT', cursor: 'not-a-cursor' }, CONTEXT), 'CURSOR_INVALID')
  })
})

describe('RiskQueryService evidence redaction and side effects', () => {
  it('redacts evidence summaries, truncates to 512 characters, and omits raw content', async () => {
    const { service, data } = setup()
    const longSummary = 'customerId=a '.repeat(25)
    data.evidence = [
      makeEvidence('ev-pii', 're-1', 'cycle-re-1', {
        summary: longSummary,
        piiLevel: 'MASKED',
        contentRef: 'raw-content-body-should-not-leak',
      }),
      makeEvidence('ev-tokenized', 're-1', 'cycle-re-1', {
        summary: 'tokenized summary',
        piiLevel: 'TOKENIZED',
      }),
    ]
    const output = await service.query({ queryType: 'EVIDENCE_REF' }, CONTEXT)
    expect(output.redactionLevel).toBe('TOKENIZED')
    const summaries = output.evidenceSummaries ?? []
    expect(summaries).toHaveLength(2)
    for (const summary of summaries) {
      expect(summary.summary.length).toBeLessThanOrEqual(512)
      expect(summary.summary).not.toContain('alice@example.com')
      expect(summary.summary).not.toContain('customerId=a')
      expect(Object.keys(summary).sort()).toEqual([
        'computedAt', 'dataQuality', 'evidenceId', 'hash', 'piiTokenized', 'riskCycleId', 'riskEventId', 'severity', 'summary',
      ])
    }
    expect(JSON.stringify(output)).not.toContain('raw-content-body-should-not-leak')
    expect(JSON.stringify(output)).not.toContain('contentRef')
    expect(summaries.find(summary => summary.evidenceId === 'ev-tokenized')?.piiTokenized).toBe(true)
  })

  it('reports PARTIAL redaction when a masked summary is returned', async () => {
    const { service, data } = setup()
    data.evidence = [makeEvidence('ev-masked', 're-1', 'cycle-re-1', { summary: 'customerId=cust-123', piiLevel: 'MASKED' })]
    const output = await service.query({ queryType: 'EVIDENCE_REF' }, CONTEXT)
    expect(output.redactionLevel).toBe('PARTIAL')
    expect(output.evidenceSummaries?.[0]?.summary).toContain('customerId=[REDACTED]')
  })

  it('writes one audit record and never changes risk, cycle, attack, or evidence state', async () => {
    const { service, persistence, data } = setup()
    const before = structuredClone(data)
    await service.query({ queryType: 'RISK_EVENT', subjectId: 'svc-1', status: ['TRIGGERED'], limit: 10 }, CONTEXT)
    expect(persistence.readCalls).toBe(1)
    expect(persistence.writeCalls).toBe(1)
    expect(persistence.audits).toHaveLength(1)
    expect(persistence.audits[0]).toMatchObject({
      action: 'risk.query',
      actorType: 'AGENT',
      actorId: 'session-1',
      resultStatus: 'SUCCESS',
      objectRefs: [{ type: 'risk_query', id: 'RISK_EVENT' }],
      afterState: { queryType: 'RISK_EVENT', resultCount: 1, nextCursor: false, redactionLevel: 'NONE', errorCode: null },
    })
    expect(persistence.audits[0]?.paramsHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(JSON.stringify(persistence.audits[0])).not.toContain('svc-1')
    expect(data).toEqual(before)
  })

  it('audits rejected queries and exposes no raw content in the audit record', async () => {
    const { service, persistence } = setup((config) => {
      config.queries.limits.risksMax = 5
    })
    await expectHarnessError(service.query({ queryType: 'RISK_EVENT', limit: 6 }, CONTEXT), 'LIMIT_EXCEEDED')
    expect(persistence.audits).toHaveLength(1)
    expect(persistence.audits[0]).toMatchObject({ action: 'risk.query', resultStatus: 'REJECTED', afterState: { errorCode: 'LIMIT_EXCEEDED' } })
  })
})
