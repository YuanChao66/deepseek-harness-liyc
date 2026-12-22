/** Retention service behavior: archive before delete, SYSTEM audit records, PII token purge. */
import { describe, expect, it } from 'vitest'
import {
  RetentionService,
  type AuditPort,
  type ClockPort,
  type EvidenceArchivePort,
  type IdGeneratorPort,
  type LoggerPort,
  type PiiFieldPolicy,
  type PiiVaultPort,
  type RetentionArchiveResult,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { businessConfigSchema, type AuditRecord, type BusinessConfig, type Evidence } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { makeTestBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'

const NOW = '2026-02-01T00:00:00.000Z'

function evidence(overrides: Partial<Evidence> = {}): Evidence {
  return {
    schemaVersion: '1.0',
    createdAt: '2025-01-01T00:00:00.000Z',
    updatedAt: '2025-01-01T00:00:00.000Z',
    piiLevel: 'MASKED',
    auditRef: 'audit-ref-1',
    evidenceId: 'evidence-1',
    riskEventId: 'risk-event-1',
    riskCycleId: 'risk-cycle-1',
    evidenceType: 'RULE_HIT',
    ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
    metricRefs: [{ metricId: 'metric-1', metricVersion: '1', calculationVersion: '1' }],
    calculationVersion: '1',
    keyInputSnapshotRef: 'snapshot-input-1',
    relationRefs: [],
    sourceRefs: ['source:mysql'],
    summary: 'Rule hit summary',
    contentRef: 'content-1',
    contentHash: 'a'.repeat(64),
    dataQuality: {
      status: 'NORMAL',
      completeness: 1,
      freshness: null,
      parseErrorRate: 0,
      missingFields: [],
      reasons: [],
      sampledAt: '2025-01-01T00:00:00.000Z',
    },
    computedAt: '2025-01-01T00:00:00.000Z',
    ruleSetVersion: '1',
    scoreFormulaVersion: '1',
    version: 1,
    appendedAt: '2025-01-01T00:00:00.000Z',
    ...overrides,
  }
}

function businessConfig(): BusinessConfig {
  return businessConfigSchema.parse({
    ...makeTestBusinessConfig(),
    retention: {
      factsDays: 180,
      evidenceDays: 30,
      proposalDays: 180,
      reportDays: 365,
      auditDays: 730,
    },
  })
}

class FakePersistence {
  readonly events: string[] = []
  expired: Evidence[] = []
  removed = new Set<string>()
  async listEvidenceOlderThan(cutoff: string): Promise<Evidence[]> {
    this.events.push(`list:${cutoff}`)
    return this.expired
  }
  async deleteEvidenceWithAudit(evidenceId: string, version: number): Promise<boolean> {
    const key = `${evidenceId}:${version}`
    this.events.push(`delete:${key}`)
    if (this.removed.has(key)) return false
    this.removed.add(key)
    return true
  }
}

class FakeAudit implements AuditPort {
  readonly records: AuditRecord[] = []
  readonly events: string[] = []
  failAction: string | null = null
  async write(record: AuditRecord): Promise<void> {
    if (this.failAction === record.action) throw new Error('audit unavailable')
    this.records.push(record)
    this.events.push(`audit:${record.action}`)
  }
}

class FakeArchive implements EvidenceArchivePort {
  readonly events: string[] = []
  readonly records: Evidence[] = []
  async archiveEvidence(records: readonly Evidence[], generatedAt: string): Promise<RetentionArchiveResult> {
    this.events.push(`archive:${generatedAt}`)
    this.records.push(...records)
    return { path: `/tmp/evidence-archive-${generatedAt}.jsonl`, hash: 'b'.repeat(64), count: records.length }
  }
}

class FakeVault implements PiiVaultPort {
  expired: string[] = []
  readonly deleted: string[] = []
  policyFor(): PiiFieldPolicy | null { return null }
  redactValue(value: unknown): unknown { return value }
  redactText(text: string): string { return text }
  mask(): string { return '***' }
  hash(): string { return 'h_' + '0'.repeat(32) }
  tokenize(): string { return 'pii_' + '0'.repeat(32) }
  assertSafe(): void {}
  resolveToken(): string | null { return null }
  deleteToken(token: string): boolean {
    if (!this.expired.includes(token) || this.deleted.includes(token)) return false
    this.deleted.push(token)
    return true
  }
  listExpiredTokens(): string[] { return [...this.expired] }
}

class FakeLogger implements LoggerPort {
  readonly entries: { level: string; message: string; meta?: unknown }[] = []
  debug(message: string, meta?: unknown): void { this.entries.push({ level: 'debug', message, meta }) }
  info(message: string, meta?: unknown): void { this.entries.push({ level: 'info', message, meta }) }
  warn(message: string, meta?: unknown): void { this.entries.push({ level: 'warn', message, meta }) }
  error(message: string, meta?: unknown): void { this.entries.push({ level: 'error', message, meta }) }
}

function makeService(overrides: { config?: BusinessConfig | null; expired?: Evidence[]; purged?: string[] } = {}) {
  const persistence = new FakePersistence()
  persistence.expired = overrides.expired ?? [evidence(), evidence({ evidenceId: 'evidence-2', version: 2, piiLevel: 'TOKENIZED' })]
  const audit = new FakeAudit()
  const archive = new FakeArchive()
  const vault = new FakeVault()
  vault.expired = overrides.purged ?? []
  const logger = new FakeLogger()
  const clock: ClockPort = { now: () => NOW }
  let counter = 0
  const idGenerator: IdGeneratorPort = { nextId: prefix => `${prefix}_${++counter}` }
  const service = new RetentionService({
    persistence,
    audit,
    clock,
    idGenerator,
    logger,
    archive,
    businessConfig: () => overrides.config === undefined ? businessConfig() : overrides.config,
    vault,
  })
  return { service, persistence, audit, archive, vault, logger }
}

describe('RetentionService', () => {
  it('archives expired Evidence before deleting each version and writes SYSTEM audit records', async () => {
    const { service, persistence, audit, archive } = makeService()
    const result = await service.run()
    expect(result).toMatchObject({ expiredEvidence: 2, deletedEvidence: 2 })
    expect(result.archive).toMatchObject({ count: 2 })
    expect(result.purgedTokens).toEqual([])
    expect(persistence.events[0]).toBe('list:2026-01-02T00:00:00.000Z')
    expect(archive.events).toEqual([`archive:${NOW}`])
    expect(persistence.events.slice(1)).toEqual(['delete:evidence-1:1', 'delete:evidence-2:2'])
    expect(audit.records).toHaveLength(2)
    expect(audit.records[0]).toMatchObject({
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-retention',
      action: 'retention.evidence.delete',
      resultStatus: 'SUCCESS',
      piiLevel: 'MASKED',
      objectRefs: [{ type: 'evidence', id: 'evidence-1:1' }],
      beforeState: { evidenceId: 'evidence-1', version: 1, riskEventId: 'risk-event-1', riskCycleId: 'risk-cycle-1', appendedAt: '2025-01-01T00:00:00.000Z' },
      afterState: {
        evidenceId: 'evidence-1',
        version: 1,
        reason: 'retention_expired',
        archiveHash: 'b'.repeat(64),
      },
    })
    expect(audit.records[0]?.paramsHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(audit.records[1]).toMatchObject({ piiLevel: 'TOKENIZED', objectRefs: [{ type: 'evidence', id: 'evidence-2:2' }] })
    expect(audit.records[0]?.traceId).toBe(audit.records[0]?.auditId)
    expect(audit.records[0]?.requestId).toBe(audit.records[0]?.auditId)
  })

  it('writes a SYSTEM audit record when expired PII vault tokens are purged', async () => {
    const { service, audit, vault } = makeService({ expired: [], purged: ['pii_' + 'a'.repeat(32), 'pii_' + 'b'.repeat(32)] })
    const result = await service.run()
    expect(result).toMatchObject({ expiredEvidence: 0, deletedEvidence: 0, archive: null, purgedTokens: ['pii_' + 'a'.repeat(32), 'pii_' + 'b'.repeat(32)] })
    expect(vault.deleted).toHaveLength(2)
    expect(audit.records).toHaveLength(1)
    expect(audit.records[0]).toMatchObject({
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-retention',
      action: 'retention.pii_vault.purge',
      resultStatus: 'SUCCESS',
      piiLevel: 'TOKENIZED',
      objectRefs: [
        { type: 'pii_token', id: 'pii_' + 'a'.repeat(32) },
        { type: 'pii_token', id: 'pii_' + 'b'.repeat(32) },
      ],
      beforeState: { tokenCount: 2 },
      afterState: { purgedTokens: ['pii_' + 'a'.repeat(32), 'pii_' + 'b'.repeat(32)] },
    })
  })

  it('does not delete expired PII tokens when the purge audit write fails', async () => {
    const { service, audit, vault } = makeService({ expired: [], purged: ['pii_' + 'a'.repeat(32)] })
    audit.failAction = 'retention.pii_vault.purge'
    await expect(service.run()).rejects.toThrow('audit unavailable')
    expect(vault.deleted).toEqual([])
    expect(vault.expired).toEqual(['pii_' + 'a'.repeat(32)])
  })

  it('skips archiving, deletion, and audit records when nothing has expired', async () => {
    const { service, persistence, audit, archive, vault } = makeService({ expired: [] })
    const result = await service.run()
    expect(result).toEqual({ expiredEvidence: 0, deletedEvidence: 0, archive: null, purgedTokens: [] })
    expect(persistence.events).toEqual(['list:2026-01-02T00:00:00.000Z'])
    expect(archive.events).toEqual([])
    expect(audit.records).toEqual([])
    expect(vault.deleted).toEqual([])
  })

  it('does not emit a deletion audit record when the Evidence version is already gone', async () => {
    const { service, persistence, audit, archive } = makeService({ expired: [evidence()] })
    persistence.removed.add('evidence-1:1')
    const result = await service.run()
    expect(result).toMatchObject({ expiredEvidence: 1, deletedEvidence: 0 })
    expect(archive.events).toHaveLength(1)
    expect(audit.records).toEqual([])
  })

  it('fails with PLUGIN_NOT_READY before business configuration is active', async () => {
    const { service, persistence } = makeService({ config: null })
    await expect(service.run()).rejects.toMatchObject({ code: 'PLUGIN_NOT_READY' })
    expect(persistence.events).toEqual([])
  })

  it('logs a completion summary with retention counts', async () => {
    const { service, logger } = makeService()
    await service.run()
    expect(logger.entries).toHaveLength(1)
    expect(logger.entries[0]).toMatchObject({
      level: 'info',
      message: 'risk-monitor retention run completed',
      meta: { expiredEvidence: 2, deletedEvidence: 2, purgedTokenCount: 0, archiveHash: 'b'.repeat(64) },
    })
  })
})
