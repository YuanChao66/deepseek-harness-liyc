import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { PiiConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  EVIDENCE_APPEND_AUDIT_ACTION,
  EvidenceService,
  InMemoryEvidenceVault,
  type EvidenceDraft,
  type PersistencePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  T0,
  T1,
  makeEvidence,
  makeRiskCycle,
  makeRiskEvent,
  makeTransition,
} from './persistence-fixtures.ts'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

const PII: PiiConfig = {
  classes: [
    { piiClass: 'ACCOUNT', fields: ['accountId', 'email'], redaction: 'MASK', retentionDays: null },
    { piiClass: 'PHONE', fields: ['phone'], redaction: 'TOKENIZE', retentionDays: 30 },
  ],
}

const VAULT = new InMemoryEvidenceVault('integration-secret')

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-r5-integration-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

async function createAdapter(sqlitePath: string, now: () => string = () => T0): Promise<SqlitePersistenceAdapter> {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now)
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

function service(adapter: PersistencePort, now: () => string = () => T0): EvidenceService {
  return new EvidenceService({
    persistence: adapter,
    vault: VAULT,
    pii: PII,
    clock: { now },
  })
}

async function journalRecords(adapter: SqlitePersistenceAdapter, aggregateId: string) {
  return adapter.runReadSnapshot(reader => reader.listJournalRecords(aggregateId))
}

function failingPort(adapter: SqlitePersistenceAdapter): PersistencePort {
  const port: PersistencePort = Object.create(adapter)
  port.runWriteTransaction = async action =>
    adapter.runWriteTransaction(async (tx) => {
      await action(tx)
      throw new Error('injected commit failure')
    })
  return port
}

function draft(overrides: Partial<EvidenceDraft> = {}): EvidenceDraft {
  return {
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
    content: 'evidence-content',
    dataQuality: makeEvidence().dataQuality,
    computedAt: T0,
    ruleSetVersion: '1',
    scoreFormulaVersion: '1',
    ...overrides,
  }
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) {
    await adapter.close()
  }
  for (const dir of dirs.splice(0)) {
    await rm(dir, { recursive: true, force: true })
  }
})

describe('risk-monitor R5 evidence integration', () => {
  it('commits status transition, evidence, audit, and outbox in one transaction', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const result = await service(adapter).append({
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      evidence: draft(),
      transitions: [makeTransition()],
      actor: 'system',
    })

    expect(result.replayed).toBe(false)
    expect(result.evidence.version).toBe(1)
    expect(result.evidence.summary).toBe('Rule hit summary')
    expect(result.evidence.contentHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(result.audit.action).toBe(EVIDENCE_APPEND_AUDIT_ACTION)
    expect(result.audit.piiLevel).toBe('NONE')
    expect(result.outbox).toHaveLength(1)
    expect(result.outbox[0]).toMatchObject({
      outboxId: 'outbox-evidence-evidence-1-v1',
      status: 'PENDING',
      aggregateId: 'risk-event-1',
    })

    expect(await adapter.getRiskEvent('risk-event-1')).not.toBeNull()
    expect(await adapter.getRiskCycle('risk-cycle-1')).not.toBeNull()
    expect(await adapter.listRiskCycleTransitions('risk-cycle-1')).toHaveLength(1)
    expect(await adapter.listEvidence('risk-event-1')).toEqual([result.evidence])
    expect(await adapter.listAuditRecords(EVIDENCE_APPEND_AUDIT_ACTION)).toEqual([result.audit])
    expect(await adapter.listOutbox('risk-event-1')).toMatchObject(result.outbox)
    expect(result.journal.operationType).toBe('RISK_AGGREGATE_COMMIT')
  })

  it('rolls back every row when the transaction fails mid-commit', async () => {
    const adapter = await createAdapter(await tempDbPath())
    await expect(
      service(failingPort(adapter)).append({
        riskEvent: makeRiskEvent(),
        riskCycle: makeRiskCycle(),
        evidence: draft(),
        transitions: [makeTransition()],
        actor: 'system',
      }),
    ).rejects.toThrow('injected commit failure')

    expect(await adapter.getRiskEvent('risk-event-1')).toBeNull()
    expect(await adapter.getRiskCycle('risk-cycle-1')).toBeNull()
    expect(await adapter.listRiskCycleTransitions('risk-cycle-1')).toEqual([])
    expect(await adapter.listEvidence('risk-event-1')).toEqual([])
    expect(await adapter.listOutbox('risk-event-1')).toEqual([])
    expect(await adapter.listAuditRecords(EVIDENCE_APPEND_AUDIT_ACTION)).toEqual([])
    expect(await journalRecords(adapter, 'risk-event-1')).toEqual([])
  })

  it('keeps exactly one copy of evidence and audit after crash reopen and retry', async () => {
    const sqlitePath = await tempDbPath()
    const first = await createAdapter(sqlitePath)
    const committed = await service(first).append({
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      evidence: draft(),
      transitions: [makeTransition()],
      actor: 'system',
    })
    await first.close()

    const reopened = await createAdapter(sqlitePath)
    expect(await reopened.listEvidence('risk-event-1')).toEqual([committed.evidence])
    expect(await reopened.listAuditRecords(EVIDENCE_APPEND_AUDIT_ACTION)).toEqual([committed.audit])
    expect(await reopened.listOutbox('risk-event-1')).toMatchObject(committed.outbox)
    expect(await journalRecords(reopened, 'risk-event-1')).toHaveLength(1)

    const retried = await service(reopened).append({
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      evidence: draft(),
      transitions: [makeTransition()],
      actor: 'system',
    })
    expect(retried.replayed).toBe(true)
    expect(retried.evidence).toEqual(committed.evidence)
    expect(await reopened.listEvidence('risk-event-1')).toHaveLength(1)
    expect(await reopened.listAuditRecords(EVIDENCE_APPEND_AUDIT_ACTION)).toHaveLength(1)
    expect(await reopened.listOutbox('risk-event-1')).toHaveLength(1)
    expect(await journalRecords(reopened, 'risk-event-1')).toHaveLength(1)
  })

  it('keeps evidence when notification delivery fails', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const committed = await service(adapter).append({
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      evidence: draft(),
      transitions: [makeTransition()],
      actor: 'system',
    })
    const outboxId = committed.outbox[0]?.outboxId ?? ''
    const claimed = await adapter.claimOutbox(outboxId, T0)
    expect(claimed.kind).toBe('CLAIMED')
    const failed = await adapter.markOutboxFailed(outboxId, { retryable: true, nextAttemptAt: T1 })
    expect(failed.status).toBe('FAILED')
    expect(failed.attempts).toBe(1)

    expect(await adapter.listEvidence('risk-event-1')).toEqual([committed.evidence])
    expect(await adapter.listAuditRecords(EVIDENCE_APPEND_AUDIT_ACTION)).toEqual([committed.audit])
    expect(await adapter.listOutbox('risk-event-1')).toEqual([failed])
  })

  it('appends a superseding version with its own audit and outbox rows', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const r5 = service(adapter)
    const first = await r5.append({
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      evidence: draft(),
      transitions: [makeTransition()],
      actor: 'system',
    })
    const second = await r5.append({
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      evidence: draft({
        summary: 'Corrected rule hit summary',
        content: 'corrected-evidence-content',
        contentRef: 'content-2',
      }),
      actor: 'system',
      transitions: [],
    })

    expect(second.replayed).toBe(false)
    expect(second.evidence.version).toBe(2)
    expect(second.evidence.supersedes).toBe('evidence-1@1')
    expect(second.audit.beforeState).toEqual({ evidenceId: 'evidence-1', version: 1 })
    expect(second.evidence.contentHash).not.toBe(first.evidence.contentHash)
    const rows = await adapter.listEvidence('risk-event-1')
    expect(rows.map(row => row.version)).toEqual([1, 2])
    expect(await adapter.listAuditRecords(EVIDENCE_APPEND_AUDIT_ACTION)).toHaveLength(2)
    expect(await adapter.listOutbox('risk-event-1')).toHaveLength(2)
    expect(await journalRecords(adapter, 'risk-event-1')).toHaveLength(2)

    await expect(
      r5.append({
        riskEvent: makeRiskEvent(),
        riskCycle: makeRiskCycle(),
        evidence: draft({ version: 1, summary: 'In-place overwrite attempt' }),
        actor: 'system',
      }),
    ).rejects.toThrow(/cannot be overwritten in place/u)
    expect(await adapter.listEvidence('risk-event-1')).toHaveLength(2)
  })

  it('redacts summary PII before persisting evidence and records the derived PII level', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const committed = await service(adapter).append({
      riskEvent: makeRiskEvent(),
      riskCycle: makeRiskCycle(),
      evidence: draft({ summary: 'accountId=acct-123 phone=13800138000' }),
      transitions: [makeTransition()],
      actor: 'system',
    })

    expect(committed.evidence.summary).not.toContain('acct-123')
    expect(committed.evidence.summary).not.toContain('13800138000')
    expect(committed.evidence.summary).toContain('accountId=***')
    expect(committed.evidence.piiLevel).toBe('TOKENIZED')
    expect(committed.audit.piiLevel).toBe('TOKENIZED')
    const persisted = await adapter.listEvidence('risk-event-1')
    expect(persisted[0]?.summary).toBe(committed.evidence.summary)
  })
})
