import { afterEach, describe, expect, it } from 'vitest'
import { mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { hashAuditParams } from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqliteAuditAdapter,
  SqlitePersistenceAdapter,
  exportAuditRecords,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { SQLITE_SCHEMA_VERSION } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { RecordingLogger } from '@deepseek-ai/dsh-risk-monitor-testkit'
import {
  T0,
  T1,
  makeAuditRecord,
  makeEvidence,
  makeRiskCycle,
  makeRiskEvent,
} from './persistence-fixtures.ts'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-audit-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

async function createAdapter(sqlitePath: string): Promise<SqlitePersistenceAdapter> {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, () => T0)
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

async function withRawDb<T>(sqlitePath: string, action: (db: DatabaseSync) => T): Promise<T> {
  mkdirSync(dirname(sqlitePath), { recursive: true })
  const db = new DatabaseSync(sqlitePath)
  try {
    return action(db)
  } finally {
    db.close()
  }
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

describe('SqliteAuditAdapter and append-only audit persistence', () => {
  it('persists every AuditRecord field, separates AGENT/ADMIN/SYSTEM actors, and queries with filters', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const logger = new RecordingLogger()
    const audit = new SqliteAuditAdapter({ persistence: () => adapter, logger })
    const agent = makeAuditRecord({
      auditId: 'audit-agent',
      actorType: 'AGENT',
      actorId: 'session-1',
      action: 'tool.get_risk_summary',
      objectRefs: [{ type: 'risk_event', id: 'risk-event-1' }],
      paramsHash: hashAuditParams({ riskEventId: 'risk-event-1' }),
      resultStatus: 'SUCCESS',
      at: T0,
      traceId: 'trace-agent',
      requestId: 'request-agent',
      configSnapshotId: 'cfg-1',
      beforeState: { state: 'before' },
      afterState: { state: 'after' },
      piiLevel: 'TOKENIZED',
    })
    const admin = makeAuditRecord({
      auditId: 'audit-admin',
      actorType: 'ADMIN',
      actorId: 'operator-1',
      action: 'admin.command.rejected',
      objectRefs: [{ type: 'admin_command', id: 'cmd-1' }],
      paramsHash: hashAuditParams({ commandId: 'cmd-1' }),
      resultStatus: 'REJECTED',
      at: T1,
      traceId: 'cmd-1',
      requestId: 'cmd-1',
      configSnapshotId: null,
      afterState: { result: 'REJECTED', code: 'AUTHORIZATION_ERROR' },
    })
    const system = makeAuditRecord({
      auditId: 'audit-system',
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-host',
      action: 'credential.resolve',
      objectRefs: [{ type: 'credential_reference', id: 'RISK_MONITOR_MYSQL_RO' }],
      paramsHash: hashAuditParams({ reference: 'RISK_MONITOR_MYSQL_RO' }),
      resultStatus: 'SUCCESS',
      at: T1,
      traceId: 'audit-system',
      requestId: 'audit-system',
      configSnapshotId: 'cfg-1',
      piiLevel: 'MASKED',
    })
    await audit.write(agent)
    await audit.write(admin)
    await audit.write(system)

    expect(logger.entries.filter(entry => entry.message === 'risk-monitor audit')).toHaveLength(3)
    const all = await adapter.queryAuditRecords()
    expect(all).toHaveLength(3)
    expect(all[0]).toMatchObject({
      auditId: 'audit-agent',
      schemaVersion: '1.0',
      actorType: 'AGENT',
      actorId: 'session-1',
      action: 'tool.get_risk_summary',
      objectRefs: [{ type: 'risk_event', id: 'risk-event-1' }],
      paramsHash: agent.paramsHash,
      resultStatus: 'SUCCESS',
      beforeState: { state: 'before' },
      afterState: { state: 'after' },
      at: T0,
      traceId: 'trace-agent',
      requestId: 'request-agent',
      configSnapshotId: 'cfg-1',
      piiLevel: 'TOKENIZED',
      createdAt: T0,
      updatedAt: T0,
      auditRef: 'audit-agent',
    })
    expect(all.map(record => record.actorType)).toEqual(['AGENT', 'ADMIN', 'SYSTEM'])
    expect(await adapter.queryAuditRecords({ actorType: 'AGENT' })).toHaveLength(1)
    expect(await adapter.queryAuditRecords({ actorId: 'operator-1' })).toMatchObject([{ auditId: 'audit-admin' }])
    expect(await adapter.queryAuditRecords({ action: 'credential.resolve' })).toMatchObject([{ auditId: 'audit-system' }])
    expect(await adapter.queryAuditRecords({ from: T1 })).toHaveLength(2)
    expect(await adapter.queryAuditRecords({ to: T0 })).toHaveLength(0)
    expect(await adapter.queryAuditRecords({ to: T1 })).toMatchObject([{ auditId: 'audit-agent' }])
    expect(await adapter.queryAuditRecords({ limit: 1 })).toHaveLength(1)
  })

  it('treats identical re-appends as idempotent and rejects conflicting records with the same auditId', async () => {
    const adapter = await createAdapter(await tempDbPath())
    const audit = new SqliteAuditAdapter({ persistence: () => adapter, logger: new RecordingLogger() })
    const record = makeAuditRecord({ auditId: 'audit-dup', action: 'tool.same' })
    await audit.write(record)
    await audit.write(record)
    expect(await adapter.queryAuditRecords()).toHaveLength(1)
    await expect(audit.write(makeAuditRecord({ auditId: 'audit-dup', action: 'tool.changed' })))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_AUDIT_CONFLICT' })
    expect(await adapter.queryAuditRecords()).toHaveLength(1)
  })

  it('propagates persistence failures so audit-dependent operations can fail closed', async () => {
    const logger = new RecordingLogger()
    const audit = new SqliteAuditAdapter({
      persistence: () => ({
        appendAuditRecord: () => Promise.reject(new HarnessError('disk full', 'RISK_MONITOR_STORAGE_ERROR')),
      }),
      logger,
    })
    await expect(audit.write(makeAuditRecord())).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    expect(logger.entries).toHaveLength(1)
  })

  it('exports deterministic JSON and JSONL with schema version, hash, and generation time', () => {
    const records = [
      makeAuditRecord({ auditId: 'audit-1', action: 'tool.one' }),
      makeAuditRecord({ auditId: 'audit-2', action: 'tool.two', at: T1 }),
    ]
    const json = exportAuditRecords(records, { format: 'json', generatedAt: T0 })
    expect(json.schemaVersion).toBe(SQLITE_SCHEMA_VERSION)
    expect(json.generatedAt).toBe(T0)
    expect(json.hash).toMatch(/^[0-9a-f]{64}$/u)
    expect(JSON.parse(json.content)).toMatchObject({ schemaVersion: SQLITE_SCHEMA_VERSION, generatedAt: T0, records })
    const jsonl = exportAuditRecords(records, { format: 'jsonl', generatedAt: T0 })
    const lines = jsonl.content.trim().split('\n')
    expect(lines).toHaveLength(2)
    expect(JSON.parse(lines[0] ?? '{}')).toMatchObject({ auditId: 'audit-1' })
    expect(jsonl.hash).toBe(json.hash)
    expect(exportAuditRecords(records, { format: 'json', generatedAt: T0 }).hash).toBe(json.hash)
  })

  it('blocks physical audit and Evidence updates/deletes without an audit record', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = await createAdapter(sqlitePath)
    await adapter.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle())
      tx.insertEvidence(makeEvidence())
    })
    await withRawDb(sqlitePath, (db) => {
      expect(() => db.prepare('DELETE FROM evidence WHERE evidence_id = ? AND version = ?').run('evidence-1', 1))
        .toThrow(/evidence physical delete requires retention audit/u)
      expect(() => db.prepare("UPDATE evidence SET summary = 'changed' WHERE evidence_id = ?").run('evidence-1'))
        .toThrow(/evidence is append-only/u)
    })
    const audit = new SqliteAuditAdapter({ persistence: () => adapter, logger: new RecordingLogger() })
    await audit.write(makeAuditRecord({ auditId: 'audit-keep' }))
    await withRawDb(sqlitePath, (db) => {
      expect(() => db.prepare("UPDATE audit_log SET action = 'tampered' WHERE audit_id = ?").run('audit-keep'))
        .toThrow(/audit_log is append-only/u)
      expect(() => db.prepare('DELETE FROM audit_log WHERE audit_id = ?').run('audit-keep'))
        .toThrow(/audit_log is append-only/u)
    })
  })

  it('deletes expired Evidence only together with a retention audit record and lists expired versions', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = await createAdapter(sqlitePath)
    const oldEvidence = makeEvidence({ evidenceId: 'evidence-old', appendedAt: '2025-01-01T00:00:00.000Z' })
    const newEvidence = makeEvidence({ evidenceId: 'evidence-new', version: 2, appendedAt: T1 })
    await adapter.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent())
      tx.putRiskCycle(makeRiskCycle())
      tx.insertEvidence(oldEvidence)
      tx.insertEvidence(newEvidence)
    })
    const expired = await adapter.listEvidenceOlderThan('2026-01-01T00:00:00.000Z')
    expect(expired.map(item => item.evidenceId)).toEqual(['evidence-old'])
    const retentionAudit = makeAuditRecord({
      auditId: 'audit-retention',
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-retention',
      action: 'retention.evidence.delete',
      objectRefs: [{ type: 'evidence', id: 'evidence-old:1' }],
      resultStatus: 'SUCCESS',
      afterState: { evidenceId: 'evidence-old', version: 1, reason: 'retention_expired' },
    })
    expect(await adapter.deleteEvidenceWithAudit('evidence-old', 1, retentionAudit)).toBe(true)
    expect(await adapter.listEvidence('risk-event-1')).toMatchObject([{ evidenceId: 'evidence-new' }])
    expect(await adapter.queryAuditRecords({ action: 'retention.evidence.delete' })).toMatchObject([{ auditId: 'audit-retention' }])
    expect(await adapter.deleteEvidenceWithAudit('evidence-old', 1, retentionAudit)).toBe(false)
  })
})
