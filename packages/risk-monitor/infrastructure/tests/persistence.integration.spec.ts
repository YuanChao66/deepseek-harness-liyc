import { afterEach, describe, expect, it } from 'vitest'
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  SCHEMA_V1_DDL,
  type SchemaMigration,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  PersistenceTransactionCoordinator,
  RISK_AGGREGATE_JOURNAL_ACTION,
  RiskMonitorLockConflictError,
  type RiskAggregateCommit,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  DirectoryLockAdapter,
  SqlitePersistenceAdapter,
  runRecoveryDrill,
  type SqlitePersistenceOptions,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  HASH_A,
  T0,
  T1,
  T2,
  T3,
  T4,
  makeAttackEvent,
  makeAttackEventLink,
  makeEvidence,
  makeInspectionCycle,
  makeOutbox,
  makeRiskCycle,
  makeRiskEvent,
  makeTask,
  makeTransition,
} from './persistence-fixtures.ts'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-p2-integration-'))
  dirs.push(dir)
  return dir
}

async function tempDbPath(): Promise<string> {
  return join(await tempDir(), 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, now: () => string = () => T0, options?: SqlitePersistenceOptions): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now, options)
  adapters.push(adapter)
  return adapter
}

function deferred<T = void>(): { promise: Promise<T>; resolve: (value: T | PromiseLike<T>) => void } {
  let resolve!: (value: T | PromiseLike<T>) => void
  const promise = new Promise<T>((resolver) => { resolve = resolver })
  return { promise, resolve }
}

function makeCommit(): RiskAggregateCommit {
  return {
    riskEvent: makeRiskEvent(),
    riskCycle: makeRiskCycle(),
    transitions: [makeTransition()],
    evidence: [makeEvidence()],
    attackEvents: [makeAttackEvent()],
    attackEventLinks: [makeAttackEventLink()],
    outbox: [makeOutbox()],
    journal: { actor: 'system', at: T0 },
  }
}

function makeOtherCommit(): RiskAggregateCommit {
  return {
    riskEvent: makeRiskEvent({
      riskEventId: 'risk-event-2',
      subjectId: 'account-2',
      activeRiskCycleId: 'risk-cycle-2',
      riskCycleIds: ['risk-cycle-2'],
    }),
    riskCycle: makeRiskCycle({ riskCycleId: 'risk-cycle-2', riskEventId: 'risk-event-2' }),
    transitions: [makeTransition({ transitionId: 'transition-2', riskCycleId: 'risk-cycle-2' })],
    evidence: [makeEvidence({ evidenceId: 'evidence-2', riskEventId: 'risk-event-2', riskCycleId: 'risk-cycle-2' })],
    attackEvents: [],
    attackEventLinks: [],
    outbox: [makeOutbox({ outboxId: 'outbox-2', aggregateId: 'risk-event-2' })],
    journal: { actor: 'system', at: T0 },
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

describe('risk-monitor P2 persistence integration', () => {
  it('keeps one copy of every fact when a committed WAL is reopened and replayed after a crash', async () => {
    const dir = await tempDir()
    const sqlitePath = join(dir, 'data', 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const commit = makeCommit()
    const first = await new PersistenceTransactionCoordinator(adapter).commitRiskAggregate(commit)
    expect(first.replayed).toBe(false)
    expect(first.journal).toMatchObject({ aggregateId: 'risk-event-1', beforeVersion: 0, afterVersion: 1 })
    const crashDir = join(dir, 'crash')
    mkdirSync(crashDir, { recursive: true })
    const crashDb = join(crashDir, 'risk-monitor.sqlite')
    copyFileSync(sqlitePath, crashDb)
    if (existsSync(`${sqlitePath}-wal`)) copyFileSync(`${sqlitePath}-wal`, `${crashDb}-wal`)
    const recovered = createAdapter(crashDb)
    await recovered.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(recovered)
    const replay = await coordinator.commitRiskAggregate(commit)
    expect(replay.replayed).toBe(true)
    expect(replay.journal.journalId).toBe(first.journal.journalId)
    expect(await recovered.listEvidence('risk-event-1', 'risk-cycle-1')).toHaveLength(1)
    expect(await recovered.listRiskCycleTransitions('risk-cycle-1')).toHaveLength(1)
    expect(await recovered.listOutbox('risk-event-1')).toHaveLength(1)
    expect(await recovered.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toHaveLength(1)
    const verification = await coordinator.verifyJournal()
    expect(verification.valid).toBe(true)
    expect(verification.records).toHaveLength(1)
  })

  it('commits a batch of risk aggregates atomically across reopen and replays without duplicates', async () => {
    const dir = await tempDir()
    const sqlitePath = join(dir, 'data', 'risk-monitor.sqlite')
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const first = makeCommit()
    const second = makeOtherCommit()
    const results = await new PersistenceTransactionCoordinator(adapter).commitRiskAggregates([first, second])
    expect(results.map(result => result.replayed)).toEqual([false, false])
    await adapter.close()
    const reopened = createAdapter(sqlitePath)
    await reopened.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(reopened)
    expect(await coordinator.replayJournal()).toEqual(results.map(result => result.journal))
    expect(await reopened.getRiskEvent('risk-event-1')).not.toBeNull()
    expect(await reopened.getRiskEvent('risk-event-2')).not.toBeNull()
    expect(await reopened.listEvidence('risk-event-1')).toHaveLength(1)
    expect(await reopened.listEvidence('risk-event-2')).toHaveLength(1)
    const replay = await coordinator.commitRiskAggregates([first, second])
    expect(replay.map(result => result.replayed)).toEqual([true, true])
    expect(await reopened.listEvidence('risk-event-1')).toHaveLength(1)
    expect(await reopened.listEvidence('risk-event-2')).toHaveLength(1)
    expect(await reopened.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toHaveLength(2)
  })

  it('keeps uncommitted work invisible and leaves no facts after a crash before commit', async () => {
    const sqlitePath = await tempDbPath()
    const setup = createAdapter(sqlitePath)
    await setup.openAndMigrate()
    await setup.close()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const event = makeRiskEvent({ riskEventId: 'risk-event-uncommitted' })
    const raw = new DatabaseSync(sqlitePath)
    try {
      raw.exec('BEGIN IMMEDIATE')
      raw.prepare(
        'INSERT INTO risk_event (risk_event_id, subject_type, subject_id, risk_type, first_detected_at, last_detected_at, current_severity, active_risk_cycle_id, risk_cycle_ids_json, data_quality_json, source_refs_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ).run(
        event.riskEventId,
        event.subjectType,
        event.subjectId,
        event.riskType,
        event.firstDetectedAt,
        event.lastDetectedAt,
        event.currentSeverity ?? null,
        event.activeRiskCycleId ?? null,
        JSON.stringify(event.riskCycleIds),
        JSON.stringify(event.dataQuality),
        JSON.stringify(event.sourceRefs),
        event.createdAt,
        event.updatedAt,
      )
      expect(await adapter.getRiskEvent('risk-event-uncommitted')).toBeNull()
    } finally {
      raw.close()
    }
    expect(await adapter.getRiskEvent('risk-event-uncommitted')).toBeNull()
    await expect(adapter.runWriteTransaction(async (tx) => {
      tx.putRiskEvent(makeRiskEvent({ riskEventId: 'risk-event-rolled-back' }))
      expect(await adapter.getRiskEvent('risk-event-rolled-back')).toBeNull()
      throw new Error('simulated crash before commit')
    })).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    expect(await adapter.getRiskEvent('risk-event-rolled-back')).toBeNull()
  })

  it('serves stable WAL snapshot reads while a write transaction commits', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await new PersistenceTransactionCoordinator(adapter).commitRiskAggregate(makeCommit())
    const started = deferred()
    const release = deferred()
    const snapshotPromise = adapter.runReadSnapshot(async (reader) => {
      const before = reader.getRiskEvent('risk-event-1')
      started.resolve()
      await release.promise
      return {
        before,
        after: reader.getRiskEvent('risk-event-1'),
        cycleAfter: reader.getRiskCycle('risk-cycle-1'),
      }
    })
    await started.promise
    await adapter.runWriteTransaction((tx) => {
      tx.putRiskEvent(makeRiskEvent({ currentSeverity: 'CRITICAL', lastDetectedAt: T1, updatedAt: T1 }))
      tx.putRiskCycle(makeRiskCycle({ status: 'ONGOING', score: 95, updatedAt: T1 }))
    })
    expect((await adapter.getRiskEvent('risk-event-1'))?.currentSeverity).toBe('CRITICAL')
    release.resolve()
    const snapshot = await snapshotPromise
    expect(snapshot.before?.currentSeverity).toBe('HIGH')
    expect(snapshot.after?.currentSeverity).toBe('HIGH')
    expect(snapshot.after?.updatedAt).toBe(T0)
    expect(snapshot.cycleAfter?.status).toBe('TRIGGERED')
    const fresh = await adapter.runReadSnapshot(reader => ({
      event: reader.getRiskEvent('risk-event-1'),
      cycle: reader.getRiskCycle('risk-cycle-1'),
    }))
    expect(fresh.event?.currentSeverity).toBe('CRITICAL')
    expect(fresh.cycle?.status).toBe('ONGOING')
  })

  it('coordinates interrupted work on startup in task-first order without re-executing side effects', async () => {
    const sqlitePath = await tempDbPath()
    const first = createAdapter(sqlitePath, () => T0)
    await first.openAndMigrate()
    await first.putTask(makeTask())
    expect((await first.claimTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T2, now: T0 })).kind).toBe('CLAIMED')
    await first.enqueueOutbox(makeOutbox())
    expect((await first.claimOutbox('outbox-1', T0)).kind).toBe('CLAIMED')
    expect((await first.receiveInbox({
      inboxId: 'inbox-1',
      source: 'notification',
      messageId: 'message-1',
      payloadHash: HASH_A,
      receivedAt: T0,
    })).kind).toBe('RECEIVED')
    await first.putInspectionCycle(makeInspectionCycle({ status: 'RUNNING' }))
    await first.close()
    const second = createAdapter(sqlitePath, () => T3)
    await second.openAndMigrate()
    const summary = await second.restore()
    expect(summary).toMatchObject({
      pendingTaskIds: ['task-1'],
      pendingOutboxIds: ['outbox-1'],
      pendingInboxIds: ['inbox-1'],
      pendingCycleIds: ['cycle-1'],
      expiredLeaseTaskIds: ['task-1'],
    })
    expect((await second.getTask('task-1'))?.status).toBe('RUNNING')
    expect((await second.getOutbox('outbox-1'))?.status).toBe('PROCESSING')
    expect((await second.getInspectionCycle('cycle-1'))?.status).toBe('RUNNING')
    await second.rebuildIndexes()
    await second.coordinateRecovery(summary)
    const task = await second.getTask('task-1')
    expect(task).toMatchObject({
      status: 'UNKNOWN',
      leaseOwner: null,
      leaseExpiresAt: null,
      attempt: 1,
      error: { code: 'TASK_INTERRUPTED' },
    })
    const outbox = await second.getOutbox('outbox-1')
    expect(outbox).toMatchObject({ status: 'UNKNOWN', attempts: 1 })
    expect(outbox?.deliveredAt ?? null).toBeNull()
    expect((await second.getInbox('inbox-1'))?.status).toBe('RECEIVED')
    const cycle = await second.getInspectionCycle('cycle-1')
    expect(cycle).toMatchObject({ status: 'UNKNOWN', error: { code: 'CYCLE_INTERRUPTED' } })
    const recoveryAudits = (await second.listAuditRecords()).filter(record => record.action.startsWith('recovery.'))
    expect(recoveryAudits.map(record => record.action)).toEqual([
      'recovery.task_coordinated',
      'recovery.outbox_coordinated',
      'recovery.inbox_coordinated',
      'recovery.cycle_coordinated',
    ])
    expect(recoveryAudits[0]?.afterState).toMatchObject({ status: 'UNKNOWN', decision: 'COORDINATE_BY_IDEMPOTENCY' })
    expect(recoveryAudits[1]?.afterState).toMatchObject({ status: 'UNKNOWN', decision: 'COORDINATE_BY_IDEMPOTENCY' })
    expect(recoveryAudits[2]?.afterState).toMatchObject({ status: 'RECEIVED', decision: 'PROCESS_IDEMPOTENTLY' })
    expect(recoveryAudits[3]?.afterState).toMatchObject({ status: 'UNKNOWN', decision: 'COORDINATE_BY_IDEMPOTENCY' })
    expect((await second.claimTaskLease({ taskId: 'task-1', owner: 'worker-2', leaseExpiresAt: T4, now: T3 })).kind).toBe('CONFLICT')
  })

  it('cancels a running task cooperatively at a worker checkpoint and keeps CANCELLED terminal', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await adapter.putTask(makeTask())
    expect((await adapter.claimTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T2, now: T0 })).kind).toBe('CLAIMED')
    const requested = await adapter.requestTaskCancel({ taskId: 'task-1', reason: 'operator requested', requestedAt: T1 })
    expect(requested).toMatchObject({
      status: 'RUNNING',
      cancelRequestedAt: T1,
      cancelReason: 'operator requested',
      leaseOwner: 'worker-1',
    })
    expect((await adapter.claimTaskLease({ taskId: 'task-1', owner: 'worker-2', leaseExpiresAt: T3, now: T1 })).kind).toBe('CONFLICT')
    const cancelled = await adapter.checkpointTaskCancellation({ taskId: 'task-1', owner: 'worker-1', finishedAt: T2 })
    expect(cancelled).toMatchObject({
      status: 'CANCELLED',
      finishedAt: T2,
      leaseOwner: null,
      leaseExpiresAt: null,
      error: { code: 'CANCELLED_BY_OPERATOR' },
    })
    const repeated = await adapter.checkpointTaskCancellation({ taskId: 'task-1', owner: 'worker-1', finishedAt: T3 })
    expect(repeated).toMatchObject({ status: 'CANCELLED', finishedAt: T2 })
    const lateRequest = await adapter.requestTaskCancel({ taskId: 'task-1', reason: 'too late', requestedAt: T3 })
    expect(lateRequest).toMatchObject({ status: 'CANCELLED', cancelReason: 'operator requested' })
    expect((await adapter.claimTaskLease({ taskId: 'task-1', owner: 'worker-3', leaseExpiresAt: T4, now: T3 })).kind).toBe('CONFLICT')
    const taskAudits = (await adapter.listAuditRecords()).filter(record => record.action.startsWith('task.'))
    expect(taskAudits.map(record => record.action)).toEqual(['task.lease_claimed', 'task.cancel_requested', 'task.cancelled'])
  })

  it('creates a pre-migration backup that passes a recovery drill to the current schema', async () => {
    const dir = await tempDir()
    const sqlitePath = join(dir, 'data', 'risk-monitor.sqlite')
    const baseMigrations: readonly SchemaMigration[] = [{ version: 1, name: 'initial', ddl: SCHEMA_V1_DDL }]
    const v2Migrations: readonly SchemaMigration[] = [
      ...baseMigrations,
      { version: 2, name: 'add_marker', ddl: 'CREATE TABLE marker (id TEXT PRIMARY KEY)' },
    ]
    const initial = createAdapter(sqlitePath, () => T0, { migrations: baseMigrations })
    await initial.openAndMigrate()
    await new PersistenceTransactionCoordinator(initial).commitRiskAggregate({ ...makeCommit(), outbox: [] })
    await initial.close()
    const migrated = createAdapter(sqlitePath, () => T1, { migrations: v2Migrations })
    await migrated.openAndMigrate()
    const backupPath = migrated.lastBackupPath
    expect(backupPath).not.toBeNull()
    if (backupPath === null) throw new Error('expected a pre-migration backup')
    expect(existsSync(backupPath)).toBe(true)
    const backupDb = new DatabaseSync(backupPath, { readOnly: true })
    try {
      expect(backupDb.prepare('SELECT MAX(version) AS version FROM schema_migration').get()).toMatchObject({ version: 1 })
      expect(backupDb.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'marker'").get()).toBeUndefined()
      expect(backupDb.prepare('SELECT COUNT(*) AS count FROM risk_event').get()).toMatchObject({ count: 1 })
      expect(backupDb.prepare('SELECT COUNT(*) AS count FROM evidence').get()).toMatchObject({ count: 1 })
    } finally {
      backupDb.close()
    }
    const currentDb = new DatabaseSync(sqlitePath, { readOnly: true })
    try {
      expect(currentDb.prepare('SELECT MAX(version) AS version FROM schema_migration').get()).toMatchObject({ version: 2 })
      expect(currentDb.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'marker'").get()).toBeDefined()
    } finally {
      currentDb.close()
    }
    const targetPath = join(dir, 'drill', 'restored.sqlite')
    const drill = await runRecoveryDrill({ backupPath, targetPath, now: () => T1 })
    expect(drill.ok).toBe(true)
    expect(drill.schemaVersion).toBe(4)
    expect(drill.integrityCheck).toBe('ok')
    expect(drill.foreignKeyViolations).toBe(0)
    expect(drill.tableCounts.risk_event).toBe(1)
    expect(drill.tableCounts.risk_cycle).toBe(1)
    expect(drill.tableCounts.evidence).toBe(1)
    expect(drill.backupHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(drill.restoredHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(drill.backupPath).toBe(backupPath)
    expect(drill.targetPath).toBe(targetPath)
  })

  it('migrates a real v1 database to the current schema with a backup and active append-only guards', async () => {
    const dir = await tempDir()
    const sqlitePath = join(dir, 'data', 'risk-monitor.sqlite')
    mkdirSync(dirname(sqlitePath), { recursive: true })
    const checksum = createHash('sha256').update(SCHEMA_V1_DDL).digest('hex')
    const initial = new DatabaseSync(sqlitePath)
    try {
      initial.exec(SCHEMA_V1_DDL)
      initial.prepare('INSERT INTO schema_migration (version, name, applied_at, checksum) VALUES (?, ?, ?, ?)').run(1, 'initial', T0, checksum)
      initial.prepare(
        'INSERT INTO audit_log (audit_id, actor_type, actor_id, action, object_refs_json, params_hash, result_status, before_state_json, after_state_json, at, trace_id, request_id, config_snapshot_id, pii_level) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ).run('audit-v1', 'SYSTEM', 'risk-monitor-host', 'plugin.started', '[]', 'a'.repeat(64), 'SUCCESS', null, null, T0, 'trace-v1', 'request-v1', null, 'NONE')
    } finally {
      initial.close()
    }
    const migrated = createAdapter(sqlitePath, () => T1)
    await migrated.openAndMigrate()
    const backupPath = migrated.lastBackupPath
    expect(backupPath).not.toBeNull()
    if (backupPath === null) throw new Error('expected a pre-migration backup')
    const backupDb = new DatabaseSync(backupPath, { readOnly: true })
    try {
      expect(backupDb.prepare('SELECT MAX(version) AS version FROM schema_migration').get()).toMatchObject({ version: 1 })
      expect(backupDb.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_audit_log_no_update'").get()).toBeUndefined()
    } finally {
      backupDb.close()
    }
    const currentDb = new DatabaseSync(sqlitePath)
    try {
      expect(currentDb.prepare('SELECT version FROM schema_migration ORDER BY version').all()).toEqual([{ version: 1 }, { version: 2 }, { version: 3 }, { version: 4 }])
      expect(currentDb.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name IN ('trg_audit_log_no_update', 'trg_audit_log_no_delete', 'trg_evidence_no_update', 'trg_evidence_delete_requires_audit') ORDER BY name").all())
        .toEqual([
          { name: 'trg_audit_log_no_delete' },
          { name: 'trg_audit_log_no_update' },
          { name: 'trg_evidence_delete_requires_audit' },
          { name: 'trg_evidence_no_update' },
        ])
      expect(() => currentDb.prepare("UPDATE audit_log SET action = 'tampered' WHERE audit_id = 'audit-v1'").run()).toThrow(/audit_log is append-only/u)
      expect(() => currentDb.prepare("DELETE FROM audit_log WHERE audit_id = 'audit-v1'").run()).toThrow(/audit_log is append-only/u)
    } finally {
      currentDb.close()
    }
    expect(await migrated.queryAuditRecords({ action: 'plugin.started' })).toMatchObject([{ auditId: 'audit-v1' }])
  })

  it('exports every table as deterministic JSON and JSONL with a canonical hash', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await new PersistenceTransactionCoordinator(adapter).commitRiskAggregate(makeCommit())
    const json = await adapter.exportData({ format: 'json', generatedAt: T0 })
    expect(json).toMatchObject({ schemaVersion: 4, generatedAt: T0, format: 'json' })
    expect(json.hash).toMatch(/^[0-9a-f]{64}$/u)
    const parsed = JSON.parse(json.content) as {
      schemaVersion: number
      generatedAt: string
      hash: string
      tables: Record<string, Array<Record<string, unknown>>>
    }
    expect(parsed.schemaVersion).toBe(4)
    expect(parsed.generatedAt).toBe(T0)
    expect(parsed.hash).toBe(json.hash)
    expect(parsed.tables.risk_event).toHaveLength(1)
    expect(parsed.tables.risk_cycle).toHaveLength(1)
    expect(parsed.tables.risk_cycle_transition).toHaveLength(1)
    expect(parsed.tables.evidence).toHaveLength(1)
    expect(parsed.tables.attack_event).toHaveLength(1)
    expect(parsed.tables.attack_event_link).toHaveLength(1)
    expect(parsed.tables.outbox).toHaveLength(1)
    expect(parsed.tables.audit_log).toHaveLength(1)
    expect(parsed.tables.risk_event_history).toHaveLength(0)
    const jsonl = await adapter.exportData({ format: 'jsonl', generatedAt: T0 })
    expect(jsonl.hash).toBe(json.hash)
    expect(jsonl.content.endsWith('\n')).toBe(true)
    const rows = jsonl.content.trimEnd().split('\n').map(line => JSON.parse(line) as Record<string, unknown>)
    expect(rows[0]).toMatchObject({ type: 'meta', schemaVersion: 4, generatedAt: T0, hash: json.hash })
    const dataRows = rows.slice(1)
    expect(dataRows.some(row => row.type === 'row' && row.table === 'risk_event')).toBe(true)
    expect(dataRows.filter(row => row.type === 'row' && row.table === 'risk_event')).toHaveLength(1)
    const repeated = await adapter.exportData({ format: 'json', generatedAt: T0 })
    expect(repeated.hash).toBe(json.hash)
  })

  it('enforces the single-instance directory lock and reclaims a stale lock', async () => {
    const dir = await tempDir()
    const now = Date.parse(T0)
    const options = {
      leaseTtlMs: 1000,
      heartbeatIntervalMs: 60_000,
      now: () => now,
      isPidAlive: () => true,
    }
    const first = new DirectoryLockAdapter(dir, 'instance-1', options)
    await first.acquire()
    const second = new DirectoryLockAdapter(dir, 'instance-2', options)
    await expect(second.acquire()).rejects.toBeInstanceOf(RiskMonitorLockConflictError)
    await first.release()
    await second.acquire()
    await second.release()
    writeFileSync(join(dir, '.risk-monitor.lock'), JSON.stringify({
      pid: 999_999,
      instanceId: 'dead-instance',
      acquiredAt: T0,
      heartbeatAt: T0,
      leaseExpiresAt: '2026-01-01T00:00:10.000Z',
    }))
    const third = new DirectoryLockAdapter(dir, 'instance-3', { ...options, isPidAlive: () => false })
    await third.acquire()
    expect(third.isHeld).toBe(true)
    await third.release()
    expect(existsSync(join(dir, '.risk-monitor.lock'))).toBe(false)
  })
})
