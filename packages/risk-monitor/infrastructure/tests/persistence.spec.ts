import { afterEach, describe, expect, it } from 'vitest'
import { existsSync, mkdirSync } from 'node:fs'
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
  type RiskAggregateCommit,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqlitePersistenceAdapter,
  type SqlitePersistenceOptions,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import {
  HASH_A,
  HASH_B,
  HASH_C,
  T0,
  T1,
  T2,
  T3,
  T4,
  makeAttackEvent,
  makeAttackEventLink,
  makeAuditRecord,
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

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-p2-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, now: () => string = () => T0, options?: SqlitePersistenceOptions): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now, options)
  adapters.push(adapter)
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

function deferred<T = void>(): { promise: Promise<T>; resolve: (value: T | PromiseLike<T>) => void } {
  let resolve!: (value: T | PromiseLike<T>) => void
  const promise = new Promise<T>((resolver) => { resolve = resolver })
  return { promise, resolve }
}

function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms))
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

function makeSecondCommit(): RiskAggregateCommit {
  return {
    riskEvent: makeRiskEvent({ lastDetectedAt: T1, updatedAt: T1, sourceRefs: ['source:mysql', 'source:nginx'] }),
    riskCycle: makeRiskCycle({ status: 'ONGOING', score: 90, dataQualityStreak: ['NORMAL', 'NORMAL'], updatedAt: T1 }),
    transitions: [makeTransition({ transitionId: 'transition-2', fromStatus: 'TRIGGERED', toStatus: 'ONGOING', occurredAt: T1 })],
    evidence: [makeEvidence({ version: 2, appendedAt: T1 })],
    attackEvents: [makeAttackEvent({ lastSeenAt: T1 })],
    outbox: [makeOutbox({ outboxId: 'outbox-2' })],
    journal: { actor: 'system', at: T1 },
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

describe('SqlitePersistenceAdapter transactions and migrations', () => {
  it('commits a write transaction and rolls back a failed one', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => {
      tx.putTask(makeTask())
      expect(tx.getTask('task-1')?.status).toBe('QUEUED')
    })
    expect((await adapter.getTask('task-1'))?.taskId).toBe('task-1')
    await expect(adapter.runWriteTransaction((tx) => {
      tx.putTask(makeTask({ taskId: 'task-2', idempotencyKeyHash: HASH_B }))
      throw new Error('injected rollback')
    })).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    expect(await adapter.getTask('task-2')).toBeNull()
  })

  it('keeps uncommitted writes invisible to direct reads and snapshot readers', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const started = deferred()
    const release = deferred()
    const pending = adapter.runWriteTransaction(async (tx) => {
      tx.putTask(makeTask())
      started.resolve()
      await release.promise
    })
    await started.promise
    expect(await adapter.getTask('task-1')).toBeNull()
    const snapshotTask = await adapter.runReadSnapshot(reader => reader.getTask('task-1'))
    expect(snapshotTask).toBeNull()
    release.resolve()
    await pending
    expect((await adapter.getTask('task-1'))?.taskId).toBe('task-1')
  })

  it('serializes concurrent write transactions through one writer', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    let active = 0
    let maxActive = 0
    await Promise.all(Array.from({ length: 8 }, (_, index) => adapter.runWriteTransaction(async (tx) => {
      active += 1
      maxActive = Math.max(maxActive, active)
      try {
        await delay(5)
        tx.insertAuditRecord(makeAuditRecord({
          auditId: `audit-single-writer-${index}`,
          auditRef: `audit-ref-single-writer-${index}`,
          action: 'test.single_writer',
        }))
      } finally {
        active -= 1
      }
    })))
    expect(maxActive).toBe(1)
    expect(await adapter.listAuditRecords('test.single_writer')).toHaveLength(8)
  })

  it('rolls back every statement of a failed pending migration', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => T0, {
      migrations: [{ version: 1, name: 'broken', ddl: 'CREATE TABLE marker (id TEXT PRIMARY KEY); THIS IS NOT SQL;' }],
    })
    await expect(adapter.openAndMigrate()).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    await withRawDb(sqlitePath, (db) => {
      expect(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'marker'").get()).toBeUndefined()
      expect(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migration'").get()).toBeUndefined()
    })
  })

  it('creates a restorable pre-migration backup and keeps the original database after a failed migration', async () => {
    const sqlitePath = await tempDbPath()
    const baseMigrations: readonly SchemaMigration[] = [{ version: 1, name: 'initial', ddl: SCHEMA_V1_DDL }]
    const initial = createAdapter(sqlitePath, () => T0, { migrations: baseMigrations })
    await initial.openAndMigrate()
    await initial.putTask(makeTask({ taskId: 'task-persisted' }))
    await initial.close()
    const failing = createAdapter(sqlitePath, () => T0, {
      migrations: [...baseMigrations, { version: 2, name: 'broken', ddl: 'CREATE TABLE task (x INTEGER)' }],
    })
    await expect(failing.openAndMigrate()).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    const backupPath = failing.lastBackupPath
    expect(backupPath).not.toBeNull()
    if (backupPath === null) throw new Error('expected a pre-migration backup')
    expect(existsSync(backupPath)).toBe(true)
    await withRawDb(backupPath, (db) => {
      expect(db.prepare('SELECT COUNT(*) AS count FROM task').get()).toMatchObject({ count: 1 })
      expect(db.prepare('SELECT MAX(version) AS version FROM schema_migration').get()).toMatchObject({ version: 1 })
    })
    await withRawDb(sqlitePath, (db) => {
      expect(db.prepare('SELECT COUNT(*) AS count FROM task').get()).toMatchObject({ count: 1 })
      expect(db.prepare('SELECT MAX(version) AS version FROM schema_migration').get()).toMatchObject({ version: 1 })
    })
  })

  it('rejects a tampered migration checksum', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    await adapter.close()
    await withRawDb(sqlitePath, (db) => {
      db.prepare('UPDATE schema_migration SET checksum = ?').run('f'.repeat(64))
    })
    const reopened = createAdapter(sqlitePath)
    await expect(reopened.openAndMigrate()).rejects.toMatchObject({ code: 'RISK_MONITOR_MIGRATION_FAILED' })
  })

  it('rebuilds indexes without losing schema objects', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    await adapter.runWriteTransaction((tx) => { tx.putTask(makeTask()) })
    await adapter.rebuildIndexes()
    await withRawDb(sqlitePath, (db) => {
      const indexes = db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'task'").all() as Array<{ name: string }>
      expect(indexes.map(row => row.name)).toContain('idx_task_status')
      expect(db.prepare('PRAGMA integrity_check').get()).toMatchObject({ integrity_check: 'ok' })
    })
  })
})

describe('task leases and cooperative cancellation', () => {
  it('claims, renews, and expires task leases with audit records', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await adapter.putTask(makeTask())
    const claimed = await adapter.claimTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T2, now: T0 })
    expect(claimed.kind).toBe('CLAIMED')
    if (claimed.kind !== 'CLAIMED') throw new Error('expected a claim')
    expect(claimed.task).toMatchObject({ status: 'RUNNING', leaseOwner: 'worker-1', leaseExpiresAt: T2, attempt: 1, version: 1, startedAt: T0 })
    const contested = await adapter.claimTaskLease({ taskId: 'task-1', owner: 'worker-2', leaseExpiresAt: T3, now: T1 })
    expect(contested).toMatchObject({ kind: 'CONFLICT', reason: 'NOT_QUEUED' })
    const renewed = await adapter.heartbeatTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T3, now: T1 })
    expect(renewed.kind).toBe('RENEWED')
    if (renewed.kind !== 'RENEWED') throw new Error('expected a renewal')
    expect(renewed.task).toMatchObject({ leaseExpiresAt: T3, version: 1 })
    expect((await adapter.heartbeatTaskLease({ taskId: 'task-1', owner: 'worker-2', leaseExpiresAt: T4, now: T1 })).kind).toBe('LEASE_LOST')
    expect(await adapter.expireTaskLeases(T2)).toEqual([])
    expect((await adapter.heartbeatTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T4, now: T4 })).kind).toBe('LEASE_LOST')
    expect(await adapter.expireTaskLeases(T4)).toEqual(['task-1'])
    expect(await adapter.getTask('task-1')).toMatchObject({
      status: 'UNKNOWN',
      leaseOwner: null,
      leaseExpiresAt: null,
      error: { code: 'TASK_LEASE_EXPIRED' },
    })
    expect((await adapter.claimTaskLease({ taskId: 'task-1', owner: 'worker-2', leaseExpiresAt: T4 }))).toMatchObject({ kind: 'CONFLICT', reason: 'NOT_QUEUED' })
    expect((await adapter.claimTaskLease({ taskId: 'missing', owner: 'worker-1', leaseExpiresAt: T4 })).kind).toBe('NOT_FOUND')
    const actions = (await adapter.listAuditRecords()).map(record => record.action)
    expect(actions).toContain('task.lease_claimed')
    expect(actions).toContain('task.lease_expired')
  })

  it('releases a task lease only for its current owner', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await adapter.putTask(makeTask())
    expect((await adapter.claimTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T2, now: T0 })).kind).toBe('CLAIMED')
    await adapter.releaseTaskLease('task-1', 'worker-2')
    expect(await adapter.getTask('task-1')).toMatchObject({ status: 'RUNNING', leaseOwner: 'worker-1', leaseExpiresAt: T2 })
    expect((await adapter.heartbeatTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T3, now: T1 })).kind).toBe('RENEWED')
    await adapter.releaseTaskLease('task-1', 'worker-1')
    expect(await adapter.getTask('task-1')).toMatchObject({ status: 'RUNNING', leaseOwner: null, leaseExpiresAt: null })
    expect((await adapter.heartbeatTaskLease({ taskId: 'task-1', owner: 'worker-1', leaseExpiresAt: T4, now: T1 })).kind).toBe('LEASE_LOST')
    expect((await adapter.listAuditRecords()).map(record => record.action)).toContain('task.lease_released')
  })

  it('writes a cancellation request and reaches the terminal CANCELLED state at a worker checkpoint', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await adapter.putTask(makeTask({ taskId: 'task-queued' }))
    const requested = await adapter.requestTaskCancel({ taskId: 'task-queued', reason: 'operator cancel', requestedAt: T1 })
    expect(requested).toMatchObject({ status: 'QUEUED', cancelRequestedAt: T1, cancelReason: 'operator cancel', version: 1 })
    const cancelled = await adapter.checkpointTaskCancellation({ taskId: 'task-queued', finishedAt: T2 })
    expect(cancelled).toMatchObject({
      status: 'CANCELLED',
      finishedAt: T2,
      error: { code: 'CANCELLED_BY_OPERATOR' },
      leaseOwner: null,
    })
    expect((await adapter.checkpointTaskCancellation({ taskId: 'task-queued' })).status).toBe('CANCELLED')
    await adapter.putTask(makeTask({ taskId: 'task-running', idempotencyKeyHash: HASH_B }))
    expect((await adapter.claimTaskLease({ taskId: 'task-running', owner: 'worker-1', leaseExpiresAt: T3, now: T0 })).kind).toBe('CLAIMED')
    await adapter.requestTaskCancel({ taskId: 'task-running', reason: 'operator cancel', requestedAt: T1 })
    await expect(adapter.checkpointTaskCancellation({ taskId: 'task-running', owner: 'worker-2', finishedAt: T2 }))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    const cancelledRunning = await adapter.checkpointTaskCancellation({ taskId: 'task-running', owner: 'worker-1', finishedAt: T2 })
    expect(cancelledRunning).toMatchObject({ status: 'CANCELLED', leaseOwner: null, leaseExpiresAt: null })
    await adapter.putTask(makeTask({ taskId: 'task-norequest', idempotencyKeyHash: HASH_C }))
    await expect(adapter.checkpointTaskCancellation({ taskId: 'task-norequest' }))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    await adapter.putTask(makeTask({ taskId: 'task-done', idempotencyKeyHash: 'd'.repeat(64), status: 'SUCCEEDED' }))
    const late = await adapter.requestTaskCancel({ taskId: 'task-done', reason: 'too late' })
    expect(late.status).toBe('SUCCEEDED')
    expect(late.cancelRequestedAt ?? null).toBeNull()
    const actions = (await adapter.listAuditRecords()).map(record => record.action)
    expect(actions.filter(action => action === 'task.cancel_requested')).toHaveLength(2)
    expect(actions.filter(action => action === 'task.cancelled')).toHaveLength(2)
  })
})

describe('outbox and inbox idempotency', () => {
  it('claims outbox rows, retries failed deliveries, and reaches UNKNOWN/SENT safely', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    await adapter.enqueueOutbox(makeOutbox())
    const firstClaim = await adapter.claimOutbox('outbox-1', T0)
    expect(firstClaim).toMatchObject({ kind: 'CLAIMED', outbox: { status: 'PROCESSING', attempts: 1 } })
    expect((await adapter.claimOutbox('outbox-1', T0)).kind).toBe('CONFLICT')
    const failed = await adapter.markOutboxFailed('outbox-1', { retryable: true, nextAttemptAt: T2 })
    expect(failed).toMatchObject({ status: 'FAILED', nextAttemptAt: T2, deliveredAt: null })
    expect((await adapter.claimOutbox('outbox-1', T1)).kind).toBe('CONFLICT')
    expect((await adapter.claimOutbox('outbox-1', T2)).kind).toBe('CLAIMED')
    expect((await adapter.markOutboxUnknown('outbox-1')).status).toBe('UNKNOWN')
    const sent = await adapter.markOutboxSent('outbox-1', T3)
    expect(sent).toMatchObject({ status: 'SENT', deliveredAt: T3 })
    expect((await adapter.markOutboxSent('outbox-1', T4)).deliveredAt).toBe(T3)
    await expect(adapter.markOutboxFailed('outbox-1')).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    await adapter.enqueueOutbox(makeOutbox({ outboxId: 'outbox-2' }))
    await adapter.claimOutbox('outbox-2', T0)
    await adapter.markOutboxFailed('outbox-2', { retryable: true, nextAttemptAt: T3 })
    expect((await adapter.retryOutbox('outbox-2')).status).toBe('PROCESSING')
    expect((await adapter.claimOutbox('missing', T0)).kind).toBe('NOT_FOUND')
    expect(await adapter.getOutbox('missing')).toBeNull()
    await adapter.enqueueOutbox(makeOutbox({
      outboxId: 'outbox-context',
      configSnapshotId: 'config-1',
      sourceVersions: { configSnapshotVersion: '1', businessConfigHash: HASH_A },
    }))
    expect(await adapter.getOutbox('outbox-context')).toMatchObject({
      outboxId: 'outbox-context',
      configSnapshotId: 'config-1',
      sourceVersions: { configSnapshotVersion: '1', businessConfigHash: HASH_A },
    })
    const plain = await adapter.getOutbox('outbox-1')
    expect(plain?.configSnapshotId).toBeUndefined()
    expect(plain?.sourceVersions).toBeUndefined()
  })

  it('deduplicates inbox messages by id and source key, and rejects conflicting payloads', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const input = { inboxId: 'inbox-1', source: 'webhook', messageId: 'message-1', payloadHash: HASH_A, receivedAt: T0 }
    const first = await adapter.receiveInbox(input)
    expect(first.kind).toBe('RECEIVED')
    expect((await adapter.receiveInbox(input)).kind).toBe('DUPLICATE')
    const duplicateByKey = await adapter.receiveInbox({ ...input, inboxId: 'inbox-other' })
    expect(duplicateByKey).toMatchObject({ kind: 'DUPLICATE', inbox: { inboxId: 'inbox-1' } })
    const conflict = await adapter.receiveInbox({ ...input, inboxId: 'inbox-conflict', payloadHash: HASH_B })
    expect(conflict.kind).toBe('CONFLICT')
    expect(await adapter.getInbox('inbox-conflict')).toBeNull()
    expect((await adapter.markInboxProcessed('inbox-1', T1))).toMatchObject({ status: 'PROCESSED', processedAt: T1 })
    expect((await adapter.markInboxProcessed('inbox-1', T2)).processedAt).toBe(T1)
    expect(await adapter.listAuditRecords('inbox.received')).toHaveLength(1)
    expect(await adapter.listAuditRecords('inbox.processed')).toHaveLength(1)
    const failed = await adapter.receiveInbox({ inboxId: 'inbox-2', source: 'webhook', messageId: 'message-2', payloadHash: HASH_C, receivedAt: T0 })
    expect(failed.kind).toBe('RECEIVED')
    expect((await adapter.markInboxFailed('inbox-2', T1)).status).toBe('FAILED')
    await expect(adapter.markInboxProcessed('inbox-2', T2)).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
  })
})

describe('PersistenceTransactionCoordinator and Journal replay', () => {
  it('commits the risk aggregate and Journal atomically and replays without duplicates', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(adapter)
    const commit = makeCommit()
    const result = await coordinator.commitRiskAggregate(commit)
    expect(result.replayed).toBe(false)
    expect(result.journal).toMatchObject({ afterVersion: 1, beforeVersion: 0, operationType: 'RISK_AGGREGATE_COMMIT' })
    expect(await adapter.getRiskEvent('risk-event-1')).toMatchObject({
      riskEventId: 'risk-event-1',
      subjectType: 'ACCOUNT',
      currentSeverity: 'HIGH',
      riskCycleIds: ['risk-cycle-1'],
      dataQuality: commit.riskEvent.dataQuality,
      sourceRefs: commit.riskEvent.sourceRefs,
      createdAt: T0,
      updatedAt: T0,
    })
    expect(await adapter.getRiskCycle('risk-cycle-1')).toMatchObject({
      riskCycleId: 'risk-cycle-1',
      riskEventId: 'risk-event-1',
      status: 'TRIGGERED',
      score: 80,
      severity: 'HIGH',
      snapshotId: 'snapshot-1',
      dataQualityStreak: ['NORMAL'],
    })
    expect(await adapter.listEvidence('risk-event-1', 'risk-cycle-1')).toMatchObject(commit.evidence ?? [])
    expect(await adapter.listRiskCycleTransitions('risk-cycle-1')).toEqual(commit.transitions)
    expect(await adapter.getOutbox('outbox-1')).toMatchObject({
      outboxId: 'outbox-1',
      aggregateId: 'risk-event-1',
      status: 'PENDING',
      payloadHash: HASH_A,
    })
    expect(await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toHaveLength(1)
    const replay = await coordinator.commitRiskAggregate(commit)
    expect(replay).toMatchObject({ replayed: true, journal: result.journal })
    expect(await adapter.listEvidence('risk-event-1', 'risk-cycle-1')).toHaveLength(1)
    expect(await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toHaveLength(1)
    const second = makeSecondCommit()
    const secondResult = await coordinator.commitRiskAggregate(second)
    expect(secondResult).toMatchObject({ replayed: false, journal: { afterVersion: 2, beforeVersion: 1 } })
    expect(await adapter.listEvidence('risk-event-1', 'risk-cycle-1')).toHaveLength(2)
    expect(await adapter.listRiskCycleTransitions('risk-cycle-1')).toHaveLength(2)
    const staleReplay = await coordinator.commitRiskAggregate(commit)
    expect(staleReplay.replayed).toBe(true)
    expect((await adapter.getRiskEvent('risk-event-1'))?.updatedAt).toBe(T1)
    expect(await adapter.listEvidence('risk-event-1', 'risk-cycle-1')).toHaveLength(2)
    const verified = await coordinator.verifyJournal()
    expect(verified.valid).toBe(true)
    expect(verified.records).toEqual([result.journal, secondResult.journal])
    await adapter.close()
    const reopened = createAdapter(sqlitePath)
    await reopened.openAndMigrate()
    const reopenedCoordinator = new PersistenceTransactionCoordinator(reopened)
    expect(await reopenedCoordinator.replayJournal()).toEqual([result.journal, secondResult.journal])
    expect((await reopenedCoordinator.verifyJournal()).valid).toBe(true)
    expect((await reopenedCoordinator.commitRiskAggregate(second)).replayed).toBe(true)
    expect(await reopenedCoordinator.replayJournal()).toHaveLength(2)
    expect(await reopened.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toHaveLength(2)
  })

  it('rejects a risk aggregate whose children belong to another aggregate', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(adapter)
    const mismatch: RiskAggregateCommit = {
      ...makeCommit(),
      riskCycle: makeRiskCycle({ riskEventId: 'other-risk-event' }),
    }
    await expect(coordinator.commitRiskAggregate(mismatch)).rejects.toMatchObject({ code: 'RISK_MONITOR_AGGREGATE_INVALID' })
    expect(await adapter.getRiskEvent('risk-event-1')).toBeNull()
    const badEvidence: RiskAggregateCommit = {
      ...makeCommit(),
      evidence: [makeEvidence({ riskCycleId: 'other-cycle' })],
    }
    await expect(coordinator.commitRiskAggregate(badEvidence)).rejects.toMatchObject({ code: 'RISK_MONITOR_AGGREGATE_INVALID' })
    const badOutbox: RiskAggregateCommit = {
      ...makeCommit(),
      outbox: [makeOutbox({ aggregateId: 'other-risk-event' })],
    }
    await expect(coordinator.commitRiskAggregate(badOutbox)).rejects.toMatchObject({ code: 'RISK_MONITOR_AGGREGATE_INVALID' })
  })

  it('rolls back every aggregate row when a child write fails inside the transaction', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(adapter)
    const duplicateEvidence = makeEvidence()
    const broken: RiskAggregateCommit = { ...makeCommit(), evidence: [duplicateEvidence, duplicateEvidence] }
    await expect(coordinator.commitRiskAggregate(broken)).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    expect(await adapter.getRiskEvent('risk-event-1')).toBeNull()
    expect(await adapter.getRiskCycle('risk-cycle-1')).toBeNull()
    expect(await adapter.listEvidence('risk-event-1')).toEqual([])
    expect(await adapter.listRiskCycleTransitions('risk-cycle-1')).toEqual([])
    expect(await adapter.getOutbox('outbox-1')).toBeNull()
    expect(await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toEqual([])
    expect(await coordinator.replayJournal()).toEqual([])
  })

  it('commits multiple risk aggregates in one transaction and replays them idempotently', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(adapter)
    const first = makeCommit()
    const second = makeOtherCommit()
    const results = await coordinator.commitRiskAggregates([first, second])
    expect(results.map(result => result.replayed)).toEqual([false, false])
    expect(results.map(result => result.journal)).toMatchObject([
      { aggregateId: 'risk-event-1', beforeVersion: 0, afterVersion: 1 },
      { aggregateId: 'risk-event-2', beforeVersion: 0, afterVersion: 1 },
    ])
    expect(await adapter.getRiskEvent('risk-event-1')).not.toBeNull()
    expect(await adapter.getRiskEvent('risk-event-2')).not.toBeNull()
    expect(await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toHaveLength(2)
    const replayed = await coordinator.commitRiskAggregates([first, second])
    expect(replayed.map(result => result.replayed)).toEqual([true, true])
    expect(await adapter.listEvidence('risk-event-1')).toHaveLength(1)
    expect(await adapter.listEvidence('risk-event-2')).toHaveLength(1)
    expect(await coordinator.replayJournal()).toHaveLength(2)
  })

  it('rolls back every aggregate in a batch when a later aggregate fails', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(adapter)
    const broken: RiskAggregateCommit = {
      ...makeOtherCommit(),
      evidence: [
        makeEvidence({ evidenceId: 'evidence-2', riskEventId: 'risk-event-2', riskCycleId: 'risk-cycle-2' }),
        makeEvidence({ evidenceId: 'evidence-2', riskEventId: 'risk-event-2', riskCycleId: 'risk-cycle-2' }),
      ],
    }
    await expect(coordinator.commitRiskAggregates([makeCommit(), broken]))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    expect(await adapter.getRiskEvent('risk-event-1')).toBeNull()
    expect(await adapter.getRiskEvent('risk-event-2')).toBeNull()
    expect(await adapter.getRiskCycle('risk-cycle-1')).toBeNull()
    expect(await adapter.listEvidence('risk-event-1')).toEqual([])
    expect(await adapter.listEvidence('risk-event-2')).toEqual([])
    expect(await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toEqual([])
    expect(await coordinator.replayJournal()).toEqual([])
  })

  it('validates every aggregate before writing any row in a batch', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const coordinator = new PersistenceTransactionCoordinator(adapter)
    const invalid: RiskAggregateCommit = {
      ...makeOtherCommit(),
      riskCycle: makeRiskCycle({ riskCycleId: 'risk-cycle-2', riskEventId: 'other-risk-event' }),
    }
    await expect(coordinator.commitRiskAggregates([makeCommit(), invalid]))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_AGGREGATE_INVALID' })
    expect(await adapter.getRiskEvent('risk-event-1')).toBeNull()
    expect(await adapter.listAuditRecords(RISK_AGGREGATE_JOURNAL_ACTION)).toEqual([])
  })
})

describe('persistence recovery preparation', () => {
  it('records a valid inspection cycle for crash recovery', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const cycle = makeInspectionCycle({ status: 'RUNNING' })
    await adapter.putInspectionCycle(cycle)
    expect(await adapter.getInspectionCycle('cycle-1')).toMatchObject({
      cycleId: 'cycle-1',
      status: 'RUNNING',
      taskIds: ['task-1'],
      expectedComponents: ['JAVA'],
      catchUp: false,
    })
  })
})
