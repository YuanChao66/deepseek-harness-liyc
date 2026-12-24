import { afterEach, describe, expect, it } from 'vitest'
import { mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ALL_SCHEMA_TABLES } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { SqliteBootstrapStorageAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const dirs: string[] = []
const adapters: SqliteBootstrapStorageAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-storage-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, now?: () => string): SqliteBootstrapStorageAdapter {
  const adapter = new SqliteBootstrapStorageAdapter(sqlitePath, now)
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

function insertTask(db: DatabaseSync, id: string, status: string, leaseExpiresAt: string | null = null): void {
  db.prepare(
    'INSERT INTO task (task_id, task_type, status, cycle_id, trigger_id, input_hash, window_start, window_end, mode, source_id, config_snapshot_id, idempotency_key_hash, attempt, max_attempts, progress, deadline_at, created_at, version, lease_owner, lease_expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    id, 'COLLECTION', status, 'cycle_1', null, 'input-hash',
    '2026-01-01T00:00:00.000Z', '2026-01-01T00:05:00.000Z', null, null, 'cfg_1',
    `idem_${id}`, 1, 3, 0, '2026-01-01T00:10:00.000Z', '2026-01-01T00:00:00.000Z', 1,
    leaseExpiresAt === null ? null : 'instance_1', leaseExpiresAt,
  )
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) {
    try {
      await adapter.close()
    } catch (error) {
      void error
    }
  }
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

describe('SqliteBootstrapStorageAdapter', () => {
  it('creates the schema directory, applies schema migrations, and records them', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath, () => '2026-01-01T00:00:00.000Z')
    await adapter.openAndMigrate()
    await withRawDb(sqlitePath, (db) => {
      const rows = db.prepare('SELECT version, name, applied_at, checksum FROM schema_migration').all()
      expect(rows).toHaveLength(4)
      expect(rows[0]).toMatchObject({
        version: 1,
        name: 'initial',
        applied_at: '2026-01-01T00:00:00.000Z',
      })
      expect(rows[1]).toMatchObject({
        version: 2,
        name: 'append-only-guards',
      })
      expect(rows[2]).toMatchObject({
        version: 3,
        name: 'risk_event_history',
      })
      expect(rows[3]).toMatchObject({
        version: 4,
        name: 'outbox_report_context',
      })
      expect(String((rows[0] as { checksum?: unknown }).checksum)).toMatch(/^[0-9a-f]{64}$/u)
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()
      const names = new Set(tables.map(row => String((row as { name?: unknown }).name)))
      for (const table of ALL_SCHEMA_TABLES) expect(names.has(table)).toBe(true)
    })
    await adapter.close()
    const reopened = createAdapter(sqlitePath)
    await reopened.openAndMigrate()
    await withRawDb(sqlitePath, (db) => {
      const rows = db.prepare('SELECT version FROM schema_migration').all()
      expect(rows).toHaveLength(4)
    })
  })

  it('returns an empty recovery summary for a fresh database', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    await expect(adapter.restore()).resolves.toEqual({
      pendingTaskIds: [],
      pendingOutboxIds: [],
      pendingInboxIds: [],
      pendingCycleIds: [],
      expiredLeaseTaskIds: [],
    })
  })

  it('restores unfinished tasks, outbox, inbox, cycles, and expired leases in sorted order', async () => {
    const sqlitePath = await tempDbPath()
    const first = createAdapter(sqlitePath)
    await first.openAndMigrate()
    await first.close()
    await withRawDb(sqlitePath, (db) => {
      insertTask(db, 'task_running_future', 'RUNNING', '2026-01-01T00:00:01.000Z')
      insertTask(db, 'task_running_expired', 'RUNNING', '2025-12-31T23:59:59.000Z')
      insertTask(db, 'task_queued', 'QUEUED')
      insertTask(db, 'task_unknown_expired', 'UNKNOWN', '2025-12-31T23:00:00.000Z')
      insertTask(db, 'task_succeeded', 'SUCCEEDED')
      db.prepare('INSERT INTO outbox (outbox_id, aggregate_type, aggregate_id, event_type, payload_ref, payload_hash, status, attempts, next_attempt_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
        'outbox_pending', 'task', 'task_1', 'TASK_CREATED', 'ref_1', 'hash', 'PENDING', 0, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      )
      db.prepare('INSERT INTO outbox (outbox_id, aggregate_type, aggregate_id, event_type, payload_ref, payload_hash, status, attempts, next_attempt_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
        'outbox_processing', 'task', 'task_2', 'TASK_CREATED', 'ref_2', 'hash', 'PROCESSING', 1, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      )
      db.prepare('INSERT INTO outbox (outbox_id, aggregate_type, aggregate_id, event_type, payload_ref, payload_hash, status, attempts, next_attempt_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
        'outbox_sent', 'task', 'task_3', 'TASK_CREATED', 'ref_3', 'hash', 'SENT', 1, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
      )
      db.prepare('INSERT INTO inbox (inbox_id, source, message_id, payload_hash, status, received_at) VALUES (?, ?, ?, ?, ?, ?)').run(
        'inbox_received', 'webhook', 'msg_1', 'hash', 'RECEIVED', '2026-01-01T00:00:00.000Z',
      )
      db.prepare('INSERT INTO inbox (inbox_id, source, message_id, payload_hash, status, received_at) VALUES (?, ?, ?, ?, ?, ?)').run(
        'inbox_processed', 'webhook', 'msg_2', 'hash', 'PROCESSED', '2026-01-01T00:00:00.000Z',
      )
      for (const [cycleId, status] of [['cycle_running', 'RUNNING'], ['cycle_pending', 'PENDING'], ['cycle_succeeded', 'SUCCEEDED']] as const) {
        db.prepare('INSERT INTO inspection_cycle (cycle_id, schedule_id, window_start, window_end, trigger_type, status, snapshot_id, schedule_snapshot_hash, expected_components_json, task_ids_json, created_by, idempotency_key_hash, catch_up) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
          cycleId, 'sched_1', '2026-01-01T00:00:00.000Z', '2026-01-01T00:05:00.000Z', 'SCHEDULE', status, 'cfg_1', 'sched-hash', '[]', '[]', 'SCHEDULER', `idem_${cycleId}`, 0,
        )
      }
    })
    const adapter = createAdapter(sqlitePath, () => '2026-01-01T00:00:00.000Z')
    await adapter.openAndMigrate()
    await expect(adapter.restore()).resolves.toEqual({
      pendingTaskIds: ['task_queued', 'task_running_expired', 'task_running_future', 'task_unknown_expired'],
      pendingOutboxIds: ['outbox_pending', 'outbox_processing'],
      pendingInboxIds: ['inbox_received'],
      pendingCycleIds: ['cycle_pending', 'cycle_running'],
      expiredLeaseTaskIds: ['task_running_expired', 'task_unknown_expired'],
    })
  })

  it('fails with RISK_MONITOR_MIGRATION_FAILED when the recorded version is ahead of the tables', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await adapter.openAndMigrate()
    await adapter.close()
    await withRawDb(sqlitePath, (db) => {
      db.exec('DROP TABLE task')
      db.exec('DELETE FROM schema_migration')
      db.exec("INSERT INTO schema_migration (version, name, applied_at, checksum) VALUES (99, 'future', '2026-01-01T00:00:00.000Z', 'x')")
    })
    const reopened = createAdapter(sqlitePath)
    await expect(reopened.openAndMigrate()).rejects.toMatchObject({ code: 'RISK_MONITOR_MIGRATION_FAILED' })
    await expect(reopened.restore()).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
  })

  it('rolls back a failed migration transaction and fails startup', async () => {
    const sqlitePath = await tempDbPath()
    await withRawDb(sqlitePath, (db) => {
      db.exec('CREATE TABLE task (x INTEGER)')
    })
    const adapter = createAdapter(sqlitePath)
    await expect(adapter.openAndMigrate()).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    await withRawDb(sqlitePath, (db) => {
      const row = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migration'").get()
      expect(row).toBeUndefined()
    })
  })

  it('fails with RISK_MONITOR_STORAGE_ERROR for an unusable database path', async () => {
    const dirPath = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-dir-'))
    dirs.push(dirPath)
    const adapter = createAdapter(dirPath)
    await expect(adapter.openAndMigrate()).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
  })

  it('requires open storage for restore and keeps flush/close idempotent', async () => {
    const sqlitePath = await tempDbPath()
    const adapter = createAdapter(sqlitePath)
    await expect(adapter.restore()).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
    await expect(adapter.flushOutbox()).resolves.toBeUndefined()
    await expect(adapter.close()).resolves.toBeUndefined()
    await adapter.openAndMigrate()
    await expect(adapter.flushOutbox()).resolves.toBeUndefined()
    await expect(adapter.close()).resolves.toBeUndefined()
    await expect(adapter.close()).resolves.toBeUndefined()
    await expect(adapter.restore()).rejects.toMatchObject({ code: 'RISK_MONITOR_STORAGE_ERROR' })
  })
})
