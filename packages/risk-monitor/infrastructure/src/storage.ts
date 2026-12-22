import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import type { RecoverySummary, StoragePort } from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SCHEMA_V1_TABLES,
  getPendingMigrations,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

/**
 * Minimal P1 SQLite bootstrap: opens the database, applies pending contract
 * migrations transactionally, and reads unfinished work for recovery. P2
 * replaces this adapter with the authoritative persistence implementation.
 */
export class SqliteBootstrapStorageAdapter implements StoragePort {
  private readonly sqlitePath: string
  private db: DatabaseSync | null = null
  private readonly now: () => string

  /**
   * Create a SQLite bootstrap storage adapter.
   * @param sqlitePath - path of the SQLite database file.
   * @param now - clock returning UTC ISO timestamps; defaults to the system clock.
   */
  constructor(sqlitePath: string, now: () => string = () => new Date().toISOString()) {
    this.sqlitePath = sqlitePath
    this.now = now
  }

  /**
   * Open the database and apply pending migrations.
   * @returns completion when the schema is at the current version.
   */
  async openAndMigrate(): Promise<void> {
    if (this.db !== null) return
    let db: DatabaseSync | null = null
    try {
      mkdirSync(dirname(this.sqlitePath), { recursive: true })
      db = new DatabaseSync(this.sqlitePath)
      db.exec('PRAGMA foreign_keys = ON')
      const currentVersion = this.readCurrentVersion(db)
      const pending = getPendingMigrations(currentVersion)
      for (const migration of pending) {
        const checksum = createHash('sha256').update(migration.ddl, 'utf8').digest('hex')
        db.exec('BEGIN IMMEDIATE')
        try {
          db.exec(migration.ddl)
          const statement = db.prepare(
            'INSERT INTO schema_migration (version, name, applied_at, checksum) VALUES (?, ?, ?, ?)',
          )
          statement.run(migration.version, migration.name, this.now(), checksum)
          db.exec('COMMIT')
        } catch (error) {
          try {
            db.exec('ROLLBACK')
          } catch (rollbackError) {
            void rollbackError
          }
          throw error
        }
      }
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()
      const present = new Set<string>()
      for (const row of tables) {
        const record: Record<string, unknown> = Object.fromEntries(Object.entries(row))
        const name = record.name
        if (typeof name === 'string') present.add(name)
      }
      const missing = SCHEMA_V1_TABLES.filter(table => !present.has(table))
      if (missing.length > 0) {
        throw new HarnessError(
          `Risk-monitor SQLite schema is missing tables: ${missing.join(', ')}`,
          'RISK_MONITOR_MIGRATION_FAILED',
        )
      }
      this.db = db
    } catch (error) {
      if (db !== null) {
        try {
          db.close()
        } catch (closeError) {
          void closeError
        }
      }
      if (error instanceof HarnessError) throw error
      throw new HarnessError(
        `Failed to open or migrate risk-monitor SQLite database: ${errorMessage(error)}`,
        'RISK_MONITOR_STORAGE_ERROR',
        { cause: error },
      )
    }
  }

  /**
   * Read unfinished tasks, outbox/inbox rows, cycles, and expired leases.
   * @returns recovery summary with deterministic identifier ordering.
   */
  async restore(): Promise<RecoverySummary> {
    const db = this.requireDb()
    const now = this.now()
    const query = (sql: string, ...params: (string | number | null)[]): string[] => {
      const rows = db.prepare(sql).all(...params)
      const ids: string[] = []
      for (const row of rows) {
        const record: Record<string, unknown> = Object.fromEntries(Object.entries(row))
        const id = record.task_id ?? record.outbox_id ?? record.inbox_id ?? record.cycle_id
        if (typeof id === 'string') ids.push(id)
      }
      return ids.sort()
    }
    return {
      pendingTaskIds: query("SELECT task_id FROM task WHERE status IN ('QUEUED', 'RUNNING', 'UNKNOWN')"),
      pendingOutboxIds: query("SELECT outbox_id FROM outbox WHERE status IN ('PENDING', 'PROCESSING', 'UNKNOWN')"),
      pendingInboxIds: query("SELECT inbox_id FROM inbox WHERE status = 'RECEIVED'"),
      pendingCycleIds: query("SELECT cycle_id FROM inspection_cycle WHERE status IN ('PENDING', 'RUNNING', 'UNKNOWN')"),
      expiredLeaseTaskIds: query(
        "SELECT task_id FROM task WHERE status IN ('RUNNING', 'UNKNOWN') AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?",
        now,
      ),
    }
  }

  /**
   * Flush pending WAL frames before closing.
   * @returns completion when the checkpoint is done.
   */
  async flushOutbox(): Promise<void> {
    if (this.db === null) return
    try {
      this.db.exec('PRAGMA wal_checkpoint(TRUNCATE)')
    } catch (error) {
      throw new HarnessError(
        `Failed to flush risk-monitor SQLite outbox state: ${errorMessage(error)}`,
        'RISK_MONITOR_STORAGE_ERROR',
        { cause: error },
      )
    }
  }

  /**
   * Close the database handle.
   * @returns completion when the handle is closed.
   */
  async close(): Promise<void> {
    if (this.db === null) return
    const db = this.db
    this.db = null
    try {
      db.close()
    } catch (error) {
      throw new HarnessError(
        `Failed to close risk-monitor SQLite database: ${errorMessage(error)}`,
        'RISK_MONITOR_STORAGE_ERROR',
        { cause: error },
      )
    }
  }

  private readCurrentVersion(db: DatabaseSync): number {
    const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migration'").get()
    if (table === undefined) return 0
    const row = db.prepare('SELECT COALESCE(MAX(version), 0) AS version FROM schema_migration').get()
    if (row === undefined) return 0
    const record: Record<string, unknown> = Object.fromEntries(Object.entries(row))
    const version = record.version
    return typeof version === 'number' ? version : 0
  }

  private requireDb(): DatabaseSync {
    if (this.db === null) {
      throw new HarnessError('Risk-monitor SQLite storage is not open', 'RISK_MONITOR_STORAGE_ERROR')
    }
    return this.db
  }
}
