/**
 * Recovery drill: restore a pre-migration backup into a target database,
 * migrate it through the authoritative adapter, and verify integrity and
 * expected table counts.
 */
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import { ALL_SCHEMA_TABLES } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { SqlitePersistenceAdapter } from './persistence.ts'

/** Options for a recovery drill. */
export interface RecoveryDrillOptions {
  /** Path of the backup created before migration. */
  readonly backupPath: string
  /** Path where the backup is restored and verified; overwritten if present. */
  readonly targetPath: string
  /** Optional clock used while migrating the restored database. */
  readonly now?: () => string
}

/** Evidence produced by a recovery drill. */
export interface RecoveryDrillResult {
  /** True when integrity, foreign keys, and schema version are valid. */
  readonly ok: boolean
  /** Backup path that was restored. */
  readonly backupPath: string
  /** Target path containing the restored database. */
  readonly targetPath: string
  /** Schema version after migrating the restored database. */
  readonly schemaVersion: number
  /** Result of PRAGMA integrity_check. */
  readonly integrityCheck: string
  /** Number of foreign-key violations. */
  readonly foreignKeyViolations: number
  /** Row counts for frozen schema tables. */
  readonly tableCounts: Readonly<Record<string, number>>
  /** SHA-256 of the backup file. */
  readonly backupHash: string
  /** SHA-256 of the restored database file after migration and close. */
  readonly restoredHash: string
}

/** Compute the SHA-256 of a file. */
function hashFile(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

/**
 * Restore a backup into a target path, migrate it, and verify integrity.
 * @param options - backup and target paths plus optional clock.
 * @returns recovery drill evidence.
 */
export async function runRecoveryDrill(options: RecoveryDrillOptions): Promise<RecoveryDrillResult> {
  const backupPath = resolve(options.backupPath)
  const targetPath = resolve(options.targetPath)
  if (backupPath === targetPath) {
    throw new HarnessError('Recovery drill target must differ from the backup path', 'RISK_MONITOR_STORAGE_ERROR')
  }
  if (!existsSync(backupPath)) {
    throw new HarnessError(`Recovery drill backup not found: ${backupPath}`, 'RISK_MONITOR_STORAGE_ERROR')
  }
  try {
    mkdirSync(dirname(targetPath), { recursive: true })
    rmSync(targetPath, { force: true })
    rmSync(`${targetPath}-wal`, { force: true })
    rmSync(`${targetPath}-shm`, { force: true })
    copyFileSync(backupPath, targetPath)
    const adapter = new SqlitePersistenceAdapter(targetPath, options.now ?? (() => new Date().toISOString()))
    await adapter.openAndMigrate()
    await adapter.close()
    const db = new DatabaseSync(targetPath, { readOnly: true })
    let schemaVersion = 0
    let integrityCheck = ''
    let foreignKeyViolations = 0
    const tableCounts: Record<string, number> = {}
    try {
      const versionRow = db.prepare('SELECT COALESCE(MAX(version), 0) AS version FROM schema_migration').get()
      if (versionRow !== undefined) {
        const record: Record<string, unknown> = Object.fromEntries(Object.entries(versionRow))
        if (typeof record.version === 'number') schemaVersion = record.version
      }
      const integrity = db.prepare('PRAGMA integrity_check').all()
      const integrityRow = integrity[0]
      if (integrityRow !== undefined) {
        const record: Record<string, unknown> = Object.fromEntries(Object.entries(integrityRow))
        if (typeof record.integrity_check === 'string') integrityCheck = record.integrity_check
      }
      foreignKeyViolations = db.prepare('PRAGMA foreign_key_check').all().length
      for (const table of ALL_SCHEMA_TABLES) {
        const row = db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get()
        if (row !== undefined) {
          const record: Record<string, unknown> = Object.fromEntries(Object.entries(row))
          if (typeof record.count === 'number') tableCounts[table] = record.count
        }
      }
    } finally {
      db.close()
    }
    const ok = schemaVersion >= 1 && integrityCheck === 'ok' && foreignKeyViolations === 0
    return {
      ok,
      backupPath,
      targetPath,
      schemaVersion,
      integrityCheck,
      foreignKeyViolations,
      tableCounts,
      backupHash: hashFile(backupPath),
      restoredHash: hashFile(targetPath),
    }
  } catch (error) {
    if (error instanceof HarnessError) throw error
    throw new HarnessError(`Recovery drill failed: ${errorMessage(error)}`, 'RISK_MONITOR_STORAGE_ERROR', { cause: error })
  }
}
