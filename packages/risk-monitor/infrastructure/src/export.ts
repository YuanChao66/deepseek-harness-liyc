/**
 * SQLite export helpers and deterministic JSON/JSONL serialization for
 * risk-monitor operational evidence and restore drills.
 */
import { mkdirSync, existsSync } from 'node:fs'
import { dirname, basename, join } from 'node:path'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import type { ExportDocument, ExportFormat, ExportOptions } from '@deepseek-ai/dsh-risk-monitor-application'
import { ALL_SCHEMA_TABLES, canonicalizeJson } from '@deepseek-ai/dsh-risk-monitor-contracts'

/**
 * Normalize a SQLite row value into a JSON-safe value.
 * @param value - raw SQLite value.
 * @returns JSON-safe value.
 */
function jsonSafeValue(value: unknown): unknown {
  if (typeof value === 'bigint') return Number(value)
  if (value instanceof Uint8Array) return Buffer.from(value).toString('base64')
  return value
}

/**
 * Convert a SQLite row into a plain JSON-safe record.
 * @param row - row returned by node:sqlite.
 * @returns normalized record.
 */
function normalizeRow(row: Record<string, unknown>): Record<string, unknown> {
  const normalized: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(row)) normalized[key] = jsonSafeValue(value)
  return normalized
}

/**
 * Compute a deterministic SHA-256 hash over exported table rows.
 * @param tables - exported table rows.
 * @returns lowercase hex digest.
 */
export function hashExportTables(tables: Readonly<Record<string, readonly Record<string, unknown>[]>>): string {
  return createHash('sha256').update(canonicalizeJson(tables), 'utf8').digest('hex')
}

/**
 * Export all risk-monitor SQLite tables as JSON or JSONL.
 * @param sqlitePath - path of the SQLite database file.
 * @param options - format and generation timestamp options.
 * @returns export document with serialized content and hash.
 */
export function exportRiskMonitorDatabase(sqlitePath: string, options: ExportOptions = {}): ExportDocument {
  const format: ExportFormat = options.format ?? 'json'
  const generatedAt = options.generatedAt ?? new Date().toISOString()
  let db: DatabaseSync | null = null
  try {
    db = new DatabaseSync(sqlitePath, { readOnly: true })
    db.exec('PRAGMA busy_timeout = 5000')
    db.exec('BEGIN')
    const versionRow = db.prepare('SELECT COALESCE(MAX(version), 0) AS version FROM schema_migration').get()
    let schemaVersion = 0
    if (versionRow !== undefined) {
      const record: Record<string, unknown> = Object.fromEntries(Object.entries(versionRow))
      const version = record.version
      if (typeof version === 'number') schemaVersion = version
    }
    const tables: Record<string, Record<string, unknown>[]> = {}
    for (const table of ALL_SCHEMA_TABLES) {
      const exists = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?").get(table)
      if (exists === undefined) continue
      const rows = db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all()
      tables[table] = rows.map(row => normalizeRow(Object.fromEntries(Object.entries(row))))
    }
    db.exec('COMMIT')
    const hash = hashExportTables(tables)
    let content: string
    if (format === 'jsonl') {
      const lines: string[] = [JSON.stringify({ type: 'meta', schemaVersion, generatedAt, hash })]
      for (const [table, rows] of Object.entries(tables)) {
        for (const row of rows) lines.push(JSON.stringify({ type: 'row', table, row }))
      }
      content = `${lines.join('\n')}\n`
    } else {
      content = `${JSON.stringify({ schemaVersion, generatedAt, hash, tables }, null, 2)}\n`
    }
    return { schemaVersion, generatedAt, format, hash, tables, content }
  } catch (error) {
    if (error instanceof HarnessError) throw error
    throw new HarnessError(
      `Failed to export risk-monitor SQLite database: ${errorMessage(error)}`,
      'RISK_MONITOR_STORAGE_ERROR',
      { cause: error },
    )
  } finally {
    if (db !== null) {
      try {
        db.close()
      } catch (closeError) {
        void closeError
      }
    }
  }
}

/**
 * Create a consistent SQLite backup using VACUUM INTO.
 * @param sqlitePath - source database path.
 * @param backupPath - optional explicit backup path; generated beside the source when omitted.
 * @param now - clock returning UTC ISO timestamps for generated names.
 * @returns path of the created backup.
 */
export function createDatabaseBackup(
  sqlitePath: string,
  backupPath?: string,
  now: () => string = () => new Date().toISOString(),
): string {
  let target = backupPath
  if (target === undefined) {
    const dir = dirname(sqlitePath)
    const base = basename(sqlitePath)
    const stamp = now().replace(/[:.]/gu, '-')
    target = join(dir, `${base}.backup-${stamp}.sqlite`)
    let counter = 1
    while (existsSync(target)) {
      target = join(dir, `${base}.backup-${stamp}-${counter}.sqlite`)
      counter += 1
    }
  } else if (existsSync(target)) {
    throw new HarnessError(`Risk-monitor backup target already exists: ${target}`, 'RISK_MONITOR_STORAGE_ERROR')
  }
  let db: DatabaseSync | null = null
  try {
    mkdirSync(dirname(target), { recursive: true })
    db = new DatabaseSync(sqlitePath, { readOnly: true })
    db.exec('PRAGMA busy_timeout = 5000')
    db.prepare('VACUUM INTO ?').run(target)
    return target
  } catch (error) {
    if (error instanceof HarnessError) throw error
    throw new HarnessError(
      `Failed to back up risk-monitor SQLite database: ${errorMessage(error)}`,
      'RISK_MONITOR_STORAGE_ERROR',
      { cause: error },
    )
  } finally {
    if (db !== null) {
      try {
        db.close()
      } catch (closeError) {
        void closeError
      }
    }
  }
}
