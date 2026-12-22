import { DatabaseSync } from 'node:sqlite'
import { describe, expect, it } from 'vitest'
import {
  MIGRATIONS,
  MIGRATION_STRATEGY,
  SCHEMA_V1_DDL,
  SCHEMA_V1_TABLES,
  SQLITE_SCHEMA_VERSION,
  findMissingSchemaV1Tables,
  getPendingMigrations,
} from '../src/index.ts'

describe('SQLite schema', () => {
  it('freezes thirty tables and reports none missing from the DDL', () => {
    expect(SQLITE_SCHEMA_VERSION).toBe(2)
    expect(SCHEMA_V1_TABLES).toHaveLength(30)
    expect(findMissingSchemaV1Tables()).toEqual([])
    expect(new Set(SCHEMA_V1_TABLES).size).toBe(30)
  })

  it('executes the DDL and creates every frozen table', () => {
    const db = new DatabaseSync(':memory:')
    try {
      db.exec(SCHEMA_V1_DDL)
      const rows = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as { name: string }[]
      expect(rows.map(row => row.name).sort()).toEqual([...SCHEMA_V1_TABLES].sort())
      const indexes = db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'").all() as { name: string }[]
      expect(indexes.map(index => index.name)).toContain('uq_risk_cycle_active')
    } finally {
      db.close()
    }
  })

  it('enforces at most one active RiskCycle per RiskEvent', () => {
    const db = new DatabaseSync(':memory:')
    try {
      db.exec(SCHEMA_V1_DDL)
      db.exec(`
        INSERT INTO risk_event (risk_event_id, subject_type, subject_id, risk_type, first_detected_at, last_detected_at,
          risk_cycle_ids_json, data_quality_json, source_refs_json, created_at, updated_at)
        VALUES ('re-1', 'ACCOUNT', 'acct-1', 'BR-001', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
          '[]', '{}', '[]', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')
      `)
      const insertCycle = db.prepare(`
        INSERT INTO risk_cycle (risk_cycle_id, risk_event_id, window_start, window_end, status,
          consecutive_no_hit_windows, data_quality_streak_json, snapshot_id)
        VALUES (?, 're-1', '2026-01-01T00:00:00.000Z', '2026-01-01T00:05:00.000Z', ?, 0, '[]', 'cfg-1')
      `)
      insertCycle.run('rc-1', 'TRIGGERED')
      expect(() => insertCycle.run('rc-2', 'ONGOING')).toThrow()
      insertCycle.run('rc-3', 'RECOVERED')
      expect((db.prepare('SELECT COUNT(*) AS count FROM risk_cycle').get() as { count: number }).count).toBe(2)
    } finally {
      db.close()
    }
  })

  it('enforces task cycle/trigger exclusivity in SQL', () => {
    const db = new DatabaseSync(':memory:')
    try {
      db.exec(SCHEMA_V1_DDL)
      const insertTask = db.prepare(`
        INSERT INTO task (task_id, task_type, status, cycle_id, trigger_id, input_hash, window_start, window_end,
          config_snapshot_id, idempotency_key_hash, attempt, max_attempts, progress, deadline_at, created_at, version)
        VALUES (?, 'COLLECTION', 'QUEUED', ?, ?, 'in-1', '2026-01-01T00:00:00.000Z', '2026-01-01T00:05:00.000Z',
          'cfg-1', ?, 0, 3, 0, '2026-01-01T00:10:00.000Z', '2026-01-01T00:00:00.000Z', 0)
      `)
      expect(() => insertTask.run('t-1', null, null, 'h'.repeat(64))).toThrow()
      expect(() => insertTask.run('t-2', 'c-1', 'tr-1', 'h'.repeat(64))).toThrow()
      expect(() => insertTask.run('t-3', 'c-1', null, 'h'.repeat(64))).not.toThrow()
    } finally {
      db.close()
    }
  })

  it('records migration strategy and pending migrations', () => {
    expect(MIGRATIONS.map(migration => migration.version)).toEqual([1, 2])
    expect(MIGRATIONS[0]!.ddl).toBe(SCHEMA_V1_DDL)
    expect(getPendingMigrations(0).map(migration => migration.version)).toEqual([1, 2])
    expect(getPendingMigrations(1).map(migration => migration.version)).toEqual([2])
    expect(getPendingMigrations(2)).toEqual([])
    expect(MIGRATION_STRATEGY.length).toBeGreaterThanOrEqual(5)
    expect(MIGRATION_STRATEGY.join(' ')).toContain('pre-migration')
  })
})
