import { DatabaseSync } from 'node:sqlite'
import { describe, expect, it } from 'vitest'
import {
  ALL_SCHEMA_TABLES,
  MIGRATIONS,
  MIGRATION_STRATEGY,
  SCHEMA_V4_DDL,
  SCHEMA_V3_DDL,
  SCHEMA_V2_DDL,
  SCHEMA_V2_TABLES,
  SCHEMA_V1_DDL,
  SCHEMA_V1_TABLES,
  SQLITE_SCHEMA_VERSION,
  findMissingSchemaV1Tables,
  findMissingSchemaTables,
  getPendingMigrations,
} from '../src/index.ts'

describe('SQLite schema', () => {
  it('freezes thirty tables and reports none missing from the DDL', () => {
    expect(SQLITE_SCHEMA_VERSION).toBe(4)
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
    expect(MIGRATIONS.map(migration => migration.version)).toEqual([1, 2, 3, 4])
    expect(MIGRATIONS[0]!.ddl).toBe(SCHEMA_V1_DDL)
    expect(MIGRATIONS[1]!.ddl).toBe(SCHEMA_V2_DDL)
    expect(MIGRATIONS[2]!.ddl).toBe(SCHEMA_V3_DDL)
    expect(MIGRATIONS[3]!.ddl).toBe(SCHEMA_V4_DDL)
    expect(getPendingMigrations(0).map(migration => migration.version)).toEqual([1, 2, 3, 4])
    expect(getPendingMigrations(1).map(migration => migration.version)).toEqual([2, 3, 4])
    expect(getPendingMigrations(2).map(migration => migration.version)).toEqual([3, 4])
    expect(getPendingMigrations(3).map(migration => migration.version)).toEqual([4])
    expect(getPendingMigrations(4)).toEqual([])
    expect(MIGRATION_STRATEGY.length).toBeGreaterThanOrEqual(5)
    expect(MIGRATION_STRATEGY.join(' ')).toContain('pre-migration')
  })
})

describe('SQLite schema v4', () => {
  it('adds outbox report context columns and accepts rows without them', () => {
    const db = new DatabaseSync(':memory:')
    try {
      db.exec(SCHEMA_V1_DDL)
      db.exec(SCHEMA_V2_DDL)
      db.exec(SCHEMA_V3_DDL)
      db.exec(SCHEMA_V4_DDL)
      const columns = db.prepare('PRAGMA table_info(outbox)').all() as { name: string }[]
      expect(columns.map(column => column.name)).toEqual(expect.arrayContaining(['config_snapshot_id', 'source_versions_json']))
      const insert = db.prepare(`
        INSERT INTO outbox (outbox_id, aggregate_type, aggregate_id, event_type, payload_ref, payload_hash,
          status, attempts, next_attempt_at, created_at, delivered_at, config_snapshot_id, source_versions_json)
        VALUES (?, 'RISK_EVENT', 're-1', 'report-requested', 'report-request:re-1:rc-1:newRisk', ?, 'PENDING', 0,
          '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL, ?, ?)
      `)
      insert.run('outbox-1', 'a'.repeat(64), 'cfg-1', JSON.stringify({ configSnapshotVersion: '1' }))
      db.prepare(`
        INSERT INTO outbox (outbox_id, aggregate_type, aggregate_id, event_type, payload_ref, payload_hash,
          status, attempts, next_attempt_at, created_at, delivered_at)
        VALUES ('outbox-2', 'RISK_EVENT', 're-1', 'other', 'ref', ?, 'PENDING', 0,
          '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL)
      `).run('b'.repeat(64))
      const row = db.prepare('SELECT config_snapshot_id, source_versions_json FROM outbox WHERE outbox_id = ?').get('outbox-1') as {
        config_snapshot_id: string
        source_versions_json: string
      }
      expect(row).toEqual({ config_snapshot_id: 'cfg-1', source_versions_json: JSON.stringify({ configSnapshotVersion: '1' }) })
      const legacy = db.prepare('SELECT config_snapshot_id, source_versions_json FROM outbox WHERE outbox_id = ?').get('outbox-2') as {
        config_snapshot_id: string | null
        source_versions_json: string | null
      }
      expect(legacy).toEqual({ config_snapshot_id: null, source_versions_json: null })
    } finally {
      db.close()
    }
  })
})

describe('SQLite schema v3', () => {
  it('adds only the risk_event_history table and reports none missing', () => {
    expect(SCHEMA_V2_TABLES).toEqual(['risk_event_history'])
    expect(ALL_SCHEMA_TABLES).toHaveLength(31)
    expect(findMissingSchemaTables()).toEqual([])
  })

  it('creates risk_event_history with status and event checks', () => {
    const db = new DatabaseSync(':memory:')
    try {
      db.exec(SCHEMA_V1_DDL)
      db.exec(SCHEMA_V2_DDL)
      db.exec(SCHEMA_V3_DDL)
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as { name: string }[]
      expect(tables.map(row => row.name).sort()).toEqual([...ALL_SCHEMA_TABLES].sort())
      const insertEvent = db.prepare(`
        INSERT INTO risk_event (risk_event_id, subject_type, subject_id, risk_type, first_detected_at, last_detected_at,
          risk_cycle_ids_json, data_quality_json, source_refs_json, created_at, updated_at)
        VALUES ('re-1', 'ACCOUNT', 'acct-1', 'BR-001', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
          '[]', '{}', '[]', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')
      `)
      insertEvent.run()
      db.prepare(`
        INSERT INTO risk_cycle (risk_cycle_id, risk_event_id, window_start, window_end, status,
          consecutive_no_hit_windows, data_quality_streak_json, snapshot_id)
        VALUES ('rc-1', 're-1', '2026-01-01T00:00:00.000Z', '2026-01-01T00:05:00.000Z', 'TRIGGERED', 0, '[]', 'cfg-1')
      `).run()
      const insertHistory = db.prepare(`
        INSERT INTO risk_event_history (history_id, risk_event_id, risk_cycle_id, from_status, to_status, trigger,
          rule_refs_json, operator, occurred_at, audit_ref)
        VALUES (?, 're-1', 'rc-1', ?, ?, ?, '[]', 'admin-1', '2026-01-01T00:00:00.000Z', 'audit-1')
      `)
      expect(() => insertHistory.run('h-1', null, 'TRIGGERED', 'DETECTED_ABNORMAL')).not.toThrow()
      expect(() => insertHistory.run('h-2', 'TRIGGERED', 'BOGUS', 'DETECTED_ABNORMAL')).toThrow()
    } finally {
      db.close()
    }
  })
})
