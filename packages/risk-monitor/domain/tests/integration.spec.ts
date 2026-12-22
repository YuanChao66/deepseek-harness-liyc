import { readFileSync, readdirSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  ADMIN_OPERATION_TYPES,
  SCHEMA_V1_DDL,
  TOOL_NAMES,
  adminSigningBytes,
  validateToolInput,
  verifyAdminCommandSignature,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  DELIVERY_TRANSITIONS,
  EVENT_LIFECYCLE_TRANSITIONS,
  EVENT_TRANSITIONS,
  INSPECTION_CYCLE_TRANSITIONS,
  NEW_EVENT_TRANSITIONS,
  OUTBOX_TRANSITIONS,
  PROPOSAL_TRANSITIONS,
  RISK_CYCLE_TRANSITIONS,
  TASK_TRANSITIONS,
  type TransitionRow,
} from '../src/index.ts'

function readJson(relativePath: string): Record<string, unknown> {
  return JSON.parse(readFileSync(new URL(relativePath, import.meta.url), 'utf8')) as Record<string, unknown>
}

function statusCheckValues(table: string, column: string): string[] {
  const tableBody = new RegExp(`CREATE TABLE ${table} \\(([\\s\\S]*?)\\n\\);`).exec(SCHEMA_V1_DDL)?.[1] ?? ''
  const match = new RegExp(`${column} TEXT NOT NULL CHECK \\(${column} IN \\(([^)]*)\\)\\)`).exec(tableBody)
  if (match?.[1] === undefined) throw new Error(`no CHECK constraint for ${table}.${column}`)
  return match[1].split(',').map(value => value.trim().replace(/^'|'$/g, '')).sort()
}

function transitionStates(table: readonly TransitionRow<string, string>[]): string[] {
  const states = new Set<string>()
  for (const row of table) {
    if (row.from !== '*' && row.from !== 'NEW') states.add(row.from)
    states.add(row.to)
  }
  return [...states].sort()
}

const ALIGNED_TABLES: readonly [string, readonly TransitionRow<string, string>[]][] = [
  ['risk_cycle', RISK_CYCLE_TRANSITIONS],
  ['proposal', PROPOSAL_TRANSITIONS],
  ['inspection_cycle', INSPECTION_CYCLE_TRANSITIONS],
  ['task', TASK_TRANSITIONS],
  ['event', [...EVENT_TRANSITIONS, ...NEW_EVENT_TRANSITIONS]],
  ['event_lifecycle', EVENT_LIFECYCLE_TRANSITIONS],
  ['delivery', DELIVERY_TRANSITIONS],
  ['outbox', OUTBOX_TRANSITIONS],
]

describe('contract and domain integration', () => {
  it('consumes contracts from domain without a circular package dependency', () => {
    const contractsPackage = readJson('../../contracts/package.json')
    const domainPackage = readJson('../../domain/package.json')
    const domainDependencies = domainPackage.dependencies as Record<string, string>
    expect(domainDependencies['@deepseek-ai/dsh-risk-monitor-contracts']).toBe('workspace:*')
    for (const section of ['dependencies', 'peerDependencies', 'devDependencies'] as const) {
      const entries = (contractsPackage[section] ?? {}) as Record<string, string>
      expect(Object.hasOwn(entries, '@deepseek-ai/dsh-risk-monitor-domain')).toBe(false)
    }

    const contractsSrc = fileURLToPath(new URL('../../contracts/src/', import.meta.url))
    const domainSrc = fileURLToPath(new URL('../src/', import.meta.url))
    const contractsSources = readdirSync(contractsSrc).map(name => readFileSync(`${contractsSrc}${name}`, 'utf8'))
    const domainSources = readdirSync(domainSrc).map(name => readFileSync(`${domainSrc}${name}`, 'utf8'))
    expect(contractsSources.some(source => /dsh-risk-monitor-domain|\.\.\/domain\//.test(source))).toBe(false)
    expect(domainSources.some(source => source.includes('@deepseek-ai/dsh-risk-monitor-contracts'))).toBe(true)
  })

  it('aligns every state-machine table with the SQLite CHECK constraints', () => {
    for (const [table, rows] of ALIGNED_TABLES) {
      expect(statusCheckValues(table, 'status'), table).toEqual(transitionStates(rows))
    }
  })

  it('commits and rolls back the risk aggregate in one SQLite transaction', () => {
    const db = new DatabaseSync(':memory:')
    try {
      db.exec(SCHEMA_V1_DDL)
      db.exec('BEGIN')
      db.exec(`
        INSERT INTO risk_event (risk_event_id, subject_type, subject_id, risk_type, first_detected_at, last_detected_at,
          risk_cycle_ids_json, data_quality_json, source_refs_json, created_at, updated_at)
        VALUES ('re-1', 'ACCOUNT', 'acct-1', 'BR-001', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
          '[]', '{}', '[]', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
        INSERT INTO risk_cycle (risk_cycle_id, risk_event_id, window_start, window_end, status,
          consecutive_no_hit_windows, data_quality_streak_json, snapshot_id)
        VALUES ('rc-1', 're-1', '2026-01-01T00:00:00.000Z', '2026-01-01T00:05:00.000Z', 'TRIGGERED', 0, '[]', 'cfg-1');
        INSERT INTO risk_cycle_transition (transition_id, risk_cycle_id, from_status, to_status, trigger, actor, audit_ref, occurred_at)
        VALUES ('rt-1', 'rc-1', 'PENDING', 'TRIGGERED', 'MANUAL_CONFIRM_ABNORMAL', 'ADMIN', 'audit-1', '2026-01-01T00:01:00.000Z');
        INSERT INTO evidence (evidence_id, version, risk_event_id, risk_cycle_id, evidence_type, rule_refs_json,
          metric_refs_json, calculation_version, key_input_snapshot_ref, relation_refs_json, source_refs_json,
          summary, content_ref, content_hash, pii_level, data_quality_json, computed_at, rule_set_version,
          score_formula_version, appended_at, audit_ref)
        VALUES ('ev-1', 1, 're-1', 'rc-1', 'RULE_HIT', '[]', '[]', '1', 'snap-1', '[]', '[]',
          'rule hit summary', 'ref-1', '${'a'.repeat(64)}', 'NONE', '{}', '2026-01-01T00:02:00.000Z', '1', '1',
          '2026-01-01T00:02:00.000Z', 'audit-2');
      `)
      db.exec('COMMIT')
      const count = (table: string): number =>
        (db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get() as { count: number }).count
      expect([count('risk_event'), count('risk_cycle'), count('risk_cycle_transition'), count('evidence')]).toEqual([1, 1, 1, 1])

      db.exec('BEGIN')
      db.exec(`
        INSERT INTO risk_event (risk_event_id, subject_type, subject_id, risk_type, first_detected_at, last_detected_at,
          risk_cycle_ids_json, data_quality_json, source_refs_json, created_at, updated_at)
        VALUES ('re-2', 'ACCOUNT', 'acct-2', 'BR-001', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
          '[]', '{}', '[]', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
        INSERT INTO risk_cycle (risk_cycle_id, risk_event_id, window_start, window_end, status,
          consecutive_no_hit_windows, data_quality_streak_json, snapshot_id)
        VALUES ('rc-2', 're-2', '2026-01-01T00:00:00.000Z', '2026-01-01T00:05:00.000Z', 'TRIGGERED', 0, '[]', 'cfg-1');
      `)
      db.exec('ROLLBACK')
      expect([count('risk_event'), count('risk_cycle')]).toEqual([1, 1])
    } finally {
      db.close()
    }
  })

  it('freezes the eleven business tools and keeps admin commands out of tools', () => {
    expect(TOOL_NAMES).toEqual([
      'collect_business_data',
      'collect_system_metrics',
      'collect_application_logs',
      'calculate_metrics',
      'evaluate_risk_rules',
      'query_risks',
      'manage_action_proposals',
      'generate_risk_reports',
      'get_monitor_health',
      'query_task_status',
      'query_application_logs',
    ])
    for (const operation of ADMIN_OPERATION_TYPES) {
      expect(TOOL_NAMES).not.toContain(operation)
    }
    expect(validateToolInput('query_risks', { commandId: 'cmd-1', operationType: 'TASK_CANCEL' }).length).toBeGreaterThan(0)
  })

  it('verifies the admin command fixture over its RFC 8785 signing bytes', () => {
    const fixture = readJson('../../contracts/fixtures/admin-signature.json')
    const command = fixture.command as Record<string, unknown>
    const canonicalJson = fixture.canonicalJson as string
    const publicKeyPem = fixture.publicKeyPem as string
    expect(new TextDecoder().decode(adminSigningBytes(command))).toBe(canonicalJson)
    expect(verifyAdminCommandSignature(command, publicKeyPem)).toBe(true)
  })
})
