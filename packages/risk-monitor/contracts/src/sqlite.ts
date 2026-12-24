/**
 * SQLite schema and migration strategy for the risk-monitor authoritative
 * store. Table names and ownership are frozen by 03 §7 and the W0 ticket.
 */

/** Current SQLite schema version. */
export const SQLITE_SCHEMA_VERSION = 4

/** Tables required by the W0 ticket and 03 §7. */
export const SCHEMA_V1_TABLES = [
  'config_snapshot',
  'inspection_cycle',
  'task',
  'task_lease',
  'event',
  'event_lifecycle',
  'source_identity',
  'subject',
  'metric',
  'evaluation',
  'risk_event',
  'risk_cycle',
  'risk_cycle_transition',
  'attack_event',
  'attack_event_link',
  'evidence',
  'proposal',
  'proposal_review',
  'report',
  'report_narrative',
  'alert',
  'notification',
  'delivery',
  'delivery_attempt',
  'outbox',
  'inbox',
  'admin_command',
  'admin_nonce',
  'audit_log',
  'schema_migration',
] as const

/** Table name in schema v1. */
export type SchemaV1Table = (typeof SCHEMA_V1_TABLES)[number]

/** Tables added by schema v2. */
export const SCHEMA_V2_TABLES = ['risk_event_history'] as const

/** Table name in schema v2. */
export type SchemaV2Table = (typeof SCHEMA_V2_TABLES)[number]

/** Every table created by the ordered schema migrations. */
export const ALL_SCHEMA_TABLES = [...SCHEMA_V1_TABLES, ...SCHEMA_V2_TABLES] as const

/**
 * DDL for schema v1. All timestamps are UTC ISO-8601 text; identifiers are
 * opaque text; JSON payloads are stored as JSON text; enums are enforced with
 * CHECK constraints matching the closed enumerations.
 */
export const SCHEMA_V1_DDL = `
CREATE TABLE schema_migration (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at TEXT NOT NULL,
  checksum TEXT NOT NULL
);

CREATE TABLE config_snapshot (
  config_snapshot_id TEXT PRIMARY KEY,
  version INTEGER NOT NULL,
  dsh_config_hash TEXT NOT NULL,
  business_config_hash TEXT NOT NULL,
  schedule_snapshot_hash TEXT NOT NULL,
  credential_refs_json TEXT NOT NULL,
  loaded_at TEXT NOT NULL,
  effective_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUPERSEDED', 'ROLLED_BACK')),
  validated_at TEXT NOT NULL,
  rolled_back_from TEXT,
  validation_errors_json TEXT NOT NULL
);

CREATE TABLE inspection_cycle (
  cycle_id TEXT PRIMARY KEY,
  schedule_id TEXT NOT NULL,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  trigger_type TEXT NOT NULL CHECK (trigger_type IN ('SCHEDULE', 'BACKFILL', 'OPERATOR')),
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'SUCCEEDED', 'PARTIAL', 'FAILED', 'MISSED', 'CANCELLED', 'UNKNOWN')),
  snapshot_id TEXT NOT NULL,
  schedule_snapshot_hash TEXT NOT NULL,
  expected_components_json TEXT NOT NULL,
  task_ids_json TEXT NOT NULL,
  evaluation_id TEXT,
  report_id TEXT,
  notification_id TEXT,
  created_by TEXT NOT NULL CHECK (created_by IN ('SCHEDULER', 'ADMIN', 'RECOVERY')),
  created_at TEXT,
  completed_at TEXT,
  idempotency_key_hash TEXT NOT NULL UNIQUE,
  catch_up INTEGER NOT NULL CHECK (catch_up IN (0, 1)),
  missed_reason TEXT,
  error_json TEXT
);
CREATE INDEX idx_inspection_cycle_window ON inspection_cycle (schedule_id, window_start, window_end);

CREATE TABLE task (
  task_id TEXT PRIMARY KEY,
  task_type TEXT NOT NULL CHECK (task_type IN ('COLLECTION', 'EVALUATION', 'REPORT', 'NOTIFICATION')),
  status TEXT NOT NULL CHECK (status IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'TIMED_OUT', 'UNKNOWN')),
  cycle_id TEXT,
  trigger_id TEXT,
  input_hash TEXT NOT NULL,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  mode TEXT CHECK (mode IS NULL OR mode IN ('WINDOW', 'BACKFILL')),
  source_id TEXT,
  config_snapshot_id TEXT NOT NULL,
  idempotency_key_hash TEXT NOT NULL UNIQUE,
  attempt INTEGER NOT NULL,
  max_attempts INTEGER NOT NULL,
  progress INTEGER NOT NULL,
  deadline_at TEXT NOT NULL,
  cancel_requested_at TEXT,
  cancel_reason TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  error_json TEXT,
  result_ref_json TEXT,
  lease_owner TEXT,
  lease_expires_at TEXT,
  version INTEGER NOT NULL,
  CHECK ((cycle_id IS NOT NULL) <> (trigger_id IS NOT NULL))
);
CREATE INDEX idx_task_status ON task (status);
CREATE INDEX idx_task_cycle ON task (cycle_id);

CREATE TABLE task_lease (
  task_id TEXT PRIMARY KEY REFERENCES task (task_id),
  lease_owner TEXT NOT NULL,
  acquired_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  heartbeat_at TEXT NOT NULL
);

CREATE TABLE event (
  event_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  source_id TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('MYSQL', 'SSH', 'HTTP', 'MYSQL_LOG_TABLE')),
  event_type TEXT NOT NULL CHECK (event_type IN ('TRANSACTION', 'LOGIN', 'API_ACCESS', 'SYSTEM_METRIC', 'APPLICATION_LOG')),
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  event_time TEXT NOT NULL,
  collected_at TEXT NOT NULL,
  ingested_at TEXT NOT NULL,
  producer TEXT,
  trace_id TEXT,
  correlation_id TEXT,
  tags_json TEXT,
  payload_json TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  source_reference_json TEXT NOT NULL,
  source_version TEXT,
  idempotency_key TEXT NOT NULL,
  idempotency_key_hash TEXT NOT NULL UNIQUE,
  quality_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACCEPTED', 'DUPLICATE', 'REJECTED', 'QUARANTINED', 'SUPERSEDED')),
  status_reason TEXT,
  lifecycle_ref TEXT NOT NULL,
  supersedes_event_id TEXT,
  superseded_by_event_id TEXT
);
CREATE INDEX idx_event_source_time ON event (source_id, event_time);
CREATE INDEX idx_event_type_time ON event (event_type, event_time);

CREATE TABLE event_lifecycle (
  lifecycle_id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES event (event_id),
  status TEXT NOT NULL CHECK (status IN ('RECEIVED', 'PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'STORED', 'DROPPED', 'FAILED')),
  reason TEXT,
  attempt INTEGER NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  next_retry_at TEXT,
  last_error_json TEXT
);
CREATE INDEX idx_event_lifecycle_event ON event_lifecycle (event_id);

CREATE TABLE source_identity (
  source_id TEXT PRIMARY KEY,
  source_type TEXT NOT NULL CHECK (source_type IN ('MYSQL', 'SSH', 'HTTP', 'MYSQL_LOG_TABLE')),
  version TEXT NOT NULL,
  endpoint_ref TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ENABLED', 'DISABLED', 'UNHEALTHY')),
  health_json TEXT NOT NULL
);

CREATE TABLE subject (
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  display_ref TEXT,
  pii_token TEXT,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  PRIMARY KEY (subject_type, subject_id)
);

CREATE TABLE metric (
  metric_id TEXT PRIMARY KEY,
  metric_key TEXT NOT NULL,
  metric_version TEXT NOT NULL,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  value_text TEXT,
  unit TEXT NOT NULL,
  precision INTEGER NOT NULL,
  aggregation TEXT NOT NULL,
  sample_count INTEGER NOT NULL,
  dimensions_json TEXT NOT NULL,
  calculation_id TEXT NOT NULL,
  calculation_version TEXT NOT NULL,
  data_quality_json TEXT NOT NULL,
  computed_at TEXT NOT NULL,
  source_versions_json TEXT NOT NULL
);
CREATE INDEX idx_metric_key_window ON metric (metric_key, window_start, window_end);

CREATE TABLE evaluation (
  evaluation_id TEXT PRIMARY KEY,
  rule_set_version TEXT NOT NULL,
  score_formula_version TEXT NOT NULL,
  config_snapshot_id TEXT NOT NULL,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  input_refs_json TEXT NOT NULL,
  input_metric_versions_json TEXT NOT NULL,
  entity_scope_json TEXT NOT NULL,
  evaluation_status TEXT NOT NULL CHECK (evaluation_status IN ('HIT', 'NO_HIT', 'INSUFFICIENT_DATA')),
  matched_rules_json TEXT NOT NULL,
  risk_refs_json TEXT NOT NULL,
  evidence_refs_json TEXT NOT NULL,
  data_quality_json TEXT NOT NULL,
  score INTEGER,
  severity TEXT CHECK (severity IS NULL OR severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  computed_at TEXT NOT NULL,
  CHECK ((evaluation_status = 'HIT' AND score IS NOT NULL AND severity IS NOT NULL) OR (evaluation_status <> 'HIT' AND score IS NULL AND severity IS NULL))
);

CREATE TABLE risk_event (
  risk_event_id TEXT PRIMARY KEY,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  risk_type TEXT NOT NULL CHECK (risk_type IN ('BR-001', 'BR-002', 'BR-003', 'APP_LOG_ERROR')),
  first_detected_at TEXT NOT NULL,
  last_detected_at TEXT NOT NULL,
  current_severity TEXT CHECK (current_severity IS NULL OR current_severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  active_risk_cycle_id TEXT,
  risk_cycle_ids_json TEXT NOT NULL,
  data_quality_json TEXT NOT NULL,
  source_refs_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_risk_event_subject ON risk_event (subject_type, subject_id, risk_type);

CREATE TABLE risk_cycle (
  risk_cycle_id TEXT PRIMARY KEY,
  risk_event_id TEXT NOT NULL REFERENCES risk_event (risk_event_id),
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'RECOVERED', 'UNKNOWN')),
  score INTEGER,
  severity TEXT CHECK (severity IS NULL OR severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  closure_source TEXT CHECK (closure_source IS NULL OR closure_source IN ('AUTO_RECOVERY', 'MANUAL_CLOSE', 'UNKNOWN_RESOLVE')),
  reopen_source TEXT CHECK (reopen_source IS NULL OR reopen_source IN ('MANUAL_REOPEN', 'AUTO_DETECTION')),
  previous_cycle_id TEXT,
  consecutive_no_hit_windows INTEGER NOT NULL,
  required_no_hit_windows INTEGER NOT NULL DEFAULT 2,
  data_quality_streak_json TEXT NOT NULL,
  snapshot_id TEXT NOT NULL,
  created_at TEXT,
  closed_at TEXT,
  version INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_risk_cycle_event_window ON risk_cycle (risk_event_id, window_start, window_end);
CREATE UNIQUE INDEX uq_risk_cycle_active ON risk_cycle (risk_event_id) WHERE status IN ('PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'UNKNOWN');

CREATE TABLE risk_cycle_transition (
  transition_id TEXT PRIMARY KEY,
  risk_cycle_id TEXT NOT NULL REFERENCES risk_cycle (risk_cycle_id),
  from_status TEXT NOT NULL CHECK (from_status IN ('PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'RECOVERED', 'UNKNOWN')),
  to_status TEXT NOT NULL CHECK (to_status IN ('PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'RECOVERED', 'UNKNOWN')),
  trigger TEXT NOT NULL,
  closure_source TEXT,
  reopen_source TEXT,
  reason TEXT,
  actor TEXT NOT NULL,
  audit_ref TEXT NOT NULL,
  occurred_at TEXT NOT NULL
);
CREATE INDEX idx_risk_cycle_transition_cycle ON risk_cycle_transition (risk_cycle_id, occurred_at);

CREATE TABLE attack_event (
  attack_event_id TEXT PRIMARY KEY,
  attack_type TEXT NOT NULL,
  risk_event_ids_json TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  severity TEXT CHECK (severity IS NULL OR severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  evidence_refs_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RESOLVED', 'UNKNOWN')),
  created_at TEXT NOT NULL,
  closed_at TEXT
);

CREATE TABLE attack_event_link (
  link_id TEXT PRIMARY KEY,
  attack_event_id TEXT NOT NULL REFERENCES attack_event (attack_event_id),
  risk_event_id TEXT NOT NULL REFERENCES risk_event (risk_event_id),
  basis TEXT NOT NULL,
  confidence REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
  valid_from TEXT,
  valid_to TEXT,
  source TEXT NOT NULL CHECK (source IN ('AUTO', 'MANUAL')),
  invalidated INTEGER NOT NULL CHECK (invalidated IN (0, 1))
);

CREATE TABLE evidence (
  evidence_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  risk_event_id TEXT NOT NULL REFERENCES risk_event (risk_event_id),
  risk_cycle_id TEXT NOT NULL REFERENCES risk_cycle (risk_cycle_id),
  evidence_type TEXT NOT NULL CHECK (evidence_type IN ('RULE_HIT', 'METRIC_SNAPSHOT', 'LOG_EXCERPT', 'DATA_QUALITY', 'MANUAL_RECORD')),
  rule_refs_json TEXT NOT NULL,
  metric_refs_json TEXT NOT NULL,
  calculation_version TEXT NOT NULL,
  key_input_snapshot_ref TEXT NOT NULL,
  relation_refs_json TEXT NOT NULL,
  source_refs_json TEXT NOT NULL,
  summary TEXT NOT NULL CHECK (length(summary) <= 512),
  content_ref TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  pii_level TEXT NOT NULL CHECK (pii_level IN ('NONE', 'MASKED', 'TOKENIZED')),
  data_quality_json TEXT NOT NULL,
  computed_at TEXT NOT NULL,
  rule_set_version TEXT NOT NULL,
  score_formula_version TEXT NOT NULL,
  appended_at TEXT NOT NULL,
  supersedes TEXT,
  audit_ref TEXT NOT NULL,
  PRIMARY KEY (evidence_id, version)
);
CREATE INDEX idx_evidence_risk ON evidence (risk_event_id, risk_cycle_id);

CREATE TABLE proposal (
  proposal_id TEXT PRIMARY KEY,
  risk_event_id TEXT NOT NULL REFERENCES risk_event (risk_event_id),
  risk_cycle_id TEXT NOT NULL REFERENCES risk_cycle (risk_cycle_id),
  category TEXT NOT NULL CHECK (category IN ('ACCOUNT', 'NETWORK', 'API', 'INVESTIGATION', 'GENERAL')),
  proposal_type TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  recommendation TEXT NOT NULL,
  reason TEXT NOT NULL,
  applicable_targets_json TEXT NOT NULL,
  rule_refs_json TEXT NOT NULL,
  evidence_refs_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('GENERATED', 'SUBMITTED', 'WITHDRAWN', 'EXPIRED', 'SUPERSEDED')),
  version INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT,
  submitted_at TEXT,
  withdrawn_at TEXT,
  superseded_by TEXT,
  expires_at TEXT,
  idempotency_key_hash TEXT NOT NULL
);
CREATE INDEX idx_proposal_risk ON proposal (risk_event_id, risk_cycle_id);

CREATE TABLE proposal_review (
  review_id TEXT PRIMARY KEY,
  proposal_id TEXT NOT NULL REFERENCES proposal (proposal_id),
  proposal_version INTEGER NOT NULL,
  reviewer TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('ACKNOWLEDGED', 'DISMISSED', 'NEEDS_MORE_INFO')),
  note TEXT,
  recorded_at TEXT NOT NULL,
  audit_ref TEXT NOT NULL
);

CREATE TABLE report (
  report_id TEXT PRIMARY KEY,
  report_type TEXT NOT NULL CHECK (report_type IN ('CYCLE_REPORT', 'RISK_REPORT', 'AD_HOC_REPORT')),
  scope_json TEXT NOT NULL,
  format TEXT NOT NULL CHECK (format IN ('JSON', 'MARKDOWN')),
  file_ref TEXT NOT NULL,
  data_cutoff_at TEXT NOT NULL,
  source_versions_json TEXT NOT NULL,
  config_snapshot_id TEXT NOT NULL,
  consistency_level TEXT NOT NULL CHECK (consistency_level IN ('POINT_IN_TIME', 'BEST_EFFORT', 'PARTIAL')),
  narrative_attachment_ref TEXT,
  status TEXT NOT NULL CHECK (status IN ('GENERATED', 'PARTIAL', 'FAILED')),
  created_at TEXT NOT NULL
);

CREATE TABLE report_narrative (
  narrative_id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES report (report_id),
  narrative_version INTEGER NOT NULL,
  title TEXT NOT NULL,
  body_ref TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  language TEXT NOT NULL,
  based_on_evidence_refs_json TEXT NOT NULL,
  author_type TEXT NOT NULL CHECK (author_type IN ('AGENT', 'HUMAN')),
  created_at TEXT NOT NULL,
  UNIQUE (report_id, narrative_version)
);

CREATE TABLE alert (
  alert_id TEXT PRIMARY KEY,
  alert_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  source_ref TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
  details_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  resolved_at TEXT
);

CREATE TABLE notification (
  notification_id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN ('CYCLE_COMPLETED', 'RISK_ALERT', 'COVERAGE_ALERT', 'DELIVERY_FAILURE')),
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  cycle_id TEXT,
  risk_event_id TEXT,
  report_id TEXT,
  message TEXT NOT NULL,
  dedupe_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (type, dedupe_key)
);

CREATE TABLE delivery (
  delivery_id TEXT PRIMARY KEY,
  notification_id TEXT NOT NULL REFERENCES notification (notification_id),
  channel TEXT NOT NULL CHECK (channel IN ('WEBHOOK', 'AGENT_SESSION')),
  target_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'SENDING', 'SENT', 'FAILED', 'UNKNOWN', 'DEAD_LETTER')),
  dedupe_key TEXT NOT NULL,
  attempt_count INTEGER NOT NULL,
  next_retry_at TEXT,
  created_at TEXT,
  delivered_at TEXT,
  last_error_json TEXT
);

CREATE TABLE delivery_attempt (
  attempt_id TEXT PRIMARY KEY,
  delivery_id TEXT NOT NULL REFERENCES delivery (delivery_id),
  attempt_no INTEGER NOT NULL CHECK (attempt_no >= 1),
  started_at TEXT,
  finished_at TEXT,
  result TEXT NOT NULL CHECK (result IN ('SENT', 'FAILED', 'UNKNOWN')),
  error_json TEXT,
  provider_message_id TEXT,
  request_ref TEXT,
  response_ref TEXT,
  UNIQUE (delivery_id, attempt_no)
);

CREATE TABLE outbox (
  outbox_id TEXT PRIMARY KEY,
  aggregate_type TEXT NOT NULL,
  aggregate_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_ref TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'PROCESSING', 'SENT', 'FAILED', 'UNKNOWN')),
  attempts INTEGER NOT NULL,
  next_attempt_at TEXT NOT NULL,
  created_at TEXT,
  delivered_at TEXT
);
CREATE INDEX idx_outbox_status ON outbox (status, next_attempt_at);

CREATE TABLE inbox (
  inbox_id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  message_id TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('RECEIVED', 'PROCESSED', 'DUPLICATE', 'FAILED')),
  received_at TEXT,
  processed_at TEXT,
  UNIQUE (source, message_id)
);

CREATE TABLE admin_command (
  command_id TEXT PRIMARY KEY,
  schema_version TEXT NOT NULL,
  operation_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  reason TEXT NOT NULL,
  expected_version INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  nonce TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  auth_mode TEXT NOT NULL CHECK (auth_mode IN ('SIGNATURE', 'OS_ACL')),
  signature TEXT,
  key_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('RECEIVED', 'PROCESSING', 'COMPLETED', 'REJECTED', 'UNKNOWN')),
  result_json TEXT,
  error_json TEXT,
  created_at TEXT,
  completed_at TEXT
);

CREATE TABLE admin_nonce (
  operator TEXT NOT NULL,
  nonce TEXT NOT NULL,
  command_id TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (operator, nonce)
);

CREATE TABLE audit_log (
  audit_id TEXT PRIMARY KEY,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('AGENT', 'ADMIN', 'SYSTEM')),
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  object_refs_json TEXT NOT NULL,
  params_hash TEXT NOT NULL,
  result_status TEXT NOT NULL CHECK (result_status IN ('SUCCESS', 'REJECTED', 'FAILED', 'UNKNOWN')),
  before_state_json TEXT,
  after_state_json TEXT,
  at TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  config_snapshot_id TEXT,
  pii_level TEXT NOT NULL CHECK (pii_level IN ('NONE', 'MASKED', 'TOKENIZED'))
);
CREATE INDEX idx_audit_log_at ON audit_log (at);
`

/**
 * DDL for schema v2: append-only guards. Audit rows cannot be updated or
 * deleted; Evidence rows cannot be updated and require a successful
 * retention.evidence.delete audit record before physical deletion.
 */
export const SCHEMA_V2_DDL = `
CREATE TRIGGER trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER trg_evidence_no_update
BEFORE UPDATE ON evidence
BEGIN
  SELECT RAISE(ABORT, 'evidence is append-only');
END;

CREATE TRIGGER trg_evidence_delete_requires_audit
BEFORE DELETE ON evidence
WHEN NOT EXISTS (
  SELECT 1 FROM audit_log
  WHERE action = 'retention.evidence.delete'
    AND result_status = 'SUCCESS'
    AND json_extract(after_state_json, '$.evidenceId') = OLD.evidence_id
    AND json_extract(after_state_json, '$.version') = OLD.version
)
BEGIN
  SELECT RAISE(ABORT, 'evidence physical delete requires retention audit');
END;
`

/** DDL for schema v3: RiskEventHistory records every risk-cycle status transition. */
export const SCHEMA_V3_DDL = `
CREATE TABLE risk_event_history (
  history_id TEXT PRIMARY KEY,
  risk_event_id TEXT NOT NULL REFERENCES risk_event (risk_event_id),
  risk_cycle_id TEXT NOT NULL REFERENCES risk_cycle (risk_cycle_id),
  from_status TEXT CHECK (from_status IS NULL OR from_status IN ('PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'RECOVERED', 'UNKNOWN')),
  to_status TEXT NOT NULL CHECK (to_status IN ('PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'RECOVERED', 'UNKNOWN')),
  trigger TEXT NOT NULL,
  rule_refs_json TEXT NOT NULL,
  operator TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  audit_ref TEXT NOT NULL
);
CREATE INDEX idx_risk_event_history_event ON risk_event_history (risk_event_id, occurred_at);
`

/** DDL for schema v4: the outbox table stores report snapshot and source-version context. */
export const SCHEMA_V4_DDL = `
ALTER TABLE outbox ADD COLUMN config_snapshot_id TEXT;
ALTER TABLE outbox ADD COLUMN source_versions_json TEXT;
`

/** One schema migration step. */
export interface SchemaMigration {
  version: number
  name: string
  ddl: string
}

/** Ordered schema migrations. Future versions append steps; applied steps are never rewritten. */
export const MIGRATIONS: readonly SchemaMigration[] = [
  { version: 1, name: 'initial', ddl: SCHEMA_V1_DDL },
  { version: 2, name: 'append-only-guards', ddl: SCHEMA_V2_DDL },
  { version: 3, name: 'risk_event_history', ddl: SCHEMA_V3_DDL },
  { version: 4, name: 'outbox_report_context', ddl: SCHEMA_V4_DDL },
]

/**
 * Migration strategy frozen by 03 §5.11: single-instance data-dir lock,
 * pre-migration backup, transactional apply, schema_migration record, rollback
 * on failure, fail-closed startup, index rebuild, and restore drill.
 */
export const MIGRATION_STRATEGY = [
  'acquire single-instance data directory lock',
  'validate business config before touching the database',
  'create pre-migration database backup',
  'apply pending migrations in one transaction and record schema_migration',
  'rollback the transaction and restore backup on any migration failure; fail startup',
  'rebuild indexes and verify integrity',
  'complete persistence recovery and unfinished-task coordination before business tools open',
] as const

/**
 * Return the migrations that still need to be applied from a current version.
 * @param currentVersion - schema version recorded in `schema_migration`.
 * @returns pending migrations in ascending version order.
 */
export function getPendingMigrations(currentVersion: number): SchemaMigration[] {
  return MIGRATIONS.filter(migration => migration.version > currentVersion).sort((left, right) => left.version - right.version)
}

/**
 * Verify that the DDL defines every frozen schema v1 table.
 * @returns missing table names; empty when complete.
 */
export function findMissingSchemaV1Tables(): string[] {
  const missing: string[] = []
  for (const table of SCHEMA_V1_TABLES) {
    if (!new RegExp(`CREATE TABLE ${table}\\b`, 'u').test(SCHEMA_V1_DDL)) missing.push(table)
  }
  return missing
}

/**
 * Verify that the ordered migrations define every expected table.
 * @returns missing table names; empty when complete.
 */
export function findMissingSchemaTables(): string[] {
  const missing: string[] = []
  for (const table of ALL_SCHEMA_TABLES) {
    if (!MIGRATIONS.some(migration => new RegExp(`CREATE TABLE ${table}\\b`, 'u').test(migration.ddl))) missing.push(table)
  }
  return missing
}
