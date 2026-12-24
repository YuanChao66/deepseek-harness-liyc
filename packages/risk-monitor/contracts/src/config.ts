import { z } from 'zod'
import {
  ADMIN_AUTH_MODES,
  ADMIN_OPERATION_TYPES,
  BASELINE_EXCLUSION_POLICIES,
  BASELINE_FREEZE_POLICIES,
  COLLECTION_MODES,
  COMPONENTS,
  DELIVERY_CHANNELS,
  LOG_LEVELS,
  METRIC_AGGREGATIONS,
  NOTIFICATION_TYPES,
  PROPOSAL_CATEGORIES,
  PROPOSAL_TYPES_BY_CATEGORY,
  QUERY_SORTS,
  RISK_TYPES,
  SEVERITIES,
  SOURCE_TYPES,
  type Component,
  type ProposalCategory,
  type Severity,
} from '@deepseek-ai/dsh-risk-monitor-domain'
import {
  credentialReferenceNamePattern,
  credentialReferenceNameSchema,
  idSchema,
  isoDateTimeSchema,
  schemaVersionSchema,
  stringListSchema,
  windowSchema,
} from '@deepseek-ai/dsh-risk-monitor-domain'
import {
  durationSchema,
  MAX_MULTI_HIT_BONUS,
  MIN_MULTI_HIT_BONUS,
  validateMetricDefinitions,
  validateRuleSet,
  type RuleMetricDefinitionView,
} from '@deepseek-ai/dsh-risk-monitor-domain'
import { metricDefinitionConfigSchema, ruleConfigSchema } from '@deepseek-ai/dsh-risk-monitor-domain'
import {
  cidrOverlapsBlockedAddress,
  isHostnameBlocked,
  isSafeHttpParameterValue,
  normalizeHttpHostname,
  parseCidrBlock,
  type HttpProvenance,
} from './http-policy.ts'

/** A config validation issue. */
export interface ConfigValidationIssue {
  code: string
  path: string
  message: string
}

/** DSH POSIX credential reference name (§7.3): a reference only, never a secret value. */
export const CREDENTIAL_REF_PATTERN = credentialReferenceNamePattern

/** Validated DSH credential reference name; rejects inline secrets, URLs, and paths. */
export const credentialRefSchema = credentialReferenceNameSchema

/** DSH runtime admin-channel config (§7.1). Contains no business values. */
export const dshAdminConfigSchema = z.strictObject({
  authMode: z.enum(ADMIN_AUTH_MODES),
  commandDir: z.string().min(1),
  acl: z.string().min(1),
  allowedCommands: z.array(z.enum(ADMIN_OPERATION_TYPES)).min(1),
  signingKeyRef: credentialRefSchema.nullable(),
  clockSkewSeconds: z.number().int().positive().default(300),
  nonceTtlSeconds: z.number().int().positive().default(600),
})
/** DSH runtime admin-channel config. */
export type DshAdminConfig = z.infer<typeof dshAdminConfigSchema>

/** DSH runtime notification target config (§7.1). */
export const dshNotificationConfigSchema = z.strictObject({
  agentTarget: z.strictObject({
    sessionId: idSchema,
  }),
})
/** DSH runtime notification target config. */
export type DshNotificationConfig = z.infer<typeof dshNotificationConfigSchema>

/** DSH runtime structured-log rotation and quota config (§7.1 extension). */
export const dshLoggingConfigSchema = z.strictObject({
  maxFileBytes: z.number().int().positive(),
  maxFiles: z.number().int().positive(),
})
/** DSH runtime structured-log rotation and quota config. */
export type DshLoggingConfig = z.infer<typeof dshLoggingConfigSchema>

/**
 * DSH runtime config placed in `cordis.patch.yml` and the plugin `Config`.
 * Rules, thresholds, metric formulas, SQL, and business schedule windows are
 * rejected here by strict object validation.
 */
export const dshRuntimeConfigSchema = z.strictObject({
  enabled: z.boolean(),
  dataDir: z.string().min(1),
  sqlitePath: z.string().min(1),
  businessConfigPath: z.string().min(1),
  scheduler: z.strictObject({ enabled: z.boolean() }),
  admin: dshAdminConfigSchema,
  notification: dshNotificationConfigSchema,
  logLevel: z.enum(LOG_LEVELS),
  logging: dshLoggingConfigSchema,
})
/** DSH runtime config. */
export type DshRuntimeConfig = z.infer<typeof dshRuntimeConfigSchema>

/** Weekday token for weekly schedules. */
export const WEEKDAYS = ['MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN'] as const

/** Wall-clock time of day in the business timezone (HH:MM). */
const timeOfDaySchema = z.string().regex(/^(?:[01]\d|2[0-3]):[0-5]\d$/, 'Expected HH:MM')

/**
 * Schedule trigger from 01 FR-SCHED-002: every, daily, weekly, cron, or rrule.
 * The selected `mode` fixes the remaining required fields.
 */
export const scheduleTriggerSchema = z.discriminatedUnion('mode', [
  z.strictObject({ mode: z.literal('every'), interval: durationSchema }),
  z.strictObject({ mode: z.literal('daily'), time: timeOfDaySchema }),
  z.strictObject({
    mode: z.literal('weekly'),
    days: z.array(z.enum(WEEKDAYS)).min(1),
    time: timeOfDaySchema,
  }),
  z.strictObject({ mode: z.literal('cron'), expression: z.string().min(1) }),
  z.strictObject({ mode: z.literal('rrule'), rrule: z.string().min(1) }),
])
/** Schedule trigger. */
export type ScheduleTrigger = z.infer<typeof scheduleTriggerSchema>

/** Business schedule entry (§7.2). */
export const scheduleConfigSchema = z.strictObject({
  scheduleId: idSchema,
  timezone: z.string().min(1),
  trigger: scheduleTriggerSchema,
  window: durationSchema,
  missedWindowPolicy: z.enum(['MARK_MISSED', 'LATEST_ONLY', 'SKIP']).default('MARK_MISSED'),
  catchUpPolicy: z.enum(['LATEST_ONLY', 'NONE', 'ADMIN_ONLY']).default('LATEST_ONLY'),
  enabled: z.boolean().default(true),
})
/** Business schedule entry. */
export type ScheduleConfig = z.infer<typeof scheduleConfigSchema>

/** Source schema column used for startup mapping validation (§6.2.1). */
export const sourceColumnSchema = z.strictObject({
  name: z.string().min(1),
  type: z.string().min(1),
  nullable: z.boolean().optional(),
  precision: z.number().int().nonnegative().optional(),
  scale: z.number().int().nonnegative().optional(),
})
/** Source schema column. */
export type SourceColumn = z.infer<typeof sourceColumnSchema>

/** Source schema snapshot declared in business config for startup mapping validation (§6.2.1). */
export const sourceSchemaSchema = z.strictObject({
  table: z.string().min(1),
  columns: z.array(sourceColumnSchema).min(1),
  statusValues: z.array(z.string().min(1)).optional(),
})
/** Source schema snapshot. */
export type SourceSchema = z.infer<typeof sourceSchemaSchema>

/** Last committed incremental collection watermark for a source (§6.2). */
export const sourceCheckpointSchema = z.strictObject({
  watermarkValue: z.union([z.string(), z.number(), z.null()]),
  primaryKeyValue: z.array(z.union([z.string(), z.number()])).nullable().optional(),
  updatedAt: isoDateTimeSchema.nullable(),
  lastRunId: idSchema.nullable().optional(),
})
/** Source collection checkpoint. */
export type SourceCheckpoint = z.infer<typeof sourceCheckpointSchema>

/** Latest collection health observation for a source (§6.2). */
export const sourceHealthSchema = z.strictObject({
  status: z.enum(['UNKNOWN', 'HEALTHY', 'DEGRADED', 'UNHEALTHY']),
  lastCheckedAt: isoDateTimeSchema.nullable(),
  lastErrorCode: z.string().min(1).optional(),
  message: z.string().min(1).optional(),
})
/** Source collection health. */
export type SourceHealth = z.infer<typeof sourceHealthSchema>

/** Business data-source entry (§7.2, §6.1). Credentials are references only. */
export const sourceConfigSchema = z.strictObject({
  sourceId: idSchema,
  sourceType: z.enum(SOURCE_TYPES),
  endpointRef: z.string().min(1),
  credentialRef: credentialRefSchema,
  queryTemplateId: idSchema.nullable().optional(),
  mappingId: idSchema.nullable().optional(),
  enabled: z.boolean().default(true),
  mapping: z.lazy(() => sourceMappingManifestSchema).nullable().optional(),
  sourceSchema: sourceSchemaSchema.nullable().optional(),
  timeoutMs: z.number().int().positive(),
  maxRows: z.number().int().positive(),
  maxBytes: z.number().int().positive(),
  readOnly: z.literal(true),
  fieldWhitelist: stringListSchema,
  checkpoint: sourceCheckpointSchema.nullable().optional(),
  health: sourceHealthSchema.optional(),
  configSnapshotId: idSchema.nullable().optional(),
})
/** Business data-source entry. */
export type SourceConfig = z.infer<typeof sourceConfigSchema>

/** Business system target entry (§7.2). */
export const targetConfigSchema = z.strictObject({
  targetId: idSchema,
  hostRef: z.string().min(1),
  components: z.array(z.enum(COMPONENTS)).min(1),
  mapping: z.lazy(() => z.array(componentMappingManifestSchema)).nullable().optional(),
  credentialRef: credentialRefSchema.nullable().optional(),
  enabled: z.boolean().default(true),
})
/** Business system target entry. */
export type TargetConfig = z.infer<typeof targetConfigSchema>

/** Baseline definition attached to a configured metric. */
export const metricBaselineConfigSchema = z.strictObject({
  type: z.enum(['HISTORICAL_MEAN', 'MOVING_AVERAGE']),
  window: durationSchema,
  minSamples: z.number().int().positive(),
  freezePolicy: z.enum(BASELINE_FREEZE_POLICIES),
  exclusionPolicy: z.enum(BASELINE_EXCLUSION_POLICIES),
})
/** Baseline definition attached to a configured metric. */
export type MetricBaselineConfig = z.infer<typeof metricBaselineConfigSchema>

/** Metric profile entry: metric definitions with units, precision, aggregation, baseline. */
export const metricProfileConfigSchema = z.strictObject({
  metricProfileId: idSchema,
  metrics: z
    .array(
      metricDefinitionConfigSchema.extend({
        baseline: metricBaselineConfigSchema.nullable().optional(),
      }),
    )
    .min(1),
})
/** Metric profile entry. */
export type MetricProfileConfig = z.infer<typeof metricProfileConfigSchema>

/** Rule profile entry: rules plus version, no severity (severity is mapped by scoring). */
export const ruleProfileConfigSchema = z.strictObject({
  ruleProfileId: idSchema,
  version: schemaVersionSchema,
  status: z.enum(['DRAFT', 'ACTIVE', 'RETIRED']),
  rules: z.array(ruleConfigSchema).min(1),
  effectiveFrom: isoDateTimeSchema.nullable().optional(),
  effectiveTo: isoDateTimeSchema.nullable().optional(),
})
/** Rule profile entry. */
export type RuleProfileConfig = z.infer<typeof ruleProfileConfigSchema>

/** Scoring config (§5.3): formula version, per-risk-type multi-hit bonus, severity bands. */
export const scoringConfigSchema = z.strictObject({
  scoreFormulaVersion: schemaVersionSchema,
  multiHitBonus: z
    .strictObject({
      byRiskType: z
        .partialRecord(
          z.enum(RISK_TYPES),
          z.number().int().min(MIN_MULTI_HIT_BONUS).max(MAX_MULTI_HIT_BONUS),
        )
        .default({}),
    })
    .default({ byRiskType: {} }),
  severityBands: z
    .array(
      z.strictObject({
        minScore: z.number().int().min(0).max(100),
        severity: z.enum(SEVERITIES),
      }),
    )
    .min(1),
})
/** Scoring config. */
export type ScoringConfig = z.infer<typeof scoringConfigSchema>

/** Risk recovery config: consecutive clean windows and required data quality. */
export const riskConfigSchema = z.strictObject({
  requiredNoHitWindows: z.number().int().positive().default(2),
  dataQualityRequired: z.literal('NORMAL').default('NORMAL'),
})
/** Risk recovery config. */
export type RiskConfig = z.infer<typeof riskConfigSchema>

/** Attack association config: rule-hit attack type, link basis, confidence, and reuse window. */
export const attackAssociationConfigSchema = z.strictObject({
  attackType: idSchema,
  basis: z.string().min(1),
  confidence: z.number().min(0).max(1),
  window: durationSchema,
})
/** Attack association config. */
export type AttackAssociationConfig = z.infer<typeof attackAssociationConfigSchema>

/** Proposal catalog entry: closed category, its allowed proposal types, and allowed target types. */
export const proposalCatalogEntrySchema = z.strictObject({
  category: z.enum(PROPOSAL_CATEGORIES),
  proposalTypes: z.array(z.enum(Object.values(PROPOSAL_TYPES_BY_CATEGORY).flat())).min(1),
  allowedTargets: z.array(idSchema).min(1),
})
/** Proposal catalog entry. */
export type ProposalCatalogEntry = z.infer<typeof proposalCatalogEntrySchema>

/** Proposal expiry policy: submitted proposals expire after the submitted TTL. */
export const proposalExpiryConfigSchema = z.strictObject({
  submittedTtl: durationSchema.default('7d'),
  sweepInterval: durationSchema.default('1m'),
})
/** Proposal expiry policy. */
export type ProposalExpiryConfig = z.infer<typeof proposalExpiryConfigSchema>

/** One registered business-operation identifier referenced by rule ASTs. */
export const operationCatalogEntrySchema = z.strictObject({
  operationId: idSchema,
  name: z.string().min(1),
})
/** Registered business-operation entry. */
export type OperationCatalogEntry = z.infer<typeof operationCatalogEntrySchema>

/** Notification config (§7.2, §9). Webhook endpoint, types, dedupe, retry. */
export const notificationConfigSchema = z.strictObject({
  types: z.array(z.enum(NOTIFICATION_TYPES)).min(1),
  webhook: z.strictObject({
    endpointRef: z.string().min(1),
    credentialRef: credentialRefSchema.nullable(),
    enabled: z.boolean().default(true),
    timeoutMs: z.number().int().positive(),
  }),
  retry: z.strictObject({
    maxAttempts: z.number().int().positive(),
    backoffSeconds: z.number().int().positive(),
  }),
  dedupeWindowSeconds: z.number().int().nonnegative(),
})
/** Notification config. */
export type NotificationConfig = z.infer<typeof notificationConfigSchema>

/** Retention config: facts, Evidence, Proposal, reports, audit. */
export const retentionConfigSchema = z.strictObject({
  factsDays: z.number().int().positive(),
  evidenceDays: z.number().int().positive(),
  proposalDays: z.number().int().positive(),
  reportDays: z.number().int().positive(),
  auditDays: z.number().int().positive(),
})
/** Retention config. */
export type RetentionConfig = z.infer<typeof retentionConfigSchema>

/**
 * Late-data policy (§4.1.5): events whose ingestion lateness exceeds
 * `threshold` are dropped and alerted; events within the threshold trigger a
 * versioned historical-window recalculation. `recalcVersionRetention` keeps
 * the current calculation version plus that many historical versions.
 */
export const lateDataConfigSchema = z.strictObject({
  threshold: durationSchema,
  recalcVersionRetention: z.number().int().min(1).default(2),
})
/** Late-data policy config. */
export type LateDataConfig = z.infer<typeof lateDataConfigSchema>

/** PII classification config: class, fields, redaction, retention. */
export const piiConfigSchema = z.strictObject({
  classes: z
    .array(
      z.strictObject({
        piiClass: idSchema,
        fields: stringListSchema,
        redaction: z.enum(['NONE', 'MASK', 'HASH', 'TOKENIZE']),
        retentionDays: z.number().int().positive().nullable(),
      }),
    )
    .min(1),
})
/** PII classification config. */
export type PiiConfig = z.infer<typeof piiConfigSchema>

/** Query template config: predefined template, field whitelist, limits. */
export const queryTemplateConfigSchema = z.strictObject({
  queryTemplateId: idSchema,
  sourceId: idSchema,
  template: z.string().min(1),
  fieldWhitelist: stringListSchema,
  timeColumn: z.string().min(1).nullable(),
})
/** Query template config. */
export type QueryTemplateConfig = z.infer<typeof queryTemplateConfigSchema>

/** Query limits config: query caps and timeouts (§2.6). */
export const queryLimitsConfigSchema = z.strictObject({
  risksDefault: z.number().int().positive(),
  risksMax: z.number().int().positive(),
  logsDefault: z.number().int().positive(),
  logsMax: z.number().int().positive(),
  logsMaxBytes: z.number().int().positive(),
  logsMaxRangeSeconds: z.number().int().positive(),
  risksSyncMs: z.number().int().positive(),
  logsSyncMs: z.number().int().positive(),
  otherSyncMs: z.number().int().positive(),
  asyncCreateMs: z.number().int().positive(),
})
/** Query limits config. */
export type QueryLimitsConfig = z.infer<typeof queryLimitsConfigSchema>

/** Queries config: templates, field whitelists, log query caps. */
export const queriesConfigSchema = z.strictObject({
  templates: z.array(queryTemplateConfigSchema).min(1),
  limits: queryLimitsConfigSchema,
  sortWhitelist: z.array(z.enum(QUERY_SORTS)).min(1).refine(
    sorts => new Set(sorts).size === sorts.length,
    { message: 'sortWhitelist must not contain duplicates' },
  ).default([...QUERY_SORTS]),
})
/** Queries config. */
export type QueriesConfig = z.infer<typeof queriesConfigSchema>

/** Report trigger config: lifecycle events that enqueue a report request for Q1 rendering. */
export const reportTriggerConfigSchema = z.strictObject({
  enabled: z.boolean().default(true),
  triggers: z.strictObject({
    newRisk: z.boolean().default(true),
    cycleCompleted: z.boolean().default(true),
    recovery: z.boolean().default(true),
    manualClose: z.boolean().default(true),
  }).prefault({}),
})
/** Report trigger config. */
export type ReportTriggerConfig = z.infer<typeof reportTriggerConfigSchema>

/** Parameter value types supported by SSH command templates (§6.3). */
export const COMMAND_TEMPLATE_PARAMETER_TYPES = ['STRING', 'INTEGER', 'ENUM'] as const

/** Declared parameter of a predefined SSH command template. */
export const commandTemplateParameterSchema = z.strictObject({
  name: z.string().regex(/^[a-z][A-Za-z0-9_]*$/u, 'Expected a lowercase parameter name'),
  type: z.enum(COMMAND_TEMPLATE_PARAMETER_TYPES),
  required: z.boolean().default(true),
  pattern: z.string().min(1).optional(),
  allowedValues: z.array(z.string().min(1)).min(1).optional(),
  maxLength: z.number().int().positive().optional(),
})
/** Declared parameter of a predefined SSH command template. */
export type CommandTemplateParameter = z.infer<typeof commandTemplateParameterSchema>

/**
 * Predefined read-only SSH command template (§6.3). `command` is an argv list:
 * the executable is fixed and only declared `{param}` placeholders are bound
 * to values at collection time. The version is part of the config snapshot.
 */
export const commandTemplateConfigSchema = z.strictObject({
  commandTemplateId: idSchema,
  version: schemaVersionSchema,
  description: z.string().min(1).optional(),
  command: z.array(z.string().min(1)).min(1),
  params: z.array(commandTemplateParameterSchema).default([]),
  readOnly: z.literal(true),
  timeoutMs: z.number().int().positive(),
  maxBytes: z.number().int().positive(),
})
/** Predefined read-only SSH command template. */
export type CommandTemplateConfig = z.infer<typeof commandTemplateConfigSchema>

/** Read-only executables allowed as the first token of an SSH command template. */
export const SSH_READ_ONLY_COMMANDS = [
  'cat',
  'head',
  'tail',
  'grep',
  'wc',
  'cut',
  'sort',
  'uniq',
  'tr',
  'stat',
  'ps',
  'free',
  'uptime',
  'df',
  'vmstat',
  'mpstat',
  'iostat',
  'pidstat',
  'ss',
  'netstat',
  'hostname',
  'uname',
] as const

/** OpenSSH-style SHA-256 host key fingerprint (`SHA256:<base64>`). */
export const SSH_HOST_KEY_FINGERPRINT_PATTERN = /^SHA256:[A-Za-z0-9+/]{43}=?$/u

/** Controlled SSH endpoint configuration with pinned host key fingerprints. */
export const sshEndpointConfigSchema = z.strictObject({
  endpointRef: z.string().min(1),
  host: z.string().regex(/^[A-Za-z0-9._:-]+$/u, 'Expected a hostname or IP address'),
  port: z.number().int().min(1).max(65535).default(22),
  username: z.string().regex(/^[A-Za-z0-9_.-]+$/u, 'Expected a POSIX user name').optional(),
  hostKeyFingerprints: z
    .array(z.string().regex(SSH_HOST_KEY_FINGERPRINT_PATTERN, 'Expected a SHA256 host key fingerprint'))
    .min(1),
})
/** Controlled SSH endpoint configuration. */
export type SshEndpointConfig = z.infer<typeof sshEndpointConfigSchema>

/** SSH transport limits and pinned endpoints (§6.3). */
export const sshConfigSchema = z.strictObject({
  endpoints: z.array(sshEndpointConfigSchema).min(1),
  connectTimeoutMs: z.number().int().positive().default(5000),
  maxConcurrentConnections: z.number().int().positive().default(4),
  maxAttempts: z.number().int().min(1).max(10).default(2),
  retryBackoffMs: z.number().int().nonnegative().default(200),
})
/** SSH transport config. */
export type SshConfig = z.infer<typeof sshConfigSchema>

/** TLS verification settings for a controlled HTTPS endpoint (§6.4). */
export const httpTlsConfigSchema = z.strictObject({
  caCertPath: z.string().min(1).optional(),
  serverName: z.string().min(1).optional(),
  minVersion: z.enum(['TLSv1.2', 'TLSv1.3']).default('TLSv1.2'),
})
/** TLS verification settings for an HTTPS endpoint. */
export type HttpTlsConfig = z.infer<typeof httpTlsConfigSchema>

/** Controlled HTTPS endpoint with host and CIDR allowlists (§6.4). */
export const httpEndpointConfigSchema = z.strictObject({
  endpointRef: z.string().min(1),
  baseUrl: z.string().min(1),
  allowedHosts: z.array(z.string().min(1)).min(1),
  allowedCidrs: z.array(z.string().min(1)).min(1),
  tls: httpTlsConfigSchema.default({ minVersion: 'TLSv1.2' }),
  timeoutMs: z.number().int().positive().default(5000),
  maxBytes: z.number().int().positive().default(65536),
  maxRequestsPerMinute: z.number().int().positive().default(60),
})
/** Controlled HTTPS endpoint configuration. */
export type HttpEndpointConfig = z.infer<typeof httpEndpointConfigSchema>

/** HTTP transport limits and controlled endpoints (§6.4). */
export const httpConfigSchema = z.strictObject({
  endpoints: z.array(httpEndpointConfigSchema).min(1),
  maxConcurrentRequests: z.number().int().positive().default(4),
  maxAttempts: z.number().int().min(1).max(10).default(2),
  retryBackoffMs: z.number().int().nonnegative().default(200),
})
/** HTTP transport config. */
export type HttpConfig = z.infer<typeof httpConfigSchema>

/** Static query parameter of a predefined HTTP GET template. */
export const httpQueryParameterConfigSchema = z.strictObject({
  name: z.string().regex(/^[a-z][a-z0-9_]*$/u, 'Expected a lowercase query parameter name'),
  value: z.string().min(1),
})
/** Static query parameter of an HTTP template. */
export type HttpQueryParameterConfig = z.infer<typeof httpQueryParameterConfigSchema>

/**
 * Predefined read-only HTTP GET template (§6.4). `path` and query `value`
 * entries may contain declared `{param}` placeholders bound at collection
 * time. Write methods and request bodies are not part of V1.
 */
export const httpTemplateConfigSchema = z.strictObject({
  httpTemplateId: idSchema,
  version: schemaVersionSchema,
  description: z.string().min(1).optional(),
  method: z.literal('GET'),
  readOnly: z.literal(true),
  path: z.string().min(1),
  query: z.array(httpQueryParameterConfigSchema).default([]),
  params: z.array(commandTemplateParameterSchema).default([]),
  parserId: idSchema,
  parserVersion: schemaVersionSchema,
  timeoutMs: z.number().int().positive(),
  maxBytes: z.number().int().positive(),
  maxRequestsPerMinute: z.number().int().positive().optional(),
})
/** Predefined read-only HTTP template. */
export type HttpTemplateConfig = z.infer<typeof httpTemplateConfigSchema>

/** Application log source types (§6.6): MySQL log table collection and SSH file read-only query. */
export const LOG_SOURCE_TYPES = ['MYSQL_LOG_TABLE', 'SSH_FILE'] as const

/** Per-log-source query limits; each value may only tighten the global queries.limits cap. */
export const logSourceQueryLimitsSchema = z.strictObject({
  maxRangeSeconds: z.number().int().positive().optional(),
  maxLimit: z.number().int().positive().optional(),
  maxBytes: z.number().int().positive().optional(),
  timeoutMs: z.number().int().positive().optional(),
})
/** Per-log-source query limits. */
export type LogSourceQueryLimits = z.infer<typeof logSourceQueryLimitsSchema>

/** Deterministic errorClass rule: all declared conditions must match. */
export const logSourceErrorClassRuleSchema = z.strictObject({
  errorClass: z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/u, 'Expected an uppercase error class token'),
  level: z.enum(LOG_LEVELS).optional(),
  loggerPrefix: z.string().min(1).max(128).optional(),
  messageContains: z.array(z.string().min(1).max(256)).min(1).optional(),
})
/** Deterministic errorClass rule. */
export type LogSourceErrorClassRule = z.infer<typeof logSourceErrorClassRuleSchema>

/** Application log retention: raw log and log-event retention in days. */
export const logSourceRetentionSchema = z.strictObject({
  logsDays: z.number().int().positive(),
})
/** Application log retention. */
export type LogSourceRetention = z.infer<typeof logSourceRetentionSchema>

/**
 * Application log source configuration (§6.6). `MYSQL_LOG_TABLE` sources are
 * collected on the schedule and carry a table mapping, schema, query template,
 * and row limits; `SSH_FILE` sources are read-only query sources bound to a
 * predefined command template and are never scheduled for collection.
 */
export const logSourceConfigSchema = z.strictObject({
  logSourceId: idSchema,
  type: z.enum(LOG_SOURCE_TYPES),
  applicationId: idSchema,
  enabled: z.boolean().default(true),
  endpointRef: z.string().min(1),
  commandTemplateId: idSchema.nullable().optional(),
  credentialRef: credentialRefSchema,
  queryTemplateId: idSchema.nullable().optional(),
  mappingId: idSchema.nullable().optional(),
  mapping: z.lazy(() => sourceMappingManifestSchema).nullable().optional(),
  sourceSchema: sourceSchemaSchema.nullable().optional(),
  timeoutMs: z.number().int().positive().optional(),
  maxRows: z.number().int().positive().optional(),
  maxBytes: z.number().int().positive().optional(),
  fieldWhitelist: stringListSchema,
  errorClassMapping: z.array(logSourceErrorClassRuleSchema).default([]),
  queryLimits: logSourceQueryLimitsSchema.optional(),
  retention: logSourceRetentionSchema,
  pii: piiConfigSchema,
})
/** Application log source config. */
export type LogSourceConfig = z.infer<typeof logSourceConfigSchema>

/**
 * Five task concurrency budgets (§8.5): global and one budget per task type.
 * Values are positive integers and are read by TaskManager on every claim.
 */
export const concurrencyConfigSchema = z.strictObject({
  global: z.number().int().positive(),
  collection: z.number().int().positive(),
  evaluation: z.number().int().positive(),
  notification: z.number().int().positive(),
  report: z.number().int().positive(),
})
/** Concurrency budgets config. */
export type ConcurrencyConfig = z.infer<typeof concurrencyConfigSchema>

/**
 * Business risk config YAML (§7.2). `admin` is intentionally absent: admin
 * channel auth, ACL, allowed commands, and signing keys live only in DSH
 * runtime config.
 */
export const businessConfigSchema = z.strictObject({
  schemaVersion: schemaVersionSchema,
  provenance: z.enum(['PRODUCTION', 'TEST_FIXTURE']).default('PRODUCTION'),
  schedule: scheduleConfigSchema,
  concurrency: concurrencyConfigSchema,
  sources: z.array(sourceConfigSchema).min(1),
  targets: z.array(targetConfigSchema).min(1),
  metricProfiles: z.array(metricProfileConfigSchema).min(1),
  ruleProfiles: z.array(ruleProfileConfigSchema).min(1),
  /** Operations that rule AST `operationCombination`/`operationFlow` nodes may reference. */
  operationCatalog: z.array(operationCatalogEntrySchema).optional(),
  scoring: scoringConfigSchema,
  risk: riskConfigSchema.prefault({}),
  attackAssociation: attackAssociationConfigSchema.optional(),
  proposalCatalog: z.array(proposalCatalogEntrySchema).min(1),
  proposalExpiry: proposalExpiryConfigSchema.prefault({}),
  notification: notificationConfigSchema,
  retention: retentionConfigSchema,
  lateData: lateDataConfigSchema.optional(),
  pii: piiConfigSchema,
  queries: queriesConfigSchema,
  reportTrigger: reportTriggerConfigSchema.prefault({}),
  commandTemplates: z.array(commandTemplateConfigSchema).default([]),
  ssh: sshConfigSchema.optional(),
  httpTemplates: z.array(httpTemplateConfigSchema).default([]),
  http: httpConfigSchema.optional(),
  logSources: z.array(logSourceConfigSchema).default([]),
})
/** Business risk config. */
export type BusinessConfig = z.infer<typeof businessConfigSchema>

/**
 * Validate scoring config: bands must be sorted by strictly ascending minimum
 * score, the first band must start at score 0, and severities must follow
 * INFO..CRITICAL order.
 * @param scoring - scoring config.
 * @returns validation issues; empty when valid.
 */
export function validateScoringConfig(scoring: ScoringConfig): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  for (const [riskType, bonus] of Object.entries(scoring.multiHitBonus.byRiskType)) {
    if (bonus === undefined) continue
    if (!(RISK_TYPES as readonly string[]).includes(riskType)) {
      issues.push({ code: 'INVALID_RISK_TYPE', path: `scoring.multiHitBonus.byRiskType.${riskType}`, message: `Unknown risk type ${riskType}` })
      continue
    }
    if (!Number.isInteger(bonus) || bonus < MIN_MULTI_HIT_BONUS || bonus > MAX_MULTI_HIT_BONUS) {
      issues.push({
        code: 'SCORING_MULTI_HIT_BONUS',
        path: `scoring.multiHitBonus.byRiskType.${riskType}`,
        message: `multiHitBonus must be an integer between ${MIN_MULTI_HIT_BONUS} and ${MAX_MULTI_HIT_BONUS}`,
      })
    }
  }
  const bands = scoring.severityBands
  if (bands.length === 0) {
    issues.push({ code: 'SCORING_BANDS_EMPTY', path: 'scoring.severityBands', message: 'At least one severity band is required' })
    return issues
  }
  const lowestBand = bands[0]
  if (lowestBand === undefined || lowestBand.minScore !== 0) {
    issues.push({ code: 'SCORING_BANDS_COVERAGE', path: 'scoring.severityBands', message: 'The lowest band must start at score 0' })
  }
  const expectedOrder: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
  for (let index = 0; index < bands.length; index += 1) {
    const band = bands[index]
    if (band === undefined) continue
    const previous = bands[index - 1]
    if (previous && band.minScore <= previous.minScore) {
      issues.push({ code: 'SCORING_BANDS_ORDER', path: `scoring.severityBands[${index}].minScore`, message: 'Bands must be in strictly ascending score order' })
    }
    const previousSeverityIndex = previous ? expectedOrder.indexOf(previous.severity) : -1
    const currentSeverityIndex = expectedOrder.indexOf(band.severity)
    if (currentSeverityIndex <= previousSeverityIndex) {
      issues.push({ code: 'SCORING_BANDS_SEVERITY_ORDER', path: `scoring.severityBands[${index}].severity`, message: 'Bands must follow INFO, LOW, MEDIUM, HIGH, CRITICAL order' })
    }
  }
  return issues
}

/**
 * Validate the proposal catalog against the closed category/type table in
 * 03 §4.10.1.
 * @param catalog - proposal catalog entries.
 * @returns validation issues; empty when valid.
 */
export function validateProposalCatalog(catalog: readonly ProposalCatalogEntry[]): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const seen = new Set<ProposalCategory>()
  for (let index = 0; index < catalog.length; index += 1) {
    const entry = catalog[index]
    if (entry === undefined) continue
    if (seen.has(entry.category)) {
      issues.push({ code: 'DUPLICATE_PROPOSAL_CATEGORY', path: `proposalCatalog[${index}].category`, message: `Duplicate category ${entry.category}` })
    }
    seen.add(entry.category)
    const allowed = PROPOSAL_TYPES_BY_CATEGORY[entry.category]
    for (const proposalType of entry.proposalTypes) {
      if (!allowed.includes(proposalType)) {
        issues.push({
          code: 'INVALID_PROPOSAL_TYPE',
          path: `proposalCatalog[${index}].proposalTypes`,
          message: `Proposal type ${proposalType} is not allowed for category ${entry.category}`,
        })
      }
    }
  }
  return issues
}

const UNSAFE_COMMAND_TEXT_PATTERN = /[\x00-\x1f\x7f;&|<>$`()\[\]*?~!#\\"']/u
const UNSAFE_PARAMETER_VALUE_PATTERN = /[\x00-\x20\x7f/\\;&|<>$`()\[\]*?~!#{}"']/u
const COMMAND_PLACEHOLDER_PATTERN = /\{([a-z][A-Za-z0-9_]*)\}/gu

/**
 * Check whether a template parameter value is safe for shell argument binding:
 * no whitespace, control characters, path separators, traversal, option prefix,
 * or shell metacharacters (§6.3).
 * @param value - parameter value supplied for a command template.
 * @returns true when the value is safe to bind into a command argument.
 */
export function isSafeSshParameterValue(value: string): boolean {
  if (value.length === 0 || value.startsWith('-') || value.includes('..')) return false
  return !UNSAFE_PARAMETER_VALUE_PATTERN.test(value)
}

/**
 * Validate a predefined SSH command template: fixed read-only executable,
 * declared placeholders only, no shell control characters, redirects, pipes,
 * command substitution, or path traversal (§6.3).
 * @param template - command template configuration.
 * @returns validation issues; empty when valid.
 */
export function validateCommandTemplateConfig(template: CommandTemplateConfig): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const params = Array.isArray(template.params) ? template.params : []
  const executable = template.command[0]
  if (executable === undefined) {
    issues.push({ code: 'COMMAND_TEMPLATE_EMPTY', path: 'command', message: 'Command template requires an executable' })
    return issues
  }
  if (/\{[a-z][A-Za-z0-9_]*\}/u.test(executable)) {
    issues.push({ code: 'COMMAND_TEMPLATE_EXECUTABLE_PARAMETER', path: 'command[0]', message: 'Command executable cannot contain parameter placeholders' })
  }
  const segments = executable.split('/')
  if (executable.startsWith('/')) segments.shift()
  if (executable.length === 0 || segments.length === 0 || segments.some(segment => segment === '' || segment === '.' || segment === '..')
    || !/^[A-Za-z0-9._/-]+$/u.test(executable)) {
    issues.push({ code: 'COMMAND_TEMPLATE_EXECUTABLE_INVALID', path: 'command[0]', message: 'Command executable must be a bare name or absolute path without traversal' })
  } else {
    const basename = segments[segments.length - 1] ?? ''
    if (!(SSH_READ_ONLY_COMMANDS as readonly string[]).includes(basename)) {
      issues.push({ code: 'COMMAND_TEMPLATE_NOT_READ_ONLY', path: 'command[0]', message: `Executable ${basename} is not in the read-only command allowlist` })
    }
  }
  const parameterNames = new Set<string>()
  for (const [index, param] of params.entries()) {
    const path = `params[${index}]`
    if (parameterNames.has(param.name)) {
      issues.push({ code: 'DUPLICATE_COMMAND_TEMPLATE_PARAM', path: `${path}.name`, message: `Duplicate parameter ${param.name}` })
    }
    parameterNames.add(param.name)
    if (param.type === 'ENUM') {
      if (param.allowedValues === undefined || param.allowedValues.length === 0) {
        issues.push({ code: 'COMMAND_TEMPLATE_ENUM_VALUES_MISSING', path: `${path}.allowedValues`, message: `ENUM parameter ${param.name} requires allowedValues` })
      } else {
        for (const value of param.allowedValues) {
          if (!isSafeSshParameterValue(value)) {
            issues.push({ code: 'COMMAND_TEMPLATE_PARAM_VALUE_UNSAFE', path: `${path}.allowedValues`, message: `ENUM parameter ${param.name} contains an unsafe value` })
          }
        }
      }
    } else if (param.allowedValues !== undefined) {
      issues.push({ code: 'COMMAND_TEMPLATE_ENUM_VALUES_UNEXPECTED', path: `${path}.allowedValues`, message: 'Only ENUM parameters may declare allowedValues' })
    }
    if (param.type === 'INTEGER' && param.pattern !== undefined) {
      issues.push({ code: 'COMMAND_TEMPLATE_PATTERN_UNEXPECTED', path: `${path}.pattern`, message: 'INTEGER parameters cannot declare a string pattern' })
    }
    if (param.pattern !== undefined) {
      try {
        new RegExp(param.pattern, 'u')
      } catch (error) {
        if (error instanceof SyntaxError) {
          issues.push({ code: 'COMMAND_TEMPLATE_PATTERN_INVALID', path: `${path}.pattern`, message: `Parameter ${param.name} has an invalid pattern` })
        } else {
          throw error
        }
      }
    }
  }
  const usedParameters = new Set<string>()
  for (let index = 1; index < template.command.length; index += 1) {
    const arg = template.command[index]
    if (arg === undefined) continue
    const placeholders = [...arg.matchAll(COMMAND_PLACEHOLDER_PATTERN)].map(match => match[1] ?? '')
    for (const name of placeholders) {
      usedParameters.add(name)
      if (!parameterNames.has(name)) {
        issues.push({ code: 'COMMAND_TEMPLATE_PARAM_UNDECLARED', path: `command[${index}]`, message: `Command references undeclared parameter ${name}` })
      }
    }
    const staticText = arg.replace(/\{[a-z][A-Za-z0-9_]*\}/gu, '')
    if (/[{}]/u.test(staticText)) {
      issues.push({ code: 'COMMAND_TEMPLATE_PLACEHOLDER_INVALID', path: `command[${index}]`, message: 'Command contains a malformed parameter placeholder' })
    }
    if (UNSAFE_COMMAND_TEXT_PATTERN.test(staticText)) {
      issues.push({ code: 'COMMAND_TEMPLATE_SHELL_METACHARACTER', path: `command[${index}]`, message: 'Command argument contains a forbidden shell control character or metacharacter' })
    }
    if (staticText.includes('..')) {
      issues.push({ code: 'COMMAND_TEMPLATE_PATH_TRAVERSAL', path: `command[${index}]`, message: 'Command argument contains path traversal' })
    }
  }
  for (const param of params) {
    if (!usedParameters.has(param.name)) {
      issues.push({ code: 'COMMAND_TEMPLATE_PARAM_UNUSED', path: `params.${param.name}`, message: `Parameter ${param.name} is not referenced by the command` })
    }
  }
  return issues
}

/**
 * Validate SSH endpoint configuration: unique endpoint references, host names
 * without embedded credentials or traversal, and pinned host key fingerprints.
 * @param ssh - SSH transport configuration.
 * @returns validation issues; empty when valid.
 */
export function validateSshConfig(ssh: SshConfig): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const seen = new Set<string>()
  for (const [index, endpoint] of ssh.endpoints.entries()) {
    const path = `ssh.endpoints[${index}]`
    if (seen.has(endpoint.endpointRef)) {
      issues.push({ code: 'DUPLICATE_SSH_ENDPOINT', path: `${path}.endpointRef`, message: `Duplicate SSH endpoint ${endpoint.endpointRef}` })
    }
    seen.add(endpoint.endpointRef)
    if (endpoint.host.includes('..')) {
      issues.push({ code: 'SSH_ENDPOINT_HOST_INVALID', path: `${path}.host`, message: 'SSH endpoint host must not contain traversal segments' })
    }
    for (const fingerprint of endpoint.hostKeyFingerprints) {
      if (!SSH_HOST_KEY_FINGERPRINT_PATTERN.test(fingerprint)) {
        issues.push({ code: 'SSH_HOST_KEY_FINGERPRINT_INVALID', path: `${path}.hostKeyFingerprints`, message: 'Host key fingerprint must use the SHA256:<base64> form' })
      }
    }
  }
  return issues
}

const HTTP_TEMPLATE_PLACEHOLDER_PATTERN = /\{([a-z][A-Za-z0-9_]*)\}/gu
const HTTP_TEMPLATE_QUERY_STATIC_PATTERN = /^[A-Za-z0-9._~-]*$/u

function httpTemplatePlaceholders(text: string): string[] {
  return [...text.matchAll(HTTP_TEMPLATE_PLACEHOLDER_PATTERN)].map(match => match[1] ?? '')
}

/** Reject a template that is not a read-only GET request. */
function validateHttpTemplateAccess(template: { method: string; readOnly: boolean }, issues: ConfigValidationIssue[]): void {
  if (template.method !== 'GET') {
    issues.push({ code: 'HTTP_TEMPLATE_METHOD_NOT_READ_ONLY', path: 'method', message: 'HTTP templates must use GET' })
  }
  if (!template.readOnly) {
    issues.push({ code: 'HTTP_TEMPLATE_READ_ONLY_REQUIRED', path: 'readOnly', message: 'HTTP templates must be read-only' })
  }
}

/**
 * Validate a predefined HTTP template: GET only, read-only, safe static path
 * and query text without traversal or absolute URLs, and declared parameters
 * bound to safe values (§6.4).
 * @param template - HTTP template configuration.
 * @returns validation issues; empty when valid.
 */
export function validateHttpTemplateConfig(template: HttpTemplateConfig): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  validateHttpTemplateAccess(template, issues)
  const params = Array.isArray(template.params) ? template.params : []
  const parameterNames = new Set<string>()
  for (const [index, param] of params.entries()) {
    const path = `params[${index}]`
    if (parameterNames.has(param.name)) {
      issues.push({ code: 'DUPLICATE_HTTP_TEMPLATE_PARAM', path: `${path}.name`, message: `Duplicate parameter ${param.name}` })
    }
    parameterNames.add(param.name)
    if (param.type === 'ENUM') {
      if (param.allowedValues === undefined || param.allowedValues.length === 0) {
        issues.push({ code: 'HTTP_TEMPLATE_ENUM_VALUES_MISSING', path: `${path}.allowedValues`, message: `ENUM parameter ${param.name} requires allowedValues` })
      } else {
        for (const value of param.allowedValues) {
          if (!isSafeHttpParameterValue(value)) {
            issues.push({ code: 'HTTP_TEMPLATE_PARAM_VALUE_UNSAFE', path: `${path}.allowedValues`, message: `ENUM parameter ${param.name} contains an unsafe value` })
          }
        }
      }
    } else if (param.allowedValues !== undefined) {
      issues.push({ code: 'HTTP_TEMPLATE_ENUM_VALUES_UNEXPECTED', path: `${path}.allowedValues`, message: 'Only ENUM parameters may declare allowedValues' })
    }
    if (param.type === 'INTEGER' && param.pattern !== undefined) {
      issues.push({ code: 'HTTP_TEMPLATE_PATTERN_UNEXPECTED', path: `${path}.pattern`, message: 'INTEGER parameters cannot declare a string pattern' })
    }
    if (param.pattern !== undefined) {
      try {
        new RegExp(param.pattern, 'u')
      } catch (error) {
        if (error instanceof SyntaxError) {
          issues.push({ code: 'HTTP_TEMPLATE_PATTERN_INVALID', path: `${path}.pattern`, message: `Parameter ${param.name} has an invalid pattern` })
        } else {
          throw error
        }
      }
    }
  }
  const usedParameters = new Set<string>()
  const collectPlaceholders = (text: string, path: string): string => {
    for (const name of httpTemplatePlaceholders(text)) {
      usedParameters.add(name)
      if (!parameterNames.has(name)) {
        issues.push({ code: 'HTTP_TEMPLATE_PARAM_UNDECLARED', path, message: `HTTP template references undeclared parameter ${name}` })
      }
    }
    const staticText = text.replace(/\{[a-z][A-Za-z0-9_]*\}/gu, '')
    if (/[{}]/u.test(staticText)) {
      issues.push({ code: 'HTTP_TEMPLATE_PLACEHOLDER_INVALID', path, message: 'HTTP template contains a malformed parameter placeholder' })
    }
    return staticText
  }
  const pathStatic = collectPlaceholders(template.path, 'path')
  const pathSegments = pathStatic.split('/')
  if (!template.path.startsWith('/') || template.path.startsWith('//') || /[\x00-\x20\x7f?#\\]/u.test(pathStatic)
    || pathStatic.includes('//') || pathStatic.includes('..') || /%2e|%2f|%5c/iu.test(pathStatic)
    || pathSegments.some(segment => segment === '.' || segment === '..')) {
    issues.push({ code: 'HTTP_TEMPLATE_PATH_INVALID', path: 'path', message: 'HTTP template path must be a safe relative path beginning with /' })
  }
  const queryNames = new Set<string>()
  for (const [index, entry] of template.query.entries()) {
    const path = `query[${index}]`
    if (queryNames.has(entry.name)) {
      issues.push({ code: 'HTTP_TEMPLATE_QUERY_DUPLICATE', path: `${path}.name`, message: `Duplicate query parameter ${entry.name}` })
    }
    queryNames.add(entry.name)
    const staticValue = collectPlaceholders(entry.value, `${path}.value`)
    if (!HTTP_TEMPLATE_QUERY_STATIC_PATTERN.test(staticValue)) {
      issues.push({ code: 'HTTP_TEMPLATE_QUERY_INVALID', path: `${path}.value`, message: 'HTTP template query value contains unsafe static characters' })
    }
  }
  for (const param of params) {
    if (!usedParameters.has(param.name)) {
      issues.push({ code: 'HTTP_TEMPLATE_PARAM_UNUSED', path: `params.${param.name}`, message: `Parameter ${param.name} is not referenced by the HTTP template` })
    }
  }
  return issues
}

/**
 * Validate HTTP endpoint configuration: unique endpoint references, HTTPS
 * base URLs without embedded credentials, host/CIDR allowlists aligned with
 * the base URL, and policy checks that reject private, loopback, link-local,
 * and metadata addresses (unless provenance is TEST_FIXTURE for loopback and
 * private ranges).
 * @param http - HTTP transport configuration.
 * @param provenance - configuration provenance.
 * @returns validation issues; empty when valid.
 */
export function validateHttpConfig(http: HttpConfig, provenance: HttpProvenance): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const seen = new Set<string>()
  for (const [index, endpoint] of http.endpoints.entries()) {
    const path = `endpoints[${index}]`
    if (seen.has(endpoint.endpointRef)) {
      issues.push({ code: 'DUPLICATE_HTTP_ENDPOINT', path: `${path}.endpointRef`, message: `Duplicate HTTP endpoint ${endpoint.endpointRef}` })
    }
    seen.add(endpoint.endpointRef)
    let parsed: URL | undefined
    try {
      parsed = new URL(endpoint.baseUrl)
    } catch (error) {
      if (error instanceof TypeError) {
        issues.push({ code: 'INVALID_HTTP_ENDPOINT', path: `${path}.baseUrl`, message: `HTTP endpoint ${endpoint.baseUrl} is not a valid URL` })
      } else {
        throw error
      }
    }
    const normalizedAllowedHosts: string[] = []
    for (const [hostIndex, allowedHost] of endpoint.allowedHosts.entries()) {
      const normalized = normalizeHttpHostname(allowedHost)
      if (normalized === undefined) {
        issues.push({ code: 'HTTP_ALLOWED_HOST_INVALID', path: `${path}.allowedHosts[${hostIndex}]`, message: `Allowed host ${allowedHost} is not a valid hostname or IP address` })
        continue
      }
      normalizedAllowedHosts.push(normalized)
      if (isHostnameBlocked(normalized, provenance)) {
        issues.push({ code: 'HTTP_ALLOWED_HOST_BLOCKED', path: `${path}.allowedHosts[${hostIndex}]`, message: `Allowed host ${allowedHost} is blocked by endpoint policy` })
      }
    }
    if (parsed !== undefined) {
      if (parsed.protocol !== 'https:') {
        issues.push({ code: 'HTTP_ENDPOINT_REQUIRES_TLS', path: `${path}.baseUrl`, message: 'HTTP collection endpoint must use HTTPS' })
      }
      if (parsed.username.length > 0 || parsed.password.length > 0) {
        issues.push({ code: 'HTTP_ENDPOINT_EMBEDDED_CREDENTIALS', path: `${path}.baseUrl`, message: 'HTTP endpoint must not embed credentials; use credentialRef' })
      }
      if (parsed.search.length > 0 || parsed.hash.length > 0) {
        issues.push({ code: 'INVALID_HTTP_ENDPOINT', path: `${path}.baseUrl`, message: 'HTTP endpoint baseUrl must not include a query string or fragment' })
      }
      const host = normalizeHttpHostname(parsed.hostname)
      if (host === undefined) {
        issues.push({ code: 'INVALID_HTTP_ENDPOINT', path: `${path}.baseUrl`, message: 'HTTP endpoint baseUrl hostname is invalid' })
      } else {
        if (!normalizedAllowedHosts.includes(host)) {
          issues.push({ code: 'HTTP_ENDPOINT_HOST_NOT_ALLOWED', path: `${path}.baseUrl`, message: `HTTP endpoint host ${host} is not in allowedHosts` })
        }
        if (isHostnameBlocked(host, provenance)) {
          issues.push({ code: 'HTTP_ENDPOINT_ADDRESS_BLOCKED', path: `${path}.baseUrl`, message: `HTTP endpoint host ${host} is blocked by endpoint policy` })
        }
      }
    }
    for (const [cidrIndex, cidrText] of endpoint.allowedCidrs.entries()) {
      const cidr = parseCidrBlock(cidrText)
      if (cidr === undefined) {
        issues.push({ code: 'HTTP_ALLOWED_CIDR_INVALID', path: `${path}.allowedCidrs[${cidrIndex}]`, message: `Allowed CIDR ${cidrText} is not a valid CIDR block` })
      } else if (cidrOverlapsBlockedAddress(cidr, provenance)) {
        issues.push({ code: 'HTTP_ALLOWED_CIDR_BLOCKED', path: `${path}.allowedCidrs[${cidrIndex}]`, message: `Allowed CIDR ${cidrText} overlaps a blocked address range` })
      }
    }
    if (endpoint.tls.serverName !== undefined && normalizeHttpHostname(endpoint.tls.serverName) === undefined) {
      issues.push({ code: 'HTTP_TLS_SERVER_NAME_INVALID', path: `${path}.tls.serverName`, message: 'TLS serverName must be a valid hostname' })
    }
  }
  return issues
}

/**
 * Validate cross-references inside a parsed business config: unique IDs,
 * source/target/template/mapping references, PII fields, metric and rule AST
 * validity, scoring, and proposal catalog. Operation identifiers are not part
 * of the business YAML; the runtime passes its registered operation set to
 * `validateRuleSet` when it loads rules, so config loading accepts rules whose
 * operation references are checked against the live registry.
 * @param config - parsed business config.
 * @returns validation issues; empty when valid.
 */
export function validateBusinessConfig(config: BusinessConfig): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const sourceIds = new Set<string>()
  for (const source of config.sources) {
    if (sourceIds.has(source.sourceId)) {
      issues.push({ code: 'DUPLICATE_SOURCE_ID', path: `sources.${source.sourceId}`, message: `Duplicate source ID ${source.sourceId}` })
    }
    sourceIds.add(source.sourceId)
  }
  for (const logSource of config.logSources) {
    if (sourceIds.has(logSource.logSourceId)) {
      issues.push({ code: 'DUPLICATE_LOG_SOURCE_ID', path: `logSources.${logSource.logSourceId}`, message: `Duplicate log source ID ${logSource.logSourceId}` })
    }
    sourceIds.add(logSource.logSourceId)
  }
  const targetIds = new Set<string>()
  for (const target of config.targets) {
    if (targetIds.has(target.targetId)) {
      issues.push({ code: 'DUPLICATE_TARGET_ID', path: `targets.${target.targetId}`, message: `Duplicate target ID ${target.targetId}` })
    }
    targetIds.add(target.targetId)
  }
  const templateById = new Map(config.queries.templates.map(template => [template.queryTemplateId, template]))
  for (const template of config.queries.templates) {
    if (!sourceIds.has(template.sourceId)) {
      issues.push({ code: 'UNKNOWN_QUERY_SOURCE', path: `queries.templates.${template.queryTemplateId}.sourceId`, message: `Query template references unknown source ${template.sourceId}` })
    }
  }
  for (const source of config.sources) {
    if (source.queryTemplateId && !templateById.has(source.queryTemplateId)) {
      issues.push({ code: 'UNKNOWN_QUERY_TEMPLATE', path: `sources.${source.sourceId}.queryTemplateId`, message: `Source references unknown query template ${source.queryTemplateId}` })
    }
  }
  const commandTemplateById = new Map<string, CommandTemplateConfig>()
  const commandTemplates = Array.isArray(config.commandTemplates) ? config.commandTemplates : []
  for (const [index, template] of commandTemplates.entries()) {
    const basePath = `commandTemplates[${index}]`
    if (commandTemplateById.has(template.commandTemplateId)) {
      issues.push({ code: 'DUPLICATE_COMMAND_TEMPLATE', path: `${basePath}.commandTemplateId`, message: `Duplicate command template ID ${template.commandTemplateId}` })
    }
    commandTemplateById.set(template.commandTemplateId, template)
    for (const issue of validateCommandTemplateConfig(template)) {
      issues.push({ ...issue, path: `${basePath}.${issue.path}` })
    }
  }
  const httpTemplateById = new Map<string, HttpTemplateConfig>()
  const httpTemplates = Array.isArray(config.httpTemplates) ? config.httpTemplates : []
  for (const [index, template] of httpTemplates.entries()) {
    const basePath = `httpTemplates[${index}]`
    if (httpTemplateById.has(template.httpTemplateId)) {
      issues.push({ code: 'DUPLICATE_HTTP_TEMPLATE', path: `${basePath}.httpTemplateId`, message: `Duplicate HTTP template ID ${template.httpTemplateId}` })
    }
    httpTemplateById.set(template.httpTemplateId, template)
    for (const issue of validateHttpTemplateConfig(template)) {
      issues.push({ ...issue, path: `${basePath}.${issue.path}` })
    }
  }
  const sshEndpointById = new Map<string, SshEndpointConfig>()
  if (config.ssh !== undefined) {
    for (const issue of validateSshConfig(config.ssh)) {
      issues.push({ ...issue, path: `ssh.${issue.path}` })
    }
    for (const endpoint of config.ssh.endpoints) {
      if (!sshEndpointById.has(endpoint.endpointRef)) sshEndpointById.set(endpoint.endpointRef, endpoint)
    }
  }
  const httpEndpointById = new Map<string, HttpEndpointConfig>()
  if (config.http !== undefined) {
    for (const issue of validateHttpConfig(config.http, config.provenance)) {
      issues.push({ ...issue, path: `http.${issue.path}` })
    }
    for (const endpoint of config.http.endpoints) {
      if (!httpEndpointById.has(endpoint.endpointRef)) httpEndpointById.set(endpoint.endpointRef, endpoint)
    }
  }
  const mappingIds = new Set<string>()
  const registerMappingId = (mappingId: string, path: string): void => {
    if (mappingIds.has(mappingId)) {
      issues.push({ code: 'DUPLICATE_MAPPING_ID', path, message: `Duplicate mapping ID ${mappingId}` })
    }
    mappingIds.add(mappingId)
  }
  for (const logSource of config.logSources) {
    const basePath = `logSources.${logSource.logSourceId}`
    if (logSource.type === 'SSH_FILE') {
      if (logSource.mapping !== undefined && logSource.mapping !== null) {
        issues.push({ code: 'LOG_SOURCE_MAPPING_UNEXPECTED', path: `${basePath}.mapping`, message: 'SSH file log sources are read-only query sources and must not define a collection mapping' })
      }
      if (logSource.enabled) {
        const template = logSource.commandTemplateId === undefined || logSource.commandTemplateId === null
          ? undefined
          : commandTemplateById.get(logSource.commandTemplateId)
        if (template === undefined) {
          issues.push({ code: 'UNKNOWN_COMMAND_TEMPLATE', path: `${basePath}.commandTemplateId`, message: `Log source ${logSource.logSourceId} references an unregistered SSH command template` })
        } else if (!(Array.isArray(template.params) ? template.params : []).some(param => param.name === 'keyword')) {
          issues.push({ code: 'LOG_SOURCE_KEYWORD_PARAM_MISSING', path: `${basePath}.commandTemplateId`, message: `SSH log query template ${template.commandTemplateId} must declare a keyword parameter` })
        }
        if (!sshEndpointById.has(logSource.endpointRef)) {
          issues.push({ code: 'UNKNOWN_SSH_ENDPOINT', path: `${basePath}.endpointRef`, message: `Log source ${logSource.logSourceId} references an unregistered SSH endpoint` })
        }
      }
    } else {
      if (logSource.commandTemplateId !== undefined && logSource.commandTemplateId !== null) {
        issues.push({ code: 'LOG_SOURCE_COMMAND_TEMPLATE_UNEXPECTED', path: `${basePath}.commandTemplateId`, message: 'MySQL log table sources must not reference an SSH command template' })
      }
      if (logSource.enabled) {
        if (logSource.mapping === undefined || logSource.mapping === null) {
          issues.push({ code: 'MISSING_LOG_SOURCE_MAPPING', path: `${basePath}.mapping`, message: `Enabled MySQL log source ${logSource.logSourceId} requires a mapping manifest` })
        }
        if (!logSource.sourceSchema) {
          issues.push({ code: 'SOURCE_SCHEMA_MISSING', path: `${basePath}.sourceSchema`, message: `Enabled MySQL log source ${logSource.logSourceId} requires a source schema` })
        }
        if (logSource.queryTemplateId === undefined || logSource.queryTemplateId === null) {
          issues.push({ code: 'MISSING_LOG_SOURCE_QUERY_TEMPLATE', path: `${basePath}.queryTemplateId`, message: `Enabled MySQL log source ${logSource.logSourceId} requires a query template` })
        }
      }
    }
    const logMapping = logSource.mapping ?? null
    if (logMapping !== null) {
      registerMappingId(logMapping.mappingId, `${basePath}.mapping.mappingId`)
      if (logMapping.sourceId !== logSource.logSourceId) {
        issues.push({ code: 'MAPPING_SOURCE_MISMATCH', path: `${basePath}.mapping.sourceId`, message: `Mapping ${logMapping.mappingId} targets source ${logMapping.sourceId}, not ${logSource.logSourceId}` })
      }
      if (logSource.mappingId && logSource.mappingId !== logMapping.mappingId) {
        issues.push({ code: 'MAPPING_ID_MISMATCH', path: `${basePath}.mappingId`, message: `Log source mappingId ${logSource.mappingId} does not match mapping ${logMapping.mappingId}` })
      }
      if (logMapping.eventType !== 'APPLICATION_LOG') {
        issues.push({ code: 'LOG_SOURCE_MAPPING_EVENT_TYPE', path: `${basePath}.mapping.eventType`, message: 'Application log source mappings must declare eventType APPLICATION_LOG' })
      }
      const mappingIssues = logSource.sourceSchema
        ? validateSourceMappingAgainstSchema(logMapping, logSource.sourceSchema).issues
        : validateSourceMappingManifest(logMapping)
      for (const issue of mappingIssues) {
        issues.push({ ...issue, path: `${basePath}.mapping.${issue.path}` })
      }
      const whitelist = new Set(logSource.fieldWhitelist)
      for (const ref of referencedSourceColumns(logMapping)) {
        if (!whitelist.has(ref.column)) {
          issues.push({ code: 'SOURCE_COLUMN_NOT_WHITELISTED', path: `${basePath}.fieldWhitelist`, message: `Mapped source column ${ref.column} is not in fieldWhitelist` })
        }
      }
    }
    if (logSource.queryTemplateId !== undefined && logSource.queryTemplateId !== null) {
      const template = templateById.get(logSource.queryTemplateId)
      if (template === undefined) {
        issues.push({ code: 'UNKNOWN_QUERY_TEMPLATE', path: `${basePath}.queryTemplateId`, message: `Log source references unknown query template ${logSource.queryTemplateId}` })
      } else if (template.sourceId !== logSource.logSourceId) {
        issues.push({ code: 'LOG_SOURCE_QUERY_TEMPLATE_MISMATCH', path: `${basePath}.queryTemplateId`, message: `Query template ${template.queryTemplateId} targets source ${template.sourceId}, not ${logSource.logSourceId}` })
      }
    }
    for (const [index, rule] of logSource.errorClassMapping.entries()) {
      const hasCondition = rule.level !== undefined
        || rule.loggerPrefix !== undefined
        || (rule.messageContains !== undefined && rule.messageContains.length > 0)
      if (!hasCondition) {
        issues.push({ code: 'LOG_SOURCE_ERROR_CLASS_RULE_EMPTY', path: `${basePath}.errorClassMapping[${index}]`, message: 'errorClass rule requires at least one condition' })
      }
    }
    const limits = logSource.queryLimits
    if (limits !== undefined) {
      if (limits.maxRangeSeconds !== undefined && limits.maxRangeSeconds > config.queries.limits.logsMaxRangeSeconds) {
        issues.push({ code: 'LOG_SOURCE_LIMIT_EXCEEDS_GLOBAL', path: `${basePath}.queryLimits.maxRangeSeconds`, message: 'Log source maxRangeSeconds must not exceed queries.limits.logsMaxRangeSeconds' })
      }
      if (limits.maxLimit !== undefined && limits.maxLimit > config.queries.limits.logsMax) {
        issues.push({ code: 'LOG_SOURCE_LIMIT_EXCEEDS_GLOBAL', path: `${basePath}.queryLimits.maxLimit`, message: 'Log source maxLimit must not exceed queries.limits.logsMax' })
      }
      if (limits.maxBytes !== undefined && limits.maxBytes > config.queries.limits.logsMaxBytes) {
        issues.push({ code: 'LOG_SOURCE_LIMIT_EXCEEDS_GLOBAL', path: `${basePath}.queryLimits.maxBytes`, message: 'Log source maxBytes must not exceed queries.limits.logsMaxBytes' })
      }
      if (limits.timeoutMs !== undefined && limits.timeoutMs > config.queries.limits.logsSyncMs) {
        issues.push({ code: 'LOG_SOURCE_LIMIT_EXCEEDS_GLOBAL', path: `${basePath}.queryLimits.timeoutMs`, message: 'Log source timeoutMs must not exceed queries.limits.logsSyncMs' })
      }
    }
    for (const entry of logSource.pii.classes) {
      if (entry.fields.length === 0) {
        issues.push({ code: 'EMPTY_PII_FIELDS', path: `${basePath}.pii.classes.${entry.piiClass}`, message: 'PII class must classify at least one field' })
      }
    }
  }
  for (const source of config.sources) {
    const basePath = `sources.${source.sourceId}`
    const mapping = source.mapping ?? null
    if (mapping !== null) {
      registerMappingId(mapping.mappingId, `${basePath}.mapping.mappingId`)
      if (mapping.sourceId !== source.sourceId) {
        issues.push({ code: 'MAPPING_SOURCE_MISMATCH', path: `${basePath}.mapping.sourceId`, message: `Mapping ${mapping.mappingId} targets source ${mapping.sourceId}, not ${source.sourceId}` })
      }
      if (source.mappingId && source.mappingId !== mapping.mappingId) {
        issues.push({ code: 'MAPPING_ID_MISMATCH', path: `${basePath}.mappingId`, message: `Source mappingId ${source.mappingId} does not match mapping ${mapping.mappingId}` })
      }
      const mappingIssues = source.sourceSchema
        ? validateSourceMappingAgainstSchema(mapping, source.sourceSchema).issues
        : validateSourceMappingManifest(mapping)
      for (const issue of mappingIssues) {
        issues.push({ ...issue, path: `${basePath}.mapping.${issue.path}` })
      }
      const whitelist = new Set(source.fieldWhitelist)
      for (const ref of referencedSourceColumns(mapping)) {
        if (!whitelist.has(ref.column)) {
          issues.push({ code: 'SOURCE_COLUMN_NOT_WHITELISTED', path: `${basePath}.fieldWhitelist`, message: `Mapped source column ${ref.column} is not in fieldWhitelist` })
        }
      }
    }
    if (source.enabled) {
      if (mapping === null) {
        issues.push({ code: 'MISSING_SOURCE_MAPPING', path: `${basePath}.mapping`, message: `Enabled source ${source.sourceId} requires a mapping manifest` })
      }
      if (!source.sourceSchema) {
        issues.push({ code: 'SOURCE_SCHEMA_MISSING', path: `${basePath}.sourceSchema`, message: `Enabled source ${source.sourceId} requires a source schema for startup validation` })
      }
    }
  }
  const enabledComponentMappings = new Set<Component>()
  const missingComponentReported = new Set<Component>()
  for (const target of config.targets) {
    const basePath = `targets.${target.targetId}`
    const manifests = target.mapping ?? []
    const seenComponents = new Set<Component>()
    for (let index = 0; index < manifests.length; index += 1) {
      const manifest = manifests[index]
      if (manifest === undefined) continue
      registerMappingId(manifest.mappingId, `${basePath}.mapping[${index}].mappingId`)
      for (const issue of validateComponentMappingManifest(manifest)) {
        issues.push({ ...issue, path: `${basePath}.mapping[${index}].${issue.path}` })
      }
      if (manifest.collectionMode === 'SSH') {
        const commandTemplate = manifest.commandTemplateId === undefined || manifest.commandTemplateId === null
          ? undefined
          : commandTemplateById.get(manifest.commandTemplateId)
        if (commandTemplate === undefined) {
          issues.push({ code: 'UNKNOWN_COMMAND_TEMPLATE', path: `${basePath}.mapping[${index}].commandTemplateId`, message: `Mapping ${manifest.mappingId} references an unregistered SSH command template` })
        } else if (typeof manifest.sourceReference !== 'string' && manifest.sourceReference.version !== undefined
          && manifest.sourceReference.version !== commandTemplate.version) {
          issues.push({ code: 'COMMAND_TEMPLATE_VERSION_MISMATCH', path: `${basePath}.mapping[${index}].sourceReference.version`, message: `Mapping ${manifest.mappingId} pins command template version ${manifest.sourceReference.version}, but ${commandTemplate.commandTemplateId} is version ${commandTemplate.version}` })
        }
        if (!sshEndpointById.has(manifest.endpointRef)) {
          issues.push({ code: 'UNKNOWN_SSH_ENDPOINT', path: `${basePath}.mapping[${index}].endpointRef`, message: `Mapping ${manifest.mappingId} references an unregistered SSH endpoint` })
        }
      }
      if (manifest.collectionMode === 'HTTP') {
        const httpTemplate = manifest.httpTemplateId === undefined || manifest.httpTemplateId === null
          ? undefined
          : httpTemplateById.get(manifest.httpTemplateId)
        if (httpTemplate === undefined) {
          issues.push({ code: 'UNKNOWN_HTTP_TEMPLATE', path: `${basePath}.mapping[${index}].httpTemplateId`, message: `Mapping ${manifest.mappingId} references an unregistered HTTP template` })
        } else {
          if (typeof manifest.sourceReference !== 'string' && manifest.sourceReference.version !== undefined
            && manifest.sourceReference.version !== httpTemplate.version) {
            issues.push({ code: 'HTTP_TEMPLATE_VERSION_MISMATCH', path: `${basePath}.mapping[${index}].sourceReference.version`, message: `Mapping ${manifest.mappingId} pins HTTP template version ${manifest.sourceReference.version}, but ${httpTemplate.httpTemplateId} is version ${httpTemplate.version}` })
          }
          if (manifest.parserId !== httpTemplate.parserId || manifest.parserVersion !== httpTemplate.parserVersion) {
            issues.push({ code: 'HTTP_PARSER_MISMATCH', path: `${basePath}.mapping[${index}].parserId`, message: `Mapping ${manifest.mappingId} parser ${manifest.parserId}@${manifest.parserVersion} does not match HTTP template parser ${httpTemplate.parserId}@${httpTemplate.parserVersion}` })
          }
        }
        if (!httpEndpointById.has(manifest.endpointRef)) {
          issues.push({ code: 'UNKNOWN_HTTP_ENDPOINT', path: `${basePath}.mapping[${index}].endpointRef`, message: `Mapping ${manifest.mappingId} references an unregistered HTTP endpoint` })
        }
      }
      if (manifest.targetId !== target.targetId) {
        issues.push({ code: 'MAPPING_TARGET_MISMATCH', path: `${basePath}.mapping[${index}].targetId`, message: `Mapping ${manifest.mappingId} targets ${manifest.targetId}, not ${target.targetId}` })
      }
      if (!target.components.includes(manifest.component)) {
        issues.push({ code: 'UNKNOWN_TARGET_COMPONENT', path: `${basePath}.mapping[${index}].component`, message: `Target ${target.targetId} does not declare component ${manifest.component}` })
      }
      if (seenComponents.has(manifest.component)) {
        issues.push({ code: 'DUPLICATE_COMPONENT_MAPPING', path: `${basePath}.mapping[${index}].component`, message: `Duplicate mapping for component ${manifest.component}` })
      }
      seenComponents.add(manifest.component)
      if (target.enabled) enabledComponentMappings.add(manifest.component)
    }
    if (target.enabled) {
      for (const component of target.components) {
        if (!seenComponents.has(component)) {
          missingComponentReported.add(component)
          issues.push({ code: 'MISSING_COMPONENT_MAPPING', path: `${basePath}.mapping.${component}`, message: `Enabled target ${target.targetId} requires a mapping for component ${component}` })
        }
      }
    }
  }
  if (config.provenance === 'PRODUCTION') {
    for (const component of COMPONENTS) {
      if (!enabledComponentMappings.has(component) && !missingComponentReported.has(component)) {
        issues.push({ code: 'MISSING_COMPONENT_MAPPING', path: `targets.componentMappings.${component}`, message: `Production configuration requires a mapping for component ${component}` })
      }
    }
  }
  const metricDefinitions: RuleMetricDefinitionView[] = []
  const metricProfileIds = new Set<string>()
  for (const profile of config.metricProfiles) {
    if (metricProfileIds.has(profile.metricProfileId)) {
      issues.push({ code: 'DUPLICATE_METRIC_PROFILE', path: `metricProfiles.${profile.metricProfileId}`, message: `Duplicate metric profile ${profile.metricProfileId}` })
    }
    metricProfileIds.add(profile.metricProfileId)
    for (const metric of profile.metrics) {
      metricDefinitions.push({
        metricKey: metric.metricKey,
        version: metric.version,
        type: metric.type,
        unit: metric.unit,
        aggregation: metric.aggregation,
        inputRefs: metric.inputRefs,
        formulaRef: metric.formulaRef ?? null,
      })
    }
  }
  for (const issue of validateMetricDefinitions(metricDefinitions)) {
    issues.push({ code: issue.code, path: `metricProfiles.${issue.path}`, message: issue.message })
  }
  const ruleProfileIds = new Set<string>()
  const operationIds = new Set<string>()
  for (const entry of config.operationCatalog ?? []) {
    if (operationIds.has(entry.operationId)) {
      issues.push({ code: 'DUPLICATE_OPERATION_ID', path: `operationCatalog.${entry.operationId}`, message: `Duplicate operation ${entry.operationId}` })
    }
    operationIds.add(entry.operationId)
  }
  for (const profile of config.ruleProfiles) {
    if (ruleProfileIds.has(profile.ruleProfileId)) {
      issues.push({ code: 'DUPLICATE_RULE_PROFILE', path: `ruleProfiles.${profile.ruleProfileId}`, message: `Duplicate rule profile ${profile.ruleProfileId}` })
    }
    ruleProfileIds.add(profile.ruleProfileId)
    const ruleIssues = validateRuleSet(
      profile.rules.map(rule => ({ ruleId: rule.ruleId, when: rule.when, score: rule.score, priority: rule.priority })),
      {
        metricDefinitions,
        registeredOperations: (config.operationCatalog ?? []).map(entry => entry.operationId),
        skipMetricDefinitionValidation: true,
      },
    )
    for (const issue of ruleIssues) {
      issues.push({ code: issue.code, path: `ruleProfiles.${profile.ruleProfileId}.${issue.path}`, message: issue.message })
    }
  }
  issues.push(...validateScoringConfig(config.scoring))
  issues.push(...validateProposalCatalog(config.proposalCatalog))
  const queryLimits = config.queries.limits
  if (queryLimits.risksDefault > queryLimits.risksMax) {
    issues.push({ code: 'RISK_QUERY_LIMIT_INVALID', path: 'queries.limits.risksDefault', message: 'risksDefault must not exceed risksMax' })
  }
  if (queryLimits.risksMax > 200) {
    issues.push({ code: 'RISK_QUERY_LIMIT_INVALID', path: 'queries.limits.risksMax', message: 'risksMax must not exceed the hard limit of 200' })
  }
  if (queryLimits.logsDefault > queryLimits.logsMax) {
    issues.push({ code: 'LOG_QUERY_LIMIT_INVALID', path: 'queries.limits.logsDefault', message: 'logsDefault must not exceed logsMax' })
  }
  if (queryLimits.logsMax > 500) {
    issues.push({ code: 'LOG_QUERY_LIMIT_INVALID', path: 'queries.limits.logsMax', message: 'logsMax must not exceed the hard limit of 500' })
  }
  if (queryLimits.logsMaxRangeSeconds > 86400) {
    issues.push({ code: 'LOG_QUERY_LIMIT_INVALID', path: 'queries.limits.logsMaxRangeSeconds', message: 'logsMaxRangeSeconds must not exceed the hard limit of 24 hours' })
  }
  if (queryLimits.logsSyncMs > 60000) {
    issues.push({ code: 'LOG_QUERY_LIMIT_INVALID', path: 'queries.limits.logsSyncMs', message: 'logsSyncMs must not exceed the hard limit of 60 seconds' })
  }
  for (const entry of config.pii.classes) {
    if (entry.fields.length === 0) {
      issues.push({ code: 'EMPTY_PII_FIELDS', path: `pii.classes.${entry.piiClass}`, message: 'PII class must classify at least one field' })
    }
  }
  return issues
}

/** Field mapping entry of a source mapping manifest (§6.2.1). */
export const sourceFieldMappingSchema = z.strictObject({
  sourceColumn: z.string().min(1),
  targetField: z.string().min(1),
  type: z.string().min(1),
  transform: z.string().min(1),
  required: z.boolean(),
  piiClass: z.string().min(1),
  precision: z.number().int().nonnegative().optional(),
  scale: z.number().int().nonnegative().optional(),
})
/** Field mapping entry of a source mapping manifest. */
export type SourceFieldMapping = z.infer<typeof sourceFieldMappingSchema>

/** Field mapping coercion types supported by event standardization (§6.2.1). */
export const SOURCE_FIELD_MAPPING_TYPES = ['string', 'enum', 'int', 'decimal', 'datetime', 'boolean'] as const

/** Controlled field transforms supported by event standardization; SQL, expressions, and scripts are rejected (§6.2.1). */
export const SOURCE_FIELD_MAPPING_TRANSFORMS = ['none', 'trim', 'tokenize', 'statusMapping', 'toDecimalString', 'toUtcIso'] as const

/** Source mapping manifest (§6.2.1): table, columns, watermark, status, PII. */
export const sourceMappingManifestSchema = z.strictObject({
  mappingId: idSchema,
  version: schemaVersionSchema,
  sourceId: idSchema,
  eventType: z.enum(['TRANSACTION', 'LOGIN', 'API_ACCESS', 'APPLICATION_LOG']),
  table: z.string().min(1),
  primaryKey: z.array(z.string().min(1)).min(1),
  eventTimeColumn: z.string().min(1),
  eventTimeFormat: z.string().min(1),
  sourceVersionColumn: z.string().min(1).nullable().optional(),
  watermark: z.strictObject({
    type: z.enum(['TIMESTAMP', 'AUTO_INCREMENT', 'VERSION']),
    column: z.string().min(1),
    initialValue: z.union([z.string().min(1), z.number(), z.null()]),
    overlapMs: z.number().int().nonnegative(),
  }),
  deleteSemantics: z.enum(['NONE', 'TOMBSTONE', 'SOFT_DELETE']),
  deleteColumn: z.string().min(1).nullable().optional(),
  deleteValue: z.string().min(1).nullable().optional(),
  statusMapping: z.array(
    z.strictObject({
      sourceValue: z.string().min(1),
      normalizedValue: z.string().min(1),
    }),
  ),
  fieldMappings: z.array(sourceFieldMappingSchema).min(1),
  piiFields: z.array(
    z.strictObject({
      field: z.string().min(1),
      class: z.string().min(1),
      tokenize: z.boolean(),
      retention: z.string().min(1),
    }),
  ),
  schemaDrift: z.strictObject({
    mode: z.enum(['FAIL', 'QUARANTINE']),
    maxUnknownColumns: z.number().int().nonnegative(),
  }),
  timezone: z.string().min(1),
  configSnapshotId: idSchema.nullable().optional(),
})
/** Source mapping manifest. */
export type SourceMappingManifest = z.infer<typeof sourceMappingManifestSchema>

/** Required payload fields per source event type for source mapping coverage (§6.2.1). */
export const SOURCE_MAPPING_REQUIRED_TARGET_FIELDS: Readonly<Record<SourceMappingManifest['eventType'], readonly string[]>> = {
  TRANSACTION: [
    'transactionId', 'customerId', 'accountId', 'amount', 'currency', 'scale', 'transactionStatus',
    'transactionType', 'transactionTime',
  ],
  LOGIN: [
    'subjectId', 'accountId', 'authResult', 'sourceIp', 'channel', 'applicationId',
  ],
  API_ACCESS: [
    'requestId', 'apiId', 'apiPath', 'httpMethod', 'apiCategory', 'requestStage', 'subjectId', 'accountId',
    'sourceIp', 'authResult', 'responseStatus', 'businessResult', 'latencyMs', 'timeout',
  ],
  APPLICATION_LOG: [
    'applicationId', 'timestamp', 'level', 'logger', 'message',
  ],
}

const SOURCE_MAPPING_TYPE_SET: ReadonlySet<string> = new Set(SOURCE_FIELD_MAPPING_TYPES)
const SOURCE_MAPPING_TRANSFORM_SET: ReadonlySet<string> = new Set(SOURCE_FIELD_MAPPING_TRANSFORMS)

function isValidTimezone(timezone: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: timezone })
    return true
  } catch (error) {
    if (error instanceof RangeError) return false
    throw error
  }
}

/**
 * List every source column referenced by a mapping manifest: primary key,
 * event time, watermark, source version, delete marker, and mapped columns.
 * @param manifest - source mapping manifest.
 * @returns referenced columns with their manifest paths.
 */
export function referencedSourceColumns(manifest: SourceMappingManifest): { column: string; path: string }[] {
  const refs: { column: string; path: string }[] = []
  manifest.primaryKey.forEach((column, index) => {
    refs.push({ column, path: `primaryKey[${index}]` })
  })
  refs.push({ column: manifest.eventTimeColumn, path: 'eventTimeColumn' })
  refs.push({ column: manifest.watermark.column, path: 'watermark.column' })
  if (manifest.sourceVersionColumn) refs.push({ column: manifest.sourceVersionColumn, path: 'sourceVersionColumn' })
  if (manifest.deleteColumn) refs.push({ column: manifest.deleteColumn, path: 'deleteColumn' })
  for (const mapping of manifest.fieldMappings) {
    refs.push({ column: mapping.sourceColumn, path: `fieldMappings.${mapping.targetField}.sourceColumn` })
  }
  return refs
}

/**
 * Validate a source mapping manifest: DTO required-field coverage, status
 * mapping coverage, delete semantics, PII classification, controlled
 * transforms, field types, and timezone (§6.2.1).
 * @param manifest - source mapping manifest.
 * @param sourceStatusValues - status values expected from the configured source (optional).
 * @returns validation issues; empty when valid.
 */
export function validateSourceMappingManifest(
  manifest: SourceMappingManifest,
  sourceStatusValues: readonly string[] = [],
): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const targetFields = new Set(manifest.fieldMappings.map(mapping => mapping.targetField))
  for (const required of SOURCE_MAPPING_REQUIRED_TARGET_FIELDS[manifest.eventType]) {
    if (!targetFields.has(required)) {
      issues.push({
        code: 'MISSING_REQUIRED_FIELD_MAPPING',
        path: `fieldMappings.${required}`,
        message: `Event type ${manifest.eventType} requires a mapping to ${required}`,
      })
    }
  }
  if (manifest.eventType === 'APPLICATION_LOG') {
    if (manifest.statusMapping.length > 0) {
      issues.push({ code: 'UNEXPECTED_STATUS_MAPPING', path: 'statusMapping', message: 'APPLICATION_LOG must not define statusMapping' })
    }
  } else if (manifest.statusMapping.length === 0) {
    issues.push({ code: 'MISSING_STATUS_MAPPING', path: 'statusMapping', message: `Event type ${manifest.eventType} requires statusMapping` })
  }
  const statusValues = new Set<string>()
  for (const entry of manifest.statusMapping) {
    if (statusValues.has(entry.sourceValue)) {
      issues.push({ code: 'DUPLICATE_STATUS_MAPPING', path: 'statusMapping', message: `Duplicate statusMapping source value ${entry.sourceValue}` })
    }
    statusValues.add(entry.sourceValue)
  }
  for (const sourceValue of sourceStatusValues) {
    if (!statusValues.has(sourceValue)) {
      issues.push({ code: 'UNCOVERED_STATUS_VALUE', path: 'statusMapping', message: `Source status value ${sourceValue} is not covered by statusMapping` })
    }
  }
  if (manifest.deleteSemantics === 'SOFT_DELETE' && (!manifest.deleteColumn || manifest.deleteValue === undefined || manifest.deleteValue === null)) {
    issues.push({ code: 'SOFT_DELETE_MISSING_COLUMNS', path: 'deleteSemantics', message: 'SOFT_DELETE requires deleteColumn and deleteValue' })
  }
  if (manifest.deleteSemantics === 'TOMBSTONE' && (!manifest.deleteColumn || manifest.deleteValue === undefined || manifest.deleteValue === null)) {
    issues.push({ code: 'TOMBSTONE_MISSING_COLUMNS', path: 'deleteSemantics', message: 'TOMBSTONE requires deleteColumn and deleteValue' })
  }
  const piiFields = new Map(manifest.piiFields.map(field => [field.field, field]))
  for (const mapping of manifest.fieldMappings) {
    if (mapping.piiClass !== 'NONE' && !piiFields.has(mapping.targetField)) {
      issues.push({
        code: 'UNCLASSIFIED_PII_FIELD',
        path: `fieldMappings.${mapping.targetField}`,
        message: `PII field ${mapping.targetField} must be declared in piiFields`,
      })
    }
    const declared = piiFields.get(mapping.targetField)
    if (declared !== undefined && declared.class !== mapping.piiClass) {
      issues.push({
        code: 'PII_CLASS_MISMATCH',
        path: `piiFields.${declared.field}`,
        message: `PII field ${declared.field} class ${declared.class} does not match mapping piiClass ${mapping.piiClass}`,
      })
    }
  }
  const piiFieldNames = new Set<string>()
  for (const field of manifest.piiFields) {
    if (piiFieldNames.has(field.field)) {
      issues.push({ code: 'DUPLICATE_PII_FIELD', path: `piiFields.${field.field}`, message: `Duplicate piiFields entry ${field.field}` })
    }
    piiFieldNames.add(field.field)
    if (!targetFields.has(field.field)) {
      issues.push({ code: 'UNKNOWN_PII_FIELD', path: `piiFields.${field.field}`, message: `PII field ${field.field} is not mapped by any fieldMapping` })
    }
  }
  const sourceColumns = new Set<string>()
  const mappedTargetFields = new Set<string>()
  for (const mapping of manifest.fieldMappings) {
    if (sourceColumns.has(mapping.sourceColumn)) {
      issues.push({ code: 'DUPLICATE_SOURCE_COLUMN', path: `fieldMappings.${mapping.targetField}.sourceColumn`, message: `Duplicate field mapping for source column ${mapping.sourceColumn}` })
    }
    sourceColumns.add(mapping.sourceColumn)
    if (mappedTargetFields.has(mapping.targetField)) {
      issues.push({ code: 'DUPLICATE_TARGET_FIELD', path: `fieldMappings.${mapping.targetField}`, message: `Duplicate field mapping for target field ${mapping.targetField}` })
    }
    mappedTargetFields.add(mapping.targetField)
    if (mapping.type.trim().length === 0) {
      issues.push({ code: 'INVALID_FIELD_TYPE', path: `fieldMappings.${mapping.targetField}`, message: 'Field mapping type is required' })
    } else if (!SOURCE_MAPPING_TYPE_SET.has(mapping.type)) {
      issues.push({ code: 'INVALID_FIELD_TYPE', path: `fieldMappings.${mapping.targetField}.type`, message: `Field mapping type ${mapping.type} is not a supported coercion type` })
    }
    if (!SOURCE_MAPPING_TRANSFORM_SET.has(mapping.transform)) {
      issues.push({ code: 'UNSUPPORTED_TRANSFORM', path: `fieldMappings.${mapping.targetField}.transform`, message: `Transform ${mapping.transform} is not an allowed controlled transform` })
    }
  }
  if (!isValidTimezone(manifest.timezone)) {
    issues.push({ code: 'INVALID_TIMEZONE', path: 'timezone', message: `Timezone ${manifest.timezone} is not a valid IANA timezone` })
  }
  return issues
}

/**
 * Validate a source mapping manifest against a declared source schema:
 * table, columns, event time, primary key, status enum values, field type and
 * precision, and schema drift handling. Unknown source columns are returned in
 * both drift modes so they are never silently dropped; FAIL rejects each one and
 * QUARANTINE rejects only when the count exceeds maxUnknownColumns (§6.2.1).
 * @param manifest - source mapping manifest.
 * @param schema - declared source schema.
 * @returns validation issues and the unknown source column names.
 */
export function validateSourceMappingAgainstSchema(
  manifest: SourceMappingManifest,
  schema: SourceSchema,
): { issues: ConfigValidationIssue[]; unknownColumns: string[] } {
  const issues: ConfigValidationIssue[] = [...validateSourceMappingManifest(manifest, schema.statusValues ?? [])]
  if (manifest.table !== schema.table) {
    issues.push({ code: 'SOURCE_TABLE_MISMATCH', path: 'table', message: `Mapping table ${manifest.table} does not match source schema table ${schema.table}` })
  }
  const columns = new Map<string, SourceColumn>()
  for (const column of schema.columns) columns.set(column.name, column)
  const referenced = new Set<string>()
  for (const ref of referencedSourceColumns(manifest)) {
    referenced.add(ref.column)
    if (!columns.has(ref.column)) {
      issues.push({ code: 'SOURCE_COLUMN_MISSING', path: ref.path, message: `Source schema ${schema.table} has no column ${ref.column}` })
    }
  }
  for (const mapping of manifest.fieldMappings) {
    const column = columns.get(mapping.sourceColumn)
    if (column === undefined) continue
    if (column.type.trim().toLowerCase() !== mapping.type.trim().toLowerCase()) {
      issues.push({
        code: 'FIELD_TYPE_MISMATCH',
        path: `fieldMappings.${mapping.targetField}.type`,
        message: `Mapping type ${mapping.type} does not match source column ${mapping.sourceColumn} type ${column.type}`,
      })
    }
    if ((column.precision ?? null) !== (mapping.precision ?? null) || (column.scale ?? null) !== (mapping.scale ?? null)) {
      issues.push({
        code: 'FIELD_PRECISION_MISMATCH',
        path: `fieldMappings.${mapping.targetField}.precision`,
        message: `Mapping precision/scale does not match source column ${mapping.sourceColumn}`,
      })
    }
  }
  const unknownColumns = schema.columns.filter(column => !referenced.has(column.name)).map(column => column.name)
  if (manifest.schemaDrift.mode === 'FAIL') {
    for (const column of unknownColumns) {
      issues.push({ code: 'UNKNOWN_SOURCE_COLUMN', path: `sourceSchema.columns.${column}`, message: `Source column ${column} is not mapped; schema drift mode FAIL rejects unknown columns` })
    }
  } else if (unknownColumns.length > manifest.schemaDrift.maxUnknownColumns) {
    issues.push({
      code: 'UNKNOWN_SOURCE_COLUMNS_EXCEED_LIMIT',
      path: 'schemaDrift.maxUnknownColumns',
      message: `Source schema has ${unknownColumns.length} unknown columns, exceeding QUARANTINE limit ${manifest.schemaDrift.maxUnknownColumns}`,
    })
  }
  return { issues, unknownColumns }
}

/** Required metrics per component (§6.5), frozen for the eight V1 components. */
export const COMPONENT_REQUIRED_METRICS: Readonly<Record<Component, readonly string[]>> = {
  JAVA: ['CPU', 'Heap', 'OldGen', 'GC', 'Thread', 'QPS', 'Error'],
  TOMCAT: ['Thread Pool', 'Connections', 'QPS', 'ResponseTime', '5xx'],
  REDIS: ['Memory', 'QPS', 'HitRate', 'Connections', 'SlowLog'],
  MYSQL: ['CPU', 'Connections', 'SlowSQL', 'Lock', 'QPS', 'Replication'],
  NGINX: ['QPS', '4xx', '5xx', 'ResponseTime', 'Connections'],
  DOCKER: ['Container Status', 'CPU', 'Memory', 'Restart'],
  ZOOKEEPER: ['Connections', 'Session', 'Latency', 'Znode'],
  APACHE: ['QPS', 'Connection', 'ResponseTime', '5xx'],
}

/** Collection modes allowed per component by the §6.5 minimal metric table. */
export const COMPONENT_COLLECTION_MODES: Readonly<Record<Component, readonly ('SSH' | 'HTTP')[]>> = {
  JAVA: ['SSH', 'HTTP'],
  TOMCAT: ['SSH', 'HTTP'],
  REDIS: ['SSH'],
  MYSQL: ['SSH'],
  NGINX: ['SSH', 'HTTP'],
  DOCKER: ['SSH'],
  ZOOKEEPER: ['SSH'],
  APACHE: ['SSH', 'HTTP'],
}

/** Required metric entry of a component mapping manifest. */
export const componentRequiredMetricSchema = z.strictObject({
  metricKey: z.string().min(1),
  unit: z.string().min(1),
  aggregation: z.enum(METRIC_AGGREGATIONS),
  window: durationSchema,
  required: z.boolean(),
})
/** Required metric entry of a component mapping manifest. */
export type ComponentRequiredMetric = z.infer<typeof componentRequiredMetricSchema>

/** Failure classes a component mapping must route to a task error or data quality outcome (§6.5.1). */
export const COMPONENT_FAILURE_MAPPING_KEYS = ['connectFailed', 'timeout', 'outputLimit', 'parseFailed'] as const

/** Allowed outcomes for component failureMapping entries. */
export const COMPONENT_FAILURE_OUTCOMES = ['TASK_ERROR', 'DATA_QUALITY'] as const

/** Source reference object for a component mapping manifest (§6.5.1). */
export const componentSourceReferenceObjectSchema = z.strictObject({
  type: z.enum(['SSH_TEMPLATE', 'HTTP_TEMPLATE']),
  id: z.string().min(1),
  version: z.string().min(1).optional(),
})
/** Component mapping source reference: logical reference string or versioned template object. */
export const componentSourceReferenceSchema = z.union([z.string().min(1), componentSourceReferenceObjectSchema])

/** Component mapping manifest (§6.5.1). */
export const componentMappingManifestSchema = z.strictObject({
  mappingId: idSchema,
  version: schemaVersionSchema,
  component: z.enum(COMPONENTS),
  targetId: idSchema,
  collectionMode: z.enum(['SSH', 'HTTP']),
  endpointRef: z.string().min(1),
  credentialRef: credentialRefSchema,
  commandTemplateId: idSchema.nullable().optional(),
  httpTemplateId: idSchema.nullable().optional(),
  parserId: idSchema,
  parserVersion: schemaVersionSchema,
  requiredMetrics: z.array(componentRequiredMetricSchema).min(1),
  failureMapping: z.record(z.string(), z.string()),
  sampleInterval: z.union([durationSchema, z.number().int().positive()]),
  timeoutMs: z.number().int().positive(),
  maxBytes: z.number().int().positive(),
  sourceReference: componentSourceReferenceSchema,
  configSnapshotId: idSchema.nullable().optional(),
})
/** Component mapping manifest. */
export type ComponentMappingManifest = z.infer<typeof componentMappingManifestSchema>

/**
 * Normalize a component metric key for coverage comparison: case, spaces,
 * underscores, and hyphens are ignored (§6.5.1).
 * @param metricKey - metric key from a manifest or the frozen component table.
 * @returns normalized comparison key.
 */
export function normalizeComponentMetricKey(metricKey: string): string {
  return metricKey.toLowerCase().replace(/[\s_-]+/gu, '')
}

function validateHttpEndpointRef(endpointRef: string): ConfigValidationIssue[] {
  if (!/^[a-z][a-z0-9+.-]*:\/\//iu.test(endpointRef)) return []
  let parsed: URL
  try {
    parsed = new URL(endpointRef)
  } catch (error) {
    if (error instanceof TypeError) {
      return [{ code: 'INVALID_HTTP_ENDPOINT', path: 'endpointRef', message: `HTTP endpoint ${endpointRef} is not a valid URL` }]
    }
    throw error
  }
  const issues: ConfigValidationIssue[] = []
  if (parsed.protocol !== 'https:') {
    issues.push({ code: 'HTTP_ENDPOINT_REQUIRES_TLS', path: 'endpointRef', message: 'HTTP collection endpoint must use HTTPS' })
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    issues.push({ code: 'HTTP_ENDPOINT_EMBEDDED_CREDENTIALS', path: 'endpointRef', message: 'HTTP endpoint must not embed credentials; use credentialRef' })
  }
  return issues
}

/**
 * Validate a component mapping manifest: mode/template consistency, required
 * failure routing, full coverage of the component's required metrics with
 * normalized metric keys, source reference consistency, and HTTPS endpoints
 * (§6.5.1).
 * @param manifest - component mapping manifest.
 * @returns validation issues; empty when valid.
 */
export function validateComponentMappingManifest(manifest: ComponentMappingManifest): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  if (!COMPONENT_COLLECTION_MODES[manifest.component].includes(manifest.collectionMode)) {
    issues.push({
      code: 'COMPONENT_COLLECTION_MODE_NOT_ALLOWED',
      path: 'collectionMode',
      message: `Component ${manifest.component} does not allow ${manifest.collectionMode} collection in the §6.5 minimal metric table`,
    })
  }
  if (manifest.collectionMode === 'SSH' && !manifest.commandTemplateId) {
    issues.push({ code: 'MISSING_COMMAND_TEMPLATE', path: 'commandTemplateId', message: 'SSH mapping requires commandTemplateId' })
  }
  if (manifest.collectionMode === 'HTTP' && !manifest.httpTemplateId) {
    issues.push({ code: 'MISSING_HTTP_TEMPLATE', path: 'httpTemplateId', message: 'HTTP mapping requires httpTemplateId' })
  }
  if (!manifest.commandTemplateId && !manifest.httpTemplateId) {
    issues.push({ code: 'MISSING_COLLECTION_TEMPLATE', path: 'commandTemplateId', message: 'At least one collection template is required' })
  }
  const failureKeys = new Set(Object.keys(manifest.failureMapping))
  for (const key of COMPONENT_FAILURE_MAPPING_KEYS) {
    const outcome = manifest.failureMapping[key]
    if (outcome === undefined) {
      issues.push({ code: 'MISSING_FAILURE_MAPPING', path: `failureMapping.${key}`, message: `failureMapping requires an entry for ${key}` })
    } else if (!(COMPONENT_FAILURE_OUTCOMES as readonly string[]).includes(outcome)) {
      issues.push({ code: 'INVALID_FAILURE_MAPPING', path: `failureMapping.${key}`, message: `failureMapping.${key} must be TASK_ERROR or DATA_QUALITY` })
    }
  }
  for (const key of failureKeys) {
    if (!(COMPONENT_FAILURE_MAPPING_KEYS as readonly string[]).includes(key)) {
      issues.push({ code: 'UNKNOWN_FAILURE_MAPPING_KEY', path: `failureMapping.${key}`, message: `Unknown failureMapping key ${key}` })
    }
  }
  const metrics = new Map<string, ComponentRequiredMetric>()
  for (const metric of manifest.requiredMetrics) {
    const key = normalizeComponentMetricKey(metric.metricKey)
    if (metrics.has(key)) {
      issues.push({ code: 'DUPLICATE_COMPONENT_METRIC', path: `requiredMetrics.${metric.metricKey}`, message: `Duplicate metric ${metric.metricKey}` })
      continue
    }
    metrics.set(key, metric)
  }
  for (const required of COMPONENT_REQUIRED_METRICS[manifest.component]) {
    const entry = metrics.get(normalizeComponentMetricKey(required))
    if (entry === undefined) {
      issues.push({
        code: 'MISSING_COMPONENT_METRIC',
        path: `requiredMetrics.${required}`,
        message: `Component ${manifest.component} requires metric ${required}`,
      })
    } else if (!entry.required) {
      issues.push({
        code: 'COMPONENT_METRIC_NOT_REQUIRED',
        path: `requiredMetrics.${required}.required`,
        message: `Component ${manifest.component} requires metric ${required} to be marked required`,
      })
    }
  }
  if (typeof manifest.sourceReference !== 'string') {
    const expectedType = manifest.collectionMode === 'SSH' ? 'SSH_TEMPLATE' : 'HTTP_TEMPLATE'
    if (manifest.sourceReference.type !== expectedType) {
      issues.push({
        code: 'SOURCE_REFERENCE_MODE_MISMATCH',
        path: 'sourceReference.type',
        message: `sourceReference.type must be ${expectedType} for ${manifest.collectionMode} collection`,
      })
    }
    const expectedId = manifest.collectionMode === 'SSH' ? manifest.commandTemplateId : manifest.httpTemplateId
    if (expectedId && manifest.sourceReference.id !== expectedId) {
      issues.push({
        code: 'SOURCE_REFERENCE_TEMPLATE_MISMATCH',
        path: 'sourceReference.id',
        message: `sourceReference.id must match the active collection template ${expectedId}`,
      })
    }
  }
  if (manifest.collectionMode === 'HTTP') issues.push(...validateHttpEndpointRef(manifest.endpointRef))
  return issues
}

/**
 * Validate a complete component mapping set: all eight components must have a
 * manifest and each manifest must be internally valid (§6.5.1).
 * @param manifests - component mapping manifests.
 * @returns validation issues; empty when valid.
 */
export function validateComponentMappingSet(manifests: readonly ComponentMappingManifest[]): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const seen = new Set<Component>()
  for (const manifest of manifests) {
    if (seen.has(manifest.component)) {
      issues.push({ code: 'DUPLICATE_COMPONENT_MAPPING', path: `componentMappings.${manifest.component}`, message: `Duplicate mapping for component ${manifest.component}` })
    }
    seen.add(manifest.component)
    issues.push(...validateComponentMappingManifest(manifest))
  }
  for (const component of COMPONENTS) {
    if (!seen.has(component)) {
      issues.push({ code: 'MISSING_COMPONENT_MAPPING', path: `componentMappings.${component}`, message: `Missing mapping for component ${component}` })
    }
  }
  return issues
}

function setConfigSnapshotBinding(config: BusinessConfig, configSnapshotId: string | null): BusinessConfig {
  return {
    ...config,
    sources: config.sources.map((source) => {
      const { mapping, ...rest } = source
      const nextSource: SourceConfig = { ...rest, configSnapshotId }
      if (mapping !== undefined && mapping !== null) nextSource.mapping = { ...mapping, configSnapshotId }
      else if (mapping === null) nextSource.mapping = null
      return nextSource
    }),
    targets: config.targets.map((target) => {
      const { mapping, ...rest } = target
      const nextTarget: TargetConfig = { ...rest }
      if (mapping !== undefined && mapping !== null) nextTarget.mapping = mapping.map(entry => ({ ...entry, configSnapshotId }))
      else if (mapping === null) nextTarget.mapping = null
      return nextTarget
    }),
  }
}

/**
 * Fix every source, source mapping, and component mapping manifest in the
 * business configuration to one snapshot identifier (§6.2.1, §6.5.1).
 * @param config - parsed business configuration.
 * @param configSnapshotId - snapshot identifier to bind.
 * @returns a copy of the configuration with snapshot identifiers stamped.
 */
export function bindConfigSnapshotId(config: BusinessConfig, configSnapshotId: string): BusinessConfig {
  return setConfigSnapshotBinding(config, configSnapshotId)
}

/**
 * Clear snapshot identifiers from a business configuration before hashing or
 * comparing snapshot content; the hash covers manifest versions but not the
 * snapshot identifier stamped at activation.
 * @param config - parsed business configuration.
 * @returns a copy of the configuration with every snapshot identifier set to null.
 */
export function normalizeConfigSnapshotIds(config: BusinessConfig): BusinessConfig {
  return setConfigSnapshotBinding(config, null)
}

/**
 * Verify that every source, source mapping, and component mapping manifest in a
 * stored snapshot carries the snapshot's identifier.
 * @param config - parsed business configuration read from a snapshot.
 * @param configSnapshotId - snapshot identifier expected on every manifest.
 * @returns validation issues; empty when all bindings match.
 */
export function validateConfigSnapshotBinding(config: BusinessConfig, configSnapshotId: string): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  const check = (bound: string | null | undefined, path: string): void => {
    if (bound !== configSnapshotId) {
      issues.push({
        code: 'CONFIG_SNAPSHOT_BINDING_MISMATCH',
        path,
        message: `Manifest snapshot binding ${bound ?? 'null'} does not match snapshot ${configSnapshotId}`,
      })
    }
  }
  for (const source of config.sources) {
    check(source.configSnapshotId, `sources.${source.sourceId}.configSnapshotId`)
    if (source.mapping !== undefined && source.mapping !== null) {
      check(source.mapping.configSnapshotId, `sources.${source.sourceId}.mapping.configSnapshotId`)
    }
  }
  for (const target of config.targets) {
    const manifests = target.mapping ?? []
    manifests.forEach((manifest, index) => {
      check(manifest.configSnapshotId, `targets.${target.targetId}.mapping[${index}].configSnapshotId`)
    })
  }
  return issues
}

/** Re-exported collection modes for config consumers. */
export { COLLECTION_MODES }

/** Schema for the window type used by config entries. */
export const configWindowSchema = windowSchema

/** Schema for notification channel names. */
export const notificationChannelSchema = z.enum(DELIVERY_CHANNELS)

/** Source mapping event types. */
export const SOURCE_MAPPING_EVENT_TYPES = ['TRANSACTION', 'LOGIN', 'API_ACCESS', 'APPLICATION_LOG'] as const
