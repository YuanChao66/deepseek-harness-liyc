import { z } from 'zod'
import {
  ADMIN_AUTH_MODES,
  ADMIN_OPERATION_TYPES,
  COLLECTION_MODES,
  COMPONENTS,
  DELIVERY_CHANNELS,
  LOG_LEVELS,
  METRIC_AGGREGATIONS,
  NOTIFICATION_TYPES,
  PROPOSAL_CATEGORIES,
  PROPOSAL_TYPES_BY_CATEGORY,
  SEVERITIES,
  SOURCE_TYPES,
  type Component,
  type ProposalCategory,
  type ProposalType,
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
import { durationSchema, validateRuleSet, type RuleMetricDefinitionView } from '@deepseek-ai/dsh-risk-monitor-domain'
import { metricDefinitionConfigSchema, ruleConfigSchema } from '@deepseek-ai/dsh-risk-monitor-domain'
import type { RuleAst } from '@deepseek-ai/dsh-risk-monitor-domain'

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

/** Business data-source entry (§7.2, §6.1). Credentials are references only. */
export const sourceConfigSchema = z.strictObject({
  sourceId: idSchema,
  sourceType: z.enum(SOURCE_TYPES),
  endpointRef: z.string().min(1),
  credentialRef: credentialRefSchema,
  queryTemplateId: idSchema.nullable().optional(),
  mappingId: idSchema.nullable().optional(),
  timeoutMs: z.number().int().positive(),
  maxRows: z.number().int().positive(),
  maxBytes: z.number().int().positive(),
  readOnly: z.literal(true),
  fieldWhitelist: stringListSchema,
  configSnapshotId: idSchema.nullable().optional(),
})
/** Business data-source entry. */
export type SourceConfig = z.infer<typeof sourceConfigSchema>

/** Business system target entry (§7.2). */
export const targetConfigSchema = z.strictObject({
  targetId: idSchema,
  hostRef: z.string().min(1),
  components: z.array(z.enum(COMPONENTS)).min(1),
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

/** Scoring config (§5.3): formula version, multi-hit bonus, severity bands. */
export const scoringConfigSchema = z.strictObject({
  scoreFormulaVersion: schemaVersionSchema,
  multiHitBonus: z.number().int().min(0).max(20).default(10),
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

/** Proposal catalog entry: closed category and its allowed proposal types. */
export const proposalCatalogEntrySchema = z.strictObject({
  category: z.enum(PROPOSAL_CATEGORIES),
  proposalTypes: z.array(z.enum(Object.values(PROPOSAL_TYPES_BY_CATEGORY).flat() as ProposalType[])).min(1),
})
/** Proposal catalog entry. */
export type ProposalCatalogEntry = z.infer<typeof proposalCatalogEntrySchema>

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
        redaction: z.enum(['NONE', 'MASK', 'TOKENIZE']),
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
})
/** Queries config. */
export type QueriesConfig = z.infer<typeof queriesConfigSchema>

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
  schedule: scheduleConfigSchema,
  concurrency: concurrencyConfigSchema,
  sources: z.array(sourceConfigSchema).min(1),
  targets: z.array(targetConfigSchema).min(1),
  metricProfiles: z.array(metricProfileConfigSchema).min(1),
  ruleProfiles: z.array(ruleProfileConfigSchema).min(1),
  scoring: scoringConfigSchema,
  proposalCatalog: z.array(proposalCatalogEntrySchema).min(1),
  notification: notificationConfigSchema,
  retention: retentionConfigSchema,
  lateData: lateDataConfigSchema.optional(),
  pii: piiConfigSchema,
  queries: queriesConfigSchema,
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
      })
    }
  }
  const ruleProfileIds = new Set<string>()
  for (const profile of config.ruleProfiles) {
    if (ruleProfileIds.has(profile.ruleProfileId)) {
      issues.push({ code: 'DUPLICATE_RULE_PROFILE', path: `ruleProfiles.${profile.ruleProfileId}`, message: `Duplicate rule profile ${profile.ruleProfileId}` })
    }
    ruleProfileIds.add(profile.ruleProfileId)
    const ruleIssues = validateRuleSet(
      profile.rules.map(rule => ({ ruleId: rule.ruleId, when: rule.when as RuleAst })),
      { metricDefinitions },
    )
    for (const issue of ruleIssues) {
      issues.push({ code: issue.code, path: `ruleProfiles.${profile.ruleProfileId}.${issue.path}`, message: issue.message })
    }
  }
  issues.push(...validateScoringConfig(config.scoring))
  issues.push(...validateProposalCatalog(config.proposalCatalog))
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
})
/** Field mapping entry of a source mapping manifest. */
export type SourceFieldMapping = z.infer<typeof sourceFieldMappingSchema>

/** Source mapping manifest (§6.2.1): table, columns, watermark, status, PII. */
export const sourceMappingManifestSchema = z.strictObject({
  mappingId: idSchema,
  version: schemaVersionSchema,
  sourceId: idSchema,
  eventType: z.enum(['TRANSACTION', 'LOGIN', 'API_ACCESS', 'APPLICATION_LOG']),
  table: z.string().min(1),
  primaryKey: z.array(z.string().min(1)).min(1),
  eventTimeColumn: z.string().min(1),
  sourceVersionColumn: z.string().min(1).nullable().optional(),
  watermark: z.strictObject({
    type: z.enum(['TIMESTAMP', 'AUTO_INCREMENT', 'VERSION']),
    column: z.string().min(1),
    initialValue: z.string().min(1),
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

/**
 * Validate a source mapping manifest: table/columns/time/primary key/status
 * mapping, DTO required-field coverage, uncovered status enum values,
 * unclassified PII, and delete semantics (§6.2.1).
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
  for (const sourceValue of sourceStatusValues) {
    if (!manifest.statusMapping.some(mapping => mapping.sourceValue === sourceValue)) {
      issues.push({ code: 'UNCOVERED_STATUS_VALUE', path: 'statusMapping', message: `Source status value ${sourceValue} is not covered by statusMapping` })
    }
  }
  if (manifest.deleteSemantics === 'SOFT_DELETE' && (!manifest.deleteColumn || manifest.deleteValue === undefined || manifest.deleteValue === null)) {
    issues.push({ code: 'SOFT_DELETE_MISSING_COLUMNS', path: 'deleteSemantics', message: 'SOFT_DELETE requires deleteColumn and deleteValue' })
  }
  const piiFields = new Set(manifest.piiFields.map(field => field.field))
  for (const mapping of manifest.fieldMappings) {
    if (mapping.piiClass !== 'NONE' && !piiFields.has(mapping.targetField)) {
      issues.push({
        code: 'UNCLASSIFIED_PII_FIELD',
        path: `fieldMappings.${mapping.targetField}`,
        message: `PII field ${mapping.targetField} must be declared in piiFields`,
      })
    }
  }
  for (const mapping of manifest.fieldMappings) {
    if (mapping.type.trim().length === 0) {
      issues.push({ code: 'INVALID_FIELD_TYPE', path: `fieldMappings.${mapping.targetField}`, message: 'Field mapping type is required' })
    }
  }
  return issues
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
  sampleInterval: durationSchema,
  timeoutMs: z.number().int().positive(),
  maxBytes: z.number().int().positive(),
  sourceReference: z.string().min(1),
  configSnapshotId: idSchema.nullable().optional(),
})
/** Component mapping manifest. */
export type ComponentMappingManifest = z.infer<typeof componentMappingManifestSchema>

/**
 * Validate a component mapping manifest: mode/template consistency and full
 * coverage of the component's required metrics (§6.5.1).
 * @param manifest - component mapping manifest.
 * @returns validation issues; empty when valid.
 */
export function validateComponentMappingManifest(manifest: ComponentMappingManifest): ConfigValidationIssue[] {
  const issues: ConfigValidationIssue[] = []
  if (manifest.collectionMode === 'SSH' && !manifest.commandTemplateId) {
    issues.push({ code: 'MISSING_COMMAND_TEMPLATE', path: 'commandTemplateId', message: 'SSH mapping requires commandTemplateId' })
  }
  if (manifest.collectionMode === 'HTTP' && !manifest.httpTemplateId) {
    issues.push({ code: 'MISSING_HTTP_TEMPLATE', path: 'httpTemplateId', message: 'HTTP mapping requires httpTemplateId' })
  }
  if (!manifest.commandTemplateId && !manifest.httpTemplateId) {
    issues.push({ code: 'MISSING_COLLECTION_TEMPLATE', path: 'commandTemplateId', message: 'At least one collection template is required' })
  }
  const metrics = new Set(manifest.requiredMetrics.map(metric => metric.metricKey))
  for (const required of COMPONENT_REQUIRED_METRICS[manifest.component]) {
    if (!metrics.has(required)) {
      issues.push({
        code: 'MISSING_COMPONENT_METRIC',
        path: `requiredMetrics.${required}`,
        message: `Component ${manifest.component} requires metric ${required}`,
      })
    }
  }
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

/** Re-exported collection modes for config consumers. */
export { COLLECTION_MODES }

/** Schema for the window type used by config entries. */
export const configWindowSchema = windowSchema

/** Schema for notification channel names. */
export const notificationChannelSchema = z.enum(DELIVERY_CHANNELS)

/** Source mapping event types. */
export const SOURCE_MAPPING_EVENT_TYPES = ['TRANSACTION', 'LOGIN', 'API_ACCESS', 'APPLICATION_LOG'] as const
