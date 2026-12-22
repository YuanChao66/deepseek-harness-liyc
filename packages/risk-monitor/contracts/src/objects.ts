import { z } from 'zod'
import {
  ADMIN_AUTH_MODES,
  ADMIN_COMMAND_STATUSES,
  ADMIN_OPERATION_TYPES,
  ATTACK_EVENT_STATUSES,
  ATTACK_LINK_SOURCES,
  AUDIT_ACTOR_TYPES,
  AUDIT_RESULT_STATUSES,
  CLOSURE_SOURCES,
  COLLECTION_MODES,
  COMPONENTS,
  CONFIG_SNAPSHOT_STATUSES,
  CONSISTENCY_LEVELS,
  CYCLE_CREATORS,
  CYCLE_TRIGGER_TYPES,
  DELIVERY_ATTEMPT_RESULTS,
  DELIVERY_CHANNELS,
  DELIVERY_STATUSES,
  EVALUATION_STATUSES,
  EVIDENCE_TYPES,
  INBOX_STATUSES,
  INSPECTION_CYCLE_STATUSES,
  LOG_LEVELS,
  METRIC_AGGREGATIONS,
  METRIC_DEFINITION_STATUSES,
  METRIC_TYPES,
  NOTIFICATION_TYPES,
  OUTBOX_STATUSES,
  PROPOSAL_CATEGORIES,
  PROPOSAL_REVIEW_OUTCOMES,
  PROPOSAL_STATUSES,
  PROPOSAL_TYPES,
  REOPEN_SOURCES,
  REPORT_FORMATS,
  REPORT_STATUSES,
  REPORT_TYPES,
  RISK_CYCLE_STATUSES,
  RISK_TYPES,
  RULE_CATEGORIES,
  RULE_SET_STATUSES,
  SEVERITIES,
  SOURCE_TYPES,
  TASK_STATUSES,
  TASK_TYPES,
} from './enums.ts'
import {
  collectionStatusSchema,
  dataQualitySchema,
  decimalStringSchema,
  entityScopeSchema,
  idSchema,
  isoDateTimeSchema,
  piiLevelSchema,
  schemaVersionSchema,
  sha256HexSchema,
  sourceVersionsSchema,
  stringListSchema,
  windowSchema,
} from './common.ts'
import { ruleAstSchema } from './rules.ts'
import { taskErrorSchema } from './errors.ts'

/** Reference to a rule and its version. */
export const ruleRefSchema = z.strictObject({ ruleId: idSchema, ruleVersion: idSchema })
/** Rule reference. */
export type RuleRef = z.infer<typeof ruleRefSchema>

/** Reference to a metric result and its versions. */
export const metricRefSchema = z.strictObject({
  metricId: idSchema,
  metricVersion: idSchema,
  calculationVersion: idSchema,
})
/** Metric reference. */
export type MetricRef = z.infer<typeof metricRefSchema>

/** Reference to an audited object. */
export const objectRefSchema = z.strictObject({
  type: idSchema,
  id: idSchema,
  version: z.number().int().nonnegative().optional(),
})
/** Object reference. */
export type ObjectRef = z.infer<typeof objectRefSchema>

/** Task object (§4.4). */
export const taskSchema = z
  .strictObject({
    taskId: idSchema,
    taskType: z.enum(TASK_TYPES),
    status: z.enum(TASK_STATUSES),
    cycleId: idSchema.nullable().optional(),
    triggerId: idSchema.nullable().optional(),
    inputHash: idSchema,
    window: windowSchema,
    mode: z.enum(COLLECTION_MODES).nullable().optional(),
    sourceId: idSchema.nullable().optional(),
    configSnapshotId: idSchema,
    idempotencyKeyHash: sha256HexSchema,
    attempt: z.number().int().nonnegative(),
    maxAttempts: z.number().int().positive(),
    progress: z.number().int().min(0).max(100),
    deadlineAt: isoDateTimeSchema,
    cancelRequestedAt: isoDateTimeSchema.nullable().optional(),
    cancelReason: z.string().min(1).nullable().optional(),
    createdAt: isoDateTimeSchema.nullable().optional(),
    startedAt: isoDateTimeSchema.nullable().optional(),
    finishedAt: isoDateTimeSchema.nullable().optional(),
    error: taskErrorSchema.nullable().optional(),
    resultRef: z.record(z.string(), z.unknown()).nullable().optional(),
    leaseOwner: idSchema.nullable().optional(),
    leaseExpiresAt: isoDateTimeSchema.nullable().optional(),
    version: z.number().int().nonnegative(),
  })
  .refine(task => (task.cycleId != null) !== (task.triggerId != null), {
    message: 'Exactly one of cycleId or triggerId must be non-null',
    path: ['triggerId'],
  })
/** Task object. */
export type Task = z.infer<typeof taskSchema>

/** Inspection cycle object (§4.4). */
export const inspectionCycleSchema = z.strictObject({
  cycleId: idSchema,
  scheduleId: idSchema,
  windowStart: isoDateTimeSchema,
  windowEnd: isoDateTimeSchema,
  triggerType: z.enum(CYCLE_TRIGGER_TYPES),
  status: z.enum(INSPECTION_CYCLE_STATUSES),
  snapshotId: idSchema,
  scheduleSnapshotHash: sha256HexSchema,
  expectedComponents: z.array(z.enum(COMPONENTS)),
  taskIds: z.array(idSchema),
  evaluationId: idSchema.nullable().optional(),
  reportId: idSchema.nullable().optional(),
  notificationId: idSchema.nullable().optional(),
  createdBy: z.enum(CYCLE_CREATORS),
  createdAt: isoDateTimeSchema.nullable().optional(),
  completedAt: isoDateTimeSchema.nullable().optional(),
  idempotencyKeyHash: sha256HexSchema,
  catchUp: z.boolean(),
  missedReason: z.string().min(1).nullable().optional(),
  error: taskErrorSchema.nullable().optional(),
})
/** Inspection cycle object. */
export type InspectionCycle = z.infer<typeof inspectionCycleSchema>

/** Subject object (§4.5). */
export const subjectSchema = z.strictObject({
  subjectType: idSchema,
  subjectId: idSchema,
  displayRef: z.string().min(1).nullable().optional(),
  piiToken: idSchema.nullable().optional(),
  firstSeenAt: isoDateTimeSchema,
  lastSeenAt: isoDateTimeSchema,
})
/** Subject object. */
export type Subject = z.infer<typeof subjectSchema>

/** Source identity object (§4.5). */
export const sourceIdentitySchema = z.strictObject({
  sourceId: idSchema,
  sourceType: z.enum(SOURCE_TYPES),
  version: idSchema,
  endpointRef: idSchema,
  status: z.enum(['ENABLED', 'DISABLED', 'UNHEALTHY']),
  health: z.record(z.string(), z.unknown()),
})
/** Source identity object. */
export type SourceIdentity = z.infer<typeof sourceIdentitySchema>

/** Metric object (§4.6). */
export const metricSchema = z.strictObject({
  metricId: idSchema,
  metricKey: idSchema,
  metricVersion: idSchema,
  subjectType: idSchema,
  subjectId: idSchema,
  window: windowSchema,
  value: z.union([z.number(), decimalStringSchema]).nullable().optional(),
  unit: z.string().min(1),
  precision: z.number().int().nonnegative(),
  aggregation: z.enum(METRIC_AGGREGATIONS),
  sampleCount: z.number().int().nonnegative(),
  dimensions: z.record(z.string(), z.string()),
  calculationId: idSchema,
  calculationVersion: idSchema,
  dataQuality: dataQualitySchema,
  computedAt: isoDateTimeSchema,
  sourceVersions: sourceVersionsSchema,
})
/** Metric object. */
export type Metric = z.infer<typeof metricSchema>

/** Metric definition object (§4.6). */
export const metricDefinitionSchema = z.strictObject({
  metricKey: idSchema,
  version: idSchema,
  type: z.enum(METRIC_TYPES),
  unit: z.string().min(1),
  precision: z.number().int().nonnegative(),
  aggregation: z.enum(METRIC_AGGREGATIONS),
  formulaRef: idSchema.nullable().optional(),
  inputRefs: z.array(idSchema),
  validRange: z
    .strictObject({
      min: z.union([z.number(), decimalStringSchema]).optional(),
      max: z.union([z.number(), decimalStringSchema]).optional(),
    })
    .nullable()
    .optional(),
  status: z.enum(METRIC_DEFINITION_STATUSES),
})
/** Metric definition object. */
export type MetricDefinition = z.infer<typeof metricDefinitionSchema>

/** Rule object (§4.7). */
export const ruleSchema = z.strictObject({
  ruleId: idSchema,
  version: idSchema,
  name: z.string().min(1),
  category: z.enum(RULE_CATEGORIES),
  entityType: z.literal('RISK_EVENT'),
  when: ruleAstSchema,
  score: z.number().int().min(1).max(100),
  priority: z.number().int().min(0).max(100),
  proposalType: z.enum(PROPOSAL_TYPES).nullable().optional(),
  enabled: z.boolean(),
})
/** Rule object. */
export type Rule = z.infer<typeof ruleSchema>

/** Rule set object (§4.7). */
export const ruleSetSchema = z.strictObject({
  ruleSetId: idSchema,
  ruleProfileId: idSchema,
  version: idSchema,
  rules: z.array(ruleSchema),
  status: z.enum(RULE_SET_STATUSES),
  effectiveFrom: isoDateTimeSchema.nullable().optional(),
  effectiveTo: isoDateTimeSchema.nullable().optional(),
  configSnapshotId: idSchema,
})
/** Rule set object. */
export type RuleSet = z.infer<typeof ruleSetSchema>

/** Matched-rule entry in an evaluation. */
export const matchedRuleSchema = z.strictObject({
  ruleId: idSchema,
  ruleVersion: idSchema,
  score: z.number().int().min(0).max(100),
  severity: z.enum(SEVERITIES),
  proposalType: z.enum(PROPOSAL_TYPES).nullable().optional(),
  priority: z.number().int().min(0).max(100).optional(),
})
/** Matched-rule entry. */
export type MatchedRule = z.infer<typeof matchedRuleSchema>

/** Evaluation object (§4.7). */
export const evaluationSchema = z.strictObject({
  evaluationId: idSchema,
  ruleSetVersion: idSchema,
  scoreFormulaVersion: idSchema,
  configSnapshotId: idSchema,
  window: windowSchema,
  inputRefs: stringListSchema,
  inputMetricVersions: z.record(z.string(), idSchema),
  entityScope: entityScopeSchema,
  evaluationStatus: z.enum(EVALUATION_STATUSES),
  matchedRules: z.array(matchedRuleSchema),
  riskRefs: stringListSchema,
  evidenceRefs: stringListSchema,
  dataQuality: dataQualitySchema,
  score: z.number().int().min(0).max(100).nullable().optional(),
  severity: z.enum(SEVERITIES).nullable().optional(),
  computedAt: isoDateTimeSchema,
})
/** Evaluation object. */
export type Evaluation = z.infer<typeof evaluationSchema>

/** Risk event object (§4.8). */
export const riskEventSchema = z.strictObject({
  riskEventId: idSchema,
  subjectType: idSchema,
  subjectId: idSchema,
  riskType: z.enum(RISK_TYPES),
  firstDetectedAt: isoDateTimeSchema,
  lastDetectedAt: isoDateTimeSchema,
  currentSeverity: z.enum(SEVERITIES).nullable().optional(),
  activeRiskCycleId: idSchema.nullable().optional(),
  riskCycleIds: stringListSchema,
  dataQuality: dataQualitySchema,
  sourceRefs: stringListSchema,
  createdAt: isoDateTimeSchema,
  updatedAt: isoDateTimeSchema,
})
/** Risk event object. */
export type RiskEvent = z.infer<typeof riskEventSchema>

/** Risk cycle object (§4.8). */
export const riskCycleSchema = z.strictObject({
  riskCycleId: idSchema,
  riskEventId: idSchema,
  windowStart: isoDateTimeSchema,
  windowEnd: isoDateTimeSchema,
  status: z.enum(RISK_CYCLE_STATUSES),
  score: z.number().int().min(0).max(100).nullable().optional(),
  severity: z.enum(SEVERITIES).nullable().optional(),
  closureSource: z.enum(CLOSURE_SOURCES).nullable().optional(),
  reopenSource: z.enum(REOPEN_SOURCES).nullable().optional(),
  previousCycleId: idSchema.nullable().optional(),
  consecutiveNoHitWindows: z.number().int().nonnegative(),
  requiredNoHitWindows: z.number().int().positive(),
  dataQualityStreak: z.array(z.enum(['NORMAL', 'STALE', 'PARTIAL', 'ERROR', 'INVALID'])),
  snapshotId: idSchema,
  createdAt: isoDateTimeSchema.nullable().optional(),
  closedAt: isoDateTimeSchema.nullable().optional(),
}).superRefine((cycle, ctx) => {
  if (cycle.dataQualityStreak.length > cycle.requiredNoHitWindows) {
    ctx.addIssue({
      code: 'custom',
      path: ['dataQualityStreak'],
      message: 'dataQualityStreak must not exceed requiredNoHitWindows entries',
    })
  }
})
/** Risk cycle object. */
export type RiskCycle = z.infer<typeof riskCycleSchema>

/** Attack event object (§4.8). */
export const attackEventSchema = z.strictObject({
  attackEventId: idSchema,
  attackType: idSchema,
  riskEventIds: stringListSchema,
  firstSeenAt: isoDateTimeSchema,
  lastSeenAt: isoDateTimeSchema,
  severity: z.enum(SEVERITIES).nullable().optional(),
  evidenceRefs: stringListSchema,
  status: z.enum(ATTACK_EVENT_STATUSES),
  createdAt: isoDateTimeSchema.nullable().optional(),
  closedAt: isoDateTimeSchema.nullable().optional(),
})
/** Attack event object. */
export type AttackEvent = z.infer<typeof attackEventSchema>

/** Attack-event link object (§4.8). */
export const attackEventLinkSchema = z.strictObject({
  linkId: idSchema,
  attackEventId: idSchema,
  riskEventId: idSchema,
  basis: z.string().min(1),
  confidence: z.number().min(0).max(1),
  validFrom: isoDateTimeSchema.nullable().optional(),
  validTo: isoDateTimeSchema.nullable().optional(),
  source: z.enum(ATTACK_LINK_SOURCES),
  invalidated: z.boolean(),
})
/** Attack-event link object. */
export type AttackEventLink = z.infer<typeof attackEventLinkSchema>

/** Evidence object (§4.9). */
export const evidenceSchema = z.strictObject({
  evidenceId: idSchema,
  riskEventId: idSchema,
  riskCycleId: idSchema,
  evidenceType: z.enum(EVIDENCE_TYPES),
  ruleRefs: z.array(ruleRefSchema),
  metricRefs: z.array(metricRefSchema),
  calculationVersion: idSchema,
  keyInputSnapshotRef: idSchema,
  relationRefs: stringListSchema,
  sourceRefs: stringListSchema,
  summary: z.string().min(1).max(512),
  contentRef: idSchema,
  contentHash: sha256HexSchema,
  piiLevel: piiLevelSchema,
  dataQuality: dataQualitySchema,
  computedAt: isoDateTimeSchema,
  ruleSetVersion: idSchema,
  scoreFormulaVersion: idSchema,
  version: z.number().int().positive(),
  appendedAt: isoDateTimeSchema,
  supersedes: idSchema.nullable().optional(),
  auditRef: idSchema,
})
/** Evidence object. */
export type Evidence = z.infer<typeof evidenceSchema>

/** Evidence version object (§4.9). */
export const evidenceVersionSchema = z.strictObject({
  evidenceId: idSchema,
  version: z.number().int().positive(),
  summary: z.string().min(1).max(512),
  contentRef: idSchema,
  contentHash: sha256HexSchema,
  appendedAt: isoDateTimeSchema,
  auditRef: idSchema,
  supersedesVersion: z.number().int().positive().nullable().optional(),
})
/** Evidence version object. */
export type EvidenceVersion = z.infer<typeof evidenceVersionSchema>

/** Applicable target of a proposal. */
export const applicableTargetSchema = z.strictObject({
  targetType: idSchema,
  targetId: idSchema,
  scope: z.string().min(1).optional(),
})
/** Applicable target of a proposal. */
export type ApplicableTarget = z.infer<typeof applicableTargetSchema>

/** Proposal object (§4.10). */
export const proposalSchema = z.strictObject({
  proposalId: idSchema,
  riskEventId: idSchema,
  riskCycleId: idSchema,
  category: z.enum(PROPOSAL_CATEGORIES),
  proposalType: z.enum(PROPOSAL_TYPES),
  title: z.string().min(1),
  summary: z.string().min(1),
  recommendation: z.string().min(1),
  reason: z.string().min(1),
  applicableTargets: z.array(applicableTargetSchema),
  ruleRefs: z.array(ruleRefSchema),
  evidenceRefs: stringListSchema,
  status: z.enum(PROPOSAL_STATUSES),
  version: z.number().int().positive(),
  createdBy: idSchema,
  createdAt: isoDateTimeSchema.nullable().optional(),
  submittedAt: isoDateTimeSchema.nullable().optional(),
  withdrawnAt: isoDateTimeSchema.nullable().optional(),
  supersededBy: idSchema.nullable().optional(),
  expiresAt: isoDateTimeSchema.nullable().optional(),
  idempotencyKeyHash: sha256HexSchema,
})
/** Proposal object. */
export type Proposal = z.infer<typeof proposalSchema>

/** Proposal review record (§4.10). */
export const proposalReviewRecordSchema = z.strictObject({
  reviewId: idSchema,
  proposalId: idSchema,
  proposalVersion: z.number().int().positive(),
  reviewer: idSchema,
  outcome: z.enum(PROPOSAL_REVIEW_OUTCOMES),
  note: z.string().min(1).optional(),
  recordedAt: isoDateTimeSchema,
  auditRef: idSchema,
})
/** Proposal review record. */
export type ProposalReviewRecord = z.infer<typeof proposalReviewRecordSchema>

/** Report scope object. */
export const reportScopeSchema = z
  .strictObject({
    cycleId: idSchema.optional(),
    riskEventId: idSchema.optional(),
    timeRange: windowSchema.optional(),
  })
  .refine(scope => scope.cycleId !== undefined || scope.riskEventId !== undefined || scope.timeRange !== undefined, {
    message: 'Report scope must declare cycleId, riskEventId, or timeRange',
  })
/** Report scope. */
export type ReportScope = z.infer<typeof reportScopeSchema>

/** Report object (§4.11). */
export const reportSchema = z.strictObject({
  reportId: idSchema,
  reportType: z.enum(REPORT_TYPES),
  scope: reportScopeSchema,
  format: z.enum(REPORT_FORMATS),
  fileRef: idSchema,
  dataCutoffAt: isoDateTimeSchema,
  sourceVersions: sourceVersionsSchema,
  configSnapshotId: idSchema,
  consistencyLevel: z.enum(CONSISTENCY_LEVELS),
  narrativeAttachmentRef: idSchema.nullable().optional(),
  status: z.enum(REPORT_STATUSES),
  createdAt: isoDateTimeSchema,
})
/** Report object. */
export type Report = z.infer<typeof reportSchema>

/** Report narrative object (§4.11). */
export const reportNarrativeSchema = z.strictObject({
  narrativeId: idSchema,
  reportId: idSchema,
  narrativeVersion: z.number().int().positive(),
  title: z.string().min(1),
  bodyRef: idSchema,
  bodyHash: sha256HexSchema,
  language: z.string().min(1),
  basedOnEvidenceRefs: stringListSchema,
  authorType: z.enum(['AGENT', 'HUMAN']),
  createdAt: isoDateTimeSchema,
})
/** Report narrative object. */
export type ReportNarrative = z.infer<typeof reportNarrativeSchema>

/** Report chapter names in fixed order (§4.11.1). */
export const REPORT_CHAPTERS = [
  '摘要',
  '范围与数据截止',
  '数据质量',
  '风险与证据引用',
  'Proposal 引用',
  '覆盖率/健康',
  '生成信息',
] as const

/** Notification object (§4.12). */
export const notificationSchema = z.strictObject({
  notificationId: idSchema,
  type: z.enum(NOTIFICATION_TYPES),
  severity: z.enum(SEVERITIES),
  cycleId: idSchema.nullable().optional(),
  riskEventId: idSchema.nullable().optional(),
  reportId: idSchema.nullable().optional(),
  message: z.string().min(1),
  dedupeKey: idSchema,
  createdAt: isoDateTimeSchema,
})
/** Notification object. */
export type Notification = z.infer<typeof notificationSchema>

/** Notification envelope with channel payload (§9.1). */
export const notificationEnvelopeSchema = notificationSchema.extend({
  payload: z.record(z.string(), z.unknown()),
})
/** Notification envelope. */
export type NotificationEnvelope = z.infer<typeof notificationEnvelopeSchema>

/** Delivery object (§4.12). */
export const deliverySchema = z.strictObject({
  deliveryId: idSchema,
  notificationId: idSchema,
  channel: z.enum(DELIVERY_CHANNELS),
  target: z.record(z.string(), z.unknown()),
  status: z.enum(DELIVERY_STATUSES),
  dedupeKey: idSchema,
  attemptCount: z.number().int().nonnegative(),
  nextRetryAt: isoDateTimeSchema.nullable().optional(),
  createdAt: isoDateTimeSchema.nullable().optional(),
  deliveredAt: isoDateTimeSchema.nullable().optional(),
  lastError: z.record(z.string(), z.unknown()).nullable().optional(),
})
/** Delivery object. */
export type Delivery = z.infer<typeof deliverySchema>

/** Delivery attempt object (§4.12). */
export const deliveryAttemptSchema = z.strictObject({
  attemptId: idSchema,
  deliveryId: idSchema,
  attemptNo: z.number().int().positive(),
  startedAt: isoDateTimeSchema.nullable().optional(),
  finishedAt: isoDateTimeSchema.nullable().optional(),
  result: z.enum(DELIVERY_ATTEMPT_RESULTS),
  error: z.record(z.string(), z.unknown()).nullable().optional(),
  providerMessageId: idSchema.nullable().optional(),
  requestRef: idSchema.nullable().optional(),
  responseRef: idSchema.nullable().optional(),
})
/** Delivery attempt object. */
export type DeliveryAttempt = z.infer<typeof deliveryAttemptSchema>

/** Outbox object (§4.12). */
export const outboxSchema = z.strictObject({
  outboxId: idSchema,
  aggregateType: idSchema,
  aggregateId: idSchema,
  eventType: idSchema,
  payloadRef: idSchema,
  payloadHash: sha256HexSchema,
  status: z.enum(OUTBOX_STATUSES),
  attempts: z.number().int().nonnegative(),
  nextAttemptAt: isoDateTimeSchema,
  createdAt: isoDateTimeSchema.nullable().optional(),
  deliveredAt: isoDateTimeSchema.nullable().optional(),
})
/** Outbox object. */
export type Outbox = z.infer<typeof outboxSchema>

/** Inbox object (§4.12). */
export const inboxSchema = z.strictObject({
  inboxId: idSchema,
  source: idSchema,
  messageId: idSchema,
  payloadHash: sha256HexSchema,
  status: z.enum(INBOX_STATUSES),
  receivedAt: isoDateTimeSchema.nullable().optional(),
  processedAt: isoDateTimeSchema.nullable().optional(),
})
/** Inbox object. */
export type Inbox = z.infer<typeof inboxSchema>

/** Audit record object (§4.13). */
export const auditRecordSchema = z.strictObject({
  auditId: idSchema,
  actorType: z.enum(AUDIT_ACTOR_TYPES),
  actorId: idSchema,
  action: idSchema,
  objectRefs: z.array(objectRefSchema),
  paramsHash: idSchema,
  resultStatus: z.enum(AUDIT_RESULT_STATUSES),
  beforeState: z.record(z.string(), z.unknown()).nullable().optional(),
  afterState: z.record(z.string(), z.unknown()).nullable().optional(),
  at: isoDateTimeSchema,
  traceId: idSchema,
  requestId: idSchema,
  configSnapshotId: idSchema.nullable().optional(),
  piiLevel: piiLevelSchema,
})
/** Audit record object. */
export type AuditRecord = z.infer<typeof auditRecordSchema>

/** Admin nonce object (§4.13). */
export const adminNonceSchema = z.strictObject({
  operator: idSchema,
  nonce: idSchema,
  commandId: idSchema,
  issuedAt: isoDateTimeSchema,
  expiresAt: isoDateTimeSchema,
})
/** Admin nonce object. */
export type AdminNonce = z.infer<typeof adminNonceSchema>

/** Config snapshot object (§4.14). */
export const configSnapshotSchema = z.strictObject({
  configSnapshotId: idSchema,
  version: z.number().int().positive(),
  dshConfigHash: sha256HexSchema,
  businessConfigHash: sha256HexSchema,
  scheduleSnapshotHash: sha256HexSchema,
  credentialRefs: stringListSchema,
  loadedAt: isoDateTimeSchema,
  effectiveAt: isoDateTimeSchema,
  status: z.enum(CONFIG_SNAPSHOT_STATUSES),
  validatedAt: isoDateTimeSchema,
  rolledBackFrom: idSchema.nullable().optional(),
  validationErrors: z.array(z.strictObject({ code: idSchema, path: idSchema, message: z.string().min(1) })),
})
/** Config snapshot object. */
export type ConfigSnapshot = z.infer<typeof configSnapshotSchema>

/** Admin command file fields from 03 §8.1. */
const adminCommandFileFields = {
  commandId: idSchema,
  schemaVersion: schemaVersionSchema,
  operationType: z.enum(ADMIN_OPERATION_TYPES),
  targetId: idSchema,
  operator: idSchema,
  reason: z.string().min(1),
  expectedVersion: z.number().int().nonnegative(),
  payload: z.record(z.string(), z.unknown()),
  issuedAt: isoDateTimeSchema,
  nonce: idSchema,
  payloadHash: sha256HexSchema,
  authMode: z.enum(ADMIN_AUTH_MODES),
  signature: idSchema.nullable().optional(),
  keyId: idSchema.nullable().optional(),
} as const

/** Admin command file as written to the configured admin directory (03 §8.1). */
export const adminCommandFileSchema = z.strictObject(adminCommandFileFields).superRefine((command, ctx) => {
  if (command.authMode === 'SIGNATURE' && (command.signature == null || command.keyId == null)) {
    ctx.addIssue({ code: 'custom', path: ['signature'], message: 'SIGNATURE authMode requires signature and keyId' })
  }
})
/** Admin command file. */
export type AdminCommandFile = z.infer<typeof adminCommandFileSchema>

/** Admin command envelope persisted in SQLite and shared with the result (§4.13, §8). */
export const adminCommandSchema = z.strictObject({
  ...adminCommandFileFields,
  status: z.enum(ADMIN_COMMAND_STATUSES),
  result: z.record(z.string(), z.unknown()).nullable().optional(),
  error: taskErrorSchema.nullable().optional(),
  createdAt: isoDateTimeSchema.nullable().optional(),
  completedAt: isoDateTimeSchema.nullable().optional(),
}).superRefine((command, ctx) => {
  if (command.authMode === 'SIGNATURE' && (command.signature == null || command.keyId == null)) {
    ctx.addIssue({ code: 'custom', path: ['signature'], message: 'SIGNATURE authMode requires signature and keyId' })
  }
})
/** Admin command envelope. */
export type AdminCommand = z.infer<typeof adminCommandSchema>

/** Admin command result file (§8.3). */
export const adminCommandResultSchema = z.strictObject({
  commandId: idSchema,
  status: z.enum(ADMIN_COMMAND_STATUSES),
  result: z.record(z.string(), z.unknown()).nullable().optional(),
  error: taskErrorSchema.nullable().optional(),
  completedAt: isoDateTimeSchema.nullable().optional(),
  auditRef: idSchema,
})
/** Admin command result file. */
export type AdminCommandResult = z.infer<typeof adminCommandResultSchema>

export { collectionStatusSchema, dataQualitySchema }
export { LOG_LEVELS }
