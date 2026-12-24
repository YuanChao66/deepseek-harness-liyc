import { z } from 'zod'
import {
  COLLECTION_MODES,
  COMPONENTS,
  CONSISTENCY_LEVELS,
  COVERAGE_STATUSES,
  HEALTH_STATUSES,
  INSPECTION_CYCLE_STATUSES,
  LOG_LEVELS,
  PROPOSAL_CATEGORIES,
  PROPOSAL_OPERATION_TYPES,
  PROPOSAL_STATUSES,
  PROPOSAL_TYPES,
  PROPOSAL_TYPES_BY_CATEGORY,
  QUERY_SORTS,
  QUERY_TYPES,
  REDACTION_LEVELS,
  REPORT_FORMATS,
  REPORT_TYPES,
  SEVERITIES,
  TASK_STATUSES,
  TASK_TYPES,
} from '@deepseek-ai/dsh-risk-monitor-domain'
import {
  collectionStatusSchema,
  dataQualitySchema,
  entityScopeSchema,
  idSchema,
  isoDateTimeSchema,
  schemaVersionSchema,
  sha256HexSchema,
  sourceVersionsSchema,
  subjectScopeSchema,
  windowSchema,
} from '@deepseek-ai/dsh-risk-monitor-domain'
import { taskErrorSchema, toolErrorCodeSchema } from '@deepseek-ai/dsh-risk-monitor-domain'
import {
  applicableTargetSchema,
  attackEventSchema,
  reportScopeIssue,
  reportScopeSchema,
  riskCycleSchema,
  riskEventSchema,
} from '@deepseek-ai/dsh-risk-monitor-domain'

/** Closed list of the eleven Agent business tools. */
export const TOOL_NAMES = [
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
] as const
/** Agent business tool name. */
export type ToolName = (typeof TOOL_NAMES)[number]

/** Envelope metadata shared by every tool response (§2.2). */
export const toolMetaSchema = z.strictObject({
  requestId: idSchema,
  toolName: z.enum(TOOL_NAMES),
  schemaVersion: schemaVersionSchema,
  auditRef: idSchema,
  idempotencyKeyHash: sha256HexSchema.nullable(),
  reused: z.boolean(),
  configSnapshotId: idSchema.nullable(),
  warnings: z.array(z.string()),
})
/** Envelope metadata. */
export type ToolMeta = z.infer<typeof toolMetaSchema>

/** Envelope error object (§2.2). */
export const toolErrorSchema = z.strictObject({
  code: toolErrorCodeSchema,
  message: z.string().min(1),
  retryable: z.boolean(),
  field: z.string().min(1).nullable(),
  details: z.record(z.string(), z.unknown()).nullable(),
})
/** Envelope error object. */
export type ToolError = z.infer<typeof toolErrorSchema>

/** Unified tool envelope `{ok,data,error,meta}` (§2.2). */
export const toolEnvelopeSchema = z
  .strictObject({
    ok: z.boolean(),
    data: z.record(z.string(), z.unknown()).nullable(),
    error: toolErrorSchema.nullable(),
    meta: toolMetaSchema,
  })
  .superRefine((envelope, context) => {
    if (envelope.ok && envelope.error !== null) {
      context.addIssue({ code: 'custom', path: ['error'], message: 'A successful envelope must not carry an error' })
    }
    if (envelope.ok && envelope.data === null) {
      context.addIssue({ code: 'custom', path: ['data'], message: 'A successful envelope must carry data' })
    }
    if (!envelope.ok && envelope.error === null) {
      context.addIssue({ code: 'custom', path: ['error'], message: 'A failed envelope must carry an error' })
    }
    if (!envelope.ok && envelope.data !== null) {
      context.addIssue({ code: 'custom', path: ['data'], message: 'A failed envelope must not carry data' })
    }
  })
/** Unified tool envelope. */
export type ToolEnvelope = z.infer<typeof toolEnvelopeSchema>

/** Async task acceptance output shared by TOOL-001..003. */
export const asyncTaskAcceptedSchema = z.strictObject({
  taskId: idSchema,
  status: z.enum(TASK_STATUSES),
  reused: z.boolean(),
  idempotencyKeyHash: sha256HexSchema,
  configSnapshotId: idSchema,
  acceptedAt: isoDateTimeSchema,
})

/** TOOL-001 collect_business_data input (§3.1). */
export const collectBusinessDataInputSchema = z
  .strictObject({
    sourceId: idSchema,
    mode: z.enum(COLLECTION_MODES),
    range: windowSchema.optional(),
    subjectScope: subjectScopeSchema.optional(),
  })
  .superRefine((input, context) => {
    if (input.mode === 'BACKFILL' && input.range === undefined) {
      context.addIssue({ code: 'custom', path: ['range'], message: 'BACKFILL requires range' })
    }
  })
/** TOOL-001 input. */
export type CollectBusinessDataInput = z.infer<typeof collectBusinessDataInputSchema>

/** TOOL-002 collect_system_metrics input (§3.2). */
export const collectSystemMetricsInputSchema = z.strictObject({
  targetIds: z.array(idSchema).min(1),
  components: z.array(z.enum(COMPONENTS)).min(1),
  metricKeys: z.array(z.string().min(1)).min(1).optional(),
  range: windowSchema.optional(),
  mode: z.enum(COLLECTION_MODES),
})
/** TOOL-002 input. */
export type CollectSystemMetricsInput = z.infer<typeof collectSystemMetricsInputSchema>

/** TOOL-003 collect_application_logs input (§3.3). */
export const collectApplicationLogsInputSchema = z.strictObject({
  logSourceId: idSchema,
  range: windowSchema.optional(),
  mode: z.enum(COLLECTION_MODES),
})
/** TOOL-003 input. */
export type CollectApplicationLogsInput = z.infer<typeof collectApplicationLogsInputSchema>

/** TOOL-004 calculate_metrics input (§3.4). */
export const calculateMetricsInputSchema = z
  .strictObject({
    metricProfileId: idSchema.optional(),
    metricKeys: z.array(z.string().min(1)).min(1).optional(),
    window: windowSchema,
    dimensions: z.record(z.string(), z.string()).optional(),
    inputRefs: z.array(idSchema).min(1),
  })
  .superRefine((input, context) => {
    if (!input.metricProfileId && !input.metricKeys) {
      context.addIssue({ code: 'custom', path: ['metricKeys'], message: 'At least one of metricProfileId or metricKeys is required' })
    }
  })
/** TOOL-004 input. */
export type CalculateMetricsInput = z.infer<typeof calculateMetricsInputSchema>

/** TOOL-005 evaluate_risk_rules input (§3.5). */
export const evaluateRiskRulesInputSchema = z.strictObject({
  ruleProfileId: idSchema,
  window: windowSchema,
  input: z
    .strictObject({
      cycleId: idSchema.optional(),
      metricResultRef: idSchema.optional(),
    })
    .superRefine((input, context) => {
      if (!input.cycleId && !input.metricResultRef) {
        context.addIssue({ code: 'custom', path: ['input'], message: 'At least one of cycleId or metricResultRef is required' })
      }
    }),
  entityScope: entityScopeSchema.optional(),
})
/** TOOL-005 input. */
export type EvaluateRiskRulesInput = z.infer<typeof evaluateRiskRulesInputSchema>

/** TOOL-006 query_risks input (§3.6). */
export const queryRisksInputSchema = z.strictObject({
  queryType: z.enum(QUERY_TYPES),
  status: z.array(z.string().min(1)).min(1).optional(),
  severity: z.array(z.enum(SEVERITIES)).min(1).optional(),
  timeRange: windowSchema.optional(),
  subjectType: z.string().min(1).optional(),
  subjectId: idSchema.optional(),
  cursor: idSchema.optional(),
  limit: z.number().int().min(1).max(200).default(50),
  sort: z.enum(QUERY_SORTS).default('UPDATED_DESC'),
})
/** TOOL-006 input. */
export type QueryRisksInput = z.infer<typeof queryRisksInputSchema>

/** Evidence summary returned by query_risks without the evidence body. */
export const evidenceSummarySchema = z.strictObject({
  evidenceId: idSchema,
  riskEventId: idSchema,
  riskCycleId: idSchema,
  summary: z.string().max(512),
  severity: z.enum(SEVERITIES).nullable(),
  dataQuality: dataQualitySchema,
  computedAt: isoDateTimeSchema,
  hash: sha256HexSchema,
  piiTokenized: z.boolean(),
})
/** TOOL-006 output (§3.6). */
export const queryRisksOutputSchema = z.strictObject({
  items: z.array(z.union([riskEventSchema, riskCycleSchema, attackEventSchema, evidenceSummarySchema])),
  evidenceSummaries: z.array(evidenceSummarySchema).optional(),
  nextCursor: idSchema.nullable(),
  redactionLevel: z.enum(REDACTION_LEVELS),
})
/** TOOL-006 output. */
export type QueryRisksOutput = z.infer<typeof queryRisksOutputSchema>

/** Proposal draft supplied by the Agent for CREATE_DRAFT or APPEND_VERSION. */
export const proposalDraftSchema = z
  .strictObject({
    riskEventId: idSchema,
    riskCycleId: idSchema,
    category: z.enum(PROPOSAL_CATEGORIES),
    proposalType: z.enum(PROPOSAL_TYPES),
    title: z.string().min(1),
    summary: z.string().min(1),
    recommendation: z.string().min(1),
    reason: z.string().min(1),
    applicableTargets: z.array(applicableTargetSchema).min(1),
    evidenceRefs: z.array(idSchema).min(1),
  })
  .superRefine((draft, context) => {
    if (!PROPOSAL_TYPES_BY_CATEGORY[draft.category].some(type => type === draft.proposalType)) {
      context.addIssue({ code: 'custom', path: ['proposalType'], message: `Proposal type ${draft.proposalType} is not allowed for category ${draft.category}` })
    }
  })
/** Proposal draft. */
export type ProposalDraft = z.infer<typeof proposalDraftSchema>

/** TOOL-007 manage_action_proposals input (§3.7). */
export const manageActionProposalsInputSchema = z
  .strictObject({
    operationType: z.enum(PROPOSAL_OPERATION_TYPES),
    proposalId: idSchema.optional(),
    expectedVersion: z.number().int().nonnegative().optional(),
    draft: proposalDraftSchema.optional(),
  })
  .superRefine((input, context) => {
    if (input.operationType === 'CREATE_DRAFT') {
      if (!input.draft) {
        context.addIssue({ code: 'custom', path: ['draft'], message: 'CREATE_DRAFT requires draft' })
      }
    } else {
      if (!input.proposalId) {
        context.addIssue({ code: 'custom', path: ['proposalId'], message: `${input.operationType} requires proposalId` })
      }
      if (input.expectedVersion === undefined) {
        context.addIssue({ code: 'custom', path: ['expectedVersion'], message: `${input.operationType} requires expectedVersion` })
      }
      if (input.operationType === 'APPEND_VERSION' && !input.draft) {
        context.addIssue({ code: 'custom', path: ['draft'], message: 'APPEND_VERSION requires draft' })
      }
    }
  })
/** TOOL-007 input. */
export type ManageActionProposalsInput = z.infer<typeof manageActionProposalsInputSchema>

/** TOOL-007 output (§3.7). */
export const manageActionProposalsOutputSchema = z.strictObject({
  proposalId: idSchema,
  version: z.number().int().positive(),
  status: z.enum(PROPOSAL_STATUSES),
  allowedNextOperations: z.array(z.enum(PROPOSAL_OPERATION_TYPES)),
  auditRef: idSchema,
})
/** TOOL-007 output. */
export type ManageActionProposalsOutput = z.infer<typeof manageActionProposalsOutputSchema>

/** Narrative attachment size limit in UTF-8 bytes (16 KiB). */
export const NARRATIVE_ATTACHMENT_MAX_BYTES = 16 * 1024

/** TOOL-008 narrative attachment (§3.8). */
export const narrativeAttachmentSchema = z.strictObject({
  title: z.string().min(1),
  body: z.string().min(1).refine(value => new TextEncoder().encode(value).byteLength <= NARRATIVE_ATTACHMENT_MAX_BYTES, {
    message: `Narrative attachment body must not exceed ${NARRATIVE_ATTACHMENT_MAX_BYTES} UTF-8 bytes`,
  }),
  language: z.string().min(1),
  basedOnEvidenceRefs: z.array(idSchema).min(1),
})
/** TOOL-008 input (§3.8). */
export const generateRiskReportsInputSchema = z
  .strictObject({
    reportType: z.enum(REPORT_TYPES),
    scope: reportScopeSchema,
    format: z.enum(REPORT_FORMATS),
    narrativeAttachment: narrativeAttachmentSchema.optional(),
  })
  .superRefine((input, context) => {
    const message = reportScopeIssue(input.reportType, input.scope)
    if (message !== null) context.addIssue({ code: 'custom', path: ['scope'], message })
  })
/** TOOL-008 input. */
export type GenerateRiskReportsInput = z.infer<typeof generateRiskReportsInputSchema>

/** TOOL-008 output (§3.8). */
export const generateRiskReportsOutputSchema = z.strictObject({
  reportId: idSchema,
  fileLocation: z.string().min(1),
  format: z.enum(REPORT_FORMATS),
  consistencyLevel: z.enum(CONSISTENCY_LEVELS),
  dataCutoffAt: isoDateTimeSchema,
  sourceVersions: sourceVersionsSchema,
  configSnapshotId: idSchema,
  narrativeAttachment: narrativeAttachmentSchema.nullable(),
})

/** TOOL-009 input (§3.9). */
export const getMonitorHealthInputSchema = z.strictObject({
  components: z.array(z.enum(COMPONENTS)).min(1).optional(),
  sourceIds: z.array(idSchema).min(1).optional(),
})
/** TOOL-009 input. */
export type GetMonitorHealthInput = z.infer<typeof getMonitorHealthInputSchema>

/** Component coverage entry (§3.9). */
export const componentCoverageSchema = z.strictObject({
  component: z.enum(COMPONENTS),
  status: z.enum(COVERAGE_STATUSES),
  requiredMetrics: z.array(z.string().min(1)),
  observedMetrics: z.array(z.string().min(1)),
  missingMetrics: z.array(z.string().min(1)),
  lastSuccessAt: isoDateTimeSchema.nullable(),
  reason: z.string().min(1).nullable(),
})
/** Component coverage entry (§3.9). */
export type ComponentCoverage = z.infer<typeof componentCoverageSchema>
/** Source coverage entry (§3.9). */
export const sourceCoverageSchema = z.strictObject({
  sourceId: idSchema,
  status: z.enum(COVERAGE_STATUSES),
  lastSuccessAt: isoDateTimeSchema.nullable(),
  reason: z.string().min(1).nullable(),
})
/** Rule-profile coverage entry (§3.9). */
export const ruleProfileCoverageSchema = z.strictObject({
  ruleProfileId: idSchema,
  ruleSetVersion: schemaVersionSchema,
  status: z.enum(COVERAGE_STATUSES),
  missingRules: z.array(z.string().min(1)),
  reason: z.string().min(1).nullable(),
})
/** Coverage object returned by get_monitor_health (§3.9). */
export const coverageSchema = z.strictObject({
  status: z.enum(COVERAGE_STATUSES),
  components: z.array(componentCoverageSchema),
  sources: z.array(sourceCoverageSchema),
  ruleProfiles: z.array(ruleProfileCoverageSchema),
})
/** TOOL-009 output (§3.9). */
export const pluginHealthSchema = z.strictObject({
  status: z.enum(HEALTH_STATUSES),
  version: z.string().min(1),
  schedulerStatus: z.enum(['STOPPED', 'RUNNING', 'DEGRADED', 'UNKNOWN']),
  recoveryStatus: z.enum(['NOT_REQUIRED', 'IN_PROGRESS', 'COMPLETE', 'FAILED', 'UNKNOWN']),
})
/** Data-source health entry (§3.9). */
export const dataSourceHealthSchema = z.strictObject({
  sourceId: idSchema,
  status: z.enum(COVERAGE_STATUSES),
  lastSuccessAt: isoDateTimeSchema.nullable(),
  error: z.string().min(1).nullable(),
  latencyMs: z.number().int().nonnegative().nullable(),
})
/** TOOL-009 output (§3.9). */
export const getMonitorHealthOutputSchema = z.strictObject({
  health: z.enum(HEALTH_STATUSES),
  plugin: pluginHealthSchema,
  dataSources: z.array(dataSourceHealthSchema),
  coverage: coverageSchema,
  generatedAt: isoDateTimeSchema,
  reasons: z.array(z.string().min(1)),
})

/** Task types observable through query_task_status (§3.10). */
export const QUERY_TASK_TYPES = [...TASK_TYPES, 'CYCLE'] as const

/** TOOL-010 input (§3.10). */
export const queryTaskStatusInputSchema = z.strictObject({
  taskId: idSchema,
  taskType: z.enum(QUERY_TASK_TYPES),
})
/** TOOL-010 input. */
export type QueryTaskStatusInput = z.infer<typeof queryTaskStatusInputSchema>

/** TOOL-010 output (§3.10). */
export const queryTaskStatusOutputSchema = z
  .strictObject({
    taskId: idSchema,
    taskType: z.enum(QUERY_TASK_TYPES),
    taskStatus: z.union([z.enum(TASK_STATUSES), z.enum(INSPECTION_CYCLE_STATUSES)]),
    collectionStatus: collectionStatusSchema.nullable(),
    progress: z.number().int().min(0).max(100),
    cycleId: idSchema.nullable(),
    windowStart: isoDateTimeSchema.nullable(),
    windowEnd: isoDateTimeSchema.nullable(),
    resultRef: z.record(z.string(), z.unknown()).nullable(),
    error: taskErrorSchema.nullable(),
    configSnapshotId: idSchema.nullable(),
    attempt: z.number().int().positive().nullable(),
    deadlineAt: isoDateTimeSchema.nullable(),
    cancelRequestedAt: isoDateTimeSchema.nullable(),
    cancelReason: z.string().min(1).nullable(),
    createdAt: isoDateTimeSchema,
    startedAt: isoDateTimeSchema.nullable(),
    finishedAt: isoDateTimeSchema.nullable(),
  })
  .superRefine((output, context) => {
    const isCycle = output.taskType === 'CYCLE'
    const allowed = isCycle ? INSPECTION_CYCLE_STATUSES : TASK_STATUSES
    if (!(allowed as readonly string[]).includes(output.taskStatus)) {
      context.addIssue({ code: 'custom', path: ['taskStatus'], message: isCycle ? 'taskStatus must be an InspectionCycle status for taskType CYCLE' : 'taskStatus must be a Task status for non-CYCLE taskType' })
    }
    if (isCycle) {
      if (output.attempt !== null) context.addIssue({ code: 'custom', path: ['attempt'], message: 'CYCLE status must not carry attempt' })
      if (output.deadlineAt !== null) context.addIssue({ code: 'custom', path: ['deadlineAt'], message: 'CYCLE status must not carry deadlineAt' })
      if (output.cancelRequestedAt !== null) context.addIssue({ code: 'custom', path: ['cancelRequestedAt'], message: 'CYCLE status must not carry cancelRequestedAt' })
      if (output.cancelReason !== null) context.addIssue({ code: 'custom', path: ['cancelReason'], message: 'CYCLE status must not carry cancelReason' })
    }
  })
/** TOOL-010 output. */
export type QueryTaskStatusOutput = z.infer<typeof queryTaskStatusOutputSchema>

const keywordSchema = z
  .string()
  .max(256)
  .refine(value => !/[\u0000-\u001f\u007f]/u.test(value), { message: 'Keyword must not contain newline or control characters' })

/** Maximum query_application_logs time range in milliseconds (24 hours). */
export const LOG_QUERY_MAX_RANGE_MS = 24 * 60 * 60 * 1000

/** TOOL-011 input (§3.11). */
export const queryApplicationLogsInputSchema = z
  .strictObject({
    logSourceId: idSchema,
    range: windowSchema.optional(),
    levels: z.array(z.enum(LOG_LEVELS)).min(1).optional(),
    keyword: keywordSchema.optional(),
    logger: z.string().min(1).max(128).optional(),
    traceId: z.string().min(1).max(128).optional(),
    limit: z.number().int().min(1).max(500).default(100),
    cursor: idSchema.optional(),
  })
  .superRefine((input, context) => {
    if (input.range === undefined) return
    if (Date.parse(input.range.end) - Date.parse(input.range.start) > LOG_QUERY_MAX_RANGE_MS) {
      context.addIssue({ code: 'custom', path: ['range'], message: 'Log query range must not exceed 24 hours' })
    }
  })
/** TOOL-011 input. */
export type QueryApplicationLogsInput = z.infer<typeof queryApplicationLogsInputSchema>

/** Log entry returned by query_application_logs (§3.11). */
export const applicationLogEntrySchema = z.strictObject({
  timestamp: isoDateTimeSchema,
  level: z.enum(LOG_LEVELS),
  logger: z.string().min(1),
  message: z.string().min(1),
  traceId: z.string().min(1).nullable(),
  applicationId: idSchema,
  sourceReference: z.string().min(1),
})
/** TOOL-011 output (§3.11). */
export const queryApplicationLogsOutputSchema = z.strictObject({
  entries: z.array(applicationLogEntrySchema),
  truncated: z.boolean(),
  nextCursor: idSchema.nullable(),
  dataQuality: dataQualitySchema,
  scannedBytes: z.number().int().nonnegative(),
  matchedLines: z.number().int().nonnegative(),
})
/** TOOL-011 output. */
export type QueryApplicationLogsOutput = z.infer<typeof queryApplicationLogsOutputSchema>

/** Input schemas keyed by tool name. */
export const TOOL_INPUT_SCHEMAS = {
  collect_business_data: collectBusinessDataInputSchema,
  collect_system_metrics: collectSystemMetricsInputSchema,
  collect_application_logs: collectApplicationLogsInputSchema,
  calculate_metrics: calculateMetricsInputSchema,
  evaluate_risk_rules: evaluateRiskRulesInputSchema,
  query_risks: queryRisksInputSchema,
  manage_action_proposals: manageActionProposalsInputSchema,
  generate_risk_reports: generateRiskReportsInputSchema,
  get_monitor_health: getMonitorHealthInputSchema,
  query_task_status: queryTaskStatusInputSchema,
  query_application_logs: queryApplicationLogsInputSchema,
} as const satisfies Record<ToolName, z.ZodType>

/** Output schemas keyed by tool name (the envelope `data` payload). */
export const TOOL_OUTPUT_SCHEMAS = {
  collect_business_data: asyncTaskAcceptedSchema,
  collect_system_metrics: asyncTaskAcceptedSchema,
  collect_application_logs: asyncTaskAcceptedSchema,
  calculate_metrics: z.strictObject({
    calculationId: idSchema,
    results: z.array(z.record(z.string(), z.unknown())),
    dataQuality: dataQualitySchema,
    warnings: z.array(z.string()),
  }),
  evaluate_risk_rules: z.strictObject({
    evaluationId: idSchema,
    evaluationStatus: z.enum(['HIT', 'NO_HIT', 'INSUFFICIENT_DATA']),
    matchedRules: z.array(z.record(z.string(), z.unknown())),
    riskRefs: z.array(idSchema),
    evidenceRefs: z.array(idSchema),
    score: z.number().int().min(0).max(100).nullable(),
    severity: z.enum(SEVERITIES).nullable(),
    dataQuality: dataQualitySchema,
  }),
  query_risks: queryRisksOutputSchema,
  manage_action_proposals: manageActionProposalsOutputSchema,
  generate_risk_reports: generateRiskReportsOutputSchema,
  get_monitor_health: getMonitorHealthOutputSchema,
  query_task_status: queryTaskStatusOutputSchema,
  query_application_logs: queryApplicationLogsOutputSchema,
} as const satisfies Record<ToolName, z.ZodType>

/** Validation issue returned by tool schema helpers. */
export interface ToolValidationIssue {
  path: string
  message: string
}

/**
 * Validate a tool input against its frozen schema. Unknown fields, including
 * Agent-supplied score, severity, target state, evidence body, manual review,
 * host, path, SQL, shell, and URL fields, are rejected.
 * @param toolName - tool name.
 * @param input - raw tool input.
 * @returns validation issues; empty when valid.
 */
export function validateToolInput(toolName: ToolName, input: unknown): ToolValidationIssue[] {
  const parsed = TOOL_INPUT_SCHEMAS[toolName].safeParse(input)
  if (parsed.success) return []
  return parsed.error.issues.map(issue => ({ path: issue.path.join('.'), message: issue.message }))
}

/**
 * Validate a tool output payload against its frozen schema.
 * @param toolName - tool name.
 * @param output - output payload.
 * @returns validation issues; empty when valid.
 */
export function validateToolOutput(toolName: ToolName, output: unknown): ToolValidationIssue[] {
  const parsed = TOOL_OUTPUT_SCHEMAS[toolName].safeParse(output)
  if (parsed.success) return []
  return parsed.error.issues.map(issue => ({ path: issue.path.join('.'), message: issue.message }))
}
