import { describe, expect, it } from 'vitest'
import {
  TOOL_ERROR_CODES,
  TOOL_ERROR_CODE_VALUES,
  TOOL_NAMES,
  TASK_FAILURE_REASONS,
  TOOL_INPUT_SCHEMAS,
  TOOL_OUTPUT_SCHEMAS,
  asyncTaskAcceptedSchema,
  calculateMetricsInputSchema,
  collectBusinessDataInputSchema,
  evaluateRiskRulesInputSchema,
  generateRiskReportsInputSchema,
  getMonitorHealthInputSchema,
  getMonitorHealthOutputSchema,
  manageActionProposalsInputSchema,
  queryApplicationLogsInputSchema,
  queryRisksInputSchema,
  queryTaskStatusInputSchema,
  queryTaskStatusOutputSchema,
  toolEnvelopeSchema,
  isRetryableErrorCode,
  validateToolInput,
  validateToolOutput,
  type ToolName,
} from '../src/index.ts'

const HASH = 'a'.repeat(64)
const NOW = '2026-01-01T00:00:00.000Z'
const LATER = '2026-01-01T01:00:00.000Z'

const meta = {
  requestId: 'req-1',
  toolName: 'get_monitor_health',
  schemaVersion: '1.0',
  auditRef: 'audit-1',
  idempotencyKeyHash: null,
  reused: false,
  configSnapshotId: 'cfg-1',
  warnings: [],
}

describe('tool catalog', () => {
  it('freezes exactly eleven business tools', () => {
    expect(TOOL_NAMES).toHaveLength(11)
    expect([...TOOL_NAMES].sort()).toEqual([
      'calculate_metrics',
      'collect_application_logs',
      'collect_business_data',
      'collect_system_metrics',
      'evaluate_risk_rules',
      'generate_risk_reports',
      'get_monitor_health',
      'manage_action_proposals',
      'query_application_logs',
      'query_risks',
      'query_task_status',
    ])
    expect(Object.keys(TOOL_INPUT_SCHEMAS).sort()).toEqual([...TOOL_NAMES].sort())
    expect(Object.keys(TOOL_OUTPUT_SCHEMAS).sort()).toEqual([...TOOL_NAMES].sort())
  })

  it('freezes fifteen tool error codes with retryability', () => {
    expect(TOOL_ERROR_CODE_VALUES).toHaveLength(15)
    expect(Object.keys(TOOL_ERROR_CODES).sort()).toEqual([
      'AUTHORIZATION_ERROR',
      'CONFLICT',
      'CURSOR_INVALID',
      'DEADLINE_EXCEEDED',
      'IDEMPOTENCY_CONFLICT',
      'INTERNAL_ERROR',
      'LIMIT_EXCEEDED',
      'NOT_FOUND',
      'PERSISTENCE_ERROR',
      'PLUGIN_NOT_READY',
      'RATE_LIMITED',
      'REPLAY_DETECTED',
      'TASK_NOT_FOUND',
      'TASK_TYPE_UNSUPPORTED',
      'VALIDATION_ERROR',
    ])
    expect(TOOL_ERROR_CODES.DEADLINE_EXCEEDED).toBe(true)
    expect(TOOL_ERROR_CODES.VALIDATION_ERROR).toBe(false)
    expect(TOOL_ERROR_CODES.IDEMPOTENCY_CONFLICT).toBe(false)
    expect(isRetryableErrorCode('DEADLINE_EXCEEDED')).toBe(true)
    expect(isRetryableErrorCode('VALIDATION_ERROR')).toBe(false)
  })

  it('freezes thirteen task and cycle failure reasons', () => {
    expect(TASK_FAILURE_REASONS).toHaveLength(13)
    expect([...TASK_FAILURE_REASONS]).toContain('CYCLE_WINDOW_CONFLICT')
    expect([...TASK_FAILURE_REASONS]).toContain('PARTIAL_COVERAGE')
  })
})

describe('tool envelope', () => {
  it('accepts a success envelope with data and null error', () => {
    const parsed = toolEnvelopeSchema.safeParse({
      ok: true,
      data: { health: 'HEALTHY' },
      error: null,
      meta,
    })
    expect(parsed.success).toBe(true)
  })

  it('accepts a failure envelope with error and null data', () => {
    const parsed = toolEnvelopeSchema.safeParse({
      ok: false,
      data: null,
      error: { code: 'VALIDATION_ERROR', message: 'bad input', retryable: false, field: 'limit', details: null },
      meta,
    })
    expect(parsed.success).toBe(true)
  })

  it('rejects ok=true with an error or ok=false without one', () => {
    const successWithError = toolEnvelopeSchema.safeParse({
      ok: true,
      data: {},
      error: { code: 'VALIDATION_ERROR', message: 'x', retryable: false, field: null, details: null },
      meta,
    })
    const failureWithoutError = toolEnvelopeSchema.safeParse({ ok: false, data: {}, error: null, meta })
    expect(successWithError.success).toBe(false)
    expect(failureWithoutError.success).toBe(false)
  })

  it('rejects an unknown error code', () => {
    const parsed = toolEnvelopeSchema.safeParse({
      ok: false,
      data: null,
      error: { code: 'NOPE', message: 'x', retryable: false, field: null, details: null },
      meta,
    })
    expect(parsed.success).toBe(false)
  })
})

describe('tool inputs', () => {
  it('validates collect_business_data with WINDOW and BACKFILL modes', () => {
    expect(collectBusinessDataInputSchema.safeParse({ sourceId: 'src-1', mode: 'WINDOW' }).success).toBe(true)
    expect(
      collectBusinessDataInputSchema.safeParse({
        sourceId: 'src-1',
        mode: 'BACKFILL',
        range: { start: NOW, end: LATER },
      }).success,
    ).toBe(true)
    expect(collectBusinessDataInputSchema.safeParse({ sourceId: 'src-1', mode: 'BACKFILL' }).success).toBe(false)
    expect(validateToolInput('collect_business_data', { sourceId: 'src-1', mode: 'WINDOW' })).toEqual([])
  })

  it('rejects unknown fields on every tool input', () => {
    const base: Record<ToolName, Record<string, unknown>> = {
      collect_business_data: { sourceId: 'src-1', mode: 'WINDOW' },
      collect_system_metrics: { targetIds: ['t-1'], components: ['JAVA'], mode: 'WINDOW' },
      collect_application_logs: { logSourceId: 'log-1', mode: 'WINDOW' },
      calculate_metrics: {
        window: { start: NOW, end: LATER },
        inputRefs: ['ref-m-1'],
      },
      evaluate_risk_rules: {
        ruleProfileId: 'rp-1',
        window: { start: NOW, end: LATER },
        input: { cycleId: 'c-1' },
      },
      query_risks: { queryType: 'RISK_EVENT' },
      manage_action_proposals: { operationType: 'CREATE_DRAFT' },
      generate_risk_reports: {
        reportType: 'CYCLE_REPORT',
        scope: { cycleId: 'c-1' },
        format: 'JSON',
      },
      get_monitor_health: {},
      query_task_status: { taskId: 't-1', taskType: 'COLLECTION' },
      query_application_logs: { logSourceId: 'log-1' },
    }
    for (const tool of TOOL_NAMES) {
      expect(validateToolInput(tool, { ...base[tool], unexpected: true })).not.toEqual([])
    }
  })

  it('rejects score, severity, target state, evidence body, manual review and rule controls from Agent inputs', () => {
    const forbidden: Record<string, unknown> = {
      score: 90,
      severity: 'CRITICAL',
      targetState: 'TRIGGERED',
      evidenceBody: 'body',
      manualReview: { outcome: 'DISMISSED' },
      ruleId: 'r-1',
      ruleVersion: '1',
      threshold: 10,
      expression: '1 > 0',
      host: 'db.internal',
      path: '/etc/passwd',
      sql: 'SELECT 1',
      shell: 'whoami',
      url: 'https://example.com',
    }
    for (const [field, value] of Object.entries(forbidden)) {
      const parsed = manageActionProposalsInputSchema.safeParse({
        operationType: 'CREATE_DRAFT',
        draft: {
          riskEventId: 're-1',
          riskCycleId: 'rc-1',
          category: 'GENERAL',
          proposalType: 'ESCALATE',
          title: 't',
          summary: 's',
          recommendation: 'r',
          reason: 'why',
          applicableTargets: [{ targetType: 'SUBJECT', targetId: 'u-1' }],
          evidenceRefs: ['ev-1'],
        },
        [field]: value,
      })
      expect(parsed.success, `top-level ${field} must be rejected`).toBe(false)
      const inDraft = manageActionProposalsInputSchema.safeParse({
        operationType: 'CREATE_DRAFT',
        draft: {
          riskEventId: 're-1',
          riskCycleId: 'rc-1',
          category: 'GENERAL',
          proposalType: 'ESCALATE',
          title: 't',
          summary: 's',
          recommendation: 'r',
          reason: 'why',
          applicableTargets: [{ targetType: 'SUBJECT', targetId: 'u-1' }],
          evidenceRefs: ['ev-1'],
          [field]: value,
        },
      })
      expect(inDraft.success, `draft.${field} must be rejected`).toBe(false)
    }
  })

  it('enforces manage_action_proposals operation-specific requirements', () => {
    const draft = {
      riskEventId: 're-1',
      riskCycleId: 'rc-1',
      category: 'GENERAL',
      proposalType: 'ESCALATE',
      title: 't',
      summary: 's',
      recommendation: 'r',
      reason: 'why',
      applicableTargets: [{ targetType: 'SUBJECT', targetId: 'u-1' }],
      evidenceRefs: ['ev-1'],
    }
    expect(manageActionProposalsInputSchema.safeParse({ operationType: 'CREATE_DRAFT', draft }).success).toBe(true)
    expect(manageActionProposalsInputSchema.safeParse({ operationType: 'CREATE_DRAFT' }).success).toBe(false)
    expect(manageActionProposalsInputSchema.safeParse({ operationType: 'SUBMIT' }).success).toBe(false)
    expect(
      manageActionProposalsInputSchema.safeParse({ operationType: 'SUBMIT', proposalId: 'p-1', expectedVersion: 1 }).success,
    ).toBe(true)
    expect(
      manageActionProposalsInputSchema.safeParse({ operationType: 'APPEND_VERSION', proposalId: 'p-1', expectedVersion: 1 }).success,
    ).toBe(false)
    expect(
      manageActionProposalsInputSchema.safeParse({
        operationType: 'CREATE_DRAFT',
        draft: { ...draft, category: 'NETWORK', proposalType: 'ESCALATE' },
      }).success,
    ).toBe(false)
  })

  it('validates calculate_metrics input references and profile or metric keys', () => {
    expect(
      calculateMetricsInputSchema.safeParse({
        window: { start: NOW, end: LATER },
        inputRefs: ['ref-m-1'],
      }).success,
    ).toBe(false)
    expect(
      calculateMetricsInputSchema.safeParse({
        metricProfileId: 'mp-1',
        window: { start: NOW, end: LATER },
        inputRefs: [],
      }).success,
    ).toBe(false)
    expect(
      calculateMetricsInputSchema.safeParse({
        metricKeys: ['cpu'],
        window: { start: NOW, end: LATER },
        inputRefs: ['ref-m-1'],
      }).success,
    ).toBe(true)
  })

  it('validates evaluate_risk_rules input source', () => {
    expect(
      evaluateRiskRulesInputSchema.safeParse({
        ruleProfileId: 'rp-1',
        window: { start: NOW, end: LATER },
        input: {},
      }).success,
    ).toBe(false)
    expect(
      evaluateRiskRulesInputSchema.safeParse({
        ruleProfileId: 'rp-1',
        window: { start: NOW, end: LATER },
        input: { metricResultRef: 'mr-1' },
      }).success,
    ).toBe(true)
  })

  it('applies query_risks defaults and limits', () => {
    const parsed = queryRisksInputSchema.parse({ queryType: 'RISK_EVENT' })
    expect(parsed.limit).toBe(50)
    expect(parsed.sort).toBe('UPDATED_DESC')
    expect(queryRisksInputSchema.safeParse({ queryType: 'RISK_EVENT', limit: 201 }).success).toBe(false)
    expect(queryRisksInputSchema.safeParse({ queryType: 'RISK_EVENT', sort: 'RANDOM' }).success).toBe(false)
  })

  it('validates log query defaults and keyword rules', () => {
    const parsed = queryApplicationLogsInputSchema.parse({ logSourceId: 'log-1' })
    expect(parsed.limit).toBe(100)
    expect(queryApplicationLogsInputSchema.safeParse({ logSourceId: 'log-1', limit: 501 }).success).toBe(false)
    expect(queryApplicationLogsInputSchema.safeParse({ logSourceId: 'log-1', keyword: 'a\nb' }).success).toBe(false)
    expect(queryApplicationLogsInputSchema.safeParse({ logSourceId: 'log-1', keyword: 'a'.repeat(257) }).success).toBe(false)
    expect(queryApplicationLogsInputSchema.safeParse({ logSourceId: 'log-1', keyword: 'path/to/file; rm -rf' }).success).toBe(true)
    expect(
      queryApplicationLogsInputSchema.safeParse({
        logSourceId: 'log-1',
        range: { start: '2026-01-01T00:00:00Z', end: '2026-01-02T00:00:01Z' },
      }).success,
    ).toBe(false)
  })

  it('accepts health and task status queries', () => {
    expect(getMonitorHealthInputSchema.safeParse({}).success).toBe(true)
    expect(queryTaskStatusInputSchema.safeParse({ taskId: 't-1', taskType: 'CYCLE' }).success).toBe(true)
    expect(queryTaskStatusInputSchema.safeParse({ taskId: 't-1', taskType: 'NOPE' }).success).toBe(false)
  })

  it('validates health plugin and data source health objects', () => {
    const base = {
      health: 'DEGRADED',
      plugin: { status: 'DEGRADED', version: '1.0.0', schedulerStatus: 'RUNNING', recoveryStatus: 'COMPLETE' },
      dataSources: [{ sourceId: 'src-1', status: 'NORMAL', lastSuccessAt: NOW, error: null, latencyMs: 12 }],
      coverage: { status: 'RULE_MISSING', components: [], sources: [], ruleProfiles: [] },
      generatedAt: NOW,
      reasons: ['rule missing'],
    }
    expect(getMonitorHealthOutputSchema.safeParse(base).success).toBe(true)
    expect(getMonitorHealthOutputSchema.safeParse({ ...base, plugin: 'risk-monitor' }).success).toBe(false)
  })

  it('validates cycle status through query_task_status output', () => {
    const base = {
      taskId: 'cycle-1',
      taskType: 'CYCLE',
      taskStatus: 'RUNNING',
      collectionStatus: null,
      progress: 0,
      cycleId: 'cycle-1',
      windowStart: NOW,
      windowEnd: LATER,
      resultRef: null,
      error: null,
      configSnapshotId: 'cfg-1',
      attempt: null,
      deadlineAt: null,
      cancelRequestedAt: null,
      cancelReason: null,
      createdAt: NOW,
      startedAt: null,
      finishedAt: null,
    }
    expect(queryTaskStatusOutputSchema.safeParse(base).success).toBe(true)
    expect(queryTaskStatusOutputSchema.safeParse({ ...base, attempt: 1 }).success).toBe(false)
    expect(
      queryTaskStatusOutputSchema.safeParse({ ...base, taskType: 'COLLECTION', taskStatus: 'MISSED' }).success,
    ).toBe(false)
  })

  it('validates report scope against report type', () => {
    expect(
      generateRiskReportsInputSchema.safeParse({
        reportType: 'CYCLE_REPORT',
        scope: { riskEventId: 're-1' },
        format: 'JSON',
      }).success,
    ).toBe(false)
    expect(
      generateRiskReportsInputSchema.safeParse({
        reportType: 'AD_HOC_REPORT',
        scope: { timeRange: { start: NOW, end: LATER } },
        format: 'MARKDOWN',
      }).success,
    ).toBe(true)
  })

  it('accepts async task acceptance output', () => {
    expect(
      asyncTaskAcceptedSchema.safeParse({
        taskId: 't-1',
        status: 'QUEUED',
        reused: false,
        idempotencyKeyHash: HASH,
        configSnapshotId: 'cfg-1',
        acceptedAt: NOW,
      }).success,
    ).toBe(true)
  })

  it('exposes per-tool validation for outputs', () => {
    expect(
      validateToolOutput('manage_action_proposals', {
        proposalId: 'p-1',
        version: 1,
        status: 'GENERATED',
        allowedNextOperations: ['SUBMIT', 'WITHDRAW', 'APPEND_VERSION'],
        auditRef: 'audit-1',
      }),
    ).toEqual([])
    expect(validateToolOutput('manage_action_proposals', { proposalId: 'p-1' })).not.toEqual([])
  })
})
