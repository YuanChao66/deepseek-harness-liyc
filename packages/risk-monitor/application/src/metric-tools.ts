/**
 * Business tool use case for calculate_metrics: computes deterministic metrics
 * over a UTC window from standardized events, persists them with audit records,
 * applies late-data recalculation retention, and returns the calculation
 * result with its data quality.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  calculateMetricsInputSchema,
  canonicalizeJson,
  metricSchema,
  type BusinessConfig,
  type CalculateMetricsInput,
  type DataQuality,
  type Metric,
  type MetricProfileConfig,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { BaselineService } from './baseline.ts'
import { createDataQuality, normalizeToUtc } from './events.ts'
import { calculateMetrics, resolveMetricSelection } from './metric-calculation.ts'
import type { LateDataAlertSink } from './event-lifecycle.ts'
import type { ClockPort } from './ports.ts'
import type { PersistencePort } from './persistence.ts'
import type { ToolUseCaseContext, ToolUseCasePort, ToolUseCaseResult } from './tool-service.ts'

/** Subject type used for metrics aggregated across standardized events. */
export const METRIC_SUBJECT_TYPE = 'GLOBAL'

/** Subject identifier used when the request does not name a metric profile. */
export const DEFAULT_METRIC_SUBJECT_ID = 'DEFAULT'

/** Audit action recorded for a first metric calculation. */
export const METRIC_CALCULATED_ACTION = 'metric.calculated'

/** Audit action recorded when an existing metric series gets a new calculation version. */
export const METRIC_RECALCULATED_ACTION = 'metric.recalculated'

/** Audit action recorded when retention removes an old metric version. */
export const METRIC_VERSION_PRUNED_ACTION = 'metric.version_pruned'

const SAFE_REFERENCE_PATTERN = /^[A-Za-z0-9_.:\-\u4e00-\u9fff]{1,128}$/u

/** Dependencies of CalculateMetricsUseCase. */
export interface CalculateMetricsUseCaseDeps {
  /** Return the live persistence port, or null when unavailable. */
  getPersistence(): PersistencePort | null
  /** Load and validate the active business configuration. */
  loadConfig(): Promise<BusinessConfig>
  /** Active configuration snapshot identifier, or null before activation. */
  getConfigSnapshotId(): string | null
  /** Clock source. */
  clock: ClockPort
  /** Use case for all other business tools. */
  fallback: ToolUseCasePort
  /** Sink for late-data alerts when events exceed the configured threshold. */
  alertSink?: LateDataAlertSink
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function assertSafeReference(label: string, value: string): void {
  if (!SAFE_REFERENCE_PATTERN.test(value)) {
    throw new HarnessError(`Invalid ${label}: only identifier-safe characters are allowed`, 'VALIDATION_ERROR')
  }
}

function combineDataQuality(metrics: readonly Metric[], computedAt: string): DataQuality {
  let status: DataQuality['status'] = 'NORMAL'
  let completeness: number | null = null
  let latestSourceAt: string | null = null
  let maxAgeMs: number | null = null
  const missingFields: string[] = []
  const reasons: string[] = []
  const severity: Readonly<Record<DataQuality['status'], number>> = { NORMAL: 0, STALE: 1, PARTIAL: 2, ERROR: 3, INVALID: 4 }
  for (const metric of metrics) {
    if (severity[metric.dataQuality.status] > severity[status]) status = metric.dataQuality.status
    const metricCompleteness = metric.dataQuality.completeness
    if (metricCompleteness === null || metricCompleteness === undefined) completeness = null
    else if (completeness !== null) completeness = Math.min(completeness, metricCompleteness)
    const freshness = metric.dataQuality.freshness
    if (freshness !== null && freshness !== undefined) {
      if (latestSourceAt === null || Date.parse(freshness.latestSourceAt) > Date.parse(latestSourceAt)) {
        latestSourceAt = freshness.latestSourceAt
      }
      maxAgeMs = maxAgeMs === null ? freshness.maxAgeMs : Math.min(maxAgeMs, freshness.maxAgeMs)
    }
    for (const field of metric.dataQuality.missingFields) {
      if (!missingFields.includes(field)) missingFields.push(field)
    }
    for (const reason of metric.dataQuality.reasons) {
      if (!reasons.includes(reason)) reasons.push(reason)
    }
  }
  return createDataQuality({
    status,
    completeness,
    freshness: latestSourceAt !== null && maxAgeMs !== null ? { latestSourceAt, maxAgeMs } : null,
    missingFields,
    reasons,
    sampledAt: computedAt,
  })
}

/**
 * Routes calculate_metrics to the deterministic metric calculation service and
 * delegates every other tool to the wrapped use case.
 */
export class CalculateMetricsUseCase implements ToolUseCasePort {
  private readonly deps: CalculateMetricsUseCaseDeps
  private readonly baselineService: BaselineService

  /**
   * Create the routing use case.
   * @param deps - persistence, configuration, clock, alert sink, and fallback use case.
   */
  constructor(deps: CalculateMetricsUseCaseDeps) {
    this.deps = deps
    this.baselineService = new BaselineService({
      getPersistence: () => deps.getPersistence(),
      loadConfig: () => deps.loadConfig(),
      clock: deps.clock,
      getConfigSnapshotId: () => deps.getConfigSnapshotId(),
    })
  }

  /**
   * Execute one tool invocation.
   * @param context - invocation context and validated input.
   * @returns calculation output and metric object references.
   */
  async execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
    if (context.toolName !== 'calculate_metrics') return this.deps.fallback.execute(context)
    const parsed = calculateMetricsInputSchema.safeParse(context.input)
    if (!parsed.success) {
      throw new HarnessError(
        `Invalid calculate_metrics input: ${parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}`,
        'VALIDATION_ERROR',
      )
    }
    const input: CalculateMetricsInput = parsed.data
    for (const reference of input.inputRefs) assertSafeReference('input reference', reference)
    for (const [key, value] of Object.entries(input.dimensions ?? {})) {
      assertSafeReference('dimension key', key)
      assertSafeReference('dimension value', value)
    }
    const config = await this.deps.loadConfig()
    let window: Window
    try {
      const start = normalizeToUtc(input.window.start, config.schedule.timezone)
      const end = normalizeToUtc(input.window.end, config.schedule.timezone)
      if (Date.parse(start) >= Date.parse(end)) {
        throw new HarnessError('Metric window start must be earlier than window end', 'VALIDATION_ERROR')
      }
      window = { start, end }
    } catch (error) {
      if (error instanceof HarnessError) throw error
      throw new HarnessError('Metric window is not a valid UTC timestamp range', 'VALIDATION_ERROR')
    }
    const definitions = this.selectDefinitions(config, input)
    const selected = resolveMetricSelection(definitions, input.metricKeys ?? definitions.map(definition => definition.metricKey))
    if (!selected.ok) {
      const notFound = selected.issues.filter(issue => issue.code === 'METRIC_NOT_FOUND')
      if (notFound.length > 0) throw new HarnessError(notFound.map(issue => issue.message).join('; '), 'NOT_FOUND')
      throw new HarnessError(selected.issues.map(issue => issue.message).join('; '), 'VALIDATION_ERROR')
    }
    const persistence = this.deps.getPersistence()
    if (persistence === null) {
      throw new HarnessError('Risk-monitor persistence is not available', 'PERSISTENCE_ERROR')
    }
    const configSnapshotId = this.deps.getConfigSnapshotId()
    if (configSnapshotId === null) {
      throw new HarnessError('Configuration snapshot is not active', 'PLUGIN_NOT_READY')
    }
    const computedAt = this.deps.clock.now()
    if (Number.isNaN(Date.parse(computedAt))) {
      throw new HarnessError('Clock returned an invalid timestamp', 'INTERNAL_ERROR')
    }
    const subjectId = input.metricProfileId ?? DEFAULT_METRIC_SUBJECT_ID
    const retention = config.lateData?.recalcVersionRetention ?? 2
    const outcome = await persistence.runWriteTransaction((tx) => {
      const events = tx.listEventsInWindow(window)
      const calculation = calculateMetrics({
        definitions: selected.definitions,
        window,
        dimensions: input.dimensions ?? {},
        inputRefs: input.inputRefs,
        events,
        lateData: config.lateData ?? null,
        timezone: config.schedule.timezone,
        computedAt,
        subjectType: METRIC_SUBJECT_TYPE,
        subjectId,
        configSnapshotId,
      })
      const metrics: Metric[] = []
      for (const calculated of calculation.metrics) {
        let metric = calculated
        let baselineVersion: string | null = null
        const definition = definitions.find(candidate => candidate.metricKey === metric.metricKey)
        const baseline = definition?.baseline ?? null
        if (baseline !== null) {
          const baselineResult = this.baselineService.evaluateInTransaction(tx, config, {
            ...(input.metricProfileId === undefined ? {} : { metricProfileId: input.metricProfileId }),
            metricKey: metric.metricKey,
            subjectType: metric.subjectType,
            subjectId: metric.subjectId,
            dimensions: metric.dimensions,
            currentWindow: metric.window,
          }, computedAt)
          baselineVersion = baselineResult.baselineVersion
          if (baselineVersion !== null) {
            metric = {
              ...metric,
              sourceVersions: { ...metric.sourceVersions, [`baseline:${metric.metricKey}`]: baselineVersion },
            }
          }
        }
        const validated = metricSchema.safeParse(metric)
        if (!validated.success) {
          throw new HarnessError(
            `Computed metric ${metric.metricKey} is invalid: ${validated.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}`,
            'INTERNAL_ERROR',
          )
        }
        const series = tx.listMetricsBySeries(metric.metricKey, metric.subjectType, metric.subjectId, metric.window, metric.dimensions)
        const existingSame = series.find(existing => existing.calculationVersion === metric.calculationVersion)
        if (existingSame !== undefined) {
          metrics.push(existingSame)
          continue
        }
        const ordered = [...series, metric].sort((left, right) => {
          const leftMs = Date.parse(left.computedAt)
          const rightMs = Date.parse(right.computedAt)
          if (leftMs !== rightMs) return leftMs - rightMs
          return left.metricId < right.metricId ? -1 : left.metricId > right.metricId ? 1 : 0
        })
        const keep = retention + 1
        const retained = ordered.slice(-keep)
        const pruned = ordered.slice(0, Math.max(0, ordered.length - keep))
        const retainedVersions = retained.map(version => version.calculationVersion)
        const isRecalculation = series.length > 0 || calculation.lateEventsRecalculated.length > 0
        const prior = series[series.length - 1]
        const audit = buildAuditRecord({
          auditId: `metric-audit-${metric.calculationVersion}-${computedAt}`,
          actorType: 'SYSTEM',
          actorId: 'metric-calculation',
          action: isRecalculation ? METRIC_RECALCULATED_ACTION : METRIC_CALCULATED_ACTION,
          objectRefs: [{ type: 'metric', id: metric.metricId }],
          paramsHash: sha256Hex(canonicalizeJson({
            metricKey: metric.metricKey,
            metricVersion: metric.metricVersion,
            window: metric.window,
            dimensions: metric.dimensions,
            inputRefs: input.inputRefs,
            calculationVersion: metric.calculationVersion,
          })),
          resultStatus: 'SUCCESS',
          at: computedAt,
          traceId: context.requestId,
          requestId: context.requestId,
          configSnapshotId,
          beforeState: prior === undefined ? null : { ...prior },
          afterState: { ...metric, retainedVersions, baselineVersion },
        })
        tx.insertAuditRecord(audit)
        tx.putMetric(metric)
        for (const old of pruned) {
          tx.insertAuditRecord(buildAuditRecord({
            auditId: `metric-audit-prune-${old.calculationVersion}-${computedAt}`,
            actorType: 'SYSTEM',
            actorId: 'metric-calculation',
            action: METRIC_VERSION_PRUNED_ACTION,
            objectRefs: [{ type: 'metric', id: old.metricId }],
            paramsHash: sha256Hex(canonicalizeJson({ metricKey: old.metricKey, calculationVersion: old.calculationVersion })),
            resultStatus: 'SUCCESS',
            at: computedAt,
            traceId: context.requestId,
            requestId: context.requestId,
            configSnapshotId,
            beforeState: { ...old },
            afterState: { retainedVersions },
          }))
          tx.deleteMetric(old.metricId)
        }
        metrics.push(metric)
      }
      return { metrics, calculation }
    })
    if (this.deps.alertSink !== undefined) {
      for (const dropped of outcome.calculation.lateEventsDropped) {
        await this.deps.alertSink.alert({
          type: 'LATE_DATA_DROPPED',
          severity: 'MEDIUM',
          eventId: dropped.eventId,
          sourceId: dropped.sourceId,
          eventTime: dropped.eventTime,
          ingestedAt: dropped.ingestedAt,
          latenessMs: dropped.latenessMs,
          thresholdMs: dropped.thresholdMs,
          message: `Late event ${dropped.eventId} exceeded the late-data threshold of ${dropped.thresholdMs} ms and was excluded from metric calculation`,
        })
      }
    }
    const calculationId = sha256Hex(canonicalizeJson({
      metricProfileId: input.metricProfileId ?? null,
      metricKeys: selected.definitions.map(definition => definition.metricKey),
      window,
      dimensions: input.dimensions ?? {},
      inputRefs: input.inputRefs,
      results: outcome.metrics.map(metric => ({
        metricKey: metric.metricKey,
        calculationVersion: metric.calculationVersion,
        metricId: metric.metricId,
      })),
    }))
    const warnings = [...outcome.calculation.warnings]
    return {
      output: {
        calculationId,
        results: outcome.metrics.map(metric => ({ ...metric })),
        dataQuality: combineDataQuality(outcome.metrics, computedAt),
        warnings,
      },
      objectRefs: outcome.metrics.map(metric => ({ type: 'metric', id: metric.metricId })),
    }
  }

  private selectDefinitions(config: BusinessConfig, input: CalculateMetricsInput): ReadonlyArray<MetricProfileConfig['metrics'][number]> {
    if (input.metricProfileId !== undefined) {
      const profile = config.metricProfiles.find(candidate => candidate.metricProfileId === input.metricProfileId)
      if (profile === undefined) {
        throw new HarnessError(`Metric profile not found: ${input.metricProfileId}`, 'NOT_FOUND')
      }
      return profile.metrics
    }
    return config.metricProfiles.flatMap(profile => profile.metrics)
  }
}
