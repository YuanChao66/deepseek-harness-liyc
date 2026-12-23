/**
 * Deterministic historical-mean baseline computation over persisted metric
 * history. The baseline window excludes the current window, insufficient
 * samples never fabricate a baseline, non-normal and flagged-abnormal windows
 * are excluded, active risk cycles freeze the baseline at their earliest
 * creation instant, and every result carries a content-addressed version.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  addDecimal,
  canonicalDecimalString,
  canonicalizeJson,
  divideDecimal,
  formatDecimal,
  parseDecimal,
  type BusinessConfig,
  type DecimalValue,
  type Metric,
  type MetricBaselineConfig,
  type MetricDefinitionConfig,
  type RiskCycle,
  type RiskCycleStatus,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { parseDurationMs } from './events.ts'
import type { ClockPort } from './ports.ts'
import type { PersistencePort, PersistenceWriteTransaction } from './persistence.ts'

/** Audit action recorded when a baseline is calculated. */
export const BASELINE_CALCULATED_ACTION = 'baseline.calculated'

/** Algorithm identifier folded into baseline versions. */
export const BASELINE_ALGORITHM_VERSION = 'historical-mean-v1'

/** Risk-cycle statuses whose presence freezes baseline updates for the subject. */
export const BASELINE_FREEZE_CYCLE_STATUSES: readonly RiskCycleStatus[] = ['PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'UNKNOWN']

/** Risk-cycle statuses whose windows count as flagged abnormal data. */
export const BASELINE_FLAGGED_CYCLE_STATUSES: readonly RiskCycleStatus[] = ['TRIGGERED', 'ONGOING', 'RECOVERED']

/** Baseline availability. `UNKNOWN` means no baseline was produced. */
export type BaselineStatus = 'AVAILABLE' | 'UNKNOWN'

/** Reason a baseline is unavailable. */
export type BaselineUnknownReason = 'INSUFFICIENT_SAMPLES'

/** History window and freeze decision derived from the baseline config and risk cycles. */
export interface BaselineHistorySelection {
  /** Half-open historical window ending before the current window (or at the freeze point). */
  readonly historyWindow: Window
  /** Whether an active risk cycle froze baseline updates. */
  readonly frozen: boolean
  /** Earliest creation instant of the active risk cycles, when frozen. */
  readonly freezePoint: string | null
  /** Identifiers of the active risk cycles that caused the freeze. */
  readonly activeCycleIds: readonly string[]
}

/** Input to deterministic baseline evaluation over supplied samples and risk cycles. */
export interface BaselineEvaluationInput {
  /** Metric definition supplying the metric key, version, and output precision. */
  readonly definition: Pick<MetricDefinitionConfig, 'metricKey' | 'version' | 'precision'>
  /** Baseline configuration attached to the metric. */
  readonly config: MetricBaselineConfig
  /** Subject type the metric series belongs to. */
  readonly subjectType: string
  /** Subject identifier the metric series belongs to. */
  readonly subjectId: string
  /** Metric dimensions identifying the series. */
  readonly dimensions: Readonly<Record<string, string>>
  /** Window being calculated; excluded from its own baseline history. */
  readonly currentWindow: Window
  /** Persisted metric samples whose windows may fall inside the history window. */
  readonly samples: readonly Metric[]
  /** Risk cycles for the subject, used for freezing and abnormal-data exclusion. */
  readonly riskCycles: readonly RiskCycle[]
  /** Calculation timestamp recorded on the result. */
  readonly calculatedAt: string
}

/** Deterministic baseline result recorded in calculations and audit records. */
export interface BaselineResult {
  /** Content-addressed baseline version, or null when no baseline was produced. */
  readonly baselineVersion: string | null
  /** Availability status. */
  readonly status: BaselineStatus
  /** Why the baseline is unavailable, or null when available. */
  readonly reason: BaselineUnknownReason | null
  /** Metric key the baseline belongs to. */
  readonly metricKey: string
  /** Metric definition version the baseline was calculated for. */
  readonly metricVersion: string
  /** Subject type of the metric series. */
  readonly subjectType: string
  /** Subject identifier of the metric series. */
  readonly subjectId: string
  /** Dimensions of the metric series. */
  readonly dimensions: Readonly<Record<string, string>>
  /** Current window excluded from the baseline history. */
  readonly currentWindow: Window
  /** Historical window the baseline samples were drawn from. */
  readonly historyWindow: Window
  /** Configured baseline window duration. */
  readonly baselineWindow: string
  /** Minimum number of valid samples required. */
  readonly minSamples: number
  /** Configured freeze policy. */
  readonly freezePolicy: MetricBaselineConfig['freezePolicy']
  /** Configured exclusion policy. */
  readonly exclusionPolicy: MetricBaselineConfig['exclusionPolicy']
  /** Whether an active risk cycle froze baseline updates. */
  readonly frozen: boolean
  /** Earliest creation instant of the active risk cycles, when frozen. */
  readonly freezePoint: string | null
  /** Active risk cycle identifiers that caused the freeze. */
  readonly activeCycleIds: readonly string[]
  /** Number of samples included in the mean. */
  readonly sampleCount: number
  /** Number of samples excluded for any reason. */
  readonly excludedSampleCount: number
  /** Samples excluded because their data quality was not NORMAL. */
  readonly excludedByQualityCount: number
  /** Samples excluded because their window overlapped a flagged abnormal cycle. */
  readonly excludedByFlagCount: number
  /** Samples excluded because their value was missing or not a decimal. */
  readonly excludedMissingValueCount: number
  /** Samples excluded because they were computed after the freeze point. */
  readonly excludedLateCount: number
  /** Older versions of the same sample window superseded by a later version. */
  readonly excludedSupersededCount: number
  /** Historical mean formatted to the metric definition precision, or null when unavailable. */
  readonly value: string | null
  /** Metric definition precision used to format the mean. */
  readonly precision: number
  /** Calculation timestamp. */
  readonly calculatedAt: string
}

/** Dependencies required by `BaselineService`. */
export interface BaselineServiceDeps {
  /** Resolve the active persistence port, or null before storage is open. */
  readonly getPersistence: () => PersistencePort | null
  /** Load the active validated business configuration. */
  readonly loadConfig: () => Promise<BusinessConfig>
  /** Clock source for audit timestamps. */
  readonly clock: ClockPort
  /** Resolve the active configuration snapshot identifier. */
  readonly getConfigSnapshotId?: () => string | null
}

/** Request to calculate a baseline for one metric series and current window. */
export interface CalculateBaselineRequest {
  /** Metric profile to resolve the definition from; the first matching profile is used when omitted. */
  readonly metricProfileId?: string
  /** Metric key whose definition and baseline configuration are used. */
  readonly metricKey: string
  /** Subject type of the metric series. */
  readonly subjectType: string
  /** Subject identifier of the metric series. */
  readonly subjectId: string
  /** Dimensions of the metric series. */
  readonly dimensions?: Readonly<Record<string, string>>
  /** Window being calculated; excluded from its own baseline history. */
  readonly currentWindow: Window
  /** Request identifier recorded on the audit record. */
  readonly requestId?: string
  /** Trace identifier recorded on the audit record. */
  readonly traceId?: string
}

/**
 * Select the historical window for a baseline and decide whether active risk cycles freeze it.
 * @param input - baseline configuration, current window, and subject risk cycles.
 * @returns history window, freeze state, freeze point, and active cycle identifiers.
 */
export function selectBaselineHistory(input: {
  readonly config: MetricBaselineConfig
  readonly currentWindow: Window
  readonly riskCycles: readonly RiskCycle[]
}): BaselineHistorySelection {
  const windowMs = parseDurationMs(input.config.window)
  const activeCycles = input.config.freezePolicy === 'FREEZE_ON_ACTIVE_RISK'
    ? input.riskCycles.filter(cycle => BASELINE_FREEZE_CYCLE_STATUSES.includes(cycle.status))
    : []
  const freezePoint = earliestInstant(activeCycles.map(cycle => cycle.createdAt))
  const historyEndMs = freezePoint === null ? Date.parse(input.currentWindow.start) : Date.parse(freezePoint)
  const historyWindow: Window = {
    start: new Date(historyEndMs - windowMs).toISOString(),
    end: new Date(historyEndMs).toISOString(),
  }
  return {
    historyWindow,
    frozen: freezePoint !== null,
    freezePoint,
    activeCycleIds: activeCycles.map(cycle => cycle.riskCycleId).sort(),
  }
}

/**
 * Evaluate a historical-mean baseline from supplied samples and risk cycles.
 * @param input - metric definition, baseline config, series identity, samples, risk cycles, and timestamp.
 * @returns the deterministic baseline result, with a null value when samples are insufficient.
 */
export function evaluateBaseline(input: BaselineEvaluationInput): BaselineResult {
  const selection = selectBaselineHistory({
    config: input.config,
    currentWindow: input.currentWindow,
    riskCycles: input.riskCycles,
  })
  const historyStartMs = Date.parse(selection.historyWindow.start)
  const historyEndMs = Date.parse(selection.historyWindow.end)
  const freezePointMs = selection.freezePoint === null ? null : Date.parse(selection.freezePoint)
  const flaggedWindows = input.config.exclusionPolicy === 'EXCLUDE_FLAGGED_ABNORMAL'
    ? input.riskCycles.filter(cycle => BASELINE_FLAGGED_CYCLE_STATUSES.includes(cycle.status))
    : []

  let excludedByQualityCount = 0
  let excludedByFlagCount = 0
  let excludedMissingValueCount = 0
  let excludedLateCount = 0
  let excludedSupersededCount = 0
  const candidates: { sample: Metric; value: string }[] = []
  for (const sample of input.samples) {
    const startMs = Date.parse(sample.window.start)
    const endMs = Date.parse(sample.window.end)
    if (startMs < historyStartMs || endMs > historyEndMs) continue
    if (freezePointMs !== null && Date.parse(sample.computedAt) > freezePointMs) {
      excludedLateCount += 1
      continue
    }
    if (sample.dataQuality.status !== 'NORMAL') {
      excludedByQualityCount += 1
      continue
    }
    const value = decimalText(sample.value)
    if (value === null) {
      excludedMissingValueCount += 1
      continue
    }
    if (flaggedWindows.some(cycle => windowsOverlap(sample.window, cycle))) {
      excludedByFlagCount += 1
      continue
    }
    candidates.push({ sample, value })
  }

  const latestByWindow = new Map<string, { sample: Metric; value: string }>()
  for (const candidate of candidates) {
    const key = `${candidate.sample.window.start}|${candidate.sample.window.end}`
    const existing = latestByWindow.get(key)
    if (existing === undefined) {
      latestByWindow.set(key, candidate)
      continue
    }
    excludedSupersededCount += 1
    if (compareSampleOrder(candidate.sample, existing.sample) > 0) latestByWindow.set(key, candidate)
  }
  const included = [...latestByWindow.values()].sort((left, right) => compareSampleOrder(left.sample, right.sample))
  const excludedSampleCount = excludedByQualityCount
    + excludedByFlagCount
    + excludedMissingValueCount
    + excludedLateCount
    + excludedSupersededCount
  const base = {
    metricKey: input.definition.metricKey,
    metricVersion: input.definition.version,
    subjectType: input.subjectType,
    subjectId: input.subjectId,
    dimensions: { ...input.dimensions },
    currentWindow: input.currentWindow,
    historyWindow: selection.historyWindow,
    baselineWindow: input.config.window,
    minSamples: input.config.minSamples,
    freezePolicy: input.config.freezePolicy,
    exclusionPolicy: input.config.exclusionPolicy,
    frozen: selection.frozen,
    freezePoint: selection.freezePoint,
    activeCycleIds: selection.activeCycleIds,
    sampleCount: included.length,
    excludedSampleCount,
    excludedByQualityCount,
    excludedByFlagCount,
    excludedMissingValueCount,
    excludedLateCount,
    excludedSupersededCount,
    precision: input.definition.precision,
    calculatedAt: input.calculatedAt,
  } satisfies Omit<BaselineResult, 'baselineVersion' | 'status' | 'reason' | 'value'>

  if (included.length < input.config.minSamples) {
    return {
      ...base,
      baselineVersion: null,
      status: 'UNKNOWN',
      reason: 'INSUFFICIENT_SAMPLES',
      value: null,
    }
  }

  let sum = parseDecimal('0')
  if (sum === null) throw new HarnessError('Decimal zero is not parseable', 'INTERNAL_ERROR')
  for (const item of included) {
    const parsed = parseDecimal(item.value)
    if (parsed === null) throw new HarnessError(`Baseline sample value is not a decimal: ${item.value}`, 'INTERNAL_ERROR')
    sum = addDecimal(sum, parsed)
  }
  const mean = divideDecimal(sum, { coefficient: BigInt(included.length), scale: 0 }, input.definition.precision)
  if (mean === null) throw new HarnessError('Baseline sample count must be positive', 'INTERNAL_ERROR')
  const value = formatDecimal(mean, input.definition.precision)
  const baselineVersion = `bl-${sha256Hex(canonicalizeJson({
    algorithm: BASELINE_ALGORITHM_VERSION,
    metricKey: input.definition.metricKey,
    metricVersion: input.definition.version,
    precision: input.definition.precision,
    subjectType: input.subjectType,
    subjectId: input.subjectId,
    dimensions: input.dimensions,
    config: {
      type: input.config.type,
      window: input.config.window,
      minSamples: input.config.minSamples,
      freezePolicy: input.config.freezePolicy,
      exclusionPolicy: input.config.exclusionPolicy,
    },
    historyWindow: selection.historyWindow,
    freezePoint: selection.freezePoint,
    samples: included.map(item => ({
      metricId: item.sample.metricId,
      metricVersion: item.sample.metricVersion,
      window: item.sample.window,
      value: canonicalDecimalString(parseDecimalOrThrow(item.value)),
      computedAt: item.sample.computedAt,
    })),
  })).slice(0, 24)}`
  return {
    ...base,
    baselineVersion,
    status: 'AVAILABLE',
    reason: null,
    value,
  }
}

/** Baseline computation and audit service over persisted metric history. */
export class BaselineService {
  constructor(private readonly deps: BaselineServiceDeps) {}

  /**
   * Calculate, version, and audit a baseline for one metric series.
   * @param request - metric series identity and current window.
   * @returns the deterministic baseline result, also recorded as an audit record.
   */
  async calculate(request: CalculateBaselineRequest): Promise<BaselineResult> {
    const persistence = this.deps.getPersistence()
    if (persistence === null) {
      throw new HarnessError('Risk-monitor persistence is not available', 'PERSISTENCE_ERROR')
    }
    const config = await this.deps.loadConfig()
    const calculatedAt = this.deps.clock.now()
    const requestId = request.requestId ?? `baseline:${request.metricKey}:${calculatedAt}`
    return persistence.runWriteTransaction((tx) => {
      const result = this.evaluateInTransaction(tx, config, request, calculatedAt)
      tx.insertAuditRecord(buildAuditRecord({
        auditId: `baseline-audit-${sha256Hex(canonicalizeJson({
          metricKey: result.metricKey,
          subjectType: result.subjectType,
          subjectId: result.subjectId,
          dimensions: result.dimensions,
          currentWindow: result.currentWindow,
          calculatedAt,
        })).slice(0, 16)}`,
        actorType: 'SYSTEM',
        actorId: 'baseline-service',
        action: BASELINE_CALCULATED_ACTION,
        objectRefs: [{ type: 'metric_series', id: `${result.subjectType}:${result.subjectId}:${result.metricKey}` }],
        paramsHash: sha256Hex(canonicalizeJson({
          metricKey: request.metricKey,
          metricProfileId: request.metricProfileId ?? null,
          subjectType: request.subjectType,
          subjectId: request.subjectId,
          dimensions: request.dimensions ?? {},
          currentWindow: request.currentWindow,
        })),
        resultStatus: result.status === 'AVAILABLE' ? 'SUCCESS' : 'UNKNOWN',
        at: calculatedAt,
        traceId: request.traceId ?? requestId,
        requestId,
        configSnapshotId: this.deps.getConfigSnapshotId?.() ?? null,
        beforeState: null,
        afterState: { ...result },
      }))
      return result
    })
  }

  /**
   * Evaluate a baseline inside an existing write transaction without writing an audit record.
   * @param tx - write transaction used to read historical metrics and subject risk cycles.
   * @param config - validated business configuration.
   * @param request - metric series identity and current window.
   * @param calculatedAt - calculation timestamp recorded on the result.
   * @returns the deterministic baseline result.
   */
  evaluateInTransaction(
    tx: PersistenceWriteTransaction,
    config: BusinessConfig,
    request: CalculateBaselineRequest,
    calculatedAt: string,
  ): BaselineResult {
    const { definition, baseline } = resolveBaselineDefinition(config, request)
    if (baseline.type !== 'HISTORICAL_MEAN') {
      throw new HarnessError(`Baseline type ${baseline.type} is not supported by the historical-mean baseline service`, 'VALIDATION_ERROR')
    }
    const dimensions = request.dimensions ?? {}
    const riskCycles = tx.listRiskCyclesForSubject(request.subjectType, request.subjectId)
    const selection = selectBaselineHistory({ config: baseline, currentWindow: request.currentWindow, riskCycles })
    const samples = tx.listMetricsInWindowRange(
      request.metricKey,
      request.subjectType,
      request.subjectId,
      selection.historyWindow,
      dimensions,
    )
    return evaluateBaseline({
      definition,
      config: baseline,
      subjectType: request.subjectType,
      subjectId: request.subjectId,
      dimensions,
      currentWindow: request.currentWindow,
      samples,
      riskCycles,
      calculatedAt,
    })
  }
}

/**
 * Resolve the metric definition and its baseline configuration from business config.
 * @param config - validated business configuration.
 * @param request - metric profile and metric key to resolve.
 * @returns the resolved definition and its baseline configuration.
 */
export function resolveBaselineDefinition(
  config: BusinessConfig,
  request: Pick<CalculateBaselineRequest, 'metricProfileId' | 'metricKey'>,
): { definition: MetricDefinitionConfig; baseline: MetricBaselineConfig } {
  const profiles = request.metricProfileId === undefined
    ? config.metricProfiles
    : config.metricProfiles.filter(profile => profile.metricProfileId === request.metricProfileId)
  if (profiles.length === 0) {
    throw new HarnessError(`Metric profile not found: ${request.metricProfileId ?? request.metricKey}`, 'NOT_FOUND')
  }
  for (const profile of profiles) {
    const definition = profile.metrics.find(metric => metric.metricKey === request.metricKey)
    if (definition === undefined) continue
    const baseline = definition.baseline ?? null
    if (baseline === null) {
      throw new HarnessError(`Metric ${request.metricKey} has no baseline configured`, 'VALIDATION_ERROR')
    }
    return { definition, baseline }
  }
  throw new HarnessError(`Metric not found: ${request.metricKey}`, 'NOT_FOUND')
}

function decimalText(value: Metric['value']): string | null {
  if (value === null || value === undefined) return null
  const text = typeof value === 'number' ? (Number.isFinite(value) ? String(value) : null) : value
  if (text === null) return null
  const parsed = parseDecimal(text)
  return parsed === null ? null : canonicalDecimalString(parsed)
}

function parseDecimalOrThrow(text: string): DecimalValue {
  const parsed = parseDecimal(text)
  if (parsed === null) throw new HarnessError(`Baseline sample value is not a decimal: ${text}`, 'INTERNAL_ERROR')
  return parsed
}

function windowsOverlap(window: Window, cycle: RiskCycle): boolean {
  return Date.parse(window.start) < Date.parse(cycle.windowEnd) && Date.parse(window.end) > Date.parse(cycle.windowStart)
}

function compareSampleOrder(left: Metric, right: Metric): number {
  const leftMs = Date.parse(left.computedAt)
  const rightMs = Date.parse(right.computedAt)
  if (leftMs !== rightMs) return leftMs - rightMs
  const leftStart = Date.parse(left.window.start)
  const rightStart = Date.parse(right.window.start)
  if (leftStart !== rightStart) return leftStart - rightStart
  return left.metricId < right.metricId ? -1 : left.metricId > right.metricId ? 1 : 0
}

function earliestInstant(values: readonly string[]): string | null {
  if (values.length === 0) return null
  return values.reduce((earliest, value) => Date.parse(value) < Date.parse(earliest) ? value : earliest)
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}
