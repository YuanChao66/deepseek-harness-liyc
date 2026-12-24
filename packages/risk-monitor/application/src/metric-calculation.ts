/**
 * Deterministic metric computation from standardized events. A metric is
 * computed over the half-open window `[start, end)` in UTC; values are exact
 * decimal results formatted to the definition precision, missing inputs are
 * reported as `null` rather than zero, invalid arithmetic (division by zero,
 * currency mismatch) is reported as `INVALID`, and derived metrics evaluate a
 * controlled arithmetic formula over declared input metrics only.
 */
import { createHash } from 'node:crypto'
import {
  CONTRACT_SCHEMA_VERSION,
  addDecimal,
  canonicalizeJson,
  compareDecimal,
  computeIdempotencyKeyHash,
  divideDecimal,
  evaluateMetricFormula,
  formatDecimal,
  parseDecimal,
  parseMetricEventInputRef,
  parseMetricFormula,
  type DataQuality,
  type DecimalValue,
  type LateDataConfig,
  type Metric,
  type MetricDefinitionConfig,
  type RiskMonitorEvent,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { assessLateData, createDataQuality, isWithinWindow, numberToDecimalString, parseDurationMs } from './events.ts'

/** Status ordering used to combine data-quality records from metric inputs. */
const QUALITY_SEVERITY: Readonly<Record<DataQuality['status'], number>> = {
  NORMAL: 0,
  STALE: 1,
  PARTIAL: 2,
  ERROR: 3,
  INVALID: 4,
}

/** A single issue found while resolving a metric-key selection. */
export interface MetricSelectionIssue {
  /** Stable issue code. */
  readonly code: 'METRIC_NOT_FOUND' | 'METRIC_DEPRECATED'
  /** Human-readable issue message. */
  readonly message: string
}

/** Result of resolving a metric-key selection to a dependency-ordered closure. */
export type MetricSelectionResult =
  | { readonly ok: true; readonly definitions: readonly MetricDefinitionConfig[] }
  | { readonly ok: false; readonly issues: readonly MetricSelectionIssue[] }

/**
 * Resolve requested metric keys to a dependency-ordered closure. Derived
 * metrics expand their declared input metrics recursively; dependencies come
 * before dependents. Unknown and deprecated definitions are rejected.
 * @param definitions - every metric definition available in the active configuration.
 * @param metricKeys - requested metric keys in output order.
 * @returns selected definitions in dependency order, or selection issues.
 */
export function resolveMetricSelection(
  definitions: readonly MetricDefinitionConfig[],
  metricKeys: readonly string[],
): MetricSelectionResult {
  const byKey = new Map(definitions.map(definition => [definition.metricKey, definition]))
  const issues: MetricSelectionIssue[] = []
  const ordered: MetricDefinitionConfig[] = []
  const visited = new Set<string>()
  const visiting = new Set<string>()
  const visit = (key: string): void => {
    const definition = byKey.get(key)
    if (definition === undefined) {
      issues.push({ code: 'METRIC_NOT_FOUND', message: `Metric definition not found: ${key}` })
      return
    }
    if (definition.status !== 'ACTIVE') {
      issues.push({ code: 'METRIC_DEPRECATED', message: `Metric definition is deprecated: ${key}` })
      return
    }
    if (visited.has(key)) return
    if (visiting.has(key)) return
    visiting.add(key)
    if (definition.type === 'DERIVED') {
      for (const input of definition.inputRefs) visit(input)
    }
    visiting.delete(key)
    visited.add(key)
    ordered.push(definition)
  }
  for (const key of metricKeys) visit(key)
  if (issues.length > 0) return { ok: false, issues }
  return { ok: true, definitions: ordered }
}

/** One late event excluded from a metric calculation. */
export interface DroppedLateEvent {
  /** Excluded event identifier. */
  readonly eventId: string
  /** Source that produced the event. */
  readonly sourceId: string
  /** Event time as recorded on the event. */
  readonly eventTime: string
  /** Ingestion time as recorded on the event. */
  readonly ingestedAt: string
  /** Ingestion lateness in milliseconds. */
  readonly latenessMs: number
  /** Configured threshold in milliseconds. */
  readonly thresholdMs: number
}

/** Input to one deterministic metric calculation pass. */
export interface MetricCalculationInput {
  /** Selected definitions in dependency order (see resolveMetricSelection). */
  readonly definitions: readonly MetricDefinitionConfig[]
  /** Half-open UTC calculation window. */
  readonly window: Window
  /** Closed metric dimensions. */
  readonly dimensions: Readonly<Record<string, string>>
  /** Input references used in the calculation idempotency key. */
  readonly inputRefs: readonly string[]
  /** Standardized events considered for this calculation. */
  readonly events: readonly RiskMonitorEvent[]
  /** Late-data configuration, or null when late-data handling is not configured. */
  readonly lateData: LateDataConfig | null
  /** IANA business timezone used to normalize window bounds. */
  readonly timezone: string
  /** UTC computation timestamp. */
  readonly computedAt: string
  /** Metric subject type. */
  readonly subjectType: string
  /** Metric subject identifier. */
  readonly subjectId: string
  /** Active configuration snapshot identifier. */
  readonly configSnapshotId?: string
}

/** Output of one deterministic metric calculation pass. */
export interface MetricCalculationOutput {
  /** Computed metrics in the requested dependency order. */
  readonly metrics: readonly Metric[]
  /** Non-fatal calculation warnings. */
  readonly warnings: readonly string[]
  /** Late events excluded because their lateness exceeded the threshold. */
  readonly lateEventsDropped: readonly DroppedLateEvent[]
  /** Event identifiers that were late within the threshold and included in the calculation. */
  readonly lateEventsRecalculated: readonly string[]
}

interface ResolvedInputRef {
  readonly eventType: RiskMonitorEvent['eventType']
  readonly field?: string
  readonly metricKey?: string
}

interface ValueAggregate {
  readonly values: DecimalValue[]
  readonly kinds: Set<'NUMBER' | 'DECIMAL_STRING'>
  readonly sampleCount: number
  readonly matching: number
  readonly missingFields: string[]
  readonly currencies: Set<string>
  readonly contributingEvents: RiskMonitorEvent[]
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function payloadRecord(event: RiskMonitorEvent): Record<string, unknown> {
  return { ...event.payload }
}

function resolveInputRefs(definition: MetricDefinitionConfig): ResolvedInputRef[] {
  if (definition.inputRefs.length === 0) {
    return [{ eventType: 'SYSTEM_METRIC', field: 'value', metricKey: definition.metricKey }]
  }
  return definition.inputRefs.map((ref) => {
    const parsed = parseMetricEventInputRef(ref)
    if (!parsed.ok) throw new Error(`Unreachable: validated input reference ${ref} did not parse`)
    return parsed.value
  })
}

function matchesRef(event: RiskMonitorEvent, ref: ResolvedInputRef): boolean {
  if (event.eventType !== ref.eventType) return false
  if (ref.metricKey !== undefined) {
    const payload = payloadRecord(event)
    return payload['metricKey'] === ref.metricKey
  }
  return true
}

function extractFieldValue(event: RiskMonitorEvent, field: string): { readonly kind: 'NUMBER' | 'DECIMAL_STRING' | 'MISSING' | 'INVALID'; readonly value: DecimalValue | null } {
  const payload = payloadRecord(event)
  const raw = payload[field]
  if (raw === undefined || raw === null) return { kind: 'MISSING', value: null }
  if (typeof raw !== 'number' && typeof raw !== 'string') return { kind: 'INVALID', value: null }
  const decimalText = numberToDecimalString(raw)
  const parsed = decimalText === null ? null : parseDecimal(decimalText)
  if (parsed === null) return { kind: 'INVALID', value: null }
  return { kind: typeof raw === 'number' ? 'NUMBER' : 'DECIMAL_STRING', value: parsed }
}

function collectValueAggregate(events: readonly RiskMonitorEvent[], refs: readonly ResolvedInputRef[]): ValueAggregate {
  const values: DecimalValue[] = []
  const kinds = new Set<'NUMBER' | 'DECIMAL_STRING'>()
  const missingFields: string[] = []
  const currencies = new Set<string>()
  const contributingEvents: RiskMonitorEvent[] = []
  let matching = 0
  for (const ref of refs) {
    for (const event of events) {
      if (!matchesRef(event, ref)) continue
      matching += 1
      contributingEvents.push(event)
      const payload = payloadRecord(event)
      const currency = payload['currency']
      if (typeof currency === 'string') currencies.add(currency)
      const field = ref.field ?? 'value'
      const extracted = extractFieldValue(event, field)
      if (extracted.kind === 'MISSING' || extracted.kind === 'INVALID') {
        if (!missingFields.includes(field)) missingFields.push(field)
        continue
      }
      if (extracted.value !== null) values.push(extracted.value)
      kinds.add(extracted.kind)
    }
  }
  return { values, kinds, sampleCount: values.length, matching, missingFields, currencies, contributingEvents }
}

function countMatching(
  events: readonly RiskMonitorEvent[],
  refs: readonly ResolvedInputRef[],
): { readonly count: number; readonly events: RiskMonitorEvent[] } {
  const matched: RiskMonitorEvent[] = []
  for (const ref of refs) {
    for (const event of events) {
      if (matchesRef(event, ref)) matched.push(event)
    }
  }
  return { count: matched.length, events: matched }
}

function decimalFromInteger(value: number): DecimalValue {
  return { coefficient: BigInt(value), scale: 0 }
}

function percentile(values: readonly DecimalValue[], percentileRank: number): DecimalValue {
  const sorted = [...values].sort(compareDecimal)
  const rank = Math.max(1, Math.ceil((percentileRank / 100) * sorted.length))
  const selected = sorted[rank - 1]
  if (selected === undefined) throw new Error('Unreachable: percentile selection on non-empty values')
  return selected
}

function sumDecimal(values: readonly DecimalValue[]): DecimalValue {
  let total: DecimalValue = { coefficient: 0n, scale: 0 }
  for (const value of values) total = addDecimal(total, value)
  return total
}

function maxDecimal(values: readonly DecimalValue[]): DecimalValue {
  return values.reduce((best, value) => (compareDecimal(value, best) > 0 ? value : best))
}

function minDecimal(values: readonly DecimalValue[]): DecimalValue {
  return values.reduce((best, value) => (compareDecimal(value, best) < 0 ? value : best))
}

function formatMetricValue(
  decimal: DecimalValue,
  kind: 'NUMBER' | 'DECIMAL_STRING',
  precision: number,
  valueFormat: MetricDefinitionConfig['valueFormat'],
): number | string {
  const format = valueFormat ?? kind
  const formatted = formatDecimal(decimal, precision)
  if (format === 'DECIMAL_STRING') return formatted
  const numeric = Number(formatted)
  return Number.isFinite(numeric) ? numeric : formatted
}

function worstQualityStatus(current: DataQuality['status'], next: DataQuality['status']): DataQuality['status'] {
  return QUALITY_SEVERITY[next] > QUALITY_SEVERITY[current] ? next : current
}

function combineEventQuality(events: readonly RiskMonitorEvent[]): DataQuality['status'] {
  let status: DataQuality['status'] = 'NORMAL'
  for (const event of events) status = worstQualityStatus(status, event.quality.status)
  return status
}

function combineFreshness(events: readonly RiskMonitorEvent[], computedAt: string): DataQuality['freshness'] {
  let latest: string | null = null
  for (const event of events) {
    if (latest === null || Date.parse(event.ingestedAt) > Date.parse(latest)) latest = event.ingestedAt
  }
  if (latest === null) return null
  const computedMs = Date.parse(computedAt)
  const latestMs = Date.parse(latest)
  if (Number.isNaN(computedMs) || Number.isNaN(latestMs)) return null
  return { latestSourceAt: latest, maxAgeMs: Math.max(0, computedMs - latestMs) }
}

function sourceVersionsFromEvents(events: readonly RiskMonitorEvent[]): Record<string, string> {
  const latestBySource = new Map<string, RiskMonitorEvent>()
  for (const event of events) {
    const existing = latestBySource.get(event.sourceId)
    if (existing === undefined) {
      latestBySource.set(event.sourceId, event)
      continue
    }
    const existingMs = Date.parse(existing.ingestedAt)
    const candidateMs = Date.parse(event.ingestedAt)
    if (candidateMs > existingMs || (candidateMs === existingMs && event.eventId > existing.eventId)) {
      latestBySource.set(event.sourceId, event)
    }
  }
  const versions: Record<string, string> = {}
  for (const [sourceId, event] of latestBySource) {
    versions[sourceId] = `${event.sourceVersion ?? 'unversioned'}:${event.payloadHash}`
  }
  return versions
}

function combineDerivedQuality(
  inputs: readonly Metric[],
  status: DataQuality['status'],
  completeness: number | null,
  missingFields: readonly string[],
  reasons: readonly string[],
  computedAt: string,
): DataQuality {
  let latestSourceAt: string | null = null
  let maxAgeMs: number | null = null
  for (const input of inputs) {
    const freshness = input.dataQuality.freshness
    if (freshness === null || freshness === undefined) continue
    if (latestSourceAt === null || Date.parse(freshness.latestSourceAt) < Date.parse(latestSourceAt)) {
      latestSourceAt = freshness.latestSourceAt
    }
    maxAgeMs = maxAgeMs === null ? freshness.maxAgeMs : Math.max(maxAgeMs, freshness.maxAgeMs)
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

function minCompleteness(inputs: readonly Metric[]): number | null {
  let minimum: number | null = null
  for (const input of inputs) {
    const value = input.dataQuality.completeness
    if (value === null || value === undefined) return null
    minimum = minimum === null ? value : Math.min(minimum, value)
  }
  return minimum
}

function checkValidRange(definition: MetricDefinitionConfig, decimal: DecimalValue): string | null {
  const range = definition.validRange
  if (range === null || range === undefined) return null
  const check = (bound: number | string | undefined): DecimalValue | null => {
    if (bound === undefined) return null
    const text = numberToDecimalString(bound)
    return text === null ? null : parseDecimal(text)
  }
  const minimum = check(range.min)
  const maximum = check(range.max)
  if (minimum !== null && compareDecimal(decimal, minimum) < 0) return `value ${formatDecimal(decimal, definition.precision)} is below validRange.min`
  if (maximum !== null && compareDecimal(decimal, maximum) > 0) return `value ${formatDecimal(decimal, definition.precision)} is above validRange.max`
  return null
}

/**
 * Compute metrics from standardized events for one half-open UTC window.
 * @param input - definitions, window, events, late-data configuration, and identity fields.
 * @returns computed metrics, warnings, and dropped late events.
 */
export function calculateMetrics(input: MetricCalculationInput): MetricCalculationOutput {
  const window: Window = input.window
  const warnings: string[] = []
  const dropped: DroppedLateEvent[] = []
  const lateIncluded: string[] = []
  const thresholdMs = input.lateData === null ? null : parseDurationMs(input.lateData.threshold)
  const accepted: RiskMonitorEvent[] = []
  for (const event of input.events) {
    if (!isWithinWindow(event.eventTime, window)) continue
    if (event.status !== 'ACCEPTED') continue
    if (thresholdMs !== null) {
      const assessment = assessLateData({ eventTime: event.eventTime, ingestedAt: event.ingestedAt, thresholdMs })
      if (assessment.decision === 'DROP') {
        dropped.push({
          eventId: event.eventId,
          sourceId: event.sourceId,
          eventTime: event.eventTime,
          ingestedAt: event.ingestedAt,
          latenessMs: assessment.latenessMs,
          thresholdMs,
        })
        warnings.push(`Late event ${event.eventId} exceeded the late-data threshold and was excluded from metric calculation`)
        continue
      }
      if (assessment.decision === 'RECALCULATE') lateIncluded.push(event.eventId)
    }
    accepted.push(event)
  }
  const computedAtMs = Date.parse(input.computedAt)
  if (Number.isNaN(computedAtMs)) throw new Error(`Unreachable: computedAt ${input.computedAt} is not a valid timestamp`)
  const computedMetrics = new Map<string, Metric>()
  const metrics: Metric[] = []
  for (const definition of input.definitions) {
    const metric = computeOneMetric(definition, input, accepted, computedMetrics, warnings)
    computedMetrics.set(definition.metricKey, metric)
    metrics.push(metric)
  }
  return { metrics, warnings, lateEventsDropped: dropped, lateEventsRecalculated: lateIncluded }
}

function computeOneMetric(
  definition: MetricDefinitionConfig,
  input: MetricCalculationInput,
  accepted: readonly RiskMonitorEvent[],
  computed: ReadonlyMap<string, Metric>,
  warnings: string[],
): Metric {
  const calculationId = computeIdempotencyKeyHash('metric_calculation', {
    metricDefinitionVersion: `${definition.metricKey}@${definition.version}`,
    inputRefs: [...input.inputRefs],
    window: input.window,
    dimensions: { ...input.dimensions },
  })
  if (definition.type === 'DERIVED') {
    return computeDerivedMetric(definition, input, computed, calculationId, warnings)
  }
  return computeEventMetric(definition, input, accepted, calculationId, warnings)
}

function buildMetric(
  definition: MetricDefinitionConfig,
  input: MetricCalculationInput,
  calculationId: string,
  calculationVersion: string,
  value: number | string | null,
  sampleCount: number,
  dataQuality: DataQuality,
  sourceVersions: Record<string, string>,
): Metric {
  const metricId = sha256Hex(canonicalizeJson({
    metricKey: definition.metricKey,
    metricVersion: definition.version,
    subjectType: input.subjectType,
    subjectId: input.subjectId,
    window: input.window,
    dimensions: { ...input.dimensions },
    calculationVersion,
  }))
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    metricId,
    metricKey: definition.metricKey,
    metricVersion: definition.version,
    subjectType: input.subjectType,
    subjectId: input.subjectId,
    window: input.window,
    value,
    unit: definition.unit,
    precision: definition.precision,
    aggregation: definition.aggregation,
    sampleCount,
    dimensions: { ...input.dimensions },
    calculationId,
    calculationVersion,
    dataQuality,
    computedAt: input.computedAt,
    sourceVersions,
    createdAt: input.computedAt,
    updatedAt: input.computedAt,
    piiLevel: 'NONE',
    auditRef: calculationId,
    ...(input.configSnapshotId !== undefined ? { configSnapshotId: input.configSnapshotId } : {}),
  }
}

function computeEventMetric(
  definition: MetricDefinitionConfig,
  input: MetricCalculationInput,
  accepted: readonly RiskMonitorEvent[],
  calculationId: string,
  warnings: string[],
): Metric {
  const refs = resolveInputRefs(definition)
  const reasons: string[] = []
  const missingFields: string[] = []
  let status: DataQuality['status'] = 'NORMAL'
  let completeness: number | null = null
  let sampleCount = 0
  let value: number | string | null = null
  let contributing: RiskMonitorEvent[] = []
  let decimal: DecimalValue | null = null
  let valueKind: 'NUMBER' | 'DECIMAL_STRING' = 'NUMBER'
  const aggregation = definition.aggregation
  if (aggregation === 'COUNT' || aggregation === 'RATE') {
    const counted = countMatching(accepted, refs)
    contributing = counted.events
    sampleCount = counted.count
    status = combineEventQuality(contributing)
    if (counted.count === 0) {
      status = worstQualityStatus(status, 'PARTIAL')
      reasons.push('NO_MATCHING_EVENTS')
      warnings.push(`Metric ${definition.metricKey} has no matching events in window ${input.window.start}/${input.window.end}; value is null`)
    } else if (aggregation === 'COUNT') {
      decimal = decimalFromInteger(counted.count)
      completeness = 1
    } else {
      const windowMs = Date.parse(input.window.end) - Date.parse(input.window.start)
      if (!Number.isFinite(windowMs) || windowMs <= 0) {
        status = worstQualityStatus(status, 'INVALID')
        reasons.push('INVALID_WINDOW')
      } else {
        decimal = divideDecimal(
          decimalFromInteger(counted.count),
          { coefficient: BigInt(Math.round(windowMs)), scale: 3 },
          definition.precision + 6,
        )
        completeness = 1
      }
    }
  } else if (aggregation === 'RATIO') {
    const numerator = countMatching(accepted, refs.slice(0, 1))
    const denominator = countMatching(accepted, refs.slice(1, 2))
    contributing = [...numerator.events, ...denominator.events]
    sampleCount = denominator.count
    status = combineEventQuality(contributing)
    if (numerator.count === 0 && denominator.count === 0) {
      status = worstQualityStatus(status, 'PARTIAL')
      reasons.push('NO_MATCHING_EVENTS')
      warnings.push(`Metric ${definition.metricKey} has no matching events in window ${input.window.start}/${input.window.end}; value is null`)
    } else if (denominator.count === 0) {
      status = worstQualityStatus(status, 'INVALID')
      reasons.push('DIVISION_BY_ZERO')
      warnings.push(`Metric ${definition.metricKey} denominator has no events in window ${input.window.start}/${input.window.end}; value is null (INVALID)`)
    } else {
      const quotient = divideDecimal(decimalFromInteger(numerator.count), decimalFromInteger(denominator.count), definition.precision + 6)
      if (quotient === null) {
        status = worstQualityStatus(status, 'INVALID')
        reasons.push('DIVISION_BY_ZERO')
      } else {
        decimal = quotient
        completeness = 1
      }
    }
  } else {
    const aggregate = collectValueAggregate(accepted, refs)
    contributing = aggregate.contributingEvents
    sampleCount = aggregate.sampleCount
    missingFields.push(...aggregate.missingFields)
    status = combineEventQuality(contributing)
    if (aggregate.currencies.size > 1) {
      status = worstQualityStatus(status, 'INVALID')
      reasons.push('CURRENCY_MISMATCH')
      warnings.push(`Metric ${definition.metricKey} mixes currencies ${[...aggregate.currencies].sort().join(', ')}; value is null (INVALID)`)
    } else if (aggregate.values.length === 0) {
      status = worstQualityStatus(status, 'PARTIAL')
      reasons.push(aggregate.matching === 0 ? 'NO_MATCHING_EVENTS' : 'MISSING_FIELD_VALUE')
      warnings.push(`Metric ${definition.metricKey} has no usable values in window ${input.window.start}/${input.window.end}; value is null`)
    } else {
      if (aggregate.missingFields.length > 0) {
        status = worstQualityStatus(status, 'PARTIAL')
        reasons.push('PARTIAL_FIELD_MISSING')
      }
      completeness = aggregate.matching > 0 ? aggregate.sampleCount / aggregate.matching : null
      const values = aggregate.values
      switch (aggregation) {
        case 'SUM':
          decimal = sumDecimal(values)
          break
        case 'AVG': {
          const total = sumDecimal(values)
          decimal = divideDecimal(total, decimalFromInteger(values.length), definition.precision + 6)
          break
        }
        case 'MAX':
          decimal = maxDecimal(values)
          break
        case 'MIN':
          decimal = minDecimal(values)
          break
        case 'P50':
          decimal = percentile(values, 50)
          break
        case 'P90':
          decimal = percentile(values, 90)
          break
        case 'P95':
          decimal = percentile(values, 95)
          break
        case 'P99':
          decimal = percentile(values, 99)
          break
        default:
          throw new Error(`Unreachable: unhandled aggregation ${String(aggregation)}`)
      }
      valueKind = aggregate.kinds.size === 1 && aggregate.kinds.has('NUMBER') ? 'NUMBER' : 'DECIMAL_STRING'
      if (decimal === null) {
        status = worstQualityStatus(status, 'INVALID')
        reasons.push('DIVISION_BY_ZERO')
      }
    }
  }
  if (decimal !== null) {
    value = formatMetricValue(decimal, valueKind, definition.precision, definition.valueFormat)
    const rangeIssue = checkValidRange(definition, decimal)
    if (rangeIssue !== null) {
      warnings.push(`Metric ${definition.metricKey} ${rangeIssue}`)
      if (!reasons.includes('VALUE_OUT_OF_RANGE')) reasons.push('VALUE_OUT_OF_RANGE')
    }
  }
  const calculationVersion = sha256Hex(canonicalizeJson({
    calculationId,
    inputs: contributing
      .map(event => ({ eventId: event.eventId, ingestedAt: event.ingestedAt, payloadHash: event.payloadHash }))
      .sort((left, right) => (left.eventId < right.eventId ? -1 : left.eventId > right.eventId ? 1 : 0)),
  }))
  const sourceVersions = sourceVersionsFromEvents(contributing)
  const dataQuality = createDataQuality({
    status,
    completeness,
    freshness: combineFreshness(contributing, input.computedAt),
    missingFields,
    reasons,
    sampledAt: input.computedAt,
  })
  return buildMetric(definition, input, calculationId, calculationVersion, value, sampleCount, dataQuality, sourceVersions)
}

function computeDerivedMetric(
  definition: MetricDefinitionConfig,
  input: MetricCalculationInput,
  computed: ReadonlyMap<string, Metric>,
  calculationId: string,
  warnings: string[],
): Metric {
  const parsedFormula = parseMetricFormula(definition.formulaRef ?? '')
  if (!parsedFormula.ok) throw new Error(`Unreachable: validated formula for ${definition.metricKey} did not parse`)
  const formula = parsedFormula.node
  const inputs: Metric[] = []
  const values = new Map<string, string | null>()
  const reasons: string[] = []
  const missingFields: string[] = []
  for (const key of parsedFormula.references) {
    const metric = computed.get(key)
    if (metric === undefined) throw new Error(`Unreachable: dependency ${key} was not computed before ${definition.metricKey}`)
    inputs.push(metric)
    const value = metric.value
    values.set(key, value === null || value === undefined ? null : typeof value === 'number' ? numberToDecimalString(value) : value)
  }
  let status: DataQuality['status'] = 'NORMAL'
  for (const metric of inputs) status = worstQualityStatus(status, metric.dataQuality.status)
  let decimal: DecimalValue | null = null
  let valueKind: 'NUMBER' | 'DECIMAL_STRING' = 'NUMBER'
  const evaluation = evaluateMetricFormula(formula, values, definition.precision)
  if (evaluation.status === 'MISSING') {
    status = worstQualityStatus(status, 'PARTIAL')
    reasons.push('MISSING_INPUT_METRIC')
    for (const key of evaluation.missing) {
      if (!missingFields.includes(key)) missingFields.push(key)
    }
    warnings.push(`Derived metric ${definition.metricKey} has missing input metrics: ${evaluation.missing.join(', ')}; value is null`)
  } else if (evaluation.status === 'DIVISION_BY_ZERO') {
    status = worstQualityStatus(status, 'INVALID')
    reasons.push('DIVISION_BY_ZERO')
    warnings.push(`Derived metric ${definition.metricKey} divided by zero; value is null (INVALID)`)
  } else {
    decimal = parseDecimal(evaluation.value)
    if (decimal === null) throw new Error(`Unreachable: evaluated formula value ${evaluation.value} did not parse`)
    const anyString = inputs.some(metric => typeof metric.value === 'string')
    valueKind = anyString ? 'DECIMAL_STRING' : 'NUMBER'
  }
  for (const metric of inputs) {
    for (const field of metric.dataQuality.missingFields) {
      if (!missingFields.includes(field)) missingFields.push(field)
    }
    for (const reason of metric.dataQuality.reasons) {
      if (!reasons.includes(reason)) reasons.push(reason)
    }
  }
  let value: number | string | null = null
  if (decimal !== null) {
    value = formatMetricValue(decimal, valueKind, definition.precision, definition.valueFormat)
    const rangeIssue = checkValidRange(definition, decimal)
    if (rangeIssue !== null) {
      warnings.push(`Metric ${definition.metricKey} ${rangeIssue}`)
      if (!reasons.includes('VALUE_OUT_OF_RANGE')) reasons.push('VALUE_OUT_OF_RANGE')
    }
  }
  const sampleCount = inputs.length === 0 ? 0 : Math.min(...inputs.map(metric => metric.sampleCount))
  const dataQuality = combineDerivedQuality(inputs, status, minCompleteness(inputs), missingFields, reasons, input.computedAt)
  const sourceVersions: Record<string, string> = {}
  for (const metric of inputs) sourceVersions[`metric:${metric.metricKey}`] = metric.calculationVersion
  const lineage = inputs
    .map(metric => ({ metricKey: metric.metricKey, calculationVersion: metric.calculationVersion }))
    .sort((left, right) => (left.metricKey < right.metricKey ? -1 : left.metricKey > right.metricKey ? 1 : 0))
  const calculationVersion = sha256Hex(canonicalizeJson({
    calculationId,
    inputs: lineage,
  }))
  return buildMetric(definition, input, calculationId, calculationVersion, value, sampleCount, dataQuality, sourceVersions)
}
