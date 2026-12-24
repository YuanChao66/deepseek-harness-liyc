import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  canonicalizeJson,
  evaluateRiskRulesInputSchema,
  evaluateRuleAst,
  evaluateRuleOutcomes,
  ruleAstMetricReferences,
  ruleConfigSchema,
  validateRuleSet,
  windowSchema,
  type DataQuality,
  type DataQualityStatus,
  type EntityScope,
  type EvaluateRiskRulesInput,
  type Metric,
  type MetricObservation,
  type OperationFlowViolation,
  type RequestStage,
  type RiskMonitorEvent,
  type RuleAst,
  type RuleConfig,
  type RuleEvaluationContext,
  type RuleMetricDefinitionView,
  type RuleValidationIssue,
  type SequenceOrder,
  type TriValue,
  type Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { createDataQuality, parseDurationMs } from './events.ts'

/** Structured failure raised by rule-set parsing or evaluation. */
export class RuleEngineError extends HarnessError {
  /** Structured issues that caused the failure. */
  readonly issues: readonly RuleValidationIssue[]

  /**
   * Create a rule-engine failure.
   * @param message - human-readable failure message.
   * @param code - structured failure code.
   * @param issues - validation issues that caused the failure.
   * @param options - optional error options.
   */
  constructor(
    message: string,
    code: 'RISK_MONITOR_RULE_INVALID' | 'RISK_MONITOR_RULE_REQUEST_INVALID',
    issues: readonly RuleValidationIssue[],
    options?: ErrorOptions,
  ) {
    super(message, code, options)
    this.issues = issues
  }
}

/** One business-operation record evaluated by operation rule nodes. */
export interface RuleOperationRecord {
  /** Registered operation identifier. */
  readonly operation: string
  /** Subject that performed the operation. */
  readonly subjectId: string
  /** Optional account identifier used by `ACCOUNT` grouping. */
  readonly accountId?: string | undefined
  /** Optional device identifier used by `DEVICE` grouping. */
  readonly deviceId?: string | undefined
  /** UTC ISO timestamp of the operation. */
  readonly occurredAt: string
}

/** Options for parsing and validating a rule set. */
export interface RuleSetParseOptions {
  /** Metric definitions that rule references must resolve against. */
  readonly metricDefinitions: readonly RuleMetricDefinitionView[]
  /** Registered operation identifiers; defaults to an empty registry. */
  readonly registeredOperations?: readonly string[]
}

/** Result of parsing a rule set from untrusted input. */
export type RuleSetParseResult =
  | { readonly ok: true; readonly rules: readonly RuleConfig[] }
  | { readonly ok: false; readonly issues: readonly RuleValidationIssue[] }

/** Agent-facing request accepted by the rule evaluation entry point. */
export type RuleEvaluationRequest = EvaluateRiskRulesInput

/** Inputs for evaluating a rule set against metric results and raw events. */
export interface RuleSetEvaluationInput {
  /** Validated rules to evaluate. Disabled rules are skipped. */
  readonly rules: readonly RuleConfig[]
  /** Metric definitions used to resolve metric versions. */
  readonly metricDefinitions: readonly RuleMetricDefinitionView[]
  /** Registered operations; rules referencing any other operation fail validation. */
  readonly registeredOperations?: readonly string[]
  /** Evaluation window. */
  readonly window: Window
  /** Precomputed metric results for the evaluation and baseline windows. */
  readonly metricResults: readonly Metric[]
  /** Raw events for sequence and interval nodes. */
  readonly events?: readonly RiskMonitorEvent[]
  /** Business-operation records for operation nodes. */
  readonly operations?: readonly RuleOperationRecord[]
  /** Entity scope; a single subject is evaluated per call. */
  readonly entityScope?: EntityScope | undefined
  /** UTC ISO evaluation time recorded on data-quality results. */
  readonly computedAt: string
}

/** Per-rule evaluation result. NO_HIT and INSUFFICIENT_DATA omit score. */
export type RuleEvaluationResult =
  | {
    readonly ruleId: string
    readonly ruleVersion: string
    readonly ruleSetVersion: string
    readonly status: 'HIT'
    readonly score: number
    readonly reasons: readonly string[]
    readonly inputMetricVersions: Readonly<Record<string, string>>
    readonly dataQuality: DataQuality
  }
  | {
    readonly ruleId: string
    readonly ruleVersion: string
    readonly ruleSetVersion: string
    readonly status: 'NO_HIT' | 'INSUFFICIENT_DATA'
    readonly score?: never
    readonly reasons: readonly string[]
    readonly inputMetricVersions: Readonly<Record<string, string>>
    readonly dataQuality: DataQuality
  }

/** Result of evaluating every enabled rule in a rule set. */
export interface RuleSetEvaluationResult {
  /** Deterministic version of the evaluated rule set. */
  readonly ruleSetVersion: string
  /** Per-rule results ordered by rule ID. */
  readonly evaluations: readonly RuleEvaluationResult[]
  /** Aggregated data quality across the inputs used by the evaluation. */
  readonly dataQuality: DataQuality
  /** Metric versions referenced by the rule set, keyed by metric key. */
  readonly inputMetricVersions: Readonly<Record<string, string>>
}

const DATA_QUALITY_RANK: Readonly<Record<DataQualityStatus, number>> = {
  NORMAL: 0,
  STALE: 1,
  PARTIAL: 2,
  ERROR: 3,
  INVALID: 4,
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function formatIssuePath(path: readonly PropertyKey[]): string {
  return path.map(segment => String(segment)).join('.')
}

function compareIds(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0
}

/**
 * Compute the deterministic version of a rule set from its canonical rule
 * content. Rule order is normalized by rule ID.
 * @param rules - rules that form the set.
 * @returns lowercase SHA-256 hex digest.
 */
export function computeRuleSetVersion(rules: readonly RuleConfig[]): string {
  const canonicalRules = [...rules]
    .sort((left, right) => compareIds(left.ruleId, right.ruleId))
    .map(rule => ({
      ruleId: rule.ruleId,
      version: rule.version,
      name: rule.name,
      category: rule.category,
      entityType: rule.entityType,
      when: rule.when,
      score: rule.score,
      priority: rule.priority,
      proposalType: rule.proposalType ?? null,
      enabled: rule.enabled,
    }))
  return sha256Hex(canonicalizeJson(canonicalRules))
}

/**
 * Parse and validate untrusted rule-set input with the closed rule and AST
 * schemas, then run semantic validation.
 * @param input - untrusted rule-set value.
 * @param options - metric definitions and registered operations.
 * @returns parsed rules or structured validation issues.
 */
export function parseRuleSet(input: unknown, options: RuleSetParseOptions): RuleSetParseResult {
  if (!Array.isArray(input)) {
    return {
      ok: false,
      issues: [{ code: 'INVALID_RULE_SET', path: 'rules', message: 'Rule set must be an array' }],
    }
  }
  const rules: RuleConfig[] = []
  const issues: RuleValidationIssue[] = []
  input.forEach((rawRule, index) => {
    const parsed = ruleConfigSchema.safeParse(rawRule)
    if (!parsed.success) {
      for (const issue of parsed.error.issues) {
        issues.push({
          code: 'INVALID_RULE',
          path: `rules[${index}].${formatIssuePath(issue.path)}`,
          message: issue.message,
        })
      }
      return
    }
    rules.push(parsed.data)
  })
  if (issues.length > 0) return { ok: false, issues }
  const semanticIssues = validateRuleSet(
    rules.map(rule => ({ ruleId: rule.ruleId, when: rule.when, score: rule.score, priority: rule.priority })),
    {
      metricDefinitions: options.metricDefinitions,
      registeredOperations: options.registeredOperations ?? [],
    },
  )
  if (semanticIssues.length > 0) return { ok: false, issues: semanticIssues }
  return { ok: true, rules }
}

/**
 * Parse an agent-facing rule evaluation request. The contract has no fields
 * for rule IDs, thresholds, expressions, scores, severities, or target states;
 * unknown fields are rejected.
 * @param input - untrusted request value.
 * @returns validated evaluation request.
 * @throws RuleEngineError when the request is invalid.
 */
export function parseRuleEvaluationRequest(input: unknown): RuleEvaluationRequest {
  const parsed = evaluateRiskRulesInputSchema.safeParse(input)
  if (!parsed.success) {
    const issues = parsed.error.issues.map(issue => ({
      code: 'INVALID_RULE_REQUEST',
      path: formatIssuePath(issue.path),
      message: issue.message,
    }))
    throw new RuleEngineError('Invalid rule evaluation request', 'RISK_MONITOR_RULE_REQUEST_INVALID', issues)
  }
  return parsed.data
}

function windowStartMs(window: Window): number {
  return Date.parse(window.start)
}

function windowEndMs(window: Window): number {
  return Date.parse(window.end)
}

function sameWindow(left: Window, startMs: number, endMs: number): boolean {
  return windowStartMs(left) === startMs && windowEndMs(left) === endMs
}

function inScope(
  subjectId: string,
  subjectType: string,
  scope: EntityScope | undefined,
): boolean {
  if (scope === undefined) return true
  if (scope.subjectType !== undefined && scope.subjectType !== subjectType) return false
  if (scope.subjectIds !== undefined && !scope.subjectIds.includes(subjectId)) return false
  return true
}

function singleSubjectOrUndefined(ids: readonly string[]): string | undefined {
  const distinct = [...new Set(ids)]
  return distinct.length === 1 ? distinct[0] : undefined
}

function metricNumber(metric: Metric): number | undefined {
  if (metric.dataQuality.status !== 'NORMAL') return undefined
  const value = metric.value
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value)
    return Number.isFinite(parsed) ? parsed : undefined
  }
  return undefined
}

function nearestRank(sorted: readonly number[], percentile: number): number | undefined {
  if (sorted.length === 0) return undefined
  const rank = Math.max(1, Math.ceil((percentile / 100) * sorted.length))
  return sorted[Math.min(rank, sorted.length) - 1]
}

/**
 * Aggregate data-quality records, keeping the worst status, lowest
 * completeness, highest parse-error rate, latest freshness, and the union of
 * missing fields and reasons.
 * @param records - data-quality records from the inputs used.
 * @param computedAt - UTC ISO time recorded on the aggregate.
 * @returns aggregated data quality.
 */
export function aggregateDataQuality(records: readonly DataQuality[], computedAt: string): DataQuality {
  if (records.length === 0) return createDataQuality({ status: 'NORMAL', sampledAt: computedAt })
  let status: DataQualityStatus = 'NORMAL'
  let completeness: number | null = null
  let parseErrorRate: number | null = null
  let freshness: NonNullable<DataQuality['freshness']> | null = null
  const missingFields = new Set<string>()
  const reasons = new Set<string>()
  for (const record of records) {
    if (DATA_QUALITY_RANK[record.status] > DATA_QUALITY_RANK[status]) status = record.status
    if (record.completeness !== undefined && record.completeness !== null) {
      completeness = completeness === null ? record.completeness : Math.min(completeness, record.completeness)
    }
    if (record.parseErrorRate !== undefined && record.parseErrorRate !== null) {
      parseErrorRate = parseErrorRate === null ? record.parseErrorRate : Math.max(parseErrorRate, record.parseErrorRate)
    }
    if (record.freshness !== undefined && record.freshness !== null) {
      if (freshness === null || record.freshness.latestSourceAt > freshness.latestSourceAt) freshness = record.freshness
    }
    for (const field of record.missingFields) missingFields.add(field)
    for (const reason of record.reasons) reasons.add(reason)
  }
  return createDataQuality({
    status,
    completeness,
    freshness,
    parseErrorRate,
    missingFields: [...missingFields].sort(),
    reasons: [...reasons].sort(),
    sampledAt: computedAt,
  })
}

interface RuleEvaluationRuntime {
  readonly input: RuleSetEvaluationInput
  readonly definitionByKey: ReadonlyMap<string, RuleMetricDefinitionView>
  readonly startMs: number
  readonly endMs: number
  readonly missing: Set<string>
}

function scopedMetricResults(
  runtime: RuleEvaluationRuntime,
  metricKey: string,
  version: string | undefined,
  aggregation: string | undefined,
  startMs: number,
  endMs: number,
): Metric[] {
  const wantedVersion = version ?? runtime.definitionByKey.get(metricKey)?.version
  return runtime.input.metricResults.filter((metric) => {
    if (metric.metricKey !== metricKey) return false
    if (wantedVersion !== undefined && metric.metricVersion !== wantedVersion) return false
    if (aggregation !== undefined && metric.aggregation !== aggregation) return false
    if (!sameWindow(metric.window, startMs, endMs)) return false
    return inScope(metric.subjectId, metric.subjectType, runtime.input.entityScope)
  })
}

function pickMetric(candidates: readonly Metric[]): Metric | undefined {
  if (candidates.length === 0) return undefined
  const subject = singleSubjectOrUndefined(candidates.map(metric => metric.subjectId))
  if (subject === undefined) return undefined
  return [...candidates].sort((left, right) => compareIds(left.metricId, right.metricId))[0]
}

function observationOf(metric: Metric | undefined): MetricObservation | undefined {
  if (metric === undefined) return undefined
  return {
    value: metric.value,
    status: metric.dataQuality.status,
  }
}

function resolveMetric(
  runtime: RuleEvaluationRuntime,
  metricKey: string,
  version: string | undefined,
  startMs: number,
  endMs: number,
  missingLabel: string,
): MetricObservation | undefined {
  const metric = pickMetric(scopedMetricResults(runtime, metricKey, version, undefined, startMs, endMs))
  if (metric === undefined) {
    runtime.missing.add(missingLabel)
    return undefined
  }
  return observationOf(metric)
}

function eventsForNode(
  runtime: RuleEvaluationRuntime,
  eventTypes: readonly string[],
  startMs: number,
  endMs: number,
): { events: RiskMonitorEvent[]; invalidTimestamp: boolean } {
  const events: RiskMonitorEvent[] = []
  let invalidTimestamp = false
  for (const event of runtime.input.events ?? []) {
    if (event.status !== 'ACCEPTED') continue
    if (!eventTypes.includes(event.eventType)) continue
    if (!inScope(event.subjectId, event.subjectType, runtime.input.entityScope)) continue
    const instant = Date.parse(event.eventTime)
    if (Number.isNaN(instant)) {
      invalidTimestamp = true
      continue
    }
    if (instant < startMs || instant >= endMs) continue
    events.push(event)
  }
  return { events, invalidTimestamp }
}

function requestStageOf(event: RiskMonitorEvent): RequestStage | undefined {
  return event.eventType === 'API_ACCESS' ? event.payload.requestStage : undefined
}

function buildEvaluationContext(runtime: RuleEvaluationRuntime): RuleEvaluationContext {
  const { input, startMs, endMs } = runtime
  const getMetric = (metricKey: string, version?: string): MetricObservation | undefined =>
    resolveMetric(runtime, metricKey, version, startMs, endMs, version === undefined ? metricKey : `${metricKey}@${version}`)
  return {
    getMetric,
    getWindowAggregate: (metricKey, aggregation, window) => {
      const durationMs = parseDurationMs(window)
      const metric = pickMetric(
        scopedMetricResults(runtime, metricKey, undefined, aggregation, endMs - durationMs, endMs),
      )
      if (metric === undefined) {
        runtime.missing.add(`windowAggregate:${metricKey}:${aggregation}`)
        return undefined
      }
      return observationOf(metric)
    },
    getHistoricalMean: (metricKey, baselineWindow, minSamples) => {
      const durationMs = parseDurationMs(baselineWindow)
      const baselineStart = startMs - durationMs
      const metric = pickMetric(scopedMetricResults(runtime, metricKey, undefined, undefined, baselineStart, startMs))
      if (metric === undefined || metric.dataQuality.status !== 'NORMAL' || metric.sampleCount < minSamples) {
        runtime.missing.add(`historicalMean:${metricKey}`)
        return undefined
      }
      const value = metricNumber(metric)
      if (value === undefined) runtime.missing.add(`historicalMean:${metricKey}`)
      return value
    },
    getMovingAverage: (metricKey, window, samples, minSamples) => {
      const durationMs = parseDurationMs(window)
      const values: number[] = []
      for (let index = 1; index <= samples; index += 1) {
        const bucketEnd = startMs - (index - 1) * durationMs
        const metric = pickMetric(
          scopedMetricResults(runtime, metricKey, undefined, undefined, bucketEnd - durationMs, bucketEnd),
        )
        const value = metric === undefined ? undefined : metricNumber(metric)
        if (value !== undefined) values.push(value)
      }
      if (values.length < minSamples) {
        runtime.missing.add(`movingAverage:${metricKey}`)
        return undefined
      }
      return values.reduce((total, value) => total + value, 0) / values.length
    },
    getSequence: (spec) => {
      const durationMs = parseDurationMs(spec.window)
      const { events, invalidTimestamp } = eventsForNode(runtime, spec.events, endMs - durationMs, endMs)
      const subjects = [...new Set(events.map(event => event.subjectId))]
      if (subjects.length > 1) {
        runtime.missing.add(`sequence:${spec.events.join('+')}`)
        return undefined
      }
      if (invalidTimestamp) {
        runtime.missing.add(`sequence:${spec.events.join('+')}`)
        return undefined
      }
      if (spec.order === 'ANY_ORDER') return events.length
      const ordered = [...events].sort((left, right) => {
        const delta = Date.parse(left.eventTime) - Date.parse(right.eventTime)
        return delta !== 0 ? delta : compareIds(left.eventId, right.eventId)
      })
      let matches = 0
      let cursor = 0
      for (const event of ordered) {
        if (event.eventType === spec.events[cursor]) {
          cursor += 1
          if (cursor === spec.events.length) {
            matches += 1
            cursor = 0
          }
        }
      }
      return matches
    },
    getInterval: (spec) => {
      const durationMs = parseDurationMs(spec.window)
      const { events: matching, invalidTimestamp } = eventsForNode(runtime, [spec.eventType], endMs - durationMs, endMs)
      if (invalidTimestamp) {
        runtime.missing.add(`interval:${spec.eventType}`)
        return undefined
      }
      const events = matching.filter((event) => {
        if (spec.fromStage === undefined && spec.toStage === undefined) return true
        const stage = requestStageOf(event)
        return stage === spec.fromStage || stage === spec.toStage
      })
      const subjects = [...new Set(events.map(event => event.subjectId))]
      if (subjects.length > 1) {
        runtime.missing.add(`interval:${spec.eventType}`)
        return undefined
      }
      const intervals: number[] = []
      let previous: RiskMonitorEvent | undefined
      for (const event of events) {
        const instant = Date.parse(event.eventTime)
        if (Number.isNaN(instant)) {
          runtime.missing.add(`interval:${spec.eventType}`)
          return undefined
        }
        if (previous !== undefined) {
          const previousInstant = Date.parse(previous.eventTime)
          if (Number.isNaN(previousInstant) || instant < previousInstant) {
            runtime.missing.add(`interval:${spec.eventType}`)
            return undefined
          }
          const previousStage = requestStageOf(previous)
          const stage = requestStageOf(event)
          const fromMatches = spec.fromStage === undefined || previousStage === spec.fromStage
          const toMatches = spec.toStage === undefined || stage === spec.toStage
          if (fromMatches && toMatches) intervals.push(instant - previousInstant)
        }
        previous = event
      }
      if (intervals.length === 0) {
        runtime.missing.add(`interval:${spec.eventType}`)
        return undefined
      }
      if (spec.statistic === 'MAX') return Math.max(...intervals)
      if (spec.statistic === 'MIN') return Math.min(...intervals)
      if (spec.statistic === 'AVG') return intervals.reduce((total, value) => total + value, 0) / intervals.length
      const sorted = [...intervals].sort((left, right) => left - right)
      const percentile = Number(spec.statistic.slice(1))
      return nearestRank(sorted, percentile)
    },
    getOperationCombination: (spec) => {
      const durationMs = parseDurationMs(spec.window)
      const records = (input.operations ?? []).filter((record) => {
        const instant = Date.parse(record.occurredAt)
        if (Number.isNaN(instant) || instant < endMs - durationMs || instant >= endMs) return false
        return inScope(record.subjectId, 'subject', input.entityScope)
      })
      const groups = new Map<string, Set<string>>()
      for (const record of records) {
        const parts: string[] = []
        let missingGroupField = false
        for (const field of spec.groupBy) {
          const value = field === 'SUBJECT' ? record.subjectId : field === 'ACCOUNT' ? record.accountId : record.deviceId
          if (value === undefined || value === '') {
            missingGroupField = true
            break
          }
          parts.push(value)
        }
        if (missingGroupField) continue
        const key = parts.join('\u0000')
        const operations = groups.get(key) ?? new Set<string>()
        operations.add(record.operation)
        groups.set(key, operations)
      }
      for (const operations of groups.values()) {
        if (spec.mode === 'ALL') {
          if (spec.operations.every(operation => operations.has(operation))) return true
        } else if (spec.operations.some(operation => operations.has(operation))) {
          return true
        }
      }
      return false
    },
    getOperationFlow: (spec) => {
      const durationMs = parseDurationMs(spec.window)
      const records = (input.operations ?? []).filter((record) => {
        const instant = Date.parse(record.occurredAt)
        if (Number.isNaN(instant) || instant < endMs - durationMs || instant >= endMs) return false
        return inScope(record.subjectId, 'subject', input.entityScope)
      })
      const declared = new Set(spec.stages.map(stage => stage.operation))
      const subjects = [...new Set(records.map(record => record.subjectId))]
      for (const subject of subjects) {
        const subjectRecords = records
          .filter(record => record.subjectId === subject)
          .sort((left, right) => {
            const delta = Date.parse(left.occurredAt) - Date.parse(right.occurredAt)
            return delta !== 0 ? delta : compareIds(left.operation, right.operation)
          })
        const counts = new Map<string, number>()
        for (const record of subjectRecords) {
          counts.set(record.operation, (counts.get(record.operation) ?? 0) + 1)
        }
        const violation = evaluateOperationFlowViolation(spec, subjectRecords, declared, counts)
        if (violation === undefined) {
          runtime.missing.add(`operationFlow:${spec.stages.map(stage => stage.operation).join('>')}`)
          return undefined
        }
        if (violation) return true
      }
      if (records.length === 0) {
        if (spec.violation === 'MISSING_REQUIRED') {
          return spec.stages.some(stage => (stage.minCount ?? 1) > 0)
        }
        return false
      }
      return false
    },
  }
}

function evaluateOperationFlowViolation(
  spec: {
    stages: readonly { operation: string; minCount?: number | undefined; maxCount?: number | undefined }[]
    order: SequenceOrder
    violation: OperationFlowViolation
  },
  records: readonly RuleOperationRecord[],
  declared: ReadonlySet<string>,
  counts: ReadonlyMap<string, number>,
): boolean | undefined {
  if (spec.violation === 'MISSING_REQUIRED') {
    return spec.stages.some(stage => (counts.get(stage.operation) ?? 0) < (stage.minCount ?? 1))
  }
  if (spec.violation === 'EXCESS_COUNT') {
    return spec.stages.some(stage => stage.maxCount !== undefined && (counts.get(stage.operation) ?? 0) > stage.maxCount)
  }
  if (spec.violation === 'UNEXPECTED_OPERATION') {
    return records.some(record => !declared.has(record.operation))
  }
  if (spec.order !== 'ORDERED') return false
  const orderIndex = new Map(spec.stages.map((stage, index) => [stage.operation, index]))
  let current = -1
  for (const record of records) {
    const index = orderIndex.get(record.operation)
    if (index === undefined) continue
    if (index < current) return true
    current = index
  }
  return false
}

function hasEventNode(ast: RuleAst): boolean {
  switch (ast.kind) {
    case 'sequence':
    case 'interval':
      return true
    case 'all':
    case 'any':
      return ast.nodes.some(hasEventNode)
    case 'not':
      return hasEventNode(ast.node)
    default:
      return false
  }
}

function hasOperationNode(ast: RuleAst): boolean {
  switch (ast.kind) {
    case 'operationCombination':
    case 'operationFlow':
      return true
    case 'all':
    case 'any':
      return ast.nodes.some(hasOperationNode)
    case 'not':
      return hasOperationNode(ast.node)
    default:
      return false
  }
}

function metricVersionsForRule(
  runtime: RuleEvaluationRuntime,
  rule: RuleConfig,
): Readonly<Record<string, string>> {
  const versions: Record<string, string> = {}
  for (const reference of ruleAstMetricReferences(rule.when)) {
    const definition = runtime.definitionByKey.get(reference.metric)
    if (definition !== undefined) versions[reference.metric] = definition.version
  }
  return versions
}

function dataQualityForRule(runtime: RuleEvaluationRuntime, rule: RuleConfig): DataQuality {
  const references = ruleAstMetricReferences(rule.when)
  const keys = new Set(references.map(reference => reference.metric))
  const records: DataQuality[] = []
  for (const metric of runtime.input.metricResults) {
    if (!keys.has(metric.metricKey)) continue
    if (!inScope(metric.subjectId, metric.subjectType, runtime.input.entityScope)) continue
    records.push(metric.dataQuality)
  }
  if (hasEventNode(rule.when)) {
    for (const event of runtime.input.events ?? []) {
      if (inScope(event.subjectId, event.subjectType, runtime.input.entityScope)) records.push(event.quality)
    }
  }
  return aggregateDataQuality(records, runtime.input.computedAt)
}

function statusForTriValue(value: TriValue): 'HIT' | 'NO_HIT' | 'INSUFFICIENT_DATA' {
  return evaluateRuleOutcomes([value])
}

function resultForRule(
  runtime: RuleEvaluationRuntime,
  rule: RuleConfig,
  ruleSetVersion: string,
): RuleEvaluationResult {
  const value = evaluateRuleAst(rule.when, buildEvaluationContext(runtime))
  const status = statusForTriValue(value)
  const dataQuality = dataQualityForRule(runtime, rule)
  const inputMetricVersions = metricVersionsForRule(runtime, rule)
  if (status === 'HIT') {
    return {
      ruleId: rule.ruleId,
      ruleVersion: rule.version,
      ruleSetVersion,
      status,
      score: rule.score,
      reasons: [`Rule ${rule.ruleId} matched`],
      inputMetricVersions,
      dataQuality,
    }
  }
  const reasons =
    status === 'INSUFFICIENT_DATA'
      ? [
        `Rule ${rule.ruleId} could not be evaluated with sufficient data`,
        ...[...runtime.missing].sort().map(missing => `Missing or invalid input: ${missing}`),
      ]
      : [`Rule ${rule.ruleId} did not match`]
  return {
    ruleId: rule.ruleId,
    ruleVersion: rule.version,
    ruleSetVersion,
    status,
    reasons,
    inputMetricVersions,
    dataQuality,
  }
}

/**
 * Evaluate every enabled rule in a rule set against metric results and raw
 * events. The engine is pure: it does not persist results, compute scores
 * across rules, or create risks. NO_HIT and INSUFFICIENT_DATA results omit
 * score.
 * @param input - rules, metric definitions, window, metric results, events, and operation records.
 * @returns deterministic per-rule results with rule-set and metric versions.
 * @throws RuleEngineError when the rule set or window is invalid.
 */
export function evaluateRuleSet(input: RuleSetEvaluationInput): RuleSetEvaluationResult {
  const parsedWindow = windowSchema.safeParse(input.window)
  if (!parsedWindow.success) {
    throw new RuleEngineError(
      'Invalid rule evaluation window',
      'RISK_MONITOR_RULE_INVALID',
      parsedWindow.error.issues.map(issue => ({
        code: 'INVALID_WINDOW',
        path: `window.${formatIssuePath(issue.path)}`,
        message: issue.message,
      })),
    )
  }
  const validationIssues = validateRuleSet(
    input.rules.map(rule => ({ ruleId: rule.ruleId, when: rule.when, score: rule.score, priority: rule.priority })),
    {
      metricDefinitions: input.metricDefinitions,
      registeredOperations: input.registeredOperations ?? [],
    },
  )
  if (validationIssues.length > 0) {
    throw new RuleEngineError('Invalid rule set', 'RISK_MONITOR_RULE_INVALID', validationIssues)
  }
  const ruleSetVersion = computeRuleSetVersion(input.rules)
  const runtime: RuleEvaluationRuntime = {
    input,
    definitionByKey: new Map(input.metricDefinitions.map(definition => [definition.metricKey, definition])),
    startMs: windowStartMs(parsedWindow.data),
    endMs: windowEndMs(parsedWindow.data),
    missing: new Set<string>(),
  }
  const enabledRules = input.rules.filter(rule => rule.enabled).sort((left, right) => compareIds(left.ruleId, right.ruleId))
  const evaluations = enabledRules.map(rule => resultForRule(runtime, rule, ruleSetVersion))
  const inputMetricVersions: Record<string, string> = {}
  for (const rule of enabledRules) {
    for (const [metricKey, version] of Object.entries(metricVersionsForRule(runtime, rule))) {
      inputMetricVersions[metricKey] = version
    }
  }
  const qualityRecords: DataQuality[] = []
  for (const metric of input.metricResults) {
    if (!inScope(metric.subjectId, metric.subjectType, input.entityScope)) continue
    qualityRecords.push(metric.dataQuality)
  }
  for (const event of input.events ?? []) {
    if (!inScope(event.subjectId, event.subjectType, input.entityScope)) continue
    qualityRecords.push(event.quality)
  }
  return {
    ruleSetVersion,
    evaluations,
    dataQuality: aggregateDataQuality(qualityRecords, input.computedAt),
    inputMetricVersions,
  }
}

/**
 * Report whether a rule AST references event or operation inputs. Used by
 * callers that assemble engine inputs without scanning the AST themselves.
 * @param ast - rule AST to inspect.
 * @returns true when the AST contains a sequence, interval, operationCombination, or operationFlow node.
 */
export function ruleAstUsesEventsOrOperations(ast: RuleAst): boolean {
  return hasEventNode(ast) || hasOperationNode(ast)
}
