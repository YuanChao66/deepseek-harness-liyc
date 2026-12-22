import type {
  CompareOperator,
  ConstantType,
  DataQualityStatus,
  EventType,
  IntervalStatistic,
  OperationCombinationMode,
  OperationFlowViolation,
  OperationGroupBy,
  RequestStage,
  SequenceOrder,
  WindowAggregation,
} from './enums.ts'
import { assertNever } from '@deepseek-ai/dsh-util-values'
import type { RuleAst } from './rules.ts'
import type { TriValue } from './scoring.ts'

/** A single metric observation supplied to the rule evaluator. */
export interface MetricObservation {
  value: number | string | null | undefined
  status?: DataQualityStatus
}

/** Inputs the evaluator resolves for event-based rule nodes. */
export interface RuleEvaluationContext {
  getMetric(metricKey: string, version?: string): MetricObservation | undefined
  getWindowAggregate?(metricKey: string, aggregation: WindowAggregation, window: string): MetricObservation | undefined
  getHistoricalMean?(metricKey: string, baselineWindow: string, minSamples: number): number | undefined
  getMovingAverage?(metricKey: string, window: string, samples: number, minSamples: number): number | undefined
  getSequence?(spec: {
    events: readonly EventType[]
    count: number
    window: string
    order: SequenceOrder
  }): number | undefined
  getInterval?(spec: {
    eventType: EventType
    fromStage?: RequestStage
    toStage?: RequestStage
    statistic: IntervalStatistic
    window: string
  }): number | undefined
  getOperationCombination?(spec: {
    operations: readonly string[]
    mode: OperationCombinationMode
    window: string
    groupBy: readonly OperationGroupBy[]
  }): boolean | undefined
  getOperationFlow?(spec: {
    stages: readonly { operation: string; minCount?: number | undefined; maxCount?: number | undefined }[]
    order: SequenceOrder
    window: string
    violation: OperationFlowViolation
  }): boolean | undefined
}

/** Parse a numeric value; returns undefined for non-numeric or non-finite input. */
function toNumber(value: number | string | boolean | null | undefined): number | undefined {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value)
    return Number.isFinite(parsed) ? parsed : undefined
  }
  return undefined
}

/** Resolve a metric observation to a finite number, UNKNOWN when missing or low quality. */
function resolveNumber(observation: MetricObservation | undefined): number | undefined {
  if (!observation) return undefined
  if (observation.status && observation.status !== 'NORMAL') return undefined
  return toNumber(observation.value)
}

/** Compare two literal values; ordering operators require numbers. */
function compareLiterals(left: number | string | boolean, op: CompareOperator, right: number | string | boolean): TriValue {
  const leftNumber = toNumber(left)
  const rightNumber = toNumber(right)
  if (leftNumber !== undefined && rightNumber !== undefined) {
    switch (op) {
      case 'eq':
        return leftNumber === rightNumber ? 'TRUE' : 'FALSE'
      case 'ne':
        return leftNumber !== rightNumber ? 'TRUE' : 'FALSE'
      case 'gt':
        return leftNumber > rightNumber ? 'TRUE' : 'FALSE'
      case 'gte':
        return leftNumber >= rightNumber ? 'TRUE' : 'FALSE'
      case 'lt':
        return leftNumber < rightNumber ? 'TRUE' : 'FALSE'
      case 'lte':
        return leftNumber <= rightNumber ? 'TRUE' : 'FALSE'
    }
  }
  if (op === 'eq' || op === 'ne') {
    const equal = String(left) === String(right)
    const result = op === 'eq' ? equal : !equal
    return result ? 'TRUE' : 'FALSE'
  }
  return 'UNKNOWN'
}

/** Resolve a condition's numeric operand from the context. */
function metricLiteral(
  context: RuleEvaluationContext,
  metricKey: string,
  op: CompareOperator,
  right: number | string | boolean,
): TriValue {
  const observation = context.getMetric(metricKey)
  if (!observation) return 'UNKNOWN'
  if (observation.status && observation.status !== 'NORMAL') return 'UNKNOWN'
  if (observation.value === null || observation.value === undefined) return 'UNKNOWN'
  return compareLiterals(observation.value, op, right)
}

/** Check metric presence (03 §5.2 exists semantics). */
function existsMetric(context: RuleEvaluationContext, metricKey: string, version?: string): TriValue {
  const observation = context.getMetric(metricKey, version)
  if (!observation) return 'FALSE'
  if (observation.status === 'ERROR' || observation.status === 'INVALID') return 'UNKNOWN'
  if (observation.value === null || observation.value === undefined) return 'FALSE'
  if (typeof observation.value === 'string' && observation.value.length === 0) return 'FALSE'
  return 'TRUE'
}

/** Evaluate one rule AST node under three-valued logic. */
function evaluateNode(node: RuleAst, context: RuleEvaluationContext): TriValue {
  switch (node.kind) {
    case 'all': {
      let hasUnknown = false
      for (const child of node.nodes) {
        const result = evaluateNode(child, context)
        if (result === 'FALSE') return 'FALSE'
        if (result === 'UNKNOWN') hasUnknown = true
      }
      return hasUnknown ? 'UNKNOWN' : 'TRUE'
    }
    case 'any': {
      let hasUnknown = false
      for (const child of node.nodes) {
        const result = evaluateNode(child, context)
        if (result === 'TRUE') return 'TRUE'
        if (result === 'UNKNOWN') hasUnknown = true
      }
      return hasUnknown ? 'UNKNOWN' : 'FALSE'
    }
    case 'not': {
      const result = evaluateNode(node.node, context)
      if (result === 'UNKNOWN') return 'UNKNOWN'
      return result === 'TRUE' ? 'FALSE' : 'TRUE'
    }
    case 'compare':
    case 'threshold':
      return metricLiteral(context, node.metric, node.op, node.value)
    case 'between': {
      const observation = context.getMetric(node.metric)
      const value = resolveNumber(observation)
      const min = toNumber(node.min)
      const max = toNumber(node.max)
      if (value === undefined || min === undefined || max === undefined) return 'UNKNOWN'
      return value >= min && value <= max ? 'TRUE' : 'FALSE'
    }
    case 'in': {
      const observation = context.getMetric(node.metric)
      if (!observation) return 'UNKNOWN'
      if (observation.status && observation.status !== 'NORMAL') return 'UNKNOWN'
      if (observation.value === null || observation.value === undefined) return 'UNKNOWN'
      for (const candidate of node.values) {
        if (compareLiterals(observation.value, 'eq', candidate) === 'TRUE') return 'TRUE'
      }
      return 'FALSE'
    }
    case 'exists':
      return existsMetric(context, node.metric)
    case 'windowAggregate': {
      const observation = context.getWindowAggregate?.(node.metric, node.aggregation, node.window)
      if (!observation) return 'UNKNOWN'
      if (observation.status && observation.status !== 'NORMAL') return 'UNKNOWN'
      return toNumber(observation.value) === undefined ? 'UNKNOWN' : 'TRUE'
    }
    case 'historicalMean':
    case 'movingAverage': {
      const current = resolveNumber(context.getMetric(node.metric))
      const baseline =
        node.kind === 'historicalMean'
          ? context.getHistoricalMean?.(node.metric, node.baselineWindow, node.minSamples)
          : context.getMovingAverage?.(node.metric, node.window, node.samples, node.minSamples)
      if (current === undefined || baseline === undefined || !Number.isFinite(baseline)) return 'UNKNOWN'
      return compareLiterals(current, node.op, baseline * node.multiplier)
    }
    case 'sequence': {
      const count = context.getSequence?.({
        events: node.events,
        count: node.count,
        window: node.window,
        order: node.order,
      })
      if (count === undefined) return 'UNKNOWN'
      return count >= node.count ? 'TRUE' : 'FALSE'
    }
    case 'interval': {
      const statistic = context.getInterval?.({
        eventType: node.eventType,
        ...(node.fromStage !== undefined ? { fromStage: node.fromStage } : {}),
        ...(node.toStage !== undefined ? { toStage: node.toStage } : {}),
        statistic: node.statistic,
        window: node.window,
      })
      if (statistic === undefined) return 'UNKNOWN'
      return compareLiterals(statistic, node.op, node.value)
    }
    case 'operationCombination': {
      const result = context.getOperationCombination?.({
        operations: node.operations,
        mode: node.mode,
        window: node.window,
        groupBy: node.groupBy,
      })
      if (result === undefined) return 'UNKNOWN'
      return result ? 'TRUE' : 'FALSE'
    }
    case 'operationFlow': {
      const violation = context.getOperationFlow?.({
        stages: node.stages,
        order: node.order,
        window: node.window,
        violation: node.violation,
      })
      if (violation === undefined) return 'UNKNOWN'
      return violation ? 'TRUE' : 'FALSE'
    }
    case 'constant': {
      const declared: ConstantType = node.type
      if (declared === 'BOOLEAN') return node.value === true || node.value === 'true' ? 'TRUE' : 'FALSE'
      if (declared === 'NUMBER') {
        const numeric = toNumber(node.value)
        if (numeric === undefined) return 'UNKNOWN'
        return numeric !== 0 ? 'TRUE' : 'FALSE'
      }
      return typeof node.value === 'string' && node.value.length > 0 ? 'TRUE' : 'FALSE'
    }
    case 'metricRef':
      return existsMetric(context, node.metricKey, node.version)
    default:
      return assertNever(node)
  }
}

/**
 * Evaluate a rule AST with three-valued logic (03 §5.2). Missing, NULL, or
 * invalid inputs yield UNKNOWN; `all`/`any`/`not` propagate UNKNOWN per the
 * frozen truth tables.
 * @param ast - rule AST.
 * @param context - metric and event resolvers; absent resolvers yield UNKNOWN.
 * @returns TRUE, FALSE, or UNKNOWN.
 */
export function evaluateRuleAst(ast: RuleAst, context: RuleEvaluationContext): TriValue {
  return evaluateNode(ast, context)
}
