import { z } from 'zod'
import { assertNever } from '@deepseek-ai/dsh-util-values'
import {
  COMPARE_OPERATORS,
  CONSTANT_TYPES,
  EVENT_TYPES,
  INTERVAL_STATISTICS,
  OPERATION_COMBINATION_MODES,
  OPERATION_FLOW_VIOLATIONS,
  OPERATION_GROUP_BY,
  REQUEST_STAGES,
  RULE_AST_NODE_TYPES,
  SEQUENCE_ORDERS,
  WINDOW_AGGREGATIONS,
  type CompareOperator,
  type ConstantType,
  type EventType,
  type IntervalStatistic,
  type MetricType,
  type OperationCombinationMode,
  type OperationFlowViolation,
  type OperationGroupBy,
  type RequestStage,
  type RuleAstNodeType,
  type SequenceOrder,
  type WindowAggregation,
} from './enums.ts'
import { idSchema } from './common.ts'
import { parseMetricEventInputRef, parseMetricFormula } from './metrics.ts'

/** A literal value allowed inside a rule AST. */
export const literalValueSchema = z.union([z.string(), z.number(), z.boolean()])
/** Literal value. */
export type LiteralValue = z.infer<typeof literalValueSchema>

/** A relative window duration such as `5m`, `1h`, or `7d`. */
export const durationSchema = z.string().regex(/^[1-9]\d*(s|m|h|d)$/u, 'Expected a duration like 5m, 1h, or 7d')
/** Relative window duration. */
export type Duration = z.infer<typeof durationSchema>

const literalThresholdSchema = z.union([z.number(), z.string()])

/** Rule AST node: logical conjunction. */
export interface AllNode {
  kind: 'all'
  nodes: RuleAst[]
}

/** Rule AST node: logical disjunction. */
export interface AnyNode {
  kind: 'any'
  nodes: RuleAst[]
}

/** Rule AST node: logical negation. */
export interface NotNode {
  kind: 'not'
  node: RuleAst
}

/** Rule AST node: metric comparison. */
export interface CompareNode {
  kind: 'compare'
  metric: string
  op: CompareOperator
  value: LiteralValue
}

/** Rule AST node: closed-interval range check. */
export interface BetweenNode {
  kind: 'between'
  metric: string
  min: number | string
  max: number | string
}

/** Rule AST node: membership in a closed set. */
export interface InNode {
  kind: 'in'
  metric: string
  values: LiteralValue[]
}

/** Rule AST node: metric presence check. */
export interface ExistsNode {
  kind: 'exists'
  metric: string
}

/** Rule AST node: fixed or rolling window aggregation. */
export interface WindowAggregateNode {
  kind: 'windowAggregate'
  metric: string
  aggregation: WindowAggregation
  window: Duration
}

/** Rule AST node: comparison against the mean of a baseline window. */
export interface HistoricalMeanNode {
  kind: 'historicalMean'
  metric: string
  baselineWindow: Duration
  minSamples: number
  op: CompareOperator
  multiplier: number
}

/** Rule AST node: comparison against a moving average. */
export interface MovingAverageNode {
  kind: 'movingAverage'
  metric: string
  window: Duration
  samples: number
  minSamples: number
  op: CompareOperator
  multiplier: number
}

/** Rule AST node: event-count sequence within a window. */
export interface SequenceNode {
  kind: 'sequence'
  events: EventType[]
  count: number
  window: Duration
  order: SequenceOrder
}

/** Rule AST node: interval statistic between adjacent events. */
export interface IntervalNode {
  kind: 'interval'
  eventType: EventType
  fromStage?: RequestStage | undefined
  toStage?: RequestStage | undefined
  statistic: IntervalStatistic
  window: Duration
  op: CompareOperator
  value: number
}

/** Rule AST node: business-operation combination. */
export interface OperationCombinationNode {
  kind: 'operationCombination'
  operations: string[]
  mode: OperationCombinationMode
  window: Duration
  groupBy: OperationGroupBy[]
}

/** One stage of an abnormal business-operation flow. */
export interface OperationFlowStage {
  operation: string
  minCount?: number | undefined
  maxCount?: number | undefined
}

/** Rule AST node: abnormal business-operation flow. */
export interface OperationFlowNode {
  kind: 'operationFlow'
  stages: OperationFlowStage[]
  order: SequenceOrder
  window: Duration
  violation: OperationFlowViolation
}

/** Rule AST node: fixed threshold comparison. */
export interface ThresholdNode {
  kind: 'threshold'
  metric: string
  op: CompareOperator
  value: LiteralValue
}

/** Rule AST node: typed constant. */
export interface ConstantNode {
  kind: 'constant'
  value: LiteralValue
  type: ConstantType
}

/** Rule AST node: metric-definition reference. */
export interface MetricRefNode {
  kind: 'metricRef'
  metricKey: string
  version?: string | undefined
}

/** Closed union of the 17 rule AST node kinds. */
export type RuleAst =
  | AllNode
  | AnyNode
  | NotNode
  | CompareNode
  | BetweenNode
  | InNode
  | ExistsNode
  | WindowAggregateNode
  | HistoricalMeanNode
  | MovingAverageNode
  | SequenceNode
  | IntervalNode
  | OperationCombinationNode
  | OperationFlowNode
  | ThresholdNode
  | ConstantNode
  | MetricRefNode

/** Rule AST node: logical conjunction. */
export const allNodeSchema = z.strictObject({
  kind: z.literal('all'),
  nodes: z.array(z.lazy(() => ruleAstSchema)).min(1),
})

/** Rule AST node: logical disjunction. */
export const anyNodeSchema = z.strictObject({
  kind: z.literal('any'),
  nodes: z.array(z.lazy(() => ruleAstSchema)).min(1),
})

/** Rule AST node: logical negation. */
export const notNodeSchema = z.strictObject({
  kind: z.literal('not'),
  node: z.lazy(() => ruleAstSchema),
})

/** Rule AST node: metric comparison. */
export const compareNodeSchema = z.strictObject({
  kind: z.literal('compare'),
  metric: idSchema,
  op: z.enum(COMPARE_OPERATORS),
  value: literalValueSchema,
})

/** Rule AST node: closed-interval range check. */
export const betweenNodeSchema = z.strictObject({
  kind: z.literal('between'),
  metric: idSchema,
  min: literalThresholdSchema,
  max: literalThresholdSchema,
})

/** Rule AST node: membership in a closed set. */
export const inNodeSchema = z.strictObject({
  kind: z.literal('in'),
  metric: idSchema,
  values: z.array(literalValueSchema).min(1),
})

/** Rule AST node: metric presence check. */
export const existsNodeSchema = z.strictObject({
  kind: z.literal('exists'),
  metric: idSchema,
})

/** Rule AST node: fixed or rolling window aggregation. */
export const windowAggregateNodeSchema = z.strictObject({
  kind: z.literal('windowAggregate'),
  metric: idSchema,
  aggregation: z.enum(WINDOW_AGGREGATIONS),
  window: durationSchema,
})

/** Rule AST node: comparison against the mean of a baseline window. */
export const historicalMeanNodeSchema = z.strictObject({
  kind: z.literal('historicalMean'),
  metric: idSchema,
  baselineWindow: durationSchema,
  minSamples: z.number().int().positive(),
  op: z.enum(COMPARE_OPERATORS),
  multiplier: z.number().positive(),
})

/** Rule AST node: comparison against a moving average. */
export const movingAverageNodeSchema = z.strictObject({
  kind: z.literal('movingAverage'),
  metric: idSchema,
  window: durationSchema,
  samples: z.number().int().positive(),
  minSamples: z.number().int().positive(),
  op: z.enum(COMPARE_OPERATORS),
  multiplier: z.number().positive(),
})

/** Rule AST node: event-count sequence within a window. */
export const sequenceNodeSchema = z.strictObject({
  kind: z.literal('sequence'),
  events: z.array(z.enum(EVENT_TYPES)).min(1),
  count: z.number().int().positive(),
  window: durationSchema,
  order: z.enum(SEQUENCE_ORDERS),
})

/** Rule AST node: interval statistic between adjacent events. */
export const intervalNodeSchema = z.strictObject({
  kind: z.literal('interval'),
  eventType: z.enum(EVENT_TYPES),
  fromStage: z.enum(REQUEST_STAGES).optional(),
  toStage: z.enum(REQUEST_STAGES).optional(),
  statistic: z.enum(INTERVAL_STATISTICS),
  window: durationSchema,
  op: z.enum(COMPARE_OPERATORS),
  value: z.number(),
})

/** Rule AST node: business-operation combination. */
export const operationCombinationNodeSchema = z.strictObject({
  kind: z.literal('operationCombination'),
  operations: z.array(idSchema).min(1),
  mode: z.enum(OPERATION_COMBINATION_MODES),
  window: durationSchema,
  groupBy: z.array(z.enum(OPERATION_GROUP_BY)).min(1),
})

/** Rule AST node: abnormal business-operation flow. */
export const operationFlowNodeSchema = z.strictObject({
  kind: z.literal('operationFlow'),
  stages: z
    .array(
      z.strictObject({
        operation: idSchema,
        minCount: z.number().int().nonnegative().optional(),
        maxCount: z.number().int().nonnegative().optional(),
      }),
    )
    .min(1),
  order: z.enum(SEQUENCE_ORDERS),
  window: durationSchema,
  violation: z.enum(OPERATION_FLOW_VIOLATIONS),
})

/** Rule AST node: fixed threshold comparison. */
export const thresholdNodeSchema = z.strictObject({
  kind: z.literal('threshold'),
  metric: idSchema,
  op: z.enum(COMPARE_OPERATORS),
  value: literalValueSchema,
})

/** Rule AST node: typed constant. */
export const constantNodeSchema = z.strictObject({
  kind: z.literal('constant'),
  value: literalValueSchema,
  type: z.enum(CONSTANT_TYPES),
})

/** Rule AST node: metric-definition reference. */
export const metricRefNodeSchema = z.strictObject({
  kind: z.literal('metricRef'),
  metricKey: idSchema,
  version: z.string().min(1).optional(),
})

const ruleNodeVariants = [
  allNodeSchema,
  anyNodeSchema,
  notNodeSchema,
  compareNodeSchema,
  betweenNodeSchema,
  inNodeSchema,
  existsNodeSchema,
  windowAggregateNodeSchema,
  historicalMeanNodeSchema,
  movingAverageNodeSchema,
  sequenceNodeSchema,
  intervalNodeSchema,
  operationCombinationNodeSchema,
  operationFlowNodeSchema,
  thresholdNodeSchema,
  constantNodeSchema,
  metricRefNodeSchema,
] as const

/** Rule AST schema; the `kind` field discriminates all 17 closed node kinds. */
export const ruleAstSchema: z.ZodType<RuleAst> = z.lazy(() => z.discriminatedUnion('kind', ruleNodeVariants))

/** Closed list of rule AST node type names. */
export const RULE_AST_TYPES = RULE_AST_NODE_TYPES

/** A metric-definition view required for rule validation. */
export interface RuleMetricDefinitionView {
  metricKey: string
  version: string
  type: MetricType
  unit: string
  aggregation: string
  inputRefs: readonly string[]
  /** Derived-metric formula; required for `DERIVED` and rejected otherwise. */
  formulaRef?: string | null
}

/** A single rule-set validation issue. */
export interface RuleValidationIssue {
  code: string
  path: string
  message: string
  ruleId?: string
}

/** Context for validating a rule set and its metric definitions. */
export interface RuleValidationContext {
  metricDefinitions: readonly RuleMetricDefinitionView[]
  registeredOperations?: readonly string[]
  /** Skip metric-definition checks when the caller already reported them. */
  skipMetricDefinitionValidation?: boolean
}

const NUMERIC_METRIC_TYPES = new Set<string>(['COUNTER', 'GAUGE', 'RATE', 'RATIO', 'DISTRIBUTION', 'DERIVED'])

const VALUE_AGGREGATIONS = new Set<string>(['SUM', 'AVG', 'MAX', 'MIN', 'P50', 'P90', 'P95', 'P99'])

const AGGREGATION_COMPATIBILITY: Record<string, readonly string[]> = {
  COUNTER: ['SUM', 'AVG', 'MAX', 'MIN', 'COUNT', 'DISTINCT_COUNT', 'RATE', 'P50', 'P90', 'P95', 'P99'],
  GAUGE: ['SUM', 'AVG', 'MAX', 'MIN', 'COUNT', 'DISTINCT_COUNT', 'P50', 'P90', 'P95', 'P99'],
  RATE: ['AVG', 'MAX', 'MIN', 'COUNT', 'RATE', 'P50', 'P90', 'P95', 'P99'],
  RATIO: ['AVG', 'MAX', 'MIN', 'RATIO', 'P50', 'P90', 'P95', 'P99'],
  DISTRIBUTION: ['SUM', 'AVG', 'MAX', 'MIN', 'COUNT', 'P50', 'P90', 'P95', 'P99'],
  DERIVED: ['SUM', 'AVG', 'MAX', 'MIN', 'COUNT', 'RATE', 'RATIO', 'P50', 'P90', 'P95', 'P99'],
}

function walkAst(node: RuleAst, path: string, visit: (node: RuleAst, path: string) => void): void {
  visit(node, path)
  switch (node.kind) {
    case 'all':
    case 'any':
      node.nodes.forEach((child, index) => walkAst(child, `${path}.nodes[${index}]`, visit))
      break
    case 'not':
      walkAst(node.node, `${path}.node`, visit)
      break
    case 'compare':
    case 'between':
    case 'in':
    case 'exists':
    case 'windowAggregate':
    case 'historicalMean':
    case 'movingAverage':
    case 'sequence':
    case 'interval':
    case 'operationCombination':
    case 'operationFlow':
    case 'threshold':
    case 'constant':
    case 'metricRef':
      break
    default:
      assertNever(node)
  }
}

function astMetricReferences(node: RuleAst): { metric: string; version?: string; path: string }[] {
  const refs: { metric: string; version?: string; path: string }[] = []
  walkAst(node, 'when', (current, path) => {
    if (current.kind === 'metricRef') {
      refs.push({
        metric: current.metricKey,
        ...(current.version !== undefined ? { version: current.version } : {}),
        path,
      })
      return
    }
    if ('metric' in current) {
      refs.push({ metric: current.metric, path })
    }
  })
  return refs
}

function isNumericLiteral(value: string | number | boolean): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

/**
 * Validate metric definitions: required derived inputs and formula, controlled
 * input references, existing references, and acyclicity of derived-metric
 * dependencies.
 * @param definitions - metric definitions to validate.
 * @returns validation issues; empty when the definitions are valid.
 */
export function validateMetricDefinitions(definitions: readonly RuleMetricDefinitionView[]): RuleValidationIssue[] {
  const issues: RuleValidationIssue[] = []
  const byKey = new Map<string, RuleMetricDefinitionView>()
  const unitByKey = new Map<string, string>()
  for (const definition of definitions) {
    if (byKey.has(definition.metricKey)) {
      issues.push({ code: 'DUPLICATE_METRIC_KEY', path: `metricDefinitions.${definition.metricKey}`, message: `Duplicate metric definition ${definition.metricKey}` })
    }
    byKey.set(definition.metricKey, definition)
    if (definition.unit.trim() === '') {
      issues.push({ code: 'MISSING_METRIC_UNIT', path: `metricDefinitions.${definition.metricKey}.unit`, message: `Metric ${definition.metricKey} must declare a unit` })
    }
    const existingUnit = unitByKey.get(definition.metricKey)
    if (existingUnit !== undefined && existingUnit !== definition.unit) {
      issues.push({ code: 'METRIC_UNIT_MISMATCH', path: `metricDefinitions.${definition.metricKey}.unit`, message: `Metric ${definition.metricKey} declares conflicting units ${existingUnit} and ${definition.unit}` })
    } else {
      unitByKey.set(definition.metricKey, definition.unit)
    }
    if (!NUMERIC_METRIC_TYPES.has(definition.type)) {
      issues.push({ code: 'UNKNOWN_METRIC_TYPE', path: `metricDefinitions.${definition.metricKey}.type`, message: `Unknown metric type ${definition.type}` })
    }
    if (definition.type === 'DERIVED' && definition.inputRefs.length === 0) {
      issues.push({ code: 'DERIVED_METRIC_MISSING_INPUTS', path: `metricDefinitions.${definition.metricKey}.inputRefs`, message: 'Derived metrics must declare inputRefs' })
    }
    if (definition.type === 'DERIVED') {
      if (definition.formulaRef === undefined || definition.formulaRef === null || definition.formulaRef.trim() === '') {
        issues.push({ code: 'DERIVED_METRIC_MISSING_FORMULA', path: `metricDefinitions.${definition.metricKey}.formulaRef`, message: 'Derived metrics must declare formulaRef' })
      } else {
        const parsed = parseMetricFormula(definition.formulaRef)
        if (!parsed.ok) {
          issues.push({ code: 'INVALID_METRIC_FORMULA', path: `metricDefinitions.${definition.metricKey}.formulaRef`, message: parsed.message })
        } else {
          for (const reference of parsed.references) {
            if (!definition.inputRefs.includes(reference)) {
              issues.push({
                code: 'FORMULA_UNDECLARED_INPUT',
                path: `metricDefinitions.${definition.metricKey}.formulaRef`,
                message: `Formula references ${reference}, which is not declared in inputRefs`,
              })
            }
          }
        }
      }
    } else if (definition.formulaRef !== undefined && definition.formulaRef !== null && definition.formulaRef.trim() !== '') {
      issues.push({ code: 'FORMULA_ON_NON_DERIVED_METRIC', path: `metricDefinitions.${definition.metricKey}.formulaRef`, message: 'Only derived metrics may declare formulaRef' })
    }
    if (definition.type !== 'DERIVED') {
      if (definition.aggregation === 'RATIO' && definition.inputRefs.length !== 2) {
        issues.push({ code: 'RATIO_METRIC_REQUIRES_TWO_INPUTS', path: `metricDefinitions.${definition.metricKey}.inputRefs`, message: 'RATIO aggregation requires exactly two input references' })
      }
      for (const input of definition.inputRefs) {
        const parsedInput = parseMetricEventInputRef(input)
        if (!parsedInput.ok) {
          issues.push({ code: 'INVALID_METRIC_INPUT_REF', path: `metricDefinitions.${definition.metricKey}.inputRefs`, message: parsedInput.message })
          continue
        }
        if (definition.aggregation === 'RATIO' && parsedInput.value.field !== undefined) {
          issues.push({ code: 'INVALID_METRIC_INPUT_REF', path: `metricDefinitions.${definition.metricKey}.inputRefs`, message: `RATIO input reference ${input} must select events without a field` })
          continue
        }
        if (VALUE_AGGREGATIONS.has(definition.aggregation) && parsedInput.value.field === undefined) {
          issues.push({ code: 'METRIC_INPUT_REF_FIELD_REQUIRED', path: `metricDefinitions.${definition.metricKey}.inputRefs`, message: `Aggregation ${definition.aggregation} requires a payload field in input reference ${input}` })
        }
      }
    }
  }
  for (const definition of definitions) {
    if (definition.type === 'DERIVED') {
      for (const input of definition.inputRefs) {
        if (!byKey.has(input)) {
          issues.push({ code: 'UNKNOWN_METRIC_REF', path: `metricDefinitions.${definition.metricKey}.inputRefs`, message: `Metric input ${input} is not defined` })
        }
      }
    }
  }
  const visiting = new Set<string>()
  const visited = new Set<string>()
  const visit = (key: string, trail: string[]): void => {
    if (visited.has(key)) return
    if (visiting.has(key)) {
      issues.push({ code: 'METRIC_DEPENDENCY_CYCLE', path: `metricDefinitions.${key}`, message: `Derived metric cycle: ${[...trail, key].join(' -> ')}` })
      return
    }
    visiting.add(key)
    const definition = byKey.get(key)
    for (const input of definition?.inputRefs ?? []) {
      if (byKey.has(input)) visit(input, [...trail, key])
    }
    visiting.delete(key)
    visited.add(key)
  }
  for (const key of byKey.keys()) visit(key, [])
  return issues
}

/** Options controlling rule AST validation. */
export interface RuleAstValidationOptions {
  registeredOperations?: readonly string[]
}

/**
 * Validate a rule AST against metric definitions: node closure, metric
 * references, numeric threshold types, aggregation compatibility, and
 * min-sample bounds.
 * @param ast - rule AST to validate.
 * @param definitions - metric definitions keyed by metricKey.
 * @param path - path prefix for issues.
 * @param options - optional registered operation identifiers.
 * @returns validation issues; empty when the AST is valid.
 */
export function validateRuleAst(
  ast: RuleAst,
  definitions: readonly RuleMetricDefinitionView[],
  path = 'when',
  options: RuleAstValidationOptions = {},
): RuleValidationIssue[] {
  const issues: RuleValidationIssue[] = []
  const byKey = new Map(definitions.map(definition => [definition.metricKey, definition]))
  const checkMetric = (metric: string, version: string | undefined, nodePath: string): RuleMetricDefinitionView | undefined => {
    const definition = byKey.get(metric)
    if (!definition) {
      issues.push({ code: 'UNKNOWN_METRIC_REF', path: nodePath, message: `Metric ${metric} is not defined` })
      return undefined
    }
    if (definition.unit.trim() === '') {
      issues.push({ code: 'MISSING_METRIC_UNIT', path: nodePath, message: `Metric ${metric} must declare a unit` })
    }
    if (version !== undefined && definition.version !== version) {
      issues.push({ code: 'METRIC_VERSION_MISMATCH', path: nodePath, message: `Metric ${metric} version ${version} does not match ${definition.version}` })
    }
    return definition
  }
  walkAst(ast, path, (node, nodePath) => {
    if (!RULE_AST_NODE_TYPES.includes(node.kind as RuleAstNodeType)) {
      issues.push({ code: 'UNKNOWN_AST_NODE', path: nodePath, message: `Unknown AST node type ${String(node.kind)}` })
      return
    }
    switch (node.kind) {
      case 'compare':
      case 'threshold': {
        const definition = checkMetric(node.metric, undefined, `${nodePath}.metric`)
        if (definition && NUMERIC_METRIC_TYPES.has(definition.type) && !isNumericLiteral(node.value)) {
          issues.push({ code: 'THRESHOLD_TYPE_MISMATCH', path: `${nodePath}.value`, message: `Threshold for numeric metric ${node.metric} must be a number` })
        }
        break
      }
      case 'between': {
        const definition = checkMetric(node.metric, undefined, `${nodePath}.metric`)
        if (definition && NUMERIC_METRIC_TYPES.has(definition.type) && (typeof node.min !== 'number' || typeof node.max !== 'number')) {
          issues.push({ code: 'THRESHOLD_TYPE_MISMATCH', path: `${nodePath}.min`, message: `Bounds for numeric metric ${node.metric} must be numbers` })
        }
        if (typeof node.min === 'number' && typeof node.max === 'number' && node.min > node.max) {
          issues.push({ code: 'INVALID_BOUNDS', path: nodePath, message: 'between.min must not exceed between.max' })
        }
        break
      }
      case 'in': {
        const definition = checkMetric(node.metric, undefined, `${nodePath}.metric`)
        if (definition && NUMERIC_METRIC_TYPES.has(definition.type) && !node.values.every(isNumericLiteral)) {
          issues.push({ code: 'THRESHOLD_TYPE_MISMATCH', path: `${nodePath}.values`, message: `Closed set for numeric metric ${node.metric} must contain numbers` })
        }
        break
      }
      case 'exists':
        checkMetric(node.metric, undefined, `${nodePath}.metric`)
        break
      case 'windowAggregate': {
        const definition = checkMetric(node.metric, undefined, `${nodePath}.metric`)
        if (definition && !(AGGREGATION_COMPATIBILITY[definition.type] ?? []).includes(node.aggregation)) {
          issues.push({ code: 'UNIT_INCOMPATIBLE_AGGREGATION', path: `${nodePath}.aggregation`, message: `Aggregation ${node.aggregation} is incompatible with metric type ${definition.type}` })
        }
        break
      }
      case 'historicalMean':
        checkMetric(node.metric, undefined, `${nodePath}.metric`)
        break
      case 'movingAverage': {
        checkMetric(node.metric, undefined, `${nodePath}.metric`)
        if (node.minSamples > node.samples) {
          issues.push({ code: 'INVALID_MIN_SAMPLES', path: `${nodePath}.minSamples`, message: 'minSamples must not exceed samples' })
        }
        break
      }
      case 'interval': {
        if (node.fromStage === undefined && node.toStage === undefined) {
          issues.push({ code: 'INTERVAL_MISSING_STAGE', path: nodePath, message: 'interval requires fromStage or toStage' })
        }
        break
      }
      case 'operationCombination': {
        if (options.registeredOperations) {
          const registered = new Set(options.registeredOperations)
          for (const operation of node.operations) {
            if (!registered.has(operation)) {
              issues.push({ code: 'UNKNOWN_OPERATION', path: `${nodePath}.operations`, message: `Operation ${operation} is not registered` })
            }
          }
        }
        break
      }
      case 'operationFlow': {
        if (options.registeredOperations) {
          const registered = new Set(options.registeredOperations)
          for (const stage of node.stages) {
            if (!registered.has(stage.operation)) {
              issues.push({ code: 'UNKNOWN_OPERATION', path: `${nodePath}.stages`, message: `Operation ${stage.operation} is not registered` })
            }
          }
        }
        node.stages.forEach((stage, index) => {
          if (stage.minCount !== undefined && stage.maxCount !== undefined && stage.minCount > stage.maxCount) {
            issues.push({ code: 'INVALID_STAGE_COUNTS', path: `${nodePath}.stages[${index}]`, message: 'minCount must not exceed maxCount' })
          }
        })
        break
      }
      case 'metricRef':
        checkMetric(node.metricKey, node.version, `${nodePath}.metricKey`)
        break
      case 'constant': {
        if (node.type === 'BOOLEAN' && node.value !== true && node.value !== false && node.value !== 'true' && node.value !== 'false') {
          issues.push({ code: 'CONSTANT_TYPE_MISMATCH', path: `${nodePath}.value`, message: 'BOOLEAN constant must be a boolean or the string "true"/"false"' })
        }
        if (node.type === 'NUMBER' && !isNumericLiteral(node.value)) {
          issues.push({ code: 'CONSTANT_TYPE_MISMATCH', path: `${nodePath}.value`, message: 'NUMBER constant must be a number' })
        }
        if (node.type === 'STRING' && typeof node.value !== 'string') {
          issues.push({ code: 'CONSTANT_TYPE_MISMATCH', path: `${nodePath}.value`, message: 'STRING constant must be a string' })
        }
        break
      }
      case 'all':
      case 'any':
      case 'not':
      case 'sequence':
        break
      default:
        assertNever(node)
    }
  })
  return issues
}

/**
 * Validate a full rule set: unique rule IDs, closed ASTs, metric references,
 * threshold types, aggregation compatibility, and registered operations.
 * @param rules - rules to validate.
 * @param context - metric definitions and registered operations.
 * @returns validation issues; empty when the rule set is valid.
 */
export function validateRuleSet(
  rules: readonly { ruleId: string; when: RuleAst; score?: number; priority?: number }[],
  context: RuleValidationContext,
): RuleValidationIssue[] {
  const issues: RuleValidationIssue[] = []
  const seen = new Set<string>()
  if (context.skipMetricDefinitionValidation !== true) {
    issues.push(...validateMetricDefinitions(context.metricDefinitions))
  }
  for (const rule of rules) {
    if (seen.has(rule.ruleId)) {
      issues.push({ code: 'DUPLICATE_RULE_ID', path: `rules.${rule.ruleId}`, message: `Duplicate rule ID ${rule.ruleId}`, ruleId: rule.ruleId })
    }
    seen.add(rule.ruleId)
    if (rule.score !== undefined && (!Number.isInteger(rule.score) || rule.score < 1 || rule.score > 100)) {
      issues.push({ code: 'INVALID_RULE_SCORE', path: `rules.${rule.ruleId}.score`, message: 'Rule score must be an integer from 1 to 100', ruleId: rule.ruleId })
    }
    if (rule.priority !== undefined && (!Number.isInteger(rule.priority) || rule.priority < 0 || rule.priority > 100)) {
      issues.push({ code: 'INVALID_RULE_PRIORITY', path: `rules.${rule.ruleId}.priority`, message: 'Rule priority must be an integer from 0 to 100', ruleId: rule.ruleId })
    }
    const astIssues = validateRuleAst(
      rule.when,
      context.metricDefinitions,
      `rules.${rule.ruleId}.when`,
      { registeredOperations: context.registeredOperations ?? [] },
    )
    for (const issue of astIssues) issues.push({ ...issue, ruleId: rule.ruleId })
  }
  return issues
}

/**
 * Return the metric references used by a rule AST.
 * @param ast - rule AST to inspect.
 * @returns metric references with their AST paths.
 */
export function ruleAstMetricReferences(ast: RuleAst): { metric: string; version?: string; path: string }[] {
  return astMetricReferences(ast)
}
