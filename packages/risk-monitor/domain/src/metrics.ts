/**
 * Controlled metric input references and derived-metric formulas. Input
 * references select standardized events by event type and payload field;
 * formulas are arithmetic expressions over declared metric keys only, so no
 * arbitrary JavaScript or SQL can enter metric definitions.
 */
import {
  addDecimal,
  divideDecimal,
  formatDecimal,
  multiplyDecimal,
  parseDecimal,
  roundDecimal,
  subtractDecimal,
  type DecimalValue,
} from './decimal.ts'
import { EVENT_TYPES, type EventType } from './enums.ts'

/** Maximum accepted formula length in characters. */
export const METRIC_FORMULA_MAX_LENGTH = 512

/** Maximum accepted formula nesting depth. */
export const METRIC_FORMULA_MAX_DEPTH = 32

/** Prefix of an event input reference such as `event:TRANSACTION.amount`. */
export const METRIC_EVENT_INPUT_PREFIX = 'event:'

const EVENT_INPUT_REF_PATTERN = /^event:([A-Z_]+)(?:\.([A-Za-z][A-Za-z0-9_]*))?$/u

/** Parsed event input reference. */
export interface MetricEventInputRef {
  /** Selected event type. */
  readonly eventType: EventType
  /** Optional numeric payload field; absent when the reference counts events. */
  readonly field?: string
}

/** Result of parsing an event input reference. */
export type ParseMetricEventInputRefResult =
  | { readonly ok: true; readonly value: MetricEventInputRef }
  | { readonly ok: false; readonly message: string }

/**
 * Parse a controlled event input reference.
 * @param ref - reference text, expected as `event:<EVENT_TYPE>` or `event:<EVENT_TYPE>.<field>`.
 * @returns parsed reference or a validation message.
 */
export function parseMetricEventInputRef(ref: string): ParseMetricEventInputRefResult {
  const match = EVENT_INPUT_REF_PATTERN.exec(ref)
  if (match === null) {
    return {
      ok: false,
      message: `Metric input reference ${ref} must match event:<EVENT_TYPE> or event:<EVENT_TYPE>.<field>`,
    }
  }
  const eventType = match[1]
  if (!(EVENT_TYPES as readonly string[]).includes(eventType ?? '')) {
    return { ok: false, message: `Metric input reference ${ref} names unknown event type ${eventType ?? ''}` }
  }
  const field = match[2]
  return field === undefined
    ? { ok: true, value: { eventType: eventType as EventType } }
    : { ok: true, value: { eventType: eventType as EventType, field } }
}

/** Derived-metric formula node. */
export type MetricFormulaNode =
  | { readonly kind: 'number'; readonly value: string }
  | { readonly kind: 'metric'; readonly metricKey: string }
  | { readonly kind: 'unary'; readonly operator: '+' | '-'; readonly operand: MetricFormulaNode }
  | { readonly kind: 'binary'; readonly operator: '+' | '-' | '*' | '/'; readonly left: MetricFormulaNode; readonly right: MetricFormulaNode }

/** Result of parsing a derived-metric formula. */
export type ParseMetricFormulaResult =
  | { readonly ok: true; readonly node: MetricFormulaNode; readonly references: readonly string[] }
  | { readonly ok: false; readonly message: string }

type Token =
  | { readonly kind: 'number'; readonly value: string }
  | { readonly kind: 'identifier'; readonly value: string }
  | { readonly kind: 'operator'; readonly value: '+' | '-' | '*' | '/' }
  | { readonly kind: 'paren'; readonly value: '(' | ')' }

type TokenizeResult = { readonly ok: true; readonly tokens: readonly Token[] } | { readonly ok: false; readonly message: string }

function tokenizeFormula(formula: string): TokenizeResult {
  const tokens: Token[] = []
  let index = 0
  while (index < formula.length) {
    const character = formula[index] ?? ''
    if (character === ' ' || character === '\t' || character === '\n' || character === '\r') {
      index += 1
      continue
    }
    if (character === '+' || character === '-' || character === '*' || character === '/') {
      tokens.push({ kind: 'operator', value: character })
      index += 1
      continue
    }
    if (character === '(' || character === ')') {
      tokens.push({ kind: 'paren', value: character })
      index += 1
      continue
    }
    if (character >= '0' && character <= '9') {
      const start = index
      while (index < formula.length && formula[index] !== undefined && /[0-9.]/u.test(formula[index] ?? '')) index += 1
      const value = formula.slice(start, index)
      if (!/^\d+(?:\.\d+)?$/u.test(value)) {
        return { ok: false, message: `Invalid number literal ${value} in formula` }
      }
      tokens.push({ kind: 'number', value })
      continue
    }
    if (/[A-Za-z_]/u.test(character)) {
      const start = index
      while (index < formula.length) {
        const current = formula[index] ?? ''
        if (/[A-Za-z0-9_]/u.test(current)) {
          index += 1
          continue
        }
        if (current === '.' && /[A-Za-z0-9_]/u.test(formula[index + 1] ?? '')) {
          index += 1
          continue
        }
        break
      }
      tokens.push({ kind: 'identifier', value: formula.slice(start, index) })
      continue
    }
    return { ok: false, message: `Unsupported character ${JSON.stringify(character)} at position ${index} in formula` }
  }
  return { ok: true, tokens }
}

class FormulaParser {
  private readonly tokens: readonly Token[]
  private position = 0
  private depth = 0
  private readonly references: string[] = []
  private failure: string | null = null

  constructor(tokens: readonly Token[]) {
    this.tokens = tokens
  }

  parse(): ParseMetricFormulaResult {
    const node = this.parseExpression()
    if (this.failure !== null) return { ok: false, message: this.failure }
    if (node === null) return { ok: false, message: 'Formula is empty' }
    if (this.position < this.tokens.length) {
      return { ok: false, message: 'Formula has trailing tokens after the expression' }
    }
    return { ok: true, node, references: [...this.references] }
  }

  private current(): Token | undefined {
    return this.tokens[this.position]
  }

  private parseExpression(): MetricFormulaNode | null {
    let left = this.parseTerm()
    if (this.failure !== null) return null
    while (left !== null) {
      const token = this.current()
      if (token === undefined || token.kind !== 'operator' || (token.value !== '+' && token.value !== '-')) break
      this.position += 1
      const right = this.parseTerm()
      if (right === null) {
        this.failure ??= `Formula operator ${token.value} is missing its right operand`
        return null
      }
      left = { kind: 'binary', operator: token.value, left, right }
    }
    return left
  }

  private parseTerm(): MetricFormulaNode | null {
    let left = this.parseUnary()
    if (this.failure !== null) return null
    while (left !== null) {
      const token = this.current()
      if (token === undefined || token.kind !== 'operator' || (token.value !== '*' && token.value !== '/')) break
      this.position += 1
      const right = this.parseUnary()
      if (right === null) {
        this.failure ??= `Formula operator ${token.value} is missing its right operand`
        return null
      }
      left = { kind: 'binary', operator: token.value, left, right }
    }
    return left
  }

  private parseUnary(): MetricFormulaNode | null {
    const token = this.current()
    if (token !== undefined && token.kind === 'operator' && (token.value === '+' || token.value === '-')) {
      this.position += 1
      const operand = this.parseUnary()
      if (operand === null) {
        this.failure ??= `Formula unary ${token.value} is missing its operand`
        return null
      }
      return { kind: 'unary', operator: token.value, operand }
    }
    return this.parsePrimary()
  }

  private parsePrimary(): MetricFormulaNode | null {
    const token = this.current()
    if (token === undefined) {
      this.failure ??= 'Formula ended before a value'
      return null
    }
    if (token.kind === 'number') {
      this.position += 1
      return { kind: 'number', value: token.value }
    }
    if (token.kind === 'identifier') {
      this.position += 1
      if (!this.references.includes(token.value)) this.references.push(token.value)
      return { kind: 'metric', metricKey: token.value }
    }
    if (token.kind === 'paren' && token.value === '(') {
      this.depth += 1
      if (this.depth > METRIC_FORMULA_MAX_DEPTH) {
        this.failure = `Formula nesting exceeds ${METRIC_FORMULA_MAX_DEPTH} levels`
        return null
      }
      this.position += 1
      const inner = this.parseExpression()
      if (this.failure !== null) return null
      const closing = this.current()
      if (closing === undefined || closing.kind !== 'paren' || closing.value !== ')') {
        this.failure = 'Formula is missing a closing parenthesis'
        return null
      }
      this.position += 1
      this.depth -= 1
      return inner
    }
    this.failure = `Unexpected token ${token.value} in formula`
    return null
  }
}

/**
 * Parse a derived-metric formula into an arithmetic expression tree.
 * @param formula - arithmetic expression over declared metric keys.
 * @returns expression tree and referenced metric keys, or a validation message.
 */
export function parseMetricFormula(formula: string): ParseMetricFormulaResult {
  if (formula.length === 0) return { ok: false, message: 'Formula must not be empty' }
  if (formula.length > METRIC_FORMULA_MAX_LENGTH) {
    return { ok: false, message: `Formula exceeds ${METRIC_FORMULA_MAX_LENGTH} characters` }
  }
  const tokenized = tokenizeFormula(formula)
  if (!tokenized.ok) return { ok: false, message: tokenized.message }
  if (tokenized.tokens.length === 0) return { ok: false, message: 'Formula must not be empty' }
  return new FormulaParser(tokenized.tokens).parse()
}

/** Result of evaluating a derived-metric formula over input metric values. */
export type MetricFormulaEvaluation =
  | { readonly status: 'OK'; readonly value: string }
  | { readonly status: 'MISSING'; readonly missing: readonly string[] }
  | { readonly status: 'DIVISION_BY_ZERO' }

function evaluateNode(node: MetricFormulaNode, values: ReadonlyMap<string, string>, workingScale: number): DecimalValue | 'DIVISION_BY_ZERO' {
  switch (node.kind) {
    case 'number': {
      const parsed = parseDecimal(node.value)
      if (parsed === null) throw new Error(`Unreachable: tokenized number ${node.value} did not parse`)
      return parsed
    }
    case 'metric': {
      const parsed = parseDecimal(values.get(node.metricKey) ?? '')
      if (parsed === null) throw new Error(`Unreachable: missing metric ${node.metricKey} reached evaluation`)
      return parsed
    }
    case 'unary': {
      const operand = evaluateNode(node.operand, values, workingScale)
      if (operand === 'DIVISION_BY_ZERO') return operand
      return node.operator === '-' ? { coefficient: -operand.coefficient, scale: operand.scale } : operand
    }
    case 'binary': {
      const left = evaluateNode(node.left, values, workingScale)
      if (left === 'DIVISION_BY_ZERO') return left
      const right = evaluateNode(node.right, values, workingScale)
      if (right === 'DIVISION_BY_ZERO') return right
      switch (node.operator) {
        case '+':
          return addDecimal(left, right)
        case '-':
          return subtractDecimal(left, right)
        case '*':
          return multiplyDecimal(left, right)
        case '/': {
          const quotient = divideDecimal(left, right, workingScale)
          return quotient ?? 'DIVISION_BY_ZERO'
        }
        default:
          throw new Error('Unreachable: unknown formula operator')
      }
    }
    default:
      throw new Error('Unreachable: unknown formula node')
  }
}

/**
 * Evaluate a parsed formula over metric values. Missing or non-decimal inputs
 * yield `MISSING`; division by zero yields `DIVISION_BY_ZERO`; the result is
 * rounded half away from zero to the requested precision.
 * @param node - parsed formula tree.
 * @param values - metric-key to decimal value map; missing keys are absent.
 * @param precision - output fractional digits.
 * @returns evaluation status and formatted decimal value when successful.
 */
export function evaluateMetricFormula(
  node: MetricFormulaNode,
  values: ReadonlyMap<string, string | null | undefined>,
  precision: number,
): MetricFormulaEvaluation {
  const missing: string[] = []
  const parsedValues = new Map<string, string>()
  for (const [key, value] of values) {
    if (value === null || value === undefined) {
      missing.push(key)
      continue
    }
    parsedValues.set(key, value)
  }
  const references = collectFormulaReferences(node)
  for (const key of references) {
    if (missing.includes(key)) continue
    if (!parsedValues.has(key)) {
      missing.push(key)
      continue
    }
    if (parseDecimal(parsedValues.get(key) ?? '') === null) missing.push(key)
  }
  if (missing.length > 0) return { status: 'MISSING', missing: [...new Set(missing)].sort() }
  const workingScale = precision + 6
  const evaluated = evaluateNode(node, parsedValues, workingScale)
  if (evaluated === 'DIVISION_BY_ZERO') return { status: 'DIVISION_BY_ZERO' }
  return { status: 'OK', value: formatDecimal(roundDecimal(evaluated, precision), precision) }
}

function collectFormulaReferences(node: MetricFormulaNode): string[] {
  const references: string[] = []
  const visit = (current: MetricFormulaNode): void => {
    switch (current.kind) {
      case 'number':
        return
      case 'metric':
        if (!references.includes(current.metricKey)) references.push(current.metricKey)
        return
      case 'unary':
        visit(current.operand)
        return
      case 'binary':
        visit(current.left)
        visit(current.right)
        return
      default:
        throw new Error('Unreachable: unknown formula node')
    }
  }
  visit(node)
  return references
}
