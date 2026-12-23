/**
 * Exact decimal arithmetic for metric values. Metric amounts and rates are
 * computed on bigint coefficients and decimal scales so binary floating point
 * never becomes the storage or comparison basis.
 */

/** Decimal number represented as `coefficient * 10^-scale`. */
export interface DecimalValue {
  /** Signed integer coefficient. */
  readonly coefficient: bigint
  /** Number of digits after the decimal point. */
  readonly scale: number
}

const DECIMAL_TEXT_PATTERN = /^(-?)(\d+)(?:\.(\d+))?$/u

function powerOfTen(exponent: number): bigint {
  if (exponent < 0 || !Number.isInteger(exponent)) {
    throw new RangeError(`Decimal exponent must be a non-negative integer, received ${exponent}`)
  }
  return 10n ** BigInt(exponent)
}

function alignScales(left: DecimalValue, right: DecimalValue): { left: bigint; right: bigint; scale: number } {
  const scale = Math.max(left.scale, right.scale)
  return {
    left: left.coefficient * powerOfTen(scale - left.scale),
    right: right.coefficient * powerOfTen(scale - right.scale),
    scale,
  }
}

function divideRound(numerator: bigint, denominator: bigint): bigint {
  if (denominator === 0n) throw new RangeError('Decimal division by zero')
  const negative = numerator < 0n
  const absoluteNumerator = negative ? -numerator : numerator
  const absoluteDenominator = denominator < 0n ? -denominator : denominator
  const quotient = absoluteNumerator / absoluteDenominator
  const remainder = absoluteNumerator % absoluteDenominator
  const rounded = remainder * 2n >= absoluteDenominator ? quotient + 1n : quotient
  return negative ? -rounded : rounded
}

/**
 * Parse a plain decimal string into a decimal value.
 * @param text - decimal text such as `-12.50`; exponent notation is rejected.
 * @returns parsed decimal, or null when the text is not a plain decimal.
 */
export function parseDecimal(text: string): DecimalValue | null {
  const match = DECIMAL_TEXT_PATTERN.exec(text.trim())
  if (match === null) return null
  const integerPart = match[2] ?? ''
  const fractionPart = match[3] ?? ''
  const digits = `${integerPart}${fractionPart}`
  const coefficient = BigInt(digits) * (match[1] === '-' ? -1n : 1n)
  return { coefficient, scale: fractionPart.length }
}

/**
 * Add two decimal values exactly.
 * @param left - first operand.
 * @param right - second operand.
 * @returns exact sum.
 */
export function addDecimal(left: DecimalValue, right: DecimalValue): DecimalValue {
  const aligned = alignScales(left, right)
  return { coefficient: aligned.left + aligned.right, scale: aligned.scale }
}

/**
 * Subtract two decimal values exactly.
 * @param left - minuend.
 * @param right - subtrahend.
 * @returns exact difference.
 */
export function subtractDecimal(left: DecimalValue, right: DecimalValue): DecimalValue {
  const aligned = alignScales(left, right)
  return { coefficient: aligned.left - aligned.right, scale: aligned.scale }
}

/**
 * Multiply two decimal values exactly.
 * @param left - first factor.
 * @param right - second factor.
 * @returns exact product.
 */
export function multiplyDecimal(left: DecimalValue, right: DecimalValue): DecimalValue {
  return { coefficient: left.coefficient * right.coefficient, scale: left.scale + right.scale }
}

/**
 * Divide two decimal values, rounding half away from zero at the requested scale.
 * @param left - dividend.
 * @param right - divisor.
 * @param scale - number of fractional digits in the result.
 * @returns quotient, or null when the divisor is zero.
 */
export function divideDecimal(left: DecimalValue, right: DecimalValue, scale: number): DecimalValue | null {
  if (right.coefficient === 0n) return null
  const exponent = scale + right.scale - left.scale
  if (exponent >= 0) {
    return {
      coefficient: divideRound(left.coefficient * powerOfTen(exponent), right.coefficient),
      scale,
    }
  }
  return {
    coefficient: divideRound(left.coefficient, right.coefficient * powerOfTen(-exponent)),
    scale,
  }
}

/**
 * Compare two decimal values numerically.
 * @param left - first operand.
 * @param right - second operand.
 * @returns negative when left is smaller, zero when equal, positive when larger.
 */
export function compareDecimal(left: DecimalValue, right: DecimalValue): number {
  const aligned = alignScales(left, right)
  if (aligned.left < aligned.right) return -1
  if (aligned.left > aligned.right) return 1
  return 0
}

/**
 * Round a decimal value half away from zero to a fixed number of fractional digits.
 * @param value - value to round.
 * @param precision - number of fractional digits to keep.
 * @returns rounded decimal with `scale === precision`.
 */
export function roundDecimal(value: DecimalValue, precision: number): DecimalValue {
  if (!Number.isInteger(precision) || precision < 0) {
    throw new RangeError(`Decimal precision must be a non-negative integer, received ${precision}`)
  }
  if (value.scale <= precision) {
    return { coefficient: value.coefficient * powerOfTen(precision - value.scale), scale: precision }
  }
  return {
    coefficient: divideRound(value.coefficient, powerOfTen(value.scale - precision)),
    scale: precision,
  }
}

/**
 * Format a decimal value with exactly the requested fractional digits.
 * @param value - value to format.
 * @param precision - number of fractional digits in the output.
 * @returns plain decimal string without exponent notation.
 */
export function formatDecimal(value: DecimalValue, precision: number): string {
  const rounded = roundDecimal(value, precision)
  const negative = rounded.coefficient < 0n
  const digits = (negative ? -rounded.coefficient : rounded.coefficient).toString()
  if (precision === 0) return `${negative ? '-' : ''}${digits}`
  const padded = digits.padStart(precision + 1, '0')
  const integerPart = padded.slice(0, padded.length - precision)
  const fractionPart = padded.slice(padded.length - precision)
  return `${negative ? '-' : ''}${integerPart}.${fractionPart}`
}

/**
 * Format a decimal value with the minimal number of fractional digits, removing trailing zeros.
 * @param value - value to format.
 * @returns plain decimal string.
 */
export function canonicalDecimalString(value: DecimalValue): string {
  const negative = value.coefficient < 0n
  const digits = (negative ? -value.coefficient : value.coefficient).toString().padStart(value.scale + 1, '0')
  const integerPart = value.scale === 0 ? digits : digits.slice(0, digits.length - value.scale)
  const fractionPart = value.scale === 0 ? '' : digits.slice(digits.length - value.scale).replace(/0+$/u, '')
  const magnitude = fractionPart.length === 0 ? integerPart : `${integerPart}.${fractionPart}`
  return `${negative ? '-' : ''}${magnitude}`
}
