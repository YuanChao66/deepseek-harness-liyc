/**
 * Deterministic application-log helpers: errorClass mapping, PII redaction,
 * SSH line parsing with rotation/truncation/multiline/encoding handling, and
 * keyword parameter binding for predefined read-only query templates.
 */
import {
  LOG_LEVELS,
  validateCommandTemplateConfig,
  type CommandTemplateConfig,
  type LogSourceErrorClassRule,
  type PiiConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { SshBoundCommand } from './ssh-collection-ports.ts'

/** Maximum characters kept in a stored or returned log message. */
export const LOG_MESSAGE_MAX_CHARS = 2048

/** Default generic sensitive-value patterns redacted from log messages. */
const GENERIC_REDACTIONS: readonly { readonly pattern: RegExp; readonly replacement: string }[] = [
  { pattern: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/gu, replacement: '[REDACTED]' },
  { pattern: /\b\d{17}[\dXx]\b/gu, replacement: '[REDACTED]' },
  { pattern: /\b1[3-9]\d{9}\b/gu, replacement: '[REDACTED]' },
  { pattern: /\b\d{16,19}\b/gu, replacement: '[REDACTED]' },
]

/**
 * Redact generic sensitive values from text regardless of configured PII classes.
 * @param text - input text.
 * @returns text with email addresses, resident identity numbers, mobile numbers, and card numbers replaced by `[REDACTED]`.
 */
export function redactGenericSensitiveValues(text: string): string {
  let redacted = text
  for (const rule of GENERIC_REDACTIONS) redacted = redacted.replace(rule.pattern, rule.replacement)
  return redacted
}

/**
 * Redact configured PII fields and generic sensitive values from a log message.
 * @param message - raw log message text.
 * @param pii - log source PII classification.
 * @returns message with sensitive values replaced by `[REDACTED]`.
 */
export function redactApplicationLogMessage(message: string, pii: PiiConfig): string {
  let redacted = message
  for (const entry of pii.classes) {
    if (entry.redaction === 'NONE') continue
    for (const field of entry.fields) {
      if (field === 'message' || field === '*') {
        redacted = redactGenericSensitiveValues(redacted)
      }
      const escaped = field.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')
      redacted = redacted.replace(new RegExp(`\\b${escaped}\\s*[=:]\\s*\\S+`, 'gu'), `${field}=[REDACTED]`)
    }
  }
  return redacted
}

/**
 * Truncate a message to the maximum stored length.
 * @param message - message text.
 * @returns message no longer than {@link LOG_MESSAGE_MAX_CHARS}.
 */
export function truncateLogMessage(message: string): string {
  return message.length > LOG_MESSAGE_MAX_CHARS ? message.slice(0, LOG_MESSAGE_MAX_CHARS) : message
}

/**
 * Map one log record to a controlled errorClass deterministically. The first
 * matching configured rule wins; all conditions of a rule must match.
 * @param level - log level.
 * @param logger - logger name.
 * @param message - message text.
 * @param rules - configured errorClass rules in priority order.
 * @returns matched errorClass, or null when no rule matches.
 */
export function mapErrorClass(
  level: string,
  logger: string,
  message: string,
  rules: readonly LogSourceErrorClassRule[],
): string | null {
  for (const rule of rules) {
    if (rule.level !== undefined && rule.level !== level) continue
    if (rule.loggerPrefix !== undefined && !logger.startsWith(rule.loggerPrefix)) continue
    if (rule.messageContains !== undefined && !rule.messageContains.every(needle => message.includes(needle))) continue
    return rule.errorClass
  }
  return null
}

/** Parsed SSH log entry before filtering and redaction. */
export interface ParsedSshLogEntry {
  /** Log timestamp as UTC ISO string. */
  readonly timestamp: string
  /** Normalized log level. */
  readonly level: string
  /** Logger name. */
  readonly logger: string
  /** Raw message text, including continuation lines. */
  readonly message: string
  /** Trace identifier, when present. */
  readonly traceId: string | null
}

/** Result of parsing one SSH file query output. */
export interface ParsedSshLogOutput {
  /** Parsed entries in file order. */
  readonly entries: readonly ParsedSshLogEntry[]
  /** Total non-empty lines examined. */
  readonly totalLines: number
  /** Lines that could not be parsed as a header or continuation. */
  readonly parseErrors: number
  /** True when the output starts with a continuation line, indicating rotation or truncation. */
  readonly truncatedHead: boolean
  /** True when a file-rotated marker line was present. */
  readonly rotationDetected: boolean
  /** True when a file-truncated marker line was present. */
  readonly truncationMarker: boolean
  /** True when the decoded output contains a Unicode replacement character. */
  readonly encodingReplacement: boolean
}

const LEVEL_ALIASES: Record<string, string> = {
  TRACE: 'TRACE',
  DEBUG: 'DEBUG',
  INFO: 'INFO',
  WARN: 'WARN',
  WARNING: 'WARN',
  ERROR: 'ERROR',
  FATAL: 'FATAL',
}

const LOG_HEADER_PATTERN = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?|\S+)\s+([A-Za-z]+)\s+(\S+)\s+(.*)$/u
const ROTATION_MARKER = '[risk-monitor:file-rotated]'
const TRUNCATION_MARKER = '[risk-monitor:file-truncated]'

/** Normalize a parsed log timestamp to a UTC ISO string, or null when invalid. */
function normalizeLogTimestamp(raw: string): string | null {
  let normalized = raw.trim().replace(',', '.')
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/u.test(normalized)) normalized = normalized.replace(' ', 'T')
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/u.test(normalized)) normalized = `${normalized}Z`
  const parsed = Date.parse(normalized)
  if (Number.isNaN(parsed)) return null
  return new Date(parsed).toISOString()
}

/**
 * Parse SSH log output lines. A line beginning with timestamp, level, and logger
 * opens a new entry; subsequent lines that do not match are appended to the
 * current message. Marker lines report file rotation or truncation. Invalid
 * lines before the first header indicate a truncated head.
 * @param stdout - decoded command output.
 * @returns parsed entries and anomaly flags.
 */
export function parseSshLogOutput(stdout: string): ParsedSshLogOutput {
  const entries: ParsedSshLogEntry[] = []
  let totalLines = 0
  let parseErrors = 0
  let truncatedHead = false
  let rotationDetected = false
  let truncationMarker = false
  let current: { timestamp: string; level: string; logger: string; message: string; traceId: string | null } | null = null
  const flush = (): void => {
    if (current !== null) {
      entries.push(current)
      current = null
    }
  }
  for (const rawLine of stdout.split(/\r?\n/u)) {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    if (line.trim().length === 0) continue
    totalLines += 1
    if (line.trim() === ROTATION_MARKER) {
      rotationDetected = true
      continue
    }
    if (line.trim() === TRUNCATION_MARKER) {
      truncationMarker = true
      continue
    }
    const match = LOG_HEADER_PATTERN.exec(line)
    const timestamp = match === null ? null : normalizeLogTimestamp(match[1] ?? '')
    const level = match === null ? null : (LEVEL_ALIASES[(match[2] ?? '').toUpperCase()] ?? null)
    if (match !== null && timestamp !== null && level !== null && (LOG_LEVELS as readonly string[]).includes(level)) {
      flush()
      let rest = match[4] ?? ''
      let traceId: string | null = null
      const traceMatch = /^(?:traceId=|trace=|\[traceId=)([^\s\]]+)\]?\s+/u.exec(rest)
      if (traceMatch !== null) {
        traceId = traceMatch[1] ?? null
        rest = rest.slice(traceMatch[0].length)
      }
      current = { timestamp, level, logger: match[3] ?? 'unknown', message: rest, traceId }
      continue
    }
    if (current === null) {
      truncatedHead = true
      parseErrors += 1
      continue
    }
    current.message = current.message.length === 0 ? line : `${current.message}\n${line}`
  }
  flush()
  return {
    entries,
    totalLines,
    parseErrors,
    truncatedHead,
    rotationDetected,
    truncationMarker,
    encodingReplacement: stdout.includes('\uFFFD'),
  }
}

/**
 * Bind a keyword filter value into a predefined read-only SSH log query
 * template. Only the declared `keyword` placeholder is bound; the value is
 * literal data, may contain path separators and shell metacharacters, and is
 * rejected only for control characters. The SSH transport single-quotes every
 * argv token, so the value is never interpreted by the remote shell.
 * @param template - configured command template.
 * @param keyword - literal keyword filter, or empty to match all lines.
 * @returns bound argv and resource limits.
 */
export function bindLogQueryCommand(template: CommandTemplateConfig, keyword: string): SshBoundCommand {
  const issues = validateCommandTemplateConfig(template)
  if (issues.length > 0) {
    throw new Error(`Log query template ${template.commandTemplateId} is invalid: ${issues.map(issue => issue.code).join(', ')}`)
  }
  if (keyword.length > 256 || /[\u0000-\u001f\u007f]/u.test(keyword)) {
    throw new Error('Keyword must be at most 256 characters without control characters')
  }
  const declared = Array.isArray(template.params) ? template.params : []
  for (const param of declared) {
    if (param.name !== 'keyword' && param.required) {
      throw new Error(`Log query template ${template.commandTemplateId} requires unsupported parameter ${param.name}`)
    }
  }
  const argv: string[] = []
  for (const arg of template.command) {
    const placeholders = [...arg.matchAll(/\{([a-z][A-Za-z0-9_]*)\}/gu)].map(match => match[1] ?? '')
    if (placeholders.length === 0) {
      argv.push(arg)
      continue
    }
    let bound = arg
    for (const name of placeholders) {
      if (name !== 'keyword') throw new Error(`Log query template ${template.commandTemplateId} references unsupported parameter ${name}`)
      bound = bound.replaceAll('{keyword}', keyword)
    }
    argv.push(bound)
  }
  return {
    commandTemplateId: template.commandTemplateId,
    templateVersion: template.version,
    argv,
    timeoutMs: template.timeoutMs,
    maxBytes: template.maxBytes,
  }
}
