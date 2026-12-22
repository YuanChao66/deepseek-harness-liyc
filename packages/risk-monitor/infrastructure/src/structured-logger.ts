/** Structured JSONL logger with log-level filtering, redaction, rotation, and quota limits. */
import { appendFileSync, existsSync, mkdirSync, renameSync, rmSync, statSync } from 'node:fs'
import { dirname } from 'node:path'
import { errorMessage } from '@deepseek-ai/dsh-error'
import type { LoggerPort, PiiRedactorPort } from '@deepseek-ai/dsh-risk-monitor-application'
import type { DshLoggingConfig, DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'

type LogLevel = DshRuntimeConfig['logLevel']

const LEVEL_RANK: Record<LogLevel, number> = {
  TRACE: 0,
  DEBUG: 1,
  INFO: 2,
  WARN: 3,
  ERROR: 4,
  FATAL: 4,
}

/** Options for the structured JSONL logger adapter. */
export interface StructuredJsonlLoggerOptions {
  /** Returns the current JSONL log file path, or null before configuration resolves. */
  readonly filePath: () => string | null
  /** Returns the current log level. */
  readonly level: () => LogLevel
  /** Returns rotation and quota limits, or null before configuration resolves. */
  readonly rotation: () => DshLoggingConfig | null
  /** Returns the PII redactor applied to every record, or null when none is available. */
  readonly redactor: () => PiiRedactorPort | null
  /** Optional mirror sink such as the Cordis logger. */
  readonly mirror?: LoggerPort
}

/**
 * Write one JSON object per line with the required correlation fields and
 * redact message and metadata before they reach disk. Rotation keeps at most
 * maxFiles files of maxFileBytes each, including the active file.
 */
export class StructuredJsonlLoggerAdapter implements LoggerPort {
  private readonly options: StructuredJsonlLoggerOptions

  /**
   * Create a structured JSONL logger.
   * @param options - file location, level, rotation, and redaction providers.
   */
  constructor(options: StructuredJsonlLoggerOptions) {
    this.options = options
  }

  /** @param message - message text. @param meta - optional structured fields. */
  debug(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.write('DEBUG', message, meta)
  }

  /** @param message - message text. @param meta - optional structured fields. */
  info(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.write('INFO', message, meta)
  }

  /** @param message - message text. @param meta - optional structured fields. */
  warn(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.write('WARN', message, meta)
  }

  /** @param message - message text. @param meta - optional structured fields. */
  error(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.write('ERROR', message, meta)
  }

  private write(level: LogLevel, message: string, meta?: Readonly<Record<string, unknown>>): void {
    if (LEVEL_RANK[this.options.level()] > LEVEL_RANK[level]) return
    const { safeMessage, safeMeta } = this.redact(message, meta)
    if (this.options.mirror !== undefined) {
      const method = level === 'DEBUG' || level === 'TRACE' ? 'debug' : level === 'INFO' ? 'info' : level === 'WARN' ? 'warn' : 'error'
      this.options.mirror[method](safeMessage, safeMeta)
    }
    const filePath = this.options.filePath()
    const rotation = this.options.rotation()
    if (filePath === null || rotation === null) return
    const record = this.buildRecord(level, safeMessage, safeMeta)
    const line = `${JSON.stringify(record)}\n`
    try {
      this.appendWithRotation(filePath, line, rotation)
    } catch (error) {
      if (this.options.mirror !== undefined) {
        this.options.mirror.error('risk-monitor structured log write failed', { error: errorMessage(error) })
      }
    }
  }

  private redact(message: string, meta?: Readonly<Record<string, unknown>>): { safeMessage: string; safeMeta: Record<string, unknown> } {
    const redactor = this.options.redactor()
    if (redactor === null) return { safeMessage: message, safeMeta: meta === undefined ? {} : { ...meta } }
    try {
      const safeMessage = redactor.redactText(message)
      const safeMeta = meta === undefined ? {} : this.asRecord(redactor.redactValue(meta))
      return { safeMessage, safeMeta }
    } catch (error) {
      return { safeMessage: '[REDACTED]', safeMeta: { redactionError: errorMessage(error) } }
    }
  }

  private buildRecord(level: LogLevel, safeMessage: string, safeMeta: Record<string, unknown>): Record<string, unknown> {
    const record: Record<string, unknown> = {
      ...safeMeta,
      timestamp: new Date().toISOString(),
      level,
      message: safeMessage,
      traceId: typeof safeMeta.traceId === 'string' ? safeMeta.traceId : null,
      correlationId: typeof safeMeta.correlationId === 'string' ? safeMeta.correlationId : null,
      taskId: typeof safeMeta.taskId === 'string' ? safeMeta.taskId : null,
      cycleId: typeof safeMeta.cycleId === 'string' ? safeMeta.cycleId : null,
      configSnapshotId: typeof safeMeta.configSnapshotId === 'string' ? safeMeta.configSnapshotId : null,
    }
    return record
  }

  private asRecord(value: unknown): Record<string, unknown> {
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) return Object.fromEntries(Object.entries(value))
    return { value }
  }

  private appendWithRotation(filePath: string, line: string, rotation: DshLoggingConfig): void {
    const directory = dirname(filePath)
    mkdirSync(directory, { recursive: true, mode: 0o700 })
    const lineBytes = Buffer.byteLength(line, 'utf8')
    if (existsSync(filePath) && statSync(filePath).size + lineBytes > rotation.maxFileBytes) {
      this.rotate(filePath, rotation.maxFiles)
    }
    appendFileSync(filePath, line, { encoding: 'utf8', mode: 0o600 })
  }

  private rotate(filePath: string, maxFiles: number): void {
    if (maxFiles <= 1) {
      rmSync(filePath, { force: true })
      return
    }
    rmSync(`${filePath}.${maxFiles - 1}`, { force: true })
    for (let index = maxFiles - 2; index >= 1; index -= 1) {
      const source = `${filePath}.${index}`
      if (existsSync(source)) renameSync(source, `${filePath}.${index + 1}`)
    }
    renameSync(filePath, `${filePath}.1`)
  }
}
