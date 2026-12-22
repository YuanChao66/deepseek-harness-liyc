/** Cordis logger adapter with risk-monitor log-level filtering. */
import type { Context } from '@deepseek-ai/cordis'
import type { DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { LoggerPort } from '@deepseek-ai/dsh-risk-monitor-application'

type LogLevel = DshRuntimeConfig['logLevel']

const LEVEL_RANK: Record<LogLevel, number> = {
  TRACE: 0,
  DEBUG: 1,
  INFO: 2,
  WARN: 3,
  ERROR: 4,
  FATAL: 4,
}

/** Writes risk-monitor log records through the Cordis logger. */
export class CordisLoggerAdapter implements LoggerPort {
  private readonly ctx: Context
  private readonly level: () => LogLevel

  /**
   * Create a Cordis logger adapter.
   * @param ctx - plugin context providing the Cordis logger.
   * @param level - current resolved log level.
   */
  constructor(ctx: Context, level: () => LogLevel) {
    this.ctx = ctx
    this.level = level
  }

  /**
   * Log a debug message.
   * @param message - message text.
   * @param meta - optional structured fields.
   */
  debug(message: string, meta?: Readonly<Record<string, unknown>>): void {
    if (LEVEL_RANK[this.level()] > LEVEL_RANK.DEBUG) return
    this.write('debug', message, meta)
  }

  /**
   * Log an informational message.
   * @param message - message text.
   * @param meta - optional structured fields.
   */
  info(message: string, meta?: Readonly<Record<string, unknown>>): void {
    if (LEVEL_RANK[this.level()] > LEVEL_RANK.INFO) return
    this.write('info', message, meta)
  }

  /**
   * Log a warning message.
   * @param message - message text.
   * @param meta - optional structured fields.
   */
  warn(message: string, meta?: Readonly<Record<string, unknown>>): void {
    if (LEVEL_RANK[this.level()] > LEVEL_RANK.WARN) return
    this.write('warn', message, meta)
  }

  /**
   * Log an error message.
   * @param message - message text.
   * @param meta - optional structured fields.
   */
  error(message: string, meta?: Readonly<Record<string, unknown>>): void {
    this.write('error', message, meta)
  }

  private write(method: 'debug' | 'info' | 'warn' | 'error', message: string, meta?: Readonly<Record<string, unknown>>): void {
    if (meta === undefined) {
      this.ctx.logger[method](message)
      return
    }
    this.ctx.logger[method](message, meta)
  }
}
