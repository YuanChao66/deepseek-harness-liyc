/** Registers the eleven business tools through the Host tools registry. */
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import type { LoggerPort, ToolRegistrarPort } from '@deepseek-ai/dsh-risk-monitor-application'
import type { ToolDefinition } from '@deepseek-ai/dsh-tools'

/** Minimal tool registry surface provided by the Host tools service. */
export interface ToolRegistryPort {
  /**
   * Register one tool and return its disposer.
   * @param tool - tool definition.
   * @returns disposer that removes the tool.
   */
  register(tool: ToolDefinition): () => void
}

/** Registers and unregisters every risk-monitor business tool. */
export class ToolRegistrar implements ToolRegistrarPort {
  private readonly registry: ToolRegistryPort
  private readonly definitions: readonly ToolDefinition[]
  private readonly logger: LoggerPort
  private disposers: (() => void)[] = []
  private registered = false

  /**
   * Create a tool registrar.
   * @param registry - Host tool registry, normally ctx.tools.
   * @param definitions - the eleven business tool definitions.
   * @param logger - structured logger.
   */
  constructor(registry: ToolRegistryPort, definitions: readonly ToolDefinition[], logger: LoggerPort) {
    this.registry = registry
    this.definitions = definitions
    this.logger = logger
  }

  /** Whether the tools are currently registered by this registrar. */
  get isRegistered(): boolean {
    return this.registered
  }

  /**
   * Register every business tool in declaration order.
   * @returns completion after all tools are registered.
   */
  registerAll(): Promise<void> {
    if (this.registered) {
      return Promise.reject(new HarnessError('Risk-monitor tools are already registered', 'RISK_MONITOR_LIFECYCLE_FAILED'))
    }
    const disposers: (() => void)[] = []
    try {
      for (const definition of this.definitions) {
        disposers.push(this.registry.register(definition))
      }
    } catch (error) {
      for (const dispose of disposers.reverse()) {
        try {
          dispose()
        } catch (disposeError) {
          this.logger.warn('risk-monitor tool rollback failed', {
            error: errorMessage(disposeError),
          })
        }
      }
      return Promise.reject(error instanceof Error ? error : new Error(String(error)))
    }
    this.disposers = disposers
    this.registered = true
    this.logger.info('risk-monitor tools registered', { count: this.disposers.length })
    return Promise.resolve()
  }

  /**
   * Unregister every tool in reverse registration order. Idempotent.
   * @returns completion after all disposers ran.
   */
  unregisterAll(): Promise<void> {
    const disposers = this.disposers
    this.disposers = []
    this.registered = false
    for (const dispose of [...disposers].reverse()) {
      try {
        dispose()
      } catch (error) {
        this.logger.warn('risk-monitor tool unregister failed', {
          error: errorMessage(error),
        })
      }
    }
    if (disposers.length > 0) {
      this.logger.info('risk-monitor tools unregistered', { count: disposers.length })
    }
    return Promise.resolve()
  }
}
