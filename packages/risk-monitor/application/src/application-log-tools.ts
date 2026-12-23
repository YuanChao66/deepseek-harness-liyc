/**
 * Business tool use cases for application logs: collect_application_logs
 * enqueues a durable collection task without executing a query, and
 * query_application_logs performs a read-only logical log-source query.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  canonicalizeJson,
  collectApplicationLogsInputSchema,
  queryApplicationLogsOutputSchema,
  type BusinessConfig,
  type LogSourceConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ApplicationLogQueryContext } from './application-log-query.ts'
import type { QueryApplicationLogsOutput } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { parseDurationMs } from './events.ts'
import type { ClockPort, IdGeneratorPort } from './ports.ts'
import type { PersistencePort } from './persistence.ts'
import { TaskManager } from './task-manager.ts'
import type { ToolUseCaseContext, ToolUseCasePort, ToolUseCaseResult } from './tool-service.ts'

const MAX_COLLECTION_ATTEMPTS = 2
const COLLECTION_DEADLINE_GRACE_MS = 30_000

/** Narrow read-only log query port used by the tool use case. */
export interface ApplicationLogQueryPort {
  /** Query one logical log source. */
  query(input: unknown, context: ApplicationLogQueryContext): Promise<QueryApplicationLogsOutput>
}

/** Dependencies of QueryApplicationLogsUseCase. */
export interface QueryApplicationLogsUseCaseDeps {
  /** Return the query service bound to live persistence, or null when unavailable. */
  getService(): ApplicationLogQueryPort | null
  /** Use case for all other business tools. */
  fallback: ToolUseCasePort
}

/**
 * Routes query_application_logs to the read-only log query service and
 * delegates every other tool to the wrapped use case.
 */
export class QueryApplicationLogsUseCase implements ToolUseCasePort {
  private readonly deps: QueryApplicationLogsUseCaseDeps

  /**
   * Create the routing use case.
   * @param deps - service provider and fallback use case.
   */
  constructor(deps: QueryApplicationLogsUseCaseDeps) {
    this.deps = deps
  }

  /**
   * Execute one tool invocation.
   * @param context - invocation context and validated input.
   * @returns query output and the logical log source reference.
   */
  async execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
    if (context.toolName !== 'query_application_logs') return this.deps.fallback.execute(context)
    const service = this.deps.getService()
    if (service === null) {
      throw new HarnessError('Risk-monitor persistence is not available', 'PERSISTENCE_ERROR')
    }
    const output = await service.query(context.input, {
      sessionId: context.sessionId,
      requestId: context.requestId,
      traceId: context.requestId,
    })
    const validated = queryApplicationLogsOutputSchema.parse(output)
    const logSourceId = typeof context.input.logSourceId === 'string' ? context.input.logSourceId : ''
    return {
      output: { ...validated },
      objectRefs: logSourceId.length > 0 ? [{ type: 'log_source', id: logSourceId }] : [],
    }
  }
}

/** Dependencies of CollectApplicationLogsUseCase. */
export interface CollectApplicationLogsUseCaseDeps {
  /** Return the live persistence port, or null when unavailable. */
  getPersistence(): PersistencePort | null
  /** Load and validate the active business configuration. */
  loadConfig(): Promise<BusinessConfig>
  /** Active configuration snapshot identifier, or null before activation. */
  getConfigSnapshotId(): string | null
  /** Clock source. */
  clock: ClockPort
  /** Identifier source. */
  idGenerator: IdGeneratorPort
  /** Use case for all other business tools. */
  fallback: ToolUseCasePort
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/**
 * Routes collect_application_logs to a durable collection task. The tool only
 * validates the logical log source and enqueues a task; it never queries the
 * source, writes log files, or advances a checkpoint.
 */
export class CollectApplicationLogsUseCase implements ToolUseCasePort {
  private readonly deps: CollectApplicationLogsUseCaseDeps

  /**
   * Create the routing use case.
   * @param deps - persistence, configuration, and fallback use case.
   */
  constructor(deps: CollectApplicationLogsUseCaseDeps) {
    this.deps = deps
  }

  /**
   * Execute one tool invocation.
   * @param context - invocation context and validated input.
   * @returns async task acceptance output and the logical log source reference.
   */
  async execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
    if (context.toolName !== 'collect_application_logs') return this.deps.fallback.execute(context)
    const parsed = collectApplicationLogsInputSchema.safeParse(context.input)
    if (!parsed.success) {
      throw new HarnessError(
        `Invalid collect_application_logs input: ${parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}`,
        'VALIDATION_ERROR',
      )
    }
    const input = parsed.data
    const config = await this.deps.loadConfig()
    const logSource: LogSourceConfig | undefined = config.logSources.find(source => source.logSourceId === input.logSourceId)
    if (logSource === undefined) {
      throw new HarnessError(`Log source not found: ${input.logSourceId}`, 'NOT_FOUND')
    }
    if (logSource.type !== 'MYSQL_LOG_TABLE') {
      throw new HarnessError('SSH_FILE log sources are query-only and are not scheduled for collection', 'VALIDATION_ERROR')
    }
    if (!logSource.enabled) {
      throw new HarnessError(`Log source is disabled: ${input.logSourceId}`, 'VALIDATION_ERROR')
    }
    const persistence = this.deps.getPersistence()
    if (persistence === null) {
      throw new HarnessError('Risk-monitor persistence is not available', 'PERSISTENCE_ERROR')
    }
    const configSnapshotId = this.deps.getConfigSnapshotId()
    if (configSnapshotId === null) {
      throw new HarnessError('Configuration snapshot is not active', 'PLUGIN_NOT_READY')
    }
    const acceptedAt = this.deps.clock.now()
    const nowMs = Date.parse(acceptedAt)
    if (Number.isNaN(nowMs)) {
      throw new HarnessError('Clock returned an invalid timestamp', 'INTERNAL_ERROR')
    }
    const windowMs = parseDurationMs(config.schedule.window)
    const window = input.range ?? {
      start: new Date(nowMs - windowMs).toISOString(),
      end: new Date(nowMs).toISOString(),
    }
    const inputHash = sha256Hex(canonicalizeJson({ logSourceId: input.logSourceId, window, mode: input.mode }))
    const timeoutMs = logSource.timeoutMs ?? 10_000
    const deadlineAt = new Date(nowMs + timeoutMs * MAX_COLLECTION_ATTEMPTS + COLLECTION_DEADLINE_GRACE_MS).toISOString()
    const taskManager = new TaskManager({
      writeTransaction: action => persistence.runWriteTransaction(action),
      clock: this.deps.clock,
      idGenerator: this.deps.idGenerator,
      concurrency: config.concurrency,
    })
    const result = await taskManager.enqueue({
      kind: 'non_periodic',
      triggerId: `application_log:${input.logSourceId}:${input.mode}:${window.start}:${window.end}`,
      window,
      taskType: 'COLLECTION',
      sourceId: input.logSourceId,
      mode: input.mode,
      inputHash,
      configSnapshotId,
      maxAttempts: MAX_COLLECTION_ATTEMPTS,
      deadlineAt,
    })
    const output = {
      taskId: result.task.taskId,
      status: result.task.status,
      reused: result.reused,
      idempotencyKeyHash: result.task.idempotencyKeyHash,
      configSnapshotId: result.task.configSnapshotId,
      acceptedAt,
    }
    return { output, objectRefs: [{ type: 'log_source', id: input.logSourceId }] }
  }
}
