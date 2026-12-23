import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import type { ObjectRef, ToolEnvelope, ToolErrorCode, ToolName } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  CONTRACT_SCHEMA_VERSION,
  TOOL_ERROR_CODE_VALUES,
  TOOL_INPUT_SCHEMAS,
  canonicalizeJson,
  isRetryableErrorCode,
  toolEnvelopeSchema,
  toolErrorCodeSchema,
  validateToolInput,
  validateToolOutput,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import type { AuditPort, ClockPort, IdGeneratorPort, LoggerPort, ReadinessPort } from './ports.ts'

/** Result returned by a business tool use case. */
export interface ToolUseCaseResult {
  /** Tool-specific output object. */
  output: Record<string, unknown>
  /** Optional warnings surfaced in envelope metadata. */
  warnings?: readonly string[]
  /** Optional audited object references. */
  objectRefs?: readonly ObjectRef[]
}

/** Context passed to a business tool use case. */
export interface ToolUseCaseContext {
  /** Request identifier for this invocation. */
  requestId: string
  /** Business tool name. */
  toolName: ToolName
  /** Calling Agent session identifier. */
  sessionId: string
  /** Validated tool input. */
  input: Record<string, unknown>
}

/** Business tool use case seam implemented by later tickets. */
export interface ToolUseCasePort {
  /**
   * Execute one validated business tool invocation.
   * @param context - invocation context and validated input.
   * @returns output and optional audit metadata.
   */
  execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult>
}

/** Dependencies of the tool invocation service. */
export interface ToolServiceDeps {
  /** Readiness gate; tools reject calls until recovery completes. */
  readonly readiness: ReadinessPort
  /** Business use cases. */
  readonly useCases: ToolUseCasePort
  /** Audit sink. */
  readonly audit: AuditPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger. */
  readonly logger: LoggerPort
  /** Resolves the active configuration snapshot identifier for envelopes and audit records. */
  readonly configSnapshotIdProvider?: () => string | null
}

/**
 * Validate, gate, audit, and envelope one business tool invocation.
 */
export class ToolService {
  private readonly deps: ToolServiceDeps

  /**
   * Create a tool invocation service.
   * @param deps - service dependencies.
   */
  constructor(deps: ToolServiceDeps) {
    this.deps = deps
  }

  /**
   * Invoke one business tool and return a contract-valid envelope.
   * @param toolName - business tool name.
   * @param rawInput - unvalidated tool input.
   * @param sessionId - calling Agent session identifier.
   * @returns the unified tool envelope.
   */
  async invoke(toolName: ToolName, rawInput: unknown, sessionId: string): Promise<ToolEnvelope> {
    const requestId = this.deps.idGenerator.nextId('req')
    const traceId = this.deps.idGenerator.nextId('trace')
    const at = this.deps.clock.now()
    const paramsHash = hashParams(rawInput)

    if (!this.deps.readiness.isReady()) {
      const auditId = await this.writeAudit({
        toolName, sessionId, paramsHash, at, traceId, requestId,
        resultStatus: 'REJECTED',
        objectRefs: [],
      })
      return this.failedEnvelope({
        toolName, requestId, auditId, at,
        code: 'PLUGIN_NOT_READY',
        message: 'risk-monitor host is not ready; recovery is not complete',
        field: null,
        details: null,
      })
    }

    const inputIssues = validateToolInput(toolName, rawInput)
    if (inputIssues.length > 0) {
      const auditId = await this.writeAudit({
        toolName, sessionId, paramsHash, at, traceId, requestId,
        resultStatus: 'REJECTED',
        objectRefs: [],
      })
      const first = inputIssues[0]
      const overLogRange = toolName === 'query_application_logs'
        && inputIssues.some(issue => issue.path === 'range' && issue.message.includes('must not exceed 24 hours'))
      return this.failedEnvelope({
        toolName, requestId, auditId, at,
        code: overLogRange ? 'LIMIT_EXCEEDED' : 'VALIDATION_ERROR',
        message: first === undefined ? 'Invalid tool input' : `${first.path}: ${first.message}`,
        field: first === undefined ? null : first.path.length === 0 ? null : first.path,
        details: { issues: inputIssues },
      })
    }

    const parsed = TOOL_INPUT_SCHEMAS[toolName].safeParse(rawInput)
    if (!parsed.success) {
      const auditId = await this.writeAudit({
        toolName, sessionId, paramsHash, at, traceId, requestId,
        resultStatus: 'REJECTED',
        objectRefs: [],
      })
      return this.failedEnvelope({
        toolName, requestId, auditId, at,
        code: 'VALIDATION_ERROR',
        message: 'Invalid tool input',
        field: null,
        details: null,
      })
    }
    const input: Record<string, unknown> = Object.fromEntries(Object.entries(parsed.data))

    try {
      const result = await this.deps.useCases.execute({ requestId, toolName, sessionId, input })
      const outputIssues = validateToolOutput(toolName, result.output)
      if (outputIssues.length > 0) {
        const auditId = await this.writeAudit({
          toolName, sessionId, paramsHash, at, traceId, requestId,
          resultStatus: 'FAILED',
          objectRefs: result.objectRefs ?? [],
        })
        return this.failedEnvelope({
          toolName, requestId, auditId, at,
          code: 'INTERNAL_ERROR',
          message: 'Tool output failed contract validation',
          field: null,
          details: { issues: outputIssues },
        })
      }
      const auditId = await this.writeAudit({
        toolName, sessionId, paramsHash, at, traceId, requestId,
        resultStatus: 'SUCCESS',
        objectRefs: result.objectRefs ?? [],
      })
      return toolEnvelopeSchema.parse({
        ok: true,
        data: result.output,
        error: null,
        meta: {
          requestId,
          toolName,
          schemaVersion: CONTRACT_SCHEMA_VERSION,
          auditRef: auditId,
          idempotencyKeyHash: null,
          reused: false,
          configSnapshotId: this.currentConfigSnapshotId(),
          warnings: [...(result.warnings ?? [])],
        },
      })
    } catch (error) {
      const auditId = await this.writeAudit({
        toolName, sessionId, paramsHash, at, traceId, requestId,
        resultStatus: 'FAILED',
        objectRefs: [],
      })
      if (error instanceof HarnessError) {
        const parsedCode = toolErrorCodeSchema.safeParse(error.code)
        const code: ToolErrorCode = parsedCode.success ? parsedCode.data : 'INTERNAL_ERROR'
        return this.failedEnvelope({
          toolName, requestId, auditId, at,
          code,
          message: error.message,
          field: null,
          details: code === 'INTERNAL_ERROR' && parsedCode.success ? null : { causeCode: error.code },
        })
      }
      this.deps.logger.error('risk-monitor tool use case failed', { toolName, error: errorMessage(error) })
      return this.failedEnvelope({
        toolName, requestId, auditId, at,
        code: 'INTERNAL_ERROR',
        message: 'Internal risk-monitor error',
        field: null,
        details: null,
      })
    }
  }

  private async writeAudit(input: {
    toolName: ToolName
    sessionId: string
    paramsHash: string
    at: string
    traceId: string
    requestId: string
    resultStatus: 'SUCCESS' | 'REJECTED' | 'FAILED'
    objectRefs: readonly ObjectRef[]
  }): Promise<string> {
    const auditId = this.deps.idGenerator.nextId('audit')
    const configSnapshotId = this.currentConfigSnapshotId()
    try {
      const record = buildAuditRecord({
        auditId,
        actorType: 'AGENT',
        actorId: input.sessionId,
        action: input.toolName,
        objectRefs: input.objectRefs,
        paramsHash: input.paramsHash,
        resultStatus: input.resultStatus,
        at: input.at,
        traceId: input.traceId,
        requestId: input.requestId,
        configSnapshotId,
      })
      await this.deps.audit.write(record)
    } catch (error) {
      this.deps.logger.error('risk-monitor audit write failed', {
        toolName: input.toolName,
        auditId,
        error: errorMessage(error),
      })
    }
    return auditId
  }

  private failedEnvelope(input: {
    toolName: ToolName
    requestId: string
    auditId: string
    at: string
    code: ToolErrorCode
    message: string
    field: string | null
    details: Record<string, unknown> | null
  }): ToolEnvelope {
    const configSnapshotId = this.currentConfigSnapshotId()
    return toolEnvelopeSchema.parse({
      ok: false,
      data: null,
      error: {
        code: input.code,
        message: input.message,
        retryable: isRetryableErrorCode(input.code),
        field: input.field,
        details: input.details,
      },
      meta: {
        requestId: input.requestId,
        toolName: input.toolName,
        schemaVersion: CONTRACT_SCHEMA_VERSION,
        auditRef: input.auditId,
        idempotencyKeyHash: null,
        reused: false,
        configSnapshotId,
        warnings: [],
      },
    })
  }

  private currentConfigSnapshotId(): string | null {
    return this.deps.configSnapshotIdProvider?.() ?? null
  }
}

function hashParams(value: unknown): string {
  let canonical: string
  try {
    canonical = canonicalizeJson(value)
  } catch (error) {
    const message = errorMessage(error)
    canonical = JSON.stringify({ unavailableCanonicalJson: message })
  }
  return createHash('sha256').update(canonical, 'utf8').digest('hex')
}

/** Keep the frozen error-code list referenced for contract drift detection. */
export const TOOL_ERROR_CODE_BASELINE = TOOL_ERROR_CODE_VALUES
