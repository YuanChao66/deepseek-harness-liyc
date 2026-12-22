/** Administrator command handler dispatching all nine operations to application-layer use cases. */
import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  adminCommandFileSchema,
  adminCommandResultSchema,
  adminCommandSchema,
  canonicalizeJson,
  checkAdminReplay,
  configReloadPayloadSchema,
  configRollbackPayloadSchema,
  cycleCatchupPayloadSchema,
  proposalReviewRecordPayloadSchema,
  riskCycleObserveStartPayloadSchema,
  riskCycleReasonPayloadSchema,
  taskCancelPayloadSchema,
  taskErrorSchema,
  unknownResolvePayloadSchema,
  validateAdminCommandPayload,
  type AdminCommand,
  type AdminCommandFile,
  type AdminCommandResult,
  type AdminNonce,
  type DshRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  resolveAdminCommandHandler,
  type AdminUseCaseOutcome,
} from './admin-use-cases.ts'
import { buildAuditRecord } from './audit.ts'
import type { ConfigService } from './config-service.ts'
import type { ConfigStorePort } from './config-store.ts'
import type { PersistencePort } from './persistence.ts'
import type { AuditPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'

/** Dependencies of the administrator command handler. */
export interface AdminCommandServiceDeps {
  /** Configuration service executing reload and rollback. */
  readonly configService: ConfigService
  /** Command, nonce, and audit store. */
  readonly store: ConfigStorePort
  /** Audit sink. */
  readonly audit: AuditPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger. */
  readonly logger: LoggerPort
  /** Current DSH runtime configuration, when resolved. */
  readonly runtimeConfig?: () => DshRuntimeConfig | null
  /** Authoritative persistence port for non-configuration use cases; absent in memory-only wiring. */
  readonly persistence?: () => PersistencePort | null
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

function schemaMessage(error: { issues: readonly { path: readonly PropertyKey[]; message: string }[] }): string {
  return error.issues.map(issue => `${issue.path.map(part => String(part)).join('.') || '<root>'}: ${issue.message}`).join('; ')
}

function toolError(code: string, message: string): AdminCommand['error'] {
  return taskErrorSchema.parse({ code, message, reasons: [] })
}

function commandOperator(raw: unknown): string {
  if (typeof raw !== 'object' || raw === null || !('operator' in raw)) return 'unknown'
  const operator = raw.operator
  return typeof operator === 'string' && operator.length > 0 ? operator : 'unknown'
}

function validateEnvelopeConsistency(command: AdminCommandFile): string | null {
  switch (command.operationType) {
    case 'CONFIG_RELOAD': {
      const payload = configReloadPayloadSchema.parse(command.payload)
      if (payload.expectedVersion !== command.expectedVersion || payload.reason !== command.reason) {
        return 'Command envelope does not match the CONFIG_RELOAD payload'
      }
      return null
    }
    case 'CONFIG_ROLLBACK': {
      const payload = configRollbackPayloadSchema.parse(command.payload)
      if (payload.reason !== command.reason) return 'Command envelope does not match the CONFIG_ROLLBACK payload'
      return null
    }
    case 'PROPOSAL_REVIEW_RECORD': {
      const payload = proposalReviewRecordPayloadSchema.parse(command.payload)
      if (payload.proposalVersion !== command.expectedVersion) {
        return 'Command envelope expectedVersion does not match the PROPOSAL_REVIEW_RECORD proposalVersion'
      }
      return null
    }
    case 'RISK_CYCLE_CLOSE':
    case 'RISK_CYCLE_REOPEN': {
      const payload = riskCycleReasonPayloadSchema.parse(command.payload)
      if (payload.expectedVersion !== command.expectedVersion) {
        return `Command envelope expectedVersion does not match the ${command.operationType} payload`
      }
      if (payload.reason !== command.reason) return `Command envelope reason does not match the ${command.operationType} payload`
      return null
    }
    case 'RISK_CYCLE_OBSERVE_START': {
      const payload = riskCycleObserveStartPayloadSchema.parse(command.payload)
      if (payload.expectedVersion !== command.expectedVersion) {
        return 'Command envelope expectedVersion does not match the RISK_CYCLE_OBSERVE_START payload'
      }
      if (payload.reason !== command.reason) return 'Command envelope reason does not match the RISK_CYCLE_OBSERVE_START payload'
      return null
    }
    case 'UNKNOWN_RESOLVE': {
      const payload = unknownResolvePayloadSchema.parse(command.payload)
      if (payload.expectedVersion !== command.expectedVersion) {
        return 'Command envelope expectedVersion does not match the UNKNOWN_RESOLVE payload'
      }
      return null
    }
    case 'CYCLE_CATCHUP': {
      const payload = cycleCatchupPayloadSchema.parse(command.payload)
      if (payload.reason !== command.reason) return 'Command envelope reason does not match the CYCLE_CATCHUP payload'
      return null
    }
    case 'TASK_CANCEL': {
      const payload = taskCancelPayloadSchema.parse(command.payload)
      if (payload.expectedVersion !== command.expectedVersion) {
        return 'Command envelope expectedVersion does not match the TASK_CANCEL payload'
      }
      if (payload.reason !== command.reason) return 'Command envelope reason does not match the TASK_CANCEL payload'
      return null
    }
    default:
      return `Unsupported administrator operation: ${String(command.operationType)}`
  }
}

/**
 * Administrator command handler. Transport authentication, ACL checks, and
 * signature verification are owned by the Host administrator adapter.
 */
export class AdminCommandService {
  private readonly configService: ConfigService
  private readonly store: ConfigStorePort
  private readonly audit: AuditPort
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort
  private readonly logger: LoggerPort
  private readonly runtimeConfig: () => DshRuntimeConfig | null
  private readonly persistence: () => PersistencePort | null

  /**
   * Create an administrator command handler.
   * @param deps - handler dependencies.
   */
  constructor(deps: AdminCommandServiceDeps) {
    this.configService = deps.configService
    this.store = deps.store
    this.audit = deps.audit
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
    this.logger = deps.logger
    this.runtimeConfig = deps.runtimeConfig ?? (() => null)
    this.persistence = deps.persistence ?? (() => null)
  }

  /**
   * Handle one raw administrator command file.
   * @param raw - raw command object.
   * @returns command result with status, result or error, completion time, and audit reference.
   */
  async handle(raw: unknown): Promise<AdminCommandResult> {
    const parsed = adminCommandFileSchema.safeParse(raw)
    if (!parsed.success) {
      await this.recordInvalidEnvelope(raw)
      throw new HarnessError(`Invalid administrator command: ${schemaMessage(parsed.error)}`, 'RISK_MONITOR_ADMIN_COMMAND_INVALID')
    }
    const command = parsed.data
    const existing = await this.store.getAdminCommand(command.commandId)
    if (existing !== null) {
      if (existing.payloadHash !== command.payloadHash) {
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        const active = await this.store.getActiveConfigSnapshot()
        const conflictAudit = buildAuditRecord({
          auditId,
          actorType: 'ADMIN',
          actorId: command.operator,
          action: 'admin.command.idempotency_conflict',
          objectRefs: [{ type: 'admin_command', id: command.commandId }],
          paramsHash: command.payloadHash,
          resultStatus: 'REJECTED',
          at,
          traceId: command.commandId,
          requestId: `${command.commandId}:idempotency`,
          configSnapshotId: active?.configSnapshotId ?? null,
          afterState: { result: 'REJECTED', code: 'IDEMPOTENCY_CONFLICT' },
        })
        await this.store.recordConfigAudit(conflictAudit)
        await this.mirrorAudit(conflictAudit, { commandId: command.commandId })
        return adminCommandResultSchema.parse({
          commandId: command.commandId,
          status: 'REJECTED',
          result: null,
          error: toolError('IDEMPOTENCY_CONFLICT', 'Command id was already used with a different payloadHash'),
          completedAt: at,
          auditRef: auditId,
        })
      }
      return this.resultForExisting(existing)
    }
    const computedHash = sha256Json(command.payload)
    if (computedHash !== command.payloadHash) {
      return this.rejectAndPersist(command, 'VALIDATION_ERROR', 'payloadHash does not match the canonical payload')
    }
    const runtime = this.runtimeConfig()
    if (runtime === null) {
      return this.rejectAndPersist(command, 'AUTHORIZATION_ERROR', 'Administrator configuration is unavailable; failing closed')
    }
    if (!runtime.admin.allowedCommands.includes(command.operationType)) {
      return this.rejectAndPersist(command, 'AUTHORIZATION_ERROR', `Administrator operation is not allowed: ${command.operationType}`)
    }
    if (runtime.admin.authMode !== command.authMode) {
      return this.rejectAndPersist(command, 'AUTHORIZATION_ERROR', 'Command authMode does not match the configured administrator authMode')
    }
    const payloadValidation = validateAdminCommandPayload(command.operationType, command.payload)
    if (!payloadValidation.ok) {
      return this.rejectAndPersist(
        command,
        'VALIDATION_ERROR',
        `Invalid administrator command payload: ${payloadValidation.issues.map(issue => `${issue.path}: ${issue.message}`).join('; ')}`,
      )
    }
    const consistencyError = validateEnvelopeConsistency(command)
    if (consistencyError !== null) {
      return this.rejectAndPersist(command, 'VALIDATION_ERROR', consistencyError)
    }
    const isConfigOperation = command.operationType === 'CONFIG_RELOAD' || command.operationType === 'CONFIG_ROLLBACK'
    const persistence = isConfigOperation ? null : this.persistence()
    if (!isConfigOperation && persistence === null) {
      return this.rejectAndPersist(command, 'AUTHORIZATION_ERROR', 'Risk-monitor persistence is unavailable; failing closed')
    }
    const existingNonce = await this.store.getAdminNonce(command.operator, command.nonce)
    const replay = checkAdminReplay({
      issuedAt: command.issuedAt,
      nonce: command.nonce,
      operator: command.operator,
      commandId: command.commandId,
      now: new Date(this.clock.now()),
      clockSkewSeconds: runtime.admin.clockSkewSeconds,
      nonceTtlSeconds: runtime.admin.nonceTtlSeconds,
      ...(existingNonce === null ? {} : { existingNonce }),
    })
    if (replay.kind === 'CLOCK_SKEW') {
      return this.rejectAndPersist(command, 'VALIDATION_ERROR', 'Administrator command issuedAt is outside the allowed clock skew')
    }
    if (replay.kind === 'NONCE_REPLAY') {
      return this.rejectAndPersist(command, 'REPLAY_DETECTED', `Administrator command nonce was already used by ${replay.commandId}`)
    }
    const at = this.clock.now()
    const processing = adminCommandSchema.parse({
      ...command,
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: command.commandId,
      status: 'PROCESSING',
      result: null,
      error: null,
      completedAt: null,
    })
    const nonce: AdminNonce = {
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: command.commandId,
      operator: command.operator,
      nonce: command.nonce,
      commandId: command.commandId,
      issuedAt: command.issuedAt,
      expiresAt: replay.expiresAt,
    }
    try {
      const claim = await this.store.claimAdminCommand(processing, nonce)
      if (claim.kind === 'EXISTING') return this.resultForExisting(claim.command)
    } catch (error) {
      if (error instanceof HarnessError && error.code === 'REPLAY_DETECTED') {
        return this.rejectAndPersist(command, 'REPLAY_DETECTED', 'Administrator command nonce was already used')
      }
      throw error
    }
    const handler = resolveAdminCommandHandler(command.operationType)
    let outcome: AdminUseCaseOutcome
    try {
      outcome = await handler({
        command,
        persistence,
        store: this.store,
        configService: this.configService,
        clock: this.clock,
        idGenerator: this.idGenerator,
        logger: this.logger,
      })
    } catch (error) {
      const failureCode = error instanceof HarnessError ? error.code : 'INTERNAL_ERROR'
      this.logger.error('risk-monitor administrator command failed', {
        commandId: command.commandId,
        operationType: command.operationType,
        errorCode: failureCode,
      })
      const completedAt = this.clock.now()
      const auditId = this.idGenerator.nextId('audit')
      const active = await this.store.getActiveConfigSnapshot()
      const failureAudit = buildAuditRecord({
        auditId,
        actorType: 'ADMIN',
        actorId: command.operator,
        action: 'admin.command.failed',
        objectRefs: [{ type: 'admin_command', id: command.commandId }],
        paramsHash: command.payloadHash,
        resultStatus: 'FAILED',
        at: completedAt,
        traceId: command.commandId,
        requestId: command.commandId,
        configSnapshotId: active?.configSnapshotId ?? null,
        afterState: { result: 'UNKNOWN', code: failureCode },
      })
      await this.store.recordConfigAudit(failureAudit)
      await this.mirrorAudit(failureAudit, { commandId: command.commandId })
      const failure = toolError(failureCode, 'Administrator command failed')
      await this.store.finalizeAdminCommand({
        commandId: command.commandId,
        status: 'UNKNOWN',
        result: null,
        error: failure,
        completedAt,
      })
      return adminCommandResultSchema.parse({
        commandId: command.commandId,
        status: 'UNKNOWN',
        result: null,
        error: failure,
        completedAt,
        auditRef: auditId,
      })
    }
    const completedAt = this.clock.now()
    const status: AdminCommand['status'] = outcome.status
    const result = outcome.result
    const error = outcome.error
    await this.store.finalizeAdminCommand({
      commandId: command.commandId,
      status,
      result,
      error,
      completedAt,
    })
    return adminCommandResultSchema.parse({
      commandId: command.commandId,
      status,
      result,
      error,
      completedAt,
      auditRef: outcome.auditRef,
    })
  }

  /**
   * Reject a command that failed transport authentication (signature or OS ACL identity).
   * The parsed command is persisted as REJECTED with a rejection audit record.
   * @param raw - raw command object from the command directory.
   * @param code - structured rejection code.
   * @param message - secret-free rejection message.
   * @returns rejected command result with its audit reference.
   */
  async rejectTransport(raw: unknown, code: string, message: string): Promise<AdminCommandResult> {
    const parsed = adminCommandFileSchema.safeParse(raw)
    if (!parsed.success) {
      await this.recordInvalidEnvelope(raw)
      throw new HarnessError(`Invalid administrator command: ${schemaMessage(parsed.error)}`, 'RISK_MONITOR_ADMIN_COMMAND_INVALID')
    }
    return this.rejectAndPersist(parsed.data, code, message)
  }

  private async recordInvalidEnvelope(raw: unknown): Promise<void> {
    const at = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const active = await this.store.getActiveConfigSnapshot()
    const audit = buildAuditRecord({
      auditId,
      actorType: 'ADMIN',
      actorId: commandOperator(raw),
      action: 'admin.command.rejected',
      objectRefs: [],
      paramsHash: sha256Json(raw === undefined ? null : raw),
      resultStatus: 'REJECTED',
      at,
      traceId: auditId,
      requestId: auditId,
      configSnapshotId: active?.configSnapshotId ?? null,
      afterState: { result: 'REJECTED', code: 'RISK_MONITOR_ADMIN_COMMAND_INVALID' },
    })
    await this.store.recordConfigAudit(audit)
    await this.mirrorAudit(audit, { auditId })
  }

  private async resultForExisting(command: AdminCommand): Promise<AdminCommandResult> {
    const auditRef = command.auditRef !== command.commandId
      ? command.auditRef
      : await this.store.findAuditRefByRequestId(command.commandId) ?? `audit-${command.commandId}`
    return adminCommandResultSchema.parse({
      commandId: command.commandId,
      status: command.status,
      result: command.result ?? null,
      error: command.error ?? null,
      completedAt: command.completedAt ?? null,
      auditRef,
    })
  }

  private async rejectAndPersist(
    command: AdminCommandFile,
    code: string,
    message: string,
  ): Promise<AdminCommandResult> {
    const at = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const active = await this.store.getActiveConfigSnapshot()
    const error = toolError(code, message)
    const audit = buildAuditRecord({
      auditId,
      actorType: 'ADMIN',
      actorId: command.operator,
      action: 'admin.command.rejected',
      objectRefs: [{ type: 'admin_command', id: command.commandId }],
      paramsHash: command.payloadHash,
      resultStatus: 'REJECTED',
      at,
      traceId: command.commandId,
      requestId: `${command.commandId}:rejected:${auditId}`,
      configSnapshotId: active?.configSnapshotId ?? null,
      beforeState: active === null ? null : { configSnapshotId: active.configSnapshotId, version: active.version, status: active.status },
      afterState: { result: 'REJECTED', code },
    })
    const rejected = adminCommandSchema.parse({
      ...command,
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: auditId,
      status: 'REJECTED',
      result: null,
      error,
      completedAt: at,
    })
    const { stored, inserted } = await this.store.recordRejectedAdminCommand(rejected, audit)
    await this.mirrorAudit(audit, { commandId: command.commandId, auditId })
    if (!inserted) {
      if (stored.payloadHash !== command.payloadHash) {
        return adminCommandResultSchema.parse({
          commandId: command.commandId,
          status: 'REJECTED',
          result: null,
          error: toolError('IDEMPOTENCY_CONFLICT', 'Command id was already used with a different payloadHash'),
          completedAt: at,
          auditRef: auditId,
        })
      }
      return this.resultForExisting(stored)
    }
    return adminCommandResultSchema.parse({
      commandId: stored.commandId,
      status: stored.status,
      result: stored.result ?? null,
      error: stored.error ?? null,
      completedAt: stored.completedAt ?? null,
      auditRef: auditId,
    })
  }

  private async mirrorAudit(record: Parameters<AuditPort['write']>[0], context: Record<string, unknown>): Promise<void> {
    try {
      await this.audit.write(record)
    } catch (error) {
      this.logger.error('Failed to emit risk-monitor administrator audit record', {
        ...context,
        error: errorMessage(error),
      })
    }
  }
}
