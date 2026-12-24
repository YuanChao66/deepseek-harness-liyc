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
  type CloseRiskCycleInput,
  type DshRuntimeConfig,
  type ObserveRiskEventInput,
  type ReopenRiskCycleInput,
  type ResolveUnknownInput,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  resolveAdminCommandHandler,
  type AdminUseCaseOutcome,
} from './admin-use-cases.ts'
import { buildAuditRecord } from './audit.ts'
import type { ConfigService } from './config-service.ts'
import { resolveAdminCommandAuditRef, type ConfigStorePort } from './config-store.ts'
import { RiskMonitorRiskError } from './errors.ts'
import type {
  InspectionCycleCatchUpRequest,
  InspectionCycleCatchUpResult,
} from './inspection-cycle-catchup.ts'
import type { PersistencePort } from './persistence.ts'
import type { AuditPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { ProposalActor, ProposalReviewResult } from './proposals.ts'
import type { RiskCycleOperationResult } from './risk-lifecycle.ts'

/** Application-layer handler for explicit CYCLE_CATCHUP requests. */
export interface AdminCycleCatchUpHandler {
  catchUp(request: InspectionCycleCatchUpRequest): Promise<InspectionCycleCatchUpResult>
}

/** Application-layer risk-lifecycle operations reachable through the administrator channel. */
export interface AdminRiskLifecycleHandler {
  closeRiskCycle(input: CloseRiskCycleInput): Promise<RiskCycleOperationResult>
  reopenRiskCycle(input: ReopenRiskCycleInput): Promise<RiskCycleOperationResult>
  observeRiskEvent(input: ObserveRiskEventInput): Promise<RiskCycleOperationResult>
  resolveUnknown(input: ResolveUnknownInput): Promise<RiskCycleOperationResult>
}

/** Application-layer proposal review handler reachable through the administrator channel. */
export interface AdminProposalReviewHandler {
  recordReview(rawInput: unknown, actor: ProposalActor): Promise<ProposalReviewResult>
}

const LIFECYCLE_OPERATIONS = [
  'RISK_CYCLE_CLOSE',
  'RISK_CYCLE_REOPEN',
  'RISK_CYCLE_OBSERVE_START',
  'UNKNOWN_RESOLVE',
] as const

type LifecycleOperation = (typeof LIFECYCLE_OPERATIONS)[number]

function isLifecycleOperation(operationType: AdminCommand['operationType']): operationType is LifecycleOperation {
  return (LIFECYCLE_OPERATIONS as readonly string[]).includes(operationType)
}

function riskToolErrorCode(riskCode: string): string {
  if (riskCode.endsWith('_NOT_FOUND')) return 'NOT_FOUND'
  if (
    riskCode === 'RISK_MONITOR_VERSION_CONFLICT'
    || riskCode === 'RISK_MONITOR_ILLEGAL_TRANSITION'
    || riskCode === 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS'
    || riskCode === 'RISK_MONITOR_RISK_STATE_INVALID'
    || riskCode === 'RISK_MONITOR_PROPOSAL_STATE_INVALID'
    || riskCode === 'RISK_MONITOR_ATTACK_LINK_EXISTS'
    || riskCode === 'RISK_MONITOR_ATTACK_LINK_STATE_INVALID'
  ) return 'CONFLICT'
  if (riskCode === 'RISK_MONITOR_ATTACK_ASSOCIATION_UNAVAILABLE') return 'PLUGIN_NOT_READY'
  return 'VALIDATION_ERROR'
}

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
  /** Optional catch-up handler; CYCLE_CATCHUP uses the handler when configured. */
  readonly cycleCatchUp?: AdminCycleCatchUpHandler
  /** Optional risk-lifecycle handler; manual cycle commands use the handler when configured. */
  readonly riskLifecycle?: AdminRiskLifecycleHandler
  /** Optional proposal-review handler; PROPOSAL_REVIEW_RECORD uses the handler when configured. */
  readonly proposalReviews?: AdminProposalReviewHandler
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
  private readonly cycleCatchUp: AdminCycleCatchUpHandler | undefined
  private readonly riskLifecycle: AdminRiskLifecycleHandler | undefined
  private readonly proposalReviews: AdminProposalReviewHandler | undefined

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
    this.cycleCatchUp = deps.cycleCatchUp
    this.riskLifecycle = deps.riskLifecycle
    this.proposalReviews = deps.proposalReviews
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
    const isConfigOperation = command.operationType === 'CONFIG_RELOAD' || command.operationType === 'CONFIG_ROLLBACK'
    const persistence = isConfigOperation ? null : this.persistence()
    const riskOperation = isLifecycleOperation(command.operationType)
    const proposalOperation = command.operationType === 'PROPOSAL_REVIEW_RECORD'
    const catchUpOperation = command.operationType === 'CYCLE_CATCHUP'
    const hasRiskHandler = riskOperation && this.riskLifecycle !== undefined
    const hasProposalHandler = proposalOperation && this.proposalReviews !== undefined
    const hasCatchUpHandler = catchUpOperation && this.cycleCatchUp !== undefined
    const persistenceOperation = riskOperation || proposalOperation || catchUpOperation || command.operationType === 'TASK_CANCEL'
    const supportedOperation = isConfigOperation
      || hasRiskHandler
      || hasProposalHandler
      || hasCatchUpHandler
      || (persistence !== null && persistenceOperation)
    if (!supportedOperation) {
      if (command.operationType === 'TASK_CANCEL' && persistence === null) {
        return this.rejectAndPersist(command, 'AUTHORIZATION_ERROR', 'Risk-monitor persistence is unavailable; failing closed')
      }
      return this.rejectAndPersist(command, 'VALIDATION_ERROR', `Unsupported administrator operation: ${command.operationType}`)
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
      if (claim.kind === 'EXISTING') return await this.resultForExisting(claim.command)
    } catch (error) {
      if (error instanceof HarnessError && error.code === 'REPLAY_DETECTED') {
        return this.rejectAndPersist(command, 'REPLAY_DETECTED', 'Administrator command nonce was already used')
      }
      throw error
    }
    if (catchUpOperation && this.cycleCatchUp !== undefined) {
      return this.executeCycleCatchUp(processing)
    }
    if (this.riskLifecycle !== undefined && isLifecycleOperation(command.operationType)) {
      return this.executeLifecycleCommand(processing, command.operationType)
    }
    if (proposalOperation && this.proposalReviews !== undefined) {
      return this.executeProposalReview(processing)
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

  private async executeCycleCatchUp(command: AdminCommand): Promise<AdminCommandResult> {
    const handler = this.cycleCatchUp
    if (handler === undefined) {
      throw new HarnessError('CYCLE_CATCHUP handler is not configured', 'RISK_MONITOR_ADMIN_COMMAND_INVALID')
    }
    const payload = cycleCatchupPayloadSchema.parse(command.payload)
    try {
      const outcome = await handler.catchUp({
        scheduleId: command.targetId,
        windowStart: payload.windowStart,
        windowEnd: payload.windowEnd,
        reason: payload.reason,
        operator: command.operator,
        commandId: command.commandId,
      })
      const completedAt = this.clock.now()
      const auditId = this.idGenerator.nextId('audit')
      await this.emitAudit(buildAuditRecord({
        auditId: this.idGenerator.nextId('audit'),
        actorType: 'ADMIN',
        actorId: command.operator,
        action: 'inspection_cycle.catchup',
        objectRefs: [
          { type: 'schedule', id: command.targetId },
          { type: 'inspection_cycle', id: outcome.cycle.cycleId },
        ],
        paramsHash: command.payloadHash,
        resultStatus: 'SUCCESS',
        at: completedAt,
        traceId: command.commandId,
        requestId: command.commandId,
        configSnapshotId: outcome.cycle.snapshotId,
        beforeState: { expectedVersion: command.expectedVersion },
        afterState: {
          cycleId: outcome.cycle.cycleId,
          scheduleId: outcome.cycle.scheduleId,
          windowStart: outcome.cycle.windowStart,
          windowEnd: outcome.cycle.windowEnd,
          status: outcome.cycle.status,
          created: outcome.created,
          reusedMissed: outcome.reusedMissed,
          reason: payload.reason,
        },
      }))
      const result = {
        cycleId: outcome.cycle.cycleId,
        scheduleId: outcome.cycle.scheduleId,
        windowStart: outcome.cycle.windowStart,
        windowEnd: outcome.cycle.windowEnd,
        status: outcome.cycle.status,
        catchUp: outcome.cycle.catchUp,
        snapshotId: outcome.cycle.snapshotId,
        created: outcome.created,
        reusedMissed: outcome.reusedMissed,
      }
      await this.emitAudit(buildAuditRecord({
        auditId,
        actorType: 'ADMIN',
        actorId: command.operator,
        action: 'admin.command.completed',
        objectRefs: [
          { type: 'admin_command', id: command.commandId },
          { type: 'inspection_cycle', id: outcome.cycle.cycleId },
        ],
        paramsHash: command.payloadHash,
        resultStatus: 'SUCCESS',
        at: completedAt,
        traceId: command.commandId,
        requestId: command.commandId,
        configSnapshotId: outcome.cycle.snapshotId,
        afterState: {
          result: 'COMPLETED',
          cycleId: outcome.cycle.cycleId,
          status: outcome.cycle.status,
          catchUp: outcome.cycle.catchUp,
          created: outcome.created,
          reusedMissed: outcome.reusedMissed,
        },
      }))
      await this.store.finalizeAdminCommand({
        commandId: command.commandId,
        status: 'COMPLETED',
        result,
        error: null,
        completedAt,
      })
      return adminCommandResultSchema.parse({
        commandId: command.commandId,
        status: 'COMPLETED',
        result,
        error: null,
        completedAt,
        auditRef: auditId,
      })
    } catch (error) {
      if (error instanceof HarnessError && (error.code === 'CYCLE_WINDOW_CONFLICT' || error.code === 'CYCLE_WINDOW_INVALID')) {
        const completedAt = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        const code = error.code === 'CYCLE_WINDOW_CONFLICT' ? 'CYCLE_WINDOW_CONFLICT' : 'VALIDATION_ERROR'
        const failure = toolError(code, error.message)
        const active = await this.store.getActiveConfigSnapshot()
        await this.emitAudit(buildAuditRecord({
          auditId: this.idGenerator.nextId('audit'),
          actorType: 'ADMIN',
          actorId: command.operator,
          action: 'inspection_cycle.catchup',
          objectRefs: [{ type: 'schedule', id: command.targetId }],
          paramsHash: command.payloadHash,
          resultStatus: 'REJECTED',
          at: completedAt,
          traceId: command.commandId,
          requestId: command.commandId,
          configSnapshotId: active?.configSnapshotId ?? null,
          beforeState: { expectedVersion: command.expectedVersion },
          afterState: { code, reason: payload.reason },
        }))
        await this.emitAudit(buildAuditRecord({
          auditId,
          actorType: 'ADMIN',
          actorId: command.operator,
          action: 'admin.command.rejected',
          objectRefs: [{ type: 'admin_command', id: command.commandId }],
          paramsHash: command.payloadHash,
          resultStatus: 'REJECTED',
          at: completedAt,
          traceId: command.commandId,
          requestId: command.commandId,
          configSnapshotId: active?.configSnapshotId ?? null,
          afterState: { result: 'REJECTED', code },
        }))
        await this.store.finalizeAdminCommand({
          commandId: command.commandId,
          status: 'REJECTED',
          result: null,
          error: failure,
          completedAt,
        })
        return adminCommandResultSchema.parse({
          commandId: command.commandId,
          status: 'REJECTED',
          result: null,
          error: failure,
          completedAt,
          auditRef: auditId,
        })
      }
      this.logger.error('risk-monitor administrator command failed', {
        commandId: command.commandId,
        operationType: command.operationType,
        error: errorMessage(error),
      })
      const completedAt = this.clock.now()
      const auditId = this.idGenerator.nextId('audit')
      const active = await this.store.getActiveConfigSnapshot()
      await this.emitAudit(buildAuditRecord({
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
        afterState: { result: 'UNKNOWN', message: errorMessage(error) },
      }))
      const failure = toolError('INTERNAL_ERROR', errorMessage(error))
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
  }

  private async emitAudit(audit: ReturnType<typeof buildAuditRecord>): Promise<void> {
    await this.store.recordConfigAudit(audit)
    try {
      await this.audit.write(audit)
    } catch (error) {
      this.logger.error('Failed to emit risk-monitor administrator audit record', {
        auditId: audit.auditId,
        error: errorMessage(error),
      })
    }
  }

  private targetObjectRef(command: AdminCommand): { type: string; id: string } {
    if (command.operationType === 'RISK_CYCLE_CLOSE' || command.operationType === 'UNKNOWN_RESOLVE') {
      return { type: 'RiskCycle', id: command.targetId }
    }
    if (command.operationType === 'RISK_CYCLE_REOPEN' || command.operationType === 'RISK_CYCLE_OBSERVE_START') {
      return { type: 'RiskEvent', id: command.targetId }
    }
    if (command.operationType === 'PROPOSAL_REVIEW_RECORD') {
      return { type: 'Proposal', id: command.targetId }
    }
    return { type: 'admin_command', id: command.commandId }
  }

  private async executeLifecycleCommand(command: AdminCommand, operation: LifecycleOperation): Promise<AdminCommandResult> {
    const handler = this.riskLifecycle
    if (handler === undefined) {
      throw new HarnessError('Risk lifecycle handler is not configured', 'RISK_MONITOR_ADMIN_COMMAND_INVALID')
    }
    try {
      let outcome: RiskCycleOperationResult
      if (operation === 'RISK_CYCLE_CLOSE') {
        const payload = riskCycleReasonPayloadSchema.parse(command.payload)
        outcome = await handler.closeRiskCycle({
          riskCycleId: command.targetId,
          operator: command.operator,
          reason: payload.reason,
          expectedVersion: payload.expectedVersion,
        })
      } else if (operation === 'RISK_CYCLE_REOPEN') {
        const payload = riskCycleReasonPayloadSchema.parse(command.payload)
        outcome = await handler.reopenRiskCycle({
          riskEventId: command.targetId,
          operator: command.operator,
          reason: payload.reason,
          expectedVersion: payload.expectedVersion,
        })
      } else if (operation === 'RISK_CYCLE_OBSERVE_START') {
        const payload = riskCycleObserveStartPayloadSchema.parse(command.payload)
        outcome = await handler.observeRiskEvent({
          riskEventId: command.targetId,
          initialStatus: payload.initialStatus,
          operator: command.operator,
          reason: payload.reason,
          expectedVersion: payload.expectedVersion,
        })
      } else {
        const payload = unknownResolvePayloadSchema.parse(command.payload)
        outcome = await handler.resolveUnknown({
          riskCycleId: command.targetId,
          resolution: payload.resolution,
          basis: payload.basis,
          operator: command.operator,
          reason: command.reason,
          expectedVersion: payload.expectedVersion,
        })
      }
      const transition = outcome.transition
      const result = {
        riskEventId: outcome.riskEvent.riskEventId,
        riskCycleId: outcome.riskCycle.riskCycleId,
        status: outcome.riskCycle.status,
        activeRiskCycleId: outcome.riskEvent.activeRiskCycleId ?? null,
        closureSource: outcome.riskCycle.closureSource ?? null,
        reopenSource: outcome.riskCycle.reopenSource ?? null,
        previousCycleId: outcome.riskCycle.previousCycleId ?? null,
        transition: transition === null
          ? null
          : {
            transitionId: transition.transitionId,
            fromStatus: transition.fromStatus,
            toStatus: transition.toStatus,
            trigger: transition.trigger,
            reason: transition.reason,
            occurredAt: transition.occurredAt,
          },
        auditRef: outcome.auditRef,
      }
      const beforeState = transition === null
        ? {
          riskEventId: outcome.riskEvent.riskEventId,
          activeRiskCycleId: outcome.riskCycle.previousCycleId ?? null,
        }
        : {
          riskEventId: outcome.riskEvent.riskEventId,
          riskCycleId: transition.riskCycleId,
          status: transition.fromStatus,
        }
      return await this.completeRiskCommand(command, result, [
        { type: 'admin_command', id: command.commandId },
        { type: 'RiskEvent', id: outcome.riskEvent.riskEventId },
        { type: 'RiskCycle', id: outcome.riskCycle.riskCycleId },
      ], beforeState, {
        riskEventId: outcome.riskEvent.riskEventId,
        riskCycleId: outcome.riskCycle.riskCycleId,
        status: outcome.riskCycle.status,
        activeRiskCycleId: outcome.riskEvent.activeRiskCycleId ?? null,
        closureSource: outcome.riskCycle.closureSource ?? null,
        reopenSource: outcome.riskCycle.reopenSource ?? null,
        previousCycleId: outcome.riskCycle.previousCycleId ?? null,
      })
    } catch (error) {
      return this.handleRiskCommandError(command, error)
    }
  }

  private async executeProposalReview(command: AdminCommand): Promise<AdminCommandResult> {
    const handler = this.proposalReviews
    if (handler === undefined) {
      throw new HarnessError('Proposal review handler is not configured', 'RISK_MONITOR_ADMIN_COMMAND_INVALID')
    }
    try {
      const payload = proposalReviewRecordPayloadSchema.parse(command.payload)
      const outcome = await handler.recordReview({
        proposalId: command.targetId,
        proposalVersion: payload.proposalVersion,
        outcome: payload.outcome,
        ...(payload.note === undefined ? {} : { note: payload.note }),
      }, { actorType: 'ADMIN', actorId: command.operator })
      const record = outcome.record
      const result = {
        proposalId: record.proposalId,
        proposalVersion: record.proposalVersion,
        reviewId: record.reviewId,
        outcome: record.outcome,
        reviewer: record.reviewer,
        auditRef: outcome.auditRef,
      }
      return await this.completeRiskCommand(command, result, [
        { type: 'admin_command', id: command.commandId },
        { type: 'Proposal', id: record.proposalId, version: record.proposalVersion },
        { type: 'ProposalReviewRecord', id: record.reviewId },
      ], { proposalId: record.proposalId, proposalVersion: record.proposalVersion }, {
        proposalId: record.proposalId,
        proposalVersion: record.proposalVersion,
        reviewId: record.reviewId,
        outcome: record.outcome,
      })
    } catch (error) {
      return this.handleRiskCommandError(command, error)
    }
  }

  private async completeRiskCommand(
    command: AdminCommand,
    result: Record<string, unknown>,
    objectRefs: { type: string; id: string; version?: number }[],
    beforeState: Record<string, unknown>,
    afterState: Record<string, unknown>,
  ): Promise<AdminCommandResult> {
    const completedAt = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const active = await this.store.getActiveConfigSnapshot()
    await this.emitAudit(buildAuditRecord({
      auditId,
      actorType: 'ADMIN',
      actorId: command.operator,
      action: 'admin.command.completed',
      objectRefs,
      paramsHash: command.payloadHash,
      resultStatus: 'SUCCESS',
      at: completedAt,
      traceId: command.commandId,
      requestId: command.commandId,
      configSnapshotId: active?.configSnapshotId ?? null,
      beforeState,
      afterState: { ...afterState, result: 'COMPLETED', reason: command.reason },
    }))
    await this.store.finalizeAdminCommand({
      commandId: command.commandId,
      status: 'COMPLETED',
      result,
      error: null,
      completedAt,
    })
    return adminCommandResultSchema.parse({
      commandId: command.commandId,
      status: 'COMPLETED',
      result,
      error: null,
      completedAt,
      auditRef: auditId,
    })
  }

  private async handleRiskCommandError(command: AdminCommand, error: unknown): Promise<AdminCommandResult> {
    if (error instanceof RiskMonitorRiskError || (error instanceof HarnessError && error.code.startsWith('RISK_MONITOR_'))) {
      const riskCode = error instanceof RiskMonitorRiskError ? error.riskCode : error.code
      const code = riskToolErrorCode(riskCode)
      const completedAt = this.clock.now()
      const auditId = this.idGenerator.nextId('audit')
      const active = await this.store.getActiveConfigSnapshot()
      const failure = toolError(code, error.message)
      const result = { reason: riskCode }
      await this.emitAudit(buildAuditRecord({
        auditId,
        actorType: 'ADMIN',
        actorId: command.operator,
        action: 'admin.command.rejected',
        objectRefs: [
          { type: 'admin_command', id: command.commandId },
          this.targetObjectRef(command),
        ],
        paramsHash: command.payloadHash,
        resultStatus: 'REJECTED',
        at: completedAt,
        traceId: command.commandId,
        requestId: command.commandId,
        configSnapshotId: active?.configSnapshotId ?? null,
        beforeState: null,
        afterState: { result: 'REJECTED', code: riskCode, toolCode: code, reason: command.reason },
      }))
      await this.store.finalizeAdminCommand({
        commandId: command.commandId,
        status: 'REJECTED',
        result,
        error: failure,
        completedAt,
      })
      return adminCommandResultSchema.parse({
        commandId: command.commandId,
        status: 'REJECTED',
        result,
        error: failure,
        completedAt,
        auditRef: auditId,
      })
    }
    this.logger.error('risk-monitor administrator command failed', {
      commandId: command.commandId,
      operationType: command.operationType,
      error: errorMessage(error),
    })
    const completedAt = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const active = await this.store.getActiveConfigSnapshot()
    await this.emitAudit(buildAuditRecord({
      auditId,
      actorType: 'ADMIN',
      actorId: command.operator,
      action: 'admin.command.failed',
      objectRefs: [
        { type: 'admin_command', id: command.commandId },
        this.targetObjectRef(command),
      ],
      paramsHash: command.payloadHash,
      resultStatus: 'FAILED',
      at: completedAt,
      traceId: command.commandId,
      requestId: command.commandId,
      configSnapshotId: active?.configSnapshotId ?? null,
      afterState: { result: 'UNKNOWN', message: errorMessage(error), reason: command.reason },
    }))
    const failure = toolError('INTERNAL_ERROR', errorMessage(error))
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
    const auditRef = await resolveAdminCommandAuditRef(this.store, command)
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
